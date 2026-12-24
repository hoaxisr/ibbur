use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use ibbur_proto::config::UdpOverTcp;
use ibbur_proto::{BoxFuture, PacketStream, ProxyStream, TargetAddr};

const MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
const LEGACY_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

#[derive(Debug, Clone, Copy)]
pub struct UotClient {
    version: u8,
}

impl UotClient {
    pub const V2: Self = Self { version: 2 };

    pub fn from_config(cfg: UdpOverTcp) -> Option<Self> {
        cfg.enabled.then_some(Self {
            version: cfg.version,
        })
    }

    pub fn destination(self) -> TargetAddr {
        let host = match self.version {
            0 | 2 => MAGIC_HOST,
            _ => LEGACY_MAGIC_HOST,
        };
        TargetAddr::Domain(host.to_string(), 0)
    }

    pub fn wrap(self, stream: ProxyStream, target: &TargetAddr) -> Result<Box<dyn PacketStream>> {
        let mut request = Vec::new();
        match self.version {
            0 | 2 => {
                request.push(0);
                target.encode_socks5(&mut request)?;
            }
            1 => {}
            other => bail!("unknown protocol version: {other}"),
        }
        let (reader, writer) = tokio::io::split(stream);
        Ok(Box::new(UotPacketStream {
            reader: Mutex::new(reader),
            writer: Mutex::new((writer, request)),
        }))
    }
}

struct UotPacketStream {
    reader: Mutex<ReadHalf<ProxyStream>>,
    writer: Mutex<(WriteHalf<ProxyStream>, Vec<u8>)>,
}

/// Encodes `TargetAddr` in sing-box `SagerNet/sing/common/uot` `AddrParser` wire format
/// (`0x00=IPv4`, `0x01=IPv6`, `0x02=Domain`, followed by `port` in big-endian).
fn encode_uot_addr(target: &TargetAddr, out: &mut Vec<u8>) -> io::Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT v2 domain must be 1..=255 bytes",
                ));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn decode_uot_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        UOT_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        UOT_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        UOT_ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            r.read_exact(&mut len_b).await?;
            let dlen = len_b[0] as usize;
            let mut buf = vec![0u8; dlen + 2];
            r.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..dlen].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in UoT v2 domain")
            })?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported UoT v2 ATYP {other:#04x}"),
        )),
    }
}

impl PacketStream for UotPacketStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT v2 datagram exceeds u16::MAX",
                ));
            }
            let mut guard = self.writer.lock().await;
            let (w, request) = &mut *guard;
            let mut pkt = Vec::with_capacity(request.len() + 32 + data.len());
            pkt.extend_from_slice(request);
            encode_uot_addr(target, &mut pkt)?;
            request.clear();
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(data);
            w.write_all(&pkt).await?;
            w.flush().await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            let addr = decode_uot_addr_async(&mut *r).await?;
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = u16::from_be_bytes(len_b) as usize;
            let mut pkt = vec![0u8; len];
            r.read_exact(&mut pkt).await?;
            let n = len.min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, addr))
        })
    }
}

#[cfg(fuzzing)]
pub(crate) async fn fuzz_stream(data: &[u8]) {
    let stream = crate::fuzz_api::feed(data);
    let target = TargetAddr::Domain("a".to_string(), 1);
    let udp = UotClient::V2.wrap(stream, &target).unwrap();
    let mut buf = [0u8; 2048];
    while udp.recv_from(&mut buf).await.is_ok() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(version: u8) -> UotClient {
        UotClient::from_config(UdpOverTcp {
            enabled: true,
            version,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn the_request_travels_with_the_first_packet_only() {
        let first = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let second = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let third = TargetAddr::Domain("dns.google".to_string(), 53);
        let v2 = b"\x00\x01\x08\x08\x08\x08\x00\x35".as_slice();
        for (version, request, host) in [
            (0, v2, "sp.v2.udp-over-tcp.arpa"),
            (2, v2, "sp.v2.udp-over-tcp.arpa"),
            (1, b"".as_slice(), "sp.udp-over-tcp.arpa"),
        ] {
            let uot = client(version);
            assert_eq!(uot.destination(), TargetAddr::Domain(host.to_string(), 0));
            let (near, mut far) = tokio::io::duplex(4096);
            let udp = uot.wrap(Box::new(near), &first).unwrap();
            udp.send_to(b"a", &first).await.unwrap();
            udp.send_to(b"bc", &second).await.unwrap();
            udp.send_to(b"", &third).await.unwrap();
            let want = [
                request,
                b"\x00\x08\x08\x08\x08\x00\x35\x00\x01a",
                b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x01\xbb\x00\x02bc",
                b"\x02\x0adns.google\x00\x35\x00\x00",
            ]
            .concat();
            let mut wire = vec![0u8; want.len()];
            far.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, want, "version {version}");

            far.write_all(&want[request.len()..]).await.unwrap();
            let mut buf = [0u8; 64];
            for (data, from) in [(&b"a"[..], &first), (b"bc", &second), (b"", &third)] {
                let (n, got) = udp.recv_from(&mut buf).await.unwrap();
                assert_eq!((&buf[..n], &got), (data, from));
            }
        }
    }

    #[tokio::test]
    async fn a_packet_that_cannot_be_encoded_does_not_eat_the_request() {
        let target = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let (near, mut far) = tokio::io::duplex(4096);
        let udp = client(2).wrap(Box::new(near), &target).unwrap();
        let nowhere = TargetAddr::Domain(String::new(), 53);
        assert!(udp.send_to(b"a", &nowhere).await.is_err());
        udp.send_to(b"a", &target).await.unwrap();
        let mut head = [0u8; 9];
        far.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"\x00\x01\x08\x08\x08\x08\x00\x35\x00");
    }

    #[test]
    fn an_unknown_version_fails_at_the_dial() {
        let target = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let uot = client(3);
        assert_eq!(
            uot.destination(),
            TargetAddr::Domain(LEGACY_MAGIC_HOST.to_string(), 0)
        );
        let err = uot.wrap(Box::new(tokio::io::empty()), &target);
        assert_eq!(
            err.err().unwrap().to_string(),
            "unknown protocol version: 3"
        );
        assert!(UotClient::from_config(UdpOverTcp::default()).is_none());
    }
}
