use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

use ibbur_proto::config::InboundConfig;
use ibbur_proto::{LogId, TargetAddr};

use crate::relay::{InboundRuntime, normalize_sockaddr, relay_tcp, udp_nat_max};
use crate::udp::{Share, UdpFlow, UdpInbound, UdpReply, UdpSessions, serve_udp};

pub async fn run_tproxy_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let bind_addr = crate::manager::listen_addr(&cfg)?;

    let (want_tcp, want_udp) = (cfg.wants_network("tcp"), cfg.wants_network("udp"));

    let cfg = Arc::new(cfg);
    let (tcp_bound, tcp_rx) = tokio::sync::oneshot::channel();
    let (udp_bound, udp_rx) = tokio::sync::oneshot::channel();
    let signal = async move {
        if tcp_rx.await.is_ok() && udp_rx.await.is_ok() {
            ready.done();
        }
        Ok::<(), anyhow::Error>(())
    };
    let tcp = async {
        match want_tcp {
            true => run_tproxy_tcp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), tcp_bound).await,
            false => {
                let _ = tcp_bound.send(());
                Ok(())
            }
        }
    };
    let udp = async {
        match want_udp {
            true => run_tproxy_udp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), udp_bound).await,
            false => {
                let _ = udp_bound.send(());
                Ok(())
            }
        }
    };
    tokio::try_join!(tcp, udp, signal)?;
    Ok(())
}

fn listen_tproxy_tcp(addr: SocketAddr, iface: Option<&str>) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, addr.is_ipv6())?;
    crate::manager::bind_device((&sock).into(), iface)?;
    ibbur_outbound::direct::enable_keepalive(socket2::SockRef::from(&sock))?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

async fn run_tproxy_tcp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    let listener = listen_tproxy_tcp(bind_addr, cfg.bind_interface.as_deref())
        .map_err(|e| ibbur_proto::listen_error("tcp", bind_addr, &e))?;
    crate::manager::log_started(&cfg, "tcp", listener.local_addr()?);
    let _ = bound.send(());

    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let orig_dst = match stream.local_addr() {
            Ok(addr) => normalize_sockaddr(addr),
            Err(e) => {
                log::debug!("TPROXY TCP '{}' local_addr error for {peer}: {e}", cfg.tag);
                continue;
            }
        };
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let target = TargetAddr::Ip(orig_dst);
            if let Err(e) =
                relay_tcp(rt_c, &cfg_c.tag, "tproxy", peer, stream, target, None, None).await
            {
                log::debug!("tproxy {} -> {} error: {e:#}", peer, orig_dst);
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn listen_tproxy_udp(addr: SocketAddr, iface: Option<&str>) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_reuse_port(true);
    ibbur_outbound::direct::enlarge_udp_buffers(socket2::SockRef::from(&sock));
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, addr.is_ipv6())?;
    set_recv_orig_dst_addr(&sock, addr.is_ipv6())?;
    crate::manager::bind_device((&sock).into(), iface)?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = set_ip_transparent(&sock, false);
        let _ = set_recv_orig_dst_addr(&sock, false);
    }
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

#[cfg(target_os = "linux")]
async fn run_tproxy_udp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let listener = listen_tproxy_udp(bind_addr, cfg.bind_interface.as_deref())
        .map_err(|e| ibbur_proto::listen_error("udp", bind_addr, &e))?;
    let _ = bound.send(());
    crate::manager::log_started(&cfg, "udp", listener.local_addr()?);
    let reply_mark = cfg.routing_mark.or_else(|| rt.router.default_mark());

    let inbound = Arc::new(UdpInbound {
        kind: cfg.inbound_type.clone(),
        tag: cfg.tag.clone(),
        timeout: cfg.udp_timeout.unwrap_or(Duration::from_secs(300)),
    });
    let mut table = UdpSessions::new(udp_nat_max(&cfg));
    let mut buf = vec![0u8; 65_535];

    loop {
        let (n, peer, orig_dst) = loop {
            listener.readable().await?;
            match listener.try_io(Interest::READABLE, || {
                recv_tproxy_udp(listener.as_raw_fd(), &mut buf)
            }) {
                Ok(v) => break v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    log::debug!("tproxy udp recvmsg error: {e}");
                    continue;
                }
            }
        };

        let peer = normalize_sockaddr(peer);
        let orig_dst = normalize_sockaddr(orig_dst);
        if peer.is_ipv6() != orig_dst.is_ipv6() {
            continue;
        }
        if table.push(peer, orig_dst, &buf[..n]) {
            continue;
        }
        let share = Share::of(&rt, orig_dst);
        let Some(session) = table.open(peer, orig_dst, share, &buf[..n]) else {
            continue;
        };
        let reply = UdpReply::Spoofed(SpoofedReply {
            peer,
            mark: reply_mark,
            iface: cfg.bind_interface.clone(),
            first: None,
            other: None,
        });
        let flow = UdpFlow {
            peer,
            dst: orig_dst,
            target: TargetAddr::Ip(orig_dst),
            to_dns: false,
        };
        let (rt, inbound) = (Arc::clone(&rt), Arc::clone(&inbound));
        tokio::spawn(LogId::new().scope(serve_udp(rt, inbound, flow, session, reply)));
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_tproxy_udp(
    _bind_addr: SocketAddr,
    _cfg: Arc<InboundConfig>,
    _rt: Arc<InboundRuntime>,
    _bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    anyhow::bail!("TPROXY UDP is only supported on Linux")
}

#[cfg(target_os = "linux")]
pub(crate) struct SpoofedReply {
    peer: SocketAddr,
    mark: Option<u32>,
    iface: Option<String>,
    first: Option<ReplySock>,
    other: Option<ReplySock>,
}

#[cfg(target_os = "linux")]
impl SpoofedReply {
    pub(crate) async fn send(&mut self, data: &[u8], from: SocketAddr) -> std::io::Result<()> {
        if from.is_ipv6() != self.peer.is_ipv6() {
            return Ok(());
        }
        let slot = match &self.first {
            Some(s) if s.port != from.port() => &mut self.other,
            _ => &mut self.first,
        };
        if slot.as_ref().is_none_or(|s| s.port != from.port()) {
            *slot = None;
            let sock = ReplySock::bind(from, self.peer, self.mark, self.iface.as_deref());
            *slot = Some(sock.map_err(|e| {
                log::debug!(
                    "tproxy udp bind reply socket {from} for {} failed: {e:#}",
                    self.peer
                );
                std::io::Error::other(e)
            })?);
        }
        match slot {
            Some(s) => s.send(data, from.ip()).await,
            None => Ok(()),
        }
    }
}

#[cfg(target_os = "linux")]
struct ReplySock {
    sock: UdpSocket,
    port: u16,
    peer: SocketAddr,
}

impl ReplySock {
    fn bind(
        src: SocketAddr,
        peer: SocketAddr,
        mark: Option<u32>,
        iface: Option<&str>,
    ) -> Result<Self> {
        let ipv6 = src.is_ipv6();
        let bind_ip: std::net::IpAddr = if ipv6 {
            std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1).into()
        } else {
            std::net::Ipv4Addr::new(192, 0, 0, 8).into()
        };
        let sock = Socket::new(
            if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        if ipv6 {
            let _ = sock.set_only_v6(true);
        }
        if let Some(m) = mark
            && m != 0
        {
            sock.set_mark(m)?;
        }
        set_ip_transparent(&sock, ipv6)?;
        crate::manager::bind_device((&sock).into(), iface)?;
        sock.bind(&SocketAddr::new(bind_ip, src.port()).into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        Ok(Self {
            sock: UdpSocket::from_std(std_udp)?,
            port: src.port(),
            peer,
        })
    }

    async fn send(&self, data: &[u8], src: std::net::IpAddr) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                send_from(self.sock.as_raw_fd(), data, src, self.peer)
            })
            .await
            .map(|_| ())
    }
}

#[cfg(target_os = "linux")]
fn send_from(
    fd: std::os::unix::io::RawFd,
    data: &[u8],
    src: std::net::IpAddr,
    peer: SocketAddr,
) -> std::io::Result<usize> {
    let peer: socket2::SockAddr = peer.into();
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cbuf = AlignedCmsgBuf([0u8; 256]);
    let (level, kind, info): (libc::c_int, libc::c_int, Vec<u8>) = match src {
        std::net::IpAddr::V4(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in_pktinfo>()];
            info[4..8].copy_from_slice(&ip.octets());
            (libc::SOL_IP, libc::IP_PKTINFO, info)
        }
        std::net::IpAddr::V6(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in6_pktinfo>()];
            info[..16].copy_from_slice(&ip.octets());
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info)
        }
    };
    // SAFETY: msghdr points at live locals; the control buffer is aligned and large enough for one cmsg.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = peer.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = peer.len();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(info.len() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = kind;
        (*cmsg).cmsg_len = libc::CMSG_LEN(info.len() as u32) as _;
        std::ptr::copy_nonoverlapping(info.as_ptr(), libc::CMSG_DATA(cmsg), info.len());
        libc::sendmsg(fd, &msg, 0)
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(not(target_os = "linux"))]
fn send_from(
    _fd: std::os::unix::io::RawFd,
    _data: &[u8],
    _src: std::net::IpAddr,
    _peer: SocketAddr,
) -> std::io::Result<usize> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(target_os = "linux")]
#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 256]);

#[cfg(target_os = "linux")]
fn recv_tproxy_udp(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let peer = sockaddr_storage_to_std(&name, msg.msg_namelen)?;

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = read_unaligned(cmsg);
            let data = libc::CMSG_DATA(cmsg);
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin = read_unaligned(data.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                }
            } else if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin6 = read_unaligned(data.cast::<libc::sockaddr_in6>());
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message",
        )
    })?;
    Ok((rc as usize, peer, orig_dst))
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let fam = storage.ss_family as libc::c_int;
    if fam == libc::AF_INET && (len as usize) >= size_of::<libc::sockaddr_in>() {
        let sin = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>())
        };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else if fam == libc::AF_INET6 && (len as usize) >= size_of::<libc::sockaddr_in6>() {
        let sin6 = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {fam}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_ip_transparent(sock: &Socket, ipv6: bool) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_recv_orig_dst_addr(sock: &Socket, ipv6: bool) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_ip_transparent(_sock: &Socket, _ipv6: bool) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn replies_leave_from_the_original_destination_through_an_isolated_socket() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        for (client, orig, bound) in [
            ("127.0.0.1:0", "203.0.113.5:53", "192.0.0.8:53"),
            ("[::1]:0", "[2001:db8::5]:443", "[100::1]:443"),
        ] {
            let client = UdpSocket::bind(client).await.unwrap();
            let peer = client.local_addr().unwrap();
            let orig: SocketAddr = orig.parse().unwrap();
            let a = ReplySock::bind(orig, peer, None, None).unwrap();
            let b = ReplySock::bind(orig, peer, None, None).unwrap();
            for s in [&a, &b] {
                assert_eq!(s.sock.local_addr().unwrap(), bound.parse().unwrap());
                assert!(s.sock.peer_addr().is_err());
            }
            a.send(b"one", orig.ip()).await.unwrap();
            b.send(b"two", orig.ip()).await.unwrap();
            let mut buf = [0u8; 16];
            for want in [&b"one"[..], &b"two"[..]] {
                let (n, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!((&buf[..n], from), (want, orig));
            }
        }
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn each_reply_leaves_from_the_address_of_its_sender() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = SpoofedReply {
            peer: client.local_addr().unwrap(),
            mark: None,
            iface: None,
            first: None,
            other: None,
        };
        let mut buf = [0u8; 16];
        for from in [
            "203.0.113.5:53",
            "203.0.113.6:53",
            "203.0.113.6:54",
            "203.0.113.7:54",
            "203.0.113.5:53",
            "203.0.113.7:55",
        ] {
            let from: SocketAddr = from.parse().unwrap();
            reply
                .send(b"x", "[2001:db8::5]:53".parse().unwrap())
                .await
                .unwrap();
            reply.send(from.to_string().as_bytes(), from).await.unwrap();
            let (n, got) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!((&buf[..n], got), (from.to_string().as_bytes(), from));
        }
        assert_eq!(reply.first.unwrap().port, 53);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tproxy_sockets_bind_to_the_inbound_interface() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let orig: SocketAddr = "[2001:db8::5]:443".parse().unwrap();
        let peer = client.local_addr().unwrap();
        let lo = ReplySock::bind(orig, peer, None, Some("lo")).unwrap();
        assert_eq!(
            socket2::SockRef::from(&lo.sock)
                .device()
                .unwrap()
                .as_deref(),
            Some(&b"lo"[..])
        );
        assert!(ReplySock::bind(orig, peer, None, Some("ibbur-nope0")).is_err());
        let want = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        ibbur_outbound::direct::enlarge_udp_buffers(socket2::SockRef::from(&want));
        let listener = listen_tproxy_udp("[::1]:0".parse().unwrap(), None).unwrap();
        assert_eq!(
            socket2::SockRef::from(&listener)
                .recv_buffer_size()
                .unwrap(),
            want.recv_buffer_size().unwrap()
        );
        let ac =
            ibbur_proto::Config::from_json_str(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#)
                .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        for net in ["tcp", "udp"] {
            let cfg: InboundConfig = serde_json::from_str(&format!(
                r#"{{"type":"tproxy","tag":"t","listen":"::1","listen_port":0,"network":"{net}","bind_interface":"ibbur-nope0"}}"#
            ))
            .unwrap();
            let ready = crate::manager::Ready::idle();
            let res = tokio::time::timeout(
                Duration::from_secs(2),
                run_tproxy_inbound(cfg, Arc::clone(&rt), ready),
            )
            .await;
            assert!(matches!(res, Ok(Err(_))), "{net}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sockaddr_storage_to_std_decodes_network_byte_order() {
        use std::mem::{size_of, zeroed};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 53u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(192, 0, 2, 10)).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                sin,
            );
        }
        let sa = sockaddr_storage_to_std(&storage, size_of::<libc::sockaddr_in>() as _).unwrap();
        assert_eq!(
            sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );

        let mut storage6: libc::sockaddr_storage = unsafe { zeroed() };
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let sin6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: v6.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage6 as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                sin6,
            );
        }
        let sa6 = sockaddr_storage_to_std(&storage6, size_of::<libc::sockaddr_in6>() as _).unwrap();
        assert_eq!(sa6, SocketAddr::new(IpAddr::V6(v6), 443));
    }
}
