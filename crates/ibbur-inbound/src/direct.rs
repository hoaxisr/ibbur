use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

use ibbur_proto::config::InboundConfig;
use ibbur_proto::{LogId, TargetAddr};

use crate::manager::{listen_addr, listen_inbound, log_started};
use crate::relay::{InboundRuntime, normalize_sockaddr, relay_tcp, udp_nat_max};
use crate::udp::{Share, UdpFlow, UdpInbound, UdpReply, UdpSessions, serve_udp};

pub async fn run_direct_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let addr = listen_addr(&cfg)?;
    let tcp = match cfg.wants_network("tcp") {
        true => Some(listen_inbound(&cfg).await?),
        false => None,
    };
    let udp = match cfg.wants_network("udp") {
        true => {
            let s = listen_udp(addr, cfg.bind_interface.as_deref())
                .map_err(|e| ibbur_proto::listen_error("udp", addr, &e))?;
            log_started(&cfg, "udp", s.local_addr()?);
            Some(s)
        }
        false => None,
    };
    ready.done();
    let cfg = Arc::new(cfg);
    let tcp = async {
        if let Some(l) = tcp {
            serve_tcp(l, &cfg, &rt).await;
        }
    };
    let udp = async {
        if let Some(s) = udp {
            serve_datagrams(s, normalize_sockaddr(addr), &cfg, &rt).await;
        }
    };
    tokio::join!(tcp, udp);
    Ok(())
}

pub(crate) fn listen_udp(addr: SocketAddr, iface: Option<&str>) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    ibbur_outbound::direct::enlarge_udp_buffers(socket2::SockRef::from(&sock));
    crate::manager::bind_device((&sock).into(), iface)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

fn destination(cfg: &InboundConfig, own: SocketAddr) -> TargetAddr {
    let port = cfg.override_port.filter(|p| *p != 0).unwrap_or(own.port());
    match cfg.override_address.as_deref().filter(|a| !a.is_empty()) {
        Some(host) => TargetAddr::from_host_port(host, port),
        None => TargetAddr::Ip(SocketAddr::new(own.ip(), port)),
    }
}

async fn serve_tcp(listener: TcpListener, cfg: &Arc<InboundConfig>, rt: &Arc<InboundRuntime>) {
    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let Ok(own) = stream.local_addr() else {
            continue;
        };
        let target = destination(cfg, normalize_sockaddr(own));
        let (cfg, rt) = (Arc::clone(cfg), Arc::clone(rt));
        tokio::spawn(async move {
            let res = relay_tcp(rt, &cfg.tag, "direct", peer, stream, target, None, None).await;
            if let Err(e) = res {
                log::debug!("direct {peer} error: {e:#}");
            }
        });
    }
}

async fn serve_datagrams(
    sock: UdpSocket,
    own: SocketAddr,
    cfg: &Arc<InboundConfig>,
    rt: &Arc<InboundRuntime>,
) {
    let sock = Arc::new(sock);
    let inbound = Arc::new(UdpInbound {
        kind: cfg.inbound_type.clone(),
        tag: cfg.tag.clone(),
        timeout: cfg
            .udp_timeout
            .unwrap_or(std::time::Duration::from_secs(300)),
    });
    let mut table = UdpSessions::new(udp_nat_max(cfg));
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, raw) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::error!("inbound/direct[{}]: {e}", cfg.tag);
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                continue;
            }
        };
        let peer = normalize_sockaddr(raw);
        if table.push(peer, own, &buf[..n]) {
            continue;
        }
        let Some(session) = table.open(peer, own, Share::Peer, &buf[..n]) else {
            continue;
        };
        let reply = UdpReply::Listener(Arc::clone(&sock), raw);
        let flow = UdpFlow {
            peer,
            dst: own,
            target: destination(cfg, own),
            to_dns: false,
        };
        let (rt, inbound) = (Arc::clone(rt), Arc::clone(&inbound));
        tokio::spawn(LogId::new().scope(serve_udp(rt, inbound, flow, session, reply)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    fn cfg(port: u16, extra: &str) -> InboundConfig {
        serde_json::from_str(&format!(
            r#"{{"type":"direct","tag":"d","listen_port":{port}{extra}}}"#
        ))
        .unwrap()
    }

    fn free_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn the_udp_listener_has_enlarged_buffers() {
        let want = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
        ibbur_outbound::direct::enlarge_udp_buffers(socket2::SockRef::from(&want));
        let sock = listen_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let sock = socket2::SockRef::from(&sock);
        assert_eq!(
            sock.recv_buffer_size().unwrap(),
            want.recv_buffer_size().unwrap()
        );
    }

    async fn start(cfg: InboundConfig) -> tokio::task::JoinHandle<()> {
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"out"}],"route":{"final":"out"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let mut tasks = crate::start_inbounds(&[cfg], rt).await.unwrap();
        tasks.pop().unwrap()
    }

    #[test]
    fn the_destination_takes_each_override_on_its_own() {
        let own = "127.0.0.1:53".parse().unwrap();
        for (extra, want) in [
            ("", "127.0.0.1:53"),
            (
                r#","override_address":"","override_port":0"#,
                "127.0.0.1:53",
            ),
            (r#","override_address":"192.0.2.1""#, "192.0.2.1:53"),
            (r#","override_port":54"#, "127.0.0.1:54"),
            (
                r#","override_address":"[::1]","override_port":54"#,
                "[::1]:54",
            ),
            (
                r#","override_address":"a.test","override_port":54"#,
                "a.test:54",
            ),
        ] {
            assert_eq!(
                destination(&cfg(1, extra), own).to_string(),
                want,
                "{extra}"
            );
        }
    }

    #[tokio::test]
    async fn both_networks_reach_the_overridden_destination() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(to).await.unwrap();
        let port = free_port();
        let extra = format!(
            r#","override_address":"127.0.0.1","override_port":{}"#,
            to.port()
        );
        let task = start(cfg(port, &extra)).await;

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let (mut far, _) = timeout(Duration::from_secs(5), tcp.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 16];
        far.read_exact(&mut buf[..4]).await.unwrap();
        assert_eq!(&buf[..4], b"ping");
        far.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf[..4]).await.unwrap();
        assert_eq!(&buf[..4], b"pong");

        let listen: SocketAddr = ([127, 0, 0, 1], port).into();
        let clients = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (i, c) in clients.iter().enumerate() {
            let mut seen = Vec::new();
            for from in [&udp, &stranger] {
                c.send_to(&[i as u8], listen).await.unwrap();
                let got = timeout(Duration::from_secs(5), udp.recv_from(&mut buf)).await;
                let (n, src) = got.unwrap().unwrap();
                assert_eq!(buf[..n], [i as u8]);
                seen.push(src);
                from.send_to(&[i as u8, 7], src).await.unwrap();
                let got = timeout(Duration::from_secs(5), c.recv_from(&mut buf)).await;
                let (n, src) = got.unwrap().unwrap();
                assert_eq!((&buf[..n], src), (&[i as u8, 7][..], listen));
            }
            assert_eq!(seen[0], seen[1]);
        }
        task.abort();
    }

    #[tokio::test]
    async fn the_network_option_leaves_the_other_socket_free() {
        for (network, tcp, udp) in [
            (r#","network":"tcp""#, true, false),
            (r#","network":["udp"]"#, false, true),
            ("", true, true),
        ] {
            let port = free_port();
            let task = start(cfg(port, network)).await;
            let at = ("127.0.0.1", port);
            assert_eq!(TcpListener::bind(at).await.is_err(), tcp, "{network}");
            assert_eq!(UdpSocket::bind(at).await.is_err(), udp, "{network}");
            let other = ("127.0.0.2", port);
            assert!(TcpListener::bind(other).await.is_ok(), "{network}");
            assert!(UdpSocket::bind(other).await.is_ok(), "{network}");
            task.abort();
        }
    }
}
