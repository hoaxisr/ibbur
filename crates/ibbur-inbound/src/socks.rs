use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use ibbur_proto::config::{InboundConfig, InboundUser};
use ibbur_proto::{LogId, Network, TargetAddr};
use ibbur_router::RouteAction;

use crate::relay::{
    Answers, InboundRuntime, UdpPause, dial_target, log_decision, normalize_sockaddr, open_udp,
    parse_listen_addr, relay_socks_connect, resolve, route_udp, udp_dial_target, user_label,
};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_ASSOC_UPSTREAMS: usize = 64;

pub async fn run_socks_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg.listen_port.unwrap_or(0);
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = crate::manager::listen_tcp(bind_addr, cfg.bind_interface.as_deref())
        .await
        .with_context(|| format!("bind socks inbound {} on {}", cfg.tag, bind_addr))?;
    ready.done();
    log::info!("SOCKS5 inbound '{}' listening on {}", cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            if let Err(e) = handle_socks5_stream(stream, peer, &cfg_c, rt_c, false).await {
                log::debug!("socks5 {} error: {e:#}", peer);
            }
        });
    }
}

pub async fn handle_socks5_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    version_already_read: bool,
) -> Result<()> {
    // L4: Bound the entire SOCKS5 greeting/auth/request handshake by timeout.
    let (cmd, target, user) = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, async {
        if !version_already_read {
            let ver = stream.read_u8().await?;
            if ver != 0x05 {
                bail!("unsupported socks version {ver}");
            }
        }
        let nmethods = stream.read_u8().await? as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        let mut user = None;
        let need_auth = !cfg.users.is_empty();
        if need_auth {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support username/password auth");
            }
            stream.write_all(&[0x05, 0x02]).await?;
            user = Some(verify_socks5_auth(&mut stream, &cfg.users).await?);
        } else {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support no-auth");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid socks5 request version {}", hdr[0]);
        }
        let cmd = hdr[1];
        let target = TargetAddr::decode_socks5_async(&mut stream).await?;
        Ok::<(u8, TargetAddr, Option<String>), anyhow::Error>((cmd, target, user))
    })
    .await
    .context("socks5 handshake timeout")??;

    match cmd {
        0x01 => {
            relay_socks_connect(
                rt,
                &cfg.tag,
                &cfg.inbound_type,
                peer,
                stream,
                target,
                user.as_deref(),
            )
            .await
        }
        0x03 => {
            let log = LogId::new();
            log.scope(handle_socks5_udp_associate(
                stream, peer, cfg, rt, user, log,
            ))
            .await
        }
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported socks5 command {other:#x}");
        }
    }
}

async fn verify_socks5_auth(stream: &mut TcpStream, users: &[InboundUser]) -> Result<String> {
    let ver = stream.read_u8().await?;
    if ver != 0x01 {
        bail!("unsupported socks5 auth subnegotiation version {ver}");
    }
    let ulen = stream.read_u8().await? as usize;
    let mut ubuf = vec![0u8; ulen];
    stream.read_exact(&mut ubuf).await?;
    let plen = stream.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    stream.read_exact(&mut pbuf).await?;

    let ok = users.iter().any(|u| {
        let eu = u.username.as_bytes();
        let ep = u.password.as_bytes();
        ubuf.len() == eu.len()
            && pbuf.len() == ep.len()
            && bool::from(ubuf.as_slice().ct_eq(eu) & pbuf.as_slice().ct_eq(ep))
    });
    if ok {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(String::from_utf8_lossy(&ubuf).into_owned())
    } else {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        bail!("socks5 auth rejected");
    }
}

fn udp_relay_bind(local: SocketAddr) -> SocketAddr {
    let mut bind = normalize_sockaddr(local);
    bind.set_port(0);
    bind
}

async fn handle_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    user: Option<String>,
    log: LogId,
) -> Result<()> {
    let peer = normalize_sockaddr(peer);
    let label = format!("inbound/{}[{}]", cfg.inbound_type, cfg.tag);
    log::info!("{label}: inbound connection from {peer}");
    let mut announced = false;
    let udp_bind = udp_relay_bind(tcp_ctrl.local_addr()?);
    let udp_sock = Arc::new(UdpSocket::bind(udp_bind).await?);
    let bound = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match bound.ip() {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    tcp_ctrl.write_all(&reply).await?;

    let mut buf = vec![0u8; 65_535];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp: Option<SocketAddr> = None;

    struct UdpUpstreamEntry {
        tx: tokio::sync::mpsc::Sender<(Vec<u8>, TargetAddr)>,
        recv_task: tokio::task::JoinHandle<()>,
        last_used: Instant,
        last_ms: Arc<AtomicU64>,
        idle: Duration,
    }
    let born = Instant::now();
    let inbound_idle = cfg.udp_timeout.unwrap_or(Duration::from_secs(300));

    // M6: Couple upstream streams with their receiver tasks so errors and LRU eviction abort
    // tasks immediately without leaking memory or locking out new VLESS UDP destinations.
    let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
    let mut answers = Answers::default();

    'packets: loop {
        tokio::select! {
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_res = udp_sock.recv_from(&mut buf) => {
                let Ok((n, src)) = udp_res else {
                    break;
                };
                let src = normalize_sockaddr(src);
                // Reject packets from any IP other than the authenticated TCP peer IP.
                if src.ip() != peer.ip() {
                    continue;
                }
                if let Some(bound_client) = client_udp {
                    if src != bound_client {
                        continue;
                    }
                } else {
                    client_udp = Some(src);
                }

                if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                    continue;
                }
                let Ok((target, consumed)) = TargetAddr::decode_socks5_slice(&buf[3..n]) else {
                    continue;
                };
                let payload = &buf[3 + consumed..n];

                if !announced {
                    let u = user_label(user.as_deref());
                    log::info!("{label}: {u}inbound packet connection to {target}");
                }
                let decision = loop {
                    match route_udp(
                        &rt.router,
                        &cfg.tag,
                        user.as_deref(),
                        peer.ip(),
                        &target,
                        &[payload],
                        false,
                        &answers,
                    ) {
                        Ok(d) => break d,
                        Err(UdpPause::Wait(_)) => continue 'packets,
                        Err(UdpPause::Resolve(req)) => {
                            let ips = resolve(&rt, &req, peer.ip(), Network::Udp).await;
                            answers.add(&req, ips);
                        }
                    }
                };
                answers.forget_failures();
                if !announced {
                    announced = true;
                    log_decision(&decision);
                }
                if decision.action == RouteAction::Reject {
                    continue;
                }
                if decision.action == RouteAction::HijackDns {
                    if let Some(dns) = rt.dns.clone() {
                        let query = payload.to_vec();
                        let reply_target = target.clone();
                        let sock_tx = Arc::clone(&udp_sock);
                        tokio::spawn(log.scope(async move {
                            if let Some(reply) = dns.handle_udp_query(&query, Some(peer.ip())).await {
                                let mut frame = Vec::with_capacity(32 + reply.len());
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_target.encode_socks5(&mut frame).is_ok() {
                                    frame.extend_from_slice(&reply);
                                    let _ = sock_tx.send_to(&frame, src).await;
                                }
                            }
                        }));
                    }
                    continue;
                }
                let mapped = decision.resolved_domain.is_some() || !decision.addresses.is_empty();
                let reply_as = mapped.then(|| target.clone());
                let named_target = dial_target(&decision, target);
                let dial_target = udp_dial_target(&decision, &named_target);
                let Some(ob) = rt.outbounds.get(&decision.outbound) else {
                    continue;
                };

                let now_ms = born.elapsed().as_millis() as u64;
                let idle = decision.udp_timeout.unwrap_or(inbound_idle);
                upstreams.retain(|_, v| {
                    let quiet = now_ms.saturating_sub(v.last_ms.load(Ordering::Relaxed));
                    let alive = !v.recv_task.is_finished() && u128::from(quiet) < v.idle.as_millis();
                    if !alive {
                        v.recv_task.abort();
                    }
                    alive
                });

                // Resolve leaf outbound (through Selector/URLTest) to check whether UDP
                // multiplexes targets (false for VLESS; DirectPacketStream is dual-stack).
                // When the selected leaf is TCP-only (UDP routed to a dynamic backup), key per
                // target so health-check failover is never pinned to a stale shared backup entry.
                let leaf_tag = rt
                    .outbounds
                    .real_tag(&decision.outbound)
                    .unwrap_or_else(|| decision.outbound.clone());
                let leaf_supports_udp = rt
                    .outbounds
                    .get(&leaf_tag)
                    .is_some_and(|leaf| leaf.supports_udp());
                let can_mux =
                    leaf_supports_udp && ob.udp_multiplexes_targets() && reply_as.is_none();
                let cache_key = if !can_mux {
                    format!("{}|{}|{}", decision.outbound, leaf_tag, named_target.to_host_port())
                } else {
                    format!("{}|{}", decision.outbound, leaf_tag)
                };

                if let Some(existing) = upstreams.get_mut(&cache_key) {
                    existing.last_used = Instant::now();
                    existing.last_ms.store(now_ms, Ordering::Relaxed);
                    existing.idle = idle;
                } else {
                    if upstreams.len() >= MAX_UDP_ASSOC_UPSTREAMS
                        && let Some(oldest_key) = upstreams
                            .iter()
                            .min_by_key(|(_, v)| v.last_used)
                            .map(|(k, _)| k.clone())
                        && let Some(evicted) = upstreams.remove(&oldest_key)
                    {
                        evicted.recv_task.abort();
                    }
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Vec<u8>, TargetAddr)>(64);
                    let opening = open_udp(
                        &rt,
                        &cfg.inbound_type,
                        &cfg.tag,
                        peer,
                        named_target,
                        &decision,
                    );
                    let sock_tx = Arc::clone(&udp_sock);
                    let c_addr = src;
                    let last_ms = Arc::new(AtomicU64::new(now_ms));
                    let down_ms = Arc::clone(&last_ms);
                    let recv_task = tokio::spawn(log.scope(async move {
                        let Some(stream) = opening.await else {
                            return;
                        };
                        if can_mux && !ob.udp_multiplexes_targets() {
                            return;
                        }
                        let up = async {
                            while let Some((p, t)) = rx.recv().await {
                                if stream.send_to(&p, &t).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async {
                            let mut rbuf = vec![0u8; 65_535];
                            let mut frame = Vec::with_capacity(65_535);
                            while let Ok((rn, from_addr)) = stream.recv_from(&mut rbuf).await {
                                frame.clear();
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_as.as_ref().unwrap_or(&from_addr).encode_socks5(&mut frame).is_ok() {
                                    down_ms.store(born.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    frame.extend_from_slice(&rbuf[..rn]);
                                    let _ = sock_tx.send_to(&frame, c_addr).await;
                                }
                            }
                        };
                        tokio::select! {
                            _ = up => {}
                            _ = down => {}
                            _ = stream.closed() => {}
                        }
                    }));
                    upstreams.insert(
                        cache_key.clone(),
                        UdpUpstreamEntry {
                            tx,
                            recv_task,
                            last_used: Instant::now(),
                            last_ms,
                            idle,
                        },
                    );
                }

                if let Some(entry) = upstreams.get(&cache_key) {
                    let _ = entry.tx.try_send((payload.to_vec(), dial_target));
                }
            }
        }
    }

    for (_, entry) in upstreams {
        entry.recv_task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_relay_binds_where_the_control_connection_landed() {
        let ll: SocketAddr = "[fe80::1%7]:1080".parse().unwrap();
        let SocketAddr::V6(b) = udp_relay_bind(ll) else {
            panic!()
        };
        assert_eq!(
            (*b.ip(), b.port(), b.scope_id()),
            ("fe80::1".parse().unwrap(), 0, 7)
        );
        assert_eq!(
            udp_relay_bind("[::ffff:10.0.0.1]:1080".parse().unwrap()),
            "10.0.0.1:0".parse::<SocketAddr>().unwrap()
        );
    }

    async fn associate(udp_timeout: &str) -> (TcpStream, UdpSocket, SocketAddr) {
        associate_with(udp_timeout, None).await
    }

    async fn associate_with(
        udp_timeout: &str,
        fakeip: Option<Arc<ibbur_router::FakeIpPool>>,
    ) -> (TcpStream, UdpSocket, SocketAddr) {
        associate_cfg(
            udp_timeout,
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            fakeip,
        )
        .await
    }

    async fn associate_cfg(
        udp_timeout: &str,
        config: &str,
        fakeip: Option<Arc<ibbur_router::FakeIpPool>>,
    ) -> (TcpStream, UdpSocket, SocketAddr) {
        let (ctrl, client, relay, _) = associate_tagged("s", udp_timeout, config, fakeip).await;
        (ctrl, client, relay)
    }

    async fn associate_tagged(
        tag: &str,
        udp_timeout: &str,
        config: &str,
        fakeip: Option<Arc<ibbur_router::FakeIpPool>>,
    ) -> (
        TcpStream,
        UdpSocket,
        SocketAddr,
        Arc<ibbur_proto::StatsRegistry>,
    ) {
        let cfg: InboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"socks","tag":"{tag}","listen_port":1,"udp_timeout":{udp_timeout}}}"#
        ))
        .unwrap();
        let ac = ibbur_proto::Config::from_json_str(config).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, fakeip).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: ac
                .dns
                .as_ref()
                .map(|d| Arc::new(ibbur_router::DnsServer::from_config(d, None, None).unwrap())),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let stats = Arc::clone(&rt.stats);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        ctrl.read_exact(&mut b).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        ctrl.read_exact(&mut r).await.unwrap();
        let relay = SocketAddr::from(([r[4], r[5], r[6], r[7]], u16::from_be_bytes([r[8], r[9]])));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        (ctrl, client, relay, stats)
    }

    async fn send(client: &UdpSocket, relay: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut f = vec![0, 0, 0];
        TargetAddr::Ip(to).encode_socks5(&mut f).unwrap();
        f.extend_from_slice(data);
        client.send_to(&f, relay).await.unwrap();
    }

    async fn sender(echo: &UdpSocket) -> SocketAddr {
        let mut b = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), echo.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap()
            .1
    }

    #[tokio::test]
    async fn an_association_is_listed_counted_logged_and_closed() {
        crate::relay::tests::captured_logs();
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"udp-leaf"},{"type":"selector","tag":"udp-sel","outbounds":["udp-leaf"]}],"route":{"final":"udp-sel"}}"#;
        let (ctrl, client, relay, stats) = associate_tagged("assoc-log", "300", cfg, None).await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        send(&client, relay, to, b"one").await;
        let first = sender(&echo).await;
        send(&client, relay, to, b"three").await;
        assert_eq!(sender(&echo).await, first);
        echo.send_to(b"answer", first).await.unwrap();
        let mut b = [0u8; 64];
        client.recv_from(&mut b).await.unwrap();

        let mut listed = stats.snapshot().connections;
        assert_eq!(listed.len(), 1);
        let c = serde_json::to_value(listed.remove(0)).unwrap();
        assert_eq!((&c["upload"], &c["download"]), (&8.into(), &6.into()));
        assert_eq!(c["metadata"]["network"], "udp");
        assert_eq!(c["metadata"]["type"], "socks/assoc-log");
        assert_eq!(c["metadata"]["destinationPort"], to.port().to_string());
        assert_eq!(c["chains"], serde_json::json!(["udp-leaf", "udp-sel"]));
        assert_eq!(c["rule"], "final");
        assert_eq!(stats.totals(), (8, 6));

        stats.close_all();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !stats.snapshot().connections.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        send(&client, relay, to, b"again").await;
        assert_ne!(sender(&echo).await, first);

        let me = ctrl.local_addr().unwrap();
        let lines: Vec<_> = crate::relay::tests::logged(log::Level::Info, "")
            .iter()
            .filter(|m| m.contains("[assoc-log]") || m.contains("[udp-leaf]"))
            .map(|m| crate::relay::tests::split_prefix(m).unwrap())
            .map(|(id, m)| (id, m.to_string()))
            .collect();
        assert!(lines.iter().all(|(id, _)| *id == lines[0].0), "{lines:?}");
        assert_eq!(
            lines.into_iter().map(|(_, m)| m).collect::<Vec<_>>(),
            [
                format!("inbound/socks[assoc-log]: inbound connection from {me}"),
                format!("inbound/socks[assoc-log]: inbound packet connection to {to}"),
                "outbound/direct[udp-leaf]: outbound packet connection".to_string(),
                "outbound/direct[udp-leaf]: outbound packet connection".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn a_rejected_connect_still_logs_its_inbound_lines() {
        crate::relay::tests::captured_logs();
        let cfg: InboundConfig =
            serde_json::from_str(r#"{"type":"socks","tag":"rej-log","listen_port":1}"#).unwrap();
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"action":"reject"}]}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 7, 0, 82])
            .await
            .unwrap();
        let mut r = [0u8; 12];
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r[3], 1);
        let lines: Vec<String> = crate::relay::tests::logged(log::Level::Info, "[rej-log]")
            .iter()
            .filter_map(|m| crate::relay::tests::split_prefix(m).map(|(_, r)| r.to_string()))
            .collect();
        assert_eq!(
            lines,
            vec![
                format!(
                    "inbound/socks[rej-log]: inbound connection from {}",
                    c.local_addr().unwrap()
                ),
                "inbound/socks[rej-log]: inbound connection to 192.0.2.7:82".to_string(),
            ]
        );
    }

    struct Replied {
        code: u8,
        bind: SocketAddr,
        inbound: SocketAddr,
        client: TcpStream,
    }

    fn bound_but_deaf() -> tokio::net::TcpSocket {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        s
    }

    async fn connect_reply(rules: &str, to: SocketAddr) -> Replied {
        let cfg: InboundConfig =
            serde_json::from_str(r#"{"type":"socks","tag":"s","listen_port":1}"#).unwrap();
        let deaf = bound_but_deaf();
        let gone = deaf.local_addr().unwrap().port();
        let ac = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[
                {{"type":"direct","tag":"direct"}},{{"type":"block","tag":"block"}},
                {{"type":"http","tag":"gone","server":"127.0.0.1","server_port":{gone}}}],
                "route":{{"rules":[{rules}]}}}}"#
        ))
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: Some(Arc::new(
                ibbur_router::DnsServer::from_config(&Default::default(), None, None).unwrap(),
            )),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut client = TcpStream::connect(inbound).await.unwrap();
        let mut hello = vec![5, 1, 0, 5, 1, 0];
        TargetAddr::Ip(to).encode_socks5(&mut hello).unwrap();
        client.write_all(&hello).await.unwrap();
        let mut r = [0u8; 12];
        client.read_exact(&mut r).await.unwrap();
        assert_eq!((&r[..3], &r[4..6]), (&[5, 0, 5][..], &[0, 1][..]));
        Replied {
            code: r[3],
            bind: SocketAddr::from(([r[6], r[7], r[8], r[9]], u16::from_be_bytes([r[10], r[11]]))),
            inbound,
            client,
        }
    }

    async fn ping_pong(client: &mut TcpStream, origin: tokio::net::TcpListener) -> SocketAddr {
        client.write_all(b"ping").await.unwrap();
        let (mut s, from) = origin.accept().await.unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.unwrap();
        s.write_all(&b).await.unwrap();
        client.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        from
    }

    async fn udp_reached_as(user: &str) -> bool {
        let cfg: InboundConfig = serde_json::from_str(
            r#"{"type":"socks","tag":"su","listen_port":1,"users":[{"username":"u1","password":"p"},{"username":"u2","password":"p"}]}"#,
        )
        .unwrap();
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"auth_user":["u1"],"outbound":"direct"},{"action":"reject"}]}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_socks5_stream(s, peer, &cfg, rt, false).await;
        });
        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        let mut hello = vec![5, 1, 2, 1, user.len() as u8];
        hello.extend_from_slice(user.as_bytes());
        hello.extend_from_slice(&[1, b'p', 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        ctrl.write_all(&hello).await.unwrap();
        let mut r = [0u8; 14];
        ctrl.read_exact(&mut r).await.unwrap();
        let relay = SocketAddr::from((
            [r[8], r[9], r[10], r[11]],
            u16::from_be_bytes([r[12], r[13]]),
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        send(&client, relay, echo.local_addr().unwrap(), b"x").await;
        let mut b = [0u8; 8];
        let reached = tokio::time::timeout(Duration::from_millis(500), echo.recv_from(&mut b))
            .await
            .is_ok();
        drop(ctrl);
        reached
    }

    #[tokio::test]
    async fn udp_associate_routes_by_the_authenticated_user() {
        assert!(udp_reached_as("u1").await);
        assert!(!udp_reached_as("u2").await);
    }

    #[tokio::test]
    async fn connect_says_why_it_failed() {
        let deaf = bound_but_deaf();
        let refused = deaf.local_addr().unwrap();
        let unreachable = "255.255.255.255:80".parse().unwrap();
        for (rules, to, code) in [
            (r#"{"action":"reject"}"#, refused, 1),
            (r#"{"outbound":"block"}"#, refused, 2),
            (r#"{"outbound":"direct"}"#, unreachable, 3),
            (r#"{"outbound":"direct"}"#, refused, 5),
            (r#"{"outbound":"gone"}"#, unreachable, 5),
        ] {
            let mut r = connect_reply(rules, to).await;
            assert_eq!((r.code, r.bind), (code, ([0; 4], 0).into()), "{rules} {to}");
            assert_eq!(r.client.read(&mut [0u8; 1]).await.unwrap(), 0);
        }
    }

    #[test]
    fn a_dial_error_keeps_its_socks_code_under_context() {
        for (errno, code) in [
            (libc::EPERM, 2),
            (libc::ENETUNREACH, 3),
            (libc::EHOSTUNREACH, 4),
            (libc::ECONNREFUSED, 5),
            (libc::ETIMEDOUT, 1),
            (libc::EACCES, 1),
        ] {
            let e = anyhow::Error::from(std::io::Error::from_raw_os_error(errno));
            assert_eq!(crate::relay::socks_code(&e.context("dial")), code);
        }
    }

    #[tokio::test]
    async fn connect_is_answered_with_the_upstream_socket_address() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = origin.local_addr().unwrap();
        let mut r = connect_reply(r#"{"outbound":"direct"}"#, to).await;
        assert_eq!(r.code, 0);
        assert_eq!(ping_pong(&mut r.client, origin).await, r.bind);
    }

    #[tokio::test]
    async fn connect_to_a_hijacked_resolver_is_answered_at_once() {
        let r = connect_reply(
            r#"{"action":"hijack-dns"}"#,
            "192.0.2.1:53".parse().unwrap(),
        )
        .await;
        assert_eq!((r.code, r.bind), (0, r.inbound));
    }

    #[tokio::test]
    async fn connect_is_answered_before_a_sniff_reads_the_client() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = origin.local_addr().unwrap();
        let sniff = r#"{"action":"sniff","timeout":"100ms"}"#;
        let r = connect_reply(&format!(r#"{sniff},{{"action":"reject"}}"#), to).await;
        assert_eq!((r.code, r.bind), (0, r.inbound));
        let mut r = connect_reply(&format!(r#"{sniff},{{"outbound":"direct"}}"#), to).await;
        assert_eq!((r.code, r.bind), (0, r.inbound));
        ping_pong(&mut r.client, origin).await;
    }

    #[tokio::test]
    async fn fakeip_udp_replies_come_back_from_the_fake_address() {
        let pool = Arc::new(
            ibbur_router::FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let fake = SocketAddr::new(IpAddr::V4(pool.allocate_v4("localhost")), port);
        let real = SocketAddr::new(IpAddr::V4(pool.allocate_v4("127.0.0.1")), port);
        let (_ctrl, client, relay) = associate_with("300", Some(pool)).await;
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        for to in [fake, real] {
            send(&client, relay, to, b"ping").await;
            let mut b = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut b))
                .await
                .unwrap()
                .unwrap();
            let mut want = vec![0, 0, 0];
            TargetAddr::Ip(to).encode_socks5(&mut want).unwrap();
            want.extend_from_slice(b"ping");
            assert_eq!(&b[..n], &want[..], "{to}");
        }
    }

    #[tokio::test]
    async fn a_resolved_udp_target_answers_under_its_own_name() {
        let cfg = r#"{"dns":{"servers":[{"type":"local","tag":"l"}],
            "rules":[{"domain":["r.test"],"action":"predefined","answer":["r.test. IN A 127.0.0.1"]},{"domain":["twin.test"],"action":"predefined","answer":["twin.test. IN A 127.0.0.1"]},{"action":"reject"}]},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"resolve"},{"ip_cidr":["127.0.0.1/32"],"domain":["localhost"],"outbound":"direct"},{"action":"reject"}]}}"#;
        let (_ctrl, client, relay, stats) = associate_tagged("s", "300", cfg, None).await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        for (name, reached) in [("localhost", false), ("twin.test", true), ("r.test", true)] {
            let mut frame = vec![0, 0, 0];
            let to = TargetAddr::Domain(name.into(), port);
            to.encode_socks5(&mut frame).unwrap();
            client
                .send_to(&[&frame[..], b"ping"].concat(), relay)
                .await
                .unwrap();
            let mut b = [0u8; 64];
            let got =
                tokio::time::timeout(Duration::from_millis(500), echo.recv_from(&mut b)).await;
            assert_eq!(got.is_ok(), reached, "{name}");
            let Ok(Ok((_, from))) = got else { continue };
            echo.send_to(b"pong", from).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut b));
            let n = n.await.unwrap().unwrap();
            assert_eq!(&b[..n], &[&frame[..], b"pong"].concat()[..]);
        }
        let mut listed = stats.snapshot().connections;
        assert_eq!(listed.len(), 2);
        listed.retain(|c| c.metadata.host == "r.test");
        let c = serde_json::to_value(listed.remove(0)).unwrap();
        assert_eq!(c["metadata"]["destinationIP"], "");
    }

    #[tokio::test]
    async fn a_name_that_failed_once_is_looked_up_again() {
        let dns = crate::relay::tests::dns_upstream(0, 1).await;
        let cfg = format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"u","server":"127.0.0.1","server_port":{dns}}}],"strategy":"ipv4_only"}},
            "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":[{{"action":"resolve"}}]}}}}"#
        );
        let (_ctrl, client, relay, _) = associate_tagged("s", "300", &cfg, None).await;
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        for want in [false, true] {
            let mut frame = vec![0, 0, 0];
            let to = TargetAddr::Domain("late.test".into(), port);
            to.encode_socks5(&mut frame).unwrap();
            client.send_to(&frame, relay).await.unwrap();
            let mut b = [0u8; 64];
            let got =
                tokio::time::timeout(Duration::from_millis(500), echo.recv_from(&mut b)).await;
            assert_eq!(got.is_ok(), want);
        }
    }

    #[tokio::test]
    async fn a_stuck_udp_dial_does_not_hold_up_other_destinations() {
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = dead.accept().await {
                held.push(s);
            }
        });
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], from).await;
            }
        });
        let config = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"socks","tag":"stuck","server":"127.0.0.1","server_port":{dead_port}}}],"route":{{"rules":[{{"ip_cidr":["192.0.2.1/32"],"outbound":"stuck"}}],"final":"direct"}}}}"#
        );
        let (ctrl, client, relay) = associate_cfg("300", &config, None).await;
        send(&client, relay, "192.0.2.1:9".parse().unwrap(), b"lost").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        send(&client, relay, to, b"ping").await;
        let mut b = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut b))
            .await
            .expect("echo held up by the stuck dial")
            .unwrap();
        assert_eq!(&b[n - 4..n], b"ping");
        drop(ctrl);
    }

    #[tokio::test]
    async fn one_direct_upstream_serves_every_destination() {
        let (_ctrl, client, relay) = associate("300").await;
        for i in 0..3u8 {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let to = echo.local_addr().unwrap();
            send(&client, relay, to, &[i]).await;
            let mut b = [0u8; 8];
            let (n, from) = tokio::time::timeout(Duration::from_secs(5), echo.recv_from(&mut b))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&b[..n], &[i]);
            echo.send_to(&[i, i], from).await.unwrap();
            let mut r = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut r))
                .await
                .unwrap()
                .unwrap();
            let mut want = vec![0, 0, 0];
            TargetAddr::Ip(to).encode_socks5(&mut want).unwrap();
            want.extend_from_slice(&[i, i]);
            assert_eq!(&r[..n], &want[..]);
        }
    }

    #[tokio::test]
    async fn an_upstream_idle_past_udp_timeout_is_dialed_again() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        let (_ctrl, client, relay) = associate("1").await;
        send(&client, relay, to, b"one").await;
        let first = sender(&echo).await;
        send(&client, relay, to, b"two").await;
        assert_eq!(sender(&echo).await, first);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        send(&client, relay, to, b"three").await;
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn replies_alone_keep_a_socks_upstream_alive() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        let (_ctrl, client, relay) = associate(r#""1s""#).await;
        send(&client, relay, to, b"one").await;
        let first = sender(&echo).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            echo.send_to(b"tick", first).await.unwrap();
        }
        send(&client, relay, to, b"two").await;
        assert_eq!(sender(&echo).await, first);
    }
}
