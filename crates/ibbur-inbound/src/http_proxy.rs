use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use ibbur_proto::config::InboundConfig;

use crate::relay::{InboundRuntime, normalize_sockaddr, parse_listen_addr};
use crate::socks::handle_socks5_stream;

pub async fn run_http_or_mixed_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    mixed: bool,
    ready: crate::manager::Ready,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg.listen_port.unwrap_or(0);
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = crate::manager::listen_tcp(bind_addr, cfg.bind_interface.as_deref())
        .await
        .with_context(|| format!("bind inbound '{}' on {}", cfg.tag, bind_addr))?;
    ready.done();
    serve_http_or_mixed_listener(listener, cfg, rt, mixed).await
}

pub async fn serve_http_or_mixed_listener(
    listener: TcpListener,
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    mixed: bool,
) -> Result<()> {
    let bind_addr = listener.local_addr()?;
    let kind = if mixed { "Mixed (SOCKS5+HTTP)" } else { "HTTP" };
    log::info!("{} inbound '{}' listening on {}", kind, cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let res = if mixed {
                handle_mixed_stream(stream, peer, &cfg_c, rt_c).await
            } else {
                handle_http_stream(stream, peer, &cfg_c, rt_c, None).await
            };
            if let Err(e) = res {
                log::debug!("http/mixed {} error: {e:#}", peer);
            }
        });
    }
}

async fn handle_mixed_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5_stream(stream, peer, cfg, rt, true).await
    } else {
        handle_http_stream(stream, peer, cfg, rt, Some(first[0])).await
    }
}

async fn handle_http_stream(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    first_byte: Option<u8>,
) -> Result<()> {
    crate::http1::serve(stream, first_byte.into_iter().collect(), peer, cfg, rt).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ibbur_proto::TargetAddr;
    use tokio::io::AsyncWriteExt;

    async fn mixed_inbound_log_lines(
        tag: &'static str,
        request: impl Fn(SocketAddr) -> Vec<u8>,
    ) -> Vec<String> {
        crate::relay::tests::captured_logs();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let cfg: InboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"mixed","tag":"{tag}","listen_port":1}}"#
        ))
        .unwrap();
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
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
            let _ = handle_mixed_stream(s, peer, &cfg, rt).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&request(to)).await.unwrap();
        let _accepted = tokio::time::timeout(std::time::Duration::from_secs(5), target.accept())
            .await
            .unwrap()
            .unwrap();
        crate::relay::tests::logged(log::Level::Info, &format!("[{tag}]"))
            .iter()
            .filter_map(|m| crate::relay::tests::split_prefix(m).map(|(_, r)| r.to_string()))
            .collect()
    }

    #[tokio::test]
    async fn a_mixed_inbound_names_itself_mixed_for_socks_and_http() {
        let socks = mixed_inbound_log_lines("mx-socks", |to| {
            let mut r = vec![5, 1, 0, 5, 1, 0];
            TargetAddr::Ip(to).encode_socks5(&mut r).unwrap();
            r
        })
        .await;
        assert!(
            socks[0].starts_with("inbound/mixed[mx-socks]: inbound connection from "),
            "{socks:?}"
        );
        let http = mixed_inbound_log_lines("mx-http", |to| {
            format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").into_bytes()
        })
        .await;
        assert!(
            http[0].starts_with("inbound/mixed[mx-http]: inbound connection from "),
            "{http:?}"
        );
        let plain = mixed_inbound_log_lines("mx-plain", |to| {
            format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n\r\n").into_bytes()
        })
        .await;
        assert!(
            plain[0].starts_with("inbound/mixed[mx-plain]: inbound connection from "),
            "{plain:?}"
        );
    }

    async fn reached_as(tag: &'static str, user: &str, http: bool) -> (bool, Vec<String>) {
        crate::relay::tests::captured_logs();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = target.local_addr().unwrap();
        let cfg: InboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"mixed","tag":"{tag}","listen_port":1,"users":[{{"username":"u1","password":"p"}},{{"username":"u2","password":"p"}},{{"username":"u3","password":"p"}}]}}"#
        ))
        .unwrap();
        let ac = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":[{{"inbound":"{tag}","auth_user":["u1","u3"],"outbound":"direct"}},{{"action":"reject"}}]}}}}"#
        ))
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
            let _ = handle_mixed_stream(s, peer, &cfg, rt).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        if http {
            let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:p"));
            c.write_all(
                format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Basic {cred}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        } else {
            let mut r = vec![5, 1, 2, 1, user.len() as u8];
            r.extend_from_slice(user.as_bytes());
            r.extend_from_slice(&[1, b'p', 5, 1, 0]);
            TargetAddr::Ip(to).encode_socks5(&mut r).unwrap();
            c.write_all(&r).await.unwrap();
        }
        let reached = tokio::time::timeout(std::time::Duration::from_millis(500), target.accept())
            .await
            .is_ok();
        let lines = crate::relay::tests::logged(log::Level::Info, &format!("[{tag}]"))
            .iter()
            .filter_map(|m| crate::relay::tests::split_prefix(m).map(|(_, r)| r.to_string()))
            .filter(|l| l.contains("inbound connection to"))
            .collect();
        (reached, lines)
    }

    #[tokio::test]
    async fn auth_user_rules_route_by_the_authenticated_user() {
        for (tag, http) in [("au-socks", false), ("au-http", true)] {
            let (reached, lines) = reached_as(tag, "u1", http).await;
            assert!(reached, "{tag}");
            assert!(
                lines.iter().any(|l| l.starts_with(&format!(
                    "inbound/mixed[{tag}]: [u1] inbound connection to 127.0.0.1:"
                ))),
                "{lines:?}"
            );
            assert!(reached_as(tag, "u3", http).await.0, "{tag}");
            assert!(!reached_as(tag, "u2", http).await.0, "{tag}");
        }
    }

    enum Step {
        Read,
        Send(&'static [u8]),
        Sleep(u64),
        Head,
        Close,
    }

    async fn origin_conn(
        mut c: TcpStream,
        script: Arc<Vec<Step>>,
        seen: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ) {
        use tokio::io::AsyncReadExt;
        for step in script.iter() {
            match step {
                Step::Read => {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    while let Ok(Ok(n @ 1..)) = tokio::time::timeout(
                        std::time::Duration::from_millis(150),
                        c.read(&mut buf),
                    )
                    .await
                    {
                        got.extend_from_slice(&buf[..n]);
                    }
                    seen.lock().unwrap().push(got);
                }
                Step::Send(b) => {
                    let _ = c.write_all(b).await;
                }
                Step::Head => {
                    let mut got = Vec::new();
                    let mut b = [0u8; 1];
                    while !got.ends_with(b"\r\n\r\n") {
                        match c.read(&mut b).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => got.push(b[0]),
                        }
                    }
                    seen.lock().unwrap().push(got);
                }
                Step::Sleep(ms) => tokio::time::sleep(std::time::Duration::from_millis(*ms)).await,
                Step::Close => return,
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    async fn forward(
        users: bool,
        script: Vec<Step>,
        client: &[u8],
    ) -> (String, bool, Vec<String>, usize) {
        forward_for(1200, None, users, script, client).await
    }

    async fn forward_for(
        window_ms: u64,
        rcvbuf: Option<u32>,
        users: bool,
        script: Vec<Step>,
        client: &[u8],
    ) -> (String, bool, Vec<String>, usize) {
        use tokio::io::AsyncReadExt;
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        if let Some(n) = rcvbuf {
            sock.set_recv_buffer_size(n).unwrap();
            socket2::SockRef::from(&sock).set_mss(1000).unwrap();
        }
        sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let origin = sock.listen(64).unwrap();
        let port = origin.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let script = Arc::new(script);
        {
            let (seen, conns) = (Arc::clone(&seen), Arc::clone(&conns));
            tokio::spawn(async move {
                while let Ok((c, _)) = origin.accept().await {
                    conns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::spawn(origin_conn(c, Arc::clone(&script), Arc::clone(&seen)));
                }
            });
        }
        let users = if users {
            r#","users":[{"username":"u","password":"p"}]"#
        } else {
            ""
        };
        let cfg: InboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"mixed","tag":"fw","listen_port":1{users}}}"#
        ))
        .unwrap();
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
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
            let _ = handle_mixed_stream(s, peer, &cfg, rt).await;
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let req = String::from_utf8_lossy(client).replace("PORT", &port.to_string());
        let (req, fin) = match req.strip_suffix("<FIN>") {
            Some(r) => (r.to_string(), true),
            None => (req, false),
        };
        for (i, part) in req.split("<PAUSE>").enumerate() {
            if i > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
            let _ = c.write_all(part.as_bytes()).await;
        }
        if fin {
            let _ = c.shutdown().await;
        }
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(window_ms);
        let mut closed = false;
        while let Ok(r) = tokio::time::timeout_at(deadline, c.read(&mut buf)).await {
            match r {
                Ok(0) | Err(_) => {
                    closed = true;
                    break;
                }
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        let mask = |b: &[u8]| String::from_utf8_lossy(b).replace(&port.to_string(), "PORT");
        let up = seen.lock().unwrap().iter().map(|u| mask(u)).collect();
        (
            mask(&got),
            closed,
            up,
            conns.load(std::sync::atomic::Ordering::SeqCst),
        )
    }

    const R200: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: 1\r\nConnection: X-A\r\nKeep-Alive: timeout=9\r\n\r\nok";
    const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const BAD: &str = "HTTP/1.1 400 Bad Request\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Request\n";

    #[tokio::test]
    async fn forwarded_requests_are_rewritten_like_go_request_write() {
        let (client, closed, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(R200)],
            b"GET http://127.0.0.1:PORT/x?y=1 HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nUser-Agent: w\r\nAccept: */*\r\nProxy-Connection: keep-alive\r\nConnection: X-Drop\r\nX-Drop: 1\r\nTE: trailers\r\nx-z:  1 \r\nPragma: no-cache\r\n\r\n",
        )
        .await;
        assert_eq!(client, OK);
        assert!(!closed);
        assert_eq!(
            up,
            [
                "GET /x?y=1 HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nUser-Agent: w\r\nAccept: */*\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nX-Z: 1\r\n\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn keep_alive_reuses_one_upstream_and_http10_gets_go_headers() {
        let (client, closed, up, conns) = forward(
            false,
            vec![Step::Read, Step::Send(R200), Step::Read, Step::Send(R200)],
            b"GET http://127.0.0.1:PORT/1 HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\n\r\nGET http://127.0.0.1:PORT/2 HTTP/1.0\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            format!(
                "{OK}HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nProxy-Connection: keep-alive\r\n\r\nok"
            )
        );
        assert!(!closed);
        assert_eq!(conns, 1);
        assert_eq!(
            up,
            [
                "GET /1 HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\n\r\n",
                "GET /2 HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\n\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn bodies_are_reframed_like_go() {
        let (client, closed, _, _) = forward(
            false,
            vec![
                Step::Read,
                Step::Send(b"HTTP/1.1 200 OK\r\nServer: s\r\n\r\nbody-until-eof"),
                Step::Close,
            ],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: s\r\n\r\ne\r\nbody-until-eof\r\n0\r\n\r\n"
        );
        assert!(!closed);
        let (client, closed, _, _) = forward(
            false,
            vec![
                Step::Read,
                Step::Send(b"HTTP/1.1 200 OK\r\nServer: s\r\n\r\nbody-until-eof"),
                Step::Close,
            ],
            b"GET http://127.0.0.1:PORT/ HTTP/1.0\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.0 200 OK\r\nConnection: close\r\nServer: s\r\n\r\nbody-until-eof"
        );
        assert!(closed);
        let (_, _, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(R200)],
            b"POST http://127.0.0.1:PORT/p HTTP/1.1\r\nTrailer: x-t\r\nTransfer-Encoding: chunked\r\n\r\n2;e=1\r\nab\r\n0\r\nX-T: 1\r\nX-U: 2\r\n\r\n",
        )
        .await;
        assert_eq!(
            up,
            [
                "POST /p HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\nab\r\n0\r\nX-T: 1\r\nX-U: 2\r\n\r\n"
            ]
        );
        let (_, _, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(R200)],
            b"POST http://127.0.0.1:PORT/p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\nX-T: 1\r\n\r\n",
        )
        .await;
        assert_eq!(
            up,
            [
                "POST /p HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn rejects_use_the_go_response_format() {
        let (client, closed, _, _) = forward(
            false,
            vec![Step::Read, Step::Close],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Gateway\n"
        );
        assert!(!closed);
        let (client, closed, _, _) = forward(
            false,
            vec![Step::Read, Step::Close],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\nProxy-Connection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Gateway\n"
        );
        assert!(closed);
        let (client, closed, up, _) = forward(
            false,
            vec![],
            b"GET /x HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\n\r\nGET https://a/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(client, format!("{BAD}{BAD}"));
        assert!(!closed);
        assert!(up.is_empty());
        for bad in [
            "GET http://127.0.0.1:PORT/ HTTP/1.x\r\n\r\n",
            "GET http://127.0.0.1:PORT/\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: \x01\r\n\r\n",
        ] {
            let (client, closed, _, _) = forward(false, vec![], bad.as_bytes()).await;
            assert_eq!(
                client,
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Request\n",
                "{bad:?}"
            );
            assert!(closed, "{bad:?}");
        }
        let (client, closed, _, _) = forward(true, vec![], b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nContent-Length: 2\r\n\r\nabHEAD http://a/ HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").await;
        assert_eq!(
            client,
            "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 30\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Authenticate: Basic realm=\"sing-box\", charset=\"UTF-8\"\r\n\r\nProxy Authentication Required\nHTTP/1.0 407 Proxy Authentication Required\r\nContent-Length: 30\r\nConnection: keep-alive\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Authenticate: Basic realm=\"sing-box\", charset=\"UTF-8\"\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        assert!(!closed);
    }

    #[tokio::test]
    async fn connect_and_upgrade_hand_the_stream_over() {
        let (client, _, up, _) = forward(
            true,
            vec![Step::Read, Step::Send(b"pong")],
            b"CONNECT 127.0.0.1:PORT HTTP/1.0\r\nProxy-Authorization: basic dTpw\r\n\r\nping\r\n\r\n",
        )
        .await;
        assert_eq!(client, "HTTP/1.0 200 Connection established\r\n\r\npong");
        assert_eq!(up, ["ping\r\n\r\n"]);
        let (client, closed, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nWS"), Step::Close],
            b"GET http://127.0.0.1:PORT/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nWS"
        );
        assert!(closed);
        assert_eq!(
            up,
            [
                "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            ]
        );
    }

    #[tokio::test]
    async fn a_closed_upstream_is_not_reused_and_framing_errors_keep_decoded_bytes() {
        let (client, _, up, conns) = forward(
            false,
            vec![Step::Read, Step::Send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), Step::Close],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\n\r\n<PAUSE>GET http://127.0.0.1:PORT/2 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(client, format!("{OK}{OK}"));
        assert_eq!(conns, 2);
        assert_eq!(up.len(), 2);
        let (client, closed, _, _) = forward(
            false,
            vec![
                Step::Read,
                Step::Send(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\nzz\r\n",
                ),
            ],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n"
        );
        assert!(closed);
        let (client, _, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(R200)],
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 4\r\nabcd\r\n0\r\n\r\n",
        )
        .await;
        assert!(
            client.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{client}"
        );
        assert!(!up.iter().any(|u| u.contains("abcd")), "{up:?}");
    }

    #[tokio::test]
    async fn an_oversized_upstream_head_is_a_bad_gateway() {
        static BIG: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
            let mut v = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
            v.resize(v.len() + (2 << 20), b'b');
            v
        });
        let (client, _, _, _) = forward(
            false,
            vec![Step::Read, Step::Send(BIG.as_slice())],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 12\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBad Gateway\n"
        );
    }

    #[tokio::test]
    async fn short_peeks_long_lines_chunk_overhead_and_chunked_upgrades_match_go() {
        let (client, closed, _, _) = forward(false, vec![], b"G<FIN>").await;
        assert_eq!(client, "");
        assert!(closed);
        let mut long = b"GET http://127.0.0.1:PORT/".to_vec();
        long.resize(long.len() + (2 << 20), b'a');
        let (client, closed, _, _) = forward(false, vec![], &long).await;
        assert_eq!(
            client,
            "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 32\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nRequest Header Fields Too Large\n"
        );
        assert!(closed);
        let mut req =
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..8 {
            req.extend_from_slice(b"1;");
            req.resize(req.len() + 4000, b'x');
            req.extend_from_slice(b"\r\na\r\n");
        }
        req.extend_from_slice(b"0\r\n\r\n");
        let (client, closed, _, _) = forward(false, vec![Step::Read, Step::Send(R200)], &req).await;
        assert!(
            client.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{client}"
        );
        assert!(closed);
        let (client, _, _, _) = forward(
            false,
            vec![
                Step::Read,
                Step::Send(b"HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nWS"),
            ],
            b"GET http://127.0.0.1:PORT/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n0\r\n\r\nWS"
        );
    }

    #[tokio::test]
    async fn upstream_is_an_unbuffered_pipe_closed_before_the_request_write_finishes() {
        let mut line = b"GET http://127.0.0.1:PORT/".to_vec();
        line.resize(4096 + "PORT".len() - 5, b'a');
        line.extend_from_slice(b"<FIN>");
        let (client, closed, _, _) = forward(false, vec![], &line).await;
        assert_eq!(client.len(), 0, "{client}");
        assert!(closed);
        let (client, closed, _, _) = forward(
            false,
            vec![],
            b"POST http://127.0.0.1:1/ HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody<PAUSE>GET http://127.0.0.1:1/ HTTP/1.1\r\n\r\n",
        )
        .await;
        assert!(
            client.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{client}"
        );
        assert!(closed);
        let (client, closed, up, _) = forward(
            false,
            vec![Step::Read, Step::Send(b"garbage\r\n\r\n"), Step::Read],
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n<PAUSE>0\r\n\r\n",
        )
        .await;
        assert!(
            client.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{client}"
        );
        assert!(closed);
        assert!(!up.concat().contains("0\r\n\r\n"), "{up:?}");
        let (client, closed, _, _) = forward(
            false,
            vec![
                Step::Read,
                Step::Send(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789"),
                Step::Sleep(800),
                Step::Send(b"abcdefghij"),
            ],
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nContent-Length: 10\r\n\r\n01234<PAUSE><FIN>",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789"
        );
        assert!(closed);
        let mut post =
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nContent-Length: 10000\r\n\r\n".to_vec();
        post.resize(post.len() + 5000, b'x');
        let (_, _, up, _) = forward(false, vec![Step::Read], &post).await;
        let mut want =
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\nContent-Length: 10000\r\n\r\n".to_string();
        want.push_str(&"x".repeat(4096));
        assert_eq!(up, vec![want]);
    }

    #[tokio::test]
    async fn a_chunked_request_body_timeout_is_final() {
        let late = format!(
            "POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n{}0\r\n\r\nGET http://127.0.0.1:PORT/2 HTTP/1.1\r\n\r\n",
            "<PAUSE>".repeat(18)
        );
        let (client, closed, up, conns) = forward_for(
            9000,
            None,
            false,
            vec![Step::Read, Step::Send(R200), Step::Read, Step::Send(R200)],
            late.as_bytes(),
        )
        .await;
        assert_eq!(client, OK);
        assert!(closed);
        assert_eq!(conns, 1);
        assert!(!up.concat().contains("GET"), "{up:?}");
    }

    #[tokio::test]
    async fn an_upstream_that_stops_reading_does_not_poison_a_chunked_body() {
        let mut req =
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..25 {
            req.extend_from_slice(b"2710\r\n");
            req.resize(req.len() + 10000, b'b');
            req.extend_from_slice(b"\r\n");
        }
        req.extend_from_slice(b"0\r\n\r\n<PAUSE>GET http://127.0.0.1:PORT/2 HTTP/1.1\r\n\r\n");
        let (client, closed, _, conns) = forward_for(
            7000,
            Some(4096),
            false,
            vec![Step::Head, Step::Send(R200), Step::Sleep(10000)],
            &req,
        )
        .await;
        assert_eq!(client, format!("{OK}{OK}"));
        assert!(!closed);
        assert_eq!(conns, 2);
    }

    #[tokio::test]
    async fn a_failed_request_write_cuts_an_until_eof_response_short() {
        let (client, closed, _, _) = forward(
            false,
            vec![
                Step::Head,
                Step::Send(b"HTTP/1.1 200 OK\r\nX: 1\r\n\r\npart1-"),
                Step::Sleep(900),
                Step::Send(b"part2"),
            ],
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n<PAUSE>zz\r\n",
        )
        .await;
        assert_eq!(
            client,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: 1\r\n\r\n6\r\npart1-\r\n"
        );
        assert!(closed);
    }

    #[tokio::test]
    async fn chunk_overhead_follows_go_int64_accounting() {
        let mut req =
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..4 {
            req.extend_from_slice(b"1;");
            req.resize(req.len() + 4000, b'e');
            req.extend_from_slice(b"\r\nx\r\n");
        }
        req.extend_from_slice(b"0;");
        req.resize(req.len() + 460, b'e');
        req.extend_from_slice(b"\r\n\r\n");
        let (client, closed, _, _) = forward(false, vec![Step::Read, Step::Send(R200)], &req).await;
        assert_eq!(client, OK);
        assert!(!closed);
        let (client, closed, _, _) = forward(
            false,
            vec![Step::Read, Step::Send(R200)],
            b"POST http://127.0.0.1:PORT/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5000000000000000\r\nhello",
        )
        .await;
        assert!(
            client.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{client}"
        );
        assert!(closed);
    }
}
