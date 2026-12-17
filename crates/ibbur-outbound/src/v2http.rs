use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use h2::SendStream;
use ibbur_proto::ProxyStream;
use ibbur_proto::config::TransportConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::sip003::Codec;
use crate::xhttp::{H2ReadState, poll_h2_write};

pub type H2Pool = Arc<tokio::sync::Mutex<Option<h2::client::SendRequest<Bytes>>>>;

#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub hosts: Vec<String>,
    pub host_header: Option<String>,
    pub path: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub server_host: String,
    pub h2: bool,
    pub pool: H2Pool,
}

fn canonical_key(k: &str) -> String {
    let mut up = true;
    k.chars()
        .map(|c| {
            let out = if up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            up = c == '-';
            out
        })
        .collect()
}

fn unexpected_status(code: u16, text: &str) -> io::Error {
    io::Error::other(format!("v2ray-http: unexpected status: {code} {text}"))
}

impl HttpConfig {
    pub fn from_config(tr: &TransportConfig, h2: bool, server_host: &str) -> Result<Self> {
        let (host_header, headers) = crate::transport::extract_headers(&tr.headers)?;
        Ok(Self {
            hosts: tr
                .host
                .0
                .iter()
                .filter(|h| !h.is_empty())
                .cloned()
                .collect(),
            host_header,
            path: crate::transport::normalize_http_path(tr.path.as_deref().unwrap_or(""))?,
            method: tr
                .method
                .clone()
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "PUT".into()),
            headers,
            server_host: crate::transport::format_uri_host(server_host),
            h2,
            pool: Default::default(),
        })
    }

    fn pick_host(&self) -> Option<&str> {
        match self.hosts.len() {
            0 => None,
            1 => Some(&self.hosts[0]),
            n => {
                let mut r = [0u8; 4];
                let _ = ibbur_crypto::random_bytes(&mut r);
                Some(&self.hosts[u32::from_le_bytes(r) as usize % n])
            }
        }
    }

    pub(crate) fn h1_head(&self) -> Vec<u8> {
        let host = self
            .host_header
            .as_deref()
            .or_else(|| self.pick_host())
            .unwrap_or(&self.server_host);
        let mut grouped: Vec<(String, Vec<&str>)> = vec![("Host".into(), vec![host])];
        for (k, v) in &self.headers {
            let k = canonical_key(k);
            match grouped.iter_mut().find(|(n, _)| *n == k) {
                Some((_, vs)) => vs.push(v),
                None => grouped.push((k, vec![v])),
            }
        }
        let mut head = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        for (k, vs) in grouped {
            head.push_str(&format!("{k}: {}\r\n", vs.join(", ")));
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    pub(crate) async fn h2_open(
        &self,
        send: h2::client::SendRequest<Bytes>,
    ) -> Result<ProxyStream> {
        let mut ready = send.ready().await.context("v2ray-http: h2 not ready")?;
        let authority = self.pick_host().unwrap_or("www.example.com");
        let mut req = http::Request::builder()
            .method(self.method.as_str())
            .uri(format!("https://{authority}{}", self.path));
        let has = |n: &str| self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
        for (k, v) in &self.headers {
            req = req.header(k.to_ascii_lowercase(), v);
        }
        if !has("user-agent") {
            req = req.header("user-agent", "Go-http-client/2.0");
        }
        if !has("accept-encoding") {
            req = req.header("accept-encoding", "gzip");
        }
        let (resp, send) = ready.send_request(req.body(())?, false)?;
        let read = H2ReadState::with_status_check(resp, |s| {
            (s != http::StatusCode::OK)
                .then(|| unexpected_status(s.as_u16(), s.canonical_reason().unwrap_or("")))
        });
        Ok(Box::new(H2Body { send, read }))
    }
}

struct H2Body {
    send: SendStream<Bytes>,
    read: H2ReadState,
}

impl AsyncRead for H2Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().read.poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Body {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        poll_h2_write(&mut self.get_mut().send, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

pub(crate) async fn pooled<F, Fut>(pool: &H2Pool, dial: F) -> Result<h2::client::SendRequest<Bytes>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<ProxyStream>>,
{
    let mut slot = pool.lock().await;
    if let Some(s) = slot.as_ref() {
        let mut probe = s.clone();
        let alive = std::future::poll_fn(|cx| {
            Poll::Ready(!matches!(probe.poll_ready(cx), Poll::Ready(Err(_))))
        })
        .await;
        if alive {
            return Ok(s.clone());
        }
    }
    let io = dial().await?;
    let (send, conn) = h2::client::handshake(io)
        .await
        .context("v2ray-http: h2 handshake")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    *slot = Some(send.clone());
    Ok(send)
}

pub(crate) struct H1Codec {
    head: Option<Vec<u8>>,
    got: bool,
}

impl H1Codec {
    pub(crate) fn new(head: Vec<u8>) -> Self {
        Self {
            head: Some(head),
            got: false,
        }
    }
}

impl Codec for H1Codec {
    fn encode(&mut self, src: &[u8], out: &mut Vec<u8>) -> usize {
        if let Some(head) = self.head.take() {
            out.extend_from_slice(&head);
        }
        out.extend_from_slice(src);
        src.len()
    }

    fn decode(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> io::Result<bool> {
        if !self.got {
            let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                if raw.len() > 64 * 1024 {
                    return Err(io::Error::other("read response: header too long"));
                }
                return Ok(false);
            };
            let head = String::from_utf8_lossy(&raw[..i]).into_owned();
            let line = head.split("\r\n").next().unwrap_or("");
            let status = line
                .strip_prefix("HTTP/")
                .and_then(|l| l.split_once(' '))
                .map(|(_, st)| st.trim_start())
                .filter(|st| st.len() >= 3 && st.as_bytes()[..3].iter().all(u8::is_ascii_digit))
                .ok_or_else(|| io::Error::other("read response: malformed HTTP response"))?;
            if !status.starts_with("200") || status.as_bytes().get(3).is_some_and(|b| *b != b' ') {
                return Err(io::Error::other(format!(
                    "v2ray-http: unexpected status: {status}"
                )));
            }
            raw.drain(..i + 4);
            self.got = true;
        }
        plain.append(raw);
        Ok(false)
    }
}

#[cfg(fuzzing)]
pub(crate) async fn fuzz_stream(data: &[u8]) {
    use crate::sip003::Codec;
    let mut c = H1Codec::new(Vec::new());
    let mut plain = Vec::new();
    for chunk in data.chunks(173) {
        let mut raw = chunk.to_vec();
        if c.decode(&mut raw, &mut plain).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip003::Framed;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cfg(tr: serde_json::Value, h2: bool, server: &str) -> HttpConfig {
        let tr: TransportConfig = serde_json::from_value(tr).unwrap();
        HttpConfig::from_config(&tr, h2, server).unwrap()
    }

    async fn within<F: std::future::Future<Output = ()>>(f: F) {
        tokio::time::timeout(std::time::Duration::from_secs(5), f)
            .await
            .expect("timed out");
    }

    #[tokio::test]
    async fn http2_connections_are_pooled_and_redialed_when_dead() {
        within(async {
            let pool = H2Pool::default();
            let dials = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let servers = Arc::new(std::sync::Mutex::new(Vec::new()));
            let dial = || {
                let (dials, servers) = (Arc::clone(&dials), Arc::clone(&servers));
                async move {
                    dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (a, b) = tokio::io::duplex(1 << 16);
                    let task = tokio::spawn(async move {
                        let mut srv = h2::server::handshake(b).await.unwrap();
                        while let Some(Ok(_)) = srv.accept().await {}
                    });
                    servers.lock().unwrap().push(task);
                    Ok(Box::new(a) as ProxyStream)
                }
            };
            pooled(&pool, dial).await.unwrap();
            pooled(&pool, dial).await.unwrap();
            assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
            for t in servers.lock().unwrap().drain(..) {
                t.abort();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            pooled(&pool, dial).await.unwrap();
            assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 2);
        })
        .await;
    }

    #[test]
    fn options_default_like_the_reference() {
        let c = cfg(serde_json::json!({"type": "http"}), false, "1.2.3.4");
        assert_eq!((c.method.as_str(), c.path.as_str()), ("PUT", "/"));
        assert!(c.hosts.is_empty() && !c.h2);
        let c = cfg(
            serde_json::json!({"type": "http", "path": "p/q", "method": "GET", "host": ["a", "b"]}),
            true,
            "1.2.3.4",
        );
        assert_eq!((c.method.as_str(), c.path.as_str()), ("GET", "/p/q"));
        assert_eq!(c.hosts, ["a", "b"]);
        assert!(c.h2);
    }

    #[tokio::test]
    async fn http1_writes_the_request_before_the_first_payload_and_strips_the_response() {
        within(async {
            for (server, tr, host) in [
                ("1.2.3.4", serde_json::json!({"type": "http", "path": "/p", "headers": {"x-a": ["1", "2"]}}), "1.2.3.4"),
                ("2001:db8::1", serde_json::json!({"type": "http", "method": "GET"}), "[2001:db8::1]"),
                ("srv.test", serde_json::json!({"type": "http", "host": ["h.test"]}), "h.test"),
                ("srv.test", serde_json::json!({"type": "http", "host": ["h.test"], "headers": {"Host": "x.test"}}), "x.test"),
            ] {
                let c = cfg(tr, false, server);
                let (a, mut s) = tokio::io::duplex(1 << 16);
                let mut cl = Framed::new(Box::new(a), H1Codec::new(c.h1_head()));
                cl.write_all(b"abc").await.unwrap();
                cl.write_all(b"def").await.unwrap();
                let mut got = vec![0u8; 4096];
                let mut n = 0;
                while !got[..n].ends_with(b"abcdef") {
                    n += s.read(&mut got[n..]).await.unwrap();
                }
                let text = String::from_utf8(got[..n].to_vec()).unwrap();
                let (head, body) = text.split_once("\r\n\r\n").unwrap();
                assert_eq!(body, "abcdef");
                let mut lines: Vec<&str> = head.split("\r\n").collect();
                let first = lines.remove(0);
                lines.sort();
                let want_first = format!("{} {} HTTP/1.1", c.method, c.path);
                assert_eq!(first, want_first);
                let mut want = vec![format!("Host: {host}")];
                if c.path == "/p" {
                    want.push("X-A: 1, 2".to_string());
                }
                want.sort();
                assert_eq!(lines, want, "{head}");

                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nxyz").await.unwrap();
                s.write_all(b"uvw").await.unwrap();
                let mut r = [0u8; 6];
                cl.read_exact(&mut r).await.unwrap();
                assert_eq!(&r, b"xyzuvw");
            }

            for (resp, err) in [
                (&b"HTTP/1.1 404 Not Found\r\n\r\n"[..], "404 Not Found"),
                (&b"HTTP/1.1 201 Created\r\n\r\n"[..], "201 Created"),
            ] {
                let c = cfg(serde_json::json!({"type": "http"}), false, "1.2.3.4");
                let (a, mut s) = tokio::io::duplex(1 << 16);
                let mut cl = Framed::new(Box::new(a), H1Codec::new(c.h1_head()));
                cl.write_all(b"x").await.unwrap();
                s.write_all(resp).await.unwrap();
                let e = cl.read(&mut [0u8; 4]).await.unwrap_err();
                assert_eq!(e.to_string(), format!("v2ray-http: unexpected status: {err}"));
            }
        })
        .await;
    }

    type Incoming = (
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    );

    async fn h2_pair() -> (
        h2::client::SendRequest<Bytes>,
        tokio::sync::mpsc::UnboundedReceiver<Incoming>,
    ) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut srv = h2::server::handshake(b).await.unwrap();
            while let Some(Ok(r)) = srv.accept().await {
                let _ = tx.send(r);
            }
        });
        let (send, conn) = h2::client::handshake(a).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        (send, rx)
    }

    #[tokio::test]
    async fn http2_streams_a_put_body_both_ways_under_the_reference_headers() {
        within(async {
            for (tr, authority) in [
                (serde_json::json!({"type": "http", "path": "/p"}), "www.example.com"),
                (serde_json::json!({"type": "http", "path": "/p", "host": ["h.test"], "headers": {"x-a": "1"}}), "h.test"),
            ] {
                let c = cfg(tr, true, "1.2.3.4");
                let (send, mut srv) = h2_pair().await;
                let server = tokio::spawn(async move {
                    let (req, mut respond) = srv.recv().await.unwrap();
                    let (parts, mut body) = req.into_parts();
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut tx = respond.send_response(resp, false).unwrap();
                    let first = body.data().await.unwrap().unwrap();
                    let _ = body.flow_control().release_capacity(first.len());
                    tx.send_data(Bytes::from_static(b"pong"), false).unwrap();
                    (parts, first, tx)
                });
                let mut s = c.h2_open(send).await.unwrap();
                s.write_all(b"ping").await.unwrap();
                let mut r = [0u8; 4];
                s.read_exact(&mut r).await.unwrap();
                assert_eq!(&r, b"pong");
                let (parts, first, _tx) = server.await.unwrap();
                assert_eq!(&first[..], b"ping");
                assert_eq!(parts.method, http::Method::PUT);
                assert_eq!(parts.uri.to_string(), format!("https://{authority}/p"));
                assert_eq!(parts.headers["user-agent"], "Go-http-client/2.0");
                assert_eq!(parts.headers["accept-encoding"], "gzip");
                assert!(parts.headers.get("content-length").is_none());
                if authority == "h.test" {
                    assert_eq!(parts.headers["x-a"], "1");
                }
            }

            for (code, err) in [(403, "403 Forbidden"), (204, "204 No Content")] {
                let c = cfg(serde_json::json!({"type": "http"}), true, "1.2.3.4");
                let (send, mut srv) = h2_pair().await;
                tokio::spawn(async move {
                    let (_req, mut respond) = srv.recv().await.unwrap();
                    let resp = http::Response::builder().status(code).body(()).unwrap();
                    let _ = respond.send_response(resp, true);
                });
                let mut s = c.h2_open(send).await.unwrap();
                let e = s.read(&mut [0u8; 4]).await.unwrap_err();
                assert_eq!(e.to_string(), format!("v2ray-http: unexpected status: {err}"));
            }
        })
        .await;
    }
}
