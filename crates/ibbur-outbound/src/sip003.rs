use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine;
use ibbur_proto::config::{TlsConfig, TransportConfig};
use ibbur_proto::{ProxyStream, TargetAddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::direct::{DialOptions, dial_tcp_stream};
use crate::transport::{StreamSecurity, StreamTransport};

pub(crate) fn parse_opts(s: &str) -> Result<Vec<(String, String)>> {
    fn unescaped(s: &[u8], term: &[u8]) -> Result<(usize, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < s.len() && !term.contains(&s[i]) {
            if s[i] == b'\\' {
                i += 1;
                if i >= s.len() {
                    bail!(
                        "nothing following final escape in {:?}",
                        String::from_utf8_lossy(s)
                    );
                }
            }
            out.push(s[i]);
            i += 1;
        }
        Ok((i, String::from_utf8_lossy(&out).into_owned()))
    }
    let b = s.as_bytes();
    let mut opts = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let begin = i;
        let (off, key) = unescaped(&b[i..], b"=;")?;
        if key.is_empty() {
            bail!("empty key in {:?}", &s[begin..i]);
        }
        i += off;
        if i >= b.len() || b[i] != b'=' {
            opts.push((key, "1".to_string()));
            i += 1;
            continue;
        }
        i += 1;
        let (off, value) = unescaped(&b[i..], b";")?;
        i += off + 1;
        opts.push((key, value));
    }
    Ok(opts)
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum Plugin {
    Obfs {
        tls: bool,
        host: String,
    },
    V2ray {
        transport: StreamTransport,
        security: StreamSecurity,
        mux: bool,
    },
}

impl Plugin {
    pub(crate) fn new(name: &str, opts: &str, server: &str, port: u16) -> Result<Self> {
        let opts = parse_opts(opts).context("parse plugin_opts")?;
        let get = |k: &str| opts.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        match name {
            "obfs-local" => {
                let tls = match get("obfs").unwrap_or("http") {
                    "http" => false,
                    "tls" => true,
                    m => bail!("unknown obfs mode {m}"),
                };
                Ok(Plugin::Obfs {
                    tls,
                    host: get("obfs-host").unwrap_or_default().to_string(),
                })
            }
            "v2ray-plugin" => {
                let host = get("host");
                let mut tls = serde_json::json!({"enabled": get("tls").is_some()});
                if let Some(h) = host {
                    tls["server_name"] = h.into();
                }
                if let Some(c) = get("cert") {
                    tls["certificate_path"] = c.into();
                }
                if let Some(c) = get("certRaw") {
                    tls["certificate"] =
                        format!("-----BEGIN CERTIFICATE-----\n{c}\n-----END CERTIFICATE-----")
                            .into();
                }
                let tls: TlsConfig = serde_json::from_value(tls)?;
                let tls = tls.enabled.then_some(tls);
                let mux = match get("mode").unwrap_or("websocket") {
                    "websocket" => match get("mux") {
                        Some(m) => m.parse::<i64>().context("parse mux value")? > 0,
                        None => true,
                    },
                    "quic" if tls.is_none() => bail!("TLS required"),
                    "quic" => bail!("v2ray-plugin: quic mode is not supported"),
                    m => bail!("v2ray-plugin: unknown mode: {m}"),
                };
                let tr: TransportConfig = serde_json::from_value(serde_json::json!({
                    "type": "ws",
                    "path": get("path").unwrap_or("/"),
                    "headers": {"Host": host.unwrap_or("cloudfront.com")},
                }))?;
                let transport =
                    StreamTransport::from_config(Some(&tr), tls.as_ref(), server, port)?;
                let security = StreamSecurity::from_config(tls.as_ref(), server, &transport)?;
                Ok(Plugin::V2ray {
                    transport,
                    security,
                    mux,
                })
            }
            _ => Err(anyhow!("plugin not found: {name}")),
        }
    }

    pub(crate) async fn dial(
        &self,
        server: &TargetAddr,
        opts: &DialOptions,
        label: &str,
    ) -> Result<ProxyStream> {
        Ok(match self {
            Plugin::Obfs { tls: false, host } => {
                let tcp = dial_tcp_stream(server, opts).await?;
                Box::new(Framed::new(tcp, HttpObfs::new(host.clone(), server.port())))
            }
            Plugin::Obfs { tls: true, host } => {
                let tcp = dial_tcp_stream(server, opts).await?;
                Box::new(Framed::new(tcp, TlsObfs::new(host.clone())))
            }
            Plugin::V2ray {
                transport,
                security,
                mux,
            } => {
                let (s, _) = transport.dial(server, security, opts, label, None).await?;
                if *mux {
                    Box::new(Framed::new(s, MuxCool::default()))
                } else {
                    s
                }
            }
        })
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = ibbur_crypto::random_bytes(&mut b);
    b
}

pub(crate) trait Codec: Send + Unpin + 'static {
    fn encode(&mut self, src: &[u8], out: &mut Vec<u8>) -> usize;
    fn decode(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> io::Result<bool>;
}

pub(crate) struct Framed<C> {
    inner: ProxyStream,
    codec: C,
    out: Vec<u8>,
    out_pos: usize,
    raw: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
}

impl<C: Codec> Framed<C> {
    pub(crate) fn new(inner: ProxyStream, codec: C) -> Self {
        Self {
            inner,
            codec,
            out: Vec::new(),
            out_pos: 0,
            raw: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            eof: false,
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<C: Codec> AsyncRead for Framed<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = buf.remaining().min(this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if !this.raw.is_empty() {
                this.eof = this.codec.decode(&mut this.raw, &mut this.plain)?;
                if !this.plain.is_empty() || this.eof {
                    continue;
                }
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                this.eof = true;
                continue;
            }
            this.raw.extend_from_slice(rb.filled());
            this.eof = this.codec.decode(&mut this.raw, &mut this.plain)?;
        }
    }
}

impl<C: Codec> AsyncWrite for Framed<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = this.codec.encode(buf, &mut this.out);
        if let Poll::Ready(Err(e)) = this.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct HttpObfs {
    host: String,
    port: u16,
    sent: bool,
    got: bool,
}

impl HttpObfs {
    pub(crate) fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            sent: false,
            got: false,
        }
    }
}

impl Codec for HttpObfs {
    fn encode(&mut self, src: &[u8], out: &mut Vec<u8>) -> usize {
        if !self.sent {
            self.sent = true;
            let host = match self.port {
                80 => self.host.clone(),
                p => format!("{}:{p}", self.host),
            };
            let [a, b] = random::<2>();
            let key = base64::engine::general_purpose::URL_SAFE.encode(random::<16>());
            out.extend_from_slice(
                format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.{}.{}\r\nContent-Length: {}\r\nConnection: Upgrade\r\nSec-Websocket-Key: {key}\r\nUpgrade: websocket\r\n\r\n",
                    a % 54,
                    b % 2,
                    src.len()
                )
                .as_bytes(),
            );
        }
        out.extend_from_slice(src);
        src.len()
    }

    fn decode(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> io::Result<bool> {
        if !self.got {
            let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                if raw.len() > 64 * 1024 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(false);
            };
            raw.drain(..i + 4);
            self.got = true;
        }
        plain.append(raw);
        Ok(false)
    }
}

const TLS_CHUNK: usize = 1 << 14;

pub(crate) struct TlsObfs {
    host: String,
    sent: bool,
    skip: usize,
    remain: usize,
}

impl TlsObfs {
    pub(crate) fn new(host: String) -> Self {
        Self {
            host,
            sent: false,
            skip: 105,
            remain: 0,
        }
    }

    fn client_hello(&self, data: &[u8], out: &mut Vec<u8>) {
        let (d, h) = (data.len() as u16, self.host.len() as u16);
        out.extend_from_slice(&[22, 3, 1]);
        out.extend_from_slice(&(212 + d + h).to_be_bytes());
        out.extend_from_slice(&[1, 0]);
        out.extend_from_slice(&(208 + d + h).to_be_bytes());
        out.extend_from_slice(&[3, 3]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_secs() as u32);
        out.extend_from_slice(&now.to_be_bytes());
        out.extend_from_slice(&random::<28>());
        out.push(32);
        out.extend_from_slice(&random::<32>());
        out.extend_from_slice(&[
            0x00, 0x38, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa,
            0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23,
            0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13,
            0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f,
            0x00, 0xff, 0x01, 0x00,
        ]);
        out.extend_from_slice(&(79 + d + h).to_be_bytes());
        out.extend_from_slice(&[0x00, 0x23]);
        out.extend_from_slice(&d.to_be_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&(h + 5).to_be_bytes());
        out.extend_from_slice(&(h + 3).to_be_bytes());
        out.push(0);
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(self.host.as_bytes());
        out.extend_from_slice(&[
            0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
            0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e,
            0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01,
            0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02,
            0x02, 0x03, 0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
        ]);
    }
}

impl Codec for TlsObfs {
    fn encode(&mut self, src: &[u8], out: &mut Vec<u8>) -> usize {
        let chunk = &src[..src.len().min(TLS_CHUNK)];
        if !self.sent {
            self.sent = true;
            self.client_hello(chunk, out);
        } else {
            out.extend_from_slice(&[0x17, 3, 3]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        chunk.len()
    }

    fn decode(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> io::Result<bool> {
        let mut at = 0;
        loop {
            if self.remain > 0 {
                let n = self.remain.min(raw.len() - at);
                plain.extend_from_slice(&raw[at..at + n]);
                at += n;
                self.remain -= n;
                if self.remain > 0 {
                    break;
                }
                self.skip = 3;
            }
            if raw.len() - at < self.skip + 2 {
                break;
            }
            at += self.skip;
            self.remain = u16::from_be_bytes([raw[at], raw[at + 1]]) as usize;
            at += 2;
            if self.remain == 0 {
                self.skip = 3;
            }
        }
        raw.drain(..at);
        Ok(false)
    }
}

#[derive(Default)]
pub(crate) struct MuxCool {
    sent: bool,
    remain: usize,
}

impl Codec for MuxCool {
    fn encode(&mut self, src: &[u8], out: &mut Vec<u8>) -> usize {
        let chunk = &src[..src.len().min(u16::MAX as usize)];
        if !self.sent {
            self.sent = true;
            out.extend_from_slice(&[0, 20, 0, 0, 1, 1, 1, 0x02, 0x9a, 2, 11]);
            out.extend_from_slice(b"v1.mux.cool");
        } else {
            out.extend_from_slice(&[0, 4, 0, 0, 2, 1]);
        }
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
        chunk.len()
    }

    fn decode(&mut self, raw: &mut Vec<u8>, plain: &mut Vec<u8>) -> io::Result<bool> {
        let mut at = 0;
        let mut eof = false;
        loop {
            if self.remain > 0 {
                let n = self.remain.min(raw.len() - at);
                plain.extend_from_slice(&raw[at..at + n]);
                at += n;
                self.remain -= n;
                if self.remain > 0 {
                    break;
                }
            }
            let rest = &raw[at..];
            if rest.len() < 6 {
                break;
            }
            let meta = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            let (status, option) = (rest[4], rest[5]);
            match status {
                1 => return Err(io::Error::other("unexpected frame new")),
                2 | 4 => {}
                3 => {
                    eof = true;
                    at = raw.len();
                    break;
                }
                s => return Err(io::Error::other(format!("unexpected frame: {s}"))),
            }
            let head = 2 + meta.max(4);
            let data = option & 1 == 1;
            if rest.len() < head + if data { 2 } else { 0 } {
                break;
            }
            if option & 2 == 2 {
                return Err(io::Error::other("remote closed"));
            }
            at += head;
            if data {
                self.remain = u16::from_be_bytes([raw[at], raw[at + 1]]) as usize;
                at += 2;
            }
        }
        raw.drain(..at);
        Ok(eof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn pair<C: Codec>(codec: C) -> (Framed<C>, DuplexStream) {
        let (a, b) = tokio::io::duplex(1 << 20);
        (Framed::new(Box::new(a), codec), b)
    }

    async fn within<F: std::future::Future<Output = ()>>(f: F) {
        tokio::time::timeout(std::time::Duration::from_secs(5), f)
            .await
            .expect("timed out");
    }

    async fn read_n<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        r.read_exact(&mut v).await.unwrap();
        v
    }

    #[test]
    fn plugin_opts_are_parsed_like_sip003() {
        let kv = |v: &[(&str, &str)]| {
            v.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(parse_opts("").unwrap(), kv(&[]));
        assert_eq!(
            parse_opts(r"obfs=tls;obfs-host=a\;b\=c\\d;tls;mux=0;tls=2").unwrap(),
            kv(&[
                ("obfs", "tls"),
                ("obfs-host", r"a;b=c\d"),
                ("tls", "1"),
                ("mux", "0"),
                ("tls", "2"),
            ])
        );
        assert_eq!(parse_opts("a=;b").unwrap(), kv(&[("a", ""), ("b", "1")]));
        assert_eq!(
            parse_opts("a;;b").unwrap_err().to_string(),
            "empty key in \"\""
        );
        assert!(parse_opts(r"a=b\").is_err());
        assert!(parse_opts("=b").is_err());
    }

    #[tokio::test]
    async fn http_obfs_wraps_the_first_write_in_a_websocket_get() {
        within(http_obfs_wraps_the_first_write_in_a_websocket_get_body()).await;
    }

    async fn http_obfs_wraps_the_first_write_in_a_websocket_get_body() {
        for (port, host_line) in [(8388, "Host: h.test:8388"), (80, "Host: h.test")] {
            let (mut c, mut s) = pair(HttpObfs::new("h.test".into(), port));
            c.write_all(b"hello").await.unwrap();
            c.write_all(b"world").await.unwrap();
            c.flush().await.unwrap();
            let mut got = vec![0u8; 4096];
            let mut n = 0;
            while !got[..n].ends_with(b"helloworld") {
                n += s.read(&mut got[n..]).await.unwrap();
            }
            let text = String::from_utf8(got[..n].to_vec()).unwrap();
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            assert_eq!(body, "helloworld");
            let lines: Vec<&str> = head.split("\r\n").collect();
            assert_eq!(lines.len(), 7, "{head}");
            assert_eq!(lines[0], "GET / HTTP/1.1");
            assert_eq!(lines[1], host_line);
            let (a, b) = lines[2]
                .strip_prefix("User-Agent: curl/7.")
                .unwrap()
                .split_once('.')
                .unwrap();
            assert!(
                a.parse::<u8>().unwrap() < 54 && b.parse::<u8>().unwrap() < 2,
                "{head}"
            );
            assert_eq!(lines[3], "Content-Length: 5");
            assert_eq!(lines[4], "Connection: Upgrade");
            let key = lines[5].strip_prefix("Sec-Websocket-Key: ").unwrap();
            assert_eq!(
                base64::engine::general_purpose::URL_SAFE
                    .decode(key)
                    .unwrap()
                    .len(),
                16
            );
            assert_eq!(lines[6], "Upgrade: websocket");

            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nX: y\r\n\r\nabc")
                .await
                .unwrap();
            s.write_all(b"\r\n\r\ndef").await.unwrap();
            assert_eq!(read_n(&mut c, 10).await, b"abc\r\n\r\ndef");
        }
    }

    #[tokio::test]
    async fn tls_obfs_hides_data_in_a_client_hello_then_in_app_records() {
        within(tls_obfs_hides_data_in_a_client_hello_then_in_app_records_body()).await;
    }

    async fn tls_obfs_hides_data_in_a_client_hello_then_in_app_records_body() {
        let (mut c, mut s) = pair(TlsObfs::new("h.test".into()));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        c.write_all(b"abc").await.unwrap();
        let big = vec![7u8; 16384 + 10];
        c.write_all(&big).await.unwrap();
        c.flush().await.unwrap();
        let hello = read_n(&mut s, 226).await;
        let mut want = vec![22, 3, 1, 0, 221, 1, 0, 0, 217, 3, 3];
        want.extend_from_slice(&hello[11..43]);
        want.push(32);
        want.extend_from_slice(&hello[44..76]);
        want.extend_from_slice(&[0x00, 0x38]);
        want.extend_from_slice(&[
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b,
            0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27,
            0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33,
            0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        ]);
        want.extend_from_slice(&[1, 0, 0, 88]);
        want.extend_from_slice(&[0, 0x23, 0, 3, b'a', b'b', b'c']);
        want.extend_from_slice(&[0, 0, 0, 11, 0, 9, 0, 0, 6]);
        want.extend_from_slice(b"h.test");
        want.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
        want.extend_from_slice(&[
            0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
        ]);
        want.extend_from_slice(&[
            0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01,
            0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02,
            0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
        ]);
        want.extend_from_slice(&[0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00]);
        assert_eq!(hello, want);
        let ts = u32::from_be_bytes(hello[11..15].try_into().unwrap());
        assert!(ts.abs_diff(now) <= 5);
        assert_ne!(hello[15..43], hello[44..72]);
        assert_eq!(read_n(&mut s, 5).await, [0x17, 3, 3, 0x40, 0]);
        assert_eq!(read_n(&mut s, 16384).await, big[..16384]);
        assert_eq!(read_n(&mut s, 5).await, [0x17, 3, 3, 0, 10]);
        assert_eq!(read_n(&mut s, 10).await, big[16384..]);

        let mut reply = vec![0x16; 105];
        reply.extend_from_slice(&[0, 3]);
        reply.extend_from_slice(b"xyz");
        reply.extend_from_slice(&[0x17, 3, 3, 0, 2]);
        reply.extend_from_slice(b"uv");
        s.write_all(&reply).await.unwrap();
        assert_eq!(read_n(&mut c, 5).await, b"xyzuv");
    }

    #[tokio::test]
    async fn mux_cool_frames_one_tcp_stream_to_v1_mux_cool() {
        within(mux_cool_frames_one_tcp_stream_to_v1_mux_cool_body()).await;
    }

    async fn mux_cool_frames_one_tcp_stream_to_v1_mux_cool_body() {
        let (mut c, mut s) = pair(MuxCool::default());
        c.write_all(b"hi").await.unwrap();
        c.write_all(b"yo").await.unwrap();
        let mut want = vec![0, 20, 0, 0, 1, 1, 1, 0x02, 0x9a, 2, 11];
        want.extend_from_slice(b"v1.mux.cool");
        want.extend_from_slice(&[0, 2, b'h', b'i', 0, 4, 0, 0, 2, 1, 0, 2, b'y', b'o']);
        assert_eq!(read_n(&mut s, want.len()).await, want);

        s.write_all(&[0, 4, 0, 0, 2, 1, 0, 3, b'a', b'b', b'c'])
            .await
            .unwrap();
        s.write_all(&[0, 6, 0, 0, 4, 0, 9, 9]).await.unwrap();
        s.write_all(&[0, 4, 0, 0, 2, 1, 0, 1, b'd']).await.unwrap();
        s.write_all(&[0, 4, 0, 0, 3, 0]).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"abcd");

        for (frame, err) in [
            (vec![0, 4, 0, 0, 1, 0], "unexpected frame new"),
            (vec![0, 4, 0, 0, 9, 0], "unexpected frame: 9"),
            (vec![0, 4, 0, 0, 2, 2], "remote closed"),
        ] {
            let (mut c, mut s) = pair(MuxCool::default());
            s.write_all(&frame).await.unwrap();
            let e = c.read(&mut [0u8; 8]).await.unwrap_err();
            assert!(e.to_string().contains(err), "{e}");
        }
    }

    #[test]
    fn plugin_options_follow_the_reference_defaults_and_errors() {
        let err = |name: &str, opts: &str| {
            Plugin::new(name, opts, "1.2.3.4", 443)
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default()
        };
        assert_eq!(err("nope", ""), "plugin not found: nope");
        assert!(err("obfs-local", "a;;b").starts_with("parse plugin_opts: "));
        assert_eq!(err("obfs-local", "obfs=xor"), "unknown obfs mode xor");
        assert_eq!(
            err("v2ray-plugin", "mode=grpc"),
            "v2ray-plugin: unknown mode: grpc"
        );
        assert!(err("v2ray-plugin", "mux=x").starts_with("parse mux value: "));
        assert_eq!(err("v2ray-plugin", "mode=quic"), "TLS required");

        let Plugin::Obfs { tls, host } = Plugin::new("obfs-local", "", "1.2.3.4", 443).unwrap()
        else {
            panic!()
        };
        assert!(!tls && host.is_empty());
        let Plugin::Obfs { tls, host } =
            Plugin::new("obfs-local", "obfs=tls;obfs-host=h", "1.2.3.4", 443).unwrap()
        else {
            panic!()
        };
        assert!(tls && host == "h");
        let Plugin::Obfs { tls, .. } =
            Plugin::new("obfs-local", "obfs=tls;obfs=xor", "1.2.3.4", 443).unwrap()
        else {
            panic!()
        };
        assert!(tls);

        let v2 = |opts: &str| match Plugin::new("v2ray-plugin", opts, "1.2.3.4", 443).unwrap() {
            Plugin::V2ray {
                transport: StreamTransport::Ws(ws),
                security,
                mux,
            } => (
                ws.host,
                ws.path,
                matches!(security, StreamSecurity::Tls { .. }),
                mux,
            ),
            _ => panic!(),
        };
        assert_eq!(v2(""), ("cloudfront.com".into(), "/".into(), false, true));
        assert_eq!(
            v2("host=h.test;path=/p;tls;mux=0"),
            ("h.test".into(), "/p".into(), true, false)
        );
        let Plugin::V2ray {
            security: StreamSecurity::Tls { server_name, .. },
            ..
        } = Plugin::new("v2ray-plugin", "tls;host=h.test", "1.2.3.4", 443).unwrap()
        else {
            panic!()
        };
        assert_eq!(server_name, "h.test");
    }
}
