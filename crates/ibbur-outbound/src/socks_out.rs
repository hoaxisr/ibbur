use std::io;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result, bail};
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use ibbur_proto::config::OutboundConfig;
use ibbur_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, connect_udp_with_fallback, dial_tcp_stream, dial_udp_via_detour};
use crate::transport::{PrefixedStream, StreamSecurity, StreamTransport};

const MAX_HTTP_CONNECT_HDR: usize = 16_384;

/// Pure-Rust SOCKS5 outbound (RFC 1928 + RFC 1929 auth) supporting TCP CONNECT,
/// UDP ASSOCIATE, and `detour` chaining.
pub struct SocksOutbound {
    tag: String,
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    udp_enabled: bool,
    dial_opts: DialOptions,
}

impl SocksOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("socks '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("socks '{}' missing server_port", cfg.tag))?;
        let ver = cfg.version_text();
        if let Some(ver) = ver.as_deref().filter(|s| !s.is_empty())
            && ver != "5"
        {
            bail!(
                "socks '{}' unsupported version '{ver}' (only '5' supported)",
                cfg.tag
            );
        }
        let username = cfg.username.clone().filter(|s| !s.is_empty());
        let password = cfg.password.clone().filter(|s| !s.is_empty());
        if let Some(u) = &username
            && u.len() > 255
        {
            bail!("socks '{}' username exceeds 255 bytes", cfg.tag);
        }
        if let Some(p) = &password
            && p.len() > 255
        {
            bail!("socks '{}' password exceeds 255 bytes", cfg.tag);
        }
        let udp_enabled = cfg
            .network
            .as_deref()
            .map(|n| {
                let low = n.to_ascii_lowercase();
                low.is_empty() || low.contains("udp")
            })
            .unwrap_or(true);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            username,
            password,
            udp_enabled,
            dial_opts,
        })
    }

    async fn handshake_and_command(
        &self,
        stream: &mut ProxyStream,
        cmd: u8,
        target: &TargetAddr,
    ) -> Result<TargetAddr> {
        let has_auth = self.username.is_some() || self.password.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            bail!("socks '{}' invalid server version {}", self.tag, choice[0]);
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                if !has_auth {
                    bail!(
                        "socks '{}' server demanded auth but no credentials configured",
                        self.tag
                    );
                }
                let u = self.username.as_deref().unwrap_or("").as_bytes();
                let p = self.password.as_deref().unwrap_or("").as_bytes();
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u);
                auth.push(p.len() as u8);
                auth.extend_from_slice(p);
                stream.write_all(&auth).await?;
                stream.flush().await?;

                let mut resp = [0u8; 2];
                stream.read_exact(&mut resp).await?;
                if resp[0] != 0x01 || resp[1] != 0x00 {
                    bail!(
                        "socks '{}' username/password authentication rejected (status={})",
                        self.tag,
                        resp[1]
                    );
                }
            }
            0xFF => bail!(
                "socks '{}' server rejected all authentication methods",
                self.tag
            ),
            other => bail!("socks '{}' unsupported auth method {other:#x}", self.tag),
        }

        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, cmd, 0x00]);
        target.encode_socks5(&mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut rep_hdr = [0u8; 3];
        stream.read_exact(&mut rep_hdr).await?;
        if rep_hdr[0] != 0x05 {
            bail!("socks '{}' invalid reply version {}", self.tag, rep_hdr[0]);
        }
        if rep_hdr[1] != 0x00 {
            bail!(
                "socks '{}' command {cmd:#x} failed with reply code {:#x}",
                self.tag,
                rep_hdr[1]
            );
        }
        let bnd_addr = TargetAddr::decode_socks5_async(stream).await?;
        Ok(bnd_addr)
    }
}

impl Outbound for SocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Socks5"
    }

    fn supports_udp(&self) -> bool {
        if !self.udp_enabled {
            return false;
        }
        if let Some(detour) = &self.dial_opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let mut stream = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("socks '{}' dial server {}", self.tag, self.server))?;
            tokio::time::timeout(
                self.dial_opts.connect_timeout,
                self.handshake_and_command(&mut stream, 0x01, target),
            )
            .await
            .with_context(|| format!("socks '{}' CONNECT timeout", self.tag))??;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if !self.udp_enabled {
                bail!("socks '{}' UDP is disabled by network filter", self.tag);
            }
            let mut ctrl = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("socks '{}' dial server {}", self.tag, self.server))?;
            let zero = TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            ));
            let bnd = tokio::time::timeout(
                self.dial_opts.connect_timeout,
                self.handshake_and_command(&mut ctrl, 0x03, &zero),
            )
            .await
            .with_context(|| format!("socks '{}' UDP ASSOCIATE timeout", self.tag))??;

            // RFC 1928 NAT quirk: substitute server host if BND.ADDR is 0.0.0.0 or ::
            let relay_target = match &bnd {
                TargetAddr::Ip(sa) if sa.ip().is_unspecified() => {
                    TargetAddr::from_host_port(&self.server.host_string(), sa.port())
                }
                _ => bnd,
            };
            if relay_target.port() == 0 {
                bail!("socks '{}' UDP ASSOCIATE returned port 0", self.tag);
            }

            let backend = if self.dial_opts.detour.is_some() {
                let ps = dial_udp_via_detour(&relay_target, &self.dial_opts).await?;
                SocksUdpBackend::Detour(ps, relay_target)
            } else {
                let (sock, _) = connect_udp_with_fallback(&relay_target, &self.dial_opts).await?;
                SocksUdpBackend::Direct(sock)
            };

            // Monitor the SOCKS5 TCP control connection using a watch channel (zero lost wakeups):
            // per RFC 1928 §7, UDP association ends as soon as the TCP control connection closes.
            let (ctrl_closed_tx, ctrl_closed_rx) = watch::channel(false);
            let ctrl_task = tokio::spawn(async move {
                let mut discard = [0u8; 64];
                loop {
                    match ctrl.read(&mut discard).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = ctrl_closed_tx.send(true);
            });

            Ok(Box::new(Socks5UdpStream {
                ctrl_closed_rx,
                ctrl_task,
                backend,
            }) as Box<dyn PacketStream>)
        })
    }
}

enum SocksUdpBackend {
    Direct(UdpSocket),
    Detour(Box<dyn PacketStream>, TargetAddr),
}

struct Socks5UdpStream {
    ctrl_closed_rx: watch::Receiver<bool>,
    ctrl_task: tokio::task::JoinHandle<()>,
    backend: SocksUdpBackend,
}

impl Drop for Socks5UdpStream {
    fn drop(&mut self) {
        self.ctrl_task.abort();
    }
}

fn normalize_sa(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

fn socks_relay_matches(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_sa(*got) == normalize_sa(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

impl PacketStream for Socks5UdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if *self.ctrl_closed_rx.borrow() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "SOCKS5 UDP control TCP connection closed",
                ));
            }
            let mut pkt = Vec::with_capacity(32 + data.len());
            pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
            target.encode_socks5(&mut pkt)?;
            pkt.extend_from_slice(data);
            match &self.backend {
                SocksUdpBackend::Direct(sock) => {
                    sock.send(&pkt).await?;
                }
                SocksUdpBackend::Detour(ps, relay) => {
                    ps.send_to(&pkt, relay).await?;
                }
            }
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut raw = vec![0u8; 65_535];
            let mut closed_rx = self.ctrl_closed_rx.clone();
            loop {
                if *closed_rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "SOCKS5 UDP control TCP connection closed",
                    ));
                }
                raw.resize(65_535, 0);
                let n = match &self.backend {
                    SocksUdpBackend::Direct(sock) => {
                        tokio::select! {
                            biased;
                            _ = closed_rx.wait_for(|&closed| closed) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "SOCKS5 UDP control TCP connection closed",
                                ));
                            }
                            res = sock.recv(&mut raw) => res?,
                        }
                    }
                    SocksUdpBackend::Detour(ps, relay) => {
                        let (rn, from_addr) = tokio::select! {
                            biased;
                            _ = closed_rx.wait_for(|&closed| closed) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "SOCKS5 UDP control TCP connection closed",
                                ));
                            }
                            res = ps.recv_from(&mut raw) => res?,
                        };
                        if !socks_relay_matches(relay, &from_addr) {
                            continue;
                        }
                        rn
                    }
                };
                if n < 4 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
                    continue;
                }
                let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&raw[3..n]) else {
                    continue;
                };
                let payload = &raw[3 + consumed..n];
                let copy_n = payload.len().min(buf.len());
                buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                return Ok((copy_n, addr));
            }
        })
    }
}

/// Pure-Rust HTTP CONNECT outbound supporting optional Basic Auth, TLS, custom headers, and `detour`.
pub struct HttpOutbound {
    tag: String,
    server: TargetAddr,
    auth_header: Option<String>,
    extra_headers: Vec<(String, String)>,
    host: Option<String>,
    path: Option<String>,
    security: StreamSecurity,
    dial_opts: DialOptions,
}

impl HttpOutbound {
    fn connect_request(&self, target: &TargetAddr) -> Result<String> {
        let dest = go_socksaddr(target);
        let mut headers: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
        for (k, v) in &self.extra_headers {
            headers.entry(k).or_default().push(v);
        }
        headers
            .entry("Proxy-Connection")
            .or_insert_with(|| vec!["Keep-Alive"]);
        if let Some(a) = &self.auth_header {
            headers.insert("Proxy-Authorization", vec![a]);
        }
        let ua = headers
            .remove("User-Agent")
            .and_then(|v| v.first().copied());
        for k in ["Content-Length", "Transfer-Encoding", "Trailer"] {
            headers.remove(k);
        }
        let fqdn = match target {
            TargetAddr::Domain(h, _) if go_domain_ip(h).is_none() => h.as_str(),
            _ => "",
        };
        let (uri, host) = match (&self.path, &self.host) {
            (Some(p), _) => (go_request_path(p)?, go_host_header(&dest)),
            (None, Some(h)) if h != fqdn => (dest.clone(), go_host_header(h)),
            _ => {
                let h = go_host_header(&dest);
                (h.clone(), h)
            }
        };
        if uri.bytes().any(|b| b < b' ' || b == 0x7f) {
            bail!("net/http: can't write control character in Request.URL");
        }
        let mut req = format!("CONNECT {uri} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(ua) = ua.filter(|u| !u.is_empty()).map(go_header_value) {
            req.push_str(&format!("User-Agent: {ua}\r\n"));
        }
        for (k, vs) in headers {
            if !go_valid_field_name(k) {
                continue;
            }
            for v in vs {
                req.push_str(&format!("{k}: {}\r\n", go_header_value(v)));
            }
        }
        req.push_str("\r\n");
        Ok(req)
    }

    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("http '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("http '{}' missing server_port", cfg.tag))?;

        let user = cfg.username.as_deref().unwrap_or("");
        let pass = cfg.password.as_deref().unwrap_or("");
        let auth_header = if !user.is_empty() {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Some(format!("Basic {encoded}"))
        } else {
            None
        };

        let mut extra_headers = Vec::new();
        let mut host_header = None;
        for (k, vals) in &cfg.headers {
            let key = go_canonical_header(k);
            for v in &vals.0 {
                if key == "Host" {
                    host_header.get_or_insert_with(|| v.clone());
                } else {
                    extra_headers.push((key.clone(), v.clone()));
                }
            }
        }
        let host_header = host_header.filter(|h| !h.is_empty());
        let path = cfg.path.clone().filter(|p| !p.is_empty());
        let tls = cfg.tls.as_ref().is_some_and(|t| t.enabled);
        let version = cfg.http_version().unwrap_or(0);
        if version == 3 && !tls {
            bail!("TLS required");
        }
        if host_header.is_some() && path.is_some() {
            bail!("Host header and path are not allowed at the same time");
        }
        let http1_only = host_header.is_some() || path.is_some();
        let version = match version {
            0 if http1_only => 1,
            0 => 2,
            v => v,
        };
        if version >= 2 && http1_only {
            bail!("path and Host header are only supported by HTTP/1");
        }
        if version == 2 && !tls && cfg.disable_version_fallback {
            bail!("HTTP/2 requires TLS");
        }

        let security = StreamSecurity::from_config(cfg.tls.as_ref(), host, &StreamTransport::None)
            .with_context(|| format!("http '{}' TLS config invalid", cfg.tag))?;

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            auth_header,
            extra_headers,
            host: host_header,
            path,
            security,
            dial_opts,
        })
    }
}

impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "HTTP"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("http '{}' dial server {}", self.tag, self.server))?;
            let label = format!("http '{}'", self.tag);
            let mut stream = self
                .security
                .wrap_stream_with_resolver(
                    tcp,
                    Some(&self.dial_opts),
                    self.dial_opts.connect_timeout,
                    &label,
                )
                .await?;

            let req = self.connect_request(target)?;
            let leftover = tokio::time::timeout(self.dial_opts.connect_timeout, async {
                stream.write_all(req.as_bytes()).await?;
                stream.flush().await?;

                let mut buf = Vec::with_capacity(512);
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if buf.len() >= MAX_HTTP_CONNECT_HDR {
                        bail!(
                            "http '{}' CONNECT response headers exceeded {MAX_HTTP_CONNECT_HDR} bytes",
                            self.tag
                        );
                    }
                    let mut tmp = [0u8; 1024];
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        bail!(
                            "http '{}' closed connection during CONNECT response",
                            self.tag
                        );
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };

                connect_status(&buf[..header_end])
                    .with_context(|| format!("http '{}' CONNECT", self.tag))?;
                Ok::<Vec<u8>, anyhow::Error>(buf[header_end + 4..].to_vec())
            })
            .await
            .with_context(|| format!("http '{}' CONNECT timeout", self.tag))??;

            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream::new(stream, leftover)) as ProxyStream)
            }
        })
    }
}

fn connect_status(head: &[u8]) -> Result<()> {
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line));
    let Some((proto, rest)) = line.split_once(' ') else {
        bail!("malformed HTTP response {line:?}");
    };
    let status = rest.trim_start_matches(' ');
    let code = status.split(' ').next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        bail!("malformed HTTP status code {code:?}");
    }
    let version = proto.strip_prefix("HTTP/").map(str::as_bytes);
    if !matches!(version, Some([b'0'..=b'9', b'.', b'0'..=b'9'])) {
        bail!("malformed HTTP version {proto:?}");
    }
    match code {
        "200" => Ok(()),
        "407" => bail!("authentication required"),
        "405" => bail!("method not allowed"),
        _ => bail!("unexpected status: {status}"),
    }
}

fn go_canonical_header(name: &str) -> String {
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return name.to_string();
    }
    let mut up = true;
    name.chars()
        .map(|c| {
            let c = if up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            up = c == '-';
            c
        })
        .collect()
}

fn go_valid_field_name(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn go_header_value(v: &str) -> String {
    v.replace(['\r', '\n'], " ")
        .trim_matches([' ', '\t'])
        .to_string()
}

fn go_host_header(h: &str) -> String {
    let valid = h
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b));
    if !valid {
        return String::new();
    }
    if h.starts_with('[')
        && let Some(end) = h.rfind(']')
        && let Some(zone) = h[..end].rfind('%')
    {
        return format!("{}{}", &h[..zone], &h[end..]);
    }
    h.to_string()
}

fn go_socksaddr(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(SocketAddr::V6(v6)) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => format!("{v4}:{}", v6.port()),
            None => format!("[{}]:{}", v6.ip(), v6.port()),
        },
        TargetAddr::Ip(SocketAddr::V4(v4)) => v4.to_string(),
        TargetAddr::Domain(h, p) => match go_domain_ip(h) {
            Some(ip) => format!("{ip}:{p}"),
            None if h.contains(':') => format!("[{h}]:{p}"),
            None => format!("{h}:{p}"),
        },
    }
}

fn go_domain_ip(h: &str) -> Option<String> {
    let inner = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h);
    let (addr, zone) = match inner.split_once('%') {
        Some((a, z)) if !z.is_empty() => (a, Some(z)),
        Some(_) => return None,
        None => (inner, None),
    };
    match (addr.parse::<IpAddr>().ok()?, zone) {
        (IpAddr::V4(v4), None) => Some(v4.to_string()),
        (IpAddr::V6(v6), None) => Some(format!("[{v6}]")),
        (IpAddr::V6(v6), Some(z)) => Some(format!("[{v6}%{z}]")),
        _ => None,
    }
}

fn go_path_keeps(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&b)
}

fn go_request_path(p: &str) -> Result<String> {
    let bytes = p.as_bytes();
    let mut raw = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            let Some(v) = hex
                .filter(|_| bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit())
            else {
                let end = (i + 3).min(bytes.len());
                bail!(
                    "invalid URL escape {:?}",
                    String::from_utf8_lossy(&bytes[i..end])
                );
            };
            raw.push(v);
            i += 3;
        } else {
            raw.push(bytes[i]);
            i += 1;
        }
    }
    let valid = bytes
        .iter()
        .all(|&b| b == b'%' || b"!$&'()*+,;=:@[]".contains(&b) || go_path_keeps(b));
    let out = if valid {
        p.to_string()
    } else {
        raw.iter()
            .map(|&b| {
                if go_path_keeps(b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    Ok(if out.is_empty() { "/".into() } else { out })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_out(extra: &str) -> HttpOutbound {
        let cfg: OutboundConfig = serde_json::from_str(&format!(
            r#"{{"type":"http","tag":"h","server":"127.0.0.1","server_port":1{extra}}}"#
        ))
        .unwrap();
        HttpOutbound::from_config(&cfg, DialOptions::default()).unwrap()
    }

    #[test]
    fn connect_requests_are_written_like_go_request_write() {
        let a = TargetAddr::from_host_port("a.test", 443);
        for (extra, want) in [
            (
                "",
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","username":"u","password":"p""#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Authorization: Basic dTpw\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"X-B":"1","a-x":"2"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nA-X: 2\r\nProxy-Connection: Keep-Alive\r\nX-B: 1\r\n\r\n",
            ),
            (
                r#","path":"/p""#,
                "CONNECT /p HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","path":"/a b""#,
                "CONNECT /a%20b HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","path":"p?q=1""#,
                "CONNECT p%3Fq=1 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"Host":"h.example","User-Agent":"ua1"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: h.example\r\nUser-Agent: ua1\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"proxy-connection":"close","x":["1","2"]}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: close\r\nX: 1\r\nX: 2\r\n\r\n",
            ),
            (
                r#","username":"u","password":"p","headers":{"Proxy-Authorization":"Basic zz"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Authorization: Basic dTpw\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"Proxy-Authorization":"Basic zz"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Authorization: Basic zz\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"content-length":"5","transfer-encoding":"x","trailer":"t","connection":"y"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nConnection: y\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"Host":"a.test"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
            (
                r#","headers":{"host":"a.test:443"}"#,
                "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
            ),
        ] {
            assert_eq!(
                http_out(extra).connect_request(&a).unwrap(),
                want,
                "{extra}"
            );
        }
    }

    #[test]
    fn http_versions_fail_to_initialize_like_the_reference() {
        let err = |extra: &str| {
            let cfg: OutboundConfig = serde_json::from_str(&format!(
                r#"{{"type":"http","tag":"h","server":"127.0.0.1","server_port":1{extra}}}"#
            ))
            .unwrap();
            HttpOutbound::from_config(&cfg, DialOptions::default())
                .err()
                .map(|e| e.to_string())
        };
        for (extra, want) in [
            (r#","version":3"#, Some("TLS required")),
            (r#","version":3.0"#, Some("TLS required")),
            (
                r#","version":2.0,"path":"/p""#,
                Some("path and Host header are only supported by HTTP/1"),
            ),
            (
                r#","version":2,"path":"/p""#,
                Some("path and Host header are only supported by HTTP/1"),
            ),
            (
                r#","version":3,"headers":{"Host":"h"}"#,
                Some("TLS required"),
            ),
            (
                r#","version":3,"path":"/p","headers":{"Host":"h"}"#,
                Some("TLS required"),
            ),
            (
                r#","version":2,"disable_version_fallback":true"#,
                Some("HTTP/2 requires TLS"),
            ),
            (
                r#","path":"/p","headers":{"Host":"h"},"version":2"#,
                Some("Host header and path are not allowed at the same time"),
            ),
            (r#","version":2"#, None),
            (r#","version":1,"path":"/p""#, None),
            (r#","path":"/p""#, None),
        ] {
            assert_eq!(err(extra).as_deref(), want, "{extra}");
        }
    }

    #[test]
    fn connect_requests_clean_host_names_and_values_like_go() {
        let a = TargetAddr::from_host_port("a.test", 443);
        let base = "Proxy-Connection: Keep-Alive\r\n";
        for (extra, want) in [
            (
                r#","headers":{"Host":"h ex"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: \r\n{base}\r\n"),
            ),
            (
                r#","headers":{"Host":" h.example "}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: \r\n{base}\r\n"),
            ),
            (
                r#","headers":{"Host":"u@h"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: \r\n{base}\r\n"),
            ),
            (
                r#","headers":{"Host":"[fe80::1%eth0]:80"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: [fe80::1]:80\r\n{base}\r\n"),
            ),
            (
                r#","headers":{" Host":"h.example"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}\r\n"),
            ),
            (
                r#","headers":{" X":"1","Z":"2"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}Z: 2\r\n\r\n"),
            ),
            (
                r#","headers":{"X Y":"1","Z":"2"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}Z: 2\r\n\r\n"),
            ),
            (
                r#","headers":{"X":"ü"}"#,
                format!(
                    "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}X: \u{fc}\r\n\r\n"
                ),
            ),
            (
                r#","headers":{"X":" a\r\nb "}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}X: a  b\r\n\r\n"),
            ),
            (
                r#","password":"p""#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n{base}\r\n"),
            ),
            (
                r#","path":"/p","version":1"#,
                format!("CONNECT /p HTTP/1.1\r\nHost: a.test:443\r\n{base}\r\n"),
            ),
        ] {
            assert_eq!(
                http_out(extra).connect_request(&a).unwrap(),
                want,
                "{extra}"
            );
        }
        let o = http_out("");
        for (t, want) in [
            (
                TargetAddr::from_host_port("a b.test", 443),
                format!("CONNECT  HTTP/1.1\r\nHost: \r\n{base}\r\n"),
            ),
            (
                TargetAddr::from_host_port("a%b", 443),
                format!("CONNECT a%b:443 HTTP/1.1\r\nHost: a%b:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::Ip("[::ffff:1.2.3.4]:443".parse().unwrap()),
                format!("CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: 1.2.3.4:443\r\n{base}\r\n"),
            ),
        ] {
            assert_eq!(o.connect_request(&t).unwrap(), want, "{t}");
        }
        for (extra, want) in [
            (
                r#","headers":{"Host":"[a%b%c]"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: [a%b]\r\n{base}\r\n"),
            ),
            (
                r#","headers":{"Host":"[a]%b]"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: [a]]\r\n{base}\r\n"),
            ),
            (
                r#","headers":{"Host":"[a%b]c]d"}"#,
                format!("CONNECT a.test:443 HTTP/1.1\r\nHost: [a]d\r\n{base}\r\n"),
            ),
            (
                r#","headers":{"User-Agent":" "}"#,
                format!(
                    "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\nUser-Agent: \r\n{base}\r\n"
                ),
            ),
        ] {
            assert_eq!(
                http_out(extra).connect_request(&a).unwrap(),
                want,
                "{extra}"
            );
        }
        for (t, want) in [
            (
                TargetAddr::from_host_port("[fe80::1%eth0]", 443),
                format!("CONNECT [fe80::1]:443 HTTP/1.1\r\nHost: [fe80::1]:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::from_host_port("fe80::1%eth0", 443),
                format!("CONNECT [fe80::1]:443 HTTP/1.1\r\nHost: [fe80::1]:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::Domain("::ffff:1.2.3.4".into(), 443),
                format!(
                    "CONNECT [::ffff:1.2.3.4]:443 HTTP/1.1\r\nHost: [::ffff:1.2.3.4]:443\r\n{base}\r\n"
                ),
            ),
            (
                TargetAddr::Domain("[a]".into(), 443),
                format!("CONNECT [a]:443 HTTP/1.1\r\nHost: [a]:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::Domain("[a:b]".into(), 443),
                format!("CONNECT [[a:b]]:443 HTTP/1.1\r\nHost: [[a:b]]:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::Domain("[x%y]".into(), 443),
                format!("CONNECT [x]:443 HTTP/1.1\r\nHost: [x]:443\r\n{base}\r\n"),
            ),
            (
                TargetAddr::Domain("[fe80::1%]".into(), 443),
                format!("CONNECT [[fe80::1]:443 HTTP/1.1\r\nHost: [[fe80::1]:443\r\n{base}\r\n"),
            ),
        ] {
            assert_eq!(o.connect_request(&t).unwrap(), want, "{t}");
        }
        for (h, want) in [
            (
                "fe80::1%eth0",
                "CONNECT [fe80::1%eth0]:443 HTTP/1.1\r\nHost: fe80::1%eth0\r\n",
            ),
            (
                "[fe80::1%eth0]",
                "CONNECT [fe80::1%eth0]:443 HTTP/1.1\r\nHost: [fe80::1]\r\n",
            ),
        ] {
            let same = http_out(&format!(r#","headers":{{"Host":"{h}"}}"#));
            assert_eq!(
                same.connect_request(&TargetAddr::Domain(h.into(), 443))
                    .unwrap(),
                format!("{want}{base}\r\n"),
                "{h}"
            );
        }
        for v in [r#"" ""#, r#"" 5 ""#, r#""""#] {
            let cfg: OutboundConfig = serde_json::from_str(&format!(
                r#"{{"type":"socks","tag":"s","server":"127.0.0.1","server_port":1,"version":{v}}}"#
            ))
            .unwrap();
            assert_eq!(
                SocksOutbound::from_config(&cfg, DialOptions::default()).is_err(),
                v != r#""""#,
                "{v}"
            );
        }
        let over = http_out(r#","headers":{"Host":"h.example"}"#);
        for t in ["a\r\nX: y", "a\tb", "a\x7fb"] {
            assert!(
                over.connect_request(&TargetAddr::Domain(t.into(), 443))
                    .is_err(),
                "{t:?}"
            );
        }
        assert_eq!(
            http_out(r#","path":"/p""#)
                .connect_request(&TargetAddr::from_host_port("a b", 443))
                .unwrap(),
            format!("CONNECT /p HTTP/1.1\r\nHost: \r\n{base}\r\n")
        );
    }

    #[test]
    fn connect_succeeds_only_on_an_http_200_status_line() {
        let st = |h: &[u8]| connect_status(h).map_err(|e| e.to_string());
        assert_eq!(st(b"HTTP/1.1 200 OK\r\nX: \xff\xfe"), Ok(()));
        assert_eq!(st(b"HTTP/1.0 200 Connection established"), Ok(()));
        assert_eq!(
            st(b"HTTP/1.1 204 No Content"),
            Err("unexpected status: 204 No Content".into())
        );
        assert_eq!(
            st(b"HTTP/1.1 407 Proxy Auth"),
            Err("authentication required".into())
        );
        assert_eq!(st(b"HTTP/1.1 405 Nope"), Err("method not allowed".into()));
        for bad in [
            &b"SSH-2.0 200 x"[..],
            b"FOO 200",
            b"HTTP/1.1 2000 OK",
            b"HTTP/1.1 20 OK",
            b"HTTP/1.1 2x0 OK",
        ] {
            assert!(
                st(bad).is_err_and(|e| e.starts_with("malformed HTTP")),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_outbound_auth_and_tcp_connect_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_hdr = [0u8; 2];
            s.read_exact(&mut auth_hdr).await.unwrap();
            assert_eq!(auth_hdr[0], 0x01);
            let mut u = vec![0u8; auth_hdr[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let plen = s.read_u8().await.unwrap() as usize;
            let mut p = vec![0u8; plen];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"alice");
            assert_eq!(p, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 3];
            s.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00]);
            let dst = TargetAddr::decode_socks5_async(&mut s).await.unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("example.com", 443));
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
                .await
                .unwrap();

            let mut msg = [0u8; 4];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });

        let cfg = OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: "s5".to_string(),
            server: Some(addr.ip().to_string()),
            server_port: Some(addr.port()),
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            ..Default::default()
        };
        let ob = SocksOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("example.com", 443))
            .await
            .unwrap();
        stream.write_all(b"PING").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PONG");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_outbound_udp_associate_zero_bnd_and_ctrl_eof() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_relay.local_addr().unwrap().port();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            ctrl.read_exact(&mut g).await.unwrap();
            ctrl.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 3];
            ctrl.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x03, 0x00]);
            let _ = TargetAddr::decode_socks5_async(&mut ctrl).await.unwrap();
            // Reply with 0.0.0.0:<udp_port> to verify RFC 1928 unspecified BND.ADDR substitution
            let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
            rep.extend_from_slice(&udp_port.to_be_bytes());
            ctrl.write_all(&rep).await.unwrap();
            ctrl.flush().await.unwrap();

            // Echo one SOCKS5 UDP datagram back
            let mut ubuf = [0u8; 2048];
            let (n, peer) = udp_relay.recv_from(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf[0..3], &[0, 0, 0]);
            let (dst, consumed) = TargetAddr::decode_socks5_slice(&ubuf[3..n]).unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("8.8.8.8", 53));
            assert_eq!(&ubuf[3 + consumed..n], b"QUERY");
            let mut reply = vec![0, 0, 0];
            dst.encode_socks5(&mut reply).unwrap();
            reply.extend_from_slice(b"ANSWER");
            udp_relay.send_to(&reply, peer).await.unwrap();

            let _ = close_rx.await;
            drop(ctrl);
        });

        let cfg = OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: "s5-u".to_string(),
            server: Some(tcp_addr.ip().to_string()),
            server_port: Some(tcp_addr.port()),
            ..Default::default()
        };
        let ob = SocksOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let target = TargetAddr::from_host_port("8.8.8.8", 53);
        let ps = ob.dial_udp(&target).await.unwrap();
        ps.send_to(b"QUERY", &target).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = ps.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"ANSWER");
        assert_eq!(from, target);

        // Closing TCP control channel must wake and terminate recv_from promptly
        let _ = close_tx.send(());
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), ps.recv_from(&mut rbuf))
            .await
            .expect("recv_from must wake on control TCP EOF")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_outbound_connect_auth_leftover_and_non_2xx_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // Connection 1: 200 OK + leftover
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT example.org:443 HTTP/1.1\r\n"));
            let expected_auth = base64::engine::general_purpose::STANDARD.encode("bob:pw");
            assert!(req.contains(&format!("Proxy-Authorization: Basic {expected_auth}")));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nBANNER")
                .await
                .unwrap();
            let mut echo = [0u8; 2];
            s.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"OK");

            // Connection 2: 407 Proxy Authentication Required -> must error
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let cfg = OutboundConfig {
            outbound_type: "http".to_string(),
            tag: "http-out".to_string(),
            server: Some(addr.ip().to_string()),
            server_port: Some(addr.port()),
            username: Some("bob".to_string()),
            password: Some("pw".to_string()),
            ..Default::default()
        };
        let ob = HttpOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("example.org", 443))
            .await
            .unwrap();
        let mut got = [0u8; 6];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"BANNER");
        stream.write_all(b"OK").await.unwrap();
        stream.flush().await.unwrap();

        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("example.org", 443))
                .await
                .is_err()
        );
        srv.await.unwrap();

        // Trailing LF in header value must be rejected (OWS trimming only)
        let mut bad_hdrs = std::collections::HashMap::new();
        bad_hdrs.insert(
            "X-Test".to_string(),
            ibbur_proto::config::StringOrVec(vec!["ok\r\n".to_string()]),
        );
        let bad_cfg = OutboundConfig {
            outbound_type: "http".to_string(),
            tag: "h-bad".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(8080),
            headers: bad_hdrs,
            ..Default::default()
        };
        assert!(
            HttpOutbound::from_config(&bad_cfg, DialOptions::default())
                .unwrap()
                .connect_request(&TargetAddr::Domain("2001:db8::1".into(), 443))
                .unwrap()
                .ends_with("X-Test: ok\r\n\r\n")
        );
        assert_eq!(
            go_socksaddr(&TargetAddr::Domain("2001:db8::1".into(), 443)),
            "[2001:db8::1]:443"
        );
    }
}
