use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use crate::TargetAddr;

const HOST: &[u8] =
    b"!\"$&'()*+,-.0123456789:;<=>ABCDEFGHIJKLMNOPQRSTUVWXYZ[]_abcdefghijklmnopqrstuvwxyz~";
const PATH: &[u8] = b"$&+,-./0123456789:;=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";

pub fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub fn valid_field_name(k: &str) -> bool {
    !k.is_empty() && k.bytes().all(token_byte)
}

pub fn canonical_header_key(k: &str) -> String {
    if !k.bytes().all(token_byte) {
        return k.to_string();
    }
    let mut up = true;
    k.bytes()
        .map(|b| {
            let c = if up {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            };
            up = c == b'-';
            c as char
        })
        .collect()
}

pub fn read_header_key(k: &[u8]) -> Option<String> {
    if k.is_empty() || !k.iter().all(|&b| token_byte(b) || b == b' ') {
        return None;
    }
    let k = std::str::from_utf8(k).ok()?;
    if k.contains(' ') {
        return Some(k.to_string());
    }
    Some(canonical_header_key(k))
}

pub fn header_value(v: &[u8]) -> Vec<u8> {
    let v: Vec<u8> = v
        .iter()
        .map(|&b| if b == b'\r' || b == b'\n' { b' ' } else { b })
        .collect();
    trim_ows(&v).to_vec()
}

pub fn trim_ows(v: &[u8]) -> &[u8] {
    let s = v
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(v.len());
    let e = v
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(s, |e| e + 1);
    &v[s..e.max(s)]
}

pub fn host_header(h: &[u8]) -> Vec<u8> {
    let valid = h
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b));
    if !valid {
        return Vec::new();
    }
    if h.starts_with(b"[")
        && let Some(end) = h.iter().rposition(|&b| b == b']')
        && let Some(zone) = h[..end].iter().rposition(|&b| b == b'%')
    {
        return [&h[..zone], &h[end..]].concat();
    }
    h.to_vec()
}

pub fn parse_http_version(v: &[u8]) -> Option<(u8, u8)> {
    if v.len() != 8 || !v.starts_with(b"HTTP/") || v[6] != b'.' {
        return None;
    }
    (v[5].is_ascii_digit() && v[7].is_ascii_digit()).then(|| (v[5] - b'0', v[7] - b'0'))
}

pub fn has_token(values: &[Vec<u8>], token: &str) -> bool {
    values.iter().any(|v| {
        v.split(|&b| b == b',')
            .any(|t| trim_ows(t).eq_ignore_ascii_case(token.as_bytes()))
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header(pub BTreeMap<String, Vec<Vec<u8>>>);

impl Header {
    pub fn values(&self, k: &str) -> &[Vec<u8>] {
        self.0
            .get(&canonical_header_key(k))
            .map_or(&[], Vec::as_slice)
    }

    pub fn get(&self, k: &str) -> &[u8] {
        self.values(k).first().map_or(&[], Vec::as_slice)
    }

    pub fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }

    pub fn del(&mut self, k: &str) {
        self.0.remove(&canonical_header_key(k));
    }

    pub fn set(&mut self, k: &str, v: &[u8]) {
        self.0.insert(canonical_header_key(k), vec![v.to_vec()]);
    }

    pub fn add(&mut self, k: String, v: Vec<u8>) {
        self.0.entry(k).or_default().push(v);
    }

    pub fn write_subset(&self, out: &mut Vec<u8>, exclude: &[&str]) {
        for (k, vs) in &self.0 {
            if exclude.contains(&k.as_str()) || !valid_field_name(k) {
                continue;
            }
            for v in vs {
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(&header_value(v));
                out.extend_from_slice(b"\r\n");
            }
        }
    }

    pub fn fix_pragma(&mut self) {
        if self
            .0
            .get("Pragma")
            .and_then(|v| v.first())
            .map(Vec::as_slice)
            == Some(b"no-cache")
            && !self.0.contains_key("Cache-Control")
        {
            self.0
                .insert("Cache-Control".into(), vec![b"no-cache".to_vec()]);
        }
    }

    pub fn remove_hop_by_hop(&mut self) {
        let named: Vec<String> = self
            .values("Connection")
            .iter()
            .flat_map(|v| v.split(|&b| b == b','))
            .map(|t| String::from_utf8_lossy(t).trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        for t in named {
            self.del(&t);
        }
        for k in [
            "Connection",
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "Keep-Alive",
            "Te",
            "Transfer-Encoding",
            "Upgrade",
        ] {
            self.del(k);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Url {
    pub scheme: String,
    pub opaque: Vec<u8>,
    pub host: Vec<u8>,
    pub path: Vec<u8>,
    pub raw_path: Vec<u8>,
    pub raw_query: Vec<u8>,
    pub force_query: bool,
}

fn unhex(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    Host,
    Zone,
    User,
}

fn unescape(s: &[u8], mode: Mode) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len()
                    || !s[i + 1].is_ascii_hexdigit()
                    || !s[i + 2].is_ascii_hexdigit()
                {
                    let end = (i + 3).min(s.len());
                    return Err(format!(
                        "invalid URL escape {:?}",
                        String::from_utf8_lossy(&s[i..end])
                    ));
                }
                let v = unhex(s[i + 1]) << 4 | unhex(s[i + 2]);
                let esc = &s[i..i + 3];
                if mode == Mode::Host && unhex(s[i + 1]) < 8 && esc != b"%25" {
                    return Err(format!(
                        "invalid URL escape {:?}",
                        String::from_utf8_lossy(esc)
                    ));
                }
                if mode == Mode::Zone && esc != b"%25" && v != b' ' && !HOST.contains(&v) {
                    return Err(format!(
                        "invalid URL escape {:?}",
                        String::from_utf8_lossy(esc)
                    ));
                }
                out.push(v);
                i += 3;
            }
            b if matches!(mode, Mode::Host | Mode::Zone) && b < 0x80 && !HOST.contains(&b) => {
                return Err(format!(
                    "invalid character {:?} in host name",
                    String::from_utf8_lossy(&[b])
                ));
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn escape_path(p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len());
    for &b in p {
        if PATH.contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn valid_encoded_path(s: &[u8]) -> bool {
    s.iter()
        .all(|&b| b"!$&'()*+,;=:@[]%".contains(&b) || PATH.contains(&b))
}

pub fn escaped_path(p: &[u8]) -> Result<Vec<u8>, String> {
    let path = unescape(p, Mode::Path)?;
    let out = if valid_encoded_path(p) {
        p.to_vec()
    } else {
        escape_path(&path)
    };
    Ok(if out.is_empty() { b"/".to_vec() } else { out })
}

fn valid_optional_port(p: &[u8]) -> bool {
    p.is_empty() || (p[0] == b':' && p[1..].iter().all(u8::is_ascii_digit))
}

fn parse_ip(s: &[u8]) -> Option<(IpAddr, Option<String>)> {
    let s = std::str::from_utf8(s).ok()?;
    match s.split_once('%') {
        Some((a, z)) if !z.is_empty() => {
            Some((IpAddr::V6(a.parse::<Ipv6Addr>().ok()?), Some(z.into())))
        }
        Some(_) => None,
        None => Some((s.parse().ok()?, None)),
    }
}

fn parse_host(scheme: &str, host: &[u8]) -> Result<Vec<u8>, String> {
    let open = host.iter().rposition(|&b| b == b'[');
    if open.is_some_and(|o| o > 0) {
        return Err("invalid IP-literal".into());
    }
    if open == Some(0) {
        let close = host
            .iter()
            .rposition(|&b| b == b']')
            .ok_or("missing ']' in host")?;
        let port = &host[close + 1..];
        if !valid_optional_port(port) {
            return Err(format!(
                "invalid port {:?} after host",
                String::from_utf8_lossy(port)
            ));
        }
        let port = unescape(port, Mode::Host)?;
        let name = &host[1..close];
        let unescaped = match name.windows(3).position(|w| w == b"%25") {
            Some(z) => [
                unescape(&name[..z], Mode::Host)?,
                unescape(&name[z..], Mode::Zone)?,
            ]
            .concat(),
            None => unescape(name, Mode::Host)?,
        };
        match parse_ip(&unescaped) {
            Some((IpAddr::V4(_), _)) => return Err("invalid IP-literal".into()),
            Some(_) => {}
            None => return Err("invalid host".into()),
        }
        return Ok([b"[".as_slice(), &unescaped, b"]", &port].concat());
    }
    if let Some(i) = host.iter().position(|&b| b == b':') {
        let last = host.iter().rposition(|&b| b == b':').unwrap_or(i);
        let i = if last != i && scheme != "http" && scheme != "https" {
            last
        } else {
            i
        };
        if !valid_optional_port(&host[i..]) {
            return Err(format!(
                "invalid port {:?} after host",
                String::from_utf8_lossy(&host[i..])
            ));
        }
    }
    unescape(host, Mode::Host)
}

fn valid_userinfo(s: &[u8]) -> bool {
    s.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b))
}

fn get_scheme(raw: &[u8]) -> Result<(&[u8], &[u8]), String> {
    for (i, &c) in raw.iter().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i == 0 => return Ok((b"", raw)),
            b'0'..=b'9' | b'+' | b'-' | b'.' => {}
            b':' if i == 0 => return Err("missing protocol scheme".into()),
            b':' => return Ok((&raw[..i], &raw[i + 1..])),
            _ => return Ok((b"", raw)),
        }
    }
    Ok((b"", raw))
}

pub fn parse_request_uri(raw: &[u8]) -> Result<Url, String> {
    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("net/url: invalid control character in URL".into());
    }
    if raw.is_empty() {
        return Err("empty url".into());
    }
    let mut url = Url::default();
    if raw == b"*" {
        url.path = b"*".to_vec();
        return Ok(url);
    }
    let (scheme, mut rest) = get_scheme(raw)?;
    url.scheme = String::from_utf8_lossy(scheme).to_ascii_lowercase();
    if rest.ends_with(b"?") && rest.iter().filter(|&&b| b == b'?').count() == 1 {
        url.force_query = true;
        rest = &rest[..rest.len() - 1];
    } else if let Some(q) = rest.iter().position(|&b| b == b'?') {
        url.raw_query = rest[q + 1..].to_vec();
        rest = &rest[..q];
    }
    if !rest.starts_with(b"/") {
        if !url.scheme.is_empty() {
            url.opaque = rest.to_vec();
            return Ok(url);
        }
        return Err("invalid URI for request".into());
    }
    if !url.scheme.is_empty() && rest.starts_with(b"//") {
        let auth = &rest[2..];
        let (auth, tail) = match auth.iter().position(|&b| b == b'/') {
            Some(i) => (&auth[..i], &auth[i..]),
            None => (auth, &b""[..]),
        };
        rest = tail;
        let at = auth.iter().rposition(|&b| b == b'@');
        url.host = parse_host(&url.scheme, at.map_or(auth, |i| &auth[i + 1..]))?;
        if let Some(i) = at {
            let info = &auth[..i];
            if !valid_userinfo(info) {
                return Err("net/url: invalid userinfo".into());
            }
            for part in info.splitn(2, |&b| b == b':') {
                unescape(part, Mode::User)?;
            }
        }
    }
    url.path = unescape(rest, Mode::Path)?;
    if escape_path(&url.path) != rest {
        url.raw_path = rest.to_vec();
    }
    Ok(url)
}

impl Url {
    pub fn request_uri(&self) -> Vec<u8> {
        let mut out = if self.opaque.is_empty() {
            let p = if !self.raw_path.is_empty() && valid_encoded_path(&self.raw_path) {
                self.raw_path.clone()
            } else if self.path == b"*" {
                b"*".to_vec()
            } else {
                escape_path(&self.path)
            };
            if p.is_empty() { b"/".to_vec() } else { p }
        } else if self.opaque.starts_with(b"//") {
            [self.scheme.as_bytes(), b":", &self.opaque].concat()
        } else {
            self.opaque.clone()
        };
        if self.force_query || !self.raw_query.is_empty() {
            out.push(b'?');
            out.extend_from_slice(&self.raw_query);
        }
        out
    }
}

fn atoi_port(p: &[u8]) -> u16 {
    let mut v: u128 = 0;
    for &b in p {
        v = v * 10 + u128::from(b - b'0');
        if v > i64::MAX as u128 {
            return u16::MAX;
        }
    }
    v as u16
}

fn split_host_port(s: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = s.iter().rposition(|&b| b == b':')?;
    let (host, j, k) = if s.first() == Some(&b'[') {
        let end = s.iter().position(|&b| b == b']')?;
        if end + 1 != i {
            return None;
        }
        (&s[1..end], 1, end + 1)
    } else {
        let host = &s[..i];
        if host.contains(&b':') {
            return None;
        }
        (host, 0, 0)
    };
    if s[j..].contains(&b'[') || s[k..].contains(&b']') {
        return None;
    }
    Some((host, &s[i + 1..]))
}

fn unwrap_brackets(h: &[u8]) -> &[u8] {
    h.strip_prefix(b"[")
        .and_then(|x| x.strip_suffix(b"]"))
        .unwrap_or(h)
}

pub fn parse_authority(authority: &[u8], default_port: u16) -> Option<TargetAddr> {
    let (host, port) = match split_host_port(authority) {
        Some((h, p)) => (
            h,
            if p.iter().all(u8::is_ascii_digit) {
                atoi_port(p)
            } else {
                0
            },
        ),
        None => (authority, 0),
    };
    let port = if port == 0 { default_port } else { port };
    match parse_ip(unwrap_brackets(host)) {
        Some((IpAddr::V6(v6), None)) => Some(TargetAddr::Ip(SocketAddr::new(
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            port,
        ))),
        Some((ip, None)) => Some(TargetAddr::Ip(SocketAddr::new(ip, port))),
        Some((ip, Some(z))) => Some(TargetAddr::Domain(format!("{ip}%{z}"), port)),
        None if host.is_empty() => None,
        None => Some(TargetAddr::Domain(
            String::from_utf8_lossy(host).into_owned(),
            port,
        )),
    }
}

pub fn forwarded_source(h: &Header, source: SocketAddr) -> SocketAddr {
    for v in h.values("X-Forwarded-For") {
        for from in v.split(|&b| b == b',') {
            let from = String::from_utf8_lossy(from);
            if let Some((ip, _)) = parse_ip(unwrap_brackets(from.trim().as_bytes())) {
                let ip = match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    v4 => v4,
                };
                return SocketAddr::new(ip, source.port());
            }
        }
    }
    source
}

pub fn parse_basic_auth(v: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use base64::Engine;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const GO_STD: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    if v.len() < 6 || !v[..6].eq_ignore_ascii_case(b"Basic ") {
        return None;
    }
    let d = GO_STD.decode(&v[6..]).ok()?;
    let i = d.iter().position(|&b| b == b':')?;
    Some((d[..i].to_vec(), d[i + 1..].to_vec()))
}

pub fn status_text(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_uris_parse_and_reescape_like_go_net_url() {
        let uri = |s: &str| {
            parse_request_uri(s.as_bytes()).map(|u| String::from_utf8(u.request_uri()).unwrap())
        };
        let host =
            |s: &str| parse_request_uri(s.as_bytes()).map(|u| String::from_utf8(u.host).unwrap());
        assert_eq!(uri("http://h/x?y=1").unwrap(), "/x?y=1");
        assert_eq!(uri("http://h").unwrap(), "/");
        assert_eq!(uri("http://h/a\"b").unwrap(), "/a%22b");
        assert_eq!(uri("http://h/a#b").unwrap(), "/a%23b");
        assert_eq!(uri("http://h/a%2Fb").unwrap(), "/a%2Fb");
        assert_eq!(uri("http://h/a(b)").unwrap(), "/a(b)");
        assert_eq!(uri("http://h/x?").unwrap(), "/x?");
        assert_eq!(uri("http://h/\u{e9}").unwrap(), "/%C3%A9");
        assert_eq!(uri("example.com:80").unwrap(), "80");
        assert_eq!(uri("/x").unwrap(), "/x");
        assert_eq!(uri("*").unwrap(), "*");
        assert_eq!(host("HTTP://u:p@h:1/").unwrap(), "h:1");
        assert_eq!(
            host("http://[fe80::1%25eth0]:1/").unwrap(),
            "[fe80::1%eth0]:1"
        );
        assert_eq!(host("http://a%C3%A9b/").unwrap(), "a\u{e9}b");
        assert!(parse_request_uri(b"http://a%41b/").is_err());
        assert_eq!(parse_request_uri(b"http://h/x").unwrap().scheme, "http");
        assert_eq!(parse_request_uri(b"HTTP://h/x").unwrap().scheme, "http");
        for bad in [
            "",
            "x\ty",
            "127.0.0.1:80/x",
            ":x",
            "http://h/%zz",
            "http://h:x/",
            "http://a:1:2/",
            "http://[::1/",
            "http://[1.2.3.4]/",
            "http://a[b]/",
            "http://a b/",
            "http://a%01/",
            "http://u\u{e9}@h/",
            "http://h%zz/",
        ] {
            assert!(parse_request_uri(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn authorities_resolve_like_sing_parse_socksaddr() {
        let a = |s: &str, d| parse_authority(s.as_bytes(), d).map(|t| t.to_string());
        assert_eq!(a("1.2.3.4", 443).as_deref(), Some("1.2.3.4:443"));
        assert_eq!(a("1.2.3.4:0", 80).as_deref(), Some("1.2.3.4:80"));
        assert_eq!(a("h:", 80).as_deref(), Some("h:80"));
        assert_eq!(a("h:65537", 80).as_deref(), Some("h:1"));
        assert_eq!(a("h:65536", 80).as_deref(), Some("h:80"));
        assert_eq!(a("h:99999999999999999999", 80).as_deref(), Some("h:65535"));
        assert_eq!(a("[::ffff:1.2.3.4]:5", 80).as_deref(), Some("1.2.3.4:5"));
        assert_eq!(a("[::1]", 443).as_deref(), Some("[::1]:443"));
        assert_eq!(a("a:b:c", 443).as_deref(), Some("a:b:c:443"));
        assert_eq!(a("", 443), None);
        assert_eq!(a(":5", 443), None);
    }

    #[test]
    fn headers_canonicalize_trim_and_drop_hop_by_hop_like_net_http() {
        assert_eq!(read_header_key(b"x-a").as_deref(), Some("X-A"));
        assert_eq!(read_header_key(b"x a").as_deref(), Some("x a"));
        assert_eq!(read_header_key(b"x\x01"), None);
        assert_eq!(read_header_key(b""), None);
        let mut h = Header::default();
        for (k, v) in [
            ("Connection", "X-Drop, keep-alive"),
            ("X-Drop", "1"),
            ("Te", "trailers"),
            ("Keep-Alive", "1"),
            ("Proxy-Authorization", "x"),
            ("Upgrade", "h2c"),
            ("X-Keep", " 2\r\n"),
        ] {
            h.add(k.into(), v.as_bytes().to_vec());
        }
        h.add("Bad Key".into(), b"1".to_vec());
        h.remove_hop_by_hop();
        let mut out = Vec::new();
        h.write_subset(&mut out, &[]);
        assert_eq!(out, b"X-Keep: 2\r\n");
        assert!(has_token(&[b"a, Keep-Alive ".to_vec()], "keep-alive"));
        assert!(!has_token(&[b"keep-alive2".to_vec()], "keep-alive"));
        let mut p = Header::default();
        p.add("Pragma".into(), b"no-cache".to_vec());
        p.fix_pragma();
        assert_eq!(p.get("cache-control"), b"no-cache");
    }

    #[test]
    fn basic_auth_and_versions_parse_like_net_http() {
        assert_eq!(
            parse_basic_auth(b"basic dTpwOnE="),
            Some((b"u".to_vec(), b"p:q".to_vec()))
        );
        assert_eq!(
            parse_basic_auth(b"Basic dTpw"),
            Some((b"u".to_vec(), b"p".to_vec()))
        );
        assert_eq!(parse_basic_auth(b"Basic  dTpw"), None);
        assert_eq!(parse_basic_auth(b"Basic dTo"), None);
        assert_eq!(parse_basic_auth(b"Basic dQ=="), None);
        assert_eq!(parse_basic_auth(b"Bearer dTpw"), None);
        assert_eq!(parse_http_version(b"HTTP/1.1"), Some((1, 1)));
        assert_eq!(parse_http_version(b"HTTP/9.0"), Some((9, 0)));
        for bad in ["HTTP/1.10", "http/1.1", "HTTP/1,1", "HTTP/+.1", "HTTP/1"] {
            assert_eq!(parse_http_version(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(host_header(b"[fe80::1%eth0]:1"), b"[fe80::1]:1");
        assert_eq!(host_header(b"a b"), b"");
    }
}
