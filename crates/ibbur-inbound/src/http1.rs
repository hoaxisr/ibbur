use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::task::JoinHandle;

use ibbur_proto::TargetAddr;
use ibbur_proto::config::InboundConfig;
use ibbur_proto::gohttp::{self, Header, Url};

use crate::pipe::{Closer, End, pipe};
use crate::relay::{InboundRuntime, relay_tcp};

const MAX_HEADER_BYTES: usize = 1 << 20;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DISCARD: u64 = 256 << 10;
const DISCARD_TIMEOUT: Duration = Duration::from_secs(5);
const BUF: usize = 4096;
const COPY: usize = 32 * 1024;

enum ReadErr {
    Closed,
    Timeout,
    TooLarge,
    Bad(String),
}

impl From<io::Error> for ReadErr {
    fn from(e: io::Error) -> Self {
        ReadErr::Bad(e.to_string())
    }
}

struct Rd<R> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    limit: Option<usize>,
    deadline: Option<tokio::time::Instant>,
}

impl<R: AsyncRead + Unpin> Rd<R> {
    fn new(r: R, initial: Vec<u8>) -> Self {
        Self {
            r,
            buf: initial,
            pos: 0,
            limit: None,
            deadline: None,
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.buf.capacity() > 4 * BUF && self.buf.len() - self.pos <= BUF {
            self.buf.drain(..self.pos);
            self.pos = 0;
            self.buf.shrink_to(BUF);
        } else if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    fn take(&mut self) -> Vec<u8> {
        let v = self.buffered().to_vec();
        self.buf = Vec::new();
        self.pos = 0;
        v
    }

    async fn raw_read(&mut self, out: &mut [u8]) -> Result<usize, ReadErr> {
        Ok(match self.deadline {
            Some(d) => tokio::time::timeout_at(d, self.r.read(out))
                .await
                .map_err(|_| ReadErr::Timeout)??,
            None => self.r.read(out).await?,
        })
    }

    async fn fill(&mut self) -> Result<usize, ReadErr> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
            self.buf.shrink_to(BUF);
        }
        let free = BUF - bufio_tail(&self.buf);
        let want = match self.limit {
            Some(0) => return Err(ReadErr::TooLarge),
            Some(l) => free.min(l),
            None => free,
        };
        let mut tmp = [0u8; BUF];
        let n = self.raw_read(&mut tmp[..want]).await?;
        self.buf.extend_from_slice(&tmp[..n]);
        if let Some(l) = &mut self.limit {
            *l -= n;
        }
        Ok(n)
    }

    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, ReadErr> {
        let mut from = 0;
        loop {
            if let Some(i) = self.buffered()[from..].iter().position(|&b| b == b'\n') {
                let i = from + i;
                let mut line = self.buffered()[..i].to_vec();
                self.consume(i + 1);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            from = self.buffered().len();
            match self.fill().await {
                Ok(0) => {
                    let line = self.take();
                    return Ok((bufio_tail(&line) != 0).then_some(line));
                }
                Ok(_) => {}
                Err(ReadErr::Timeout | ReadErr::TooLarge) if bufio_tail(self.buffered()) != 0 => {
                    return Ok(Some(self.take()));
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn peek(&mut self, n: usize) -> Result<&[u8], ReadErr> {
        while self.buffered().len() < n {
            if self.fill().await? == 0 {
                break;
            }
        }
        let b = self.buffered();
        Ok(&b[..n.min(b.len())])
    }

    async fn read_some(&mut self, out: &mut [u8]) -> Result<usize, ReadErr> {
        if self.buffered().is_empty() {
            if out.len() >= BUF && self.limit.is_none() {
                return self.raw_read(out).await;
            }
            if self.fill().await? == 0 {
                return Ok(0);
            }
        }
        let n = out.len().min(self.buffered().len());
        out[..n].copy_from_slice(&self.buffered()[..n]);
        self.consume(n);
        Ok(n)
    }
}

fn bufio_tail(line: &[u8]) -> usize {
    let mut pos = 0;
    while line.len() - pos >= BUF {
        pos += if line[pos + BUF - 1] == b'\r' {
            BUF - 1
        } else {
            BUF
        };
    }
    line.len() - pos
}

fn trim(v: &[u8]) -> &[u8] {
    gohttp::trim_ows(v)
}

async fn read_mime_header<R: AsyncRead + Unpin>(rd: &mut Rd<R>) -> Result<Header, ReadErr> {
    let mut h = Header::default();
    if matches!(rd.peek(1).await, Ok(b) if matches!(b.first(), Some(b' ' | b'\t'))) {
        loop {
            let b = rd.buffered();
            if b.contains(&b'\n') || b.len() >= BUF || !matches!(rd.fill().await, Ok(1..)) {
                return Err(ReadErr::Bad("malformed MIME header initial line".into()));
            }
        }
    }
    loop {
        let line = rd
            .read_line()
            .await?
            .ok_or(ReadErr::Bad("unexpected EOF".into()))?;
        if line.is_empty() {
            return Ok(h);
        }
        if !line.contains(&b':') {
            return Err(ReadErr::Bad("malformed MIME header: missing colon".into()));
        }
        let b = rd.buffered();
        let kv = if b.len() > 1
            && (b[0].is_ascii_alphabetic() || b[0] == b'\n' || (b[0] == b'\r' && b[1] == b'\n'))
        {
            trim(&line).to_vec()
        } else {
            let mut kv = trim(&line).to_vec();
            loop {
                let mut n = 0;
                while matches!(rd.peek(1).await, Ok(b) if matches!(b.first(), Some(b' ' | b'\t'))) {
                    rd.consume(1);
                    n += 1;
                }
                if n == 0 {
                    break;
                }
                let more = rd
                    .read_line()
                    .await?
                    .ok_or(ReadErr::Bad("unexpected EOF".into()))?;
                kv.push(b' ');
                kv.extend_from_slice(trim(&more));
            }
            kv
        };
        let i = kv.iter().position(|&b| b == b':').unwrap_or(kv.len());
        let (k, v) = (&kv[..i], kv.get(i + 1..).unwrap_or_default());
        let key = gohttp::read_header_key(k)
            .ok_or_else(|| ReadErr::Bad("malformed MIME header line".into()))?;
        if v.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            return Err(ReadErr::Bad("malformed MIME header line".into()));
        }
        let s = v
            .iter()
            .position(|&c| c != b' ' && c != b'\t')
            .unwrap_or(v.len());
        h.add(key, v[s..].to_vec());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    None,
    Fixed(u64),
    Chunked {
        n: u64,
        check_end: bool,
        excess: i64,
    },
    UntilEof,
    Done,
    Failed,
}

fn proto_at_least_11(maj: u8, min: u8) -> bool {
    maj > 1 || (maj == 1 && min >= 1)
}

fn should_close(maj: u8, min: u8, h: &mut Header, remove: bool) -> bool {
    if maj < 1 {
        return true;
    }
    let conv = h.values("Connection");
    let has_close = gohttp::has_token(conv, "close");
    if maj == 1 && min == 0 {
        return has_close || !gohttp::has_token(conv, "keep-alive");
    }
    if has_close && remove {
        h.del("Connection");
    }
    has_close
}

fn body_allowed(code: i32) -> bool {
    !((100..=199).contains(&code) || code == 204 || code == 304)
}

struct Transfer {
    body: Body,
    content_length: i64,
    chunked: bool,
    close: bool,
    trailer: Option<Header>,
}

fn parse_content_length(v: &[u8]) -> Result<i64, String> {
    let v = gohttp::trim_ows(v);
    let v = v.trim_ascii();
    if v.is_empty() {
        return Err("invalid empty Content-Length".into());
    }
    if !v.iter().all(u8::is_ascii_digit) {
        return Err(format!(
            "bad Content-Length {:?}",
            String::from_utf8_lossy(v)
        ));
    }
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n <= i64::MAX as u64)
        .map(|n| n as i64)
        .ok_or_else(|| format!("bad Content-Length {:?}", String::from_utf8_lossy(v)))
}

fn read_transfer(
    h: &mut Header,
    maj: u8,
    min: u8,
    response: Option<(i32, bool)>,
    req_close: bool,
) -> Result<Transfer, String> {
    let (maj, min) = if maj == 0 && min == 0 {
        (1, 1)
    } else {
        (maj, min)
    };
    let mut close = match response {
        Some(_) => should_close(maj, min, h, true),
        None => req_close,
    };
    let mut chunked = false;
    if let Some(te) = h.0.remove("Transfer-Encoding")
        && proto_at_least_11(maj, min)
    {
        if te.len() != 1 {
            return Err("too many transfer encodings".into());
        }
        if !te[0].eq_ignore_ascii_case(b"chunked") {
            return Err("unsupported transfer encoding".into());
        }
        chunked = true;
    }
    let (status, head) = response.unwrap_or((200, false));
    let cls = h.0.get("Content-Length").cloned().unwrap_or_default();
    if cls.len() > 1 {
        let first = cls[0].trim_ascii().to_vec();
        if cls[1..].iter().any(|c| c.trim_ascii() != first.as_slice()) {
            return Err("http: message cannot contain multiple Content-Length headers".into());
        }
        h.0.insert("Content-Length".into(), vec![first]);
    }
    let n = match h.0.get("Content-Length").and_then(|v| v.first()) {
        Some(v) => Some(parse_content_length(v)?),
        None => None,
    };
    let real = if response.is_some() && head || status / 100 == 1 || status == 204 || status == 304
    {
        0
    } else if chunked {
        h.del("Content-Length");
        -1
    } else if let Some(n) = n {
        n
    } else {
        h.del("Content-Length");
        if response.is_none() { 0 } else { -1 }
    };
    let content_length = if response.is_some() && head {
        n.unwrap_or(-1)
    } else {
        real
    };
    let trailer = match h.0.get("Trailer").cloned() {
        Some(vv) if chunked => {
            h.del("Trailer");
            let mut t = Header::default();
            for v in vv {
                for k in v.split(|&b| b == b',') {
                    let k = String::from_utf8_lossy(k.trim_ascii()).into_owned();
                    if k.is_empty() {
                        continue;
                    }
                    let k = gohttp::canonical_header_key(&k);
                    if matches!(
                        k.as_str(),
                        "Transfer-Encoding" | "Trailer" | "Content-Length"
                    ) {
                        return Err(format!("bad trailer key {k:?}"));
                    }
                    t.0.insert(k, Vec::new());
                }
            }
            (!t.0.is_empty()).then_some(t)
        }
        _ => None,
    };
    if response.is_some() && real == -1 && !chunked && body_allowed(status) {
        close = true;
    }
    let body = if chunked {
        if response.is_some() && (head || !body_allowed(status)) {
            Body::None
        } else {
            Body::Chunked {
                n: 0,
                check_end: false,
                excess: 0,
            }
        }
    } else if real == 0 {
        Body::None
    } else if real > 0 {
        Body::Fixed(real as u64)
    } else if close {
        Body::UntilEof
    } else {
        Body::None
    };
    Ok(Transfer {
        body,
        content_length,
        chunked,
        close,
        trailer,
    })
}

struct Request {
    method: String,
    url: Url,
    maj: u8,
    min: u8,
    header: Header,
    host: Vec<u8>,
    close: bool,
    t: Transfer,
}

impl Request {
    fn is_10(&self) -> bool {
        self.maj == 1 && self.min == 0
    }

    fn keep_alive(&self) -> bool {
        if self.is_10() {
            return gohttp::has_token(self.header.values("Connection"), "keep-alive")
                || gohttp::has_token(self.header.values("Proxy-Connection"), "keep-alive");
        }
        !self.close && !gohttp::has_token(self.header.values("Proxy-Connection"), "close")
    }

    fn is_upgrade(&self) -> bool {
        !self.header.get("Upgrade").is_empty()
            && gohttp::has_token(self.header.values("Connection"), "upgrade")
    }
}

async fn read_request<R: AsyncRead + Unpin>(rd: &mut Rd<R>) -> Result<Request, ReadErr> {
    let Some(line) = rd.read_line().await? else {
        return Err(ReadErr::Closed);
    };
    let bad = |m: &str| ReadErr::Bad(m.to_string());
    let mut parts = line.splitn(2, |&b| b == b' ');
    let method = parts.next().unwrap_or_default();
    let rest = parts.next().ok_or_else(|| bad("malformed HTTP request"))?;
    let sp = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or_else(|| bad("malformed HTTP request"))?;
    let (uri, proto) = (&rest[..sp], &rest[sp + 1..]);
    if method.is_empty() || !method.iter().all(|&b| gohttp::token_byte(b)) {
        return Err(bad("invalid method"));
    }
    let method = String::from_utf8_lossy(method).into_owned();
    let (maj, min) =
        gohttp::parse_http_version(proto).ok_or_else(|| bad("malformed HTTP version"))?;
    let just_authority = method == "CONNECT" && !uri.starts_with(b"/");
    let raw = if just_authority {
        [b"http://".as_slice(), uri].concat()
    } else {
        uri.to_vec()
    };
    let mut url = gohttp::parse_request_uri(&raw).map_err(ReadErr::Bad)?;
    if just_authority {
        url.scheme.clear();
    }
    let mut header = read_mime_header(rd).await?;
    if header.0.get("Host").is_some_and(|v| v.len() > 1) {
        return Err(bad("too many Host headers"));
    }
    let host = if url.host.is_empty() {
        header.get("Host").to_vec()
    } else {
        url.host.clone()
    };
    header.fix_pragma();
    let close = should_close(maj, min, &mut header, false);
    let t = read_transfer(&mut header, maj, min, None, close).map_err(ReadErr::Bad)?;
    let close = t.close;
    Ok(Request {
        method,
        url,
        maj,
        min,
        header,
        host,
        close,
        t,
    })
}

struct Response {
    status: Vec<u8>,
    code: i32,
    header: Header,
    t: Transfer,
}

async fn read_response<R: AsyncRead + Unpin>(
    rd: &mut Rd<R>,
    head: bool,
) -> Result<Response, String> {
    rd.limit = Some(MAX_HEADER_BYTES);
    let r = read_response_inner(rd, head).await;
    rd.limit = None;
    r
}

async fn read_response_inner<R: AsyncRead + Unpin>(
    rd: &mut Rd<R>,
    head: bool,
) -> Result<Response, String> {
    let fail = |e: ReadErr| match e {
        ReadErr::Bad(m) => m,
        _ => "unexpected EOF".to_string(),
    };
    let line = rd
        .read_line()
        .await
        .map_err(fail)?
        .ok_or("unexpected EOF")?;
    let sp = line
        .iter()
        .position(|&b| b == b' ')
        .ok_or("malformed HTTP response")?;
    let (proto, status) = (&line[..sp], &line[sp + 1..]);
    let status = &status[status
        .iter()
        .position(|&b| b != b' ')
        .unwrap_or(status.len())..];
    let code = &status[..status
        .iter()
        .position(|&b| b == b' ')
        .unwrap_or(status.len())];
    let code: i32 = (code.len() == 3)
        .then(|| std::str::from_utf8(code).ok()?.parse().ok())
        .flatten()
        .filter(|&c| c >= 0)
        .ok_or("malformed HTTP status code")?;
    let (maj, min) = gohttp::parse_http_version(proto).ok_or("malformed HTTP version")?;
    let mut header = read_mime_header(rd).await.map_err(fail)?;
    header.fix_pragma();
    let t = read_transfer(&mut header, maj, min, Some((code, head)), false)?;
    Ok(Response {
        status: status.to_vec(),
        code,
        header,
        t,
    })
}

async fn read_body<R: AsyncRead + Unpin>(
    rd: &mut Rd<R>,
    body: &mut Body,
    trailer: &mut Option<Header>,
    out: &mut [u8],
) -> Result<usize, String> {
    let e = |e: ReadErr| match e {
        ReadErr::Bad(m) => m,
        _ => "unexpected EOF".to_string(),
    };
    match *body {
        Body::None | Body::Done => Ok(0),
        Body::UntilEof => {
            let n = rd.read_some(out).await.map_err(e)?;
            if n == 0 {
                *body = Body::Done;
            }
            Ok(n)
        }
        Body::Fixed(left) => {
            let want = (out.len() as u64).min(left) as usize;
            let n = rd.read_some(&mut out[..want]).await.map_err(e)?;
            if n == 0 {
                return Err("unexpected EOF".into());
            }
            *body = if left == n as u64 {
                Body::Done
            } else {
                Body::Fixed(left - n as u64)
            };
            Ok(n)
        }
        Body::Failed => Err("body read after error".into()),
        Body::Chunked { .. } => {
            let mut got = 0;
            match read_chunked(rd, body, trailer, out, &mut got).await {
                Ok(()) => Ok(got),
                Err(err) if got > 0 => {
                    log::debug!("http body: {err}");
                    *body = Body::Failed;
                    Ok(got)
                }
                Err(err) => {
                    *body = Body::Failed;
                    Err(err)
                }
            }
        }
    }
}

async fn read_chunked<R: AsyncRead + Unpin>(
    rd: &mut Rd<R>,
    body: &mut Body,
    trailer: &mut Option<Header>,
    out: &mut [u8],
    got: &mut usize,
) -> Result<(), String> {
    let e = |e: ReadErr| match e {
        ReadErr::Bad(m) => m,
        _ => "unexpected EOF".to_string(),
    };
    loop {
        let Body::Chunked {
            n,
            check_end,
            excess,
        } = *body
        else {
            return Ok(());
        };
        if check_end {
            if *got > 0 && rd.buffered().len() < 2 {
                return Ok(());
            }
            if rd.peek(2).await.map_err(e)? != b"\r\n" {
                return Err(if rd.buffered().len() < 2 {
                    "unexpected EOF".into()
                } else {
                    "malformed chunked encoding".into()
                });
            }
            rd.consume(2);
            *body = Body::Chunked {
                n,
                check_end: false,
                excess,
            };
            continue;
        }
        if n == 0 {
            if *got > 0 && !rd.buffered().contains(&b'\n') {
                return Ok(());
            }
            let raw = read_chunk_line(rd).await?;
            let end = raw
                .iter()
                .rposition(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .map_or(0, |i| i + 1);
            let line = &raw[..end];
            let line = &line[..line.iter().position(|&b| b == b';').unwrap_or(line.len())];
            let size = parse_hex(line)?;
            let excess = excess
                .wrapping_add(raw.len() as i64 + 2)
                .wrapping_sub((size as i64).wrapping_mul(2).wrapping_add(16))
                .max(0);
            if excess > 16 * 1024 && size != 0 {
                return Err("chunked encoding contains too much non-data".into());
            }
            if size == 0 {
                read_trailer(rd, trailer).await?;
                *body = Body::Done;
                return Ok(());
            }
            *body = Body::Chunked {
                n: size,
                check_end: false,
                excess,
            };
            continue;
        }
        if *got == out.len() {
            return Ok(());
        }
        let want = ((out.len() - *got) as u64).min(n) as usize;
        let r = rd.read_some(&mut out[*got..*got + want]).await.map_err(e)?;
        if r == 0 {
            return Err("unexpected EOF".into());
        }
        *got += r;
        let left = n - r as u64;
        *body = Body::Chunked {
            n: left,
            check_end: left == 0,
            excess,
        };
    }
}

async fn read_chunk_line<R: AsyncRead + Unpin>(rd: &mut Rd<R>) -> Result<Vec<u8>, String> {
    loop {
        if let Some(i) = rd.buffered().iter().position(|&b| b == b'\n') {
            if i >= BUF {
                return Err("header line too long".into());
            }
            let p = rd.buffered()[..=i].to_vec();
            rd.consume(i + 1);
            return match p.iter().position(|&b| b == b'\r') {
                None => Err("chunked line ends with bare LF".into()),
                Some(c) if c != p.len() - 2 => Err("invalid CR in chunked line".into()),
                Some(_) => Ok(p[..p.len() - 2].to_vec()),
            };
        }
        if rd.buffered().len() >= BUF {
            return Err("header line too long".into());
        }
        match rd.fill().await {
            Ok(0) | Err(_) => return Err("unexpected EOF".into()),
            Ok(_) => {}
        }
    }
}

fn parse_hex(v: &[u8]) -> Result<u64, String> {
    if v.is_empty() {
        return Err("empty hex number for chunk length".into());
    }
    let mut n: u64 = 0;
    for (i, &b) in v.iter().enumerate() {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err("invalid byte in chunk length".into()),
        };
        if i == 16 {
            return Err("http chunk length too large".into());
        }
        n = n << 4 | u64::from(d);
    }
    Ok(n)
}

async fn read_trailer<R: AsyncRead + Unpin>(
    rd: &mut Rd<R>,
    trailer: &mut Option<Header>,
) -> Result<(), String> {
    let e = |e: ReadErr| match e {
        ReadErr::Bad(m) => m,
        _ => "http: unexpected EOF reading trailer".to_string(),
    };
    let p = rd.peek(2).await.map_err(e)?;
    if p == b"\r\n" {
        rd.consume(2);
        return Ok(());
    }
    if p.len() < 2 {
        return Err("http: unexpected EOF reading trailer".into());
    }
    let mut size = 4;
    loop {
        let p = rd.peek(size).await.map_err(e)?;
        if p.ends_with(b"\r\n\r\n") {
            break;
        }
        if p.len() < size || size >= BUF {
            return Err("http: suspiciously long trailer after chunked body".into());
        }
        size += 1;
    }
    let h = read_mime_header(rd).await.map_err(e)?;
    if let Some(t) = trailer {
        t.0.extend(h.0);
    }
    Ok(())
}

async fn write_chunked_body<R, W>(
    rd: &mut Rd<R>,
    body: &mut Body,
    trailer: &mut Option<Header>,
    w: &mut W,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY];
    loop {
        let n = read_body(rd, body, trailer, &mut buf).await?;
        if n == 0 {
            break;
        }
        let mut out = format!("{n:x}\r\n").into_bytes();
        out.extend_from_slice(&buf[..n]);
        out.extend_from_slice(b"\r\n");
        w.write_all(&out).await.map_err(|e| e.to_string())?;
    }
    let mut out = b"0\r\n".to_vec();
    if let Some(t) = trailer {
        t.write_subset(&mut out, &[]);
    }
    out.extend_from_slice(b"\r\n");
    w.write_all(&out).await.map_err(|e| e.to_string())
}

async fn copy_body<R, W>(
    rd: &mut Rd<R>,
    body: &mut Body,
    w: &mut W,
    limit: Option<u64>,
) -> Result<u64, String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY];
    let mut total = 0u64;
    let mut none = None;
    loop {
        let cap = limit.map_or(COPY as u64, |l| (l - total).min(COPY as u64)) as usize;
        if cap == 0 {
            break;
        }
        let n = read_body(rd, body, &mut none, &mut buf[..cap]).await?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        total += n as u64;
    }
    Ok(total)
}

async fn copy_fixed<R, W>(
    rd: &mut Rd<R>,
    body: &mut Body,
    w: &mut W,
    limit: u64,
) -> Result<u64, String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; BUF];
    let mut fill = 0;
    let mut total = 0u64;
    let mut none = None;
    loop {
        if fill == BUF {
            w.write_all(&buf).await.map_err(|e| e.to_string())?;
            fill = 0;
        }
        let cap = ((BUF - fill) as u64).min(limit - total) as usize;
        if cap == 0 {
            break;
        }
        let n = read_body(rd, body, &mut none, &mut buf[fill..fill + cap]).await?;
        if n == 0 {
            break;
        }
        fill += n;
        total += n as u64;
    }
    if fill > 0 {
        w.write_all(&buf[..fill]).await.map_err(|e| e.to_string())?;
    }
    Ok(total)
}

fn request_head(req: &Request) -> Result<Vec<u8>, String> {
    let host = gohttp::host_header(&req.host);
    let ruri = req.url.request_uri();
    if ruri.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err("net/http: can't write control character in Request.URL".into());
    }
    let mut out = [
        req.method.as_bytes(),
        b" ",
        &ruri,
        b" HTTP/1.1\r\nHost: ",
        &host,
        b"\r\n",
    ]
    .concat();
    let ua = if req.header.has("User-Agent") {
        req.header.get("User-Agent").to_vec()
    } else {
        b"Go-http-client/1.1".to_vec()
    };
    if !ua.is_empty() {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(&gohttp::header_value(&ua));
        out.extend_from_slice(b"\r\n");
    }
    let cl = match req.t.body {
        Body::None => 0,
        _ => req.t.content_length,
    };
    if req.t.chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        if let Some(t) = &req.t.trailer {
            let keys: Vec<&str> = t.0.keys().map(String::as_str).collect();
            out.extend_from_slice(format!("Trailer: {}\r\n", keys.join(",")).as_bytes());
        }
    } else if cl > 0 || (cl == 0 && matches!(req.method.as_str(), "POST" | "PUT" | "PATCH")) {
        out.extend_from_slice(format!("Content-Length: {cl}\r\n").as_bytes());
    }
    req.header.write_subset(
        &mut out,
        &[
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ],
    );
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

async fn write_request<R, W>(
    head: &[u8],
    req_body: &mut Body,
    chunked: bool,
    trailer: &mut Option<Header>,
    rd: &mut Rd<R>,
    w: &mut W,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    w.write_all(head).await.map_err(|e| e.to_string())?;
    match *req_body {
        Body::None | Body::Done => {}
        _ if chunked => write_chunked_body(rd, req_body, trailer, w).await?,
        Body::Fixed(n) => {
            let got = copy_fixed(rd, req_body, w, n).await?;
            if got != n {
                return Err(format!("http: ContentLength={n} with Body length {got}"));
            }
        }
        _ => {
            copy_body(rd, req_body, w, None).await?;
        }
    }
    w.flush().await.map_err(|e| e.to_string())
}

struct RespHead<'a> {
    maj: u8,
    min: u8,
    code: i32,
    status: &'a [u8],
    header: &'a Header,
    content_length: i64,
    chunked: bool,
    close: bool,
    method_sends_zero: bool,
    trailer: Option<&'a Header>,
}

fn response_head(r: RespHead<'_>) -> Vec<u8> {
    let RespHead {
        maj,
        min,
        code,
        status,
        header,
        content_length,
        chunked,
        close,
        method_sends_zero,
        trailer,
    } = r;
    let prefix = format!("{code} ");
    let text: Vec<u8> = if status.is_empty() {
        let t = gohttp::status_text(code as u16);
        if t.is_empty() {
            format!("status code {code}").into_bytes()
        } else {
            t.as_bytes().to_vec()
        }
    } else {
        status
            .strip_prefix(prefix.as_bytes())
            .unwrap_or(status)
            .to_vec()
    };
    let mut out = format!("HTTP/{maj}.{min} {code:03} ").into_bytes();
    out.extend_from_slice(&text);
    out.extend_from_slice(b"\r\n");
    if close && !gohttp::has_token(header.values("Connection"), "close") {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    let sent_cl = !chunked && (content_length > 0 || (content_length == 0 && method_sends_zero));
    if sent_cl {
        out.extend_from_slice(format!("Content-Length: {content_length}\r\n").as_bytes());
    } else if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    if chunked && let Some(t) = trailer {
        let keys: Vec<&str> = t.0.keys().map(String::as_str).collect();
        out.extend_from_slice(format!("Trailer: {}\r\n", keys.join(",")).as_bytes());
    }
    header.write_subset(
        &mut out,
        &["Content-Length", "Transfer-Encoding", "Trailer"],
    );
    if content_length == 0 && !chunked && !sent_cl && body_allowed(code) {
        out.extend_from_slice(b"Content-Length: 0\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn reject_bytes(req: Option<&Request>, code: u16, keep_alive: bool) -> Vec<u8> {
    let body = format!("{}\n", gohttp::status_text(code));
    let mut h = Header::default();
    h.set("Content-Type", b"text/plain; charset=utf-8");
    if code == 407 {
        h.set(
            "Proxy-Authenticate",
            b"Basic realm=\"sing-box\", charset=\"UTF-8\"",
        );
    }
    let (maj, min) = req.map_or((1, 1), |r| (r.maj, r.min));
    if keep_alive && maj == 1 && min == 0 {
        h.set("Connection", b"keep-alive");
        h.set("Proxy-Connection", b"keep-alive");
    }
    let method = req.map_or("", |r| r.method.as_str());
    let head = method == "HEAD";
    let mut out = response_head(RespHead {
        maj,
        min,
        code: i32::from(code),
        status: b"",
        header: &h,
        content_length: body.len() as i64,
        chunked: false,
        close: !keep_alive,
        method_sends_zero: false,
        trailer: None,
    });
    if !head {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

struct Upstream {
    rd: Rd<ReadHalf<End>>,
    wr: WriteHalf<End>,
    pipe: Closer,
    user: Option<String>,
    source: SocketAddr,
    dest: TargetAddr,
    task: JoinHandle<()>,
}

enum Next {
    Continue,
    Close,
    Connect(TargetAddr, SocketAddr, Option<String>),
    Upgrade,
}

struct Conn<'a> {
    rd: Rd<OwnedReadHalf>,
    wr: OwnedWriteHalf,
    peer: SocketAddr,
    cfg: &'a InboundConfig,
    rt: Arc<InboundRuntime>,
    upstream: Option<Upstream>,
}

pub(crate) async fn serve(
    stream: TcpStream,
    initial: Vec<u8>,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let (r, w) = stream.into_split();
    let mut c = Conn {
        rd: Rd::new(r, initial),
        wr: w,
        peer,
        cfg,
        rt,
        upstream: None,
    };
    c.rd.deadline = Some(tokio::time::Instant::now() + IDLE_TIMEOUT);
    let peeked = c.rd.peek(3).await.map(|b| b.len()).unwrap_or(0);
    c.rd.deadline = None;
    if peeked < 3 {
        return Ok(());
    }
    loop {
        match c.serve_request().await? {
            Next::Continue => continue,
            Next::Close => return Ok(()),
            Next::Upgrade => return c.relay_upgrade().await,
            Next::Connect(dest, source, user) => {
                c.upstream = None;
                let Conn {
                    mut rd,
                    wr,
                    cfg,
                    rt,
                    ..
                } = c;
                let leftover = rd.take();
                let stream = rd.r.reunite(wr)?;
                return relay_tcp(
                    rt,
                    &cfg.tag,
                    &cfg.inbound_type,
                    source,
                    stream,
                    dest,
                    (!leftover.is_empty()).then_some(leftover),
                    user.as_deref(),
                )
                .await;
            }
        }
    }
}

fn response_has_body(head: bool, code: i32) -> bool {
    !head && code >= 200 && code != 204 && code != 304
}

impl Conn<'_> {
    async fn reject(&mut self, req: &mut Request, keep_alive: bool, code: u16) -> Result<Next> {
        let mut keep_alive = keep_alive;
        if keep_alive && !matches!(req.t.body, Body::None) {
            keep_alive = self.discard_body(req).await;
        }
        self.wr
            .write_all(&reject_bytes(Some(req), code, keep_alive))
            .await?;
        Ok(if keep_alive {
            Next::Continue
        } else {
            Next::Close
        })
    }

    async fn discard_body(&mut self, req: &mut Request) -> bool {
        let mut sink = tokio::io::sink();
        let r = tokio::time::timeout(
            DISCARD_TIMEOUT,
            copy_body(&mut self.rd, &mut req.t.body, &mut sink, Some(MAX_DISCARD)),
        )
        .await;
        matches!(r, Ok(Ok(n)) if n < MAX_DISCARD) && matches!(req.t.body, Body::Done | Body::None)
    }

    async fn serve_request(&mut self) -> Result<Next> {
        self.rd.limit = Some(MAX_HEADER_BYTES);
        self.rd.deadline = Some(tokio::time::Instant::now() + IDLE_TIMEOUT);
        let read = read_request(&mut self.rd).await;
        self.rd.limit = None;
        self.rd.deadline = None;
        let mut req = match read {
            Err(ReadErr::Closed | ReadErr::Timeout) => return Ok(Next::Close),
            Err(ReadErr::TooLarge) => {
                let _ = self.wr.write_all(&reject_bytes(None, 431, false)).await;
                return Ok(Next::Close);
            }
            Err(ReadErr::Bad(m)) => {
                let _ = self.wr.write_all(&reject_bytes(None, 400, false)).await;
                return Err(anyhow!("read request: {m}"));
            }
            Ok(r) => r,
        };
        let mut user = None;
        if !self.cfg.users.is_empty() {
            let cred = gohttp::parse_basic_auth(req.header.get("Proxy-Authorization"));
            user = cred.and_then(|(u, p)| {
                self.cfg
                    .users
                    .iter()
                    .find(|x| {
                        bool::from(
                            x.username.as_bytes().ct_eq(&u[..])
                                & x.password.as_bytes().ct_eq(&p[..]),
                        )
                    })
                    .map(|x| x.username.clone())
            });
            if user.is_none() {
                log::error!(
                    "process connection from {}: authentication failed",
                    self.peer
                );
                let ka = req.keep_alive();
                return self.reject(&mut req, ka, 407).await;
            }
        }
        let source = gohttp::forwarded_source(&req.header, self.peer);
        if req.method == "CONNECT" {
            let authority = if req.url.host.is_empty() {
                req.host.clone()
            } else {
                req.url.host.clone()
            };
            let Some(dest) = gohttp::parse_authority(&authority, 443) else {
                let ka = req.keep_alive();
                return self.reject(&mut req, ka, 400).await;
            };
            self.wr
                .write_all(
                    format!(
                        "HTTP/{}.{} 200 Connection established\r\n\r\n",
                        req.maj, req.min
                    )
                    .as_bytes(),
                )
                .await?;
            return Ok(Next::Connect(dest, source, user));
        }
        let upgrade = req.is_upgrade();
        self.serve_forward(req, source, user, upgrade).await
    }

    fn open_upstream(&mut self, source: SocketAddr, dest: &TargetAddr, user: &Option<String>) {
        if let Some(u) = &self.upstream
            && (u.user != *user
                || u.source != source
                || u.dest != *dest
                || u.pipe.is_closed()
                || u.task.is_finished())
        {
            self.upstream = None;
        }
        if self.upstream.is_some() {
            return;
        }
        let (ours, theirs, closer) = pipe();
        let (r, w) = tokio::io::split(ours);
        let rt = Arc::clone(&self.rt);
        let tag = self.cfg.tag.clone();
        let kind = self.cfg.inbound_type.clone();
        let target = dest.clone();
        let u = user.clone();
        let task = tokio::spawn(async move {
            if let Err(e) =
                relay_tcp(rt, &tag, &kind, source, theirs, target, None, u.as_deref()).await
            {
                log::debug!("http forward upstream: {e:#}");
            }
        });
        self.upstream = Some(Upstream {
            rd: Rd::new(r, Vec::new()),
            wr: w,
            pipe: closer,
            user: user.clone(),
            source,
            dest: dest.clone(),
            task,
        });
    }

    async fn serve_forward(
        &mut self,
        mut req: Request,
        source: SocketAddr,
        user: Option<String>,
        upgrade: bool,
    ) -> Result<Next> {
        let dest = match req.url.scheme.as_str() {
            "http" | "ws" if !req.url.host.is_empty() => gohttp::parse_authority(&req.url.host, 80),
            _ => None,
        };
        let Some(dest) = dest else {
            let ka = req.keep_alive();
            return self.reject(&mut req, ka, 400).await;
        };
        let mut keep_alive = req.keep_alive();
        let proto = req.header.get("Upgrade").to_vec();
        req.header.remove_hop_by_hop();
        if upgrade {
            req.header.set("Connection", b"Upgrade");
            req.header.set("Upgrade", &proto);
        }
        if !req.header.has("User-Agent") {
            req.header.0.insert("User-Agent".into(), Vec::new());
        }
        self.open_upstream(source, &dest, &user);
        let head = request_head(&req);
        let is_head = req.method == "HEAD";
        let is_10 = req.is_10();
        let at11 = proto_at_least_11(req.maj, req.min);
        let has_body = !matches!(req.t.body, Body::None);
        let chunked = req.t.chunked;
        let sends_zero = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH");
        let (maj, min) = (req.maj, req.min);
        let mut body = req.t.body;
        let mut trailer = req.t.trailer.take();
        let Conn {
            rd, wr, upstream, ..
        } = self;
        let Some(up) = upstream.as_mut() else {
            return Ok(Next::Close);
        };
        let Upstream {
            rd: urd,
            wr: uwr,
            pipe: closer,
            ..
        } = up;
        let mut timed_out = false;
        let mut interim_failed = false;
        let outcome: Result<Outcome, String> = {
            let mut wfut = pin!(async {
                match &head {
                    Ok(h) => write_request(h, &mut body, chunked, &mut trailer, rd, uwr).await,
                    Err(e) => Err(e.clone()),
                }
            });
            let mut wres: Option<Result<(), String>> = None;
            let resp = loop {
                let r = {
                    let mut rfut = pin!(read_response(&mut *urd, is_head));
                    loop {
                        tokio::select! {
                            w = &mut wfut, if wres.is_none() => {
                                if w.is_err() {
                                    closer.close();
                                }
                                wres = Some(w);
                            }
                            r = &mut rfut => break r,
                        }
                    }
                };
                match r {
                    Ok(resp) if resp.code >= 200 || resp.code == 101 => break Ok(resp),
                    Ok(_) if is_10 => continue,
                    Ok(mut resp) => {
                        resp.header.remove_hop_by_hop();
                        let mut out = format!(
                            "HTTP/{maj}.{min} {} {}\r\n",
                            resp.code,
                            gohttp::status_text(resp.code as u16)
                        )
                        .into_bytes();
                        resp.header.write_subset(&mut out, &[]);
                        out.extend_from_slice(b"\r\n");
                        if let Err(e) = wr.write_all(&out).await {
                            interim_failed = true;
                            break Err(format!("write interim response: {e}"));
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            match resp {
                Err(e) if interim_failed => {
                    closer.close();
                    let _ = finish(&mut wfut, wres, closer, &mut timed_out).await;
                    Err(e)
                }
                Err(e) => {
                    closer.close();
                    let write_ok = finish(&mut wfut, wres, closer, &mut timed_out)
                        .await
                        .is_ok();
                    Ok(Outcome::BadGateway(e, write_ok))
                }
                Ok(resp) if resp.code == 101 => {
                    if !upgrade {
                        closer.close();
                        let _ = finish(&mut wfut, wres, closer, &mut timed_out).await;
                        Ok(Outcome::Drop)
                    } else {
                        let te = resp.t.chunked && (at11 || is_head);
                        let mut out = response_head(RespHead {
                            maj,
                            min,
                            code: resp.code,
                            status: &resp.status,
                            header: &resp.header,
                            content_length: if te { -1 } else { 0 },
                            chunked: te,
                            close: false,
                            method_sends_zero: sends_zero,
                            trailer: None,
                        });
                        if te && !is_head {
                            out.extend_from_slice(b"0\r\n\r\n");
                        }
                        let wrote = wr.write_all(&out).await;
                        if wrote.is_err() {
                            closer.close();
                        }
                        let fin = finish(&mut wfut, wres, closer, &mut timed_out).await;
                        match (wrote, fin) {
                            (Ok(()), Ok(())) => Ok(Outcome::Upgrade),
                            _ => Ok(Outcome::Drop),
                        }
                    }
                }
                Ok(mut resp) => {
                    let upstream_close = resp.t.close;
                    resp.header.remove_hop_by_hop();
                    let mut cl = resp.t.content_length;
                    let mut te = resp.t.chunked;
                    if cl == -1 && response_has_body(is_head, resp.code) {
                        if is_10 {
                            keep_alive = false;
                        } else {
                            te = true;
                        }
                    }
                    if keep_alive && is_10 {
                        resp.header.set("Connection", b"keep-alive");
                        resp.header.set("Proxy-Connection", b"keep-alive");
                    }
                    let mut hdr_close = !keep_alive;
                    if cl == -1 && !hdr_close && at11 && !te {
                        hdr_close = true;
                    }
                    let te = if is_head { te } else { at11 && te };
                    if te {
                        cl = -1;
                    }
                    let mut rtrailer = if te { resp.t.trailer.take() } else { None };
                    let out = response_head(RespHead {
                        maj,
                        min,
                        code: resp.code,
                        status: &resp.status,
                        header: &resp.header,
                        content_length: cl,
                        chunked: te,
                        close: hdr_close,
                        method_sends_zero: sends_zero,
                        trailer: rtrailer.as_ref(),
                    });
                    let mut rbody = resp.t.body;
                    let copy = async {
                        wr.write_all(&out).await.map_err(|e| e.to_string())?;
                        if is_head {
                            return Ok(());
                        }
                        if te {
                            write_chunked_body(urd, &mut rbody, &mut rtrailer, wr).await
                        } else if cl == -1 {
                            copy_body(urd, &mut rbody, wr, None).await.map(|_| ())
                        } else {
                            let n = copy_body(urd, &mut rbody, wr, Some(cl as u64)).await?;
                            copy_body(urd, &mut rbody, &mut tokio::io::sink(), None).await?;
                            if n != cl as u64 {
                                return Err(format!(
                                    "http: ContentLength={cl} with Body length {n}"
                                ));
                            }
                            Ok(())
                        }
                    };
                    let mut copy = pin!(copy);
                    let copied = loop {
                        tokio::select! {
                            r = &mut copy => break r,
                            w = &mut wfut, if wres.is_none() => {
                                if w.is_err() {
                                    closer.close();
                                }
                                wres = Some(w);
                            }
                        }
                    };
                    match copied {
                        Err(e) => {
                            closer.close();
                            let _ = finish(&mut wfut, wres, closer, &mut timed_out).await;
                            Err(e)
                        }
                        Ok(()) => {
                            let fin = finish(&mut wfut, wres, closer, &mut timed_out).await;
                            Ok(Outcome::Done(fin.is_ok(), upstream_close))
                        }
                    }
                }
            }
        };
        req.t.body = if timed_out && matches!(body, Body::Chunked { .. }) {
            Body::Failed
        } else {
            body
        };
        match outcome {
            Err(e) => {
                self.upstream = None;
                log::debug!("http forward: {e}");
                Ok(Next::Close)
            }
            Ok(Outcome::Drop) => {
                self.upstream = None;
                Ok(Next::Close)
            }
            Ok(Outcome::Upgrade) => Ok(Next::Upgrade),
            Ok(Outcome::BadGateway(e, write_ok)) => {
                self.upstream = None;
                log::debug!("http forward: read upstream response: {e}");
                if !keep_alive || (!write_ok && has_body) {
                    self.wr
                        .write_all(&reject_bytes(Some(&req), 502, false))
                        .await?;
                    return Ok(Next::Close);
                }
                req.t.body = Body::None;
                self.reject(&mut req, true, 502).await
            }
            Ok(Outcome::Done(write_ok, upstream_close)) => {
                if !write_ok {
                    self.upstream = None;
                    if keep_alive && has_body && !self.discard_body(&mut req).await {
                        keep_alive = false;
                    }
                } else if upstream_close {
                    self.upstream = None;
                }
                Ok(if keep_alive {
                    Next::Continue
                } else {
                    Next::Close
                })
            }
        }
    }

    async fn relay_upgrade(mut self) -> Result<()> {
        let Some(mut up) = self.upstream.take() else {
            return Ok(());
        };
        let client_left = self.rd.take();
        let up_left = up.rd.take();
        let Conn { rd, mut wr, .. } = self;
        let mut cr = rd.r;
        let Upstream {
            rd: urd,
            wr: mut uwr,
            task,
            ..
        } = up;
        let mut ur = urd.r;
        let a = async {
            if !client_left.is_empty() {
                uwr.write_all(&client_left).await?;
            }
            tokio::io::copy(&mut cr, &mut uwr).await?;
            uwr.shutdown().await
        };
        let b = async {
            if !up_left.is_empty() {
                wr.write_all(&up_left).await?;
            }
            tokio::io::copy(&mut ur, &mut wr).await?;
            wr.shutdown().await
        };
        tokio::select! {
            _ = a => {}
            _ = b => {}
        }
        drop(task);
        Ok(())
    }
}

enum Outcome {
    BadGateway(String, bool),
    Drop,
    Upgrade,
    Done(bool, bool),
}

async fn finish<F>(
    wfut: &mut std::pin::Pin<&mut F>,
    wres: Option<Result<(), String>>,
    pipe: &Closer,
    timed_out: &mut bool,
) -> Result<(), String>
where
    F: std::future::Future<Output = Result<(), String>>,
{
    match wres {
        Some(r) => r,
        None => match tokio::time::timeout(DISCARD_TIMEOUT, wfut.as_mut()).await {
            Ok(r) => r,
            Err(_) => {
                pipe.close();
                match tokio::time::timeout(Duration::ZERO, wfut.as_mut()).await {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Err("request body timeout".into()),
                    Err(_) => {
                        *timed_out = true;
                        Err("request body timeout".into())
                    }
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_lines_follow_bufio_pieces_including_a_held_back_cr() {
        let plain = vec![b'a'; 8192];
        assert_eq!(bufio_tail(&plain), 0);
        assert_eq!(bufio_tail(&plain[..8191]), 4095);
        let mut cr = plain.clone();
        cr[4095] = b'\r';
        assert_eq!(bufio_tail(&cr[..8191]), 0);
        assert_eq!(bufio_tail(&cr), 1);
        assert_eq!(bufio_tail(b""), 0);
    }

    #[tokio::test]
    async fn a_consumed_large_head_does_not_keep_its_buffer() {
        let mut data = b"X: ".to_vec();
        data.resize(1 << 20, b'b');
        data.extend_from_slice(b"\r\nrest");
        let mut rd = Rd::new(&data[..], Vec::new());
        let Ok(Some(line)) = rd.read_line().await else {
            panic!("no line");
        };
        assert_eq!(line.len(), 1 << 20);
        rd.consume(rd.buffered().len().min(2));
        assert!(rd.buf.capacity() <= 2 * BUF, "{}", rd.buf.capacity());
        assert_eq!(rd.take(), b"st");
        assert_eq!(rd.buf.capacity(), 0);
    }

    struct Paced {
        parts: Vec<Vec<u8>>,
        asked: Vec<usize>,
    }

    impl AsyncRead for Paced {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let room = buf.remaining();
            self.asked.push(room);
            if let Some(p) = self.parts.first_mut() {
                let n = room.min(p.len());
                buf.put_slice(&p[..n]);
                p.drain(..n);
                if p.is_empty() {
                    self.parts.remove(0);
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn line_reads_top_up_the_bufio_window_only() {
        let mut line = vec![b'a'; 6003];
        line.extend_from_slice(b"\r\n");
        let mut rd = Rd::new(
            Paced {
                parts: vec![line[..5000].to_vec(), line[5000..].to_vec()],
                asked: Vec::new(),
            },
            Vec::new(),
        );
        let Ok(Some(got)) = rd.read_line().await else {
            panic!("no line");
        };
        assert_eq!(got.len(), 6003);
        assert_eq!(rd.r.asked, vec![4096, 4096, 3192]);
        let mut cr = vec![b'a'; 4095];
        cr[4094] = b'\r';
        cr.push(b'b');
        let mut rd = Rd::new(
            Paced {
                parts: vec![cr[..4095].to_vec(), b"bcd\n".to_vec()],
                asked: Vec::new(),
            },
            vec![b'x'],
        );
        let _ = rd.read_line().await;
        assert_eq!(rd.r.asked, vec![4095, 4095]);
    }

    #[tokio::test]
    async fn a_header_line_ending_at_the_limit_is_still_validated() {
        let mut rd = Rd::new(&b"GET / HTTP/1.1\r\nB@d: v\r\n"[..], Vec::new());
        rd.limit = Some(24);
        assert!(matches!(read_request(&mut rd).await, Err(ReadErr::Bad(_))));
        let mut rd = Rd::new(&b"GET / HTTP/1.1\r\nB@d: v\r\n \t"[..], Vec::new());
        rd.limit = Some(26);
        assert!(matches!(
            read_request(&mut rd).await,
            Err(ReadErr::TooLarge)
        ));
    }

    #[tokio::test]
    async fn a_leading_space_header_is_rejected_once_its_line_is_read() {
        let (mut w, r) = tokio::io::duplex(1024);
        w.write_all(b"GET / HTTP/1.1\r\n x").await.unwrap();
        let mut rd = Rd::new(r, Vec::new());
        {
            let fut = read_request(&mut rd);
            tokio::pin!(fut);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut fut)
                    .await
                    .is_err()
            );
            w.write_all(b"\r\n").await.unwrap();
            assert!(matches!(fut.await, Err(ReadErr::Bad(_))));
        }
    }

    #[tokio::test]
    async fn a_leading_space_header_fails_once_a_bufio_window_is_full() {
        let (mut w, r) = tokio::io::duplex(1 << 16);
        w.write_all(b"GET / HTTP/1.1\r\n ").await.unwrap();
        w.write_all(&[b'x'; 5000]).await.unwrap();
        let mut rd = Rd::new(r, Vec::new());
        let got = tokio::time::timeout(Duration::from_millis(500), read_request(&mut rd)).await;
        assert!(matches!(got, Ok(Err(ReadErr::Bad(_)))));
    }
}
