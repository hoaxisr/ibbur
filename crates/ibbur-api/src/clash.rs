use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use log::LevelFilter;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use socket2::{SockRef, TcpKeepalive};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use ibbur_outbound::OutboundRegistry;
use ibbur_proto::config::ClashApiConfig;
use ibbur_proto::{EndpointSwapSpec, LogBroadcaster, LogSubscription, StatsRegistry};
use ibbur_router::{DnsServer, Router};
use zeroize::{Zeroize, Zeroizing};

use crate::autolist_api::{
    handle_add_autolist, handle_clear_autolist, handle_delete_autolist, handle_get_autolist,
};

const MAX_API_HEADER_BYTES: usize = 32_768;
const MAX_API_BODY_BYTES: usize = 65_536;
const MAX_WS_CLIENT_FRAME_BYTES: usize = 65_536;
const MAX_CONCURRENT_API_CONNS: usize = 64;
const MAX_STREAMING_API_CONNS: usize = 48;
const API_READ_TIMEOUT: Duration = Duration::from_secs(10);
const API_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_LOGS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn enable_api_keepalive(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    let ka = ka.with_retries(3);
    let _ = sock.set_tcp_keepalive(&ka);
}

pub struct ClashApiState {
    pub version: String,
    pub secret: Option<String>,
    pub outbounds: Arc<OutboundRegistry>,
    pub router: Arc<Router>,
    pub stats: Arc<StatsRegistry>,
    pub logs: LogBroadcaster,
    pub dns: Option<Arc<DnsServer>>,
    pub mode: String,
    streams: Arc<Semaphore>,
}

impl ClashApiState {
    pub fn new(
        version: String,
        secret: Option<String>,
        outbounds: Arc<OutboundRegistry>,
        router: Arc<Router>,
        stats: Arc<StatsRegistry>,
        logs: LogBroadcaster,
    ) -> Self {
        Self {
            version,
            secret,
            outbounds,
            router,
            stats,
            logs,
            dns: None,
            mode: "Rule".to_string(),
            streams: Arc::new(Semaphore::new(MAX_STREAMING_API_CONNS)),
        }
    }
}

pub struct ClashApiServer {
    listen_addr: SocketAddr,
    state: Arc<ClashApiState>,
}

impl ClashApiServer {
    pub fn from_config(cfg: &ClashApiConfig, state: Arc<ClashApiState>) -> Result<Option<Self>> {
        let Some(ctrl) = cfg.external_controller.as_deref() else {
            return Ok(None);
        };
        let trimmed = ctrl.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let listen_addr: SocketAddr = if trimmed.starts_with(':') {
            format!("0.0.0.0{trimmed}")
        } else {
            trimmed.to_string()
        }
        .parse()
        .with_context(|| format!("invalid clash_api external_controller '{trimmed}'"))?;

        Ok(Some(Self { listen_addr, state }))
    }

    pub async fn listen(&self) -> Result<TcpListener> {
        let listener = TcpListener::bind(self.listen_addr)
            .await
            .map_err(|e| ibbur_proto::listen_error("tcp", self.listen_addr, &e))?;
        let addr = listener.local_addr()?;
        log::info!("clash-api: restful api listening at {addr}");
        Ok(listener)
    }

    pub async fn run(self, listener: TcpListener) -> Result<()> {
        accept_loop(listener, self.state).await
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<ClashApiState>) -> Result<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CONNS));
    const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
        Content-Type: application/json\r\n\
        Access-Control-Allow-Origin: *\r\n\
        Content-Length: 49\r\n\
        Connection: close\r\n\r\n\
        {\"message\":\"too many concurrent API connections\"}";
    let mut retry = Duration::ZERO;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => {
                retry = Duration::ZERO;
                stream
            }
            Err(e) => {
                retry = (retry * 2).clamp(Duration::from_millis(5), Duration::from_secs(1));
                log::error!("Clash API accept error: {e}; retrying in {retry:?}");
                tokio::time::sleep(retry).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        enable_api_keepalive(&stream);
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            // Non-blocking best-effort 503 so slow peers can never stall the accept loop.
            let _ = stream.try_write(RESP_503);
            continue;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_http_conn(stream, st).await;
        });
    }
}

#[derive(Deserialize)]
struct SelectBody {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct PatchConfigs {
    #[serde(default, rename = "mode")]
    _mode: String,
}

#[derive(Serialize)]
struct VersionResp<'a> {
    version: &'a str,
    meta: bool,
    premium: bool,
}

#[derive(Serialize)]
struct TrafficSample {
    up: u64,
    down: u64,
}

fn ct_eq_str(actual: &str, expected: &str) -> bool {
    let a = actual.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn verify_bearer_secret(auth_header: Option<&str>, secret: &str) -> bool {
    auth_header
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| ct_eq_str(tok, secret))
}

fn verify_api_secret(
    auth_header: Option<&str>,
    awgm_token: Option<&str>,
    query_token: Option<&str>,
    secret: &str,
) -> bool {
    verify_bearer_secret(auth_header, secret)
        || awgm_token.is_some_and(|tok| ct_eq_str(tok, secret))
        || query_token.is_some_and(|tok| ct_eq_str(tok, secret))
}

fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(sec_websocket_key.trim().as_bytes());
    sha.update(WS_GUID.as_bytes());
    let digest = sha.finalize();
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn log_filter(query: &HashMap<String, String>) -> Option<LevelFilter> {
    Some(
        match query.get("level").map(String::as_str).unwrap_or_default() {
            "" | "info" => LevelFilter::Info,
            "trace" => LevelFilter::Trace,
            "debug" => LevelFilter::Debug,
            "warn" | "warning" => LevelFilter::Warn,
            "error" => LevelFilter::Error,
            "fatal" | "panic" => LevelFilter::Off,
            _ => return None,
        },
    )
}

fn configs(state: &ClashApiState) -> serde_json::Value {
    let log_level = match state.logs.base_level() {
        LevelFilter::Trace | LevelFilter::Debug => "debug",
        LevelFilter::Info => "info",
        LevelFilter::Warn => "warn",
        LevelFilter::Error | LevelFilter::Off => "error",
    };
    serde_json::json!({
        "port": 0,
        "socks-port": 0,
        "redir-port": 0,
        "tproxy-port": 0,
        "mixed-port": 0,
        "allow-lan": false,
        "bind-address": "*",
        "mode": state.mode,
        "mode-list": [state.mode],
        "log-level": log_level,
        "ipv6": false,
        "tun": null
    })
}

fn select_proxy(state: &ClashApiState, name: &str, body: &[u8]) -> (u16, &'static str, String) {
    let bad = |text: &str| {
        let body = serde_json::json!({ "message": text }).to_string();
        (400, "Bad Request", body)
    };
    if state.outbounds.get(name).is_none() {
        return (404, "Not Found", DELAY_NOT_FOUND.into());
    }
    let Ok(sel) = serde_json::from_slice::<SelectBody>(body) else {
        return (400, "Bad Request", DELAY_BAD_REQUEST.into());
    };
    if state.outbounds.type_of(name) != Some("selector") {
        return bad("Must be a Selector");
    }
    match state.outbounds.select(name, &sel.name) {
        Ok(()) => (204, "No Content", String::new()),
        Err(_) => bad("Selector update error: not found"),
    }
}

struct Ticks {
    state: Arc<ClashApiState>,
    path: &'static str,
    last: (u64, u64),
    first: bool,
}

impl Ticks {
    fn new(state: Arc<ClashApiState>, path: &'static str) -> Self {
        let last = state.stats.totals();
        Self {
            state,
            path,
            last,
            first: true,
        }
    }

    fn ticker(&self, query: &HashMap<String, String>) -> tokio::time::Interval {
        let second = Duration::from_secs(1);
        let mut ticker = if self.path == "/connections" {
            let ms = query.get("interval").and_then(|s| s.parse::<u64>().ok());
            tokio::time::interval(Duration::from_millis(ms.unwrap_or(1000).clamp(100, 60_000)))
        } else {
            tokio::time::interval_at(tokio::time::Instant::now() + second, second)
        };
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker
    }

    fn next(&mut self) -> Result<String> {
        let first = std::mem::take(&mut self.first);
        Ok(match self.path {
            "/traffic" => {
                let now = self.state.stats.totals();
                let last = std::mem::replace(&mut self.last, now);
                serde_json::to_string(&TrafficSample {
                    up: now.0.saturating_sub(last.0),
                    down: now.1.saturating_sub(last.1),
                })?
            }
            "/memory" => {
                let mut mem = StatsRegistry::memory_info();
                if first {
                    mem.inuse = 0;
                }
                serde_json::to_string(&mem)?
            }
            _ => serde_json::to_string(&self.state.stats.snapshot())?,
        })
    }
}

const TOO_MANY_STREAMS: &str = r#"{"message":"too many concurrent API streams"}"#;
const DELAY_NOT_FOUND: &str = r#"{"message":"Resource not found"}"#;
const DELAY_BAD_REQUEST: &str = r#"{"message":"Body invalid"}"#;
const DEFAULT_DELAY_URL: &str = "https://www.gstatic.com/generate_204";

fn delay_url(query: &HashMap<String, String>) -> &str {
    match query.get("url").map(String::as_str) {
        Some(u) if !u.is_empty() && !u.starts_with("http://") => u,
        _ => DEFAULT_DELAY_URL,
    }
}

async fn proxy_delay(
    state: &ClashApiState,
    name: &str,
    query: &HashMap<String, String>,
) -> (u16, &'static str, String) {
    if state.outbounds.get(name).is_none() {
        return (404, "Not Found", DELAY_NOT_FOUND.into());
    }
    let Some(timeout) = query.get("timeout").and_then(|t| t.parse::<i16>().ok()) else {
        return (400, "Bad Request", DELAY_BAD_REQUEST.into());
    };
    let ms = timeout.max(0) as u64;
    let probe = state
        .outbounds
        .test_delay(name, delay_url(query), ms.saturating_add(1000));
    match tokio::time::timeout(Duration::from_millis(ms), probe).await {
        Err(_) => (504, "Gateway Timeout", r#"{"message":"Timeout"}"#.into()),
        Ok(Ok(delay)) if delay > 0 => (200, "OK", format!(r#"{{"delay":{delay}}}"#)),
        Ok(_) => (
            503,
            "Service Unavailable",
            r#"{"message":"An error occurred in the delay test"}"#.into(),
        ),
    }
}

async fn group_delay(
    state: &ClashApiState,
    name: &str,
    query: &HashMap<String, String>,
) -> (u16, &'static str, String) {
    if state
        .outbounds
        .get(name)
        .and_then(|o| o.all_members())
        .is_none()
    {
        return (404, "Not Found", DELAY_NOT_FOUND.into());
    }
    let Some(timeout) = query.get("timeout").and_then(|t| t.parse::<i32>().ok()) else {
        return (400, "Bad Request", DELAY_BAD_REQUEST.into());
    };
    let delays = state
        .outbounds
        .test_group_delay(name, delay_url(query), timeout.max(0) as u64)
        .await
        .unwrap_or_default();
    (
        200,
        "OK",
        serde_json::to_string(&delays).unwrap_or_else(|_| "{}".into()),
    )
}

fn extract_proxy_delay_name(path: &str) -> Option<String> {
    extract_proxy_action(path, "/delay")
}

fn extract_proxy_action(path: &str, action: &str) -> Option<String> {
    let inner = path.strip_prefix("/proxies/")?.strip_suffix(action)?;
    if inner.is_empty() {
        return None;
    }
    Some(percent_decode_path(inner))
}

fn extract_endpoint_swap_tag(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/endpoints/")?.strip_suffix("/swap")?;
    if inner.is_empty() || inner.contains('/') {
        return None;
    }
    Some(percent_decode_path(inner))
}

fn extract_autolist_target(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/autolist/")?;
    if inner.is_empty() || inner.contains('/') {
        return None;
    }
    Some(percent_decode_path(inner))
}

/// Reallocation-safe zeroizing byte buffer: wipes old heap allocations before growing
/// and wipes vacated tail bytes whenever prefix bytes are consumed.
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn push_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let needed = self.0.len().saturating_add(data.len());
        if needed > self.0.capacity() {
            let new_cap = needed.max(self.0.capacity().saturating_mul(2)).max(64);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = next;
        }
        self.0.extend_from_slice(data);
    }

    fn consume_prefix(&mut self, n: usize) {
        let len = self.0.len();
        let shift = n.min(len);
        if shift == 0 {
            return;
        }
        self.0.copy_within(shift..len, 0);
        let new_len = len - shift;
        self.0[new_len..len].zeroize();
        self.0.truncate(new_len);
    }

    fn zeroize_all(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

const MAX_CHUNK_LINE_BYTES: usize = 8192;
const MAX_CHUNK_TRAILER_BYTES: usize = 8192;

enum ChunkReadError {
    Malformed,
    TooLarge,
    Closed,
}

#[allow(clippy::too_many_arguments)]
async fn read_more_chunked(
    stream: &mut TcpStream,
    raw: &mut ZeroizingBuf,
    pos: &mut usize,
    tmp: &mut Zeroizing<[u8; 4096]>,
    max_raw: usize,
    total_raw: &mut usize,
    max_total_raw: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), ChunkReadError> {
    if *pos > 0 {
        raw.consume_prefix(*pos);
        *pos = 0;
    }
    if raw.len() >= max_raw || *total_raw >= max_total_raw {
        return Err(ChunkReadError::TooLarge);
    }
    let want = tmp
        .len()
        .min(max_raw - raw.len())
        .min(max_total_raw - *total_raw);
    let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..want])).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Err(ChunkReadError::Closed),
    };
    *total_raw = total_raw.saturating_add(n);
    raw.push_slice(&tmp[..n]);
    Ok(())
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: ZeroizingBuf,
    max_body: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<ZeroizingBuf, ChunkReadError> {
    let max_raw = max_body.saturating_add(65_536);
    let max_total_raw = max_body.saturating_mul(2).saturating_add(65_536);
    let mut total_raw = raw.len();
    if raw.len() > max_raw || total_raw > max_total_raw {
        return Err(ChunkReadError::TooLarge);
    }
    let mut out = ZeroizingBuf::with_capacity(4096);
    let mut tmp = Zeroizing::new([0u8; 4096]);
    let mut pos = 0usize;

    loop {
        // Locate chunk-size line ending in CRLF with O(N) rolling scan and strict line cap.
        let mut scan_off = 0usize;
        let line_end = loop {
            let slice = &raw.as_slice()[pos..];
            if let Some(rel) = slice[scan_off..].windows(2).position(|w| w == b"\r\n") {
                let abs_rel = scan_off + rel;
                if abs_rel > MAX_CHUNK_LINE_BYTES {
                    return Err(ChunkReadError::TooLarge);
                }
                break pos + abs_rel;
            }
            if slice.len() > MAX_CHUNK_LINE_BYTES + 2 {
                return Err(ChunkReadError::TooLarge);
            }
            scan_off = slice.len().saturating_sub(1);
            read_more_chunked(
                stream,
                &mut raw,
                &mut pos,
                &mut tmp,
                max_raw,
                &mut total_raw,
                max_total_raw,
                deadline,
            )
            .await?;
        };
        let size_line = std::str::from_utf8(&raw.as_slice()[pos..line_end])
            .map_err(|_| ChunkReadError::Malformed)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChunkReadError::Malformed);
        }
        let chunk_len_u64 =
            u64::from_str_radix(size_hex, 16).map_err(|_| ChunkReadError::Malformed)?;
        if chunk_len_u64 > (max_body - out.len()) as u64 {
            return Err(ChunkReadError::TooLarge);
        }
        let chunk_len = chunk_len_u64 as usize;
        pos = line_end + 2;

        if chunk_len == 0 {
            // Consume optional trailer headers terminated by an empty CRLF line (bounded + O(N)).
            let mut trailer_scan_off = 0usize;
            loop {
                let slice = &raw.as_slice()[pos..];
                if slice.starts_with(b"\r\n") {
                    return Ok(out);
                }
                if let Some(rel) = slice[trailer_scan_off..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    if trailer_scan_off + rel > MAX_CHUNK_TRAILER_BYTES {
                        return Err(ChunkReadError::TooLarge);
                    }
                    return Ok(out);
                }
                if slice.len() > MAX_CHUNK_TRAILER_BYTES + 4 {
                    return Err(ChunkReadError::TooLarge);
                }
                trailer_scan_off = slice.len().saturating_sub(3);
                read_more_chunked(
                    stream,
                    &mut raw,
                    &mut pos,
                    &mut tmp,
                    max_raw,
                    &mut total_raw,
                    max_total_raw,
                    deadline,
                )
                .await?;
            }
        }

        // Ensure `chunk_len + 2` (data + trailing CRLF) are available.
        while raw.len() - pos < chunk_len + 2 {
            read_more_chunked(
                stream,
                &mut raw,
                &mut pos,
                &mut tmp,
                max_raw,
                &mut total_raw,
                max_total_raw,
                deadline,
            )
            .await?;
        }
        if &raw.as_slice()[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(ChunkReadError::Malformed);
        }
        out.push_slice(&raw.as_slice()[pos..pos + chunk_len]);
        pos += chunk_len + 2;
        if pos >= 4096 {
            raw.consume_prefix(pos);
            pos = 0;
        }
    }
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<ClashApiState>) -> Result<()> {
    let mut buf = ZeroizingBuf::with_capacity(4096);
    let header_deadline = tokio::time::Instant::now() + API_READ_TIMEOUT;
    let mut hdr_tmp = Zeroizing::new([0u8; 2048]);
    let mut hdr_scan_off = 0usize;
    let header_end = loop {
        if let Some(rel) = buf.as_slice()[hdr_scan_off..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            break hdr_scan_off + rel;
        }
        if buf.len() > MAX_API_HEADER_BYTES {
            write_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                r#"{"message":"headers too large"}"#,
            )
            .await?;
            return Ok(());
        }
        hdr_scan_off = buf.len().saturating_sub(3);
        let n = match tokio::time::timeout_at(header_deadline, stream.read(&mut *hdr_tmp)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        buf.push_slice(&hdr_tmp[..n]);
    };
    hdr_tmp.zeroize();

    let (
        method_owned,
        path_owned,
        mut query,
        content_len,
        bad_content_len,
        te_chunked,
        te_unsupported,
        auth_header,
        awgm_token_header,
        upgrade_ws,
        connection_upgrade,
        ws_key,
        ws_version,
    ) = {
        let head = std::str::from_utf8(&buf.as_slice()[..header_end]).unwrap_or("");
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let raw_target = parts.next().unwrap_or("/");
        let (path_str, query) = match raw_target.split_once('?') {
            Some((p, q)) => (p.to_string(), parse_query(q)),
            None => (raw_target.to_string(), HashMap::new()),
        };

        let mut content_len: Option<u64> = None;
        let mut bad_content_len = false;
        let mut te_chunked = false;
        let mut te_unsupported = false;
        let mut auth_header: Option<Zeroizing<String>> = None;
        let mut awgm_token_header: Option<Zeroizing<String>> = None;
        let mut upgrade_ws = false;
        let mut connection_upgrade = false;
        let mut ws_key: Option<String> = None;
        let mut ws_version: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let val = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    for item in val.split(',') {
                        let t = item.trim();
                        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                            bad_content_len = true;
                            break;
                        }
                        match t.parse::<u64>() {
                            Ok(parsed) => match content_len {
                                None => content_len = Some(parsed),
                                Some(prev) if prev == parsed => {}
                                Some(_) => {
                                    bad_content_len = true;
                                    break;
                                }
                            },
                            Err(_) => {
                                bad_content_len = true;
                                break;
                            }
                        }
                    }
                } else if k.eq_ignore_ascii_case("transfer-encoding") {
                    let mut saw_any = false;
                    for tok in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        saw_any = true;
                        if tok.eq_ignore_ascii_case("chunked") && !te_chunked {
                            te_chunked = true;
                        } else {
                            te_unsupported = true;
                        }
                    }
                    if !saw_any {
                        te_unsupported = true;
                    }
                } else if k.eq_ignore_ascii_case("authorization") {
                    auth_header = Some(Zeroizing::new(val.to_string()));
                } else if k.eq_ignore_ascii_case("x-awgm-token") {
                    if !val.is_empty() {
                        awgm_token_header = Some(Zeroizing::new(val.to_string()));
                    }
                } else if k.eq_ignore_ascii_case("upgrade") {
                    if val.eq_ignore_ascii_case("websocket") {
                        upgrade_ws = true;
                    }
                } else if k.eq_ignore_ascii_case("connection") {
                    if val
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                    {
                        connection_upgrade = true;
                    }
                } else if k.eq_ignore_ascii_case("sec-websocket-key") {
                    if !val.is_empty() {
                        ws_key = Some(val.to_string());
                    }
                } else if k.eq_ignore_ascii_case("sec-websocket-version") {
                    ws_version = Some(val.to_string());
                }
            }
        }
        (
            method,
            path_str,
            query,
            content_len,
            bad_content_len,
            te_chunked,
            te_unsupported,
            auth_header,
            awgm_token_header,
            upgrade_ws,
            connection_upgrade,
            ws_key,
            ws_version,
        )
    };

    // Extract and remove `?token=` from `query` into a Zeroizing string so credentials
    // never linger in plaintext across long-lived WebSocket / SSE / HTTP streaming handlers.
    let query_token = query.remove("token").map(Zeroizing::new);

    if method_owned.eq_ignore_ascii_case("OPTIONS") {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_empty(&mut stream, 204, "No Content").await?;
        return Ok(());
    }

    // Verify Bearer secret, `X-Awgm-Token`, or `?token=` BEFORE reading body or upgrading WebSocket
    if let Some(secret) = state.secret.as_deref().filter(|s| !s.is_empty())
        && !verify_api_secret(
            auth_header.as_deref().map(String::as_str),
            awgm_token_header.as_deref().map(String::as_str),
            query_token.as_deref().map(String::as_str),
            secret,
        )
    {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_json(
            &mut stream,
            401,
            "Unauthorized",
            r#"{"message":"Unauthorized"}"#,
        )
        .await?;
        return Ok(());
    }
    drop(auth_header);
    drop(awgm_token_header);
    drop(query_token);

    let is_ws_request =
        method_owned == "GET" && upgrade_ws && connection_upgrade && ws_key.is_some();
    if is_ws_request {
        if ws_version.as_deref() != Some("13") {
            drop(buf);
            let body = r#"{"message":"Sec-WebSocket-Version 13 required"}"#;
            let resp = format!(
                "HTTP/1.1 426 Upgrade Required\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Content-Type: application/json\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tokio::time::timeout(API_WRITE_TIMEOUT, async {
                stream.write_all(resp.as_bytes()).await?;
                stream.flush().await
            })
            .await;
            return Ok(());
        }
        let leftover = buf.as_slice()[header_end + 4..].to_vec();
        drop(buf);
        let key = ws_key.unwrap_or_default();
        return handle_ws_route(stream, &key, leftover, &path_owned, &query, state).await;
    }

    // Reject invalid/conflicting Content-Length or combined Transfer-Encoding + Content-Length (RFC 9112 §6.3)
    if bad_content_len || (content_len.is_some() && (te_chunked || te_unsupported)) {
        drop(buf);
        write_json(
            &mut stream,
            400,
            "Bad Request",
            r#"{"message":"invalid Content-Length or Transfer-Encoding"}"#,
        )
        .await?;
        return Ok(());
    }
    if te_unsupported {
        drop(buf);
        write_json(
            &mut stream,
            501,
            "Not Implemented",
            r#"{"message":"unsupported Transfer-Encoding"}"#,
        )
        .await?;
        return Ok(());
    }

    let max_body = MAX_API_BODY_BYTES;

    if let Some(cl) = content_len
        && cl > max_body as u64
    {
        drop(buf);
        let msg = serde_json::json!({
            "message": format!("request body exceeds {} KiB limit", max_body / 1024)
        })
        .to_string();
        write_json(&mut stream, 413, "Payload Too Large", &msg).await?;
        return Ok(());
    }

    let body_deadline = tokio::time::Instant::now() + API_READ_TIMEOUT;
    let mut body: ZeroizingBuf = if te_chunked {
        // Immediately wipe raw HTTP request headers (auth tokens) in-place before awaiting chunk reads.
        buf.consume_prefix(header_end + 4);
        match read_chunked_body(&mut stream, buf, max_body, body_deadline).await {
            Ok(decoded) => decoded,
            Err(ChunkReadError::TooLarge) => {
                let msg = serde_json::json!({
                    "message": format!("request body exceeds {} KiB limit", max_body / 1024)
                })
                .to_string();
                write_json(&mut stream, 413, "Payload Too Large", &msg).await?;
                return Ok(());
            }
            Err(ChunkReadError::Malformed) => {
                write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    r#"{"message":"malformed chunked request body"}"#,
                )
                .await?;
                return Ok(());
            }
            Err(ChunkReadError::Closed) => return Ok(()),
        }
    } else {
        let expected_len = content_len.unwrap_or(0) as usize;
        // Pre-allocate exact `expected_len` capacity so multi-packet secret payloads never reallocate.
        let mut body = ZeroizingBuf::with_capacity(expected_len);
        let leftover = &buf.as_slice()[header_end + 4..];
        let take = leftover.len().min(expected_len);
        body.push_slice(&leftover[..take]);
        drop(buf);
        let mut tmp = Zeroizing::new(vec![0u8; 8192]);
        while body.len() < expected_len {
            let want = (expected_len - body.len()).min(tmp.len());
            let n =
                match tokio::time::timeout_at(body_deadline, stream.read(&mut tmp[..want])).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return Ok(()),
                };
            body.push_slice(&tmp[..n]);
        }
        body
    };
    let method = method_owned.as_str();
    let path = match path_owned.strip_suffix('/') {
        None | Some("") => path_owned.as_str(),
        Some(p) => p,
    };

    if method == "GET"
        && let Some(name) = extract_proxy_delay_name(path)
    {
        let (code, reason, body) = proxy_delay(&state, &name, &query).await;
        write_json(&mut stream, code, reason, &body).await?;
        return Ok(());
    }

    if method == "GET"
        && let Some(name) = path
            .strip_prefix("/group/")
            .and_then(|p| p.strip_suffix("/delay"))
            .filter(|p| !p.is_empty())
            .map(percent_decode_path)
    {
        let (code, reason, body) = group_delay(&state, &name, &query).await;
        write_json(&mut stream, code, reason, &body).await?;
        return Ok(());
    }

    if method == "POST"
        && let Some(name) = extract_proxy_action(path, "/bandwidth")
    {
        use ibbur_outbound::download::DownloadError;
        let (code, reason, body) = match state.outbounds.test_bandwidth(&name).await {
            None => (
                404,
                "Not Found",
                r#"{"message":"Resource not found"}"#.to_string(),
            ),
            Some(Ok(kbps)) => (200, "OK", serde_json::json!({ "kbps": kbps }).to_string()),
            Some(Err(DownloadError::Busy)) => (
                429,
                "Too Many Requests",
                r#"{"message":"Another download check is running"}"#.to_string(),
            ),
            Some(Err(DownloadError::Failed(_))) => (
                503,
                "Service Unavailable",
                r#"{"message":"Download check failed"}"#.to_string(),
            ),
        };
        write_json(&mut stream, code, reason, &body).await?;
        return Ok(());
    }

    if method == "POST"
        && let Some(tag) = extract_endpoint_swap_tag(path)
    {
        let parsed = serde_json::from_slice::<EndpointSwapSpec>(body.as_slice());
        body.zeroize_all();
        match parsed {
            Ok(spec) => {
                if state.outbounds.get(&tag).is_none() {
                    drop(spec);
                    write_json(
                        &mut stream,
                        404,
                        "Not Found",
                        r#"{"message":"outbound not found"}"#,
                    )
                    .await?;
                    return Ok(());
                }
                let swap_res = state.outbounds.swap_endpoint(&tag, &spec);
                drop(spec);
                match swap_res {
                    Ok(res) => {
                        let payload = serde_json::to_string(&res)?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    Err(e) => {
                        let payload = serde_json::to_string(
                            &serde_json::json!({ "message": e.to_string() }),
                        )?;
                        write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    }
                }
            }
            Err(e) => {
                let payload =
                    serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                write_json(&mut stream, 400, "Bad Request", &payload).await?;
            }
        }
        return Ok(());
    }

    match (method, path) {
        ("GET", "/v1/autolist") => {
            let autolist = state.router.autolist();
            let snap = handle_get_autolist(&autolist);
            let payload = serde_json::to_string(&snap)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("POST", "/v1/autolist/add") => {
            let autolist = state.router.autolist();
            let res = handle_add_autolist(&autolist, &state.outbounds, body.as_slice());
            body.zeroize_all();
            match res {
                Ok(added) => {
                    let payload = serde_json::to_string(&added)?;
                    write_json(&mut stream, 200, "OK", &payload).await?;
                }
                Err(msg) => {
                    let payload = serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                }
            }
            return Ok(());
        }
        ("POST", "/v1/autolist/clear") => {
            let autolist = state.router.autolist();
            let resp = handle_clear_autolist(&autolist);
            let payload = serde_json::to_string(&resp)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("DELETE", p) if p.starts_with("/v1/autolist/") => {
            if let Some(target) = extract_autolist_target(p) {
                let autolist = state.router.autolist();
                match handle_delete_autolist(&autolist, &target) {
                    Ok((200, resp)) => {
                        let payload = serde_json::to_string(&resp)?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    Ok((_, resp)) => {
                        let payload = serde_json::to_string(&resp)?;
                        write_json(&mut stream, 404, "Not Found", &payload).await?;
                    }
                    Err(msg) => {
                        let payload =
                            serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                        write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    }
                }
                return Ok(());
            }
        }
        _ => {}
    }

    match (method, path) {
        ("GET" | "DELETE", "/desync2" | "/desync2/" | "/desync" | "/desync/") => {
            let tag = query.get("outbound").filter(|t| !t.is_empty());
            let tag = tag.map(String::as_str);
            let clear = method == "DELETE";
            let stats = if path.starts_with("/desync2") {
                state.outbounds.desync2_stats(tag, clear)
            } else {
                state.outbounds.desync_stats(tag, clear)
            };
            match stats {
                Some(payload) => write_json(&mut stream, 200, "OK", &payload).await?,
                None => {
                    write_json(
                        &mut stream,
                        404,
                        "Not Found",
                        r#"{"message":"desync outbound not found"}"#,
                    )
                    .await?
                }
            }
            return Ok(());
        }
        ("POST", p) if p.starts_with("/desync2/") => {
            let action = &p["/desync2/".len()..];
            if ["pin", "unpin", "forget", "unban", "relearn"].contains(&action) {
                let (code, reason, payload) = desync2_control(&state, body.as_slice(), action);
                write_json(&mut stream, code, reason, &payload).await?;
                return Ok(());
            }
        }
        _ => {}
    }

    match (method, path) {
        ("GET", "/") => {
            write_json(&mut stream, 200, "OK", r#"{"hello":"ibbur"}"#).await?;
        }
        ("GET", "/version") => {
            let payload = serde_json::to_string(&VersionResp {
                version: &state.version,
                meta: true,
                premium: true,
            })?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/configs") => {
            write_json(&mut stream, 200, "OK", &configs(&state).to_string()).await?;
        }
        ("PATCH", "/configs")
            if serde_json::from_slice::<PatchConfigs>(body.as_slice()).is_err() =>
        {
            write_json(&mut stream, 400, "Bad Request", DELAY_BAD_REQUEST).await?;
        }
        ("PUT" | "PATCH", "/configs") => write_empty(&mut stream, 204, "No Content").await?,
        ("GET", "/proxies") => {
            let payload = state.outbounds.proxies(state.router.final_outbound());
            write_json(&mut stream, 200, "OK", &payload.to_string()).await?;
        }
        ("GET", "/group") => {
            let payload = serde_json::json!({ "proxies": state.outbounds.groups() });
            write_json(&mut stream, 200, "OK", &payload.to_string()).await?;
        }
        ("GET", p) if p.starts_with("/proxies/") || p.starts_with("/group/") => {
            let (kind, name) = p[1..].split_once('/').unwrap_or_default();
            let snap = state
                .outbounds
                .snapshot_one(&percent_decode_path(name))
                .filter(|s| kind == "proxies" || s.all.is_some());
            match snap {
                Some(snap) => {
                    let payload = serde_json::to_string(&snap)?;
                    write_json(&mut stream, 200, "OK", &payload).await?;
                }
                None => write_json(&mut stream, 404, "Not Found", DELAY_NOT_FOUND).await?,
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let name = percent_decode_path(&p["/proxies/".len()..]);
            let (code, reason, payload) = select_proxy(&state, &name, body.as_slice());
            if code == 204 {
                write_empty(&mut stream, code, reason).await?;
            } else {
                write_json(&mut stream, code, reason, &payload).await?;
            }
        }
        ("GET", "/providers/proxies") => {
            write_json(&mut stream, 200, "OK", r#"{"providers":{}}"#).await?;
        }
        ("GET", "/providers/rules") => {
            write_json(&mut stream, 200, "OK", r#"{"providers":[]}"#).await?;
        }
        ("POST", "/cache/dns/flush") => {
            if let Some(dns) = &state.dns {
                dns.clear_cache();
            }
            write_empty(&mut stream, 204, "No Content").await?;
        }
        ("GET", "/connections") => {
            let snap = state.stats.snapshot();
            let payload = serde_json::to_string(&snap)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("DELETE", "/connections") => {
            state.stats.close_all();
            state.outbounds.notify_network_change();
            if let Some(dns) = &state.dns {
                dns.on_network_change();
            }
            write_empty(&mut stream, 204, "No Content").await?;
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id = &p["/connections/".len()..];
            state.stats.close_one(id);
            write_empty(&mut stream, 204, "No Content").await?;
        }
        ("GET", "/rules") => {
            let rules = state.router.rules_info();
            let payload = serde_json::to_string(&serde_json::json!({ "rules": rules }))?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/memory" | "/traffic" | "/logs") => {
            let level = log_filter(&query);
            if path == "/logs" && level.is_none() {
                write_json(&mut stream, 400, "Bad Request", DELAY_BAD_REQUEST).await?;
                return Ok(());
            }
            let Ok(_streaming) = Arc::clone(&state.streams).try_acquire_owned() else {
                write_json(&mut stream, 503, "Service Unavailable", TOO_MANY_STREAMS).await?;
                return Ok(());
            };
            drop(body);
            let ticks = match path {
                "/memory" => Ticks::new(state, "/memory"),
                "/traffic" => Ticks::new(state, "/traffic"),
                _ => {
                    let logs = state.logs.subscribe(level.unwrap_or(LevelFilter::Info));
                    return stream_http_logs(stream, logs).await;
                }
            };
            stream_http_ticks(stream, ticks).await?;
        }
        _ => {
            write_json(&mut stream, 404, "Not Found", DELAY_NOT_FOUND).await?;
        }
    }
    Ok(())
}

// ---- RFC 6455 WebSocket & Streaming Endpoints (/traffic, /memory, /logs, /connections) ----

enum WsClientEvent {
    Ping(Vec<u8>),
    Pong,
    Close,
    Ignore,
}

async fn ws_write_frame(wr: &mut OwnedWriteHalf, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= usize::from(u16::MAX) {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(&header).await?;
        if !payload.is_empty() {
            wr.write_all(payload).await?;
        }
        wr.flush().await
    })
    .await
    .context("Clash API WebSocket write timeout")??;
    Ok(())
}

/// Cancel-safe RFC 6455 client frame reader operating on an accumulated byte buffer.
async fn ws_read_client_event(
    rd: &mut OwnedReadHalf,
    rx_buf: &mut Vec<u8>,
) -> Result<WsClientEvent> {
    loop {
        if rx_buf.len() >= 2 {
            let b0 = rx_buf[0];
            let b1 = rx_buf[1];
            let fin = (b0 & 0x80) != 0;
            let rsv = b0 & 0x70;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            if rsv != 0 {
                bail!("RFC 6455 violation: non-zero RSV bits without negotiated extensions");
            }
            if !masked {
                bail!("RFC 6455 violation: unmasked client WebSocket frame");
            }
            let is_control = (opcode & 0x08) != 0;
            if is_control && !fin {
                bail!("RFC 6455 violation: fragmented WebSocket control frame");
            }
            let len7 = (b1 & 0x7F) as usize;
            let (payload_len, hdr_len) = if len7 < 126 {
                (len7, 2usize)
            } else if len7 == 126 {
                if rx_buf.len() < 4 {
                    // Need more header bytes
                    let n = rd.read_buf(rx_buf).await?;
                    if n == 0 {
                        return Ok(WsClientEvent::Close);
                    }
                    continue;
                }
                (u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize, 4usize)
            } else {
                if rx_buf.len() < 10 {
                    let n = rd.read_buf(rx_buf).await?;
                    if n == 0 {
                        return Ok(WsClientEvent::Close);
                    }
                    continue;
                }
                let raw64 = u64::from_be_bytes([
                    rx_buf[2], rx_buf[3], rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8],
                    rx_buf[9],
                ]);
                let plen = usize::try_from(raw64)
                    .map_err(|_| anyhow::anyhow!("WebSocket frame length overflow"))?;
                (plen, 10usize)
            };

            if is_control && payload_len > 125 {
                bail!("RFC 6455 violation: control frame payload exceeds 125 bytes");
            }
            if payload_len > MAX_WS_CLIENT_FRAME_BYTES {
                bail!("client WebSocket frame exceeds {MAX_WS_CLIENT_FRAME_BYTES} bytes");
            }

            let total_len = hdr_len + 4 + payload_len;
            if rx_buf.len() >= total_len {
                let mask = [
                    rx_buf[hdr_len],
                    rx_buf[hdr_len + 1],
                    rx_buf[hdr_len + 2],
                    rx_buf[hdr_len + 3],
                ];
                let mut payload = rx_buf[hdr_len + 4..total_len].to_vec();
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                rx_buf.drain(..total_len);
                return match opcode {
                    0x08 => Ok(WsClientEvent::Close),
                    0x09 => Ok(WsClientEvent::Ping(payload)),
                    0x0A => Ok(WsClientEvent::Pong),
                    _ => Ok(WsClientEvent::Ignore),
                };
            }
        }
        let n = rd.read_buf(rx_buf).await?;
        if n == 0 {
            return Ok(WsClientEvent::Close);
        }
    }
}

async fn handle_ws_route(
    mut stream: TcpStream,
    ws_key: &str,
    mut rx_buf: Vec<u8>,
    path: &str,
    query: &HashMap<String, String>,
    state: Arc<ClashApiState>,
) -> Result<()> {
    let tick_path = match path.strip_suffix('/').unwrap_or(path) {
        "/traffic" => Some("/traffic"),
        "/memory" => Some("/memory"),
        "/connections" => Some("/connections"),
        "/logs" => None,
        _ => {
            write_json(&mut stream, 404, "Not Found", DELAY_NOT_FOUND).await?;
            return Ok(());
        }
    };
    let level = log_filter(query);
    if tick_path.is_none() && level.is_none() {
        write_json(&mut stream, 400, "Bad Request", DELAY_BAD_REQUEST).await?;
        return Ok(());
    }
    let Ok(_streaming) = Arc::clone(&state.streams).try_acquire_owned() else {
        write_json(&mut stream, 503, "Service Unavailable", TOO_MANY_STREAMS).await?;
        return Ok(());
    };

    let accept = compute_ws_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Access-Control-Allow-Origin: *\r\n\r\n"
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(handshake.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API WebSocket 101 handshake write timeout")??;

    let (mut rd, mut wr) = stream.into_split();

    let Some(tick_path) = tick_path else {
        let mut logs = state.logs.subscribe(level.unwrap_or(LevelFilter::Info));
        let mut ping_ticker = tokio::time::interval(WS_LOGS_PING_INTERVAL);
        ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate t=0 tick so first heartbeat fires after WS_LOGS_PING_INTERVAL
        ping_ticker.tick().await;
        let mut awaiting_pong = false;
        loop {
            let sent = tokio::select! {
                _ = ping_ticker.tick() => {
                    if awaiting_pong {
                        let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                        break;
                    }
                    awaiting_pong = true;
                    ws_write_frame(&mut wr, 0x09, b"hb").await
                }
                entry = logs.recv() => {
                    let Some(entry) = entry else { break };
                    ws_write_frame(&mut wr, 0x01, serde_json::to_string(&entry)?.as_bytes()).await
                }
                ev = ws_read_client_event(&mut rd, &mut rx_buf) => {
                    if matches!(ev, Ok(WsClientEvent::Pong)) {
                        awaiting_pong = false;
                    }
                    ws_answer_client(&mut wr, ev).await
                }
            };
            if sent.is_err() {
                break;
            }
        }
        return Ok(());
    };
    let mut ticks = Ticks::new(state, tick_path);
    let mut ticker = ticks.ticker(query);
    loop {
        let sent = tokio::select! {
            _ = ticker.tick() => ws_write_frame(&mut wr, 0x01, ticks.next()?.as_bytes()).await,
            ev = ws_read_client_event(&mut rd, &mut rx_buf) => ws_answer_client(&mut wr, ev).await,
        };
        if sent.is_err() {
            break;
        }
    }
    Ok(())
}

async fn ws_answer_client(wr: &mut OwnedWriteHalf, ev: Result<WsClientEvent>) -> Result<()> {
    match ev {
        Ok(WsClientEvent::Ping(p)) => ws_write_frame(wr, 0x0A, &p).await,
        Ok(WsClientEvent::Ignore | WsClientEvent::Pong) => Ok(()),
        Ok(WsClientEvent::Close) | Err(_) => {
            let _ = ws_write_frame(wr, 0x08, &[]).await;
            bail!("websocket closed by the client")
        }
    }
}

async fn write_http_stream_headers(wr: &mut OwnedWriteHalf) -> Result<()> {
    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: application/json\r\n\
                Access-Control-Allow-Origin: *\r\n\
                Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
                Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
                Transfer-Encoding: chunked\r\n\
                Connection: close\r\n\r\n";
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(head.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .context("Clash API HTTP stream header write timeout")??;
    Ok(())
}

async fn write_http_chunk_line(wr: &mut OwnedWriteHalf, json: &str) -> Result<()> {
    let chunk = format!("{:x}\r\n{}\n\r\n", json.len() + 1, json);
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(chunk.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .context("Clash API HTTP stream chunk write timeout")??;
    Ok(())
}

async fn stream_http_ticks(stream: TcpStream, mut ticks: Ticks) -> Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    write_http_stream_headers(&mut wr).await?;
    let mut ticker = ticks.ticker(&HashMap::new());
    let mut drain = [0u8; 64];
    loop {
        tokio::select! {
            _ = ticker.tick() => write_http_chunk_line(&mut wr, &ticks.next()?).await?,
            res = rd.read(&mut drain) => {
                if !matches!(res, Ok(n) if n > 0) {
                    return Ok(());
                }
            }
        }
    }
}

async fn stream_http_logs(stream: TcpStream, mut logs: LogSubscription) -> Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    write_http_stream_headers(&mut wr).await?;
    let mut drain = [0u8; 64];
    loop {
        tokio::select! {
            entry = logs.recv() => {
                let Some(entry) = entry else { return Ok(()) };
                write_http_chunk_line(&mut wr, &serde_json::to_string(&entry)?).await?;
            }
            res = rd.read(&mut drain) => {
                if !matches!(res, Ok(n) if n > 0) {
                    return Ok(());
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Desync2Request {
    #[serde(default)]
    outbound: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    strategy: String,
    #[serde(default)]
    network: String,
}

fn desync2_control(
    state: &ClashApiState,
    body: &[u8],
    action: &str,
) -> (u16, &'static str, String) {
    let err = |code, reason, msg: String| {
        (
            code,
            reason,
            serde_json::json!({ "message": msg }).to_string(),
        )
    };
    if body.len() > 16384 {
        return err(400, "Bad Request", "http: request body too large".into());
    }
    let req: Desync2Request = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return err(400, "Bad Request", e.to_string()),
    };
    let Some(ob) = state.outbounds.get(&req.outbound) else {
        return err(404, "Not Found", "desync outbound not found".into());
    };
    match ob.desync2_control(action, &req.host, &req.strategy, &req.network) {
        None => err(
            400,
            "Bad Request",
            "outbound does not support desync control".into(),
        ),
        Some(Err(e)) => err(400, "Bad Request", e),
        Some(Ok(())) => (200, "OK", r#"{"success":true}"#.into()),
    }
}

async fn write_json(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: application/json\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-Awgm-Token, Last-Event-ID\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API JSON write timeout")??;
    Ok(())
}

async fn write_empty(stream: &mut TcpStream, code: u16, reason: &str) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-Awgm-Token, Last-Event-ID\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API empty response write timeout")??;
    Ok(())
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if let Some(mut prev) = map.insert(percent_decode_query(k), percent_decode_query(v)) {
            prev.zeroize();
        }
    }
    map
}

fn percent_decode_path(input: &str) -> String {
    percent_decode_inner(input, false)
}

fn percent_decode_query(input: &str) -> String {
    percent_decode_inner(input, true)
}

fn percent_decode_inner(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(err) => {
            let mut raw = err.into_bytes();
            let lossy = String::from_utf8_lossy(&raw).into_owned();
            raw.zeroize();
            lossy
        }
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ibbur_proto::Config;

    #[test]
    fn proxies_delay_edge_case_never_panics() {
        assert_eq!(extract_proxy_delay_name("/proxies/delay"), None);
        assert_eq!(extract_proxy_delay_name("/proxies//delay"), None);
        assert_eq!(
            extract_proxy_delay_name("/proxies/VLESS+REALITY/delay").as_deref(),
            Some("VLESS+REALITY")
        );
    }

    #[test]
    fn path_decode_preserves_plus_and_query_decodes_plus() {
        assert_eq!(percent_decode_path("VLESS+REALITY%201"), "VLESS+REALITY 1");
        assert_eq!(percent_decode_query("a+b%20c"), "a b c");
    }

    #[test]
    fn bearer_and_query_token_secret_check_works() {
        assert!(verify_bearer_secret(Some("Bearer topsecret"), "topsecret"));
        assert!(!verify_bearer_secret(Some("Bearer wrong"), "topsecret"));
        assert!(!verify_bearer_secret(None, "topsecret"));
        assert!(verify_api_secret(
            None,
            None,
            Some("topsecret"),
            "topsecret"
        ));
        assert!(verify_api_secret(
            None,
            Some("topsecret"),
            None,
            "topsecret"
        ));
        assert!(!verify_api_secret(
            None,
            Some("wrong"),
            Some("wrong"),
            "topsecret"
        ));
        assert_eq!(
            extract_endpoint_swap_tag("/v1/endpoints/warp%20h3/swap").as_deref(),
            Some("warp h3")
        );
        assert_eq!(extract_endpoint_swap_tag("/v1/endpoints//swap"), None);
        assert_eq!(extract_endpoint_swap_tag("/v1/endpoints/a/b/swap"), None);
    }

    #[test]
    fn rfc6455_websocket_accept_vector() {
        // Official RFC 6455 §1.3 test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    async fn read_ws_text_frame(stream: &mut TcpStream) -> String {
        let mut h = [0u8; 2];
        stream.read_exact(&mut h).await.unwrap();
        assert_eq!(h[0], 0x81, "expected FIN Text frame");
        assert_eq!(h[1] & 0x80, 0, "server WS frames must not be masked");
        let len7 = (h[1] & 0x7F) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b).await.unwrap();
            u16::from_be_bytes(b) as usize
        } else {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b).await.unwrap();
            u64::from_be_bytes(b) as usize
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        String::from_utf8(payload).unwrap()
    }

    #[tokio::test]
    async fn clash_websocket_streaming_endpoints_and_token_auth() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "ibbur test".to_string(),
            Some("s3cr3t".to_string()),
            outbounds,
            router,
            Arc::clone(&stats),
            logs.clone(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (s, _) = listener.accept().await.unwrap();
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        // 1. Unauthorized WebSocket attempt without ?token= gets 401
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /traffic HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = vec![0u8; 512];
            let n = cli.read(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 401"));
        }

        // 2. Authorized WS /traffic receives JSON {"up":0,"down":0} and answers masked Ping -> Pong
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /traffic?token=s3cr3t HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let head_str = String::from_utf8_lossy(&head);
            assert!(head_str.starts_with("HTTP/1.1 101"));
            assert!(head_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

            let first = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&first).unwrap();
            assert_eq!(v["up"], 0);
            assert_eq!(v["down"], 0);

            // Send masked Ping("hi") and verify server Pong("hi")
            let mask = [0x12u8, 0x34, 0x56, 0x78];
            let ping_frame = [
                0x89u8,
                0x82,
                mask[0],
                mask[1],
                mask[2],
                mask[3],
                b'h' ^ mask[0],
                b'i' ^ mask[1],
            ];
            cli.write_all(&ping_frame).await.unwrap();
            let mut pong_hdr = [0u8; 2];
            cli.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr, [0x8A, 2]);
            let mut pong_body = [0u8; 2];
            cli.read_exact(&mut pong_body).await.unwrap();
            assert_eq!(&pong_body, b"hi");
        }

        // 3. Authorized WS /connections?interval=100 streams ConnectionsReport
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /connections?token=s3cr3t&interval=100 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
            let frame = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert!(v.get("downloadTotal").is_some());
            assert!(v.get("uploadTotal").is_some());
            assert!(v.get("connections").unwrap().is_array());
        }

        // 4. Authorized WS /logs?level=warning filters out info and streams warning
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /logs?token=s3cr3t&level=warning HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
            // Wait briefly for server task to subscribe before publishing
            tokio::time::sleep(Duration::from_millis(20)).await;
            logs.publish(log::Level::Info, "filtered out".to_string());
            logs.publish(log::Level::Warn, "visible warn".to_string());
            let frame = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert_eq!(v["type"], "warn");
            assert_eq!(v["payload"], "visible warn");
        }

        srv_task.await.unwrap();
    }

    async fn http_roundtrip(addr: SocketAddr, raw_req: &str) -> String {
        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    async fn serve(cfg: serde_json::Value) -> SocketAddr {
        let cfg: Config = serde_json::from_value(cfg).unwrap();
        let state = Arc::new(ClashApiState::new(
            "t".to_string(),
            None,
            OutboundRegistry::from_config(&cfg).unwrap(),
            Arc::new(Router::from_config(&cfg, None).unwrap()),
            StatsRegistry::new(),
            LogBroadcaster::new(8),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(accept_loop(listener, state));
        addr
    }

    async fn call(addr: SocketAddr, line: &str, body: &str) -> (u16, serde_json::Value) {
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            http_roundtrip(
                addr,
                &format!(
                    "{line} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            ),
        )
        .await
        .expect(line);
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        (
            head[9..12].parse().unwrap(),
            serde_json::from_str(body).unwrap_or_default(),
        )
    }

    fn message(text: &str) -> serde_json::Value {
        serde_json::json!({ "message": text })
    }

    fn mixed_outbounds() -> serde_json::Value {
        serde_json::json!({
            "endpoints": [{"type": "masque", "tag": "warp", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2", "transport": "h3"}],
            "outbounds": [
                {"type": "direct", "tag": "d"},
                {"type": "block", "tag": "b"},
                {"type": "socks", "tag": "s", "server": "127.0.0.1", "server_port": 9},
                {"type": "selector", "tag": "sel", "outbounds": ["d", "auto"]},
                {"type": "urltest", "tag": "auto", "outbounds": ["d", "s"]}
            ],
            "route": {"final": "sel"}
        })
    }

    #[tokio::test]
    async fn proxies_carry_a_global_group_that_starts_with_the_default() {
        let addr = serve(mixed_outbounds()).await;
        for path in ["/proxies", "/proxies/"] {
            let (code, v) = call(addr, &format!("GET {path}"), "").await;
            assert_eq!(code, 200);
            assert_eq!(
                v["proxies"]["GLOBAL"],
                serde_json::json!({
                    "type": "Fallback", "name": "GLOBAL", "udp": true, "history": [],
                    "all": ["sel", "s", "auto", "warp"], "now": "sel"
                })
            );
            assert_eq!(
                v["proxies"]["b"],
                serde_json::json!({"type": "Reject", "name": "b", "udp": true, "history": []})
            );
            assert_eq!(v["proxies"]["s"]["type"], "SOCKS");
            assert_eq!(v["proxies"].as_object().unwrap().len(), 7);
        }
        assert_eq!(
            call(addr, "GET /proxies/GLOBAL", "").await,
            (404, message("Resource not found"))
        );
    }

    #[tokio::test]
    async fn only_a_selector_can_be_switched() {
        let addr = serve(mixed_outbounds()).await;
        let bad = message("Body invalid");
        let missing = message("Selector update error: not found");
        let not_selector = message("Must be a Selector");
        for (tag, body, want) in [
            ("nope", "x", (404, message("Resource not found"))),
            ("sel", "x", (400, bad.clone())),
            ("sel", "", (400, bad.clone())),
            ("sel", r#"{"name":5}"#, (400, bad.clone())),
            ("sel", "{}", (400, missing.clone())),
            ("sel", r#"{"name":"s"}"#, (400, missing)),
            ("auto", "x", (400, bad)),
            ("auto", r#"{"name":"d"}"#, (400, not_selector.clone())),
            ("d", r#"{"name":"d"}"#, (400, not_selector)),
            ("sel", r#"{"name":"auto"}"#, (204, serde_json::Value::Null)),
        ] {
            assert_eq!(
                call(addr, &format!("PUT /proxies/{tag}"), body).await,
                want,
                "{tag} {body}"
            );
        }
        let (_, v) = call(addr, "GET /proxies/sel", "").await;
        assert_eq!(v["now"], "auto");
    }

    #[tokio::test]
    async fn configs_match_the_reference_schema() {
        let addr = serve(mixed_outbounds()).await;
        let (code, v) = call(addr, "GET /configs", "").await;
        assert_eq!(code, 200);
        assert_eq!(
            v,
            serde_json::json!({
                "port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0, "mixed-port": 0,
                "allow-lan": false, "bind-address": "*", "mode": "Rule", "mode-list": ["Rule"],
                "log-level": "error", "ipv6": false, "tun": null
            })
        );
        for (line, body, code) in [
            ("PUT /configs", "{}", 204),
            ("PATCH /configs", r#"{"mode":"Rule"}"#, 204),
            ("PATCH /configs", r#"{"mode":"Global"}"#, 204),
            ("PATCH /configs", r#"{"mode":5}"#, 400),
            ("PATCH /configs", "x", 400),
        ] {
            assert_eq!(call(addr, line, body).await.0, code, "{line} {body}");
        }
        assert_eq!(call(addr, "GET /configs", "").await.1["mode"], "Rule");
    }

    #[tokio::test]
    async fn groups_and_providers_answer_dashboards() {
        let addr = serve(mixed_outbounds()).await;
        let (code, v) = call(addr, "GET /group", "").await;
        assert_eq!(code, 200);
        let names: Vec<&str> = v["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["sel", "auto"]);
        assert_eq!(call(addr, "GET /group/sel", "").await.1["now"], "d");
        for (line, want) in [
            ("GET /group/d", (404, message("Resource not found"))),
            ("GET /group/nope", (404, message("Resource not found"))),
            (
                "GET /providers/proxies",
                (200, serde_json::json!({"providers": {}})),
            ),
            (
                "GET /providers/rules",
                (200, serde_json::json!({"providers": []})),
            ),
        ] {
            assert_eq!(call(addr, line, "").await, want, "{line}");
        }
    }

    #[tokio::test]
    async fn connections_report_the_memory_in_use() {
        let addr = serve(mixed_outbounds()).await;
        let (_, v) = call(addr, "GET /connections", "").await;
        assert!(v["memory"].as_u64().unwrap() > 100_000, "{v}");
    }

    async fn stream_lines(addr: SocketAddr, path: &str, count: usize) -> Vec<String> {
        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut lines = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(cli));
        let mut out = Vec::new();
        while out.len() < count {
            let l = lines.next_line().await.unwrap().unwrap();
            if l.starts_with('{') {
                out.push(l);
            }
        }
        out
    }

    #[tokio::test]
    async fn memory_streams_and_starts_at_zero() {
        let addr = serve(mixed_outbounds()).await;
        let got = tokio::time::timeout(Duration::from_secs(4), stream_lines(addr, "/memory", 2))
            .await
            .unwrap();
        assert_eq!(got[0], r#"{"inuse":0,"oslimit":0}"#);
        let v: serde_json::Value = serde_json::from_str(&got[1]).unwrap();
        assert!(v["inuse"].as_u64().unwrap() > 100_000, "{v}");
    }

    #[tokio::test]
    async fn logs_refuse_an_unknown_level() {
        let addr = serve(mixed_outbounds()).await;
        for level in ["bogus", "INFO", "silent"] {
            assert_eq!(
                call(addr, &format!("GET /logs?level={level}"), "").await,
                (400, message("Body invalid")),
                "{level}"
            );
        }
    }

    #[tokio::test]
    async fn streaming_clients_leave_room_for_plain_requests() {
        let addr = serve(mixed_outbounds()).await;
        let mut streams = Vec::new();
        for _ in 0..MAX_CONCURRENT_API_CONNS {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(b"GET /logs HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            streams.push(c);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(call(addr, "GET /version", "").await.0, 200);
        let mut head = [0u8; 12];
        streams[0].read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
    }

    #[tokio::test]
    async fn delay_routes_answer_with_the_reference_codes() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap().port();
        drop(closed);
        let cfg: Config = serde_json::from_str(&format!(
            r#"{{"outbounds":[
                {{"type":"direct","tag":"a"}},
                {{"type":"socks","tag":"dead","server":"127.0.0.1","server_port":{dead_port}}},
                {{"type":"selector","tag":"g","outbounds":["dead"]}}
            ]}}"#
        ))
        .unwrap();
        let state = Arc::new(ClashApiState::new(
            "t".to_string(),
            None,
            OutboundRegistry::from_config(&cfg).unwrap(),
            Arc::new(Router::from_config(&cfg, None).unwrap()),
            StatsRegistry::new(),
            LogBroadcaster::new(8),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });
        let get = |path: &'static str| async move {
            let r = http_roundtrip(
                addr,
                &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
            )
            .await;
            let code = r[9..12].to_string();
            let body = r.split_once("\r\n\r\n").unwrap().1.to_string();
            (code, body)
        };
        let nf = r#"{"message":"Resource not found"}"#;
        let bad = r#"{"message":"Body invalid"}"#;
        assert_eq!(
            get("/group/g/delay?timeout=2000").await,
            ("200".into(), "{}".into())
        );
        assert_eq!(
            get("/group/a/delay?timeout=2000").await,
            ("404".into(), nf.into())
        );
        assert_eq!(
            get("/group/nope/delay?timeout=2000").await,
            ("404".into(), nf.into())
        );
        assert_eq!(get("/group/g/delay").await, ("400".into(), bad.into()));
        assert_eq!(
            get("/proxies/nope/delay?timeout=100").await,
            ("404".into(), nf.into())
        );
        assert_eq!(get("/proxies/a/delay").await, ("400".into(), bad.into()));
        assert_eq!(
            get("/proxies/a/delay?timeout=40000").await,
            ("400".into(), bad.into())
        );
        assert_eq!(
            get("/proxies/dead/delay?timeout=2000").await,
            (
                "503".into(),
                r#"{"message":"An error occurred in the delay test"}"#.into()
            )
        );
    }

    #[tokio::test]
    async fn endpoint_swap_control_api_e2e() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "endpoints": [
                    {"type": "masque", "tag": "warp-m", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2", "transport": "h3"}
                ],
                "outbounds": [
                    {"type": "direct", "tag": "direct"}
                ]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "ibbur test".to_string(),
            Some("tok123".to_string()),
            Arc::clone(&outbounds),
            router,
            stats,
            logs,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        // 1. Live swap on MASQUE endpoint via X-Awgm-Token
        let swap_body = r#"{"endpoint":"162.159.198.2:8443","sni":"yandex.ru","transport":"h2"}"#;
        let resp = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "unexpected resp: {resp}");
        assert!(resp.contains("\"kind\":\"MASQUE-H2\""));
        assert!(resp.contains("\"endpoint\":\"162.159.198.2:8443\""));
        assert_eq!(outbounds.get("warp-m").unwrap().kind(), "MASQUE-H2");

        // 2. Swap on non-existent endpoint returns 404; on `direct` returns 400
        let resp_404 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/missing/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp_404.starts_with("HTTP/1.1 404"));
        let resp_400 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/direct/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp_400.starts_with("HTTP/1.1 400"));

        // 4. HTTP framing hardening: chunked Transfer-Encoding, malformed/overflow Content-Length, TE+CL conflict
        let chunk_payload = r#"{"endpoint":"162.159.198.4:443","sni":"vk.com","transport":"h3"}"#;
        let chunked_req = format!(
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload
        );
        let resp_chunked = http_roundtrip(addr, &chunked_req).await;
        assert!(
            resp_chunked.starts_with("HTTP/1.1 200"),
            "chunked swap failed: {resp_chunked}"
        );
        assert!(resp_chunked.contains("\"endpoint\":\"162.159.198.4:443\""));

        let resp_bad_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: nope\r\n\r\n{}",
        )
        .await;
        assert!(resp_bad_cl.starts_with("HTTP/1.1 400"));

        let resp_big_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: 99999999999999\r\n\r\n",
        )
        .await;
        assert!(resp_big_cl.starts_with("HTTP/1.1 413"));

        let resp_te_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(resp_te_cl.starts_with("HTTP/1.1 400"));

        let resp_te_gzip = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: gzip\r\n\r\n",
        )
        .await;
        assert!(resp_te_gzip.starts_with("HTTP/1.1 501"));

        // Oversized chunk-size extension line must be rejected with 413
        let huge_ext = "a".repeat(MAX_CHUNK_LINE_BYTES + 64);
        let resp_huge_chunk_line = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\n\r\n1;{huge_ext}\r\nx\r\n0\r\n\r\n"
            ),
        )
        .await;
        assert!(resp_huge_chunk_line.starts_with("HTTP/1.1 413"));

        // Verify EndpointSwapSpec redacts preshared_key in Debug formatting
        let redacted = EndpointSwapSpec {
            endpoint: "1.2.3.4:51820".into(),
            preshared_key: Some("TOP_SECRET_PSK".into()),
            ..Default::default()
        };
        let dbg = format!("{redacted:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("TOP_SECRET_PSK"));

        srv_task.abort();
    }

    #[test]
    fn zeroizing_buf_grows_and_consumes_prefix_preserving_bytes() {
        let mut z = ZeroizingBuf::with_capacity(8);
        z.push_slice(b"hello ");
        z.push_slice(b"secret-world-1234567890");
        assert_eq!(z.as_slice(), b"hello secret-world-1234567890");
        z.consume_prefix(6);
        assert_eq!(z.as_slice(), b"secret-world-1234567890");
        z.consume_prefix(100);
        assert!(z.as_slice().is_empty());
    }

    #[tokio::test]
    async fn autolist_v1_endpoints_auth_crud_and_live_routing_e2e() {
        use ibbur_proto::{Network, TargetAddr};
        use ibbur_router::{DpiFailureKind, MatchContext};

        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]}
                ],
                "route": {
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "ibbur test".to_string(),
            Some("autolist-tok".to_string()),
            outbounds,
            Arc::clone(&router),
            stats,
            logs,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        let split_body = |resp: &str| -> serde_json::Value {
            let body = resp.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str(body).unwrap()
        };

        // 1. Unauthorized GET /v1/autolist -> 401
        let unauth =
            http_roundtrip(addr, "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        // 2. Authorized via ?token= -> empty snapshot with status & stats
        let initial = http_roundtrip(
            addr,
            "GET /v1/autolist?token=autolist-tok HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(initial.starts_with("HTTP/1.1 200"));
        let v_init = split_body(&initial);
        assert_eq!(v_init["status"]["enabled"], true);
        assert_eq!(v_init["status"]["target_outbound"], "vpn-main");
        assert_eq!(v_init["stats"]["active_domains"], 0);
        assert_eq!(v_init["domains"].as_array().unwrap().len(), 0);

        // 3. POST /v1/autolist/add via Authorization: Bearer with optional ttl_secs
        let add_body = r#"{"domain":"Video.Example.COM.","ttl_secs":3600}"#;
        let add_resp = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer autolist-tok\r\nContent-Length: {}\r\n\r\n{add_body}",
                add_body.len()
            ),
        )
        .await;
        assert!(
            add_resp.starts_with("HTTP/1.1 200"),
            "unexpected add resp: {add_resp}"
        );
        let v_add = split_body(&add_resp);
        assert_eq!(v_add["added"], true);
        assert_eq!(v_add["entry"]["domain"], "video.example.com");
        assert_eq!(v_add["entry"]["reason"], "manual");
        assert_eq!(v_add["entry"]["outbound"], "vpn-main");
        assert!(v_add["entry"]["ttl_remaining_secs"].as_u64().unwrap() > 3500);

        // Immediately takes effect in Router::route without restart!
        let dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("cdn.video.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(dec.outbound, "vpn-main");
        assert_eq!(dec.rule, "autolist=video.example.com => route(vpn-main)");

        // Record a DPI failure suspect to verify GET /v1/autolist surfaces suspects & counters
        router.autolist().record_failure(
            Some("dpi-test.org"),
            Some("93.184.216.34".parse().unwrap()),
            DpiFailureKind::TcpRstAfterClientHello,
        );

        let after_add = http_roundtrip(
            addr,
            "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(after_add.starts_with("HTTP/1.1 200"));
        let v_after = split_body(&after_add);
        assert_eq!(v_after["stats"]["active_domains"], 1);
        assert_eq!(v_after["stats"]["tracked_suspects"], 1);
        assert_eq!(v_after["stats"]["total_tcp_rst"], 1);
        assert_eq!(v_after["stats"]["total_route_hits"], 1);
        assert_eq!(v_after["domains"][0]["domain"], "video.example.com");
        assert_eq!(v_after["suspects"][0]["target"], "dpi-test.org");

        // 4. Invalid domain and unknown outbound rejected with 400
        let bad_dom = r#"{"domain":"not_valid host"}"#;
        let resp_bad = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_dom}",
                bad_dom.len()
            ),
        )
        .await;
        assert!(resp_bad.starts_with("HTTP/1.1 400"));

        let bad_ob = r#"{"domain":"good.example.com","outbound":"nonexistent"}"#;
        let resp_bad_ob = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_ob}",
                bad_ob.len()
            ),
        )
        .await;
        assert!(resp_bad_ob.starts_with("HTTP/1.1 400"));

        // 5. DELETE /v1/autolist/{domain} removes entry and immediately stops routing via autolist
        let del_resp = http_roundtrip(
            addr,
            "DELETE /v1/autolist/Video.Example.COM. HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_resp.starts_with("HTTP/1.1 200"), "del resp: {del_resp}");
        let v_del = split_body(&del_resp);
        assert_eq!(v_del["removed"], true);
        assert_eq!(v_del["domain"], "video.example.com");

        let dec_after_del = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("cdn.video.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(dec_after_del.outbound, "direct");

        // Deleting again returns 404; invalid domain path returns 400; empty path returns 404
        let del_missing = http_roundtrip(
            addr,
            "DELETE /v1/autolist/video.example.com HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_missing.starts_with("HTTP/1.1 404"));

        let del_invalid = http_roundtrip(
            addr,
            "DELETE /v1/autolist/notadomain HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_invalid.starts_with("HTTP/1.1 400"));

        let del_double_dot = http_roundtrip(
            addr,
            "DELETE /v1/autolist/example.com.. HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_double_dot.starts_with("HTTP/1.1 400"));

        let del_empty = http_roundtrip(
            addr,
            "DELETE /v1/autolist/ HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_empty.starts_with("HTTP/1.1 404"));

        let del_multi = http_roundtrip(
            addr,
            "DELETE /v1/autolist/a/b HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_multi.starts_with("HTTP/1.1 404"));

        // 5b. Add & delete IPv6 via API (including bracketed percent-encoded IPv6 path)
        let add_v6 = r#"{"ip":"2606:4700::1111","ttl":600}"#;
        let resp_add_v6 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{add_v6}",
                add_v6.len()
            ),
        )
        .await;
        assert!(
            resp_add_v6.starts_with("HTTP/1.1 200"),
            "add v6 resp: {resp_add_v6}"
        );
        let v_add_v6 = split_body(&resp_add_v6);
        assert_eq!(v_add_v6["ip_entry"]["ip"], "2606:4700::1111");

        let del_v6 = http_roundtrip(
            addr,
            "DELETE /v1/autolist/%5B2606%3A4700%3A%3A1111%5D HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_v6.starts_with("HTTP/1.1 200"), "del v6 resp: {del_v6}");
        let v_del_v6 = split_body(&del_v6);
        assert_eq!(v_del_v6["removed"], true);
        assert_eq!(v_del_v6["ip"], "2606:4700::1111");

        // Bracketed IPv4 is not valid URI IPv6 syntax -> 400
        let del_bracket_v4 = http_roundtrip(
            addr,
            "DELETE /v1/autolist/%5B93.184.216.34%5D HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_bracket_v4.starts_with("HTTP/1.1 400"));

        // Bogon IP add rejected with 400
        let bad_ip = r#"{"ip":"127.0.0.1"}"#;
        let resp_bad_ip = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_ip}",
                bad_ip.len()
            ),
        )
        .await;
        assert!(resp_bad_ip.starts_with("HTTP/1.1 400"));

        // 6. POST /v1/autolist/clear wipes domains, IPs, suspects, and cooldowns
        router
            .autolist()
            .add_domain("one.example.org", None, None)
            .unwrap();
        router
            .autolist()
            .add_ip("93.184.216.34".parse().unwrap(), Some(120), None)
            .unwrap();
        let clear_resp = http_roundtrip(
            addr,
            "POST /v1/autolist/clear HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer autolist-tok\r\n\r\n",
        )
        .await;
        assert!(
            clear_resp.starts_with("HTTP/1.1 200"),
            "clear resp: {clear_resp}"
        );
        let v_clear = split_body(&clear_resp);
        assert_eq!(v_clear["cleared"], true);
        assert_eq!(v_clear["cleared_domains"], 1);
        assert_eq!(v_clear["cleared_ips"], 1);
        assert_eq!(v_clear["cleared_suspects"], 1);
        assert_eq!(v_clear["cleared_cooldowns"], 2);

        let final_snap = http_roundtrip(
            addr,
            "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        let v_final = split_body(&final_snap);
        assert_eq!(v_final["stats"]["active_domains"], 0);
        assert_eq!(v_final["stats"]["active_ips"], 0);
        assert_eq!(v_final["stats"]["tracked_suspects"], 0);
        assert_eq!(v_final["stats"]["active_cooldowns"], 0);

        srv_task.abort();
    }

    #[tokio::test]
    async fn bandwidth_check_reports_unknown_and_failing_proxies() {
        let cfg: ibbur_proto::Config =
            serde_json::from_str(r#"{ "outbounds": [ { "type": "block", "tag": "dead" } ] }"#)
                .unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let state = Arc::new(ClashApiState::new(
            "0.1.0".to_string(),
            None,
            outbounds,
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, st).await;
                });
            }
        });
        let post = |tag: &str| {
            format!(
                "POST /proxies/{tag}/bandwidth HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            )
        };
        let r = http_roundtrip(addr, &post("nope")).await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        assert!(r.ends_with(r#"{"message":"Resource not found"}"#), "{r}");
        let r = http_roundtrip(addr, &post("dead")).await;
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
        assert!(r.ends_with(r#"{"message":"Download check failed"}"#), "{r}");
    }

    #[tokio::test]
    async fn desync2_api_reports_controls_and_clears() {
        let cfg: ibbur_proto::Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    { "type": "direct", "tag": "direct" },
                    { "type": "desync2", "tag": "dpi", "desync2": {"preset": "split", "auto_tune": true} }
                ]
            }"#,
        )
        .unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let state = Arc::new(ClashApiState::new(
            "0.1.0".to_string(),
            None,
            outbounds,
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, st).await;
                });
            }
        });
        let body = |r: &str| -> serde_json::Value {
            serde_json::from_str(&r[r.find("\r\n\r\n").unwrap() + 4..]).unwrap()
        };
        let post = |path: &str, b: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{b}",
                b.len()
            )
        };
        let all = http_roundtrip(addr, "GET /desync2 HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(all.starts_with("HTTP/1.1 200"), "{all}");
        let v = body(&all);
        assert_eq!(v["outbound_count"], 1);
        let id = v["outbounds"]["dpi"]["candidates"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        let pin = format!(r#"{{"outbound":"dpi","host":"example.com","strategy":"{id}"}}"#);
        let r = http_roundtrip(addr, &post("/desync2/pin", &pin)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert_eq!(body(&r), serde_json::json!({"success": true}));
        let one = http_roundtrip(
            addr,
            "GET /desync2/?outbound=dpi HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert_eq!(
            body(&one)["outbounds"]["dpi"]["entries"]["host:example.com:443|route:0"]["pinned"],
            id.as_str()
        );
        let r = http_roundtrip(
            addr,
            &post("/desync2/pin", r#"{"outbound":"direct","host":"a.com"}"#),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "{r}");
        assert_eq!(
            body(&r)["message"],
            "outbound does not support desync control"
        );
        let r = http_roundtrip(
            addr,
            &post("/desync2/pin", r#"{"outbound":"nope","host":"a.com"}"#),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        let r = http_roundtrip(
            addr,
            &post(
                "/desync2/unpin",
                r#"{"outbound":"dpi","host":"a.com","x":1}"#,
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "{r}");
        let r = http_roundtrip(
            addr,
            "GET /desync2?outbound=direct HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        assert_eq!(body(&r)["message"], "desync outbound not found");
        let r = http_roundtrip(addr, "DELETE /desync2 HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(body(&r)["outbounds"]["dpi"]["entry_count"], 0);
        srv_task.abort();
    }
}
