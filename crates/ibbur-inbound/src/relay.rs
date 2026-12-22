#[cfg(target_os = "linux")]
use std::any::Any;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use ibbur_outbound::OutboundRegistry;
use ibbur_proto::stats::{ActiveConnection, ConnectionMeta, StatsRegistry};
use ibbur_proto::{Network, OutboundRef, ProxyStream, TargetAddr};
use ibbur_router::{DnsServer, MatchContext, RouteAction, RouteDecision, RouteStep, Router};

use crate::sniff::{self, Peek};

const RELAY_BUF_SIZE: usize = 64 * 1024;
const EARLY_DATA_WAIT: Duration = Duration::from_millis(50);
pub(crate) const BROKEN_UPLOAD_LINGER: Duration = Duration::from_secs(1);

pub struct InboundRuntime {
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundRegistry>,
    pub stats: Arc<StatsRegistry>,
    pub dns: Option<Arc<DnsServer>>,
}

/// Parses a sing-box `listen` string (supporting unbracketed IPv6 like `::` or `::1`) + port.
pub fn parse_listen_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let (ip, zone) = ibbur_proto::addr::parse_zoned_ip(host)
        .with_context(|| format!("invalid listen IP '{host}'"))?;
    let (IpAddr::V6(v6), Some(zone)) = (ip, zone) else {
        return Ok(SocketAddr::new(ip, port));
    };
    let name = std::ffi::CString::new(zone).context("invalid listen zone")?;
    // SAFETY: name is a valid NUL-terminated C string.
    let scope = unsafe { libc::if_nametoindex(name.as_ptr()) };
    anyhow::ensure!(scope != 0, "unknown listen zone '{zone}'");
    Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
        v6, port, 0, scope,
    )))
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) from dual-stack `[::]` listeners
/// into native `SocketAddr::V4` so CIDR rules, FakeIP lookups, and SOCKS5 replies work uniformly.
pub fn normalize_sockaddr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

pub(crate) struct ConnGuard {
    stats: Arc<StatsRegistry>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.stats.unregister(self.id);
    }
}

pub(crate) enum TcpPlan {
    Reject,
    Dns(Arc<DnsServer>),
    Dial(Box<TcpDial>),
}

#[derive(Clone)]
pub(crate) struct ConnLog {
    id: u32,
    start: std::time::Instant,
}

impl ConnLog {
    pub(crate) fn open(
        kind: &str,
        tag: &str,
        peer: SocketAddr,
        target: &TargetAddr,
        user: Option<&str>,
    ) -> Self {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let me = Self {
            id: std::hash::BuildHasher::hash_one(KEY.get_or_init(Default::default), n) as u32,
            start: std::time::Instant::now(),
        };
        let p = me.prefix();
        log::info!("{p}inbound/{kind}[{tag}]: inbound connection from {peer}");
        let u = user.map(|u| format!("[{u}] ")).unwrap_or_default();
        log::info!("{p}inbound/{kind}[{tag}]: {u}inbound connection to {target}");
        me
    }

    pub(crate) fn prefix(&self) -> String {
        format!("[{} {}] ", self.id, format_elapsed(self.start.elapsed()))
    }
}

pub(crate) fn format_elapsed(d: Duration) -> String {
    if d < Duration::from_secs(1) {
        format!("{}ms", d.as_millis())
    } else if d < Duration::from_secs(60) {
        format!("{}.{}s", d.as_secs(), d.as_millis() / 10 % 100)
    } else {
        format!("{}m{}s", d.as_secs() / 60, d.as_secs() % 60)
    }
}

pub(crate) struct TcpDial {
    pub log: ConnLog,
    pub ob: OutboundRef,
    pub target: TargetAddr,
    pub dial_target: TargetAddr,
    pub identity: Option<String>,
    pub outbound_tag: String,
    pub rule_name: String,
    pub rule_payload: String,
}

pub(crate) enum Planned {
    Ready(TcpPlan),
    Wait(Duration),
}

pub(crate) struct UdpInbox {
    held: VecDeque<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl UdpInbox {
    pub(crate) fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            held: VecDeque::new(),
            rx,
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        match self.held.pop_front() {
            Some(p) => Some(p),
            None => self.rx.recv().await,
        }
    }

    pub(crate) async fn route(
        &mut self,
        router: &Router,
        inbound_tag: &str,
        source: IpAddr,
        target: &TargetAddr,
    ) -> RouteDecision {
        if self.held.is_empty()
            && let Some(p) = self.rx.recv().await
        {
            self.held.push_back(p);
        }
        let mut may_wait = true;
        loop {
            let pkts: Vec<&[u8]> = self.held.iter().map(Vec::as_slice).collect();
            match route_udp(router, inbound_tag, None, source, target, &pkts, may_wait) {
                Ok(d) => return d,
                Err(limit) => match tokio::time::timeout(limit, self.rx.recv()).await {
                    Ok(Some(p)) => self.held.push_back(p),
                    _ => may_wait = false,
                },
            }
        }
    }
}

pub(crate) fn route_udp(
    router: &Router,
    inbound_tag: &str,
    auth_user: Option<&str>,
    source: IpAddr,
    target: &TargetAddr,
    pkts: &[&[u8]],
    may_wait: bool,
) -> Result<RouteDecision, Duration> {
    let mut ctx = MatchContext {
        inbound: inbound_tag.to_string(),
        network: Network::Udp,
        source_ip: Some(source),
        target: target.clone(),
        protocol: None,
        sniffed_domain: None,
        client: None,
        auth_user: auth_user.map(str::to_string),
    };
    let mut start = ibbur_router::Resume::default();
    loop {
        match router.route_from(&ctx, start) {
            RouteStep::Done(d) => return Ok(d),
            RouteStep::Sniff(req) => {
                start = req.resume;
                if sniff::skip(target.port()) || !sniff::has_packet(&req.sniffers) {
                    continue;
                }
                let (peek, client) = sniff::packet_sniff(pkts, &req.sniffers);
                match peek {
                    Peek::Found(protocol, domain) => {
                        ctx.client = client;
                        ctx.protocol = Some(protocol.to_string());
                        ctx.sniffed_domain = domain;
                    }
                    Peek::More if may_wait => return Err(req.timeout.unwrap_or(sniff::TIMEOUT)),
                    Peek::More => ctx.protocol = Some("quic".to_string()),
                    Peek::Miss => {}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_tcp(
    rt: &InboundRuntime,
    log: &ConnLog,
    inbound_tag: &str,
    auth_user: Option<&str>,
    peer_addr: SocketAddr,
    target: TargetAddr,
    data: &[u8],
    expired: bool,
    protocol: Option<&str>,
) -> Result<Planned> {
    let mut ctx = MatchContext {
        inbound: inbound_tag.to_string(),
        network: Network::Tcp,
        source_ip: Some(peer_addr.ip()),
        target: target.clone(),
        protocol: protocol.map(str::to_string),
        sniffed_domain: None,
        client: None,
        auth_user: auth_user.map(str::to_string),
    };
    let mut start = ibbur_router::Resume::default();
    let decision = loop {
        match rt.router.route_from(&ctx, start) {
            RouteStep::Done(d) => break d,
            RouteStep::Sniff(req) => {
                start = req.resume;
                if sniff::skip(target.port()) || !sniff::has_stream(&req.sniffers) {
                    continue;
                }
                match sniff::stream(data, &req.sniffers) {
                    Peek::Found(protocol, domain) => {
                        ctx.client = sniff::stream_client(protocol, data);
                        ctx.protocol = Some(protocol.to_string());
                        ctx.sniffed_domain = domain;
                    }
                    Peek::More if !expired => {
                        return Ok(Planned::Wait(req.timeout.unwrap_or(sniff::TIMEOUT)));
                    }
                    _ => {}
                }
            }
        }
    };

    match decision.action {
        RouteAction::Reject => {
            log::debug!(
                "rejected tcp {} -> {} ({})",
                peer_addr,
                target,
                decision.rule_name
            );
            Ok(Planned::Ready(TcpPlan::Reject))
        }
        RouteAction::HijackDns => match &rt.dns {
            Some(dns) => Ok(Planned::Ready(TcpPlan::Dns(Arc::clone(dns)))),
            None => {
                log::debug!(
                    "hijack-dns matched tcp {} -> {} but no DnsServer configured; dropping",
                    peer_addr,
                    target
                );
                Ok(Planned::Ready(TcpPlan::Reject))
            }
        },
        RouteAction::Route => {
            let dial_target = match decision.resolved_domain {
                Some(real_domain) => TargetAddr::Domain(real_domain, target.port()),
                None => target.clone(),
            };
            let identity = match dial_target {
                TargetAddr::Ip(_) => ctx.sniffed_domain.take(),
                TargetAddr::Domain(..) => None,
            };
            Ok(Planned::Ready(TcpPlan::Dial(Box::new(TcpDial {
                log: log.clone(),
                ob: outbound(rt, &decision.outbound)?,
                target,
                dial_target,
                identity,
                outbound_tag: decision.outbound,
                rule_name: decision.rule_name,
                rule_payload: decision.rule_payload,
            }))))
        }
    }
}

pub(crate) fn dial_upstream(
    rt: &InboundRuntime,
    d: &TcpDial,
) -> impl std::future::Future<Output = Result<ProxyStream>> + Send + 'static {
    let (ob, identity, target) = (Arc::clone(&d.ob), d.identity.clone(), d.dial_target.clone());
    let label = |tag: &str| {
        format!(
            "outbound/{}[{tag}]",
            rt.outbounds.type_of(tag).unwrap_or_default()
        )
    };
    let using = label(&d.outbound_tag);
    let leaf = label(
        &rt.outbounds
            .real_tag(&d.outbound_tag)
            .unwrap_or_else(|| d.outbound_tag.clone()),
    );
    let log = d.log.clone();
    async move {
        log::info!("{}{leaf}: outbound connection to {target}", log.prefix());
        ibbur_proto::with_learning_identity(identity, ob.dial_tcp(&target))
            .await
            .inspect_err(|e| {
                log::error!(
                    "{}connection: open connection to {target} using {using}: {e:#}",
                    log.prefix()
                )
            })
    }
}

pub(crate) fn udp_nat_max(cfg: &ibbur_proto::config::InboundConfig) -> usize {
    match cfg.udp_nat_max {
        0 => 1024,
        n => n as usize,
    }
}

fn outbound(rt: &InboundRuntime, tag: &str) -> Result<OutboundRef> {
    rt.outbounds
        .get(tag)
        .ok_or_else(|| anyhow::anyhow!("outbound '{tag}' not found"))
}

pub(crate) fn track(
    rt: &InboundRuntime,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    dial: &TcpDial,
) -> (Arc<ActiveConnection>, ConnGuard) {
    let chains = rt.outbounds.resolve_chain(&dial.outbound_tag);
    let (dst_ip, host) = match &dial.dial_target {
        TargetAddr::Ip(sa) => (sa.ip().to_string(), String::new()),
        TargetAddr::Domain(d, _) => (
            dial.target
                .ip()
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            d.clone(),
        ),
    };
    let meta = ConnectionMeta {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_type}/{inbound_tag}"),
        source_ip: peer_addr.ip().to_string(),
        source_port: peer_addr.port().to_string(),
        destination_ip: dst_ip,
        destination_port: dial.dial_target.port().to_string(),
        host,
    };
    let conn = rt.stats.register(
        meta,
        chains,
        dial.rule_name.clone(),
        dial.rule_payload.clone(),
    );
    let guard = ConnGuard {
        stats: Arc::clone(&rt.stats),
        id: conn.id,
    };
    (conn, guard)
}

/// Routes, dials, tracks, and relays a TCP connection with 64 KiB buffers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    auth_user: Option<&str>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre_buf = initial_data.unwrap_or_default();
    let log = ConnLog::open(inbound_type, inbound_tag, peer_addr, &target, auth_user);
    let started = tokio::time::Instant::now();
    let mut expired = false;
    let plan = loop {
        match plan_tcp(
            &rt,
            &log,
            inbound_tag,
            auth_user,
            peer_addr,
            target.clone(),
            &pre_buf,
            expired,
            None,
        )? {
            Planned::Ready(p) => break p,
            Planned::Wait(limit) => {
                let mut chunk = [0u8; 4096];
                match tokio::time::timeout_at(started + limit, client.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => {
                        pre_buf.extend_from_slice(&chunk[..n]);
                        expired = pre_buf.len() >= 16 * 1024;
                    }
                    _ => expired = true,
                }
            }
        }
    };
    match plan {
        TcpPlan::Reject => Ok(()),
        TcpPlan::Dns(dns) => handle_hijacked_tcp_dns(client, pre_buf, &dns, peer_addr.ip()).await,
        TcpPlan::Dial(dial) => {
            relay_tcp_inner(
                rt,
                inbound_tag,
                inbound_type,
                peer_addr,
                client,
                *dial,
                pre_buf,
            )
            .await
        }
    }
}

async fn relay_tcp_inner<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    dial: TcpDial,
    mut pre_buf: Vec<u8>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut upstream: ProxyStream = dial_upstream(&rt, &dial).await?;
    let (conn, _guard) = track(&rt, inbound_tag, inbound_type, peer_addr, &dial);

    // Fast path on Linux: when both sides are raw TCP sockets (direct / AWG bind_interface),
    // skip the 50ms proxy-header bundling wait when `pre_buf` is empty and use in-kernel
    // zero-copy `splice(2)` (no userspace copies, no 128 KiB per-connection heap buffers).
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut pre_flushed = false;
    #[cfg(target_os = "linux")]
    if (&client as &dyn Any).is::<TcpStream>()
        && upstream.as_ref().as_any().is::<TcpStream>()
        && let Ok((up_pipe, down_pipe)) = PipePair::new_pair()
    {
        if !pre_buf.is_empty() {
            upstream.write_all(&pre_buf).await?;
            upstream.flush().await?;
            rt.stats.add_upload(&conn, pre_buf.len() as u64);
            pre_buf.clear();
            pre_flushed = true;
        }
        if let (Some(c_tcp), Some(u_tcp)) = (
            (&client as &dyn Any).downcast_ref::<TcpStream>(),
            upstream.as_ref().as_any().downcast_ref::<TcpStream>(),
        ) {
            match splice_bidirectional_tracked(c_tcp, u_tcp, up_pipe, down_pipe, &rt.stats, &conn)
                .await
            {
                Ok(()) | Err(RelayError::Read | RelayError::Write) => return Ok(()),
                Err(RelayError::SpliceUnsupported) => {
                    // Fall back losslessly to userspace relay without re-sending `pre_buf`
                }
            }
        }
    }

    // H11: Wait briefly (50ms) for client's first write so client-speaks-first protocols (HTTP/TLS)
    // still bundle proxy request headers + first payload in 1 RTT (preserving Vision camouflage),
    // while server-speaks-first protocols (SSH/SMTP/MySQL) flush the proxy header automatically after 50ms!
    let mut client_eof = false;
    if pre_buf.is_empty() && !pre_flushed {
        let mut first = vec![0u8; 8192];
        match tokio::time::timeout(EARLY_DATA_WAIT, client.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => {
                first.truncate(n);
                pre_buf = first;
            }
            Ok(Ok(_)) => {
                client_eof = true;
                upstream.flush().await?;
                let _ = upstream.shutdown().await;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Server-speaks-first: flush proxy request header alone so upstream dials immediately.
                upstream.flush().await?;
            }
        }
    }

    if !pre_buf.is_empty() {
        upstream.write_all(&pre_buf).await?;
        upstream.flush().await?;
        rt.stats.add_upload(&conn, pre_buf.len() as u64);
    }

    if client_eof {
        let _ = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn).await;
    } else {
        let _ = copy_bidirectional_tracked(&mut client, &mut upstream, &rt.stats, &conn).await;
    }
    Ok(())
}

#[derive(Debug)]
enum RelayError {
    #[cfg(target_os = "linux")]
    SpliceUnsupported,
    Read,
    Write,
}

async fn join_directions(
    up: impl Future<Output = Result<(), RelayError>>,
    down: impl Future<Output = Result<(), RelayError>>,
) -> Result<(), RelayError> {
    let (mut up, mut down) = (pin!(up), pin!(down));
    tokio::select! {
        biased;
        res = &mut up => match res {
            Ok(()) => down.await,
            Err(RelayError::Write) => {
                let _ = tokio::time::timeout(BROKEN_UPLOAD_LINGER, down).await;
                Err(RelayError::Write)
            }
            Err(e) => Err(e),
        },
        res = &mut down => {
            res?;
            up.await
        }
    }
}

#[cfg(target_os = "linux")]
struct PipePair {
    r: std::os::fd::RawFd,
    w: std::os::fd::RawFd,
}

#[cfg(target_os = "linux")]
impl PipePair {
    fn new() -> io::Result<Self> {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Keep the default 64 KiB kernel pipe size (matches RELAY_BUF_SIZE without inflating
        // `pipe-user-pages-soft` quota on low-RAM MIPS routers).
        Ok(Self {
            r: fds[0],
            w: fds[1],
        })
    }

    fn new_pair() -> io::Result<(Self, Self)> {
        let a = Self::new()?;
        let b = Self::new()?;
        Ok((a, b))
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipePair {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.r);
            libc::close(self.w);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_splice_unsupported_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
    )
}

#[cfg(target_os = "linux")]
fn splice_once(
    fd_in: std::os::fd::RawFd,
    fd_out: std::os::fd::RawFd,
    len: usize,
) -> io::Result<usize> {
    loop {
        let rc = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_direction<F>(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: PipePair,
    any_moved: &AtomicBool,
    on_bytes: F,
) -> Result<(), RelayError>
where
    F: Fn(u64),
{
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut in_pipe = 0usize;
    let mut eof = false;

    loop {
        // Invariant: `in_pipe == 0` before reading `src` -> pipe is empty, so EAGAIN means `src`
        // is not readable (never that the pipe is full).
        while in_pipe == 0 && !eof {
            src.readable().await.map_err(|_| RelayError::Read)?;
            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe.w, RELAY_BUF_SIZE)
            }) {
                Ok(0) => {
                    any_moved.store(true, Ordering::Release);
                    eof = true;
                }
                Ok(n) => {
                    any_moved.store(true, Ordering::Release);
                    in_pipe = n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if is_splice_unsupported_err(&e) && !any_moved.load(Ordering::Acquire) => {
                    return Err(RelayError::SpliceUnsupported);
                }
                Err(_) => return Err(RelayError::Read),
            }
        }

        // Invariant: `in_pipe > 0` before writing `dst` -> pipe is non-empty, so EAGAIN means `dst`
        // is not writable (never that the pipe is empty).
        while in_pipe > 0 {
            dst.writable().await.map_err(|_| RelayError::Write)?;
            match dst.try_io(Interest::WRITABLE, || splice_once(pipe.r, dst_fd, in_pipe)) {
                Ok(0) => return Err(RelayError::Write),
                Ok(n) => {
                    in_pipe -= n;
                    on_bytes(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => return Err(RelayError::Write),
            }
        }

        if eof {
            let _ = unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
            return Ok(());
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_bidirectional_tracked(
    client: &TcpStream,
    upstream: &TcpStream,
    up_pipe: PipePair,
    down_pipe: PipePair,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> Result<(), RelayError> {
    let any_moved = AtomicBool::new(false);
    let up_fut = splice_one_direction(client, upstream, up_pipe, &any_moved, |n| {
        stats.add_upload(conn, n);
    });
    let down_fut = splice_one_direction(upstream, client, down_pipe, &any_moved, |n| {
        stats.add_download(conn, n);
    });

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = join_directions(up_fut, down_fut) => res,
    }
}

async fn copy_downstream_only<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> io::Result<()>
where
    A: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = upstream.read(&mut buf).await?;
            if n == 0 {
                let _ = client.flush().await;
                let _ = client.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            client.write_all(&buf[..n]).await?;
            client.flush().await?;
            stats.add_download(conn, n as u64);
        }
    };
    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = down_fut => res,
    }
}

async fn copy_bidirectional_tracked<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> Result<(), RelayError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    // H2: Always flush after write_all so buffered outbounds (Tls13Stream, Shadowsocks, Vision)
    // never leave encrypted record tail bytes stuck in userspace when TCP send buffers transiently fill.
    let up_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = cr.read(&mut buf).await.map_err(|_| RelayError::Read)?;
            if n == 0 {
                let _ = uw.flush().await;
                let _ = uw.shutdown().await;
                return Ok(());
            }
            uw.write_all(&buf[..n])
                .await
                .map_err(|_| RelayError::Write)?;
            uw.flush().await.map_err(|_| RelayError::Write)?;
            stats.add_upload(conn, n as u64);
        }
    };

    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = ur.read(&mut buf).await.map_err(|_| RelayError::Read)?;
            if n == 0 {
                let _ = cw.flush().await;
                let _ = cw.shutdown().await;
                return Ok(());
            }
            cw.write_all(&buf[..n])
                .await
                .map_err(|_| RelayError::Write)?;
            cw.flush().await.map_err(|_| RelayError::Write)?;
            stats.add_download(conn, n as u64);
        }
    };

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = join_directions(up_fut, down_fut) => res,
    }
}

/// Answers RFC 1035 TCP DNS (2-byte BE length-prefixed messages) via `DnsServer`.
pub(crate) async fn handle_hijacked_tcp_dns<S>(
    mut client: S,
    mut buf: Vec<u8>,
    dns: &DnsServer,
    client_ip: IpAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tmp = [0u8; 4096];
    loop {
        while buf.len() >= 2 {
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if msg_len == 0 || msg_len > 4096 {
                return Ok(());
            }
            if buf.len() < 2 + msg_len {
                break;
            }
            let query = buf[2..2 + msg_len].to_vec();
            buf.drain(..2 + msg_len);
            if let Some(reply) = dns.handle_query(&query, Some(client_ip)).await
                && reply.len() <= u16::MAX as usize
            {
                let mut frame = Vec::with_capacity(2 + reply.len());
                frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                frame.extend_from_slice(&reply);
                client.write_all(&frame).await?;
                client.flush().await?;
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return Ok(()),
            Ok(Ok(n)) => {
                if buf.len() + n > 8192 {
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn listen_zones_bind_to_their_interface() {
        let SocketAddr::V6(a) = parse_listen_addr("fe80::1%lo", 1080).unwrap() else {
            panic!()
        };
        assert_eq!((a.port(), a.scope_id()), (1080, 1));
        assert!(parse_listen_addr("fe80::1%no-such-if0", 1).is_err());
        assert!(parse_listen_addr("[::1]", 1).is_err());
        assert!(parse_listen_addr("1.2.3.4%lo", 1).is_err());
    }

    pub(crate) struct Capture(std::sync::Mutex<Vec<(log::Level, String)>>);

    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, r: &log::Record) {
            self.0
                .lock()
                .unwrap()
                .push((r.level(), r.args().to_string()));
        }
        fn flush(&self) {}
    }

    pub(crate) fn captured_logs() -> &'static Capture {
        static CAP: std::sync::OnceLock<&'static Capture> = std::sync::OnceLock::new();
        CAP.get_or_init(|| {
            let cap: &'static Capture = Box::leak(Box::new(Capture(Default::default())));
            let _ = log::set_logger(cap);
            log::set_max_level(log::LevelFilter::Trace);
            cap
        })
    }

    pub(crate) fn logged(level: log::Level, needle: &str) -> Vec<String> {
        captured_logs()
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, m)| *l == level && m.contains(needle))
            .map(|(_, m)| m.clone())
            .collect()
    }

    #[tokio::test]
    async fn a_failed_dial_is_logged_as_an_error_naming_the_outbound() {
        captured_logs();
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"dial-log-probe","server":"127.0.0.1","server_port":{port}}}],"route":{{"final":"dial-log-probe"}}}}"#
        ))
        .unwrap();
        let rt = InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: StatsRegistry::new(),
        };
        let target = TargetAddr::Domain("probe.example".into(), 443);
        let d = TcpDial {
            log: ConnLog::open("t", "in", "10.0.0.2:5000".parse().unwrap(), &target, None),
            ob: rt.outbounds.get("dial-log-probe").unwrap(),
            target: target.clone(),
            dial_target: target,
            identity: None,
            outbound_tag: "dial-log-probe".into(),
            rule_name: String::new(),
            rule_payload: String::new(),
        };
        assert!(dial_upstream(&rt, &d).await.is_err());
        let errs = logged(log::Level::Error, "dial-log-probe");
        assert_eq!(errs.len(), 1, "{errs:?}");
        let (id, rest) = split_prefix(&errs[0]).unwrap();
        assert!(
            rest.starts_with(
                "connection: open connection to probe.example:443 using outbound/socks[dial-log-probe]: "
            ),
            "{errs:?}"
        );
        let out = logged(log::Level::Info, "outbound/socks[dial-log-probe]");
        assert_eq!(
            out.iter()
                .map(|m| split_prefix(m).unwrap())
                .collect::<Vec<_>>(),
            vec![(
                id,
                "outbound/socks[dial-log-probe]: outbound connection to probe.example:443"
            )]
        );
    }

    pub(crate) fn split_prefix(m: &str) -> Option<(u32, &str)> {
        let rest = m.strip_prefix('[')?;
        let (id, rest) = rest.split_once(' ')?;
        let (took, rest) = rest.split_once("] ")?;
        let took_ok = took
            .strip_suffix("ms")
            .is_some_and(|n| n.parse::<u64>().is_ok())
            || took.ends_with('s');
        took_ok.then_some((id.parse().ok()?, rest))
    }

    #[test]
    fn elapsed_is_formatted_like_the_reference() {
        for (ms, want) in [
            (0, "0ms"),
            (7, "7ms"),
            (999, "999ms"),
            (1_000, "1.0s"),
            (1_050, "1.5s"),
            (12_340, "12.34s"),
            (59_999, "59.99s"),
            (60_000, "1m0s"),
            (3_725_000, "62m5s"),
        ] {
            assert_eq!(format_elapsed(Duration::from_millis(ms)), want, "{ms}");
        }
    }

    #[tokio::test]
    async fn a_relayed_connection_logs_its_inbound_and_outbound_under_one_id() {
        captured_logs();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap();
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"log-leaf"},{"type":"selector","tag":"log-sel","outbounds":["log-leaf"]}],"route":{"final":"log-sel"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: StatsRegistry::new(),
        });
        let (_ours, theirs) = tokio::io::duplex(1024);
        tokio::spawn(relay_tcp(
            rt,
            "log-in",
            "mixed",
            "10.0.0.9:5000".parse().unwrap(),
            theirs,
            TargetAddr::Ip(to),
            None,
            None,
        ));
        let _accepted = l.accept().await.unwrap();
        let lines: Vec<String> = logged(log::Level::Info, "")
            .into_iter()
            .filter(|m| {
                m.contains("[log-in]") || m.contains("[log-leaf]") || m.contains("[log-sel]")
            })
            .collect();
        let parsed: Vec<_> = lines.iter().map(|m| split_prefix(m).unwrap()).collect();
        assert_eq!(
            parsed.iter().map(|p| p.1).collect::<Vec<_>>(),
            vec![
                "inbound/mixed[log-in]: inbound connection from 10.0.0.9:5000".to_string(),
                format!("inbound/mixed[log-in]: inbound connection to {to}"),
                format!("outbound/direct[log-leaf]: outbound connection to {to}"),
            ]
        );
        assert!(parsed.iter().all(|p| p.0 == parsed[0].0));
    }

    fn sniff_rt(rules: &str) -> Arc<InboundRuntime> {
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":{rules},"final":"direct"}}}}"#
        ))
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: StatsRegistry::new(),
        })
    }

    #[test]
    fn a_quic_client_rule_sees_the_sniffed_client() {
        let rt = sniff_rt(r#"[{"action":"sniff"},{"client":"firefox","action":"reject"}]"#);
        let hello = crate::sniff::tests::quic_hello("a.example.com");
        let seal = |frames: &[u8], pad| {
            ibbur_desync::parser::seal_quic_initial(
                ibbur_desync::parser::QuicVersion::V1,
                &[9; 8],
                &[],
                &[],
                0,
                frames,
                pad,
            )
            .unwrap()
        };
        let route = |p: &[u8]| {
            route_udp(
                &rt.router,
                "in",
                None,
                "10.0.0.2".parse().unwrap(),
                &TargetAddr::Ip("192.0.2.9:443".parse().unwrap()),
                &[p],
                false,
            )
            .unwrap()
            .action
        };
        let firefox = seal(&crate::sniff::tests::crypto(0, &hello), 0);
        let padded = seal(&crate::sniff::tests::crypto(0, &hello), 1200);
        assert_eq!(route(&firefox), ibbur_router::RouteAction::Reject);
        assert_eq!(route(&padded), ibbur_router::RouteAction::Route);
    }

    #[test]
    fn a_sniffed_name_rides_along_with_an_ip_dial() {
        let rt = sniff_rt(r#"[{"action":"sniff"}]"#);
        let hello = crate::sniff::client_hello(Some("Video.Example.com"));
        let log = ConnLog::open(
            "t",
            "in",
            "10.0.0.2:5000".parse().unwrap(),
            &TargetAddr::Domain("x".into(), 1),
            None,
        );
        let plan = |target: TargetAddr| match plan_tcp(
            &rt,
            &log,
            "in",
            None,
            "10.0.0.2:5000".parse().unwrap(),
            target,
            &hello,
            false,
            None,
        )
        .unwrap()
        {
            Planned::Ready(TcpPlan::Dial(d)) => d.identity,
            _ => panic!("expected a dial"),
        };
        assert_eq!(
            plan(TargetAddr::Ip("192.0.2.9:443".parse().unwrap())).as_deref(),
            Some("video.example.com")
        );
        assert_eq!(plan(TargetAddr::Domain("a.example".into(), 443)), None);
    }

    #[test]
    fn the_ssh_banner_names_the_client_for_client_rules() {
        let rt =
            sniff_rt(r#"[{"action":"sniff"},{"client":["OpenSSH_9.6 Ubuntu"],"action":"reject"}]"#);
        let log = ConnLog::open(
            "t",
            "in",
            "10.0.0.2:5000".parse().unwrap(),
            &TargetAddr::Domain("x".into(), 1),
            None,
        );
        let plan = |data: &[u8]| {
            plan_tcp(
                &rt,
                &log,
                "in",
                None,
                "10.0.0.2:5000".parse().unwrap(),
                TargetAddr::Ip("192.0.2.9:22".parse().unwrap()),
                data,
                false,
                None,
            )
            .unwrap()
        };
        let rejected = |p: Planned| matches!(p, Planned::Ready(TcpPlan::Reject));
        assert!(rejected(plan(b"SSH-2.0-OpenSSH_9.6 Ubuntu\r\n")));
        assert!(rejected(plan(b"SSH-2.0-OpenSSH_9.6 Ubuntu\n\x00\x00")));
        assert!(rejected(plan(b"SSH-2.0-OpenSSH_9.6 Ubuntu")));
        assert!(!rejected(plan(b"SSH-2.0-dropbear\r\n")));
        assert!(!rejected(plan(b"SSH-2.0-OpenSSH_9.6 Ubuntu-x\r\n")));
    }

    async fn send_split_hello(sni: &str) -> Option<Vec<u8>> {
        let rt = sniff_rt(r#"[{"action":"sniff"},{"domain":["blocked.test"],"action":"reject"}]"#);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = TargetAddr::Ip(l.local_addr().unwrap());
        let (mut ours, theirs) = tokio::io::duplex(65536);
        let relay = tokio::spawn(async move {
            relay_tcp(
                rt,
                "in",
                "socks",
                "10.0.0.2:5000".parse().unwrap(),
                theirs,
                target,
                None,
                None,
            )
            .await
        });
        let ch = crate::sniff::client_hello(Some(sni));
        ours.write_all(&ch[..20]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        ours.write_all(&ch[20..]).await.unwrap();
        let got = match tokio::time::timeout(Duration::from_millis(600), l.accept()).await {
            Ok(Ok((mut c, _))) => {
                let mut b = vec![0u8; ch.len()];
                c.read_exact(&mut b).await.unwrap();
                Some(b)
            }
            _ => None,
        };
        drop(ours);
        let _ = tokio::time::timeout(Duration::from_secs(2), relay).await;
        got
    }

    #[tokio::test]
    async fn relay_sniffs_a_client_hello_split_over_two_reads() {
        assert_eq!(send_split_hello("blocked.test").await, None);
        assert_eq!(
            send_split_hello("fine.test").await,
            Some(crate::sniff::client_hello(Some("fine.test")))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_tcp_bidirectional_transfers_payload_and_half_closes() {
        use tokio::net::TcpListener;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_listener.local_addr().unwrap();
        let stats = StatsRegistry::new();
        let stats_c = Arc::clone(&stats);
        let relay_task = tokio::spawn(async move {
            #[allow(unused_imports)]
            use ibbur_proto::AsyncReadWrite;
            let (cli, _) = front_listener.accept().await.unwrap();
            let up = TcpStream::connect(echo_addr).await.unwrap();
            // Verify `as_ref().as_any()` downcasts cleanly even with `AsyncReadWrite` in scope!
            let boxed: ProxyStream = Box::new(up);
            assert!(boxed.as_ref().as_any().is::<TcpStream>());
            let u_tcp = boxed.as_ref().as_any().downcast_ref::<TcpStream>().unwrap();
            let (up_pipe, down_pipe) = PipePair::new_pair().unwrap();
            let conn = stats_c.register(
                ConnectionMeta {
                    network: "tcp".into(),
                    conn_type: "test".into(),
                    source_ip: "127.0.0.1".into(),
                    source_port: "1".into(),
                    destination_ip: "127.0.0.1".into(),
                    destination_port: echo_addr.port().to_string(),
                    host: String::new(),
                },
                vec!["direct".into()],
                "Match".into(),
                String::new(),
            );
            splice_bidirectional_tracked(&cli, u_tcp, up_pipe, down_pipe, &stats_c, &conn)
                .await
                .map_err(|_| io::Error::other("splice failed"))
                .unwrap();
            stats_c.unregister(conn.id);
        });

        let client = TcpStream::connect(front_addr).await.unwrap();
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let payload_clone = payload.clone();
        let (mut rd, mut wr) = client.into_split();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload_clone).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut echoed = Vec::new();
        rd.read_to_end(&mut echoed).await.unwrap();
        writer.await.unwrap();
        relay_task.await.unwrap();
        echo_task.await.unwrap();
        assert_eq!(echoed, payload);
    }

    pub(crate) struct WritesFail<T>(pub(crate) T);

    impl<T: AsyncRead + Unpin> AsyncRead for WritesFail<T> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            b: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, b)
        }
    }

    impl<T: Unpin> AsyncWrite for WritesFail<T> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    pub(crate) struct ReadsFail;

    impl AsyncRead for ReadsFail {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }

    fn test_conn(stats: &StatsRegistry) -> Arc<ActiveConnection> {
        stats.register(
            ConnectionMeta {
                network: "tcp".into(),
                conn_type: "test".into(),
                source_ip: "127.0.0.1".into(),
                source_port: "1".into(),
                destination_ip: "127.0.0.1".into(),
                destination_port: "2".into(),
                host: String::new(),
            },
            vec!["direct".into()],
            "Match".into(),
            String::new(),
        )
    }

    #[tokio::test]
    async fn an_answer_sent_before_the_upload_broke_still_reaches_the_client() {
        let stats = StatsRegistry::new();
        let conn = test_conn(&stats);
        let (mut app, mut client) = tokio::io::duplex(1024);
        let (mut origin, upstream) = tokio::io::duplex(1024);
        let mut upstream = WritesFail(upstream);
        app.write_all(b"body").await.unwrap();
        let answer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            origin.write_all(b"413").await.unwrap();
        });
        let relay = tokio::spawn(async move {
            let _ = copy_bidirectional_tracked(&mut client, &mut upstream, &stats, &conn).await;
        });
        let mut got = Vec::new();
        app.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"413");
        answer.await.unwrap();
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn a_broken_upload_does_not_keep_a_silent_upstream_open() {
        let stats = StatsRegistry::new();
        let conn = test_conn(&stats);
        let (mut app, mut client) = tokio::io::duplex(1024);
        let (_origin, upstream) = tokio::io::duplex(1024);
        let mut upstream = WritesFail(upstream);
        app.write_all(b"body").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(4),
            copy_bidirectional_tracked(&mut client, &mut upstream, &stats, &conn),
        )
        .await
        .expect("relay outlived its broken upload")
        .unwrap_err();
    }

    #[tokio::test]
    async fn an_upload_goes_on_after_the_upstream_finished_sending() {
        let stats = StatsRegistry::new();
        let conn = test_conn(&stats);
        let (mut app, mut client) = tokio::io::duplex(1024);
        let (mut origin, mut upstream) = tokio::io::duplex(1024);
        origin.shutdown().await.unwrap();
        let relay = tokio::spawn(async move {
            copy_bidirectional_tracked(&mut client, &mut upstream, &stats, &conn).await
        });
        assert_eq!(app.read(&mut [0u8; 1]).await.unwrap(), 0);
        app.write_all(b"late").await.unwrap();
        app.shutdown().await.unwrap();
        let mut got = Vec::new();
        origin.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"late");
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_reset_client_ends_the_relay_at_once() {
        let stats = StatsRegistry::new();
        let conn = test_conn(&stats);
        let mut client = tokio::io::join(ReadsFail, tokio::io::sink());
        let (_origin, mut upstream) = tokio::io::duplex(1024);
        tokio::time::timeout(
            Duration::from_millis(300),
            copy_bidirectional_tracked(&mut client, &mut upstream, &stats, &conn),
        )
        .await
        .expect("relay lingered after the client was reset")
        .unwrap_err();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_delivers_the_answer_of_an_upstream_that_already_reset() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut upstream = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut origin, _) = l.accept().await.unwrap();
        upstream.write_all(b"unread").await.unwrap();
        origin.write_all(b"413").await.unwrap();
        origin.readable().await.unwrap();
        drop(origin);

        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(front.local_addr().unwrap())
            .await
            .unwrap();
        let (client, _) = front.accept().await.unwrap();
        app.write_all(b"body").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let stats = StatsRegistry::new();
        let conn = test_conn(&stats);
        let (up, down) = PipePair::new_pair().unwrap();
        assert!(
            splice_bidirectional_tracked(&client, &upstream, up, down, &stats, &conn)
                .await
                .is_err()
        );
        drop(client);
        let mut got = [0u8; 3];
        app.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"413");
    }
}
