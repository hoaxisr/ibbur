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
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use ibbur_outbound::OutboundRegistry;
use ibbur_outbound::block::Blocked;
use ibbur_proto::stats::{ActiveConnection, ConnectionMeta, StatsRegistry};
use ibbur_proto::traits::OutboundLookup;
use ibbur_proto::{LogId, Network, PacketStream, ProxyStream, RemoteError, TargetAddr};
use ibbur_router::{
    DnsServer, MatchContext, ResolveRequest, Resume, RouteAction, RouteDecision, RouteStep, Router,
    join_ips,
};

use crate::sniff::{self, Peek};
use crate::udp::Datagram;

const RELAY_BUF_SIZE: usize = 64 * 1024;
const DNS_STREAM_IDLE: Duration = Duration::from_secs(10);
const DNS_STREAM_PIPELINE: usize = 32;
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

pub(crate) struct Tracked {
    stats: Arc<StatsRegistry>,
    conn: Arc<ActiveConnection>,
}

impl Tracked {
    pub(crate) fn add_upload(&self, bytes: usize) {
        self.stats.add_upload(&self.conn, bytes as u64);
    }

    pub(crate) fn add_download(&self, bytes: usize) {
        self.stats.add_download(&self.conn, bytes as u64);
    }
}

impl std::ops::Deref for Tracked {
    type Target = ActiveConnection;

    fn deref(&self) -> &ActiveConnection {
        &self.conn
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.stats.unregister(self.conn.id);
    }
}

pub(crate) enum TcpPlan {
    Reject,
    Drop,
    Dns(Arc<DnsServer>),
    Dial(Box<TcpDial>),
}

pub(crate) fn log_inbound(
    kind: &str,
    tag: &str,
    peer: SocketAddr,
    target: &TargetAddr,
    user: Option<&str>,
) {
    log::info!("inbound/{kind}[{tag}]: inbound connection from {peer}");
    let u = user_label(user);
    log::info!("inbound/{kind}[{tag}]: {u}inbound connection to {target}");
}

pub(crate) fn log_inbound_packets(kind: &str, tag: &str, peer: SocketAddr, target: &TargetAddr) {
    log::info!("inbound/{kind}[{tag}]: inbound packet connection from {peer}");
    log::info!("inbound/{kind}[{tag}]: inbound packet connection to {target}");
}

pub(crate) fn user_label(user: Option<&str>) -> String {
    user.map(|u| format!("[{u}] ")).unwrap_or_default()
}

pub(crate) fn log_decision(dec: &RouteDecision) {
    for line in &dec.trace {
        log::debug!("router: {line}");
    }
    if dec.action == RouteAction::Reject && !dec.rule.is_empty() {
        log::debug!("router: connection closed: rejected");
    }
}

fn trace_sniffed(
    start: &mut ibbur_router::Resume,
    what: &str,
    protocol: &str,
    domain: Option<&str>,
    client: Option<&str>,
) {
    if log::log_enabled!(log::Level::Debug) {
        let mut line = format!("{what}: {protocol}");
        for (name, value) in [("domain", domain), ("client", client)] {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                line.push_str(&format!(", {name}: {v}"));
            }
        }
        start.trace.push(line);
    }
}

pub(crate) struct TcpDial {
    pub target: TargetAddr,
    pub identity: Option<String>,
    pub dec: RouteDecision,
}

pub(crate) enum Planned {
    Ready(TcpPlan),
    Wait(Duration),
    Resolve(Box<ResolveRequest>),
}

#[derive(Debug)]
pub(crate) enum UdpPause {
    Wait(Duration),
    Resolve(Box<ResolveRequest>),
}

struct Answer {
    rule: usize,
    host: String,
    ips: Vec<IpAddr>,
}

#[derive(Default)]
pub(crate) struct Answers(VecDeque<Answer>);

const MAX_ANSWERS: usize = 256;

impl Answers {
    pub(crate) fn add(&mut self, req: &ResolveRequest, ips: Vec<IpAddr>) {
        if self.0.len() >= MAX_ANSWERS {
            self.0.pop_front();
        }
        self.0.push_back(Answer {
            rule: req.resume.index,
            host: req.host.clone(),
            ips,
        });
    }

    pub(crate) fn forget_failures(&mut self) {
        self.0.retain(|a| !a.ips.is_empty());
    }

    fn resume(&self, req: Box<ResolveRequest>) -> Result<Resume, Box<ResolveRequest>> {
        let same = |a: &&Answer| a.rule == req.resume.index && a.host == req.host;
        let Some(Answer { ips, .. }) = self.0.iter().find(same) else {
            return Err(req);
        };
        let mut start = req.resume;
        start.trace.clear();
        if log::log_enabled!(log::Level::Debug) && !ips.is_empty() {
            start
                .trace
                .push(format!("resolved [{}]", join_ips(ips, " ")));
        }
        start.addresses = ips.clone();
        Ok(start)
    }
}

pub(crate) fn resolve(
    rt: &InboundRuntime,
    req: &ResolveRequest,
    source: IpAddr,
    network: Network,
) -> impl Future<Output = Vec<IpAddr>> + Send + 'static {
    let dns = rt.dns.clone();
    let (host, options) = (req.host.clone(), req.options.clone());
    for line in &req.resume.trace {
        log::debug!("router: {line}");
    }
    async move {
        let found = match dns {
            Some(dns) => dns.lookup(&host, source, network.as_str(), &options).await,
            None => Err(anyhow::anyhow!("no DNS server")),
        };
        found.unwrap_or_else(|e| {
            log::error!("router: lookup {host}: {e:#}");
            Vec::new()
        })
    }
}

pub(crate) struct UdpInbox {
    held: VecDeque<Datagram>,
    rx: mpsc::UnboundedReceiver<Datagram>,
}

impl UdpInbox {
    pub(crate) fn new(rx: mpsc::UnboundedReceiver<Datagram>) -> Self {
        Self {
            held: VecDeque::new(),
            rx,
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<Datagram> {
        let next = match self.held.pop_front() {
            Some(d) => Some(d),
            None => self.rx.recv().await,
        };
        next.map(Datagram::taken)
    }

    pub(crate) async fn route(
        &mut self,
        rt: &InboundRuntime,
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
        let mut answers = Answers::default();
        loop {
            let pkts: Vec<&[u8]> = self.held.iter().map(|d| d.data.as_slice()).collect();
            match route_udp(
                &rt.router,
                inbound_tag,
                None,
                source,
                target,
                &pkts,
                may_wait,
                &answers,
            ) {
                Ok(d) => {
                    log_decision(&d);
                    return d;
                }
                Err(UdpPause::Resolve(req)) => {
                    let ips = resolve(rt, &req, source, Network::Udp).await;
                    answers.add(&req, ips);
                }
                Err(UdpPause::Wait(limit)) => {
                    match tokio::time::timeout(limit, self.rx.recv()).await {
                        Ok(Some(p)) => self.held.push_back(p),
                        _ => may_wait = false,
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn route_udp(
    router: &Router,
    inbound_tag: &str,
    auth_user: Option<&str>,
    source: IpAddr,
    target: &TargetAddr,
    pkts: &[&[u8]],
    may_wait: bool,
    answers: &Answers,
) -> Result<RouteDecision, UdpPause> {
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
        match router.route_from(&ctx, std::mem::take(&mut start)) {
            RouteStep::Done(d) => return Ok(d),
            RouteStep::Resolve(req) => {
                start = answers.resume(req).map_err(UdpPause::Resolve)?;
                if start.addresses.is_empty() {
                    return Ok(RouteDecision::unresolved(start.trace));
                }
            }
            RouteStep::Sniff(req) => {
                start = req.resume;
                if sniff::skip(target.port()) || !sniff::has_packet(&req.sniffers) {
                    continue;
                }
                let (peek, client) = sniff::packet_sniff(pkts, &req.sniffers);
                match peek {
                    Peek::Found(protocol, domain) => {
                        trace_sniffed(
                            &mut start,
                            "sniffed packet protocol",
                            protocol,
                            domain.as_deref(),
                            client.as_deref(),
                        );
                        ctx.client = client;
                        ctx.protocol = Some(protocol.to_string());
                        ctx.sniffed_domain = domain;
                    }
                    Peek::More if may_wait => {
                        return Err(UdpPause::Wait(req.timeout.unwrap_or(sniff::TIMEOUT)));
                    }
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
    inbound_tag: &str,
    auth_user: Option<&str>,
    peer_addr: SocketAddr,
    target: TargetAddr,
    data: &[u8],
    expired: bool,
    answers: &Answers,
) -> Result<Planned> {
    let mut ctx = MatchContext {
        inbound: inbound_tag.to_string(),
        network: Network::Tcp,
        source_ip: Some(peer_addr.ip()),
        target: target.clone(),
        protocol: None,
        sniffed_domain: None,
        client: None,
        auth_user: auth_user.map(str::to_string),
    };
    let mut start = ibbur_router::Resume::default();
    let mut sniff_rule = false;
    let decision = loop {
        match rt.router.route_from(&ctx, std::mem::take(&mut start)) {
            RouteStep::Done(d) => break d,
            RouteStep::Resolve(req) => match answers.resume(req) {
                Ok(s) if s.addresses.is_empty() => break RouteDecision::unresolved(s.trace),
                Ok(s) => start = s,
                Err(req) => return Ok(Planned::Resolve(req)),
            },
            RouteStep::Sniff(req) => {
                start = req.resume;
                sniff_rule = true;
                if sniff::skip(target.port()) || !sniff::has_stream(&req.sniffers) {
                    continue;
                }
                match sniff::stream(data, &req.sniffers) {
                    Peek::Found(protocol, domain) => {
                        ctx.client = sniff::stream_client(protocol, data);
                        trace_sniffed(
                            &mut start,
                            "sniffed protocol",
                            protocol,
                            domain.as_deref(),
                            ctx.client.as_deref().filter(|_| domain.is_some()),
                        );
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

    log_decision(&decision);
    match decision.action {
        RouteAction::Reject if decision.drop && !sniff_rule => Ok(Planned::Ready(TcpPlan::Drop)),
        RouteAction::Reject => Ok(Planned::Ready(TcpPlan::Reject)),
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
            let target = dial_target(&decision, target);
            let identity = match target {
                TargetAddr::Ip(_) => ctx.sniffed_domain.take(),
                TargetAddr::Domain(..) => None,
            };
            Ok(Planned::Ready(TcpPlan::Dial(Box::new(TcpDial {
                target,
                identity,
                dec: decision,
            }))))
        }
    }
}

pub(crate) fn dial_target(dec: &RouteDecision, target: TargetAddr) -> TargetAddr {
    match &dec.resolved_domain {
        Some(real) => TargetAddr::Domain(real.clone(), target.port()),
        None => target,
    }
}

pub(crate) fn udp_dial_target(dec: &RouteDecision, target: &TargetAddr) -> TargetAddr {
    match dec.addresses.first() {
        Some(ip) => TargetAddr::Ip(SocketAddr::new(*ip, target.port())),
        None => target.clone(),
    }
}

struct Leaf {
    kind: String,
    label: String,
}

impl Leaf {
    fn of(rt: &InboundRuntime, tag: &str) -> Self {
        let leaf = rt.outbounds.real_tag(tag);
        let leaf = leaf.as_deref().unwrap_or(tag);
        let kind = rt.outbounds.type_of(leaf).unwrap_or_default().to_string();
        Self {
            label: format!("outbound/{kind}[{leaf}]"),
            kind,
        }
    }
}

pub(crate) fn dial_upstream(
    rt: &InboundRuntime,
    d: &TcpDial,
) -> impl std::future::Future<Output = Result<ProxyStream>> + Send + 'static {
    let (identity, target) = (d.identity.clone(), d.target.clone());
    let Leaf { kind, label } = Leaf::of(rt, &d.dec.outbound);
    let ob = outbound(rt, &d.dec.outbound);
    let ips = d.dec.addresses.clone();
    async move {
        let ob = ob?;
        let verb = if kind == "block" {
            "blocked"
        } else {
            "outbound"
        };
        if ips.is_empty() {
            log::info!("{label}: {verb} connection to {target}");
            return ibbur_proto::with_learning_identity(identity, ob.dial_tcp(&target))
                .await
                .inspect_err(|e| {
                    log::error!("connection: open connection to {target} using {label}: {e:#}")
                });
        }
        if kind == "direct" {
            log::info!("{label}: {verb} connection to {target}");
        }
        let mut last = anyhow::anyhow!("network: no destination addresses");
        let identity = match &target {
            TargetAddr::Domain(d, _) => Some(d.clone()),
            TargetAddr::Ip(_) => identity,
        };
        for ip in &ips {
            let to = TargetAddr::Ip(SocketAddr::new(*ip, target.port()));
            if kind != "direct" {
                log::info!("{label}: {verb} connection to {to}");
            }
            match ibbur_proto::with_learning_identity(identity.clone(), ob.dial_tcp(&to)).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        log::error!(
            "connection: open connection to [{}] using {label}: {last:#}",
            join_ips(&ips, ",")
        );
        Err(last)
    }
}

pub(crate) struct UdpLink {
    stream: Box<dyn PacketStream>,
    conn: Tracked,
    pub(crate) multi: bool,
}

impl UdpLink {
    pub(crate) async fn send_to(&self, data: &[u8], target: &TargetAddr) -> io::Result<()> {
        self.stream.send_to(data, target).await?;
        self.conn.add_upload(data.len());
        Ok(())
    }

    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        let (n, from) = self.stream.recv_from(buf).await?;
        self.conn.add_download(n);
        Ok((n, from))
    }

    pub(crate) async fn closed(&self) {
        self.conn.wait_closed().await;
    }
}

pub(crate) fn open_udp(
    rt: &InboundRuntime,
    inbound_type: &str,
    inbound_tag: &str,
    peer: SocketAddr,
    target: TargetAddr,
    dec: &RouteDecision,
) -> impl std::future::Future<Output = Option<UdpLink>> + Send + 'static {
    let conn = track(rt, "udp", inbound_type, inbound_tag, peer, &target, dec);
    let Leaf { kind, label } = Leaf::of(rt, &dec.outbound);
    let ob = rt.outbounds.get(&dec.outbound);
    let target = udp_dial_target(dec, &target);
    async move {
        let ob = ob?;
        match kind.as_str() {
            "block" => log::info!("{label}: blocked packet connection to {target}"),
            "direct" => log::info!("{label}: outbound packet connection"),
            _ => log::info!("{label}: outbound packet connection to {target}"),
        }
        let dialed = tokio::select! {
            _ = conn.wait_closed() => return None,
            res = ob.dial_udp(&target) => res,
        };
        let stream = dialed
            .inspect_err(|e| {
                log::error!("connection: listen packet connection using {label}: {e:#}")
            })
            .ok()?;
        Some(UdpLink {
            stream,
            conn,
            multi: ob.udp_multiplexes_targets(),
        })
    }
}

pub(crate) fn udp_nat_max(cfg: &ibbur_proto::config::InboundConfig) -> usize {
    match cfg.udp_nat_max {
        0 => 1024,
        n => n as usize,
    }
}

fn outbound(rt: &InboundRuntime, tag: &str) -> Result<ibbur_proto::OutboundRef> {
    rt.outbounds
        .get(tag)
        .ok_or_else(|| anyhow::anyhow!("outbound not found: {tag}"))
}

pub(crate) fn track(
    rt: &InboundRuntime,
    network: &str,
    inbound_type: &str,
    inbound_tag: &str,
    peer: SocketAddr,
    target: &TargetAddr,
    dec: &RouteDecision,
) -> Tracked {
    let host = match target {
        TargetAddr::Domain(d, _) => Some(d),
        TargetAddr::Ip(_) => dec.domain.as_ref(),
    };
    let conn = rt.stats.register(
        ConnectionMeta::new(
            network,
            format!("{inbound_type}/{inbound_tag}"),
            peer,
            target,
            host.cloned().unwrap_or_default(),
        ),
        rt.outbounds.resolve_chain(&dec.outbound),
        dec.rule.clone(),
    );
    Tracked {
        stats: Arc::clone(&rt.stats),
        conn,
    }
}

/// Routes, dials, tracks, and relays a TCP connection with 64 KiB buffers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    client: S,
    target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    auth_user: Option<&str>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    LogId::new()
        .scope(route_and_relay_tcp(
            rt,
            inbound_tag,
            inbound_type,
            peer_addr,
            client,
            target,
            initial_data,
            auth_user,
            None,
        ))
        .await
}

pub(crate) async fn relay_socks_connect(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    client: TcpStream,
    target: TargetAddr,
    auth_user: Option<&str>,
) -> Result<()> {
    let unanswered = Some(client.local_addr()?);
    LogId::new()
        .scope(route_and_relay_tcp(
            rt,
            inbound_tag,
            inbound_type,
            peer_addr,
            client,
            target,
            None,
            auth_user,
            unanswered,
        ))
        .await
}

async fn answer_socks<S: AsyncWrite + Unpin>(
    client: &mut S,
    unanswered: &mut Option<SocketAddr>,
    result: Result<Option<SocketAddr>, u8>,
) -> io::Result<()> {
    let Some(local) = unanswered.take() else {
        return Ok(());
    };
    let (code, bind) = match result {
        Ok(bind) => (0, normalize_sockaddr(bind.unwrap_or(local))),
        Err(code) => (code, SocketAddr::from(([0; 4], 0))),
    };
    let mut reply = vec![5, code, 0];
    TargetAddr::Ip(bind)
        .encode_socks5(&mut reply)
        .map_err(io::Error::other)?;
    client.write_all(&reply).await
}

fn reset_transparent(client: &dyn Any, inbound_type: &str) {
    if matches!(inbound_type, "redirect" | "tproxy" | "direct")
        && let Some(tcp) = client.downcast_ref::<TcpStream>()
    {
        let _ = socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO));
    }
}

const SOCKS_FAILURE: u8 = 1;

pub(crate) fn socks_code(err: &anyhow::Error) -> u8 {
    if err.chain().any(|e| e.is::<Blocked>()) {
        return 2;
    }
    let errno =
        |e: &(dyn std::error::Error + 'static)| e.downcast_ref::<io::Error>()?.raw_os_error();
    match err.chain().find_map(errno) {
        Some(libc::EPERM) => 2,
        Some(libc::ENETUNREACH) => 3,
        Some(libc::EHOSTUNREACH) => 4,
        Some(libc::ECONNREFUSED) => 5,
        _ => SOCKS_FAILURE,
    }
}

#[allow(clippy::too_many_arguments)]
async fn route_and_relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    auth_user: Option<&str>,
    mut unanswered: Option<SocketAddr>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre_buf = initial_data.unwrap_or_default();
    log_inbound(inbound_type, inbound_tag, peer_addr, &target, auth_user);
    let mut started = tokio::time::Instant::now();
    let mut expired = false;
    let mut answers = Answers::default();
    let plan = loop {
        match plan_tcp(
            &rt,
            inbound_tag,
            auth_user,
            peer_addr,
            target.clone(),
            &pre_buf,
            expired,
            &answers,
        )? {
            Planned::Ready(p) => break p,
            Planned::Resolve(req) => {
                let ips = resolve(&rt, &req, peer_addr.ip(), Network::Tcp).await;
                answers.add(&req, ips);
                started = tokio::time::Instant::now();
            }
            Planned::Wait(limit) => {
                answer_socks(&mut client, &mut unanswered, Ok(None)).await?;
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
        TcpPlan::Reject | TcpPlan::Drop => {
            reset_transparent(&client, inbound_type);
            answer_socks(&mut client, &mut unanswered, Err(SOCKS_FAILURE)).await?;
            Ok(())
        }
        TcpPlan::Dns(dns) => {
            answer_socks(&mut client, &mut unanswered, Ok(None)).await?;
            handle_hijacked_tcp_dns(client, pre_buf, &dns, peer_addr.ip()).await
        }
        TcpPlan::Dial(dial) => {
            relay_tcp_inner(
                rt,
                inbound_tag,
                inbound_type,
                peer_addr,
                client,
                *dial,
                pre_buf,
                unanswered,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_tcp_inner<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    dial: TcpDial,
    mut pre_buf: Vec<u8>,
    mut unanswered: Option<SocketAddr>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let conn = track(
        &rt,
        "tcp",
        inbound_type,
        inbound_tag,
        peer_addr,
        &dial.target,
        &dial.dec,
    );
    let mut upstream: ProxyStream = tokio::select! {
        _ = conn.wait_closed() => return Ok(()),
        res = dial_upstream(&rt, &dial) => match res {
            Ok(upstream) => upstream,
            Err(e) => {
                reset_transparent(&client, inbound_type);
                answer_socks(&mut client, &mut unanswered, Err(socks_code(&e))).await?;
                return Err(e);
            }
        },
    };
    let bind = (*upstream).as_any().downcast_ref::<TcpStream>();
    let bind = bind.and_then(|s| s.local_addr().ok());
    answer_socks(&mut client, &mut unanswered, Ok(bind)).await?;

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
        let sent = async {
            upstream.write_all(&pre_buf).await?;
            upstream.flush().await
        };
        if let Err(e) = sent.await {
            let down = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn);
            let _ = tokio::time::timeout(BROKEN_UPLOAD_LINGER, down).await;
            return Err(e.into());
        }
        rt.stats.add_upload(&conn, pre_buf.len() as u64);
    }

    if client_eof {
        let _ = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn).await;
    } else {
        let _ = copy_bidirectional_tracked(&mut client, &mut upstream, &rt.stats, &conn).await;
    }
    Ok(())
}

pub(crate) fn log_refusal(e: &io::Error) {
    if e.get_ref().is_some_and(|e| e.is::<RemoteError>()) {
        log::error!("connection: connection download closed: {e}");
    }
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
            let n = upstream.read(&mut buf).await.inspect_err(log_refusal)?;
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
            let read = ur.read(&mut buf).await.inspect_err(log_refusal);
            let n = read.map_err(|_| RelayError::Read)?;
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

pub(crate) async fn handle_hijacked_tcp_dns<S>(
    client: S,
    buf: Vec<u8>,
    dns: &DnsServer,
    client_ip: IpAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, mut client_write) = tokio::io::split(client);
    let reader = io::Cursor::new(buf).chain(client_read);
    let queries = futures_util::stream::unfold(reader, |mut reader| async {
        let read = async {
            let mut query = vec![0u8; usize::from(reader.read_u16().await?)];
            reader.read_exact(&mut query).await?;
            Ok::<_, io::Error>(query)
        };
        match tokio::time::timeout(DNS_STREAM_IDLE, read).await {
            Ok(Ok(query)) => Some((query, reader)),
            _ => None,
        }
    });
    let mut replies = pin!(
        queries
            .map(|query| async move { dns.handle_tcp_query(&query, client_ip).await })
            .buffer_unordered(DNS_STREAM_PIPELINE)
    );
    while let Some(Some(reply)) = replies.next().await {
        let mut frame = u16::try_from(reply.len())?.to_be_bytes().to_vec();
        frame.extend_from_slice(&reply);
        client_write.write_all(&frame).await?;
        client_write.flush().await?;
    }
    Ok(())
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

    async fn dns_stream(first: &[u8], rest: &[u8], close: bool) -> (Vec<Vec<u8>>, bool) {
        let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut held = None;
            while let Ok((n, peer)) = up.recv_from(&mut buf).await {
                buf[2..4].copy_from_slice(&[0x81, 0x80]);
                if buf[12..].starts_with(b"\x04slow") {
                    held = Some((buf[..n].to_vec(), peer));
                    continue;
                }
                up.send_to(&buf[..n], peer).await.unwrap();
                if let Some((slow, asker)) = held.take() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    up.send_to(&slow, asker).await.unwrap();
                }
            }
        });
        let cfg = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": port}],
            "rules": [
                {"domain": ["drop"], "action": "reject", "method": "drop"},
                {"domain": ["no"], "action": "reject"}
            ]
        }))
        .unwrap();
        let dns = DnsServer::from_config(&cfg, None, None).unwrap();
        let (mut ours, theirs) = tokio::io::duplex(1 << 20);
        let first = first.to_vec();
        let task = tokio::spawn(async move {
            handle_hijacked_tcp_dns(theirs, first, &dns, "127.0.0.1".parse().unwrap()).await
        });
        ours.write_all(rest).await.unwrap();
        if close {
            ours.shutdown().await.unwrap();
        }
        let mut out = Vec::new();
        loop {
            let read = async {
                let mut m = vec![0u8; usize::from(ours.read_u16().await?)];
                ours.read_exact(&mut m).await.map(|_| m)
            };
            match tokio::time::timeout(Duration::from_millis(500), read).await {
                Ok(Ok(m)) => out.push(m),
                Ok(Err(_)) => return (out, true),
                Err(_) => {
                    task.abort();
                    return (out, false);
                }
            }
        }
    }

    fn framed_query(id: u8, name: &str, padding: usize) -> Vec<u8> {
        let mut q = vec![0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, name.len() as u8];
        q.extend_from_slice(name.as_bytes());
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        if padding > 0 {
            q[11] = 1;
            q.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0]);
            q.extend_from_slice(&(padding as u16).to_be_bytes());
            q.resize(q.len() + padding, 0);
        }
        [&(q.len() as u16).to_be_bytes()[..], &q].concat()
    }

    fn ids(r: &[Vec<u8>]) -> Vec<u8> {
        r.iter().map(|m| m[1]).collect()
    }

    #[tokio::test]
    async fn a_dns_stream_takes_long_split_messages() {
        let no = framed_query(1, "no", 0);
        let (r, closed) = dns_stream(&no[..1], &no[1..], false).await;
        assert_eq!((ids(&r), r[0][3] & 0xf, closed), (vec![1], 5, false));
        let (r, _) = dns_stream(&framed_query(2, "no", 60_000), &no, false).await;
        assert_eq!(ids(&r), [2, 1]);
    }

    #[tokio::test]
    async fn a_slow_dns_answer_does_not_hold_the_next_one() {
        let two = [framed_query(1, "slow", 0), framed_query(2, "fast", 0)].concat();
        for close in [false, true] {
            let (r, closed) = dns_stream(&[], &two, close).await;
            assert_eq!((ids(&r), closed), (vec![2, 1], close));
        }
    }

    #[tokio::test]
    async fn a_dns_stream_ends_on_a_message_without_an_answer() {
        let ok = framed_query(9, "no", 0);
        for bad in [
            framed_query(1, "drop", 0),
            vec![0, 0],
            [&[0, 5][..], b"abcde"].concat(),
            [&[0, 40][..], &[0xff; 40]].concat(),
        ] {
            let (r, closed) = dns_stream(&bad, &[], false).await;
            assert_eq!((r.len(), closed), (0, true), "{bad:?}");
            let (r, closed) = dns_stream(&[&ok[..], &bad].concat(), &[], false).await;
            assert!(r.len() <= 1 && closed, "{bad:?}");
        }
    }

    pub(crate) struct Capture(std::sync::Mutex<Vec<(log::Level, String)>>);

    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, r: &log::Record) {
            self.0.lock().unwrap().push((
                r.level(),
                format!("{}{}", ibbur_proto::log_prefix(false), r.args()),
            ));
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
        let dec = rt.router.route(&MatchContext {
            inbound: "in".into(),
            network: Network::Tcp,
            source_ip: None,
            target: target.clone(),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        let d = TcpDial {
            target,
            identity: None,
            dec,
        };
        assert!(LogId::new().scope(dial_upstream(&rt, &d)).await.is_err());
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

    #[tokio::test]
    async fn a_connection_is_listed_while_it_dials_and_can_be_closed_there() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[
                {"type":"socks","tag":"stuck","server":"127.0.0.1","server_port":PORT},
                {"type":"selector","tag":"inner","outbounds":["stuck"]},
                {"type":"selector","tag":"outer","outbounds":["inner"]}],
                "route":{"rules":[{"action":"sniff"},{"domain":["a.example.com"],"outbound":"outer"}]}}"#
                .replace("PORT", {
                    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let port = l.local_addr().unwrap().port().to_string();
                    tokio::spawn(async move {
                        let _held = l.accept().await;
                        std::future::pending::<()>().await
                    });
                    port
                }
                .as_str())
                .as_str(),
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: StatsRegistry::new(),
        });
        let (_ours, theirs) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_tcp(
            Arc::clone(&rt),
            "in",
            "mixed",
            "10.0.0.9:5000".parse().unwrap(),
            theirs,
            TargetAddr::Ip("192.0.2.9:443".parse().unwrap()),
            Some(crate::sniff::client_hello(Some("a.example.com"))),
            None,
        ));
        let listed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(c) = rt.stats.snapshot().connections.pop() {
                    return serde_json::to_value(c).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            listed["chains"],
            serde_json::json!(["stuck", "inner", "outer"])
        );
        assert_eq!(listed["rule"], "domain=a.example.com => route(outer)");
        assert_eq!(listed["rulePayload"], "");
        assert_eq!(
            listed["metadata"],
            serde_json::json!({
                "network": "tcp", "type": "mixed/in",
                "sourceIP": "10.0.0.9", "sourcePort": "5000",
                "destinationIP": "192.0.2.9", "destinationPort": "443",
                "host": "a.example.com", "dnsMode": "normal", "processPath": ""
            })
        );
        rt.stats.close_all();
        tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(rt.stats.snapshot().connections.is_empty());
    }

    #[tokio::test]
    async fn a_blocked_connection_is_logged_like_the_reference() {
        captured_logs();
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"block","tag":"blk-leaf"},{"type":"selector","tag":"blk-sel","outbounds":["blk-leaf"]}],"route":{"final":"blk-sel"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: StatsRegistry::new(),
        });
        let to = TargetAddr::Ip("192.0.2.9:443".parse().unwrap());
        let peer = "10.0.0.9:5000".parse().unwrap();
        let (_ours, theirs) = tokio::io::duplex(1024);
        let _ = relay_tcp(
            Arc::clone(&rt),
            "in",
            "mixed",
            peer,
            theirs,
            to.clone(),
            None,
            None,
        )
        .await;
        let dec = route_udp(
            &rt.router,
            "in",
            None,
            peer.ip(),
            &to,
            &[],
            false,
            &Answers::default(),
        )
        .unwrap();
        assert!(open_udp(&rt, "mixed", "in", peer, to, &dec).await.is_none());
        let lines = |level| {
            logged(level, "blk-leaf")
                .iter()
                .map(|m| split_prefix(m).map_or(m.as_str(), |(_, r)| r).to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lines(log::Level::Info),
            [
                "outbound/block[blk-leaf]: blocked connection to 192.0.2.9:443",
                "outbound/block[blk-leaf]: blocked packet connection to 192.0.2.9:443",
            ]
        );
        assert_eq!(
            lines(log::Level::Error),
            [
                "connection: open connection to 192.0.2.9:443 using outbound/block[blk-leaf]: operation not permitted",
                "connection: listen packet connection using outbound/block[blk-leaf]: operation not permitted",
            ]
        );
        assert!(rt.stats.snapshot().connections.is_empty());
    }

    #[tokio::test]
    async fn debug_lines_name_every_matched_rule_and_the_sniffed_host() {
        captured_logs();
        let rt = sniff_rt(
            r#"[{"action":"resolve"},{"domain":["never.example"],"outbound":"direct"},{"action":"sniff"},{"domain":["trace.example"],"action":"reject"}]"#,
        );
        let (_ours, theirs) = tokio::io::duplex(1024);
        let to = TargetAddr::Ip("192.0.2.77:443".parse().unwrap());
        relay_tcp(
            rt,
            "trace-in",
            "mixed",
            "10.0.0.9:5000".parse().unwrap(),
            theirs,
            to,
            Some(crate::sniff::client_hello(Some("trace.example"))),
            None,
        )
        .await
        .unwrap();
        let (id, _) = split_prefix(&logged(log::Level::Info, "[trace-in]")[0]).unwrap();
        let own: Vec<String> = logged(log::Level::Debug, "router: ")
            .iter()
            .filter_map(|m| split_prefix(m))
            .filter(|(i, _)| *i == id)
            .map(|(_, r)| r.to_string())
            .collect();
        assert_eq!(
            own[..2],
            ["router: match[0] => resolve", "router: match[2] => sniff"]
        );
        assert!(
            own[2].starts_with("router: sniffed protocol: tls, domain: trace.example"),
            "{own:?}"
        );
        assert_eq!(
            own[3..],
            [
                "router: match[3] domain=trace.example => reject",
                "router: connection closed: rejected",
            ]
        );
    }

    #[test]
    fn a_fakeip_flow_traces_its_domain_before_the_rules() {
        captured_logs();
        let pool = Arc::new(
            ibbur_router::FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".into(),
                inet6_range: "fc00::/18".into(),
            })
            .unwrap(),
        );
        let to = SocketAddr::new(IpAddr::V4(pool.allocate_v4("fake.example")), 53);
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"action":"sniff"},{"domain":["fake.example"],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg, Some(pool)).unwrap();
        let from = "10.0.0.2".parse().unwrap();
        let dec = route_udp(
            &router,
            "in",
            None,
            from,
            &TargetAddr::Ip(to),
            &[],
            false,
            &Answers::default(),
        )
        .unwrap();
        assert_eq!(
            dec.trace,
            [
                "found fakeip domain: fake.example",
                "match[0] => sniff",
                "match[1] domain=fake.example => route(direct)",
            ]
        );
        assert_eq!(
            dial_target(&dec, TargetAddr::Ip(to)),
            TargetAddr::Domain("fake.example".into(), 53)
        );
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
                &Answers::default(),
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
        let plan = |target: TargetAddr| match plan_tcp(
            &rt,
            "in",
            None,
            "10.0.0.2:5000".parse().unwrap(),
            target,
            &hello,
            false,
            &Answers::default(),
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
        let plan = |data: &[u8]| {
            plan_tcp(
                &rt,
                "in",
                None,
                "10.0.0.2:5000".parse().unwrap(),
                TargetAddr::Ip("192.0.2.9:22".parse().unwrap()),
                data,
                false,
                &Answers::default(),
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

    fn resolve_rt(answers: &[&str], rules: &str) -> Arc<InboundRuntime> {
        let answers: Vec<String> = answers.iter().map(|a| format!("r.test. IN {a}")).collect();
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"dns":{{"servers":[{{"type":"local","tag":"l"}}],
                "rules":[{{"domain":["r.test"],"action":"predefined","answer":{}}},{{"action":"reject"}}]}},
                "outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"block","tag":"blk"}}],
                "route":{{"rules":{rules},"final":"direct"}}}}"#,
            serde_json::to_string(&answers).unwrap()
        ))
        .unwrap();
        let dns = DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None).unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(dns)),
            stats: StatsRegistry::new(),
        })
    }

    pub(crate) const RESOLVE_THEN_SNIFF: &str = r#"[{"action":"resolve"},{"action":"sniff","timeout":"400ms"},{"protocol":["http"],"action":"reject"}]"#;

    pub(crate) async fn dns_upstream(delay_ms: u64, failures: usize) -> u16 {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut asked = 0;
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let qend = 12 + buf[12..].iter().position(|b| *b == 0).unwrap() + 5;
                let mut reply = buf[..qend.min(n)].to_vec();
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
                if asked < failures {
                    reply[3] = 0x82;
                } else if reply[qend - 3] == 1 {
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
                    ]);
                }
                asked += 1;
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                sock.send_to(&reply, peer).await.unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn a_sniff_after_a_slow_lookup_waits_its_own_time() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = TargetAddr::Domain("slow.test".into(), l.local_addr().unwrap().port());
        let dns = dns_upstream(500, 0).await;
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"dns":{{"servers":[{{"type":"udp","tag":"u","server":"127.0.0.1","server_port":{dns}}}],"strategy":"ipv4_only"}},
                "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":{RESOLVE_THEN_SNIFF}}}}}"#
        ))
        .unwrap();
        let dns = DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(Router::from_config(&cfg, None).unwrap()),
            outbounds: OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(dns)),
            stats: StatsRegistry::new(),
        });
        let (mut ours, theirs) = tokio::io::duplex(1024);
        let peer = "10.0.0.2:5000".parse().unwrap();
        let relay = tokio::spawn(relay_tcp(rt, "in", "socks", peer, theirs, to, None, None));
        tokio::time::sleep(Duration::from_millis(650)).await;
        ours.write_all(b"GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n")
            .await
            .unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(2), relay).await;
        ended.unwrap().unwrap().unwrap();
        let dialed = tokio::time::timeout(Duration::from_millis(100), l.accept()).await;
        assert!(dialed.is_err());
    }

    struct Learner(std::sync::Mutex<Vec<(String, Option<String>)>>);

    impl ibbur_proto::Outbound for Learner {
        fn tag(&self) -> &str {
            "learner"
        }
        fn kind(&self) -> &'static str {
            "learner"
        }
        fn dial_tcp<'a>(
            &'a self,
            to: &'a TargetAddr,
        ) -> ibbur_proto::BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let seen = (to.to_host_port(), ibbur_proto::learning_identity());
                self.0.lock().unwrap().push(seen);
                anyhow::bail!("no")
            })
        }
    }

    #[tokio::test]
    async fn a_resolved_dial_keeps_the_name_as_its_identity() {
        let learner = Arc::new(Learner(Default::default()));
        let ob: ibbur_proto::OutboundRef = learner.clone();
        let base = resolve_rt(&["A 192.0.2.7"], r#"[{"action":"resolve"}]"#);
        let rt = Arc::new(InboundRuntime {
            router: Arc::clone(&base.router),
            outbounds: OutboundRegistry::from_entries(vec![("direct".into(), ob)]),
            dns: base.dns.clone(),
            stats: StatsRegistry::new(),
        });
        assert!(relayed_to(rt, "r.test", 443).await.is_err());
        assert_eq!(
            *learner.0.lock().unwrap(),
            [("192.0.2.7:443".to_string(), Some("r.test".to_string()))]
        );
    }

    #[tokio::test]
    async fn lookups_are_traced_once_and_in_order() {
        captured_logs();
        let rules = r#"[{"domain":["r.test","localhost"],"action":"resolve"},{"network":"tcp","outbound":"blk"}]"#;
        let mut own = Vec::new();
        for (host, port) in [("r.test", 4431), ("localhost", 4432)] {
            let _ = relayed_to(resolve_rt(&["A 192.0.2.71"], rules), host, port).await;
            let first = logged(
                log::Level::Info,
                &format!("inbound connection to {host}:{port}"),
            );
            let (id, _) = split_prefix(&first[0]).unwrap();
            let lines: Vec<String> = [log::Level::Debug, log::Level::Error]
                .into_iter()
                .flat_map(|l| logged(l, "router: "))
                .filter_map(|m| split_prefix(&m).map(|(i, r)| (i == id, r.to_string())))
                .filter_map(|(mine, r)| mine.then_some(r))
                .collect();
            own.push(lines);
        }
        assert_eq!(
            own[0],
            [
                "router: match[0] domain=[r.test localhost] => resolve",
                "router: resolved [192.0.2.71]",
                "router: match[1] network=tcp => route(blk)",
            ]
        );
        assert_eq!(
            own[1],
            [
                "router: match[0] domain=[r.test localhost] => resolve",
                "router: lookup localhost: (exchange4: REFUSED | exchange6: REFUSED)",
            ]
        );
    }

    async fn relayed_to(rt: Arc<InboundRuntime>, host: &str, port: u16) -> Result<()> {
        let (ours, theirs) = tokio::io::duplex(1024);
        drop(ours);
        let to = TargetAddr::Domain(host.into(), port);
        let peer = "10.0.0.2:5000".parse().unwrap();
        relay_tcp(rt, "in", "socks", peer, theirs, to, None, None).await
    }

    #[tokio::test]
    async fn a_refused_transparent_client_is_reset_and_a_proxy_client_is_closed() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"port":[9],"action":"reject"}],"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = dead.local_addr().unwrap();
        drop(dead);
        for (kind, reset) in [
            ("redirect", true),
            ("tproxy", true),
            ("direct", true),
            ("mixed", false),
        ] {
            for to in ["127.0.0.1:9".parse().unwrap(), closed] {
                let mut c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
                let (st, peer) = l.accept().await.unwrap();
                let to = TargetAddr::Ip(to);
                let _ = relay_tcp(Arc::clone(&rt), "in", kind, peer, st, to, None, None).await;
                let got = c.read(&mut [0u8; 8]).await.map_err(|e| e.kind());
                let want = if reset {
                    Err(io::ErrorKind::ConnectionReset)
                } else {
                    Ok(0)
                };
                assert_eq!(got, want, "{kind}");
            }
        }
    }

    #[tokio::test]
    async fn a_resolved_name_is_dialed_at_each_address_until_one_answers() {
        let l = tokio::net::TcpListener::bind("127.0.0.3:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let rt = resolve_rt(
            &["A 127.0.0.2", "A 127.0.0.3"],
            r#"[{"action":"resolve"},{"ip_cidr":["127.0.0.3/32"],"outbound":"direct"},{"action":"reject"}]"#,
        );
        let accepted = tokio::spawn(async move { drop(l.accept().await.unwrap()) });
        relayed_to(Arc::clone(&rt), "r.test", port).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), accepted)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_failed_lookup_ends_the_connection_before_the_next_rule() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let rt = resolve_rt(
            &["A 127.0.0.1"],
            r#"[{"action":"resolve"},{"domain":["localhost"],"outbound":"direct"}]"#,
        );
        relayed_to(rt, "localhost", port).await.unwrap();
        let dialed = tokio::time::timeout(Duration::from_millis(200), l.accept()).await;
        assert!(dialed.is_err());
    }

    #[tokio::test]
    async fn a_dial_that_fails_at_every_address_names_them_all() {
        captured_logs();
        let rt = resolve_rt(
            &["A 192.0.2.61", "A 192.0.2.62"],
            r#"[{"action":"resolve"},{"outbound":"blk","network":"tcp"}]"#,
        );
        assert!(relayed_to(Arc::clone(&rt), "r.test", 443).await.is_err());
        let to = TargetAddr::Domain("r.test".into(), 443);
        let dec = RouteDecision {
            outbound: "blk".into(),
            action: RouteAction::Route,
            addresses: vec!["192.0.2.61".parse().unwrap()],
            ..RouteDecision::unresolved(Vec::new())
        };
        let peer = "10.0.0.2:5000".parse().unwrap();
        assert!(open_udp(&rt, "s", "in", peer, to, &dec).await.is_none());
        let lines = |level| {
            logged(level, "192.0.2.6")
                .iter()
                .filter(|m| m.contains("outbound/block"))
                .map(|m| split_prefix(m).map_or(m.as_str(), |(_, r)| r).to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lines(log::Level::Info),
            [
                "outbound/block[blk]: blocked connection to 192.0.2.61:443",
                "outbound/block[blk]: blocked connection to 192.0.2.62:443",
                "outbound/block[blk]: blocked packet connection to 192.0.2.61:443",
            ]
        );
        assert_eq!(
            lines(log::Level::Error),
            [
                "connection: open connection to [192.0.2.61,192.0.2.62] using outbound/block[blk]: operation not permitted"
            ]
        );
    }

    #[test]
    fn answers_are_kept_per_rule_and_name() {
        let req = |index, host: &str| {
            Box::new(ResolveRequest {
                resume: Resume {
                    index,
                    ..Default::default()
                },
                host: host.into(),
                options: Default::default(),
            })
        };
        let ip = |n: u8| vec![IpAddr::from([10, 0, 0, n])];
        let mut a = Answers::default();
        a.add(&req(1, "a"), ip(1));
        a.add(&req(2, "a"), ip(2));
        a.add(&req(1, "b"), Vec::new());
        let got = |a: &Answers, i, h: &str| a.resume(req(i, h)).ok().map(|s| s.addresses);
        assert_eq!(got(&a, 1, "a"), Some(ip(1)));
        assert_eq!(got(&a, 2, "a"), Some(ip(2)));
        assert_eq!(got(&a, 1, "b"), Some(Vec::new()));
        a.forget_failures();
        assert_eq!(got(&a, 1, "b"), None);
        assert_eq!(got(&a, 1, "a"), Some(ip(1)));
        for i in 0..MAX_ANSWERS {
            a.add(&req(9, &i.to_string()), ip(9));
        }
        assert_eq!(got(&a, 1, "a"), None);
        assert_eq!(a.0.len(), MAX_ANSWERS);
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
                ConnectionMeta::new(
                    "tcp",
                    "test".into(),
                    "127.0.0.1:1".parse().unwrap(),
                    &TargetAddr::Ip("127.0.0.1:2".parse().unwrap()),
                    String::new(),
                ),
                vec!["direct".into()],
                "final".into(),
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

    pub(crate) struct Refuses(pub(crate) &'static str);

    impl AsyncRead for Refuses {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let e = RemoteError(self.0.into());
            std::task::Poll::Ready(Err(io::Error::other(e)))
        }
    }

    pub(crate) fn refusals(reason: &str) -> Vec<u32> {
        let line = format!("connection: connection download closed: remote error: {reason}");
        logged(log::Level::Error, &line)
            .iter()
            .map(|m| split_prefix(m).unwrap())
            .filter(|(_, rest)| *rest == line)
            .map(|(id, _)| id)
            .collect()
    }

    fn dial_through(rt: &InboundRuntime) -> TcpDial {
        let target = TargetAddr::Domain("probe.example".into(), 443);
        let dec = rt.router.route(&MatchContext {
            inbound: "in".into(),
            network: Network::Tcp,
            source_ip: None,
            target: target.clone(),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        TcpDial {
            target,
            identity: None,
            dec,
        }
    }

    #[tokio::test]
    async fn a_failed_first_write_does_not_keep_a_silent_upstream_open() {
        let (_origin, silent) = tokio::io::duplex(1024);
        let rt = crate::tunloop::tests::prepared_runtime(Box::new(WritesFail(silent)));
        let dial = dial_through(&rt);
        let (_app, client) = tokio::io::duplex(1024);
        let peer = "127.0.0.1:1".parse().unwrap();
        let relay = relay_tcp_inner(rt, "in", "mixed", peer, client, dial, b"x".to_vec(), None);
        tokio::time::timeout(Duration::from_secs(4), relay)
            .await
            .expect("relay outlived its failed first write")
            .unwrap_err();
    }

    #[tokio::test]
    async fn a_refusal_after_the_dial_is_logged_once_in_every_relay_path() {
        captured_logs();
        let reads = |reason| AsyncReadExt::chain(&b"413"[..], Refuses(reason));
        let accepts = |r| -> ProxyStream { Box::new(tokio::io::join(reads(r), tokio::io::sink())) };
        let breaks = |r| -> ProxyStream { Box::new(WritesFail(reads(r))) };
        for (reason, upstream, first, eof) in [
            ("first write fails", breaks("first write fails"), "x", false),
            ("both ways", accepts("both ways"), "x", false),
            ("client is done", accepts("client is done"), "", true),
        ] {
            let rt = crate::tunloop::tests::prepared_runtime(upstream);
            let dial = dial_through(&rt);
            let (mut app, client) = tokio::io::duplex(1024);
            if eof {
                app.shutdown().await.unwrap();
            }
            let peer = "127.0.0.1:1".parse().unwrap();
            let relay = relay_tcp_inner(rt, "in", "mixed", peer, client, dial, first.into(), None);
            let relay = tokio::spawn(LogId::new().scope(relay));
            let mut got = Vec::new();
            app.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"413", "{reason}");
            let _ = relay.await.unwrap();
            assert_eq!(refusals(reason).len(), 1, "{reason}");
        }
    }

    pub(crate) fn tracked(stats: &Arc<StatsRegistry>) -> Tracked {
        Tracked {
            stats: Arc::clone(stats),
            conn: test_conn(stats),
        }
    }

    fn test_conn(stats: &StatsRegistry) -> Arc<ActiveConnection> {
        stats.register(
            ConnectionMeta::new(
                "tcp",
                "test".into(),
                "127.0.0.1:1".parse().unwrap(),
                &TargetAddr::Ip("127.0.0.1:2".parse().unwrap()),
                String::new(),
            ),
            vec!["direct".into()],
            "final".into(),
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
