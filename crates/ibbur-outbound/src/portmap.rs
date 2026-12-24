use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{Instant, MissedTickBehavior, timeout, timeout_at};

use crate::direct::{DialOptions, DirectOutbound};
use crate::transport::StreamSecurity;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LIFETIME: Duration = Duration::from_secs(600);
const DESCRIPTION: &str = "hysteria-realm";
const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const PMP_PORT: u16 = 5351;
const PMP_FIRST_WAIT: Duration = Duration::from_millis(250);
const PMP_TRIES: u32 = 9;
const DEVICE_TIMEOUT: Duration = Duration::from_secs(3);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_REPLIES: usize = 256;
const MAX_XML: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct Options {
    timeout: Duration,
    lifetime: Duration,
    net: Option<Net>,
}

impl Options {
    pub(crate) fn from_config(
        cfg: &ibbur_proto::config::Hysteria2RealmPortMapping,
    ) -> Result<Self> {
        let dur = |raw: Option<&str>, default, field| match raw.and_then(|r| r.strip_prefix('-')) {
            Some(rest) => crate::direct::parse_go_duration_strict(rest, field).map(|_| default),
            None => crate::direct::parse_duration_opt(raw, default, field),
        };
        Ok(Self {
            timeout: dur(cfg.timeout.as_deref(), DEFAULT_TIMEOUT, "timeout")?,
            lifetime: dur(cfg.lifetime.as_deref(), DEFAULT_LIFETIME, "lifetime")?,
            net: None,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Net {
    sources: Vec<Ipv4Addr>,
    ssdp: SocketAddrV4,
    gateway: Option<SocketAddrV4>,
}

impl Net {
    fn system() -> Self {
        let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        Self {
            sources: multicast_addrs(),
            ssdp: SSDP,
            gateway: default_gateway(&routes).map(|ip| SocketAddrV4::new(ip, PMP_PORT)),
        }
    }
}

fn default_gateway(routes: &str) -> Option<Ipv4Addr> {
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok();
            let via_gateway = hex(3)? & 2 != 0;
            (hex(7)? == 0 && via_gateway).then_some(())?;
            let metric: u32 = f.get(6)?.parse().ok()?;
            Some((metric, Ipv4Addr::from(hex(2)?.to_ne_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, ip)| ip)
}

fn multicast_addrs() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is a valid out pointer; on success it is freed below exactly once.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is a non-null node of the list returned by getifaddrs, not freed yet.
        let entry = unsafe { &*at };
        at = entry.ifa_next;
        let flags = entry.ifa_flags as libc::c_int;
        if flags & libc::IFF_UP == 0
            || flags & libc::IFF_MULTICAST == 0
            || flags & libc::IFF_LOOPBACK != 0
            || entry.ifa_addr.is_null()
        {
            continue;
        }
        // SAFETY: `ifa_addr` is non-null and points to a sockaddr whose family is always readable.
        if libc::c_int::from(unsafe { (*entry.ifa_addr).sa_family }) != libc::AF_INET {
            continue;
        }
        // SAFETY: an AF_INET address is a sockaddr_in.
        let sin = unsafe { std::ptr::read_unaligned(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
        out.push(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
    }
    // SAFETY: `list` came from a successful getifaddrs and is not used afterwards.
    unsafe { libc::freeifaddrs(list) };
    out
}

fn elements(doc: &str) -> Vec<(&str, String)> {
    fn local(tag: &str) -> &str {
        let name = tag.split_whitespace().next().unwrap_or("");
        name.rsplit(':').next().unwrap_or(name)
    }
    let mut out = Vec::new();
    let mut text = String::new();
    let mut rest = doc;
    while let Some(at) = rest.find('<') {
        text.push_str(
            &rest[..at]
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&amp;", "&"),
        );
        rest = &rest[at..];
        let (open, close) = match rest {
            r if r.starts_with("<!--") => ("<!--", "-->"),
            r if r.starts_with("<![CDATA[") => ("<![CDATA[", "]]>"),
            _ => ("<", ">"),
        };
        rest = &rest[open.len()..];
        let Some(end) = rest.find(close) else { break };
        let tag = &rest[..end];
        rest = &rest[end + close.len()..];
        if open == "<![CDATA[" {
            text.push_str(tag);
        } else if open == "<!--" || tag.starts_with(['!', '?']) {
            continue;
        } else if let Some(name) = tag.strip_prefix('/') {
            out.push((local(name), std::mem::take(&mut text).trim().to_string()));
        } else {
            if let Some(name) = tag.strip_suffix('/') {
                out.push((local(name), String::new()));
            }
        }
    }
    out
}

fn value(doc: &str, name: &str) -> Option<String> {
    elements(doc)
        .into_iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

struct Device {
    base: String,
    services: Vec<(String, String)>,
}

fn device(doc: &str, location: &str) -> Result<Device> {
    let mut url = location.to_string();
    let mut found = Vec::new();
    let (mut service, mut control) = (String::new(), String::new());
    for (name, text) in elements(doc) {
        match name {
            "URLBase" if !text.is_empty() => url = text,
            "serviceType" => service = text,
            "controlURL" => control = text,
            "service" => found.push((std::mem::take(&mut service), std::mem::take(&mut control))),
            _ => {}
        }
    }
    let (https, host, port, _) = crate::registry::parse_probe_url(&url)?;
    let scheme = if https { "https" } else { "http" };
    let base = if host.contains(':') {
        format!("{scheme}://[{host}]:{port}")
    } else {
        format!("{scheme}://{host}:{port}")
    };
    let services = found
        .into_iter()
        .map(|(service, control)| {
            let control = if control.contains("://") {
                control
            } else {
                format!("{base}/{}", control.trim_start_matches('/'))
            };
            (service, control)
        })
        .collect();
    Ok(Device { base, services })
}

fn plain() -> DirectOutbound {
    DirectOutbound::new(String::new(), DialOptions::default())
}

async fn soap(
    control: &str,
    service: &str,
    action: &str,
    args: &[(&str, String)],
) -> Result<String> {
    let args: String = args
        .iter()
        .map(|(k, v)| format!("<{k}>{v}</{k}>"))
        .collect();
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let headers = format!(
        "CONTENT-TYPE: text/xml; charset=\"utf-8\"\r\nSOAPACTION: \"{service}#{action}\"\r\n"
    );
    let (status, reply) = crate::download::post(
        &plain(),
        &StreamSecurity::None,
        control,
        &headers,
        &body,
        MAX_XML,
    )
    .await?;
    let reply = String::from_utf8_lossy(&reply).into_owned();
    if value(&reply, "Fault").is_some() {
        let field = |name| value(&reply, name).unwrap_or_default();
        bail!(
            "SOAP fault. Code: {} | Explanation: {} | Detail: {} {}",
            field("faultcode"),
            field("faultstring"),
            field("errorCode"),
            field("errorDescription")
        );
    }
    if status != 200 {
        bail!("SOAP request got HTTP {status}");
    }
    if value(&reply, "Body").is_none() {
        bail!("error decoding response body");
    }
    Ok(reply)
}

async fn pmp(gateway: SocketAddrV4, msg: &[u8], size: usize) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.connect(gateway).await?;
    let mut buf = [0u8; 32];
    for n in 0..PMP_TRIES {
        sock.send(msg).await?;
        let Ok(got) = timeout(PMP_FIRST_WAIT * (1 << n), sock.recv(&mut buf)).await else {
            continue;
        };
        let reply = &buf[..got?];
        if reply.len() != size {
            bail!("unexpected result size {}, expected {size}", reply.len());
        }
        if reply[0] != 0 {
            bail!("unknown protocol version {}", reply[0]);
        }
        if reply[1] != msg[1] | 0x80 {
            bail!("Unexpected opcode {}. Expected {}", reply[1], msg[1] | 0x80);
        }
        let code = u16::from_be_bytes([reply[2], reply[3]]);
        if code != 0 {
            bail!("Non-zero result code {code}");
        }
        return Ok(reply.to_vec());
    }
    bail!("Timed out trying to contact gateway")
}

#[derive(Debug, Clone)]
enum Via {
    Pmp(SocketAddrV4),
    Upnp {
        base: String,
        control: String,
        service: String,
    },
}

#[derive(Debug, Clone)]
struct Nat {
    kind: String,
    device: Option<IpAddr>,
    via: Via,
    port: Option<u16>,
}

fn random_port() -> u16 {
    let mut b = [0u8; 4];
    let _ = ibbur_crypto::random_bytes(&mut b);
    10000 + (u32::from_ne_bytes(b) % 55535) as u16
}

impl Nat {
    async fn external_ip(&self) -> Result<IpAddr> {
        match &self.via {
            Via::Pmp(gateway) => {
                let r = pmp(*gateway, &[0, 0], 12).await?;
                Ok(Ipv4Addr::new(r[8], r[9], r[10], r[11]).into())
            }
            Via::Upnp {
                control, service, ..
            } => {
                let reply = soap(control, service, "GetExternalIPAddress", &[]).await?;
                value(&reply, "NewExternalIPAddress")
                    .and_then(|v| v.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical())
                    .context("no external address")
            }
        }
    }

    async fn request(&self, external: u16, internal: u16, lifetime: Duration) -> Result<u16> {
        let secs = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        match &self.via {
            Via::Pmp(gateway) => {
                let mut msg = [0u8; 12];
                msg[1] = 1;
                msg[4..6].copy_from_slice(&internal.to_be_bytes());
                msg[6..8].copy_from_slice(&external.to_be_bytes());
                msg[8..].copy_from_slice(&secs.to_be_bytes());
                let r = pmp(*gateway, &msg, 16).await?;
                Ok(u16::from_be_bytes([r[10], r[11]]))
            }
            Via::Upnp {
                base,
                control,
                service,
            } => {
                let args = [
                    ("NewRemoteHost", String::new()),
                    ("NewExternalPort", external.to_string()),
                    ("NewProtocol", "UDP".into()),
                    ("NewInternalPort", internal.to_string()),
                    (
                        "NewInternalClient",
                        address_towards(base).await?.to_string(),
                    ),
                    ("NewEnabled", "1".into()),
                    ("NewPortMappingDescription", DESCRIPTION.into()),
                    ("NewLeaseDuration", secs.to_string()),
                ];
                soap(control, service, "AddPortMapping", &args).await?;
                Ok(external)
            }
        }
    }

    async fn map(&mut self, internal: u16, lifetime: Duration) -> Result<SocketAddr> {
        let fresh = std::iter::repeat_with(random_port).take(3);
        let mut got = Err(anyhow!("no port"));
        for external in self.port.into_iter().chain(fresh) {
            got = self.request(external, internal, lifetime).await;
            if got.is_ok() {
                break;
            }
        }
        let port = got.map_err(|e| anyhow!("add port mapping: {e}"))?;
        self.port = Some(port);
        let ip = self
            .external_ip()
            .await
            .map_err(|e| anyhow!("get external address: {e}"))?;
        if ip.is_unspecified() || ip.is_loopback() {
            bail!("gateway returned unusable external address: {ip}");
        }
        Ok(SocketAddr::new(ip, port))
    }

    async fn renew(&mut self, internal: u16, opts: &Options) -> Result<SocketAddr> {
        timeout(opts.timeout, self.map(internal, opts.lifetime))
            .await
            .map_err(|_| anyhow!("add port mapping: context deadline exceeded"))?
    }

    async fn unmap(&self) -> Result<()> {
        let (
            Via::Upnp {
                control, service, ..
            },
            Some(port),
        ) = (&self.via, self.port)
        else {
            return Ok(());
        };
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", port.to_string()),
            ("NewProtocol", "UDP".into()),
        ];
        soap(control, service, "DeletePortMapping", &args).await?;
        Ok(())
    }
}

async fn address_towards(base: &str) -> Result<IpAddr> {
    let (_, host, port, _) = crate::registry::parse_probe_url(base)?;
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    sock.connect((host.as_str(), port)).await?;
    Ok(sock.local_addr()?.ip())
}

fn search_reply(data: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let mut status = lines.next()?.split_whitespace();
    if !status.next()?.starts_with("HTTP/") || status.next()? != "200" {
        return None;
    }
    let headers: Vec<(&str, &str)> = lines.filter_map(|l| l.split_once(':')).collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
    };
    Some((header("ST")?, header("LOCATION")?))
}

async fn search(
    net: &Net,
    target: &str,
    (sends, mx, wait): (usize, u8, u64),
) -> Vec<(String, String)> {
    let until = Instant::now() + Duration::from_secs(wait);
    let msg = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: {target}\r\n\r\n"
    );
    let found = Mutex::new(Vec::new());
    let ask = async |source: Ipv4Addr| -> Result<()> {
        let sock = UdpSocket::bind((source, 0)).await?;
        for _ in 0..sends {
            sock.send_to(msg.as_bytes(), net.ssdp).await?;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut buf = [0u8; 2048];
        while let Ok(got) = timeout_at(until, sock.recv(&mut buf)).await {
            if let Some(reply) = search_reply(&buf[..got?]) {
                let mut found = found.lock().unwrap();
                if found.len() < MAX_REPLIES {
                    found.push(reply);
                }
            }
        }
        Ok(())
    };
    futures_util::future::join_all(net.sources.iter().map(|s| ask(*s))).await;
    found.into_inner().unwrap()
}

fn kind(igd: u8, service: &str) -> Option<String> {
    let name = match (igd, service) {
        (1 | 2, "urn:schemas-upnp-org:service:WANIPConnection:1") => "IP1",
        (2, "urn:schemas-upnp-org:service:WANIPConnection:2") => "IP2",
        (1 | 2, "urn:schemas-upnp-org:service:WANPPPConnection:1") => "PPP1",
        _ => return None,
    };
    Some(format!("UPNP (IG{igd}-{name})"))
}

async fn fetch_device(location: &str) -> Result<Device> {
    let got = crate::download::get(&plain(), location, None, MAX_XML).await?;
    device(&String::from_utf8_lossy(&got.body), location)
}

async fn probe_device(igd: u8, location: &str, found: &Mutex<Vec<Nat>>) {
    let Ok(Ok(device)) = timeout(DEVICE_TIMEOUT, fetch_device(location)).await else {
        return;
    };
    let address = crate::registry::parse_probe_url(&device.base)
        .ok()
        .and_then(|(_, host, _, _)| host.parse().ok());
    for (service, control) in device.services {
        let Some(kind) = kind(igd, &service) else {
            continue;
        };
        let Ok(status) = soap(&control, &service, "GetNATRSIPStatus", &[]).await else {
            continue;
        };
        if matches!(
            value(&status, "NewNATEnabled").as_deref(),
            Some("1" | "true" | "yes")
        ) {
            found.lock().unwrap().push(Nat {
                kind,
                device: address,
                via: Via::Upnp {
                    base: device.base.clone(),
                    control,
                    service,
                },
                port: None,
            });
        }
    }
}

async fn find_connection_devices(net: &Net, igd: u8, found: &Mutex<Vec<Nat>>) {
    let target = format!("urn:schemas-upnp-org:device:WANConnectionDevice:{igd}");
    let mut seen = std::collections::HashSet::new();
    for (st, location) in search(net, &target, (3, 1, 2)).await {
        if st == target && seen.insert(location.clone()) {
            probe_device(igd, &location, found).await;
        }
    }
}

async fn find_any_gateway_device(net: &Net, found: &Mutex<Vec<Nat>>) {
    let replies = search(net, "ssdp:all", (1, 5, 5)).await;
    let gateway = replies
        .into_iter()
        .find(|(st, _)| st.contains("InternetGatewayDevice"));
    if let Some((_, location)) = gateway {
        probe_device(1, &location, found).await;
    }
}

async fn find_pmp(net: &Net, found: &Mutex<Vec<Nat>>) {
    let Some(gateway) = net.gateway else { return };
    let nat = Nat {
        kind: "NAT-PMP".into(),
        device: Some((*gateway.ip()).into()),
        via: Via::Pmp(gateway),
        port: None,
    };
    if nat.external_ip().await.is_ok() {
        found.lock().unwrap().push(nat);
    }
}

async fn discover(net: &Net, limit: Duration) -> Result<Nat> {
    let found = Mutex::new(Vec::new());
    let _ = timeout(limit, async {
        tokio::join!(
            find_connection_devices(net, 1, &found),
            find_connection_devices(net, 2, &found),
            find_pmp(net, &found),
            find_any_gateway_device(net, &found),
        )
    })
    .await;
    let mut found = found.into_inner().unwrap();
    let gateway = net.gateway.map(|g| IpAddr::from(*g.ip()));
    let at_gateway = |n: &Nat| n.device.is_some() && n.device == gateway;
    match found.iter().rposition(at_gateway) {
        Some(at) => Ok(found.swap_remove(at)),
        None => found.pop().context("no NAT found"),
    }
}

#[derive(Debug)]
pub(crate) struct Mapping {
    pub(crate) external: SocketAddr,
    _held: oneshot::Sender<()>,
}

type Keeper = (oneshot::Sender<()>, tokio::task::JoinHandle<()>);

#[derive(Default)]
struct Keepers(Mutex<Vec<Keeper>>);

static KEEPERS: Keepers = Keepers(Mutex::new(Vec::new()));

impl Keepers {
    async fn release(&self) {
        let keepers = std::mem::take(&mut *self.0.lock().unwrap());
        let tasks = keepers.into_iter().map(|(stop, task)| {
            drop(stop);
            task
        });
        let _ = timeout(RELEASE_TIMEOUT, futures_util::future::join_all(tasks)).await;
    }
}

pub async fn release_all() {
    KEEPERS.release().await;
}

pub(crate) async fn open(internal: u16, opts: Options) -> Result<Mapping> {
    open_in(&KEEPERS, internal, opts).await
}

async fn open_in(keepers: &Keepers, internal: u16, opts: Options) -> Result<Mapping> {
    let net = opts.net.clone().unwrap_or_else(Net::system);
    let mut nat = discover(&net, opts.timeout)
        .await
        .map_err(|e| anyhow!("discover gateway: {e}"))?;
    let external = nat.renew(internal, &opts).await?;
    log::info!(
        "port mapping added via {}, external address: {external}",
        nat.kind
    );
    let (held, released) = oneshot::channel();
    let (stop, stopped) = oneshot::channel();
    let ended = async move {
        tokio::select! {
            _ = released => {}
            _ = stopped => {}
        }
    };
    let task = tokio::spawn(keep(nat, internal, opts, external, ended));
    let mut keepers = keepers.0.lock().unwrap();
    keepers.retain(|(_, task)| !task.is_finished());
    keepers.push((stop, task));
    Ok(Mapping {
        external,
        _held: held,
    })
}

async fn keep(
    mut nat: Nat,
    internal: u16,
    opts: Options,
    mut external: SocketAddr,
    ended: impl Future<Output = ()>,
) {
    let mut ended = std::pin::pin!(ended);
    let half = (opts.lifetime / 2).max(Duration::from_millis(1));
    let mut tick = tokio::time::interval_at(Instant::now() + half, half);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut failing = false;
    loop {
        tokio::select! {
            _ = &mut ended => break,
            _ = tick.tick() => {}
        }
        match nat.renew(internal, &opts).await {
            Ok(now) => {
                if std::mem::take(&mut failing) {
                    log::info!("port mapping recovered, external address: {now}");
                } else if now != external {
                    log::info!("port mapping external address changed: {now}");
                }
                external = now;
            }
            Err(e) => {
                if !std::mem::replace(&mut failing, true) {
                    log::warn!("renew port mapping: {e}");
                }
            }
        }
    }
    match timeout(opts.timeout, nat.unmap()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => log::debug!("remove port mapping: {e}"),
        Err(_) => log::debug!("remove port mapping: context deadline exceeded"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const IGD1: &str = "urn:schemas-upnp-org:device:WANConnectionDevice:1";
    const IGD2: &str = "urn:schemas-upnp-org:device:WANConnectionDevice:2";
    const ANY: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
    const IP1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
    const IP2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
    const PPP1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";
    const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

    #[derive(Clone, Default)]
    pub(crate) struct Igd {
        pub(crate) searches: Arc<Mutex<Vec<String>>>,
        pub(crate) calls: Arc<Mutex<Vec<String>>>,
        pub(crate) external: Arc<Mutex<String>>,
        pub(crate) refused: Arc<Mutex<usize>>,
        nat: Arc<Mutex<String>>,
        raw: Arc<Mutex<Option<(&'static str, &'static str)>>>,
    }

    fn envelope(inner: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{inner}</s:Body></s:Envelope>"
        )
    }

    impl Igd {
        pub(crate) async fn start(answers: &'static [&'static str], service: &str) -> (Self, Net) {
            let igd = Self::default();
            *igd.external.lock().unwrap() = "203.0.113.7".into();
            *igd.nat.lock().unwrap() = "1".into();
            let udp = UdpSocket::bind((LOCAL, 0)).await.unwrap();
            let tcp = TcpListener::bind((LOCAL, 0)).await.unwrap();
            let SocketAddr::V4(ssdp) = udp.local_addr().unwrap() else {
                unreachable!()
            };
            let location = format!("http://{}/desc.xml", tcp.local_addr().unwrap());
            let searches = Arc::clone(&igd.searches);
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                while let Ok((n, from)) = udp.recv_from(&mut b).await {
                    let ask = String::from_utf8(b[..n].to_vec()).unwrap();
                    searches.lock().unwrap().push(ask.clone());
                    for st in answers {
                        let r = format!(
                            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nSt: {st}\r\nUSN: uuid:1::{st}\r\nLocation: {location}\r\n\r\n"
                        );
                        udp.send_to(r.as_bytes(), from).await.unwrap();
                    }
                }
            });
            let desc = format!(
                "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3f</controlURL></service></serviceList><deviceList><device><deviceList><device><serviceList><service><serviceType>{service}</serviceType><serviceId>x</serviceId><controlURL>/ctl/wan</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>"
            );
            let me = igd.clone();
            tokio::spawn(async move {
                while let Ok((mut c, _)) = tcp.accept().await {
                    let mut b = vec![0u8; 8192];
                    let mut got = 0;
                    let text = loop {
                        got += c.read(&mut b[got..]).await.unwrap();
                        let t = String::from_utf8(b[..got].to_vec()).unwrap();
                        if t.starts_with("GET") && t.ends_with("\r\n\r\n")
                            || t.ends_with("</s:Envelope>")
                        {
                            break t;
                        }
                    };
                    let (status, body) = me.answer(&text, &desc);
                    let r = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    c.write_all(r.as_bytes()).await.unwrap();
                }
            });
            let net = Net {
                sources: vec![LOCAL],
                ssdp,
                gateway: None,
            };
            (igd, net)
        }

        fn answer(&self, text: &str, desc: &str) -> (&'static str, String) {
            if text.starts_with("GET /desc.xml ") {
                return ("200 OK", desc.to_string());
            }
            assert!(text.starts_with("POST /ctl/wan HTTP/1.1\r\n"), "{text}");
            if text.contains("#GetNATRSIPStatus\"") {
                let nat = self.nat.lock().unwrap();
                return (
                    "200 OK",
                    envelope(&format!(
                        "<u:GetNATRSIPStatusResponse xmlns:u=\"x\"><NewRSIPAvailable>0</NewRSIPAvailable><NewNATEnabled>{nat}</NewNATEnabled></u:GetNATRSIPStatusResponse>"
                    )),
                );
            }
            if text.contains("#GetExternalIPAddress\"") {
                let ip = self.external.lock().unwrap();
                return (
                    "200 OK",
                    envelope(&format!(
                        "<u:GetExternalIPAddressResponse xmlns:u=\"x\"><NewExternalIPAddress>{ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse>"
                    )),
                );
            }
            self.calls.lock().unwrap().push(text.to_string());
            if let Some((status, body)) = *self.raw.lock().unwrap() {
                return (status, body.to_string());
            }
            let mut refused = self.refused.lock().unwrap();
            if *refused > 0 {
                *refused -= 1;
                return (
                    "500 Internal Server Error",
                    envelope(
                        "<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError><errorCode>718</errorCode><errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail></s:Fault>",
                    ),
                );
            }
            ("200 OK", envelope("<u:R xmlns:u=\"x\"/>"))
        }

        pub(crate) fn arg(&self, call: usize, name: &str) -> String {
            value(&self.calls.lock().unwrap()[call], name).unwrap()
        }

        pub(crate) async fn called(&self, n: usize) {
            while self.calls.lock().unwrap().len() < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    pub(crate) fn options(net: Net) -> Options {
        Options {
            timeout: DEFAULT_TIMEOUT,
            lifetime: DEFAULT_LIFETIME,
            net: Some(net),
        }
    }

    pub(crate) fn held(external: SocketAddr) -> (Mapping, oneshot::Receiver<()>) {
        let (held, released) = oneshot::channel();
        let mapping = Mapping {
            external,
            _held: held,
        };
        (mapping, released)
    }

    async fn gateway(
        ip: Ipv4Addr,
        replies: Vec<Option<Vec<u8>>>,
    ) -> (SocketAddrV4, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sock = UdpSocket::bind((ip, 0)).await.unwrap();
        let SocketAddr::V4(at) = sock.local_addr().unwrap() else {
            unreachable!()
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            for reply in replies {
                let (n, from) = sock.recv_from(&mut b).await.unwrap();
                log.lock().unwrap().push(b[..n].to_vec());
                if let Some(r) = reply {
                    sock.send_to(&r, from).await.unwrap();
                }
            }
            std::future::pending::<()>().await;
        });
        (at, seen)
    }

    const PMP_ADDRESS: [u8; 12] = [0, 128, 0, 0, 0, 0, 0, 9, 198, 51, 100, 4];

    fn pmp_mapped(port: u16) -> Vec<u8> {
        let mut r = vec![0, 129, 0, 0, 0, 0, 0, 9, 0x12, 0x34];
        r.extend_from_slice(&port.to_be_bytes());
        r.extend_from_slice(&600u32.to_be_bytes());
        r
    }

    #[test]
    fn unset_zero_and_negative_durations_take_the_defaults() {
        let opts = |t: &str, l: &str| {
            Options::from_config(
                &serde_json::from_value(
                    serde_json::json!({"enabled": true, "timeout": t, "lifetime": l}),
                )
                .unwrap(),
            )
        };
        let got = opts("0s", "0").unwrap();
        assert_eq!((got.timeout.as_secs(), got.lifetime.as_secs()), (10, 600));
        let got = opts("5s", "2m").unwrap();
        assert_eq!((got.timeout.as_secs(), got.lifetime.as_secs()), (5, 120));
        let got = opts("-5s", "-1h").unwrap();
        assert_eq!((got.timeout.as_secs(), got.lifetime.as_secs()), (10, 600));
        assert!(opts("-", "0").is_err());
        assert!(opts("x", "0").is_err());
        assert!(opts("0", "x").is_err());
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn the_default_gateway_is_the_one_with_the_lowest_metric() {
        let head =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";
        let row = |dst: &str, gw: &str, flags: &str, metric: u32, mask: &str| {
            format!("e\t{dst}\t{gw}\t{flags}\t0\t0\t{metric}\t{mask}\t0\t0\t0\n")
        };
        let table = [
            row("00000000", "00000000", "0001", 0, "00000000"),
            row("00000000", "0100000A", "0003", 0, "00000080"),
            row("0000A8C0", "0200000A", "0003", 0, "0000FFFF"),
            row("00000000", "FE01A8C0", "0003", 600, "00000000"),
            row("00000000", "0101A8C0", "0003", 100, "00000000"),
        ]
        .concat();
        assert_eq!(
            default_gateway(&format!("{head}{table}")),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(default_gateway(head), None);
        assert_eq!(default_gateway(""), None);
    }

    #[test]
    fn a_device_description_lists_every_nested_service() {
        let doc = "<?xml version='1.0'?><!-- <service><serviceType>no</serviceType></service> --><d:root xmlns:d='x'>\
            <device><serviceList><service><serviceType> a </serviceType><SCPDURL/><controlURL>ctl?a=1&amp;b=2</controlURL></service></serviceList>\
            <deviceList><device><serviceList><d:service><d:serviceType><![CDATA[b]]></d:serviceType><d:controlURL>http://10.0.0.9/x</d:controlURL></d:service>\
            <service><serviceType>c</serviceType></service></serviceList></device></deviceList></device>";
        let got = device(doc, "http://10.0.0.1:5000/d/desc.xml").unwrap();
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(got.base, "http://10.0.0.1:5000");
        assert_eq!(
            got.services,
            [
                pair("a", "http://10.0.0.1:5000/ctl?a=1&b=2"),
                pair("b", "http://10.0.0.9/x"),
                pair("c", "http://10.0.0.1:5000/"),
            ]
        );
        let doc = "<root><URLBase>http://10.0.0.2:80/</URLBase><device><serviceList><service><serviceType>a</serviceType><controlURL>/c</controlURL></service></serviceList></device></root>";
        let got = device(doc, "http://10.0.0.1:5000/desc.xml").unwrap();
        assert_eq!(got.services, [pair("a", "http://10.0.0.2:80/c")]);
        for broken in ["", "<", "<a", "<!--", "<![CDATA[x", "</>", "<>", "</a></b>"] {
            assert!(
                device(broken, "http://10.0.0.1/")
                    .unwrap()
                    .services
                    .is_empty()
            );
        }
        assert!(device("", "ftp://10.0.0.1/").is_err());
    }

    #[test]
    fn search_replies_need_success_a_target_and_a_location() {
        let ok = |s: &str| search_reply(s.as_bytes());
        assert_eq!(
            ok("HTTP/1.1 200 OK\r\nst: a:b\r\nLOCATION:http://h:1/d\r\n\r\n"),
            Some(("a:b".into(), "http://h:1/d".into()))
        );
        assert_eq!(ok("HTTP/1.1 404 No\r\nST: a\r\nLOCATION: b\r\n\r\n"), None);
        assert_eq!(
            ok("NOTIFY * HTTP/1.1\r\nST: a\r\nLOCATION: b\r\n\r\n"),
            None
        );
        assert_eq!(ok("HTTP/1.1 200 OK\r\nST: a\r\n\r\n"), None);
        assert_eq!(ok(""), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_flood_of_search_replies_is_kept_short() {
        let sock = UdpSocket::bind((LOCAL, 0)).await.unwrap();
        let SocketAddr::V4(ssdp) = sock.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let (_, from) = sock.recv_from(&mut b).await.unwrap();
            for _ in 0..2 * MAX_REPLIES {
                let _ = sock
                    .send_to(b"HTTP/1.1 200 OK\r\nST: x\r\nLOCATION: y\r\n\r\n", from)
                    .await;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let net = Net {
            sources: vec![LOCAL],
            ssdp,
            gateway: None,
        };
        assert_eq!(search(&net, "x", (1, 1, 2)).await.len(), MAX_REPLIES);
    }

    #[test]
    fn requested_ports_stay_in_the_reference_range() {
        let ports: Vec<u16> = (0..20000).map(|_| random_port()).collect();
        assert!(ports.iter().all(|p| (10000..=65534).contains(p)));
        assert!(ports.iter().any(|p| *p < 12000));
        assert!(ports.iter().any(|p| *p > 63000));
    }

    #[tokio::test(start_paused = true)]
    async fn a_upnp_mapping_is_added_renewed_and_removed() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        let mapping = open(4660, options(net)).await.unwrap();
        let port = mapping.external.port();
        assert_eq!(mapping.external.ip().to_string(), "203.0.113.7");
        let add = igd.calls.lock().unwrap()[0].clone();
        let (head, body) = add.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("\r\nSOAPACTION: \"{IP1}#AddPortMapping\"\r\n")));
        assert!(head.contains("\r\nCONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n"));
        assert_eq!(
            body,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:AddPortMapping xmlns:u=\"{IP1}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>4660</NewInternalPort><NewInternalClient>127.0.0.1</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>hysteria-realm</NewPortMappingDescription><NewLeaseDuration>600</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
            )
        );
        let added = Instant::now();
        igd.called(2).await;
        let waited = added.elapsed().as_secs();
        assert!((299..=301).contains(&waited), "{waited}");
        assert_eq!(igd.arg(1, "NewExternalPort"), port.to_string());
        igd.called(3).await;
        drop(mapping);
        igd.called(4).await;
        let del = igd.calls.lock().unwrap()[3].clone();
        assert!(del.ends_with(&format!(
            "<u:DeletePortMapping xmlns:u=\"{IP1}\"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol></u:DeletePortMapping></s:Body></s:Envelope>"
        )));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert_eq!(igd.calls.lock().unwrap().len(), 4);
        let searches = igd.searches.lock().unwrap();
        let count = |st: &str, mx: u8| {
            let want = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: {st}\r\n\r\n"
            );
            searches.iter().filter(|s| **s == want).count()
        };
        assert_eq!(
            (count(IGD1, 1), count(IGD2, 1), count("ssdp:all", 5)),
            (3, 3, 1)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_removes_the_mappings_still_open() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        let keepers = Keepers::default();
        let gone = open_in(&keepers, 7, options(net.clone())).await.unwrap();
        drop(gone);
        igd.called(2).await;
        let _a = open_in(&keepers, 8, options(net.clone())).await.unwrap();
        assert_eq!(keepers.0.lock().unwrap().len(), 1);
        let _b = open_in(&keepers, 9, options(net)).await.unwrap();
        keepers.release().await;
        let removed = igd.calls.lock().unwrap()[4..]
            .iter()
            .filter(|c| c.contains("#DeletePortMapping"))
            .count();
        assert_eq!(removed, 2);
        let start = Instant::now();
        keepers.0.lock().unwrap().push((
            oneshot::channel().0,
            tokio::spawn(std::future::pending::<()>()),
        ));
        keepers.release().await;
        assert_eq!(start.elapsed().as_secs(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_renewal_takes_another_port_and_recovers() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        let _mapping = open(7, options(net)).await.unwrap();
        *igd.refused.lock().unwrap() = 1;
        igd.called(3).await;
        let first = igd.arg(0, "NewExternalPort");
        assert_eq!(igd.arg(1, "NewExternalPort"), first);
        let second = igd.arg(2, "NewExternalPort");
        assert_ne!(second, first);
        *igd.refused.lock().unwrap() = 4;
        igd.called(8).await;
        assert_eq!(igd.arg(3, "NewExternalPort"), second);
        assert_eq!(igd.arg(7, "NewExternalPort"), second);
    }

    #[tokio::test(start_paused = true)]
    async fn three_refused_ports_fail_the_mapping() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        *igd.refused.lock().unwrap() = 9;
        let e = open(7, options(net.clone())).await.unwrap_err().to_string();
        assert_eq!(
            e,
            "add port mapping: SOAP fault. Code: s:Client | Explanation: UPnPError | Detail: 718 ConflictInMappingEntry"
        );
        assert_eq!(igd.calls.lock().unwrap().len(), 3);
        for (raw, want) in [
            (("200 OK", "hello"), "error decoding response body"),
            (
                ("401 Unauthorized", "<Envelope><Body></Body></Envelope>"),
                "SOAP request got HTTP 401",
            ),
        ] {
            *igd.raw.lock().unwrap() = Some(raw);
            let e = open(7, options(net.clone())).await.unwrap_err();
            assert_eq!(e.to_string(), format!("add port mapping: {want}"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unusable_external_addresses_are_refused() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        for (ip, want) in [
            (
                "0.0.0.0",
                "gateway returned unusable external address: 0.0.0.0",
            ),
            (
                "127.0.0.1",
                "gateway returned unusable external address: 127.0.0.1",
            ),
            ("", "get external address: no external address"),
        ] {
            *igd.external.lock().unwrap() = ip.into();
            let e = open(7, options(net.clone())).await.unwrap_err();
            assert_eq!(e.to_string(), want);
        }
        *igd.external.lock().unwrap() = "::ffff:192.0.2.9".into();
        let got = open(7, options(net)).await.unwrap();
        assert_eq!(got.external.ip().to_string(), "192.0.2.9");
    }

    #[tokio::test(start_paused = true)]
    async fn every_service_and_search_of_the_reference_is_tried() {
        for (answers, service, want) in [
            (&[IGD1][..], IP1, Some("UPNP (IG1-IP1)")),
            (&[IGD1][..], PPP1, Some("UPNP (IG1-PPP1)")),
            (&[IGD1][..], IP2, None),
            (&[IGD2][..], IP1, Some("UPNP (IG2-IP1)")),
            (&[IGD2][..], IP2, Some("UPNP (IG2-IP2)")),
            (&[IGD2][..], PPP1, Some("UPNP (IG2-PPP1)")),
            (&[ANY][..], IP1, Some("UPNP (IG1-IP1)")),
            (&["urn:other"][..], IP1, None),
        ] {
            let (_igd, net) = Igd::start(answers, service).await;
            let got = discover(&net, DEFAULT_TIMEOUT).await;
            assert_eq!(
                got.as_ref().map(|n| n.kind.as_str()).ok(),
                want,
                "{answers:?} {service}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_without_nat_is_not_a_gateway() {
        let (igd, net) = Igd::start(&[IGD1], IP1).await;
        for nat in ["0", "maybe"] {
            *igd.nat.lock().unwrap() = nat.into();
            let e = open(7, options(net.clone())).await.unwrap_err();
            assert_eq!(e.to_string(), "discover gateway: no NAT found");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_default_gateway_wins_over_a_later_device() {
        let (_igd, mut net) = Igd::start(&[IGD1], IP1).await;
        let other = Ipv4Addr::new(127, 0, 0, 2);
        let (at, _) = gateway(other, vec![Some(PMP_ADDRESS.to_vec())]).await;
        net.gateway = Some(at);
        assert_eq!(
            discover(&net, DEFAULT_TIMEOUT).await.unwrap().kind,
            "NAT-PMP"
        );
        let (at, _) = gateway(LOCAL, vec![Some(PMP_ADDRESS.to_vec())]).await;
        net.gateway = Some(at);
        assert_eq!(
            discover(&net, DEFAULT_TIMEOUT).await.unwrap().kind,
            "UPNP (IG1-IP1)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_nat_pmp_gateway_costs_only_the_timeout() {
        let (_igd, mut net) = Igd::start(&[IGD1], IP1).await;
        let (at, seen) = gateway(LOCAL, vec![None; 9]).await;
        net.gateway = Some(at);
        let start = Instant::now();
        let got = discover(&net, Duration::from_secs(4)).await.unwrap();
        assert_eq!(got.kind, "UPNP (IG1-IP1)");
        assert_eq!(start.elapsed().as_secs(), 4);
        assert_eq!(*seen.lock().unwrap(), vec![vec![0, 0]; 5]);
    }

    #[tokio::test(start_paused = true)]
    async fn nat_pmp_maps_the_port_the_gateway_granted() {
        let (at, seen) = gateway(
            LOCAL,
            vec![
                Some(PMP_ADDRESS.to_vec()),
                None,
                Some(pmp_mapped(40001)),
                Some(PMP_ADDRESS.to_vec()),
                Some(pmp_mapped(40001)),
                Some(PMP_ADDRESS.to_vec()),
            ],
        )
        .await;
        let net = Net {
            sources: vec![],
            ssdp: SSDP,
            gateway: Some(at),
        };
        let mapping = open(0x1234, options(net)).await.unwrap();
        assert_eq!(mapping.external.to_string(), "198.51.100.4:40001");
        tokio::time::sleep(Duration::from_secs(301)).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 6);
        assert_eq!(seen[1], seen[2]);
        assert_eq!(seen[1][..6], [0, 1, 0, 0, 0x12, 0x34]);
        assert_eq!(seen[1][8..], [0, 0, 2, 0x58]);
        assert_eq!(seen[4][6..8], 40001u16.to_be_bytes());
    }

    #[tokio::test(start_paused = true)]
    async fn malformed_nat_pmp_replies_are_errors() {
        for (reply, want) in [
            (vec![0, 128, 0, 0], "unexpected result size 4, expected 12"),
            (
                [&[1], &PMP_ADDRESS[1..]].concat(),
                "unknown protocol version 1",
            ),
            (
                [&[0, 129], &PMP_ADDRESS[2..]].concat(),
                "Unexpected opcode 129. Expected 128",
            ),
            (
                [&[0, 128, 0, 3], &PMP_ADDRESS[4..]].concat(),
                "Non-zero result code 3",
            ),
        ] {
            let (at, _) = gateway(LOCAL, vec![Some(reply)]).await;
            assert_eq!(pmp(at, &[0, 0], 12).await.unwrap_err().to_string(), want);
        }
        let (at, _) = gateway(LOCAL, vec![None; 9]).await;
        let start = Instant::now();
        let e = pmp(at, &[0, 0], 12).await.unwrap_err().to_string();
        assert_eq!(e, "Timed out trying to contact gateway");
        assert_eq!(start.elapsed().as_millis() / 100, 1277);
    }
}
