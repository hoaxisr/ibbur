use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket, lookup_host};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use ibbur_crypto::quic_detour::DetourUdp;
use ibbur_crypto::random_bytes;
use ibbur_crypto::tls::{build_tls_client_config, quic_client_config, tls_client_config};
use ibbur_proto::cache_file::CacheFile;
use ibbur_proto::config::{
    DnsConfig, DnsOptimistic, DnsRuleConfig, DnsServerConfig, parse_ip_or_cidr,
};
use ibbur_proto::{
    BoxFuture, DomainResolver, OutboundLookup, OutboundRef, ProxyStream, TargetAddr,
};

use crate::autolist::unwrap_v4_mapped;
use crate::dns_cache::{CachedDnsReply, DnsCache, DnsCacheKey};
use crate::fakeip::FakeIpPool;
use crate::ruleset::{
    DESTINATION_ADDRESS, Flow, Groups, RuleSetMap, RuleSets, SOURCE_ADDRESS, matches_suffix_set,
    normalize_host, suffix_key,
};

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SVCB: u16 = 64;
const SVCB_IPV4HINT: u16 = 4;
const SVCB_IPV6HINT: u16 = 6;
const QCLASS_IN: u16 = 1;
const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

const MAX_CONCURRENT_DNS_FORWARDS: usize = 128;
const DNS_CACHE_CAPACITY: usize = 2048;
const DNS_DEFAULT_TTL_SECS: u32 = 600;
const DNS_DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_DUAL_STACK_GRACE: Duration = Duration::from_millis(150);
const MAX_DNS_RESOLVE_DEPTH: usize = 4;
const MAX_DOH_HEADER_BYTES: usize = 16_384;
const MAX_DOH_BODY_BYTES: usize = 65_535;

tokio::task_local! {
    static DNS_TIMEOUT: Duration;
    static DNS_RESOLVE_STACK: Arc<Vec<String>>;
}

static FALLBACK_TXID: AtomicU16 = AtomicU16::new(0x1337);

fn upstream_timeout() -> Duration {
    DNS_TIMEOUT.try_with(|t| *t).unwrap_or(DNS_DEFAULT_TIMEOUT)
}

fn next_dns_txid() -> u16 {
    let mut b = [0u8; 2];
    if random_bytes(&mut b).is_ok() {
        u16::from_be_bytes(b)
    } else {
        FALLBACK_TXID.fetch_add(1, AtomicOrdering::Relaxed)
    }
}

/// RFC 7871 EDNS0 Client Subnet (`client_subnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EdnsClientSubnet {
    pub(crate) family: u16, // 1 = IPv4, 2 = IPv6
    pub(crate) source_prefix: u8,
    pub(crate) addr: Vec<u8>,
}

pub(crate) fn parse_edns_client_subnet(raw: &str) -> Result<EdnsClientSubnet> {
    let (ip, prefix) = parse_ip_or_cidr(raw)?;
    let (family, full_bytes): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let byte_len = usize::from(prefix).div_ceil(8);
    let mut addr = full_bytes[..byte_len].to_vec();
    let rem_bits = prefix % 8;
    if rem_bits != 0
        && let Some(last) = addr.last_mut()
    {
        *last &= !((1u8 << (8 - rem_bits)) - 1);
    }
    Ok(EdnsClientSubnet {
        family,
        source_prefix: prefix,
        addr,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientQueryEcs {
    None,
    Present(EdnsClientSubnet),
    Malformed,
}

/// Inspects a DNS query's EDNS0 OPT record (TYPE 41) for a client-supplied RFC 7871 ECS option
/// (Option Code 8) so cache lookups never poison or collide across distinct client subnets.
fn extract_query_edns0_client_subnet(query: &[u8]) -> ClientQueryEcs {
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return ClientQueryEcs::Malformed;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(query, pos) else {
            return ClientQueryEcs::Malformed;
        };
        if next + 4 > query.len() {
            return ClientQueryEcs::Malformed;
        }
        pos = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_dns_name(query, pos) else {
            return ClientQueryEcs::Malformed;
        };
        if next + 10 > query.len() {
            return ClientQueryEcs::Malformed;
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > query.len() {
            return ClientQueryEcs::Malformed;
        }
        pos += rdlen;
    }

    for _ in 0..arcount {
        let Some(next) = skip_dns_name(query, pos) else {
            return ClientQueryEcs::Malformed;
        };
        if next + 10 > query.len() {
            return ClientQueryEcs::Malformed;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > query.len() {
            return ClientQueryEcs::Malformed;
        }
        if rtype == 41 {
            let mut op = rdata_start;
            while op + 4 <= rdata_end {
                let code = u16::from_be_bytes([query[op], query[op + 1]]);
                let olen = u16::from_be_bytes([query[op + 2], query[op + 3]]) as usize;
                op += 4;
                if op + olen > rdata_end {
                    return ClientQueryEcs::Malformed;
                }
                if code == 8 {
                    if olen < 4 {
                        return ClientQueryEcs::Malformed;
                    }
                    let family = u16::from_be_bytes([query[op], query[op + 1]]);
                    let source_prefix = query[op + 2];
                    let addr = query[op + 4..op + olen].to_vec();
                    let max_prefix = match family {
                        1 => 32,
                        2 => 128,
                        _ => return ClientQueryEcs::Malformed,
                    };
                    if source_prefix > max_prefix
                        || addr.len() != usize::from(source_prefix).div_ceil(8)
                    {
                        return ClientQueryEcs::Malformed;
                    }
                    return ClientQueryEcs::Present(EdnsClientSubnet {
                        family,
                        source_prefix,
                        addr,
                    });
                }
                op += olen;
            }
            if op != rdata_end {
                return ClientQueryEcs::Malformed;
            }
        }
        pos = rdata_end;
    }
    ClientQueryEcs::None
}

/// Attempts to inject RFC 7871 EDNS0 Client Subnet (Option Code 8) into a DNS query wire packet.
/// Returns `Some(pkt)` when ECS is present (either already supplied or injected), or `None` when
/// the packet is malformed or the OPT record would overflow `u16::MAX` (callers must bypass ECS cache).
pub(crate) fn try_inject_edns0_client_subnet(
    query: &[u8],
    ecs: &EdnsClientSubnet,
) -> Option<Vec<u8>> {
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(query, pos)?;
        if next + 4 > query.len() {
            return None;
        }
        pos = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        let next = skip_dns_name(query, pos)?;
        if next + 10 > query.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > query.len() {
            return None;
        }
        pos += rdlen;
    }

    // Build RFC 7871 ECS option TLV: code=8 (2B) || len (2B) || family (2B) || src_prefix (1B) || scope=0 (1B) || addr
    let opt_data_len = 4 + ecs.addr.len();
    let mut ecs_tlv = Vec::with_capacity(4 + opt_data_len);
    ecs_tlv.extend_from_slice(&8u16.to_be_bytes());
    ecs_tlv.extend_from_slice(&(opt_data_len as u16).to_be_bytes());
    ecs_tlv.extend_from_slice(&ecs.family.to_be_bytes());
    ecs_tlv.push(ecs.source_prefix);
    ecs_tlv.push(0); // scope prefix-length = 0 in queries
    ecs_tlv.extend_from_slice(&ecs.addr);

    // Inspect Additional RRs for an existing EDNS0 OPT pseudo-RR (TYPE 41)
    for _ in 0..arcount {
        let next = skip_dns_name(query, pos)?;
        if next + 10 > query.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rdlen_off = next + 8;
        let rdlen = u16::from_be_bytes([query[rdlen_off], query[rdlen_off + 1]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > query.len() {
            return None;
        }
        if rtype == 41 {
            // Check if client already supplied Option Code 8 (ECS)
            let mut op = rdata_start;
            while op + 4 <= rdata_end {
                let code = u16::from_be_bytes([query[op], query[op + 1]]);
                let olen = u16::from_be_bytes([query[op + 2], query[op + 3]]) as usize;
                op += 4;
                if op + olen > rdata_end {
                    return None;
                }
                if code == 8 {
                    return Some(query.to_vec());
                }
                op += olen;
            }
            if op != rdata_end {
                return None;
            }
            let new_rdlen = rdlen + ecs_tlv.len();
            if new_rdlen > usize::from(u16::MAX) {
                return None;
            }
            let mut out = Vec::with_capacity(query.len() + ecs_tlv.len());
            out.extend_from_slice(&query[..rdata_end]);
            out.extend_from_slice(&ecs_tlv);
            out.extend_from_slice(&query[rdata_end..]);
            out[rdlen_off..rdlen_off + 2].copy_from_slice(&(new_rdlen as u16).to_be_bytes());
            return Some(out);
        }
        pos = rdata_end;
    }

    let new_ar = (arcount as u16).checked_add(1)?;
    // No OPT RR present -> append a new EDNS0 OPT RR (UDP payload 1232) carrying ECS
    let mut out = Vec::with_capacity(query.len() + 11 + ecs_tlv.len());
    out.extend_from_slice(query);
    out[10..12].copy_from_slice(&new_ar.to_be_bytes());
    out.push(0x00); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE=OPT
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&[0u8; 4]); // ext RCODE / version / flags
    out.extend_from_slice(&(ecs_tlv.len() as u16).to_be_bytes());
    out.extend_from_slice(&ecs_tlv);
    Some(out)
}

#[cfg(test)]
pub(crate) fn inject_edns0_client_subnet(query: &[u8], ecs: &EdnsClientSubnet) -> Vec<u8> {
    try_inject_edns0_client_subnet(query, ecs).unwrap_or_else(|| query.to_vec())
}

struct QuicDnsConn {
    epoch: u32,
    via: Vec<String>,
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _h3_ctrl: Option<quinn::SendStream>,
}

impl Drop for QuicDnsConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"closed");
    }
}

type QuicDnsPool = Arc<tokio::sync::Mutex<Option<Arc<QuicDnsConn>>>>;

impl DnsUpstream {
    fn has_detour(&self) -> bool {
        match self {
            Self::Udp { detour, .. }
            | Self::Tcp { detour, .. }
            | Self::Dot { detour, .. }
            | Self::Doh { detour, .. }
            | Self::Doq { detour, .. }
            | Self::Doh3 { detour, .. } => detour.is_some(),
            Self::Local | Self::Hosts { .. } | Self::FakeIp | Self::Rcode(_) => false,
        }
    }

    fn is_forwarding(&self) -> bool {
        !matches!(self, Self::FakeIp | Self::Rcode(_))
    }

    fn target_mut(&mut self) -> Option<&mut TargetAddr> {
        match self {
            Self::Udp { target, .. }
            | Self::Tcp { target, .. }
            | Self::Dot { target, .. }
            | Self::Doh { target, .. }
            | Self::Doq { target, .. }
            | Self::Doh3 { target, .. } => Some(target),
            Self::Local | Self::Hosts { .. } | Self::FakeIp | Self::Rcode(_) => None,
        }
    }

    fn domain_target(&self) -> Option<(String, u16)> {
        match self.clone().target_mut()? {
            TargetAddr::Domain(h, p) => Some((h.clone(), *p)),
            TargetAddr::Ip(_) => None,
        }
    }
}

#[derive(Clone)]
enum DnsUpstream {
    Udp {
        target: TargetAddr,
        detour: Option<String>,
    },
    Tcp {
        target: TargetAddr,
        detour: Option<String>,
    },
    Dot {
        target: TargetAddr,
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        detour: Option<String>,
    },
    Doh {
        target: TargetAddr,
        host_header: String,
        server_name: String,
        path: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        detour: Option<String>,
    },
    Doq {
        target: TargetAddr,
        server_name: String,
        quic_cfg: Arc<dyn quinn::crypto::ClientConfig>,
        pool: QuicDnsPool,
        detour: Option<String>,
    },
    Doh3 {
        target: TargetAddr,
        host_header: String,
        server_name: String,
        path: String,
        quic_cfg: Arc<dyn quinn::crypto::ClientConfig>,
        pool: QuicDnsPool,
        detour: Option<String>,
    },
    Local,
    Hosts {
        files: Vec<String>,
        names: HashMap<String, Vec<IpAddr>>,
    },
    FakeIp,
    Rcode(u8),
}

struct NamedDnsServer {
    tag: String,
    upstream: DnsUpstream,
    client_subnet: Option<EdnsClientSubnet>,
    resolver: Option<(String, Option<String>)>,
    sock: SockMark,
}

#[derive(Debug, Clone)]
enum DnsRuleAction {
    Server(String),
    Reject(u8),
    Drop,
    Predefined(Arc<Predefined>),
    Evaluate { server: String, tag: Option<String> },
    Respond,
    Continue,
}

enum Outcome {
    Reply(Vec<u8>),
    NoReply,
    Exchange(usize, Option<EdnsClientSubnet>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LookupOptions {
    pub(crate) server: Option<String>,
    pub(crate) strategy: Option<String>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) disable_cache: bool,
    pub(crate) client_subnet: Option<EdnsClientSubnet>,
}

struct WalkCtx<'a> {
    query: &'a [u8],
    qend: usize,
    name: &'a str,
    qtype: u16,
    client: Option<IpAddr>,
    network: &'a str,
    sets: &'a RuleSetMap,
    lookup: Option<&'a LookupOptions>,
}

struct Armed {
    rule: usize,
    waits: Vec<usize>,
    anon: Option<usize>,
}

type Slots = Vec<Option<Option<Vec<u8>>>>;
type Named<'a> = HashMap<&'a str, usize>;

struct Seen<'a> {
    slots: &'a Slots,
    named: &'a Named<'a>,
    anon: Option<usize>,
}

impl Seen<'_> {
    fn slot(&self, tag: Option<&str>) -> Option<usize> {
        tag.map_or(self.anon, |t| self.named.get(t).copied())
    }

    fn get(&self, tag: Option<&str>) -> Option<&[u8]> {
        self.slots[self.slot(tag)?].as_ref()?.as_deref()
    }
}
type Pending<'a> = FuturesUnordered<BoxFuture<'a, (usize, Option<Vec<u8>>)>>;

fn response_addresses(resp: &[u8]) -> Vec<IpAddr> {
    let mut ips = extract_dns_answer_ips(resp, QTYPE_A);
    ips.extend(extract_dns_answer_ips(resp, QTYPE_AAAA));
    ips
}

#[derive(Debug)]
struct Predefined {
    rcode: u8,
    sections: [Vec<Record>; 3],
}

#[derive(Debug)]
struct Record {
    owner: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

const RCODE_NAMES: &[&str] = &[
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
    "NXRRSET", "NOTAUTH", "NOTZONE",
];

fn parse_rcode(v: Option<&serde_json::Value>) -> Result<u8> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n < 16)
            .ok_or_else(|| anyhow::anyhow!("unsupported rcode: {n}")),
        Some(serde_json::Value::String(name)) => RCODE_NAMES
            .iter()
            .position(|r| r == name)
            .map(|i| i as u8)
            .ok_or_else(|| anyhow::anyhow!("unknown rcode: {name}")),
        Some(other) => bail!("unknown rcode: {other}"),
    }
}

fn record_tokens(text: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut chars = text.trim().chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut t = String::from("\"");
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => t.extend(chars.next()),
                    Some(ch) => t.push(ch),
                    None => bail!("unterminated quoted string"),
                }
            }
            out.push(t);
        } else {
            let mut t = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                t.push(ch);
                chars.next();
            }
            out.push(t);
        }
    }
    Ok(out)
}

fn push_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let name = name.trim_end_matches('.');
    if !name.is_empty() {
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                bail!("bad domain name: {name}");
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(())
}

fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

fn parse_record(text: &str) -> Result<Record> {
    let tokens = record_tokens(text)?;
    let mut it = tokens.iter().map(String::as_str);
    let owner = it
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty DNS record"))?;
    let (mut ttl, mut class) = (3600u32, 1u16);
    let rtype_name = loop {
        let t = it
            .next()
            .ok_or_else(|| anyhow::anyhow!("bad DNS record: {text}"))?;
        if let Ok(n) = t.parse::<u32>() {
            ttl = n;
        } else if t.eq_ignore_ascii_case("IN") {
            class = 1;
        } else {
            break t.to_ascii_uppercase();
        }
    };
    let rest: Vec<&str> = it.collect();
    let one = || -> Result<&str> {
        match rest.as_slice() {
            [v] => Ok(v),
            _ => bail!("bad {rtype_name} record: {text}"),
        }
    };
    let mut rdata = Vec::new();
    let rtype = match rtype_name.as_str() {
        "A" => {
            let ip: Ipv4Addr = one()?.parse()?;
            rdata.extend_from_slice(&ip.octets());
            QTYPE_A
        }
        "AAAA" => {
            let ip: Ipv6Addr = one()?.parse()?;
            rdata.extend_from_slice(&ip.octets());
            QTYPE_AAAA
        }
        "CNAME" | "NS" | "PTR" => {
            push_name(&mut rdata, one()?)?;
            match rtype_name.as_str() {
                "CNAME" => 5,
                "NS" => 2,
                _ => 12,
            }
        }
        "MX" => {
            let [pref, host] = rest.as_slice() else {
                bail!("bad MX record: {text}");
            };
            rdata.extend_from_slice(&pref.parse::<u16>()?.to_be_bytes());
            push_name(&mut rdata, host)?;
            15
        }
        "TXT" => {
            for part in &rest {
                let part = part.strip_prefix('"').unwrap_or(part).as_bytes();
                for chunk in part.chunks(255) {
                    rdata.push(chunk.len() as u8);
                    rdata.extend_from_slice(chunk);
                }
            }
            16
        }
        other => bail!("unsupported DNS record type: {other}"),
    };
    Ok(Record {
        owner: fqdn(owner),
        rtype,
        class,
        ttl,
        rdata,
    })
}

fn raw_question_name(query: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 12;
    while let Some(&len) = query.get(pos) {
        if len == 0 || len & 0xC0 != 0 {
            break;
        }
        let Some(label) = query.get(pos + 1..pos + 1 + len as usize) else {
            break;
        };
        out.push_str(&String::from_utf8_lossy(label));
        out.push('.');
        pos += 1 + len as usize;
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

fn build_predefined_response(query: &[u8], qend: usize, p: &Predefined) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 64);
    out.extend_from_slice(&query[..qend]);
    out[2] = 0x80 | 0x04 | 0x01;
    out[3] = 0x80 | (p.rcode & 0x0F);
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    let qname = raw_question_name(query);
    for (i, records) in p.sections.iter().enumerate() {
        out[6 + 2 * i..8 + 2 * i].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for r in records {
            let owner = match r.owner.strip_prefix('*') {
                Some(tail) if qname.ends_with(tail) => qname.as_str(),
                _ => r.owner.as_str(),
            };
            let _ = push_name(&mut out, owner);
            out.extend_from_slice(&r.rtype.to_be_bytes());
            out.extend_from_slice(&r.class.to_be_bytes());
            out.extend_from_slice(&r.ttl.to_be_bytes());
            out.extend_from_slice(&(r.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&r.rdata);
        }
    }
    out
}

struct CompiledDnsRule {
    when: DnsMatch,
    respond_tag: Option<String>,
    tags: Vec<String>,
    anonymous: bool,
    race: bool,
    action: DnsRuleAction,
    client_subnet: Option<EdnsClientSubnet>,
}

enum DnsMatch {
    Leaf(Box<DnsLeaf>),
    Logical {
        and: bool,
        rules: Vec<DnsMatch>,
        invert: bool,
    },
}

struct DnsLeaf {
    domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regexes: Vec<regex_lite::Regex>,
    source_ip_cidrs: crate::ruleset::IpNets,
    rule_sets: Vec<String>,
    match_source: bool,
    match_response: Option<Option<String>>,
    ip_cidrs: crate::ruleset::IpNets,
    response_rcode: Option<u8>,
    query_types: HashSet<u16>,
    has_outbound_cond: bool,
    unmodelled: bool,
    invert: bool,
}

fn is_logical(r: &DnsRuleConfig) -> bool {
    r.rule_type.as_deref() == Some("logical")
}

fn matches_response(r: &DnsRuleConfig) -> bool {
    !matches!(
        r.match_response,
        None | Some(serde_json::Value::Null | serde_json::Value::Bool(false))
    )
}

fn has_conditions(r: &DnsRuleConfig) -> bool {
    if is_logical(r) {
        return !r.rules.is_empty() && r.rules.iter().all(has_conditions);
    }
    let lists = [
        &r.domain,
        &r.domain_suffix,
        &r.domain_keyword,
        &r.domain_regex,
        &r.source_ip_cidr,
        &r.rule_set,
        &r.outbound,
        &r.ip_cidr,
    ];
    lists.iter().any(|l| !l.0.is_empty())
        || !r.query_type.0.is_empty()
        || r.rule_set_ip_cidr_match_source
        || r.match_response.as_ref().is_some_and(|v| !v.is_null())
        || r.response_rcode.is_some()
        || r.unmodelled.is_some()
}

fn unknown_rule_set(r: &DnsRuleConfig, known: &dyn Fn(&str) -> bool) -> Option<String> {
    if let Some(tag) = r.rule_set.0.iter().find(|t| !known(t)) {
        return Some(format!("rule-set not found: {tag}"));
    }
    let mut subs = r.rules.iter().enumerate();
    subs.find_map(|(i, s)| Some(format!("sub rule[{i}]: {}", unknown_rule_set(s, known)?)))
}

fn reads_responses(r: &DnsRuleConfig) -> bool {
    r.race
        || matches!(r.action.as_deref(), Some("evaluate" | "respond"))
        || matches_response(r)
        || r.response_rcode.is_some()
        || !r.query_type.0.is_empty()
        || r.rules.iter().any(reads_responses)
}

fn response_use<'a>(r: &'a DnsRuleConfig, tags: &mut Vec<&'a str>) -> Result<bool> {
    let respond = r.action.as_deref() == Some("respond");
    if is_logical(r) {
        let mut anonymous = respond;
        for (i, sub) in r.rules.iter().enumerate() {
            anonymous |= response_use(sub, tags).with_context(|| format!("sub rule[{i}]"))?;
        }
        if respond && !tags.is_empty() {
            bail!(
                "respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule"
            );
        }
        return Ok(anonymous);
    }
    if !matches_response(r) {
        if !r.ip_cidr.0.is_empty() || r.response_rcode.is_some() {
            bail!(
                "Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled"
            );
        }
        return Ok(respond);
    }
    if let Some(serde_json::Value::String(tag)) = &r.match_response {
        tags.push(tag);
        return Ok(false);
    }
    Ok(true)
}

fn check_response_rules(rules: &[DnsRuleConfig]) -> Result<()> {
    if !rules.iter().any(reads_responses) {
        return Ok(());
    }
    let (mut evaluated, mut defined) = (false, HashSet::new());
    for (i, r) in rules.iter().enumerate() {
        let mut tags = Vec::new();
        let anonymous = response_use(r, &mut tags)
            .with_context(|| format!("initialize dns router: validate dns rule[{i}]"))?;
        let at = format!("initialize dns router: dns rule[{i}]");
        if anonymous && !evaluated {
            if defined.is_empty() {
                bail!("{at}: response-based matching requires a preceding evaluate action");
            }
            bail!(
                "{at}: response-based matching requires a preceding evaluate action without `tag`; use `match_response` with an evaluate tag to reference a tagged result"
            );
        }
        if let Some(tag) = tags.iter().find(|t| !defined.contains(*t)) {
            bail!("{at}: undefined evaluate tag: {tag}");
        }
        if r.action.as_deref() == Some("evaluate") {
            match r.tag.as_deref().filter(|t| !t.is_empty()) {
                None => evaluated = true,
                Some(tag) if !defined.insert(tag) => bail!("{at}: duplicate evaluate tag: {tag}"),
                Some(_) => {}
            }
        }
    }
    Ok(())
}

impl CompiledDnsRule {
    fn compile(r: &DnsRuleConfig) -> Result<Self> {
        if is_logical(r) && !has_conditions(r) {
            bail!("missing conditions");
        }
        if r.race && matches!(r.action.as_deref(), Some("evaluate" | "route-options")) {
            bail!("`race` requires a final action");
        }
        if r.race && !is_logical(r) && !matches_response(r) {
            bail!("`race` requires `match_response`");
        }
        let action = match r
            .action
            .as_deref()
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("evaluate") => DnsRuleAction::Evaluate {
                server: r
                    .server
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("missing server field"))?,
                tag: r.tag.clone().filter(|t| !t.is_empty()),
            },
            Some("respond") => DnsRuleAction::Respond,
            Some("route-options") => DnsRuleAction::Continue,
            Some("reject") => match r.method.as_deref().unwrap_or("") {
                "" | "default" => DnsRuleAction::Reject(RCODE_REFUSED),
                "drop" => DnsRuleAction::Drop,
                "reply" => bail!("reject method `reply` is not supported for DNS rules"),
                other => bail!("unknown reject method: {other}"),
            },
            Some("predefined") => {
                let parse = |v: &ibbur_proto::config::StringOrVec| -> Result<Vec<Record>> {
                    v.0.iter().map(|t| parse_record(t)).collect()
                };
                DnsRuleAction::Predefined(Arc::new(Predefined {
                    rcode: parse_rcode(r.rcode.as_ref())?,
                    sections: [parse(&r.answer)?, parse(&r.ns)?, parse(&r.extra)?],
                }))
            }
            None | Some("") | Some("route") => {
                match r.server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(srv) => DnsRuleAction::Server(srv.to_string()),
                    None => bail!("missing server field"),
                }
            }
            Some(other) => bail!("unknown DNS rule action: {other}"),
        };
        let client_subnet = r
            .client_subnet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_edns_client_subnet)
            .transpose()?;
        let when = DnsMatch::compile(r)?;
        let (mut tags, mut anonymous) = (Vec::new(), false);
        when.bindings(&mut tags, &mut anonymous);
        if r.race && tags.is_empty() && !anonymous {
            bail!("`race` requires `match_response` in sub-rules");
        }
        Ok(Self {
            respond_tag: tags.first().cloned(),
            when,
            tags,
            anonymous,
            race: r.race,
            action,
            client_subnet,
        })
    }

    fn bound<'a>(&'a self, seen: &'a Seen<'_>) -> impl Iterator<Item = usize> + 'a {
        let named = self.tags.iter().filter_map(|t| seen.slot(Some(t)));
        named.chain(seen.anon.filter(|_| self.anonymous))
    }
}

impl DnsMatch {
    fn compile(r: &DnsRuleConfig) -> Result<Self> {
        if !is_logical(r) {
            return Ok(Self::Leaf(Box::new(DnsLeaf::compile(r)?)));
        }
        let and = match r.mode.as_deref().unwrap_or_default() {
            "and" => true,
            "or" => false,
            mode => bail!("unknown logical mode: {mode}"),
        };
        let rules = r.rules.iter().enumerate();
        let rules = rules.map(|(i, s)| Self::compile(s).with_context(|| format!("sub rule[{i}]")));
        Ok(Self::Logical {
            and,
            rules: rules.collect::<Result<_>>()?,
            invert: r.invert,
        })
    }

    fn bindings(&self, tags: &mut Vec<String>, anonymous: &mut bool) {
        match self {
            Self::Leaf(leaf) => match &leaf.match_response {
                Some(Some(tag)) => tags.push(tag.clone()),
                Some(None) => *anonymous = true,
                None => {}
            },
            Self::Logical { rules, .. } => {
                rules.iter().for_each(|r| r.bindings(tags, anonymous));
            }
        }
    }

    fn matches(&self, c: &WalkCtx<'_>, seen: &Seen<'_>) -> bool {
        match self {
            Self::Leaf(leaf) => {
                let bound = leaf.match_response.as_ref();
                leaf.matches(c, bound.and_then(|tag| seen.get(tag.as_deref())))
            }
            Self::Logical { and, rules, invert } => {
                let hit = |r: &DnsMatch| r.matches(c, seen);
                let matched = if *and {
                    rules.iter().all(hit)
                } else {
                    rules.iter().any(hit)
                };
                matched != *invert
            }
        }
    }
}

impl DnsLeaf {
    fn compile(r: &DnsRuleConfig) -> Result<Self> {
        crate::router::refuse_empty_domains(&r.domain, &r.domain_suffix)?;
        let domains = r.domain.0.iter().map(|d| normalize_host(d)).collect();
        let domain_suffixes = r.domain_suffix.0.iter().map(|s| suffix_key(s)).collect();
        let domain_keywords = r
            .domain_keyword
            .0
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        let mut query_types = HashSet::new();
        for qt in &r.query_type.0 {
            let code = parse_qtype_name(qt)
                .ok_or_else(|| anyhow::anyhow!("unsupported DNS rule query_type '{qt}'"))?;
            query_types.insert(code);
        }
        Ok(Self {
            domains,
            domain_suffixes,
            domain_keywords,
            domain_regexes: r
                .domain_regex
                .0
                .iter()
                .map(|p| crate::ruleset::compile_domain_regex(p))
                .collect::<Result<_>>()?,
            source_ip_cidrs: crate::ruleset::parse_cidrs(&r.source_ip_cidr)?,
            rule_sets: r.rule_set.0.clone(),
            match_source: r.rule_set_ip_cidr_match_source,
            match_response: match &r.match_response {
                None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(false)) => None,
                Some(serde_json::Value::Bool(true)) => Some(None),
                Some(serde_json::Value::String(t)) if t.is_empty() => {
                    bail!("empty match_response tag")
                }
                Some(serde_json::Value::String(t)) => Some(Some(t.clone())),
                Some(_) => bail!("invalid match_response value"),
            },
            ip_cidrs: crate::ruleset::parse_cidrs(&r.ip_cidr)?,
            response_rcode: r
                .response_rcode
                .as_ref()
                .map(|v| parse_rcode(Some(v)))
                .transpose()?,
            query_types,
            has_outbound_cond: !r.outbound.0.is_empty(),
            unmodelled: r.unmodelled.is_some(),
            invert: r.invert,
        })
    }

    fn matches(&self, c: &WalkCtx<'_>, response: Option<&[u8]>) -> bool {
        if self.unmodelled || (self.match_response.is_some() && response.is_none()) {
            return self.invert;
        }
        // sing-box rules like `{"outbound": "any", "server": "local"}` only apply to internal
        // outbound address resolution, never regular client DNS queries.
        if self.has_outbound_cond {
            return false;
        }
        let matched = (self.query_types.is_empty() || self.query_types.contains(&c.qtype))
            && self
                .response_rcode
                .is_none_or(|rc| response.is_some_and(|r| r.len() >= 12 && r[3] & 0x0F == rc))
            && self.groups_match(c, response);
        if self.invert { !matched } else { matched }
    }

    fn groups_match(&self, c: &WalkCtx<'_>, response: Option<&[u8]>) -> bool {
        let qname = c.name;
        let answer = response
            .filter(|_| !self.ip_cidrs.is_empty() || !self.rule_sets.is_empty())
            .map(response_addresses)
            .unwrap_or_default();
        let mut groups = Groups::default();
        if !self.source_ip_cidrs.is_empty() {
            let hit = self.source_ip_cidrs.contains_any(c.client.as_slice());
            groups.require(SOURCE_ADDRESS, hit);
        }
        if !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
        {
            let hit = self.domains.contains(qname)
                || matches_suffix_set(&self.domain_suffixes, qname)
                || self
                    .domain_keywords
                    .iter()
                    .any(|kw| qname.contains(kw.as_str()))
                || self.domain_regexes.iter().any(|re| re.is_match(qname));
            groups.require(DESTINATION_ADDRESS, hit);
        }
        if !self.ip_cidrs.is_empty() {
            groups.require(DESTINATION_ADDRESS, self.ip_cidrs.contains_any(&answer));
        }
        if self.rule_sets.is_empty() {
            return groups.done();
        }
        let flow = Flow {
            domain: Some(qname),
            ips: &answer,
            port: 0,
            network: Some(c.network),
            source: c.client,
            match_source: self.match_source,
            resolved: false,
        };
        self.rule_sets.iter().any(|tag| {
            c.sets
                .get(tag)
                .is_some_and(|rs| rs.matches_within(&flow, groups))
        })
    }
}

/// Built-in DNS server with sing-box `dns.rules`, shared `.srs` `rule_set` matching,
/// rule-scoped FakeIP synthesis, bounded TTL LRU caching, EDNS0 Client Subnet (`client_subnet`),
/// and UDP/TCP/DoT/DoH/DoQ/DoH3 + `detour` upstreams.
pub struct DnsServer {
    listen_addr: Option<SocketAddr>,
    servers: Vec<NamedDnsServer>,
    servers_by_tag: HashMap<String, usize>,
    final_idx: usize,
    /// Optional server index selected by a legacy sing-box `{"outbound": "any", "server": "..."}` DNS rule.
    outbound_any_server_idx: Option<usize>,
    rules: Vec<CompiledDnsRule>,
    rule_sets: Arc<RuleSets>,
    fakeip: Option<Arc<FakeIpPool>>,
    /// True only when `fakeip` is enabled and no explicit `dns.rules` or `fakeip` server exist,
    /// preserving backward compatibility with minimal configs.
    legacy_fakeip_all: bool,
    outbounds: Option<Weak<dyn OutboundLookup>>,
    default_mark: SockMark,
    default_strategy: Option<String>,
    default_client_subnet: Option<EdnsClientSubnet>,
    cache: Option<Arc<DnsCache>>,
    forward_sem: Arc<Semaphore>,
    net_epoch: AtomicU32,
    timeout: Duration,
    optimistic: Option<Duration>,
    me: std::sync::OnceLock<std::sync::Weak<DnsServer>>,
    refreshing: Mutex<HashSet<DnsCacheKey>>,
}

impl DnsServer {
    pub fn shared(self) -> Arc<Self> {
        Arc::new_cyclic(|me| {
            let _ = self.me.set(me.clone());
            self
        })
    }

    async fn bounded<T>(&self, fut: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        DNS_TIMEOUT
            .scope(self.timeout, tokio::time::timeout(self.timeout, fut))
            .await
            .map_err(|_| anyhow::anyhow!("DNS exchange timeout after {:?}", self.timeout))?
    }

    pub fn from_config(
        cfg: &DnsConfig,
        fakeip: Option<Arc<FakeIpPool>>,
        default_mark: Option<u32>,
    ) -> Result<Self> {
        Self::from_config_with_deps(
            cfg,
            fakeip,
            default_mark,
            Arc::new(RuleSets::default()),
            None,
        )
    }

    pub fn from_config_with_deps(
        cfg: &DnsConfig,
        fakeip: Option<Arc<FakeIpPool>>,
        default_mark: Option<u32>,
        rule_sets: Arc<RuleSets>,
        outbounds: Option<Weak<dyn OutboundLookup>>,
    ) -> Result<Self> {
        let listen_addr = if let Some(port) = cfg.listen_port {
            let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
            let ip: IpAddr = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .with_context(|| format!("invalid dns listen ip '{host}'"))?;
            Some(SocketAddr::new(ip, port))
        } else {
            None
        };

        let timeout = match cfg.timeout.as_deref() {
            Some(raw) => ibbur_proto::duration::parse_go_duration_strict(raw, "dns.timeout")?,
            None => Duration::ZERO,
        };
        let timeout = if timeout.is_zero() {
            DNS_DEFAULT_TIMEOUT
        } else {
            timeout
        };
        let optimistic = match &cfg.optimistic {
            Some(DnsOptimistic::Flag(true)) => Some(None),
            Some(DnsOptimistic::Options {
                enabled: true,
                timeout,
            }) => Some(timeout.as_deref()),
            _ => None,
        };
        let optimistic = match optimistic {
            None => None,
            Some(_) if cfg.disable_cache => bail!("`optimistic` is conflict with `disable_cache`"),
            Some(raw) => {
                let window = match raw {
                    Some(r) => ibbur_proto::duration::parse_go_duration_strict(
                        r,
                        "dns.optimistic.timeout",
                    )?,
                    None => Duration::ZERO,
                };
                Some(if window.is_zero() {
                    Duration::from_secs(3 * 24 * 3600)
                } else {
                    window
                })
            }
        };
        let mut servers = Vec::new();
        let mut servers_by_tag = HashMap::new();
        let mut has_explicit_fakeip_server = false;

        for (idx, srv_cfg) in cfg.servers.iter().enumerate() {
            let upstream = parse_dns_server_config(srv_cfg)
                .with_context(|| format!("initialize DNS server[{idx}]"))?;
            let client_subnet = srv_cfg
                .client_subnet
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(parse_edns_client_subnet)
                .transpose()?;
            if matches!(upstream, DnsUpstream::FakeIp) {
                has_explicit_fakeip_server = true;
            }
            let trimmed_tag = srv_cfg.tag.trim();
            let tag = if trimmed_tag.is_empty() {
                idx.to_string()
            } else {
                trimmed_tag.to_string()
            };
            let resolver = srv_cfg
                .domain_resolver
                .as_ref()
                .and_then(|r| Some((r.server()?.to_string(), r.strategy().map(str::to_string))));
            if srv_cfg.server_type.is_some()
                && resolver.is_none()
                && !upstream.has_detour()
                && upstream.domain_target().is_some()
            {
                bail!(
                    "initialize DNS server[{idx}]: missing domain resolver for domain server address"
                );
            }
            servers_by_tag.insert(tag.clone(), servers.len());
            servers.push(NamedDnsServer {
                tag,
                upstream,
                client_subnet,
                resolver,
                sock: SockMark {
                    mark: srv_cfg.routing_mark.filter(|m| *m != 0).or(default_mark),
                    iface: srv_cfg.bind_interface.clone().filter(|i| !i.is_empty()),
                    sources: [srv_cfg.inet4_bind_address, srv_cfg.inet6_bind_address],
                },
            });
        }
        check_resolver_dependencies(&servers, &servers_by_tag)?;

        if servers.is_empty() {
            servers_by_tag.insert("local".to_string(), 0);
            servers.push(NamedDnsServer {
                tag: "local".to_string(),
                upstream: DnsUpstream::Local,
                client_subnet: None,
                resolver: None,
                sock: SockMark {
                    mark: default_mark,
                    ..SockMark::default()
                },
            });
        }

        let final_idx = cfg
            .final_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|t| servers_by_tag.get(t).copied())
            .or_else(|| {
                servers
                    .iter()
                    .position(|s| !matches!(s.upstream, DnsUpstream::FakeIp))
            })
            .unwrap_or(0);

        let mut rules = Vec::with_capacity(cfg.rules.len());
        let mut outbound_any_server_idx = None;
        let known_sets = rule_sets.snapshot();
        for (i, r) in cfg.rules.iter().enumerate() {
            if let Some(e) = unknown_rule_set(r, &|tag| known_sets.contains_key(tag)) {
                bail!("initialize dns router: dns rule[{i}]: {e}");
            }
        }
        check_response_rules(&cfg.rules)?;
        for (i, r) in cfg.rules.iter().enumerate() {
            if r.action.as_deref() == Some("evaluate")
                && let Some(tag) = r.server.as_deref()
                && let Some(&idx) = servers_by_tag.get(tag)
                && matches!(servers[idx].upstream, DnsUpstream::FakeIp)
            {
                bail!(
                    "initialize dns router: dns rule[{i}]: evaluate action cannot use fakeip server: {tag}"
                );
            }
        }
        for (rule_index, r) in cfg.rules.iter().enumerate() {
            let is_route_action = r
                .action
                .as_deref()
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .is_none_or(|a| a.eq_ignore_ascii_case("route"));
            let has_other_predicates = !r.domain.0.is_empty()
                || !r.domain_suffix.0.is_empty()
                || !r.domain_keyword.0.is_empty()
                || !r.domain_regex.0.is_empty()
                || !r.source_ip_cidr.0.is_empty()
                || !r.rule_set.0.is_empty()
                || !r.query_type.0.is_empty();
            if outbound_any_server_idx.is_none()
                && !r.invert
                && is_route_action
                && !has_other_predicates
                && r.outbound.0.iter().any(|o| o.eq_ignore_ascii_case("any"))
                && let Some(tag) = r.server.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && let Some(&idx) = servers_by_tag.get(tag)
                && servers[idx].upstream.is_forwarding()
            {
                outbound_any_server_idx = Some(idx);
            }
            rules.push(
                CompiledDnsRule::compile(r).with_context(|| {
                    format!("initialize dns router: parse dns rule[{rule_index}]")
                })?,
            );
        }
        if has_explicit_fakeip_server && fakeip.is_none() {
            bail!(
                "DNS config declares a fakeip server, but FakeIP pool is disabled or not initialized"
            );
        }
        let legacy_fakeip_all = fakeip.is_some() && rules.is_empty() && !has_explicit_fakeip_server;
        let cache_cap = cfg
            .cache_capacity
            .filter(|&n| n > 0)
            .unwrap_or(DNS_CACHE_CAPACITY)
            .clamp(1, 65_536);
        let cache = if cfg.disable_cache {
            None
        } else {
            Some(Arc::new(DnsCache::new(
                NonZeroUsize::new(cache_cap).unwrap(),
            )))
        };
        let default_client_subnet = cfg
            .client_subnet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_edns_client_subnet)
            .transpose()?;

        Ok(Self {
            listen_addr,
            servers,
            servers_by_tag,
            final_idx,
            outbound_any_server_idx,
            rules,
            rule_sets,
            fakeip,
            legacy_fakeip_all,
            outbounds,
            default_mark: SockMark {
                mark: default_mark,
                ..SockMark::default()
            },
            default_strategy: cfg
                .strategy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase()),
            default_client_subnet,
            cache,
            forward_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_FORWARDS)),
            net_epoch: AtomicU32::new(0),
            timeout,
            optimistic,
            me: Default::default(),
            refreshing: Default::default(),
        })
    }

    pub fn with_default_interface(mut self, iface: Option<String>) -> Self {
        self.default_mark.iface.clone_from(&iface);
        for srv in &mut self.servers {
            if srv.sock.iface.is_none() && srv.sock.sources == [None, None] {
                srv.sock.iface.clone_from(&iface);
            }
        }
        self
    }

    pub fn default_for_hijack(fakeip: Option<Arc<FakeIpPool>>, default_mark: Option<u32>) -> Self {
        let mut servers_by_tag = HashMap::new();
        servers_by_tag.insert("local".to_string(), 0);
        let legacy_fakeip_all = fakeip.is_some();
        Self {
            listen_addr: None,
            servers: vec![NamedDnsServer {
                tag: "local".to_string(),
                upstream: DnsUpstream::Local,
                client_subnet: None,
                resolver: None,
                sock: SockMark {
                    mark: default_mark,
                    ..SockMark::default()
                },
            }],
            servers_by_tag,
            final_idx: 0,
            outbound_any_server_idx: None,
            rules: Vec::new(),
            rule_sets: Arc::new(RuleSets::default()),
            fakeip,
            legacy_fakeip_all,
            outbounds: None,
            default_mark: SockMark {
                mark: default_mark,
                ..SockMark::default()
            },
            default_strategy: None,
            default_client_subnet: None,
            cache: Some(Arc::new(DnsCache::new(
                NonZeroUsize::new(DNS_CACHE_CAPACITY).unwrap(),
            ))),
            forward_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_FORWARDS)),
            net_epoch: AtomicU32::new(0),
            timeout: DNS_DEFAULT_TIMEOUT,
            optimistic: None,
            me: Default::default(),
            refreshing: Default::default(),
        }
    }

    pub fn has_listener(&self) -> bool {
        self.listen_addr.is_some()
    }

    /// Invalidates cached DoQ/DoH3 QUIC connections and flushes the TTL response cache
    /// (preserving FakeIP mappings) after a host network/WAN change.
    pub fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, AtomicOrdering::AcqRel);
        self.clear_cache();
    }

    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    pub fn persist_cache(&self, file: Arc<CacheFile>) -> Option<Arc<DnsCache>> {
        let cache = self.cache.as_ref()?;
        let local = self.servers.iter();
        let local = local.filter(|s| matches!(s.upstream, DnsUpstream::Local));
        let mut local: Vec<String> = local.map(|s| s.tag.clone()).collect();
        local.push("__local__".to_string());
        cache.persist(file, self.optimistic.unwrap_or_default(), local);
        Some(Arc::clone(cache))
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        let Some(listen_addr) = self.listen_addr else {
            return Ok(());
        };
        let sock = Arc::new(
            UdpSocket::bind(listen_addr)
                .await
                .with_context(|| format!("bind DNS UDP {listen_addr}"))?,
        );
        log::info!(
            "DNS server listening on {} (servers={}, rules={}, fakeip={}, cache={}, mark={:?})",
            listen_addr,
            self.servers.len(),
            self.rules.len(),
            self.fakeip.is_some(),
            self.cache.is_some(),
            self.default_mark.mark
        );

        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await?;
            let packet = buf[..n].to_vec();
            let this = Arc::clone(&self);
            let s = Arc::clone(&sock);
            tokio::spawn(async move {
                if let Some(reply) = this.handle_udp_query(&packet, Some(peer.ip())).await {
                    let _ = s.send_to(&reply, peer).await;
                }
            });
        }
    }

    pub async fn handle_udp_query(&self, query: &[u8], client: Option<IpAddr>) -> Option<Vec<u8>> {
        let reply = self.answer(query, client, "udp").await?;
        Some(truncate_for_udp(query, reply))
    }

    pub async fn handle_tcp_query(&self, query: &[u8], client: IpAddr) -> Option<Vec<u8>> {
        self.answer(query, Some(client), "tcp").await
    }

    #[cfg(test)]
    async fn handle_query(&self, query: &[u8], client: Option<IpAddr>) -> Option<Vec<u8>> {
        self.answer(query, client, "udp").await
    }

    async fn answer(&self, query: &[u8], client: Option<IpAddr>, network: &str) -> Option<Vec<u8>> {
        let client = client.map(unwrap_v4_mapped);
        let (qend, _) = rr_spans(query)?;
        if query[4..6] != [0, 1] {
            let mut out = query[..qend].to_vec();
            out[2..4].copy_from_slice(&[0x80, RCODE_FORMERR]);
            out[6..12].fill(0);
            return Some(out);
        }
        if qend > 12 + 6 + 4
            && query[12..17].eq_ignore_ascii_case(b"\x04_dns")
            && query[qend - 4..qend - 2] == QTYPE_SVCB.to_be_bytes()
        {
            let mut out = build_empty_rcode_response(query, qend, RCODE_NOERROR);
            out[2] = 0x80 | (query[2] & 0x01);
            return Some(out);
        }
        let parsed = parse_dns_question(query);
        if log::log_enabled!(log::Level::Debug)
            && let Some((name, qtype)) = question_text(query)
        {
            log::debug!("dns: exchange {name} IN {qtype}");
        }

        // Legacy mode: fakeip enabled with no dns.rules and no explicit fakeip server.
        if self.legacy_fakeip_all
            && let Some(pool) = &self.fakeip
            && let Some((ref qname, qtype, qend)) = parsed
        {
            if qtype == QTYPE_A {
                let ip = pool.allocate_v4(qname);
                return Some(build_address_response(query, qend, QTYPE_A, &ip.octets()));
            } else if qtype == QTYPE_AAAA {
                let ip = pool.allocate_v6(qname);
                return Some(build_address_response(
                    query,
                    qend,
                    QTYPE_AAAA,
                    &ip.octets(),
                ));
            }
        }

        let (server_idx, rule_ecs) = match &parsed {
            Some((qname, qtype, qend)) => {
                let c = WalkCtx {
                    query,
                    qend: *qend,
                    name: &normalize_host(qname),
                    qtype: *qtype,
                    client,
                    network,
                    sets: &self.rule_sets.snapshot(),
                    lookup: None,
                };
                match self.walk(&c, &parsed).await {
                    Outcome::Reply(r) => return Some(r),
                    Outcome::NoReply => return None,
                    Outcome::Exchange(idx, ecs) => (idx, ecs),
                }
            }
            None => (self.final_idx, None),
        };
        self.exchange(query, parsed, server_idx, rule_ecs, None)
            .await
    }

    pub async fn lookup(
        &self,
        host: &str,
        client: IpAddr,
        network: &str,
        opts: &LookupOptions,
    ) -> Result<Vec<IpAddr>> {
        log::debug!("dns: lookup domain {host}");
        let ask = |qtype| self.lookup_type(host, qtype, client, network, opts);
        let strategy = opts
            .strategy
            .as_deref()
            .or(self.default_strategy.as_deref());
        let found = async {
            match strategy {
                Some("ipv4_only") => ask(QTYPE_A).await,
                Some("ipv6_only") => ask(QTYPE_AAAA).await,
                _ => {
                    let (v4, v6) = tokio::join!(ask(QTYPE_A), ask(QTYPE_AAAA));
                    let (first, second) = match strategy {
                        Some("prefer_ipv6") => (v6, v4),
                        _ => (v4, v6),
                    };
                    match (first, second) {
                        (Ok(mut a), Ok(b)) => {
                            a.extend(b);
                            Ok(a)
                        }
                        (Ok(ips), Err(_)) | (Err(_), Ok(ips)) if !ips.is_empty() => Ok(ips),
                        (Err(a), Err(b)) => {
                            let (e4, e6) = match strategy {
                                Some("prefer_ipv6") => (b, a),
                                _ => (a, b),
                            };
                            bail!("(exchange4: {e4:#} | exchange6: {e6:#})")
                        }
                        (Err(e), _) | (_, Err(e)) => Err(e),
                    }
                }
            }
        };
        let found = match opts.timeout {
            Some(limit) => tokio::time::timeout(limit, found)
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("context deadline exceeded"))),
            None => found.await,
        };
        let found = found.and_then(|ips| match ips.is_empty() {
            true => bail!("empty result"),
            false => Ok(ips),
        });
        match &found {
            Ok(ips) => log::info!("dns: lookup succeed for {host}: {}", join_ips(ips, " ")),
            Err(e) => log::error!("dns: lookup failed for {host}: {e:#}"),
        }
        found
    }

    async fn lookup_type(
        &self,
        host: &str,
        qtype: u16,
        client: IpAddr,
        network: &str,
        opts: &LookupOptions,
    ) -> Result<Vec<IpAddr>> {
        let query = build_dns_query_packet(next_dns_txid(), host, qtype)?;
        let parsed = parse_dns_question(&query);
        let qend = parsed.as_ref().map(|p| p.2).context("bad question")?;
        let (idx, ecs) = match &opts.server {
            Some(tag) => {
                let idx = self.servers_by_tag.get(tag);
                let idx = idx.with_context(|| format!("DNS server not found: {tag}"))?;
                (*idx, None)
            }
            None => {
                let c = WalkCtx {
                    query: &query,
                    qend,
                    name: &normalize_host(host),
                    qtype,
                    client: Some(unwrap_v4_mapped(client)),
                    network,
                    sets: &self.rule_sets.snapshot(),
                    lookup: Some(opts),
                };
                match self.walk(&c, &parsed).await {
                    Outcome::Reply(r) => return lookup_answer(&r, qtype),
                    Outcome::NoReply => bail!("request dropped"),
                    Outcome::Exchange(idx, ecs) => (idx, ecs),
                }
            }
        };
        let reply = self
            .exchange(&query, parsed, idx, ecs, Some(opts))
            .await
            .context("no answer")?;
        lookup_answer(&reply, qtype)
    }

    fn server_for(&self, c: &WalkCtx<'_>, tag: &str) -> Option<usize> {
        let idx = *self.servers_by_tag.get(tag)?;
        let fake = matches!(self.servers[idx].upstream, DnsUpstream::FakeIp);
        (c.lookup.is_none() || !fake).then_some(idx)
    }

    fn terminal(
        &self,
        rule: &CompiledDnsRule,
        c: &WalkCtx<'_>,
        seen: &Seen<'_>,
    ) -> Option<Outcome> {
        Some(match &rule.action {
            DnsRuleAction::Respond => seen
                .get(rule.respond_tag.as_deref())
                .map_or(Outcome::NoReply, |r| Outcome::Reply(r.to_vec())),
            DnsRuleAction::Server(tag) => {
                Outcome::Exchange(self.server_for(c, tag)?, rule.client_subnet.clone())
            }
            DnsRuleAction::Reject(rcode) => {
                let mut r = build_empty_rcode_response(c.query, c.qend, *rcode);
                r[2..4].copy_from_slice(&[0x80, *rcode]);
                Outcome::Reply(r)
            }
            DnsRuleAction::Drop => Outcome::NoReply,
            DnsRuleAction::Predefined(p) => {
                Outcome::Reply(build_predefined_response(c.query, c.qend, p))
            }
            DnsRuleAction::Evaluate { .. } | DnsRuleAction::Continue => return None,
        })
    }

    fn sweep(
        &self,
        c: &WalkCtx<'_>,
        slots: &Slots,
        named: &Named<'_>,
        armed: &mut Vec<Armed>,
    ) -> Option<Outcome> {
        let mut k = 0;
        while k < armed.len() {
            if armed[k].waits.iter().any(|&s| slots[s].is_none()) {
                k += 1;
                continue;
            }
            let Armed { rule, anon, .. } = armed.remove(k);
            let rule = &self.rules[rule];
            let seen = Seen { slots, named, anon };
            if rule.when.matches(c, &seen)
                && let Some(o) = self.terminal(rule, c, &seen)
            {
                return Some(o);
            }
        }
        None
    }

    async fn drain<'a>(
        &'a self,
        c: &WalkCtx<'_>,
        pending: &mut Pending<'a>,
        slots: &mut Slots,
        named: &Named<'_>,
        armed: &mut Vec<Armed>,
    ) -> Option<Outcome> {
        loop {
            if let Some(o) = self.sweep(c, slots, named, armed) {
                return Some(o);
            }
            if armed.is_empty() {
                return None;
            }
            let Some((s, r)) = pending.next().await else {
                armed.clear();
                return None;
            };
            slots[s] = Some(r);
        }
    }

    async fn walk<'a>(&'a self, c: &WalkCtx<'a>, parsed: &Option<(String, u16, usize)>) -> Outcome {
        let mut slots: Slots = Vec::new();
        let mut named: Named<'_> = HashMap::new();
        let mut anon: Option<usize> = None;
        let mut armed: Vec<Armed> = Vec::new();
        let mut pending: Pending<'a> = FuturesUnordered::new();
        let mut i = 0;
        loop {
            let Some(rule) = self.rules.get(i) else {
                if !armed.is_empty()
                    && let Some(o) = self
                        .drain(c, &mut pending, &mut slots, &named, &mut armed)
                        .await
                {
                    return o;
                }
                return Outcome::Exchange(self.final_idx, None);
            };
            let seen = Seen {
                slots: &slots,
                named: &named,
                anon,
            };
            if rule.race {
                let waits: Vec<usize> = rule.bound(&seen).collect();
                let ready = waits.iter().all(|&s| slots[s].is_some());
                armed.push(Armed {
                    rule: i,
                    waits,
                    anon,
                });
                if ready && let Some(o) = self.sweep(c, &slots, &named, &mut armed) {
                    return o;
                }
                i += 1;
                continue;
            }
            if rule.bound(&seen).any(|s| slots[s].is_none()) {
                if let Some((s, r)) = pending.next().await {
                    slots[s] = Some(r);
                }
                if let Some(o) = self.sweep(c, &slots, &named, &mut armed) {
                    return o;
                }
                continue;
            }
            if !rule.when.matches(c, &seen) {
                i += 1;
                continue;
            }
            if matches!(rule.action, DnsRuleAction::Continue) {
                i += 1;
                continue;
            }
            if !armed.is_empty() {
                if let Some(o) = self
                    .drain(c, &mut pending, &mut slots, &named, &mut armed)
                    .await
                {
                    return o;
                }
                continue;
            }
            match &rule.action {
                DnsRuleAction::Evaluate { server, tag } => match self.server_for(c, server) {
                    Some(idx) => {
                        let s = slots.len();
                        slots.push(None);
                        let (p, ecs, q) = (parsed.clone(), rule.client_subnet.clone(), c.query);
                        let lookup = c.lookup;
                        pending.push(Box::pin(async move {
                            (s, self.exchange(q, p, idx, ecs, lookup).await)
                        }));
                        match tag {
                            Some(t) => {
                                named.insert(t.as_str(), s);
                            }
                            None => anon = Some(s),
                        }
                    }
                    None if tag.is_none() => anon = None,
                    None => {}
                },
                DnsRuleAction::Respond => {
                    let slot = seen.slot(rule.respond_tag.as_deref());
                    if slot.is_some_and(|s| slots[s].is_none()) {
                        if let Some((s, r)) = pending.next().await {
                            slots[s] = Some(r);
                        }
                        continue;
                    }
                    return self.terminal(rule, c, &seen).unwrap_or(Outcome::NoReply);
                }
                _ => {
                    if let Some(o) = self.terminal(rule, c, &seen) {
                        return o;
                    }
                }
            }
            i += 1;
        }
    }

    async fn exchange(
        &self,
        query: &[u8],
        parsed: Option<(String, u16, usize)>,
        server_idx: usize,
        rule_ecs: Option<EdnsClientSubnet>,
        lookup: Option<&LookupOptions>,
    ) -> Option<Vec<u8>> {
        if lookup.is_none()
            && let Some((_, qtype, qend)) = parsed
            && matches!(
                (self.default_strategy.as_deref(), qtype),
                (Some("ipv4_only"), QTYPE_AAAA) | (Some("ipv6_only"), QTYPE_A)
            )
        {
            return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
        }
        let srv = self.servers.get(server_idx)?;
        let configured_ecs = rule_ecs
            .or_else(|| lookup.and_then(|l| l.client_subnet.clone()))
            .or_else(|| srv.client_subnet.clone())
            .or_else(|| self.default_client_subnet.clone());
        let client_ecs = extract_query_edns0_client_subnet(query);
        let (cache_ecs, inject_ecs, cacheable_ecs) = match client_ecs {
            ClientQueryEcs::None => (configured_ecs.clone(), configured_ecs, true),
            ClientQueryEcs::Present(ecs) => (Some(ecs), None, true),
            ClientQueryEcs::Malformed => (None, None, false),
        };

        match &srv.upstream {
            DnsUpstream::FakeIp => {
                let (qname, qtype, qend) = parsed?;
                if let Some(pool) = &self.fakeip {
                    let reply = match qtype {
                        QTYPE_A => Some(build_address_response(
                            query,
                            qend,
                            QTYPE_A,
                            &pool.allocate_v4(&qname).octets(),
                        )),
                        QTYPE_AAAA => Some(build_address_response(
                            query,
                            qend,
                            QTYPE_AAAA,
                            &pool.allocate_v6(&qname).octets(),
                        )),
                        _ => None,
                    };
                    if let Some(r) = reply {
                        log_answer("exchanged", &r);
                        return Some(r);
                    }
                }
                // Non-A/AAAA routed to fakeip returns empty NOERROR (NODATA) without stalling clients
                return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
            }
            DnsUpstream::Rcode(rc) => {
                let (_, _, qend) = parsed?;
                return Some(build_empty_rcode_response(query, qend, *rc));
            }
            _ => {}
        }

        // Cache lookup (keyed by server_tag + normalized qname + qtype + actual ECS sent upstream)
        let use_cache = cacheable_ecs && !lookup.is_some_and(|l| l.disable_cache);
        let cache_key = if use_cache && is_simple_request(query) {
            parsed.as_ref().map(|(qname, qtype, _)| {
                (
                    srv.tag.clone(),
                    normalize_host(qname),
                    *qtype,
                    cache_ecs.clone(),
                )
            })
        } else {
            None
        };
        if let (Some(cache), Some(key)) = (&self.cache, &cache_key)
            && let Ok(mut guard) = cache.lock()
            && let Some(hit) = guard.get(key)
        {
            let now = Instant::now();
            let stale =
                now >= hit.expires_at && self.optimistic.is_some_and(|w| now < hit.expires_at + w);
            if now < hit.expires_at || stale {
                let mut reply = hit.wire.clone();
                if reply.len() >= 2 {
                    reply[0] = query[0];
                    reply[1] = query[1];
                }
                // Preserve DNS 0x20 query QNAME casing in the Question section
                if let Some((_, _, qend)) = parsed
                    && reply.len() >= qend
                    && query.len() >= qend
                    && reply[12..qend].eq_ignore_ascii_case(&query[12..qend])
                {
                    reply[12..qend].copy_from_slice(&query[12..qend]);
                }
                let left = hit.expires_at.saturating_duration_since(now).as_secs() as u32;
                set_reply_ttl(&mut reply, if stale { 1 } else { left });
                drop(guard);
                log_answer(if stale { "optimistic" } else { "cached" }, &reply);
                if stale {
                    self.refresh_in_background(server_idx, query, inject_ecs, cache_key);
                }
                return Some(reply);
            }
            guard.pop(key);
        }

        self.fetch(server_idx, query, inject_ecs, cache_key, "exchanged")
            .await
    }

    fn refresh_in_background(
        &self,
        server_idx: usize,
        query: &[u8],
        inject_ecs: Option<EdnsClientSubnet>,
        cache_key: Option<DnsCacheKey>,
    ) {
        let (Some(me), Some(key)) = (self.me.get().and_then(std::sync::Weak::upgrade), cache_key)
        else {
            return;
        };
        if !self
            .refreshing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone())
        {
            return;
        }
        let query = query.to_vec();
        let stack = DNS_RESOLVE_STACK.try_with(Arc::clone).ok();
        tokio::spawn(async move {
            let fetch = me.fetch(
                server_idx,
                &query,
                inject_ecs,
                Some(key.clone()),
                "refreshed",
            );
            match stack {
                Some(s) => {
                    DNS_RESOLVE_STACK.scope(s, fetch).await;
                }
                None => {
                    fetch.await;
                }
            }
            me.refreshing
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
        });
    }

    async fn fetch(
        &self,
        server_idx: usize,
        query: &[u8],
        inject_ecs: Option<EdnsClientSubnet>,
        cache_key: Option<DnsCacheKey>,
        verb: &str,
    ) -> Option<Vec<u8>> {
        let srv = self.servers.get(server_idx)?;
        let _permit = self.forward_sem.try_acquire().ok()?;
        let prev_stack = DNS_RESOLVE_STACK
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::new(Vec::new()));
        if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH || prev_stack.iter().any(|t| t == &srv.tag) {
            return None;
        }
        let mut next_stack = (*prev_stack).clone();
        next_stack.push(srv.tag.clone());
        let (wire_query, cache_key): (std::borrow::Cow<'_, [u8]>, _) = match &inject_ecs {
            Some(ecs) => match try_inject_edns0_client_subnet(query, ecs) {
                Some(injected) => (std::borrow::Cow::Owned(injected), cache_key),
                None => (std::borrow::Cow::Borrowed(query), None),
            },
            None => (std::borrow::Cow::Borrowed(query), cache_key),
        };
        let query_epoch = self.net_epoch.load(AtomicOrdering::Acquire);
        let mut reply = self
            .bounded(DNS_RESOLVE_STACK.scope(Arc::new(next_stack), async {
                let upstream = self.resolved_upstream(srv).await?;
                self.forward_to_upstream(&upstream, &srv.sock, &wire_query)
                    .await
            }))
            .await
            .ok()?;

        match self.default_strategy.as_deref() {
            Some("ipv4_only") => drop_address_hint(&mut reply, SVCB_IPV6HINT),
            Some("ipv6_only") => drop_address_hint(&mut reply, SVCB_IPV4HINT),
            _ => {}
        }
        let ttl = reply_ttl(&reply);
        set_reply_ttl(&mut reply, ttl);
        if let Some(key) = cache_key {
            self.store_reply(key, &reply, ttl, query_epoch);
        }

        log_answer(verb, &reply);
        Some(fit_response_opt(&wire_query, reply))
    }

    fn store_reply(&self, key: DnsCacheKey, reply: &[u8], ttl: u32, query_epoch: u32) {
        if ttl == 0
            || reply[2] & 0x02 != 0
            || !matches!(reply[3] & 0x0F, RCODE_NOERROR | RCODE_NXDOMAIN)
        {
            return;
        }
        if let Some(cache) = &self.cache
            && let Ok(mut guard) = cache.lock()
            && self.net_epoch.load(AtomicOrdering::Acquire) == query_epoch
        {
            guard.put(
                key,
                CachedDnsReply {
                    wire: reply.to_vec(),
                    expires_at: Instant::now() + Duration::from_secs(ttl.into()),
                },
            );
        }
    }

    async fn resolved_upstream<'s>(
        &self,
        srv: &'s NamedDnsServer,
    ) -> Result<std::borrow::Cow<'s, DnsUpstream>> {
        let (Some((tag, strategy)), Some((host, port))) =
            (&srv.resolver, srv.upstream.domain_target())
        else {
            return Ok(std::borrow::Cow::Borrowed(&srv.upstream));
        };
        let ips = self
            .resolve_host(&host, Some(tag), strategy.as_deref())
            .await?;
        let ip = *ips
            .first()
            .ok_or_else(|| anyhow::anyhow!("no address for DNS server {host}"))?;
        let mut upstream = srv.upstream.clone();
        if let Some(t) = upstream.target_mut() {
            *t = TargetAddr::Ip(SocketAddr::new(ip, port));
        }
        Ok(std::borrow::Cow::Owned(upstream))
    }

    async fn forward_to_upstream(
        &self,
        upstream: &DnsUpstream,
        sock: &SockMark,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let ob_lookup = self.outbounds.as_ref().and_then(Weak::upgrade);
        match upstream {
            DnsUpstream::Udp { target, detour } => {
                forward_udp_dns(
                    query,
                    target,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    sock,
                    self.listen_addr,
                )
                .await
            }
            DnsUpstream::Tcp { target, detour } => {
                let stream = dial_dns_tcp(
                    target,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    sock,
                    self.listen_addr,
                )
                .await?;
                forward_tcp_dns(stream, query).await
            }
            DnsUpstream::Dot {
                target,
                server_name,
                tls_cfg,
                detour,
            } => {
                let stream = dial_dns_tcp(
                    target,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    sock,
                    self.listen_addr,
                )
                .await?;
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid DoT SNI '{server_name}'"))?;
                let tls = tokio::time::timeout(upstream_timeout(), connector.connect(sni, stream))
                    .await
                    .context("DoT TLS handshake timeout")?
                    .context("DoT TLS handshake failed")?;
                forward_tcp_dns(Box::new(tls), query).await
            }
            DnsUpstream::Doh {
                target,
                host_header,
                server_name,
                path,
                tls_cfg,
                detour,
            } => {
                let stream = dial_dns_tcp(
                    target,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    sock,
                    self.listen_addr,
                )
                .await?;
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid DoH SNI '{server_name}'"))?;
                let tls = tokio::time::timeout(upstream_timeout(), connector.connect(sni, stream))
                    .await
                    .context("DoH TLS handshake timeout")?
                    .context("DoH TLS handshake failed")?;
                forward_doh_http1(tls, host_header, path, query).await
            }
            DnsUpstream::Doq {
                target,
                server_name,
                quic_cfg,
                pool,
                detour,
            } => {
                forward_doq_dns(
                    detour_outbound(detour.as_deref(), ob_lookup.as_deref())?,
                    target,
                    server_name,
                    quic_cfg,
                    pool,
                    &self.net_epoch,
                    sock,
                    self.listen_addr,
                    query,
                )
                .await
            }
            DnsUpstream::Doh3 {
                target,
                host_header,
                server_name,
                path,
                quic_cfg,
                pool,
                detour,
            } => {
                forward_doh3_dns(
                    detour_outbound(detour.as_deref(), ob_lookup.as_deref())?,
                    target,
                    host_header,
                    server_name,
                    path,
                    quic_cfg,
                    pool,
                    &self.net_epoch,
                    sock,
                    self.listen_addr,
                    query,
                )
                .await
            }
            DnsUpstream::Local => {
                let hosts = std::fs::read("/etc/hosts").unwrap_or_default();
                match answer_from_hosts(&String::from_utf8_lossy(&hosts), query) {
                    Some(reply) => Ok(reply),
                    None => exchange_local(&system_dns(self.listen_addr), query, sock).await,
                }
            }
            DnsUpstream::Hosts { files, names } => {
                hosts_server_answer(files, names, query).context("malformed DNS question")
            }
            DnsUpstream::FakeIp | DnsUpstream::Rcode(_) => {
                bail!("internal non-forwarding DNS upstream reached forwarder")
            }
        }
    }

    fn select_resolver_server_idx(
        &self,
        server_tag: Option<&str>,
        active_stack: &[String],
    ) -> Result<Option<usize>> {
        let is_fwd = |idx: usize| {
            self.servers
                .get(idx)
                .is_some_and(|s| s.upstream.is_forwarding())
        };
        let is_non_detour_fwd = |idx: usize| {
            self.servers
                .get(idx)
                .is_some_and(|s| s.upstream.is_forwarding() && !s.upstream.has_detour())
        };

        // Explicit `domain_resolver` tag: fail closed (never leak outside requested resolver)
        // and reject cycles via `active_stack` (depth bounded by `MAX_DNS_RESOLVE_DEPTH`).
        if let Some(tag) = server_tag.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(&idx) = self.servers_by_tag.get(tag) else {
                bail!("domain_resolver '{tag}' references unknown DNS server");
            };
            if !is_fwd(idx) {
                bail!(
                    "domain_resolver '{tag}' cannot use non-forwarding DNS server (fakeip/rcode)"
                );
            }
            if active_stack.iter().any(|t| t == tag) {
                bail!("DNS domain_resolver cycle detected at server '{tag}'");
            }
            return Ok(Some(idx));
        }

        // Implicit outbound/bootstrap resolution: honor `{"outbound": "any", "server": ...}`
        // if non-cyclic, then prefer non-detoured servers to avoid accidental recursion.
        if let Some(idx) = self.outbound_any_server_idx
            && is_fwd(idx)
        {
            let srv = &self.servers[idx];
            if !active_stack.iter().any(|t| t == &srv.tag) {
                return Ok(Some(idx));
            }
        }
        if is_non_detour_fwd(self.final_idx) {
            return Ok(Some(self.final_idx));
        }
        if let Some(idx) = self
            .servers
            .iter()
            .position(|s| s.upstream.is_forwarding() && !s.upstream.has_detour())
        {
            return Ok(Some(idx));
        }
        Ok(None)
    }

    async fn resolve_server_qtype_raw(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        qtype: u16,
    ) -> Result<Vec<u8>> {
        let txid = next_dns_txid();
        let query = build_dns_query_packet(txid, host, qtype)?;

        let srv = srv_idx.and_then(|i| self.servers.get(i));
        let (cache_tag, srv_ecs) = match srv {
            Some(srv) => (srv.tag.as_str(), srv.client_subnet.clone()),
            None => ("__local__", None),
        };
        let effective_ecs = srv_ecs.or_else(|| self.default_client_subnet.clone());
        let cache_key = (
            cache_tag.to_string(),
            normalize_host(host),
            qtype,
            effective_ecs.clone(),
        );

        if let Some(cache) = &self.cache
            && let Ok(mut guard) = cache.lock()
            && let Some(hit) = guard.get(&cache_key)
        {
            if Instant::now() < hit.expires_at {
                return Ok(hit.wire.clone());
            }
            guard.pop(&cache_key);
        }

        let _permit = self
            .forward_sem
            .try_acquire()
            .map_err(|_| anyhow::anyhow!("DNS forward concurrency limit reached"))?;
        let (wire_query, cache_ok) = match &effective_ecs {
            Some(ecs) => match try_inject_edns0_client_subnet(&query, ecs) {
                Some(injected) => (injected, true),
                None => (query, false),
            },
            None => (query, true),
        };
        let query_epoch = self.net_epoch.load(AtomicOrdering::Acquire);
        let upstream = match srv {
            Some(srv) => self.resolved_upstream(srv).await?,
            None => std::borrow::Cow::Owned(DnsUpstream::Local),
        };
        let sock = srv.map_or(&self.default_mark, |srv| &srv.sock);
        let reply = self
            .forward_to_upstream(&upstream, sock, &wire_query)
            .await?;

        if cache_ok {
            self.store_reply(cache_key, &reply, reply_ttl(&reply), query_epoch);
        }

        Ok(reply)
    }

    async fn resolve_server_qtype(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        qtype: u16,
    ) -> Result<Vec<IpAddr>> {
        let reply = self.resolve_server_qtype_raw(srv_idx, host, qtype).await?;
        Ok(extract_dns_answer_ips(&reply, qtype))
    }

    async fn resolve_dual_stack(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        prefer_ipv6: bool,
    ) -> Result<Vec<IpAddr>> {
        let (first_qt, second_qt) = if prefer_ipv6 {
            (QTYPE_AAAA, QTYPE_A)
        } else {
            (QTYPE_A, QTYPE_AAAA)
        };
        let fut1 = self.resolve_server_qtype(srv_idx, host, first_qt);
        let fut2 = self.resolve_server_qtype(srv_idx, host, second_qt);
        tokio::pin!(fut1);
        tokio::pin!(fut2);

        let (res1, res2) = tokio::select! {
            r1 = &mut fut1 => {
                let r2 = if r1.as_ref().is_ok_and(|v| !v.is_empty()) {
                    match tokio::time::timeout(DNS_DUAL_STACK_GRACE, &mut fut2).await {
                        Ok(r) => r,
                        Err(_) => Ok(Vec::new()),
                    }
                } else {
                    fut2.await
                };
                (r1, r2)
            }
            r2 = &mut fut2 => {
                let r1 = if r2.as_ref().is_ok_and(|v| !v.is_empty()) {
                    match tokio::time::timeout(DNS_DUAL_STACK_GRACE, &mut fut1).await {
                        Ok(r) => r,
                        Err(_) => Ok(Vec::new()),
                    }
                } else {
                    fut1.await
                };
                (r1, r2)
            }
        };

        let mut out = Vec::new();
        let mut last_err = None;
        match res1 {
            Ok(ips) => out.extend(ips),
            Err(e) => last_err = Some(e),
        }
        match res2 {
            Ok(ips) => {
                for ip in ips {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
        if !out.is_empty() {
            Ok(out)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            bail!("no DNS records for '{host}'")
        }
    }
}

impl DomainResolver for DnsServer {
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        server_tag: Option<&'a str>,
        strategy: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let trimmed = host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let strat = strategy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| self.default_strategy.clone())
                .unwrap_or_else(|| "prefer_ipv4".to_string());

            if trimmed.eq_ignore_ascii_case("localhost") {
                return Ok(match strat.as_str() {
                    "ipv4_only" => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    "ipv6_only" => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
                    "prefer_ipv6" => {
                        vec![
                            IpAddr::V6(Ipv6Addr::LOCALHOST),
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                        ]
                    }
                    _ => vec![
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ],
                });
            }

            let prev_stack = DNS_RESOLVE_STACK
                .try_with(Arc::clone)
                .unwrap_or_else(|_| Arc::new(Vec::new()));
            if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH {
                bail!(
                    "DNS domain_resolver recursion depth limit ({MAX_DNS_RESOLVE_DEPTH}) exceeded for '{trimmed}'"
                );
            }

            let srv_idx = self.select_resolver_server_idx(server_tag, &prev_stack)?;
            let mut next_stack = (*prev_stack).clone();
            let chosen_tag = srv_idx
                .and_then(|i| self.servers.get(i))
                .map(|s| s.tag.clone())
                .unwrap_or_else(|| "__local__".to_string());
            next_stack.push(chosen_tag);

            self.bounded(DNS_RESOLVE_STACK.scope(Arc::new(next_stack), async {
                match strat.as_str() {
                    "ipv4_only" => {
                        let ips = self.resolve_server_qtype(srv_idx, trimmed, QTYPE_A).await?;
                        if ips.is_empty() {
                            bail!("no IPv4 DNS records for '{trimmed}'");
                        }
                        Ok(ips)
                    }
                    "ipv6_only" => {
                        let ips = self
                            .resolve_server_qtype(srv_idx, trimmed, QTYPE_AAAA)
                            .await?;
                        if ips.is_empty() {
                            bail!("no IPv6 DNS records for '{trimmed}'");
                        }
                        Ok(ips)
                    }
                    "prefer_ipv6" => self.resolve_dual_stack(srv_idx, trimmed, true).await,
                    _ => self.resolve_dual_stack(srv_idx, trimmed, false).await,
                }
            }))
            .await
        })
    }

    fn lookup_ech_config<'a>(
        &'a self,
        domain: &'a str,
        server_tag: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let trimmed = domain
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
                return Ok(None);
            }
            let prev_stack = DNS_RESOLVE_STACK
                .try_with(Arc::clone)
                .unwrap_or_else(|_| Arc::new(Vec::new()));
            if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH {
                bail!("DNS ECH lookup recursion depth exceeded for '{trimmed}'");
            }
            let srv_idx = self.select_resolver_server_idx(server_tag, &prev_stack)?;
            let mut next_stack = (*prev_stack).clone();
            let chosen_tag = srv_idx
                .and_then(|i| self.servers.get(i))
                .map(|s| s.tag.clone())
                .unwrap_or_else(|| "__local__".to_string());
            next_stack.push(chosen_tag);

            let reply = self
                .bounded(DNS_RESOLVE_STACK.scope(
                    Arc::new(next_stack),
                    self.resolve_server_qtype_raw(srv_idx, trimmed, 65),
                ))
                .await?;
            if reply.len() < 12 || (reply[2] & 0x80) == 0 {
                bail!("invalid DNS HTTPS response header for '{trimmed}'");
            }
            if (reply[2] & 0x02) != 0 {
                bail!("truncated (TC=1) DNS HTTPS response for '{trimmed}'");
            }
            let rcode = reply[3] & 0x0F;
            if rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN {
                bail!("DNS HTTPS lookup for '{trimmed}' failed with RCODE {rcode}");
            }
            Ok(extract_https_rr_ech_configs(&reply)
                .into_iter()
                .find(|wire| ibbur_crypto::ech::select_ech_config(wire).is_ok()))
        })
    }
}

fn parse_qtype_name(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u16>() {
        return Some(n);
    }
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "NAPTR" => Some(35),
        "OPT" => Some(41),
        "DS" => Some(43),
        "SSHFP" => Some(44),
        "DNSKEY" => Some(48),
        "TLSA" => Some(52),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "ANY" => Some(255),
        "CAA" => Some(257),
        _ => None,
    }
}

fn parse_rcode_str(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "success" | "noerror" | "0" => RCODE_NOERROR,
        "format_error" | "formerr" | "1" => RCODE_FORMERR,
        "server_failure" | "servfail" | "2" => RCODE_SERVFAIL,
        "name_error" | "nxdomain" | "3" => RCODE_NXDOMAIN,
        "not_implemented" | "notimp" | "4" => RCODE_NOTIMP,
        _ => RCODE_REFUSED,
    }
}

fn validate_dns_token_chars(label: &str, s: &str) -> Result<()> {
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("invalid {label} '{s}'");
    }
    Ok(())
}

fn normalize_doh_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("/dns-query".to_string());
    }
    validate_dns_token_chars("DoH path", trimmed)?;
    if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

fn parse_host_port_default(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    validate_dns_token_chars("DNS server address", trimmed)?;
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in DNS server '{raw}'");
        };
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .with_context(|| format!("invalid port in DNS server '{raw}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid DNS server authority '{raw}'");
        };
        return Ok((ipv6.to_string(), port));
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Ok((trimmed.to_string(), default_port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

pub fn dns_transport_kind(cfg: &DnsServerConfig) -> Option<&'static str> {
    match parse_dns_server_config(cfg).ok()? {
        DnsUpstream::Udp { .. } => Some("udp"),
        DnsUpstream::Tcp { .. } => Some("tcp"),
        DnsUpstream::Dot { .. } => Some("tls"),
        DnsUpstream::Doh { .. } => Some("https"),
        DnsUpstream::Doq { .. } => Some("quic"),
        DnsUpstream::Doh3 { .. } => Some("h3"),
        DnsUpstream::Local
        | DnsUpstream::Hosts { .. }
        | DnsUpstream::FakeIp
        | DnsUpstream::Rcode(_) => None,
    }
}

fn parse_dns_server_config(cfg: &DnsServerConfig) -> Result<DnsUpstream> {
    let detour = cfg
        .detour
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tls_sni = cfg
        .tls
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .filter(|s| !s.is_empty());
    if let Some(ref sni) = tls_sni {
        validate_dns_token_chars("DNS TLS server_name", sni)?;
    }
    let tls = cfg.tls.as_ref();
    let tls_config = |alpn: &[String]| tls_client_config(tls, alpn, None, None);
    let quic_config = |alpn: &[String]| quic_client_config(tls, alpn, None, None);
    let own_alpn = tls.map_or(&[][..], |t| &t.alpn.0);
    let doq_alpn = match own_alpn {
        [] => vec!["doq".to_string()],
        own => own.to_vec(),
    };

    // sing-box 1.12 typed server format (`type` + `server` + `server_port`)
    if let Some(stype) = cfg
        .server_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        match stype.as_str() {
            "fakeip" => return Ok(DnsUpstream::FakeIp),
            "local" => return Ok(DnsUpstream::Local),
            "hosts" => {
                let mut files = cfg.path.0.clone();
                if files.is_empty() {
                    files.push("/etc/hosts".to_string());
                }
                let mut names = HashMap::new();
                for (name, ips) in &cfg.predefined {
                    let ips = (ips.0.iter().filter(|ip| !ip.is_empty()))
                        .map(|ip| match ibbur_proto::addr::parse_zoned_ip(ip) {
                            Some((ip, _)) => Ok(ip),
                            None => bail!("ParseAddr({ip:?}): unable to parse IP"),
                        })
                        .collect::<Result<_>>()?;
                    names.insert(normalize_host(name), ips);
                }
                return Ok(DnsUpstream::Hosts { files, names });
            }
            "rcode" => {
                let code = cfg.address.as_deref().unwrap_or("refused");
                return Ok(DnsUpstream::Rcode(parse_rcode_str(code)));
            }
            "udp" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .unwrap_or("1.1.1.1")
                    .trim();
                let cleaned = raw.strip_prefix("udp://").unwrap_or(raw);
                let (h, p) = parse_host_port_default(cleaned, cfg.server_port.unwrap_or(53))?;
                return Ok(DnsUpstream::Udp {
                    target: TargetAddr::from_host_port(&h, p),
                    detour,
                });
            }
            "tcp" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .unwrap_or("1.1.1.1")
                    .trim();
                let cleaned = raw.strip_prefix("tcp://").unwrap_or(raw);
                let (h, p) = parse_host_port_default(cleaned, cfg.server_port.unwrap_or(53))?;
                return Ok(DnsUpstream::Tcp {
                    target: TargetAddr::from_host_port(&h, p),
                    detour,
                });
            }
            "tls" | "dot" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoT dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("tls://").unwrap_or(raw);
                let authority = cleaned.split('/').next().unwrap_or(cleaned);
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let tls_cfg = tls_config(own_alpn)?;
                return Ok(DnsUpstream::Dot {
                    target: TargetAddr::from_host_port(&h, p),
                    server_name: sni,
                    tls_cfg,
                    detour,
                });
            }
            "https" | "doh" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoH dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("https://").unwrap_or(raw);
                let (authority, url_path) = match cleaned.find('/') {
                    Some(idx) => (&cleaned[..idx], Some(&cleaned[idx..])),
                    None => (cleaned, None),
                };
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
                let path_raw = cfg
                    .path
                    .0
                    .first()
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or(url_path)
                    .unwrap_or("/dns-query");
                let path = normalize_doh_path(path_raw)?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let host_header = format_host_header(&sni, p, 443);
                validate_dns_token_chars("DoH Host header", &host_header)?;
                let tls_cfg = tls_config(&["http/1.1".to_string()])?;
                return Ok(DnsUpstream::Doh {
                    target: TargetAddr::from_host_port(&h, p),
                    host_header,
                    server_name: sni,
                    path,
                    tls_cfg,
                    detour,
                });
            }
            "quic" | "doq" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoQ dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("quic://").unwrap_or(raw);
                let authority = cleaned.split('/').next().unwrap_or(cleaned);
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let quic_cfg = quic_config(&doq_alpn)?;
                return Ok(DnsUpstream::Doq {
                    target: TargetAddr::from_host_port(&h, p),
                    server_name: sni,
                    quic_cfg,
                    pool: Arc::new(tokio::sync::Mutex::new(None)),
                    detour,
                });
            }
            "h3" | "doh3" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoH3 dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw
                    .strip_prefix("h3://")
                    .or_else(|| raw.strip_prefix("https://"))
                    .unwrap_or(raw);
                let (authority, url_path) = match cleaned.find('/') {
                    Some(idx) => (&cleaned[..idx], Some(&cleaned[idx..])),
                    None => (cleaned, None),
                };
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
                let path_raw = cfg
                    .path
                    .0
                    .first()
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .or(url_path)
                    .unwrap_or("/dns-query");
                let path = normalize_doh_path(path_raw)?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let host_header = format_host_header(&sni, p, 443);
                validate_dns_token_chars("DoH3 Host header", &host_header)?;
                let quic_cfg = quic_config(&["h3".to_string()])?;
                return Ok(DnsUpstream::Doh3 {
                    target: TargetAddr::from_host_port(&h, p),
                    host_header,
                    server_name: sni,
                    path,
                    quic_cfg,
                    pool: Arc::new(tokio::sync::Mutex::new(None)),
                    detour,
                });
            }
            other => {
                bail!("unsupported DNS server type '{other}' for '{}'", cfg.tag);
            }
        }
    }

    // Legacy / URL address format (`udp://`, `tcp://`, `tls://`, `https://`, `local`, `fakeip`, `rcode://...`, or bare IP)
    let raw = cfg
        .address
        .as_deref()
        .or(cfg.server.as_deref())
        .unwrap_or("1.1.1.1")
        .trim();

    if raw.eq_ignore_ascii_case("fakeip") {
        return Ok(DnsUpstream::FakeIp);
    }
    if raw.eq_ignore_ascii_case("local") {
        return Ok(DnsUpstream::Local);
    }
    if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"rcode://"))
    {
        return Ok(DnsUpstream::Rcode(parse_rcode_str(&raw[8..])));
    }
    if let Some(rest) = raw.strip_prefix("h3://") {
        let (authority, url_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
        let path = normalize_doh_path(url_path)?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let host_header = format_host_header(&sni, p, 443);
        validate_dns_token_chars("DoH3 Host header", &host_header)?;
        let quic_cfg = quic_config(&["h3".to_string()])?;
        return Ok(DnsUpstream::Doh3 {
            target: TargetAddr::from_host_port(&h, p),
            host_header,
            server_name: sni,
            path,
            quic_cfg,
            pool: Arc::new(tokio::sync::Mutex::new(None)),
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("quic://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let quic_cfg = quic_config(&doq_alpn)?;
        return Ok(DnsUpstream::Doq {
            target: TargetAddr::from_host_port(&h, p),
            server_name: sni,
            quic_cfg,
            pool: Arc::new(tokio::sync::Mutex::new(None)),
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        let (authority, url_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
        let path = normalize_doh_path(url_path)?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let host_header = format_host_header(&sni, p, 443);
        validate_dns_token_chars("DoH Host header", &host_header)?;
        let tls_cfg = tls_config(&["http/1.1".to_string()])?;
        return Ok(DnsUpstream::Doh {
            target: TargetAddr::from_host_port(&h, p),
            host_header,
            server_name: sni,
            path,
            tls_cfg,
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("tls://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let tls_cfg = tls_config(own_alpn)?;
        return Ok(DnsUpstream::Dot {
            target: TargetAddr::from_host_port(&h, p),
            server_name: sni,
            tls_cfg,
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("tcp://") {
        let (h, p) = parse_host_port_default(rest, cfg.server_port.unwrap_or(53))?;
        return Ok(DnsUpstream::Tcp {
            target: TargetAddr::from_host_port(&h, p),
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("udp://") {
        let (h, p) = parse_host_port_default(rest, cfg.server_port.unwrap_or(53))?;
        return Ok(DnsUpstream::Udp {
            target: TargetAddr::from_host_port(&h, p),
            detour,
        });
    }
    if raw.contains("://") {
        bail!("unsupported DNS server scheme in '{raw}'");
    }
    let (h, p) = parse_host_port_default(raw, cfg.server_port.unwrap_or(53))?;
    Ok(DnsUpstream::Udp {
        target: TargetAddr::from_host_port(&h, p),
        detour,
    })
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    let formatted = if clean.parse::<Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        clean.to_string()
    };
    if port == default_port {
        formatted
    } else {
        format!("{formatted}:{port}")
    }
}

fn is_self_dns_resolver(sa: SocketAddr, listen_addr: Option<SocketAddr>) -> bool {
    let Some(listen) = listen_addr else {
        return false;
    };
    if sa.port() != listen.port() {
        return false;
    }
    let sa_ip = normalize_ip_addr(sa).ip();
    let listen_ip = normalize_ip_addr(listen).ip();
    if sa_ip == listen_ip {
        return true;
    }
    match listen_ip {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            sa_ip.is_ipv4() && (is_loopback_ip(sa_ip) || sa_ip.is_unspecified())
        }
        IpAddr::V6(v6) if v6.is_unspecified() => is_loopback_ip(sa_ip) || sa_ip.is_unspecified(),
        IpAddr::V4(v4) if v4.is_loopback() => sa_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(v6) if v6.is_loopback() => sa_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => false,
    }
}

struct SystemDns {
    servers: Vec<SocketAddr>,
    references_self: bool,
    timeout: Duration,
    attempts: usize,
}

fn parse_resolv_conf(text: &str, listen_addr: Option<SocketAddr>) -> SystemDns {
    let mut conf = SystemDns {
        servers: Vec::new(),
        references_self: false,
        timeout: Duration::from_secs(5),
        attempts: 2,
    };
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("nameserver") if conf.servers.len() < 3 => {
                if let Some(ip) = fields.next().and_then(|t| t.parse::<IpAddr>().ok()) {
                    conf.servers.push(SocketAddr::new(ip, 53));
                }
            }
            Some("options") => {
                for option in fields {
                    if let Some(v) = option.strip_prefix("timeout:").and_then(parse_at_least_one) {
                        conf.timeout = Duration::from_secs(v);
                    }
                    if let Some(v) = option
                        .strip_prefix("attempts:")
                        .and_then(parse_at_least_one)
                    {
                        conf.attempts = v as usize;
                    }
                }
            }
            _ => {}
        }
    }
    if conf.servers.is_empty() {
        conf.servers = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53),
        ];
    }
    let listed = conf.servers.len();
    conf.servers
        .retain(|sa| !is_self_dns_resolver(*sa, listen_addr));
    conf.references_self = conf.servers.len() < listed;
    conf
}

fn parse_at_least_one(v: &str) -> Option<u64> {
    v.parse::<i32>().ok().map(|n| n.max(1) as u64)
}

fn system_dns(listen_addr: Option<SocketAddr>) -> SystemDns {
    let text = std::fs::read("/etc/resolv.conf").unwrap_or_default();
    parse_resolv_conf(&String::from_utf8_lossy(&text), listen_addr)
}

fn hosts_addresses(hosts: &str, name: &str) -> Vec<IpAddr> {
    hosts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('#').next()?.split_whitespace();
            let ip = fields.next()?.parse().ok()?;
            fields
                .any(|h| h.strip_suffix('.').unwrap_or(h).eq_ignore_ascii_case(name))
                .then_some(ip)
        })
        .collect()
}

fn answer_from_hosts(hosts: &str, query: &[u8]) -> Option<Vec<u8>> {
    let (name, qtype, qend) = parse_dns_question(query)?;
    if !matches!(qtype, QTYPE_A | QTYPE_AAAA) {
        return None;
    }
    let ips = hosts_addresses(hosts, &name);
    (!ips.is_empty()).then(|| ips_response(query, qend, qtype, &ips))
}

fn hosts_server_answer(
    files: &[String],
    names: &HashMap<String, Vec<IpAddr>>,
    query: &[u8],
) -> Option<Vec<u8>> {
    let (name, qtype, qend) = parse_dns_question(query)?;
    if matches!(qtype, QTYPE_A | QTYPE_AAAA)
        && let Some(ips) = names.get(&normalize_host(&name))
    {
        return Some(ips_response(query, qend, qtype, ips));
    }
    let found = files.iter().find_map(|path| {
        let hosts = std::fs::read(path).ok()?;
        answer_from_hosts(&String::from_utf8_lossy(&hosts), query)
    });
    Some(found.unwrap_or_else(|| {
        let mut out = build_empty_rcode_response(query, qend, RCODE_NXDOMAIN);
        out[2..4].copy_from_slice(&[0x80, RCODE_NXDOMAIN]);
        out
    }))
}

fn ips_response(query: &[u8], qend: usize, qtype: u16, ips: &[IpAddr]) -> Vec<u8> {
    let rdata: Vec<u8> = ips
        .iter()
        .flat_map(|ip| match (ip, qtype) {
            (IpAddr::V4(v4), QTYPE_A) => v4.octets().to_vec(),
            (IpAddr::V6(v6), QTYPE_AAAA) => v6.octets().to_vec(),
            _ => Vec::new(),
        })
        .collect();
    build_address_response(query, qend, qtype, &rdata)
}

async fn exchange_local(conf: &SystemDns, query: &[u8], mark: &SockMark) -> Result<Vec<u8>> {
    let mut last_err = anyhow::anyhow!("no local DNS resolvers available");
    for _ in 0..conf.attempts {
        for sa in &conf.servers {
            match forward_raw_udp_dns_timeout(query, *sa, mark, conf.timeout).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

#[derive(Debug, Clone, Default)]
struct SockMark {
    mark: Option<u32>,
    iface: Option<String>,
    sources: [Option<IpAddr>; 2],
}

impl SockMark {
    fn source(&self, ipv6: bool) -> SocketAddr {
        let any = [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()];
        let family = usize::from(ipv6);
        SocketAddr::new(self.sources[family].unwrap_or(any[family]), 0)
    }
}

#[cfg(target_os = "linux")]
fn apply_mark(sock: &Socket, opts: &SockMark) -> std::io::Result<()> {
    if let Some(m) = opts.mark
        && m != 0
    {
        sock.set_mark(m)?;
    }
    if let Some(iface) = opts.iface.as_deref() {
        sock.bind_device(Some(iface.as_bytes()))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_mark(_sock: &Socket, _opts: &SockMark) -> std::io::Result<()> {
    Ok(())
}

async fn resolve_dns_target(
    target: &TargetAddr,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
) -> Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(sa) => Ok(vec![*sa]),
        TargetAddr::Domain(host, port) => {
            let clean = host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, *port)]);
            }
            if clean.eq_ignore_ascii_case("localhost") {
                return Ok(vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port),
                ]);
            }
            // Prefer pure-Rust UDP A-then-AAAA resolution via /etc/resolv.conf under a shared
            // deadline before OS getaddrinfo, avoiding musl EAI_AGAIN on AAAA timeout.
            let deadline = tokio::time::Instant::now() + upstream_timeout();
            let system = system_dns(listen_addr);
            for qtype in [QTYPE_A, QTYPE_AAAA] {
                for sa in &system.servers {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let per_try = (deadline - now).min(Duration::from_secs(2));
                    let txid = next_dns_txid();
                    if let Ok(q) = build_dns_query_packet(txid, clean, qtype)
                        && let Ok(resp) =
                            forward_raw_udp_dns_timeout(&q, *sa, default_mark, per_try).await
                    {
                        let ips = extract_dns_answer_ips(&resp, qtype);
                        if !ips.is_empty() {
                            return Ok(ips
                                .into_iter()
                                .map(|ip| SocketAddr::new(ip, *port))
                                .collect());
                        }
                    }
                }
            }
            if system.references_self {
                bail!(
                    "failed to resolve DNS upstream {host}:{port} via non-self resolvers (OS fallback skipped to prevent port-53 self-loop)"
                );
            }
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                bail!("resolve DNS upstream host timeout");
            };
            let mut addrs: Vec<SocketAddr> = tokio::time::timeout(rem, lookup_host((clean, *port)))
                .await
                .context("resolve DNS upstream host timeout")?
                .with_context(|| format!("resolve DNS upstream host {host}:{port}"))?
                .collect();
            if addrs.is_empty() {
                bail!("no IP addresses for DNS upstream {host}:{port}");
            }
            addrs.sort_by_key(|a| a.is_ipv6());
            Ok(addrs)
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn normalize_ip_addr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

fn dns_sender_matches(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_ip_addr(*got) == normalize_ip_addr(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

fn is_valid_dns_reply(query: &[u8], resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[..2] == query[..2] && (resp[2] & 0x80) != 0
}

type DetourVia = (OutboundRef, Vec<String>);

fn detour_outbound(
    detour: Option<&str>,
    outbounds: Option<&dyn OutboundLookup>,
) -> Result<Option<DetourVia>> {
    let Some(tag) = detour else {
        return Ok(None);
    };
    let lookup = outbounds.ok_or_else(|| {
        anyhow::anyhow!("DNS detour '{tag}' configured without outbound registry")
    })?;
    lookup
        .get_outbound(tag)
        .map(|ob| Some((ob, lookup.resolve_chain(tag))))
        .ok_or_else(|| anyhow::anyhow!("DNS detour outbound '{tag}' not found"))
}

async fn dial_dns_tcp(
    target: &TargetAddr,
    detour: Option<&str>,
    outbounds: Option<&dyn OutboundLookup>,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
) -> Result<ProxyStream> {
    if let Some(detour_tag) = detour {
        let lookup = outbounds.ok_or_else(|| {
            anyhow::anyhow!("DNS detour '{detour_tag}' configured without outbound registry")
        })?;
        let ob = lookup
            .get_outbound(detour_tag)
            .ok_or_else(|| anyhow::anyhow!("DNS detour outbound '{detour_tag}' not found"))?;
        return tokio::time::timeout(upstream_timeout(), ob.dial_tcp(target))
            .await
            .with_context(|| format!("DNS detour '{detour_tag}' TCP dial timeout"))?;
    }

    let addrs = resolve_dns_target(target, default_mark, listen_addr).await?;
    let mut last_err = None;
    for sa in addrs {
        match connect_dns_tcp(sa, default_mark).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DNS TCP dial failed for {target}")))
}

async fn connect_dns_tcp(sa: SocketAddr, default_mark: &SockMark) -> Result<ProxyStream> {
    let domain = if sa.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    if !is_loopback_ip(sa.ip()) {
        apply_mark(&sock, default_mark)?;
    }
    let source = default_mark.source(sa.is_ipv6());
    if !source.ip().is_unspecified() {
        sock.bind(&source.into())?;
    }
    let _ = sock.set_nodelay(true);
    let std_sock: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_sock);
    match tokio::time::timeout(upstream_timeout(), tokio_sock.connect(sa)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as ProxyStream)
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(anyhow::anyhow!("DNS TCP connect timeout to {sa}")),
    }
}

async fn forward_tcp_dns(mut stream: ProxyStream, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        bail!("DNS query exceeds u16::MAX");
    }
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    tokio::time::timeout(upstream_timeout(), async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await?;
        let resp_len = u16::from_be_bytes(len_b) as usize;
        if resp_len < 12 {
            bail!("short TCP DNS response ({resp_len} bytes)");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        if !is_valid_dns_reply(query, &resp) {
            bail!("TCP DNS invalid response or transaction ID mismatch");
        }
        Ok(resp)
    })
    .await
    .context("TCP/DoT DNS timeout")?
}

async fn forward_doh_http1<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req_head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        query.len()
    );
    tokio::time::timeout(upstream_timeout(), async {
        stream.write_all(req_head.as_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(1024);
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > MAX_DOH_HEADER_BYTES {
                bail!("DoH HTTP response headers exceeded {MAX_DOH_HEADER_BYTES} bytes");
            }
            let mut tmp = [0u8; 2048];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("DoH connection closed before HTTP headers completed");
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head_str = std::str::from_utf8(&buf[..header_end])
            .context("DoH response headers not valid UTF-8")?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code != 200 {
            bail!("DoH server returned HTTP {status_code}");
        }

        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        let mut body = buf[header_end + 4..].to_vec();
        // RFC 9112 §6.3: Transfer-Encoding takes precedence over Content-Length.
        if chunked {
            body = read_http_chunked_body(&mut stream, body).await?;
        } else if let Some(cl) = content_len {
            if cl > MAX_DOH_BODY_BYTES {
                bail!("DoH Content-Length {cl} exceeds limit");
            }
            while body.len() < cl {
                let mut tmp = vec![0u8; (cl - body.len()).min(4096)];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("truncated DoH response body");
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(cl);
        } else {
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if body.len().saturating_add(n) > MAX_DOH_BODY_BYTES {
                    bail!("DoH response body exceeded {MAX_DOH_BODY_BYTES} bytes");
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }

        if !is_valid_dns_reply(query, &body) {
            bail!("DoH DNS response invalid or transaction ID mismatch");
        }
        Ok(body)
    })
    .await
    .context("DoH request timeout")?
}

async fn read_http_chunked_body<S>(stream: &mut S, mut raw: Vec<u8>) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut tmp = [0u8; 4096];
    loop {
        match try_decode_http_chunked(&raw)? {
            Some(decoded) => return Ok(decoded),
            None => {
                if raw.len() > MAX_DOH_BODY_BYTES * 2 {
                    bail!("chunked DoH wire buffer exceeded limit");
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("truncated chunked DoH response at EOF");
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

/// Attempts to decode a complete HTTP/1.1 chunked body from `raw`.
/// Returns `Ok(Some(decoded))` once the terminating `0\r\n...\r\n` chunk is complete,
/// `Ok(None)` if more bytes are needed, or `Err` on malformed/oversized framing.
fn try_decode_http_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .context("invalid chunk size UTF-8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("invalid hex chunk size '{size_line}'"))?;
        if chunk_len > MAX_DOH_BODY_BYTES {
            bail!("chunked DoH chunk size {chunk_len} exceeds limit");
        }
        pos += rel_end + 2;
        if chunk_len == 0 {
            // Require either immediate `\r\n` (no trailers) or trailer block ending in `\r\n\r\n`
            if raw[pos..].starts_with(b"\r\n") || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        let Some(data_end) = pos.checked_add(chunk_len) else {
            bail!("chunked DoH offset overflow");
        };
        let Some(frame_end) = data_end.checked_add(2) else {
            bail!("chunked DoH offset overflow");
        };
        if frame_end > raw.len() {
            return Ok(None);
        }
        if &raw[data_end..frame_end] != b"\r\n" {
            bail!("malformed chunked DoH body (missing trailing CRLF)");
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_BODY_BYTES {
            bail!("chunked DoH body exceeds limit");
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = frame_end;
    }
}

#[allow(clippy::too_many_arguments)]
async fn get_or_connect_quic_dns(
    detour: Option<&DetourVia>,
    target: &TargetAddr,
    server_name: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
    is_h3: bool,
) -> Result<Arc<QuicDnsConn>> {
    let dial_epoch = net_epoch.load(AtomicOrdering::Acquire);
    let via = detour.map(|(_, via)| via.clone()).unwrap_or_default();
    {
        let mut guard = pool.lock().await;
        if let Some(cached) = guard.as_ref() {
            if cached.epoch == dial_epoch
                && cached.via == via
                && cached.conn.close_reason().is_none()
            {
                return Ok(Arc::clone(cached));
            }
            let _ = guard.take();
        }
    }

    let addrs = match detour {
        Some(_) => vec![DetourUdp::PEER],
        None => resolve_dns_target(target, default_mark, listen_addr).await?,
    };
    let sni_clean = server_name.trim_start_matches('[').trim_end_matches(']');
    let mut transport = ibbur_crypto::quic_crypto::quic_go_transport();
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    let mut client_cfg = quinn::ClientConfig::new(Arc::clone(quic_cfg));
    client_cfg.transport_config(Arc::new(transport));

    let mut last_err = None;
    for sa in addrs {
        let endpoint = if let Some((ob, _)) = detour {
            let dialed = ob.dial_udp(target).await;
            match dialed.and_then(|s| ibbur_crypto::quic_detour::endpoint(s, target.clone())) {
                Ok(ep) => ep,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            }
        } else {
            let domain = if sa.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            };
            let s2 = match Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
            if let Err(e) = s2.set_nonblocking(true) {
                last_err = Some(e.into());
                continue;
            }
            if !is_loopback_ip(sa.ip())
                && let Err(e) = apply_mark(&s2, default_mark)
            {
                last_err = Some(e.into());
                continue;
            }
            if let Err(e) = s2.bind(&default_mark.source(sa.is_ipv6()).into()) {
                last_err = Some(e.into());
                continue;
            }
            let std_udp: std::net::UdpSocket = s2.into();
            let ep_cfg = match ibbur_crypto::quic_crypto::new_pure_endpoint_config() {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            match quinn::Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime)) {
                Ok(ep) => ep,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            }
        };
        let connecting = match endpoint.connect_with(client_cfg.clone(), sa, sni_clean) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        match tokio::time::timeout(upstream_timeout(), connecting).await {
            Ok(Ok(conn)) => {
                // RFC 9114 §6.2.1: client MUST open an HTTP/3 unidirectional control stream and
                // send an initial SETTINGS frame, and MUST keep the stream open for the lifetime
                // of the connection (closing it triggers H3_CLOSED_CRITICAL_STREAM).
                let h3_ctrl = if is_h3 {
                    match tokio::time::timeout(upstream_timeout(), async {
                        let mut ctrl = conn.open_uni().await.context("DoH3 open_uni failed")?;
                        // Stream type 0x00 (Control), Frame type 0x04 (SETTINGS), len 0x00
                        ctrl.write_all(&[0x00, 0x04, 0x00])
                            .await
                            .context("DoH3 control SETTINGS write failed")?;
                        Ok::<quinn::SendStream, anyhow::Error>(ctrl)
                    })
                    .await
                    {
                        Ok(Ok(ctrl)) => Some(ctrl),
                        Ok(Err(e)) => {
                            conn.close(0u32.into(), b"h3 ctrl init failed");
                            last_err = Some(e);
                            continue;
                        }
                        Err(_) => {
                            conn.close(0u32.into(), b"h3 ctrl timeout");
                            last_err = Some(anyhow::anyhow!("DoH3 control stream timeout"));
                            continue;
                        }
                    }
                } else {
                    None
                };

                let mut guard = pool.lock().await;
                let cur_epoch = net_epoch.load(AtomicOrdering::Acquire);
                if let Some(existing) = guard.as_ref()
                    && existing.epoch == cur_epoch
                    && existing.via == via
                    && existing.conn.close_reason().is_none()
                {
                    conn.close(0u32.into(), b"superseded");
                    return Ok(Arc::clone(existing));
                }
                let qconn = Arc::new(QuicDnsConn {
                    epoch: dial_epoch,
                    via,
                    _endpoint: endpoint,
                    conn,
                    _h3_ctrl: h3_ctrl,
                });
                if cur_epoch == dial_epoch {
                    *guard = Some(Arc::clone(&qconn));
                } else if guard.as_ref().is_some_and(|c| c.epoch != cur_epoch) {
                    let _ = guard.take();
                }
                return Ok(qconn);
            }
            Ok(Err(e)) => last_err = Some(e.into()),
            Err(_) => last_err = Some(anyhow::anyhow!("QUIC DNS handshake timeout to {sa}")),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("QUIC DNS connect failed for {target}")))
}

async fn evict_quic_dns_conn(pool: &QuicDnsPool, failed_stable_id: usize) {
    let mut guard = pool.lock().await;
    if guard
        .as_ref()
        .is_some_and(|c| c.conn.stable_id() == failed_stable_id)
    {
        // Only detach from pool; healthy concurrent in-flight queries holding `Arc<QuicDnsConn>`
        // keep `_h3_ctrl` and `conn` alive until they complete, then `Drop` closes cleanly.
        let _ = guard.take();
    }
}

enum QuicDnsErr {
    Transport(anyhow::Error),
    App(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
async fn forward_doq_dns(
    detour: Option<DetourVia>,
    target: &TargetAddr,
    server_name: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
    query: &[u8],
) -> Result<Vec<u8>> {
    if query.len() < 12 || query.len() > u16::MAX as usize {
        bail!("invalid DoQ query length ({} bytes)", query.len());
    }
    // RFC 9250 §4.2.1: Message ID MUST be set to 0 on the wire for DoQ queries.
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&query[2..]);

    let mut last_err = None;
    for attempt in 0..2 {
        let qconn = get_or_connect_quic_dns(
            detour.as_ref(),
            target,
            server_name,
            quic_cfg,
            pool,
            net_epoch,
            default_mark,
            listen_addr,
            false,
        )
        .await?;
        let stable_id = qconn.conn.stable_id();
        let res: std::result::Result<Vec<u8>, QuicDnsErr> =
            match tokio::time::timeout(upstream_timeout(), async {
                let (mut send, mut recv) = qconn
                    .conn
                    .open_bi()
                    .await
                    .context("DoQ open_bi failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.write_all(&frame)
                    .await
                    .context("DoQ write failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.finish()
                    .context("DoQ finish failed")
                    .map_err(QuicDnsErr::Transport)?;

                let mut len_b = [0u8; 2];
                recv.read_exact(&mut len_b)
                    .await
                    .context("DoQ read length prefix failed")
                    .map_err(QuicDnsErr::Transport)?;
                let resp_len = u16::from_be_bytes(len_b) as usize;
                if !(12..=MAX_DOH_BODY_BYTES).contains(&resp_len) {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "invalid DoQ response length ({resp_len} bytes)"
                    )));
                }
                let mut resp = vec![0u8; resp_len];
                recv.read_exact(&mut resp)
                    .await
                    .context("DoQ read response body failed")
                    .map_err(QuicDnsErr::Transport)?;
                if (resp[2] & 0x80) == 0 {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoQ response missing QR bit"
                    )));
                }
                if resp[..2] != [0, 0] && resp[..2] != query[..2] {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoQ response transaction ID mismatch"
                    )));
                }
                resp[0] = query[0];
                resp[1] = query[1];
                Ok(resp)
            })
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(QuicDnsErr::Transport(anyhow::anyhow!(
                    "DoQ request timeout"
                ))),
            };

        match res {
            Ok(reply) => return Ok(reply),
            Err(QuicDnsErr::App(e)) => return Err(e),
            Err(QuicDnsErr::Transport(e)) => {
                evict_quic_dns_conn(pool, stable_id).await;
                last_err = Some(e);
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoQ request failed")))
}

#[allow(clippy::too_many_arguments)]
async fn forward_doh3_dns(
    detour: Option<DetourVia>,
    target: &TargetAddr,
    host_header: &str,
    server_name: &str,
    path: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
    query: &[u8],
) -> Result<Vec<u8>> {
    if query.len() < 12 || query.len() > MAX_DOH_BODY_BYTES {
        bail!("invalid DoH3 query length ({} bytes)", query.len());
    }
    // RFC 8484 §4.1: set DNS ID = 0 for HTTP cache friendliness, then restore client TXID on reply.
    let mut wire_q = query.to_vec();
    wire_q[0] = 0;
    wire_q[1] = 0;
    let h3_req = encode_doh3_request(host_header, path, &wire_q);

    let mut last_err = None;
    for attempt in 0..2 {
        let qconn = get_or_connect_quic_dns(
            detour.as_ref(),
            target,
            server_name,
            quic_cfg,
            pool,
            net_epoch,
            default_mark,
            listen_addr,
            true,
        )
        .await?;
        let stable_id = qconn.conn.stable_id();
        let res: std::result::Result<Vec<u8>, QuicDnsErr> =
            match tokio::time::timeout(upstream_timeout(), async {
                let (mut send, mut recv) = qconn
                    .conn
                    .open_bi()
                    .await
                    .context("DoH3 open_bi failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.write_all(&h3_req)
                    .await
                    .context("DoH3 write failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.finish()
                    .context("DoH3 finish failed")
                    .map_err(QuicDnsErr::Transport)?;

                let raw = recv
                    .read_to_end(MAX_DOH_BODY_BYTES + MAX_DOH_HEADER_BYTES)
                    .await
                    .context("DoH3 read response failed")
                    .map_err(QuicDnsErr::Transport)?;
                let mut body = parse_doh3_response(&raw).map_err(QuicDnsErr::App)?;
                if body.len() < 12 || (body[2] & 0x80) == 0 {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoH3 invalid DNS response"
                    )));
                }
                if body[..2] != [0, 0] && body[..2] != query[..2] {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoH3 DNS response transaction ID mismatch"
                    )));
                }
                body[0] = query[0];
                body[1] = query[1];
                Ok(body)
            })
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(QuicDnsErr::Transport(anyhow::anyhow!(
                    "DoH3 request timeout"
                ))),
            };

        match res {
            Ok(reply) => return Ok(reply),
            Err(QuicDnsErr::App(e)) => return Err(e),
            Err(QuicDnsErr::Transport(e)) => {
                evict_quic_dns_conn(pool, stable_id).await;
                last_err = Some(e);
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoH3 request failed")))
}

pub(crate) fn h3_push_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&(((v as u16) | 0x4000).to_be_bytes()));
    } else if v < (1 << 30) {
        out.extend_from_slice(&(((v as u32) | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&((v | 0xC000_0000_0000_0000).to_be_bytes()));
    }
}

fn h3_read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | (b as u64);
    }
    Some((v, len))
}

fn qpack_push_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_pref = (1usize << prefix_bits) - 1;
    if val < max_pref {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_pref as u8));
    val -= max_pref;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn qpack_push_str_plain(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    qpack_push_int(out, 0x00, 7, bytes.len());
    out.extend_from_slice(bytes);
}

fn qpack_push_literal(out: &mut Vec<u8>, name_lower: &str, val: &str) {
    let nb = name_lower.as_bytes();
    // RFC 9204 §4.5.6: Literal Field Line with Literal Name (`001` N=0 H=0 NameLen(3+))
    qpack_push_int(out, 0x20, 3, nb.len());
    out.extend_from_slice(nb);
    qpack_push_str_plain(out, val);
}

fn qpack_read_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let max_pref = (1usize << prefix_bits) - 1;
    let mut val = (data[*pos] as usize) & max_pref;
    *pos += 1;
    if val < max_pref {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift >= 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize).checked_shl(shift)?)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn qpack_decode_huffman_digits(src: &[u8]) -> Option<String> {
    // RFC 7541 Appendix B Huffman codes for ASCII '0'..'9'
    const DIGIT_CODES: [(u8, u32, u8); 10] = [
        (b'0', 0x00, 5),
        (b'1', 0x01, 5),
        (b'2', 0x02, 5),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
    ];
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut out = String::new();
    for &byte in src {
        for shift in (0..8).rev() {
            acc = (acc << 1) | u32::from((byte >> shift) & 1);
            bits += 1;
            if bits > 7 {
                return None;
            }
            if let Some(&(ch, _, _)) = DIGIT_CODES.iter().find(|&&(_, c, l)| l == bits && c == acc)
            {
                out.push(ch as char);
                acc = 0;
                bits = 0;
            } else if bits == 7 && acc != 0x7f {
                return None;
            }
        }
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if acc != mask {
            return None;
        }
    }
    Some(out)
}

fn qpack_read_str_raw<'a>(
    data: &'a [u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> Option<(bool, &'a [u8])> {
    if *pos >= data.len() {
        return None;
    }
    let huffman = (data[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_read_int(data, pos, prefix_bits)?;
    let end = (*pos).checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    Some((huffman, slice))
}

fn parse_qpack_status_value(huffman: bool, raw: &[u8]) -> Option<u16> {
    if huffman {
        qpack_decode_huffman_digits(raw)?.parse::<u16>().ok()
    } else {
        std::str::from_utf8(raw).ok()?.trim().parse::<u16>().ok()
    }
}

/// Encodes an RFC 8484 POST request as HTTP/3 `HEADERS` + `DATA` frames (RFC 9114 + RFC 9204).
pub(crate) fn encode_doh3_request(host_header: &str, path: &str, query: &[u8]) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(96 + host_header.len() + path.len());
    // QPACK Header Section Prefix: Required Insert Count = 0, Delta Base = 0
    hdr.push(0x00);
    hdr.push(0x00);
    // :method = POST (static table index 20 -> 0xC0 | 20 = 0xD4)
    hdr.push(0xD4);
    // :scheme = https (static table index 23 -> 0xC0 | 23 = 0xD7)
    hdr.push(0xD7);
    // :authority (static name ref index 0 -> 0x50)
    hdr.push(0x50);
    qpack_push_str_plain(&mut hdr, host_header);
    // :path (static name ref index 1 -> 0x51)
    hdr.push(0x51);
    qpack_push_str_plain(&mut hdr, path);
    qpack_push_literal(&mut hdr, "content-type", "application/dns-message");
    qpack_push_literal(&mut hdr, "accept", "application/dns-message");
    let cl = query.len().to_string();
    qpack_push_literal(&mut hdr, "content-length", &cl);

    let mut out = Vec::with_capacity(hdr.len() + query.len() + 16);
    // H3 HEADERS frame (type 0x01)
    h3_push_varint(&mut out, 0x01);
    h3_push_varint(&mut out, hdr.len() as u64);
    out.extend_from_slice(&hdr);
    // H3 DATA frame (type 0x00)
    h3_push_varint(&mut out, 0x00);
    h3_push_varint(&mut out, query.len() as u64);
    out.extend_from_slice(query);
    out
}

fn parse_doh3_headers_status(sec: &[u8]) -> Result<u16> {
    let mut pos = 0usize;
    let ric = qpack_read_int(sec, &mut pos, 8)
        .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK required insert count"))?;
    if ric != 0 {
        bail!("DoH3 unsupported QPACK dynamic table reference (ric={ric})");
    }
    let _db = qpack_read_int(sec, &mut pos, 7)
        .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK delta base"))?;

    let mut status: Option<u16> = None;
    while pos < sec.len() {
        let b = sec[pos];
        if (b & 0x80) != 0 {
            if (b & 0x40) == 0 {
                bail!("DoH3 unexpected QPACK dynamic indexed field with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 6)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK indexed int"))?;
            let code = match idx {
                24 => Some(103),
                25 => Some(200),
                26 => Some(304),
                27 => Some(404),
                28 => Some(503),
                63 => Some(100),
                64 => Some(204),
                65 => Some(206),
                66 => Some(302),
                67 => Some(400),
                68 => Some(403),
                69 => Some(421),
                70 => Some(425),
                71 => Some(500),
                _ => None,
            };
            if let Some(c) = code {
                status = Some(c);
            }
        } else if (b & 0x40) != 0 {
            if (b & 0x10) == 0 {
                bail!("DoH3 unexpected QPACK dynamic name-ref with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 4)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK name-ref int"))?;
            let (huff, raw) = qpack_read_str_raw(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK name-ref val"))?;
            if matches!(idx, 24..=28 | 63..=71)
                && let Some(c) = parse_qpack_status_value(huff, raw)
            {
                status = Some(c);
            }
        } else if (b & 0x20) != 0 {
            let (name_huff, name_raw) = qpack_read_str_raw(sec, &mut pos, 3)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK literal name"))?;
            let (val_huff, val_raw) = qpack_read_str_raw(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK literal val"))?;
            if !name_huff
                && name_raw.eq_ignore_ascii_case(b":status")
                && let Some(c) = parse_qpack_status_value(val_huff, val_raw)
            {
                status = Some(c);
            }
        } else {
            bail!("DoH3 unsupported QPACK field prefix {b:#04x}");
        }
    }
    status.ok_or_else(|| anyhow::anyhow!("DoH3 response missing :status"))
}

/// Parses an HTTP/3 response stream (`HEADERS` + `DATA` frames) and returns the DNS message body.
pub(crate) fn parse_doh3_response(raw: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut final_status: Option<u16> = None;
    let mut body = Vec::new();

    while pos < raw.len() {
        let (ftype, n1) = h3_read_varint(&raw[pos..])
            .ok_or_else(|| anyhow::anyhow!("DoH3 truncated frame type"))?;
        pos += n1;
        let (flen, n2) = h3_read_varint(&raw[pos..])
            .ok_or_else(|| anyhow::anyhow!("DoH3 truncated frame length"))?;
        pos += n2;
        let flen_usize =
            usize::try_from(flen).map_err(|_| anyhow::anyhow!("DoH3 frame length overflow"))?;
        let end = pos
            .checked_add(flen_usize)
            .ok_or_else(|| anyhow::anyhow!("DoH3 frame offset overflow"))?;
        if end > raw.len() {
            bail!("DoH3 truncated frame payload");
        }
        let payload = &raw[pos..end];
        pos = end;

        match ftype {
            0x01 => {
                // HEADERS: skip 1xx informational responses and ignore trailing headers after final status
                if final_status.is_none() {
                    let code = parse_doh3_headers_status(payload)?;
                    if !(100..200).contains(&code) {
                        final_status = Some(code);
                    }
                }
            }
            0x00 => {
                // DATA
                if body.len().saturating_add(payload.len()) > MAX_DOH_BODY_BYTES {
                    bail!("DoH3 response body exceeds {MAX_DOH_BODY_BYTES} bytes");
                }
                body.extend_from_slice(payload);
            }
            _ => {
                // Unknown / GREASE H3 frame types are ignored per RFC 9114 §9
            }
        }
    }

    let status = final_status.ok_or_else(|| anyhow::anyhow!("DoH3 response missing HEADERS"))?;
    if status != 200 {
        bail!("DoH3 server returned HTTP {status}");
    }
    if body.is_empty() {
        bail!("DoH3 empty response body");
    }
    Ok(body)
}

async fn forward_udp_dns(
    query: &[u8],
    target: &TargetAddr,
    detour: Option<&str>,
    outbounds: Option<&dyn OutboundLookup>,
    default_mark: &SockMark,
    listen_addr: Option<SocketAddr>,
) -> Result<Vec<u8>> {
    if let Some(detour_tag) = detour {
        let lookup = outbounds.ok_or_else(|| {
            anyhow::anyhow!("DNS detour '{detour_tag}' configured without outbound registry")
        })?;
        let ob = lookup
            .get_outbound(detour_tag)
            .ok_or_else(|| anyhow::anyhow!("DNS detour outbound '{detour_tag}' not found"))?;
        if ob.supports_udp() {
            let pkt = tokio::time::timeout(upstream_timeout(), ob.dial_udp(target))
                .await
                .with_context(|| format!("DNS detour '{detour_tag}' UDP dial timeout"))??;
            let resp = tokio::time::timeout(upstream_timeout(), async {
                pkt.send_to(query, target).await?;
                let mut resp = vec![0u8; 4096];
                loop {
                    let (n, from_addr) = pkt.recv_from(&mut resp).await?;
                    if !dns_sender_matches(target, &from_addr) {
                        continue;
                    }
                    if is_valid_dns_reply(query, &resp[..n]) {
                        resp.truncate(n);
                        return Ok::<_, anyhow::Error>(resp);
                    }
                }
            })
            .await
            .context("DNS detour UDP response timeout")??;
            if !is_truncated(&resp) {
                return Ok(resp);
            }
        }
        // Fallback to TCP DNS when the detour outbound only supports TCP (e.g. HTTP proxy)
        let stream = tokio::time::timeout(upstream_timeout(), ob.dial_tcp(target))
            .await
            .with_context(|| format!("DNS detour '{detour_tag}' TCP fallback dial timeout"))??;
        return forward_tcp_dns(stream, query).await;
    }

    let addrs = resolve_dns_target(target, default_mark, listen_addr).await?;
    let mut last_err = None;
    for sa in addrs {
        match forward_raw_udp_dns(query, sa, default_mark).await {
            Ok(resp) => return Ok(resp),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("UDP DNS forward failed for {target}")))
}

async fn forward_raw_udp_dns(
    query: &[u8],
    upstream: SocketAddr,
    default_mark: &SockMark,
) -> Result<Vec<u8>> {
    forward_raw_udp_dns_timeout(query, upstream, default_mark, upstream_timeout()).await
}

async fn forward_raw_udp_dns_timeout(
    query: &[u8],
    upstream: SocketAddr,
    default_mark: &SockMark,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let domain = if upstream.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let s2 = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    s2.set_nonblocking(true)?;
    if !is_loopback_ip(upstream.ip()) {
        apply_mark(&s2, default_mark)?;
    }
    s2.bind(&default_mark.source(upstream.is_ipv6()).into())?;
    let std_udp: std::net::UdpSocket = s2.into();
    let sock = UdpSocket::from_std(std_udp)?;
    // Connect socket to upstream so kernel rejects spoofed off-path packets from other IPs/ports.
    sock.connect(upstream).await?;
    sock.send(query).await?;
    let mut resp = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut resp)).await??;
    if !is_valid_dns_reply(query, &resp[..n]) {
        bail!("DNS upstream response invalid or transaction ID mismatch");
    }
    resp.truncate(n);
    if !is_truncated(&resp) {
        return Ok(resp);
    }
    tokio::time::timeout(timeout, async {
        forward_tcp_dns(connect_dns_tcp(upstream, default_mark).await?, query).await
    })
    .await
    .context("DNS TCP retry timeout")?
}

fn is_truncated(resp: &[u8]) -> bool {
    resp[2] & 0x02 != 0
}

/// Parses QNAME, QTYPE, and end offset of the first standard DNS IN query (QR=0, OPCODE=0, QCLASS=IN).
fn rr_type_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        n => format!("TYPE{n}"),
    }
}

fn rr_name(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *pkt.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            end.get_or_insert(pos + 2);
            pos = (len & 0x3F) << 8 | *pkt.get(pos + 1)? as usize;
            continue;
        }
        if len == 0 {
            if out.is_empty() {
                out.push('.');
            }
            return Some((out, end.unwrap_or(pos + 1)));
        }
        for &b in pkt.get(pos + 1..pos + 1 + len)? {
            match b {
                b'.' | b'\\' | b' ' | b'"' | b';' | b'(' | b')' | b'@' | b'\'' => {
                    out.push('\\');
                    out.push(b as char);
                }
                0x21..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\{b:03}")),
            }
        }
        out.push('.');
        pos += 1 + len;
    }
    None
}

fn rr_rdata(pkt: &[u8], ty: u16, start: usize, end: usize) -> Option<String> {
    let rd = pkt.get(start..end)?;
    let u32_at = |i: usize| Some(u32::from_be_bytes(rd.get(i..i + 4)?.try_into().ok()?));
    Some(match ty {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(rd).ok()?).to_string(),
        28 => Ipv6Addr::from(<[u8; 16]>::try_from(rd).ok()?).to_string(),
        2 | 5 | 12 => rr_name(pkt, start)?.0,
        15 => format!(
            "{} {}",
            u16::from_be_bytes(rd.get(..2)?.try_into().ok()?),
            rr_name(pkt, start + 2)?.0
        ),
        6 => {
            let (mname, next) = rr_name(pkt, start)?;
            let (rname, next) = rr_name(pkt, next)?;
            let o = next - start;
            let nums: Option<Vec<String>> = (0..5)
                .map(|i| u32_at(o + 4 * i).map(|n| n.to_string()))
                .collect();
            format!("{mname} {rname} {}", nums?.join(" "))
        }
        16 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < rd.len() {
                let len = rd[i] as usize;
                let mut q = String::from("\"");
                for &b in rd.get(i + 1..i + 1 + len)? {
                    match b {
                        b'"' | b'\\' => {
                            q.push('\\');
                            q.push(b as char);
                        }
                        0x20..=0x7e => q.push(b as char),
                        _ => q.push_str(&format!("\\{b:03}")),
                    }
                }
                q.push('"');
                parts.push(q);
                i += 1 + len;
            }
            parts.join(" ")
        }
        _ => {
            let hex: String = rd.iter().map(|b| format!("{b:02x}")).collect();
            format!("\\# {} {hex}", rd.len())
        }
    })
}

fn question_text(pkt: &[u8]) -> Option<(String, String)> {
    let (name, at) = rr_name(pkt, 12)?;
    let qtype = pkt.get(at..at + 2)?;
    Some((name, rr_type_name(u16::from_be_bytes([qtype[0], qtype[1]]))))
}

fn answer_summary(verb: &str, reply: &[u8]) -> Option<String> {
    let (name, _) = question_text(reply)?;
    let name = name.strip_suffix('.').unwrap_or(&name);
    let rcode = RCODE_NAMES.get(usize::from(reply[3] & 0x0F))?;
    Some(match verb {
        "optimistic" => format!("{verb} {name} {rcode}"),
        _ => {
            format!("{verb} {name} {rcode} {}", reply_ttl(reply))
        }
    })
}

pub fn join_ips(ips: &[IpAddr], sep: &str) -> String {
    let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
    ips.join(sep)
}

fn lookup_answer(reply: &[u8], qtype: u16) -> Result<Vec<IpAddr>> {
    match reply.get(3).map(|b| b & 0x0F) {
        Some(RCODE_NOERROR) => Ok(extract_dns_answer_ips(reply, qtype)),
        Some(rcode) => match RCODE_NAMES.get(usize::from(rcode)) {
            Some(name) => bail!("{name}"),
            None => bail!("RCODE{rcode}"),
        },
        None => bail!("short reply"),
    }
}

fn log_answer(verb: &str, reply: &[u8]) {
    if log::log_enabled!(log::Level::Debug)
        && let Some(line) = answer_summary(verb, reply)
    {
        log::debug!("dns: {line}");
    }
    if log::log_enabled!(log::Level::Info) {
        for line in rr_log_lines(reply) {
            log::info!("dns: {verb} {line}");
        }
    }
}

fn rr_log_lines(pkt: &[u8]) -> Vec<String> {
    let Some((_, sections)) = rr_spans(pkt) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &(at, fixed, end) in sections.iter().flatten() {
        let ty = u16::from_be_bytes([pkt[fixed], pkt[fixed + 1]]);
        if ty == 41 {
            continue;
        }
        let ttl = u32::from_be_bytes([
            pkt[fixed + 4],
            pkt[fixed + 5],
            pkt[fixed + 6],
            pkt[fixed + 7],
        ]);
        let (Some((name, _)), Some(rdata)) = (rr_name(pkt, at), rr_rdata(pkt, ty, fixed + 10, end))
        else {
            continue;
        };
        let t = rr_type_name(ty);
        out.push(format!("{t} {name} {ttl} IN {t} {rdata}"));
    }
    out
}

pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    // Require standard query: QR (bit 7) == 0 and OPCODE (bits 6..3) == 0
    if (pkt[2] & 0xF8) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > pkt.len() {
            return None;
        }
        labels.push(
            std::str::from_utf8(&pkt[pos..pos + len])
                .ok()?
                .to_ascii_lowercase(),
        );
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    if qclass != QCLASS_IN {
        return None;
    }
    let qend = pos + 4;
    Some((labels.join("."), qtype, qend))
}

type RrSpan = (usize, usize, usize);

fn rr_spans(pkt: &[u8]) -> Option<(usize, [Vec<RrSpan>; 3])> {
    if pkt.len() < 12 {
        return None;
    }
    let count = |i: usize| u16::from_be_bytes([pkt[4 + 2 * i], pkt[5 + 2 * i]]);
    let mut pos = 12;
    for _ in 0..count(0) {
        pos = skip_dns_name(pkt, pos)? + 4;
    }
    if pos > pkt.len() {
        return None;
    }
    let qend = pos;
    let mut sections: [Vec<RrSpan>; 3] = Default::default();
    if pos == pkt.len() {
        return Some((qend, sections));
    }
    for (i, out) in sections.iter_mut().enumerate() {
        for _ in 0..count(i + 1) {
            let fixed = skip_dns_name(pkt, pos)?;
            let rdlen = u16::from_be_bytes([*pkt.get(fixed + 8)?, *pkt.get(fixed + 9)?]);
            let end = fixed + 10 + rdlen as usize;
            if end > pkt.len() {
                return None;
            }
            out.push((pos, fixed, end));
            pos = end;
        }
    }
    Some((qend, sections))
}

fn find_opt(pkt: &[u8], extra: &[RrSpan]) -> Option<RrSpan> {
    extra.iter().find(|r| pkt[r.1..r.1 + 2] == [0, 41]).copied()
}

fn check_resolver_dependencies(
    servers: &[NamedDnsServer],
    by_tag: &HashMap<String, usize>,
) -> Result<()> {
    for start in servers {
        let mut cur = start;
        let mut tree = vec![cur.tag.as_str()];
        while let Some((d, _)) = &cur.resolver {
            if tree.contains(&d.as_str()) {
                bail!("circular server dependency: {} -> {d}", tree.join(" -> "));
            }
            let Some(&next) = by_tag.get(d) else {
                bail!("dependency[{d}] not found for server[{}]", cur.tag);
            };
            tree.push(d);
            cur = &servers[next];
        }
    }
    Ok(())
}

fn is_simple_request(query: &[u8]) -> bool {
    let Some((_, sections)) = rr_spans(query) else {
        return false;
    };
    if query[4..6] != [0, 1] || !sections[1].is_empty() {
        return false;
    }
    match sections[2].as_slice() {
        [] => true,
        [r] => {
            query[r.1..r.1 + 2] == [0, 41]
                && query[r.1 + 2..r.1 + 4] != [0, 0]
                && query[r.1 + 4..r.1 + 8] == [0, 0, 0, 0]
                && only_ecs_options(&query[r.1 + 10..r.2])
        }
        _ => false,
    }
}

fn only_ecs_options(mut rdata: &[u8]) -> bool {
    while !rdata.is_empty() {
        if rdata.len() < 4 {
            return false;
        }
        let len = u16::from_be_bytes([rdata[2], rdata[3]]) as usize;
        if rdata[..2] != [0, 8] || rdata.len() < 4 + len {
            return false;
        }
        rdata = &rdata[4 + len..];
    }
    true
}

fn fit_response_opt(request: &[u8], reply: Vec<u8>) -> Vec<u8> {
    let Some((_, sections)) = rr_spans(&reply) else {
        return reply;
    };
    let Some(resp) = sections[2]
        .iter()
        .rev()
        .find(|r| reply[r.1..r.1 + 2] == [0, 41])
        .copied()
    else {
        return reply;
    };
    let req = rr_spans(request).and_then(|(_, s)| {
        s[2].iter()
            .rev()
            .find(|r| request[r.1..r.1 + 2] == [0, 41])
            .copied()
    });
    if let Some(q) = req
        && request[q.1 + 5] >= reply[resp.1 + 5]
    {
        return reply;
    }
    let mut out = reply[..sections[2].first().map_or(reply.len(), |r| r.0)].to_vec();
    let mut count = 0u16;
    for r in sections[2]
        .iter()
        .filter(|r| reply[r.1..r.1 + 2] != [0, 41])
    {
        out.extend_from_slice(&reply[r.0..r.2]);
        count += 1;
    }
    if req.is_some() {
        out.extend_from_slice(&[0, 0, 41, reply[resp.1 + 2], reply[resp.1 + 3], 0, 0]);
        out.extend_from_slice(&[reply[resp.1 + 6] & 0x80, 0, 0, 0]);
        count += 1;
    }
    out.extend_from_slice(&reply[sections[2].last().map_or(reply.len(), |r| r.2)..]);
    out[10..12].copy_from_slice(&count.to_be_bytes());
    out
}

pub fn truncate_for_udp(query: &[u8], reply: Vec<u8>) -> Vec<u8> {
    let limit = rr_spans(query)
        .and_then(|(_, s)| find_opt(query, &s[2]))
        .map_or(512, |r| {
            u16::from_be_bytes([query[r.1 + 2], query[r.1 + 3]]).max(512) as usize
        });
    if reply.len() <= limit {
        return reply;
    }
    let Some((qend, sections)) = rr_spans(&reply) else {
        return reply;
    };
    let opt = find_opt(&reply, &sections[2]);
    let budget = limit.saturating_sub(opt.map_or(0, |r| r.2 - r.0));
    let mut out = reply[..qend].to_vec();
    let mut fits = true;
    for (i, section) in sections.iter().enumerate() {
        let mut kept = 0u16;
        for r in section.iter().filter(|r| Some(**r) != opt) {
            if !fits || out.len() + r.2 - r.0 > budget {
                fits = false;
                break;
            }
            out.extend_from_slice(&reply[r.0..r.2]);
            kept += 1;
        }
        out[6 + 2 * i..8 + 2 * i].copy_from_slice(&kept.to_be_bytes());
    }
    if let Some(r) = opt {
        out.extend_from_slice(&reply[r.0..r.2]);
        let ar = u16::from_be_bytes([out[10], out[11]]) + 1;
        out[10..12].copy_from_slice(&ar.to_be_bytes());
    }
    if !fits {
        out[2] |= 0x02;
    }
    out
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= pkt.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let len = b as usize;
        pos = pos.checked_add(1 + len)?;
    }
}

fn rr_u32(pkt: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([pkt[at], pkt[at + 1], pkt[at + 2], pkt[at + 3]])
}

pub(crate) fn reply_ttl(pkt: &[u8]) -> u32 {
    let Some((_, sections)) = rr_spans(pkt) else {
        return 0;
    };
    if sections[0].is_empty()
        && let Some(soa) = sections[1]
            .iter()
            .find(|r| pkt[r.1..r.1 + 2] == [0, 6] && r.2 >= r.1 + 14)
    {
        return rr_u32(pkt, soa.1 + 4).min(rr_u32(pkt, soa.2 - 4));
    }
    sections
        .iter()
        .flatten()
        .filter(|r| pkt[r.1..r.1 + 2] != [0, 41])
        .map(|r| rr_u32(pkt, r.1 + 4))
        .filter(|&ttl| ttl > 0)
        .min()
        .unwrap_or(0)
}

fn rr_u16(pkt: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([pkt[at], pkt[at + 1]]))
}

pub(crate) fn drop_address_hint(pkt: &mut Vec<u8>, key: u16) {
    let Some((_, sections)) = rr_spans(pkt) else {
        return;
    };
    let mut cuts = Vec::new();
    for r in sections[0].iter().filter(|r| rr_u16(pkt, r.1) == 65) {
        let mut at = skip_dns_name(pkt, r.1 + 12).unwrap_or(r.2);
        while at + 4 <= r.2 {
            let len = 4 + rr_u16(pkt, at + 2);
            if at + len <= r.2 && rr_u16(pkt, at) == usize::from(key) {
                cuts.push((r.1 + 8, at, len));
                break;
            }
            at += len;
        }
    }
    for (rdlen_at, at, len) in cuts.into_iter().rev() {
        let rdlen = (rr_u16(pkt, rdlen_at) - len) as u16;
        pkt[rdlen_at..rdlen_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        pkt.drain(at..at + len);
        shift_name_pointers(pkt, at, len);
    }
}

fn shift_name_pointers(pkt: &mut [u8], cut_at: usize, len: usize) {
    let Some((_, sections)) = rr_spans(pkt) else {
        return;
    };
    let mut names = Vec::new();
    for r in sections.iter().flatten() {
        names.push(r.0);
        let rdata = r.1 + 10;
        match rr_u16(pkt, r.1) {
            2 | 5 | 12 | 39 => names.push(rdata),
            15 => names.push(rdata + 2),
            33 => names.push(rdata + 6),
            6 => {
                names.push(rdata);
                names.extend(skip_dns_name(pkt, rdata));
            }
            _ => {}
        }
    }
    for mut at in names {
        while let Some(&b) = pkt.get(at).filter(|&&b| b != 0 && b & 0xC0 == 0) {
            at += 1 + usize::from(b);
        }
        if at + 2 > pkt.len() || pkt[at] & 0xC0 != 0xC0 {
            continue;
        }
        let target = rr_u16(pkt, at);
        if target & 0x3FFF >= cut_at + len {
            pkt[at..at + 2].copy_from_slice(&((target - len) as u16).to_be_bytes());
        }
    }
}

pub(crate) fn set_reply_ttl(pkt: &mut [u8], ttl: u32) {
    let Some((_, sections)) = rr_spans(pkt) else {
        return;
    };
    for r in sections.iter().flatten() {
        if pkt[r.1..r.1 + 2] != [0, 41] {
            pkt[r.1 + 4..r.1 + 8].copy_from_slice(&ttl.to_be_bytes());
        }
    }
}

/// Builds a standard RFC 1035 recursion-desired DNS query packet for `host` and `qtype`.
/// For `HTTPS` (Type 65) queries, appends an RFC 6891 EDNS0 OPT record advertising a 1232-byte
/// UDP payload size so multi-RR ECH responses do not truncate at the legacy 512-byte UDP limit.
pub(crate) fn build_dns_query_packet(txid: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        bail!("invalid DNS query hostname '{host}'");
    }
    let with_edns0 = qtype == 65;
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6 + if with_edns0 { 11 } else { 0 });
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 4]); // ANCOUNT=0, NSCOUNT=0
    pkt.extend_from_slice(&(if with_edns0 { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in '{host}'");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    if with_edns0 {
        // RFC 6891 OPT pseudo-RR: root name (0), TYPE=OPT (41), CLASS=UDP payload 1232, TTL=0, RDLEN=0
        pkt.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    Ok(pkt)
}

/// Extracts deduplicated IPv4 (`QTYPE_A`) or IPv6 (`QTYPE_AAAA`) addresses from the Answer
/// section of a DNS wire response.
pub(crate) fn extract_dns_answer_ips(pkt: &[u8], expected_qtype: u16) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 || (pkt[3] & 0x0F) != RCODE_NOERROR {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return ips;
        };
        if next + 4 > pkt.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN && rtype == expected_qtype {
            if rtype == QTYPE_A && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&pkt[pos..pos + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octs));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }
    ips
}

/// Parses RFC 9460 `HTTPS` (Type 65) answer records from a wire DNS response and extracts
/// raw wire `ECHConfigList` values from `SvcParamKey = 5` (`ech`), ordered by `SvcPriority`.
pub fn extract_https_rr_ech_configs(pkt: &[u8]) -> Vec<Vec<u8>> {
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 {
        return Vec::new();
    }
    let rcode = pkt[3] & 0x0F;
    if rcode != RCODE_NOERROR {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut found: Vec<(u16, Vec<u8>)> = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN && rtype == 65 && rdlen >= 3 {
            let rdata = &pkt[pos..pos + rdlen];
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            // RFC 9460 §2.4.2: priority == 0 is AliasMode and carries no SvcParams
            if priority > 0 {
                let mut rp = 2usize;
                // Skip uncompressed TargetName inside SVCB/HTTPS RDATA
                let mut valid_target = false;
                while rp < rdata.len() {
                    let label_len = rdata[rp] as usize;
                    rp += 1;
                    if label_len == 0 {
                        valid_target = true;
                        break;
                    }
                    if label_len >= 64 || rp + label_len > rdata.len() {
                        break;
                    }
                    rp += label_len;
                }
                if valid_target {
                    while rp + 4 <= rdata.len() {
                        let key = u16::from_be_bytes([rdata[rp], rdata[rp + 1]]);
                        let vlen = u16::from_be_bytes([rdata[rp + 2], rdata[rp + 3]]) as usize;
                        rp += 4;
                        if rp + vlen > rdata.len() {
                            break;
                        }
                        if key == 5 && vlen >= 4 {
                            // SvcParamKey 5 = ech (raw wire ECHConfigList)
                            found.push((priority, rdata[rp..rp + vlen].to_vec()));
                        }
                        rp += vlen;
                    }
                }
            }
        }
        pos += rdlen;
    }
    found.sort_by_key(|(prio, _)| *prio);
    found.into_iter().map(|(_, ech)| ech).collect()
}

/// Fetches a domain's RFC 9460 `HTTPS` (Type 65) `ech` SvcParam for standalone CLI probes
/// (`probe-tls --ech auto`), trying DoH upstreams (`dns.quad9.net`, `cloudflare-dns.com`,
/// `dns.google`) and falling back to `/etc/resolv.conf` UDP/53 if DoH endpoints are filtered.
pub async fn fetch_https_ech_via_cloudflare_doh(domain: &str) -> Result<Option<Vec<u8>>> {
    let txid = next_dns_txid();
    let query = build_dns_query_packet(txid, domain, 65)?;
    let doh_timeout = Duration::from_secs(3);
    let tls_cfg = build_tls_client_config(&["http/1.1".to_string()], false)?;
    let mut last_err: Option<anyhow::Error> = None;

    for (addr, host, path) in [
        ("9.9.9.9:443", "dns.quad9.net", "/dns-query"),
        ("1.1.1.1:443", "cloudflare-dns.com", "/dns-query"),
        ("8.8.8.8:443", "dns.google", "/dns-query"),
    ] {
        let attempt = async {
            let tcp = tokio::time::timeout(doh_timeout, tokio::net::TcpStream::connect(addr))
                .await
                .with_context(|| format!("DoH ECH connect timeout ({host})"))??;
            let connector = TlsConnector::from(Arc::clone(&tls_cfg));
            let sni = ServerName::try_from(host.to_string())
                .map_err(|_| anyhow::anyhow!("invalid DoH SNI '{host}'"))?;
            let tls = tokio::time::timeout(doh_timeout, connector.connect(sni, tcp))
                .await
                .with_context(|| format!("DoH ECH TLS timeout ({host})"))??;
            forward_doh_http1(tls, host, path, &query).await
        }
        .await;
        match attempt {
            Ok(reply) => {
                if (reply[2] & 0x02) != 0 {
                    last_err = Some(anyhow::anyhow!(
                        "DoH upstream ({host}) returned truncated (TC=1) DNS HTTPS response"
                    ));
                    continue;
                }
                let rcode = reply[3] & 0x0F;
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    return Ok(extract_https_rr_ech_configs(&reply)
                        .into_iter()
                        .find(|wire| ibbur_crypto::ech::select_ech_config(wire).is_ok()));
                }
                last_err = Some(anyhow::anyhow!(
                    "DoH upstream ({host}) returned DNS RCODE {rcode}"
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }

    // Fallback to local `/etc/resolv.conf` UDP/53 nameservers (works behind strict ISP DoH blocks)
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let target = SocketAddr::new(ip, 53);
                    if let Ok(reply) = forward_raw_udp_dns_timeout(
                        &query,
                        target,
                        &SockMark::default(),
                        doh_timeout,
                    )
                    .await
                    {
                        if (reply[2] & 0x02) != 0 {
                            last_err = Some(anyhow::anyhow!(
                                "UDP DNS ({target}) returned truncated (TC=1) HTTPS response"
                            ));
                            continue;
                        }
                        let rcode = reply[3] & 0x0F;
                        if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                            return Ok(extract_https_rr_ech_configs(&reply)
                                .into_iter()
                                .find(|wire| ibbur_crypto::ech::select_ech_config(wire).is_ok()));
                        }
                    }
                }
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("failed to fetch HTTPS ECH record for '{domain}'")))
}

fn build_empty_rcode_response(query: &[u8], qend: usize, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&query[..qend]);
    out[2] = 0x85;
    out[3] = 0x80 | (rcode & 0x0F);
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    out
}

fn build_address_response(query: &[u8], qend: usize, qtype: u16, addrs: &[u8]) -> Vec<u8> {
    let size = if qtype == QTYPE_A { 4 } else { 16 };
    let mut out = Vec::with_capacity(qend + 4 * addrs.len());
    out.extend_from_slice(&query[..qend]);
    out[2] = 0x85;
    out[3] = 0x80;
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&(addrs.len().div_ceil(size) as u16).to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());

    for rdata in addrs.chunks(size) {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&DNS_DEFAULT_TTL_SECS.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::RuleSetData;
    use ibbur_proto::config::{
        DnsRuleConfig, DnsServerConfig, FakeIpConfig, QueryTypeOrVec, StringOrVec,
    };
    use ibbur_proto::{BoxFuture, Outbound, OutboundRef, PacketStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn udp_and_tcp_on_one_port() -> (UdpSocket, tokio::net::TcpListener) {
        loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if let Ok(tcp) = tokio::net::TcpListener::bind(udp.local_addr().unwrap()).await {
                return (udp, tcp);
            }
        }
    }

    fn make_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![
            (txid >> 8) as u8,
            txid as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0x00);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&QCLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn synthesizes_fakeip_dns_answer_and_rejects_non_query() {
        let q = make_query(0x1234, "example.com", QTYPE_A);

        let (name, qtype, qend) = parse_dns_question(&q).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(qtype, QTYPE_A);
        assert_eq!(qend, q.len());

        // QR=1 response must not be treated as query
        let mut qr1 = q.clone();
        qr1[2] |= 0x80;
        assert!(parse_dns_question(&qr1).is_none());

        // Non-IN QCLASS must be rejected
        let mut ch = q.clone();
        let n = ch.len();
        ch[n - 1] = 3; // CHAOS
        assert!(parse_dns_question(&ch).is_none());

        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/18".to_string(),
        })
        .unwrap();
        let ip = pool.allocate_v4(&name);
        let resp = build_address_response(&q, qend, QTYPE_A, &ip.octets());
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(&resp[resp.len() - 4..], &ip.octets());
    }

    fn opt_rr(udp: u16, ttl: u32, options: &[u8]) -> Vec<u8> {
        let mut r = vec![0, 0, 41];
        r.extend_from_slice(&udp.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&(options.len() as u16).to_be_bytes());
        r.extend_from_slice(options);
        r
    }

    fn with_extra(mut pkt: Vec<u8>, extra: &[Vec<u8>]) -> Vec<u8> {
        for rr in extra {
            pkt.extend_from_slice(rr);
        }
        let ar = u16::from_be_bytes([pkt[10], pkt[11]]) + extra.len() as u16;
        pkt[10..12].copy_from_slice(&ar.to_be_bytes());
        pkt
    }

    #[test]
    fn only_simple_requests_are_cacheable_like_sing_box() {
        let q = || make_query(1, "a.test", QTYPE_A);
        let ecs = [0, 8, 0, 7, 0, 1, 24, 0, 10, 0, 0];
        assert!(is_simple_request(&q()));
        assert!(is_simple_request(&with_extra(q(), &[opt_rr(1232, 0, &[])])));
        assert!(is_simple_request(&with_extra(q(), &[opt_rr(512, 0, &ecs)])));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0x8000, &[])]
        )));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0x0001_0000, &[])]
        )));
        assert!(!is_simple_request(&with_extra(q(), &[opt_rr(0, 0, &[])])));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0, &[0, 10, 0, 1, 7])]
        )));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0, &[0, 8, 0, 9])]
        )));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0, &[0, 8, 0])]
        )));
        assert!(!is_simple_request(&with_extra(
            q(),
            &[opt_rr(1232, 0, &[]), opt_rr(1232, 0, &[])]
        )));
        let txt = vec![0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(!is_simple_request(&with_extra(
            q(),
            std::slice::from_ref(&txt)
        )));
        let mut ns = q();
        ns.extend_from_slice(&txt);
        ns[9] = 1;
        assert!(!is_simple_request(&ns));
        let mut two = q();
        let question = two[12..].to_vec();
        two.extend_from_slice(&question);
        two[5] = 2;
        assert!(!is_simple_request(&two));
    }

    #[test]
    fn response_opt_follows_the_request_like_sing_box() {
        let q = make_query(1, "a.test", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let base = build_address_response(&q, qend, QTYPE_A, &[1, 2, 3, 4]);
        let reply = with_extra(base.clone(), &[opt_rr(4096, 0x8000, &[0, 10, 0, 1, 7])]);
        assert_eq!(fit_response_opt(&q, reply.clone()), base);
        let q0 = with_extra(q.clone(), &[opt_rr(1232, 0, &[])]);
        assert_eq!(fit_response_opt(&q0, reply.clone()), reply);
        let v1 = with_extra(
            base.clone(),
            &[opt_rr(4096, 0x0001_c000, &[0, 10, 0, 1, 7])],
        );
        assert_eq!(
            fit_response_opt(&q0, v1),
            with_extra(base.clone(), &[opt_rr(4096, 0x8000, &[])])
        );
        let v1_no_do = with_extra(base.clone(), &[opt_rr(1400, 0x0001_0000, &[])]);
        assert_eq!(
            fit_response_opt(&q0, v1_no_do),
            with_extra(base.clone(), &[opt_rr(1400, 0, &[])])
        );
        let q1 = with_extra(q.clone(), &[opt_rr(1232, 0x0001_0000, &[])]);
        let v1 = with_extra(base.clone(), &[opt_rr(4096, 0x0001_8000, &[])]);
        assert_eq!(fit_response_opt(&q1, v1.clone()), v1);
        assert_eq!(fit_response_opt(&q, base.clone()), base);
    }

    fn dns_servers(servers: serde_json::Value) -> Result<DnsServer> {
        let cfg: DnsConfig =
            serde_json::from_value(serde_json::json!({ "servers": servers })).unwrap();
        DnsServer::from_config(&cfg, None, None)
    }

    #[test]
    fn domain_dns_servers_need_a_domain_resolver_like_sing_box() {
        let err = |v: serde_json::Value| dns_servers(v).err().map(|e| e.to_string());
        let b = serde_json::json!({"type": "udp", "tag": "b", "server": "1.1.1.1"});
        assert_eq!(
            err(serde_json::json!([b, {"type": "https", "tag": "g", "server": "dns.google"}])),
            Some(
                "initialize DNS server[1]: missing domain resolver for domain server address"
                    .into()
            )
        );
        assert_eq!(
            err(
                serde_json::json!([{"type": "udp", "tag": "g", "server": "dns.google", "domain_resolver": ""}])
            ),
            Some(
                "initialize DNS server[0]: missing domain resolver for domain server address"
                    .into()
            )
        );
        for ok in [
            serde_json::json!([b, {"type": "https", "tag": "g", "server": "dns.google", "domain_resolver": "b"}]),
            serde_json::json!([b, {"type": "tls", "tag": "g", "server": "dns.google", "domain_resolver": {"server": "b", "strategy": "ipv4_only"}}]),
            serde_json::json!([{"type": "https", "tag": "g", "server": "8.8.8.8"}]),
            serde_json::json!([{"type": "https", "tag": "g", "server": "dns.google", "detour": "d"}]),
            serde_json::json!([{"type": "local", "tag": "g"}]),
            serde_json::json!([{"tag": "g", "address": "https://dns.google/dns-query"}]),
        ] {
            assert_eq!(err(ok.clone()), None, "{ok}");
        }
        assert_eq!(
            err(
                serde_json::json!([{"type": "https", "tag": "g", "server": "8.8.8.8", "domain_resolver": "nope"}])
            ),
            Some("dependency[nope] not found for server[g]".into())
        );
        assert_eq!(
            err(
                serde_json::json!([{"type": "https", "tag": "g", "server": "dns.google", "domain_resolver": "g"}])
            ),
            Some("circular server dependency: g -> g".into())
        );
        assert_eq!(
            err(serde_json::json!([
                b,
                {"type": "udp", "tag": "a", "server": "x.test", "domain_resolver": "c"},
                {"type": "udp", "tag": "c", "server": "y.test", "domain_resolver": "a"}
            ])),
            Some("circular server dependency: a -> c -> a".into())
        );
        assert_eq!(
            err(serde_json::json!([
                {"type": "udp", "tag": "a", "server": "x.test", "domain_resolver": "c"},
                {"type": "udp", "tag": "c", "server": "1.1.1.1", "domain_resolver": "nope"}
            ])),
            Some("dependency[nope] not found for server[c]".into())
        );
    }

    #[tokio::test]
    async fn domain_dns_server_is_reached_at_the_address_its_resolver_returns() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let asked_bg = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = resolver.recv_from(&mut buf).await {
                let pkt = &buf[..n];
                let (name, qtype, qend) = parse_dns_question(pkt).unwrap();
                asked_bg.lock().unwrap().push((name, qtype));
                let reply = if qtype == QTYPE_A {
                    build_address_response(pkt, qend, qtype, &[127, 0, 0, 1])
                } else {
                    build_empty_rcode_response(pkt, qend, RCODE_NOERROR)
                };
                let _ = resolver.send_to(&reply, peer).await;
            }
        });
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                let pkt = &buf[..n];
                let (_, qtype, qend) = parse_dns_question(pkt).unwrap();
                let _ = upstream
                    .send_to(
                        &build_address_response(pkt, qend, qtype, &[5, 6, 7, 8]),
                        peer,
                    )
                    .await;
            }
        });
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {"type": "udp", "tag": "boot", "server": "127.0.0.1", "server_port": resolver_addr.port()},
                {"type": "udp", "tag": "up", "server": "upstream.invalid", "server_port": up_port, "domain_resolver": {"server": "boot", "strategy": "ipv4_only"}}
            ],
            "final": "up"
        }))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, None, None).unwrap();
        let r = srv
            .handle_query(&make_query(9, "site.test", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!(&r[r.len() - 4..], &[5, 6, 7, 8]);
        assert_eq!(
            srv.resolve_host("other.test", Some("up"), Some("ipv4_only"))
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]
        );
        let asked = asked.lock().unwrap().clone();
        assert!(!asked.is_empty());
        assert!(
            asked
                .iter()
                .all(|q| *q == ("upstream.invalid".to_string(), QTYPE_A))
        );
    }

    #[tokio::test]
    async fn dns_strategy_answers_the_excluded_family_with_nodata() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                let (_, qtype, qend) = parse_dns_question(pkt).unwrap();
                let rdata: &[u8] = if qtype == QTYPE_A { &[7; 4] } else { &[7; 16] };
                let _ = udp_srv
                    .send_to(&build_address_response(pkt, qend, qtype, rdata), peer)
                    .await;
            }
        });
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let server = |strategy: &str| {
            let cfg = DnsConfig {
                servers: vec![
                    DnsServerConfig {
                        tag: "up".to_string(),
                        address: Some(format!("udp://{udp_addr}")),
                        ..Default::default()
                    },
                    DnsServerConfig {
                        tag: "fake".to_string(),
                        address: Some("fakeip".to_string()),
                        ..Default::default()
                    },
                ],
                rules: vec![DnsRuleConfig {
                    domain_suffix: StringOrVec(vec!["fake.test".to_string()]),
                    server: Some("fake".to_string()),
                    ..Default::default()
                }],
                final_server: Some("up".to_string()),
                strategy: Some(strategy.to_string()),
                ..Default::default()
            };
            DnsServer::from_config(&cfg, Some(Arc::clone(&pool)), None).unwrap()
        };
        let mut q = make_query(0x4242, "v6.test", QTYPE_AAAA);
        q[2] = 0;
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let mut want = q[..qend].to_vec();
        want[2] = 0x85;
        want[3] = 0x80;
        let v4only = server("ipv4_only");
        assert_eq!(v4only.handle_query(&q, None).await.unwrap(), want);
        let edns = with_extra(q.clone(), &[opt_rr(1232, 0, &[])]);
        assert_eq!(v4only.handle_query(&edns, None).await.unwrap(), want);
        let fake6 = make_query(5, "a.fake.test", QTYPE_AAAA);
        let r = v4only.handle_query(&fake6, None).await.unwrap();
        assert_eq!((r[3], &r[6..8]), (0x80, &[0u8, 0][..]));
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        let r = v4only
            .handle_query(&make_query(6, "v4.test", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!(&r[r.len() - 4..], &[7; 4]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        let v6only = server("ipv6_only");
        let r = v6only
            .handle_query(&make_query(7, "x.test", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!((r[3], &r[6..8]), (0x80, &[0u8, 0][..]));
        let r = v6only
            .handle_query(&make_query(8, "x.test", QTYPE_AAAA), None)
            .await
            .unwrap();
        assert_eq!(&r[r.len() - 16..], &[7; 16]);
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        let r = server("prefer_ipv4").handle_query(&q, None).await.unwrap();
        assert_eq!(&r[r.len() - 16..], &[7; 16]);
        assert_eq!(hits.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn dnssec_queries_bypass_the_cache_and_unrequested_opt_is_dropped() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                let (_, qtype, qend) = parse_dns_question(pkt).unwrap();
                let mut reply = build_address_response(pkt, qend, qtype, &[9, 9, 9, 9]);
                reply[10..12].fill(0);
                let ttl_pos = reply.len() - 10;
                reply[ttl_pos..ttl_pos + 4].copy_from_slice(&300u32.to_be_bytes());
                let reply = with_extra(reply, &[opt_rr(1232, 0x8000, &[])]);
                let _ = udp_srv.send_to(&reply, peer).await;
            }
        });
        let dns_cfg = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "up".to_string(),
                address: Some(format!("udp://{udp_addr}")),
                ..Default::default()
            }],
            final_server: Some("up".to_string()),
            ..Default::default()
        };
        let srv = DnsServer::from_config(&dns_cfg, None, None).unwrap();
        let do_query = with_extra(
            make_query(1, "s.test", QTYPE_A),
            &[opt_rr(1232, 0x8000, &[])],
        );
        for _ in 0..2 {
            let r = srv.handle_query(&do_query, None).await.unwrap();
            assert_eq!(u16::from_be_bytes([r[10], r[11]]), 1);
        }
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        let plain = make_query(2, "p.test", QTYPE_A);
        let r = srv.handle_query(&plain, None).await.unwrap();
        assert_eq!(u16::from_be_bytes([r[10], r[11]]), 0);
        assert_eq!(&r[r.len() - 4..], &[9, 9, 9, 9]);
        srv.handle_query(&plain, None).await.unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 3);
        let ecs_cfg = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "up".to_string(),
                address: Some(format!("udp://{udp_addr}")),
                client_subnet: Some("198.51.100.0/24".to_string()),
                ..Default::default()
            }],
            final_server: Some("up".to_string()),
            ..Default::default()
        };
        let ecs_srv = DnsServer::from_config(&ecs_cfg, None, None).unwrap();
        let r = ecs_srv
            .handle_query(&make_query(3, "e.test", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([r[10], r[11]]), 1);
    }

    #[tokio::test]
    async fn dns_rules_separate_local_from_fakeip_and_caches_with_txid_rewrite() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        let bg = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                if let Some((_, qtype, qend)) = parse_dns_question(pkt) {
                    let mut reply = build_address_response(pkt, qend, qtype, &[93, 184, 216, 34]);
                    // Set TTL = 120s
                    let ttl_pos = reply.len() - 10;
                    reply[ttl_pos..ttl_pos + 4].copy_from_slice(&120u32.to_be_bytes());
                    let _ = udp_srv.send_to(&reply, peer).await;
                }
            }
        });

        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let dns_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "local".to_string(),
                    address: Some(format!("udp://{udp_addr}")),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "fakeip".to_string(),
                    address: Some("fakeip".to_string()),
                    ..Default::default()
                },
            ],
            rules: vec![
                DnsRuleConfig {
                    domain_suffix: StringOrVec(vec![".ru".to_string()]),
                    server: Some("local".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    domain: StringOrVec(vec!["ads.blocked".to_string()]),
                    action: Some("reject".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    query_type: QueryTypeOrVec(vec!["A".to_string(), "AAAA".to_string()]),
                    server: Some("fakeip".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("local".to_string()),
            ..Default::default()
        };

        let srv = DnsServer::from_config(&dns_cfg, Some(Arc::clone(&pool)), None).unwrap();

        // 1. `.ru` query routes to local UDP server, NOT FakeIP!
        let q1 = make_query(0x1111, "ya.ru", QTYPE_A);
        let r1 = srv.handle_query(&q1, None).await.unwrap();
        assert_eq!(&r1[0..2], &[0x11, 0x11]);
        assert_eq!(&r1[r1.len() - 4..], &[93, 184, 216, 34]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 2. Second query for `Ya.Ru` (mixed DNS 0x20 case) with different TXID hits cache
        // and preserves the query's Question section byte-for-byte
        let q2 = make_query(0x2222, "Ya.Ru", QTYPE_A);
        let (_, _, q2_end) = parse_dns_question(&q2).unwrap();
        let r2 = srv.handle_query(&q2, None).await.unwrap();
        assert_eq!(&r2[0..2], &[0x22, 0x22]);
        assert_eq!(&r2[12..q2_end], &q2[12..q2_end]);
        assert_eq!(&r2[r2.len() - 4..], &[93, 184, 216, 34]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 3. `ads.blocked` rejected with REFUSED (RCODE=5)
        let q3 = make_query(0x3333, "ads.blocked", QTYPE_A);
        let r3 = srv.handle_query(&q3, None).await.unwrap();
        assert_eq!(r3[3] & 0x0F, RCODE_REFUSED);

        // 4. `google.com` A query routes to FakeIP (198.18.x.x)
        let q4 = make_query(0x4444, "google.com", QTYPE_A);
        let r4 = srv.handle_query(&q4, None).await.unwrap();
        assert_eq!(r4[r4.len() - 4], 198);
        assert!(r4[r4.len() - 3] == 18 || r4[r4.len() - 3] == 19);

        bg.abort();
    }

    #[test]
    fn rejects_unknown_dns_server_type_and_unknown_query_type() {
        let bad_srv = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "q".to_string(),
                server_type: Some("bogus-proto".to_string()),
                server: Some("1.1.1.1".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_srv, None, None).is_err());

        // DoQ (`quic://` / type `quic`) and DoH3 (`h3://` / type `h3`) are accepted with valid endpoints
        let quic_and_h3 = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "doq".to_string(),
                    server_type: Some("quic".to_string()),
                    server: Some("94.140.14.14".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "doh3".to_string(),
                    address: Some("h3://1.1.1.1/dns-query".to_string()),
                    ..Default::default()
                },
            ],
            cache_capacity: Some(128),
            client_subnet: Some("1.2.3.4/24".to_string()),
            ..Default::default()
        };
        assert!(DnsServer::from_config(&quic_and_h3, None, None).is_ok());

        let bad_rule = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "u".to_string(),
                address: Some("udp://1.1.1.1:53".to_string()),
                ..Default::default()
            }],
            rules: vec![DnsRuleConfig {
                query_type: QueryTypeOrVec(vec!["BOGUS_TYPE".to_string()]),
                server: Some("u".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_rule, None, None).is_err());

        // Reject CRLF injection in DoH path
        let bad_doh = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "d".to_string(),
                server_type: Some("https".to_string()),
                server: Some("1.1.1.1".to_string()),
                path: ibbur_proto::config::StringOrVec(vec![
                    "/dns-query\r\nX-Injected: 1".to_string(),
                ]),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_doh, None, None).is_err());

        // Reject explicit fakeip server when FakeIP pool is not initialized (fail fast instead of NODATA)
        let typed_fakeip = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "fip".to_string(),
                server_type: Some("fakeip".to_string()),
                inet4_range: Some("198.18.0.0/16".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&typed_fakeip, None, None).is_err());

        // sing-box 1.12 typed fakeip server without legacy dns.fakeip auto-derives valid FakeIpConfig
        let eff = typed_fakeip.effective_fakeip_config().unwrap();
        assert!(eff.enabled);
        assert_eq!(eff.inet4_range, "198.18.0.0/16");
        assert_eq!(eff.inet6_range, "fc00::/18");
        let pool = Arc::new(FakeIpPool::from_config(&eff).unwrap());
        assert!(DnsServer::from_config(&typed_fakeip, Some(pool), None).is_ok());
    }

    #[tokio::test]
    async fn doh_http1_handles_chunked_keepalive_and_rejects_overflow() {
        assert!(try_decode_http_chunked(b"FFFFFFFF\r\n").is_err());
        assert!(try_decode_http_chunked(b"4\r\nABCDXX0\r\n\r\n").is_err());
        assert_eq!(
            try_decode_http_chunked(b"4\r\nABCD\r\n3\r\nEFG\r\n0\r\n\r\n").unwrap(),
            Some(b"ABCDEFG".to_vec())
        );

        // Keep-alive chunked DoH response must return immediately on `0\r\n\r\n` without waiting for EOF!
        let (mut srv, cli) = tokio::io::duplex(4096);
        let q = make_query(0x7788, "example.com", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let expected_reply = build_address_response(&q, qend, QTYPE_A, &[1, 2, 3, 4]);
        let expected_clone = expected_reply.clone();

        let srv_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            let _ = srv.read(&mut req_buf).await.unwrap();
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
            srv.write_all(head.as_bytes()).await.unwrap();
            let chunk_hdr = format!("{:x}\r\n", expected_clone.len());
            srv.write_all(chunk_hdr.as_bytes()).await.unwrap();
            srv.write_all(&expected_clone).await.unwrap();
            srv.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            srv.flush().await.unwrap();
            // Intentionally keep `srv` open to simulate keep-alive server
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let got = forward_doh_http1(cli, "1.1.1.1", "/dns-query", &q)
            .await
            .unwrap();
        assert_eq!(got, expected_reply);
        srv_task.abort();
    }

    #[tokio::test]
    async fn detour_udp_dns_drops_spoofed_sender_and_falls_back_to_tcp() {
        struct MockUdpPkt {
            replies: Mutex<Vec<(Vec<u8>, TargetAddr)>>,
        }
        impl PacketStream for MockUdpPkt {
            fn send_to<'a>(
                &'a self,
                data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                let n = data.len();
                Box::pin(async move { Ok(n) })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (pkt, from) = self.replies.lock().unwrap().remove(0);
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok((n, from))
                })
            }
        }
        struct MockDetourOb {
            udp: bool,
            replies: Vec<(Vec<u8>, TargetAddr)>,
        }
        impl Outbound for MockDetourOb {
            fn tag(&self) -> &str {
                "det"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn supports_udp(&self) -> bool {
                self.udp
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                let expected_ip = [4, 3, 2, 1];
                Box::pin(async move {
                    let (mut srv, cli) = tokio::io::duplex(2048);
                    tokio::spawn(async move {
                        let mut lb = [0u8; 2];
                        srv.read_exact(&mut lb).await.unwrap();
                        let len = u16::from_be_bytes(lb) as usize;
                        let mut q = vec![0u8; len];
                        srv.read_exact(&mut q).await.unwrap();
                        let (_, qtype, qend) = parse_dns_question(&q).unwrap();
                        let rep = build_address_response(&q, qend, qtype, &expected_ip);
                        srv.write_all(&(rep.len() as u16).to_be_bytes())
                            .await
                            .unwrap();
                        srv.write_all(&rep).await.unwrap();
                        srv.flush().await.unwrap();
                    });
                    Ok(Box::new(cli) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                let replies = self.replies.clone();
                Box::pin(async move {
                    Ok(Box::new(MockUdpPkt {
                        replies: Mutex::new(replies),
                    }) as Box<dyn PacketStream>)
                })
            }
        }
        struct SingleLookup(OutboundRef);
        impl OutboundLookup for SingleLookup {
            fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
                (tag == "det").then(|| Arc::clone(&self.0))
            }
        }

        let q = make_query(0x99AA, "safe.test", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let spoofed = build_address_response(&q, qend, QTYPE_A, &[6, 6, 6, 6]);
        let real = build_address_response(&q, qend, QTYPE_A, &[8, 8, 4, 4]);
        let target = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());

        let ob = Arc::new(MockDetourOb {
            udp: true,
            replies: vec![
                (spoofed, TargetAddr::Ip("1.2.3.4:53".parse().unwrap())),
                (real.clone(), target.clone()),
            ],
        });
        let lookup = SingleLookup(ob);
        let got = forward_udp_dns(
            &q,
            &target,
            Some("det"),
            Some(&lookup),
            &SockMark::default(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(got, real);

        // When detour does not support UDP, falls back to TCP DNS
        let tcp_only = SingleLookup(Arc::new(MockDetourOb {
            udp: false,
            replies: vec![],
        }));
        let got_tcp = forward_udp_dns(
            &q,
            &target,
            Some("det"),
            Some(&tcp_only),
            &SockMark::default(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(&got_tcp[got_tcp.len() - 4..], &[4, 3, 2, 1]);

        let mut cut = real.clone();
        cut[2] |= 0x02;
        let truncating = SingleLookup(Arc::new(MockDetourOb {
            udp: true,
            replies: vec![(cut, target.clone())],
        }));
        let got_retry = forward_udp_dns(
            &q,
            &target,
            Some("det"),
            Some(&truncating),
            &SockMark::default(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(&got_retry[got_retry.len() - 4..], &[4, 3, 2, 1]);
    }

    #[tokio::test]
    async fn truncated_udp_answers_are_retried_over_tcp() {
        let q = make_query(0x4242, "big.test", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let mut cut = build_address_response(&q, qend, QTYPE_A, &[1, 1, 1, 1]);
        cut[2] |= 0x02;
        let full = build_address_response(&q, qend, QTYPE_A, &[2, 2, 2, 2]);
        let (udp, tcp) = udp_and_tcp_on_one_port().await;
        drop(tcp);
        let sa = udp.local_addr().unwrap();
        let cut_c = cut.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (_, peer) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&cut_c, peer).await.unwrap();
            }
        });
        let short = Duration::from_secs(2);
        let err = forward_raw_udp_dns_timeout(&q, sa, &SockMark::default(), short).await;
        assert!(err.is_err());
        let tcp = tokio::net::TcpListener::bind(sa).await.unwrap();
        let full_c = full.clone();
        tokio::spawn(async move {
            let (mut c, _) = tcp.accept().await.unwrap();
            let mut lb = [0u8; 2];
            c.read_exact(&mut lb).await.unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
            c.read_exact(&mut q).await.unwrap();
            c.write_all(&(full_c.len() as u16).to_be_bytes())
                .await
                .unwrap();
            c.write_all(&full_c).await.unwrap();
        });
        let got = forward_raw_udp_dns_timeout(&q, sa, &SockMark::default(), short)
            .await
            .unwrap();
        assert_eq!(got, full);
    }

    #[tokio::test]
    async fn domain_resolver_prefers_ipv4_survives_blackholed_aaaa_and_honors_server_tag() {
        // Server 1 ("fast-v4"): answers A immediately with 203.0.113.10, silently blackholes AAAA
        let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = udp1.local_addr().unwrap();
        let bg1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = udp1.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply =
                        build_address_response(&buf[..n], qend, QTYPE_A, &[203, 0, 113, 10]);
                    let _ = udp1.send_to(&reply, peer).await;
                }
                // Intentionally drop AAAA packets to simulate Keenetic blackholed IPv6 DNS!
            }
        });

        // Server 2 ("alt"): answers A with 198.51.100.77
        let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = udp2.local_addr().unwrap();
        let bg2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = udp2.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply =
                        build_address_response(&buf[..n], qend, QTYPE_A, &[198, 51, 100, 77]);
                    let _ = udp2.send_to(&reply, peer).await;
                }
            }
        });

        let dns_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "fast-v4".to_string(),
                    address: Some(format!("udp://{addr1}")),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "alt".to_string(),
                    address: Some(format!("udp://{addr2}")),
                    ..Default::default()
                },
            ],
            final_server: Some("fast-v4".to_string()),
            strategy: Some("prefer_ipv4".to_string()),
            ..Default::default()
        };
        let srv = DnsServer::from_config(&dns_cfg, None, None).unwrap();

        // 1. Default `prefer_ipv4` must return IPv4 promptly (~150ms grace) even when AAAA is blackholed
        let t0 = Instant::now();
        let ips = srv.resolve_host("speed.test", None, None).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "prefer_ipv4 stalled waiting for blackholed AAAA: {:?}",
            t0.elapsed()
        );

        // 2. Explicit `server_tag = Some("alt")` with `ipv4_only` routes to server 2 immediately
        let ips_alt = srv
            .resolve_host("speed.test", Some("alt"), Some("ipv4_only"))
            .await
            .unwrap();
        assert_eq!(ips_alt, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        // 3. `prefer_ipv6` with blackholed AAAA must STILL return IPv4 promptly via symmetric grace
        let t1 = Instant::now();
        let ips_v6pref = srv
            .resolve_host("speed2.test", Some("fast-v4"), Some("prefer_ipv6"))
            .await
            .unwrap();
        assert_eq!(ips_v6pref, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
        assert!(
            t1.elapsed() < Duration::from_secs(1),
            "prefer_ipv6 stalled waiting for blackholed AAAA: {:?}",
            t1.elapsed()
        );

        // 4. Unknown explicit server_tag fails closed (no silent leak to default)
        assert!(
            srv.resolve_host("speed.test", Some("missing"), None)
                .await
                .is_err()
        );

        // 5. Detoured `dns.final` is skipped on implicit bootstrap resolution (no recursion)
        let detoured_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "remote".to_string(),
                    address: Some("udp://1.1.1.1:53".to_string()),
                    detour: Some("proxy".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "bootstrap".to_string(),
                    address: Some(format!("udp://{addr2}")),
                    ..Default::default()
                },
            ],
            final_server: Some("remote".to_string()),
            strategy: Some("ipv4_only".to_string()),
            ..Default::default()
        };
        let srv_det = DnsServer::from_config(&detoured_cfg, None, None).unwrap();
        let boot_ips = srv_det
            .resolve_host("proxy.example", None, None)
            .await
            .unwrap();
        assert_eq!(boot_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        bg1.abort();
        bg2.abort();
    }

    #[tokio::test]
    async fn non_cyclic_detoured_dns_chain_succeeds_and_mutual_cycle_fails_closed() {
        use ibbur_proto::{Outbound, OutboundRef, PacketStream};
        use std::sync::OnceLock;

        // Upstream UDP responder for `dns-local` (returns 198.51.100.42)
        let local_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_udp.local_addr().unwrap();
        let bg_local = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = local_udp.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply =
                        build_address_response(&buf[..n], qend, QTYPE_A, &[198, 51, 100, 42]);
                    let _ = local_udp.send_to(&reply, peer).await;
                }
            }
        });

        struct DirectMockPacket(UdpSocket);
        impl PacketStream for DirectMockPacket {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async move {
                    let TargetAddr::Ip(sa) = target else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "expected ip",
                        ));
                    };
                    self.0.send_to(buf, sa).await
                })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (n, sa) = self.0.recv_from(buf).await?;
                    Ok((n, TargetAddr::Ip(sa)))
                })
            }
        }

        struct DirectOb;
        impl Outbound for DirectOb {
            fn tag(&self) -> &str {
                "direct"
            }
            fn kind(&self) -> &'static str {
                "Direct"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move { bail!("tcp unused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move {
                    let s = UdpSocket::bind("127.0.0.1:0").await?;
                    Ok(Box::new(DirectMockPacket(s)) as Box<dyn PacketStream>)
                })
            }
        }

        struct FixedReplyPkt([u8; 4], Mutex<Option<(Vec<u8>, TargetAddr)>>);
        impl PacketStream for FixedReplyPkt {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async move {
                    if let Some((_, qtype, qend)) = parse_dns_question(buf) {
                        let rep = build_address_response(buf, qend, qtype, &self.0);
                        *self.1.lock().unwrap() = Some((rep, target.clone()));
                    }
                    Ok(buf.len())
                })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (rep, from) = self.1.lock().unwrap().take().unwrap();
                    buf[..rep.len()].copy_from_slice(&rep);
                    Ok((rep.len(), from))
                })
            }
        }

        struct ResolvingProxyOb {
            tag: String,
            resolver_tag: String,
            dns_slot: Arc<OnceLock<Arc<DnsServer>>>,
            answer_ip: [u8; 4],
        }
        impl Outbound for ResolvingProxyOb {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &'static str {
                "MockProxy"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move { bail!("tcp unused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                let dns_slot = Arc::clone(&self.dns_slot);
                let resolver_tag = self.resolver_tag.clone();
                let answer_ip = self.answer_ip;
                Box::pin(async move {
                    let dns = dns_slot.get().unwrap();
                    let ips = dns
                        .resolve_host("proxy.example", Some(&resolver_tag), Some("ipv4_only"))
                        .await?;
                    assert!(!ips.is_empty());
                    Ok(Box::new(FixedReplyPkt(answer_ip, Mutex::new(None)))
                        as Box<dyn PacketStream>)
                })
            }
        }

        struct MapLookup(HashMap<String, OutboundRef>);
        impl OutboundLookup for MapLookup {
            fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
                self.0.get(tag).cloned()
            }
        }

        // 1. Non-cyclic chain during client query (`depth = 1 -> 2`):
        // client -> `dns-remote` (detour: `proxy`) -> `proxy` resolves via `dns-local` (detour: `direct`)
        let dns_slot = Arc::new(OnceLock::new());
        let mut obs: HashMap<String, OutboundRef> = HashMap::new();
        obs.insert("direct".to_string(), Arc::new(DirectOb));
        obs.insert(
            "proxy".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "proxy".to_string(),
                resolver_tag: "dns-local".to_string(),
                dns_slot: Arc::clone(&dns_slot),
                answer_ip: [203, 0, 113, 99],
            }),
        );
        let lookup: Arc<dyn OutboundLookup> = Arc::new(MapLookup(obs));
        let cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "dns-remote".to_string(),
                    address: Some("udp://8.8.8.8:53".to_string()),
                    detour: Some("proxy".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "dns-local".to_string(),
                    address: Some(format!("udp://{local_addr}")),
                    detour: Some("direct".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("dns-remote".to_string()),
            ..Default::default()
        };
        let srv = Arc::new(
            DnsServer::from_config_with_deps(
                &cfg,
                None,
                None,
                Arc::new(RuleSets::default()),
                Some(Arc::downgrade(&lookup)),
            )
            .unwrap(),
        );
        let _ = dns_slot.set(Arc::clone(&srv));

        let q = make_query(0x4242, "app.test", QTYPE_A);
        let reply = srv
            .handle_query(&q, None)
            .await
            .expect("non-cyclic detoured chain should succeed");
        assert_eq!(
            extract_dns_answer_ips(&reply, QTYPE_A),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]
        );

        // 2. Mutual cycle: `dns-a` (detour: `ob-a` -> `dns-b`) <-> `dns-b` (detour: `ob-b` -> `dns-a`) fails closed
        let cyc_slot = Arc::new(OnceLock::new());
        let mut cyc_obs: HashMap<String, OutboundRef> = HashMap::new();
        cyc_obs.insert(
            "ob-a".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "ob-a".to_string(),
                resolver_tag: "dns-b".to_string(),
                dns_slot: Arc::clone(&cyc_slot),
                answer_ip: [1, 1, 1, 1],
            }),
        );
        cyc_obs.insert(
            "ob-b".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "ob-b".to_string(),
                resolver_tag: "dns-a".to_string(),
                dns_slot: Arc::clone(&cyc_slot),
                answer_ip: [2, 2, 2, 2],
            }),
        );
        let cyc_lookup: Arc<dyn OutboundLookup> = Arc::new(MapLookup(cyc_obs));
        let cyc_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "dns-a".to_string(),
                    address: Some("udp://8.8.8.8:53".to_string()),
                    detour: Some("ob-a".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "dns-b".to_string(),
                    address: Some("udp://8.8.4.4:53".to_string()),
                    detour: Some("ob-b".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("dns-a".to_string()),
            ..Default::default()
        };
        let cyc_srv = Arc::new(
            DnsServer::from_config_with_deps(
                &cyc_cfg,
                None,
                None,
                Arc::new(RuleSets::default()),
                Some(Arc::downgrade(&cyc_lookup)),
            )
            .unwrap(),
        );
        let _ = cyc_slot.set(Arc::clone(&cyc_srv));
        assert!(cyc_srv.handle_query(&q, None).await.is_none());

        // 3. Self-loop filter excludes listener loopback / unspecified port-53 aliases
        assert!(is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("127.0.0.1:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("0.0.0.0:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "[::1]:53".parse().unwrap(),
            Some("[::]:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "0.0.0.0:53".parse().unwrap(),
            Some("127.0.0.1:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "0.0.0.0:53".parse().unwrap(),
            Some("[::]:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "[::]:53".parse().unwrap(),
            Some("[::1]:53".parse().unwrap())
        ));
        assert!(!is_self_dns_resolver(
            "1.1.1.1:53".parse().unwrap(),
            Some("0.0.0.0:53".parse().unwrap())
        ));
        assert!(!is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("127.0.0.1:15353".parse().unwrap())
        ));

        // 4. Conditional/inverted/reject `outbound: any` DNS rules must NOT capture `outbound_any_server_idx`,
        // and multi-byte UTF-8 server addresses must not panic on prefix slicing.
        let utf8_srv = DnsServerConfig {
            tag: "bad-utf8".to_string(),
            address: Some("aпривет".to_string()),
            ..Default::default()
        };
        assert!(!utf8_srv.is_rcode_server());
        assert!(parse_dns_server_config(&utf8_srv).is_err()); // rejects non-ASCII without panicking on UTF-8 boundary

        let scoped_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "corp".to_string(),
                    address: Some("udp://10.0.0.53:53".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "fallback".to_string(),
                    address: Some(format!("udp://{local_addr}")),
                    ..Default::default()
                },
            ],
            rules: vec![
                DnsRuleConfig {
                    outbound: ibbur_proto::config::StringOrVec(vec!["any".to_string()]),
                    domain_suffix: ibbur_proto::config::StringOrVec(vec![".corp.lan".to_string()]),
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    outbound: ibbur_proto::config::StringOrVec(vec!["any".to_string()]),
                    invert: true,
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    outbound: ibbur_proto::config::StringOrVec(vec!["any".to_string()]),
                    action: Some("reject".to_string()),
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("fallback".to_string()),
            ..Default::default()
        };
        let scoped_srv = DnsServer::from_config(&scoped_cfg, None, None).unwrap();
        assert_eq!(scoped_srv.outbound_any_server_idx, None);

        bg_local.abort();
    }

    #[test]
    fn extracts_ech_config_from_rfc9460_https_rr() {
        let q = make_query(0xabcd, "crypto.cloudflare.com", 65);
        let ech_a = vec![0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb];
        let ech_b = vec![0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xcc, 0xdd];

        // Build DNS response with 3 HTTPS answers:
        // 1. priority=0 (AliasMode, must be skipped)
        // 2. priority=2 with alpn(key=1) + ech(key=5, ech_b)
        // 3. priority=1 with ech(key=5, ech_a) + ipv4hint(key=4)
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&3u16.to_be_bytes());

        let push_https_rr = |buf: &mut Vec<u8>, rdata: &[u8]| {
            buf.extend_from_slice(&[0xc0, 0x0c]);
            buf.extend_from_slice(&65u16.to_be_bytes());
            buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
            buf.extend_from_slice(&300u32.to_be_bytes());
            buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            buf.extend_from_slice(rdata);
        };

        // RR 1: AliasMode priority=0, target="alias.example."
        let rdata_alias = [0x00, 0x00, 0x05, b'a', b'l', b'i', b'a', b's', 0x00];
        push_https_rr(&mut resp, &rdata_alias);

        // RR 2: priority=2, target=".", alpn="h2", ech=ech_b
        let mut rdata_2 = vec![0x00, 0x02, 0x00];
        rdata_2.extend_from_slice(&1u16.to_be_bytes()); // key=1 alpn
        rdata_2.extend_from_slice(&3u16.to_be_bytes());
        rdata_2.extend_from_slice(&[0x02, b'h', b'2']);
        rdata_2.extend_from_slice(&5u16.to_be_bytes()); // key=5 ech
        rdata_2.extend_from_slice(&(ech_b.len() as u16).to_be_bytes());
        rdata_2.extend_from_slice(&ech_b);
        push_https_rr(&mut resp, &rdata_2);

        // RR 3: priority=1, target=".", ech=ech_a, ipv4hint=1.1.1.1
        let mut rdata_1 = vec![0x00, 0x01, 0x00];
        rdata_1.extend_from_slice(&5u16.to_be_bytes()); // key=5 ech
        rdata_1.extend_from_slice(&(ech_a.len() as u16).to_be_bytes());
        rdata_1.extend_from_slice(&ech_a);
        rdata_1.extend_from_slice(&4u16.to_be_bytes()); // key=4 ipv4hint
        rdata_1.extend_from_slice(&4u16.to_be_bytes());
        rdata_1.extend_from_slice(&[1, 1, 1, 1]);
        push_https_rr(&mut resp, &rdata_1);

        let extracted = extract_https_rr_ech_configs(&resp);
        assert_eq!(extracted.len(), 2);
        // Must be ordered by SvcPriority (priority 1 before priority 2)
        assert_eq!(extracted[0], ech_a);
        assert_eq!(extracted[1], ech_b);
    }

    #[test]
    fn edns0_client_subnet_injection_and_h3_doh3_framing() {
        // 1. RFC 7871 EDNS0 Client Subnet masks host bits and injects OPT Option 8
        let ecs_v4 = parse_edns_client_subnet("192.0.2.177/24").unwrap();
        assert_eq!(ecs_v4.family, 1);
        assert_eq!(ecs_v4.source_prefix, 24);
        assert_eq!(ecs_v4.addr, vec![192, 0, 2]);

        let ecs_v6 = parse_edns_client_subnet("2001:db8:abcd:1234::1/48").unwrap();
        assert_eq!(ecs_v6.family, 2);
        assert_eq!(ecs_v6.source_prefix, 48);
        assert_eq!(ecs_v6.addr, vec![0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd]);

        let base_q = make_query(0x4242, "geo.example.com", QTYPE_A);
        let with_ecs = inject_edns0_client_subnet(&base_q, &ecs_v4);
        // ARCOUNT incremented to 1, OPT type 41 appended with Option Code 8
        assert_eq!(u16::from_be_bytes([with_ecs[10], with_ecs[11]]), 1);
        assert!(with_ecs.windows(4).any(|w| w == [0x00, 0x08, 0x00, 0x07]));
        // Re-injecting into a query that already has Option 8 MUST be a no-op
        let idempotent = inject_edns0_client_subnet(&with_ecs, &ecs_v6);
        assert_eq!(idempotent, with_ecs);

        // Appending into a query that ALREADY has an OPT record (e.g. Type 65 EDNS0) updates RDLEN cleanly
        let q65 = build_dns_query_packet(0x5555, "cf.example.com", 65).unwrap();
        let q65_ecs = inject_edns0_client_subnet(&q65, &ecs_v4);
        assert_eq!(u16::from_be_bytes([q65_ecs[10], q65_ecs[11]]), 1);
        assert_eq!(q65_ecs.len(), q65.len() + 11);

        // 2. Verify DoH3 H3 request encoding & response parsing (QPACK static :status 200 + DATA)
        let h3_req = encode_doh3_request("cloudflare-dns.com", "/dns-query", &base_q);
        assert_eq!(h3_req[0], 0x01); // H3 HEADERS frame first
        // Build synthetic H3 response: HEADERS([0x00, 0x00, 0xd9]) + DATA(reply)
        let mut h3_resp = Vec::new();
        h3_push_varint(&mut h3_resp, 0x01); // HEADERS
        h3_push_varint(&mut h3_resp, 3);
        h3_resp.extend_from_slice(&[0x00, 0x00, 0xd9]); // RIC=0, DB=0, :status 200
        let (_, _, qend) = parse_dns_question(&base_q).unwrap();
        let dns_reply = build_address_response(&base_q, qend, QTYPE_A, &[9, 9, 9, 9]);
        h3_push_varint(&mut h3_resp, 0x00); // DATA
        h3_push_varint(&mut h3_resp, dns_reply.len() as u64);
        h3_resp.extend_from_slice(&dns_reply);
        let parsed_body = parse_doh3_response(&h3_resp).unwrap();
        assert_eq!(parsed_body, dns_reply);

        // 3. Verify QPACK Huffman digit decoder handles 7-bit EOS padding (e.g., 429, 504)
        assert_eq!(
            qpack_decode_huffman_digits(&[0x68, 0x4f, 0xff]).as_deref(),
            Some("429")
        );
        assert_eq!(
            qpack_decode_huffman_digits(&[0x6c, 0x0d, 0x7f]).as_deref(),
            Some("504")
        );
        assert_eq!(qpack_decode_huffman_digits(&[0x68, 0x4f, 0xfe]), None);
    }

    #[test]
    fn dns_network_change_bumps_epoch_and_clears_cache_preserving_fakeip() {
        let fakeip = Arc::new(
            FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let mapped_ip = fakeip.allocate_v4("stay.example.com");
        let srv = DnsServer::default_for_hijack(Some(Arc::clone(&fakeip)), None);
        {
            let mut cache = srv.cache.as_ref().unwrap().lock().unwrap();
            cache.put(
                (
                    "local".to_string(),
                    "cached.example.com".to_string(),
                    QTYPE_A,
                    None,
                ),
                CachedDnsReply {
                    wire: vec![1, 2, 3, 4],
                    expires_at: Instant::now() + Duration::from_secs(60),
                },
            );
            assert_eq!(cache.len(), 1);
        }
        assert_eq!(srv.net_epoch.load(AtomicOrdering::Acquire), 0);

        srv.on_network_change();

        assert_eq!(srv.net_epoch.load(AtomicOrdering::Acquire), 1);
        assert_eq!(srv.cache.as_ref().unwrap().lock().unwrap().len(), 0);
        // FakeIP allocation MUST remain intact across WAN flaps so active TUN flows survive.
        assert_eq!(
            fakeip.lookup_domain(IpAddr::V4(mapped_ip)).as_deref(),
            Some("stay.example.com")
        );
    }

    #[test]
    fn detoured_servers_of_every_remote_type_skip_the_domain_resolver() {
        for kind in ["udp", "tcp", "tls", "https", "quic", "h3"] {
            let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
                "servers": [
                    {"type": "udp", "tag": "a", "server": "1.1.1.1"},
                    {"type": kind, "tag": "d", "server": "dns.example", "detour": "s"}
                ]
            }))
            .unwrap();
            assert!(DnsServer::from_config(&cfg, None, None).is_ok(), "{kind}");
        }
    }

    #[test]
    fn without_servers_the_fallback_is_the_system_resolver_tagged_local() {
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "rules": [{"domain": ["a.example"], "server": "local"}]
        }))
        .unwrap();
        for srv in [
            DnsServer::from_config(&cfg, None, None).unwrap(),
            DnsServer::default_for_hijack(None, None),
        ] {
            assert_eq!(srv.servers.len(), 1);
            assert_eq!(srv.servers[0].tag, "local");
            assert!(matches!(srv.servers[0].upstream, DnsUpstream::Local));
            assert_eq!(srv.servers_by_tag.get("local"), Some(&0));
        }
    }

    #[test]
    fn dns_sockets_follow_the_route_default_interface() {
        let sock = || Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let bound = |iface: &str| SockMark {
            mark: None,
            iface: Some(iface.to_string()),
            sources: [None; 2],
        };
        assert!(apply_mark(&sock(), &bound("awgm-nope0")).is_err());
        assert!(apply_mark(&sock(), &bound("lo")).is_ok());
        assert!(apply_mark(&sock(), &SockMark::default()).is_ok());
        let srv = DnsServer::default_for_hijack(None, Some(7))
            .with_default_interface(Some("ppp0".into()));
        assert_eq!(
            (srv.default_mark.mark, srv.default_mark.iface.as_deref()),
            (Some(7), Some("ppp0"))
        );
    }

    #[test]
    fn a_dns_server_with_its_own_socket_keys_skips_the_default_interface() {
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({"servers": [
            {"type": "udp", "tag": "plain", "server": "192.0.2.1"},
            {"type": "udp", "tag": "own", "server": "192.0.2.1", "bind_interface": "br0", "routing_mark": "0x9"},
            {"type": "udp", "tag": "v4", "server": "192.0.2.1", "inet4_bind_address": "192.0.2.2"},
            {"type": "udp", "tag": "v6", "server": "192.0.2.1", "inet6_bind_address": "2001:db8::2"}
        ]}))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, None, Some(7)).unwrap();
        let srv = srv.with_default_interface(Some("ppp0".into()));
        let got: Vec<_> = srv
            .servers
            .iter()
            .map(|s| (s.sock.iface.as_deref(), s.sock.mark))
            .collect();
        assert_eq!(
            got,
            [
                (Some("ppp0"), Some(7)),
                (Some("br0"), Some(9)),
                (None, Some(7)),
                (None, Some(7))
            ]
        );
    }

    #[tokio::test]
    async fn a_dns_server_asks_from_its_bind_address() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (kind, port) in [
            ("udp", udp.local_addr().unwrap().port()),
            ("tcp", tcp.local_addr().unwrap().port()),
        ] {
            let cfg: DnsConfig = serde_json::from_value(serde_json::json!({"servers": [
                {"type": kind, "tag": "s", "server": "127.0.0.1", "server_port": port, "inet4_bind_address": "127.0.0.9"}
            ]}))
            .unwrap();
            let srv = DnsServer::from_config(&cfg, None, None).unwrap();
            for internal in [false, true] {
                let ask = async {
                    if internal {
                        let _ = srv.resolve_host("a.test", Some("s"), None).await;
                    } else {
                        answer_of(&srv, "a.test").await;
                    }
                };
                let mut b = [0u8; 512];
                let peer = async {
                    if kind == "udp" {
                        udp.recv_from(&mut b).await.unwrap().1
                    } else {
                        tcp.accept().await.unwrap().1
                    }
                };
                let peer = tokio::select! {
                    p = peer => p,
                    () = ask => panic!("{kind} answered"),
                };
                assert_eq!(peer.ip().to_string(), "127.0.0.9", "{kind} {internal}");
            }
        }
    }

    fn rules_server(rules: serde_json::Value) -> Result<DnsServer> {
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "up", "server": "127.0.0.1", "server_port": 1}],
            "rules": rules
        }))
        .unwrap();
        DnsServer::from_config(&cfg, None, None)
    }

    fn name_wire(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.trim_end_matches('.').split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    fn expect_reply(q: &[u8], rcode: u8, answers: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut out = q.to_vec();
        out[2] = 0x85;
        out[3] = 0x80 | rcode;
        out[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
        for (owner, rtype, rdata) in answers {
            out.extend(name_wire(owner));
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&3600u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[tokio::test]
    async fn predefined_rules_answer_like_the_reference() {
        let srv = rules_server(serde_json::json!([
            {"domain": ["host.lan"], "query_type": ["A"], "action": "predefined",
             "answer": ["host.lan. IN A 10.0.0.7"]},
            {"domain": ["host.lan"], "query_type": ["AAAA"], "action": "predefined"},
            {"domain_suffix": ["example.com"], "action": "predefined",
             "answer": ["*.example.com. IN A 1.1.1.1", "x.example.com. IN AAAA ::1"]},
            {"domain": ["gone.lan"], "action": "predefined", "rcode": "NXDOMAIN"},
            {"domain": ["fail.lan"], "action": "predefined", "rcode": 2}
        ]))
        .unwrap();
        let q = make_query(0x1234, "host.lan", QTYPE_A);
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(&q, 0, &[("host.lan", QTYPE_A, &[10, 0, 0, 7])])
        );
        let q = make_query(0x1235, "host.lan", QTYPE_AAAA);
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(&q, 0, &[])
        );
        let q = make_query(0x1236, "Mixed.example.com", QTYPE_A);
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(
                &q,
                0,
                &[
                    ("Mixed.example.com", QTYPE_A, &[1, 1, 1, 1]),
                    ("x.example.com", QTYPE_AAAA, &v6)
                ]
            )
        );
        let q = make_query(0x1237, "gone.lan", QTYPE_A);
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(&q, 3, &[])
        );
        let q = make_query(0x1238, "fail.lan", QTYPE_A);
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(&q, 2, &[])
        );
    }

    #[tokio::test]
    async fn dns_rules_with_unmodelled_matchers_never_match() {
        let mut v = serde_json::json!({"dns": {"rules": [
            {"process_name": ["x"], "action": "predefined", "rcode": "NXDOMAIN"},
            {"port": [53], "invert": true, "action": "predefined", "rcode": 2}
        ]}});
        ibbur_proto::keys::mark_unmodelled_rules(&mut v);
        let srv = rules_server(v["dns"]["rules"].clone()).unwrap();
        let q = make_query(7, "a.test", QTYPE_A);
        assert_eq!(
            srv.handle_query(&q, None).await.unwrap(),
            expect_reply(&q, 2, &[])
        );
    }

    #[tokio::test]
    async fn dotted_suffixes_match_only_subdomains() {
        let srv = rules_server(serde_json::json!([
            {"domain_suffix": [".strict.test"], "action": "predefined", "rcode": "NXDOMAIN"},
            {"domain_suffix": ["strict.test", "plain.test"], "action": "predefined", "rcode": 2}
        ]))
        .unwrap();
        for (name, rcode) in [
            ("strict.test", 2),
            ("a.strict.test", 3),
            ("plain.test", 2),
            ("b.plain.test", 2),
        ] {
            let q = make_query(7, name, QTYPE_A);
            assert_eq!(
                srv.handle_query(&q, None).await.unwrap(),
                expect_reply(&q, rcode, &[]),
                "{name}"
            );
        }
    }

    fn a_reply(q: &[u8], n: u8, opt: Option<u16>) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] |= 0x80;
        r[6..8].copy_from_slice(&(n as u16).to_be_bytes());
        for i in 0..n {
            r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, i]);
        }
        if let Some(size) = opt {
            r[11] = 1;
            r.extend_from_slice(&[0, 0, 41]);
            r.extend_from_slice(&size.to_be_bytes());
            r.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        r
    }

    fn edns_query(size: u16) -> Vec<u8> {
        let mut q = make_query(9, "big.lan", QTYPE_A);
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41]);
        q.extend_from_slice(&size.to_be_bytes());
        q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        q
    }

    #[test]
    fn udp_replies_are_cut_to_the_client_size() {
        let q = make_query(9, "big.lan", QTYPE_A);
        let qlen = q.len();
        assert_eq!(qlen, 25);
        let small = a_reply(&q, 30, None);
        assert_eq!(small.len(), 505);
        assert_eq!(truncate_for_udp(&q, small.clone()), small);
        let mut cut = a_reply(&q, 30, None);
        cut[2] |= 0x02;
        assert_eq!(truncate_for_udp(&q, a_reply(&q, 40, None)), cut);
        assert_eq!(
            truncate_for_udp(&edns_query(100), a_reply(&q, 40, None)),
            cut
        );
        let big = a_reply(&q, 40, None);
        assert_eq!(truncate_for_udp(&edns_query(1232), big.clone()), big);
        let mut cut = a_reply(&q, 34, None);
        cut[2] |= 0x02;
        assert_eq!(
            truncate_for_udp(&edns_query(570), a_reply(&q, 40, None)),
            cut
        );
        let mut cut = a_reply(&q, 33, Some(570));
        cut[2] |= 0x02;
        assert_eq!(
            truncate_for_udp(&edns_query(570), a_reply(&q, 40, Some(570))),
            cut
        );
        let opt = [0u8, 0, 41, 2, 58, 0, 0, 0, 0, 0, 0];
        let a = |i: u8| [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 1, i];
        let mut txt = vec![0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 20];
        txt.extend_from_slice(&[b'x'; 20]);
        let sectioned = |an: &[&[u8]], ns: &[&[u8]], ar: &[&[u8]]| {
            let mut r = q.clone();
            r[2] |= 0x80;
            for (i, sec) in [an, ns, ar].iter().enumerate() {
                r[6 + 2 * i..8 + 2 * i].copy_from_slice(&(sec.len() as u16).to_be_bytes());
            }
            for rr in an.iter().chain(ns).chain(ar) {
                r.extend_from_slice(rr);
            }
            r
        };
        let answers: Vec<[u8; 16]> = (0..29).map(a).collect();
        let an: Vec<&[u8]> = answers.iter().map(|r| &r[..]).collect();
        let fitting = sectioned(&an[..1], &[], &[&opt, &a(99)]);
        assert_eq!(truncate_for_udp(&q, fitting.clone()), fitting);
        let mut cut = sectioned(&an, &[], &[&opt]);
        cut[2] |= 0x02;
        assert_eq!(
            truncate_for_udp(&q, sectioned(&an, &[], &[&opt, &a(98), &a(99)])),
            cut
        );
        let mut with_txt = an.clone();
        with_txt.push(&txt);
        let mut cut = sectioned(&an, &[], &[]);
        cut[2] |= 0x02;
        assert_eq!(
            truncate_for_udp(&q, sectioned(&with_txt, &[&a(97)], &[])),
            cut
        );
        let mut junk = vec![0u8; 600];
        junk[7] = 200;
        assert_eq!(truncate_for_udp(&q, junk.clone()), junk);
    }

    #[tokio::test]
    async fn udp_hijack_replies_are_cut_but_tcp_ones_are_not() {
        let answers: Vec<String> = (0..40)
            .map(|i| format!("big.lan. IN A 10.0.0.{i}"))
            .collect();
        let srv = rules_server(serde_json::json!([
            {"domain": ["big.lan"], "action": "predefined", "answer": answers}
        ]))
        .unwrap();
        let q = make_query(9, "big.lan", QTYPE_A);
        let full = srv.handle_query(&q, None).await.unwrap();
        assert_eq!(u16::from_be_bytes([full[6], full[7]]), 40);
        let udp = srv.handle_udp_query(&q, None).await.unwrap();
        assert_eq!(udp, truncate_for_udp(&q, full));
        assert_ne!(udp[2] & 0x02, 0);
    }

    #[tokio::test]
    async fn reject_drop_sends_no_reply() {
        let srv = rules_server(serde_json::json!([
            {"domain": ["quiet.lan"], "action": "reject", "method": "drop"},
            {"domain": ["loud.lan"], "action": "reject", "method": "default"}
        ]))
        .unwrap();
        assert!(
            srv.handle_query(&make_query(1, "quiet.lan", QTYPE_A), None)
                .await
                .is_none()
        );
        let r = srv
            .handle_query(&make_query(2, "loud.lan", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!(r[3] & 0x0F, RCODE_REFUSED);
    }

    #[test]
    fn bad_predefined_and_reject_options_fail_the_config() {
        let err = |rule: serde_json::Value| {
            rules_server(serde_json::json!([rule]))
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default()
        };
        assert!(
            err(serde_json::json!({"action": "predefined", "answer": ["bogus"]}))
                .starts_with("initialize dns router: parse dns rule[0]: ")
        );
        for key in ["domain", "domain_suffix"] {
            assert_eq!(
                err(serde_json::json!({key: ["a", ""], "action": "reject"})),
                format!(
                    "initialize dns router: parse dns rule[0]: {key}: empty item is not allowed"
                )
            );
        }
        assert!(
            err(serde_json::json!({"action": "reject", "method": "nope"}))
                .ends_with("unknown reject method: nope")
        );
        assert!(
            err(serde_json::json!({"action": "reject", "method": "reply"}))
                .ends_with("reject method `reply` is not supported for DNS rules")
        );
        assert!(
            err(serde_json::json!({"action": "predefined", "rcode": "BOGUS"}))
                .ends_with("unknown rcode: BOGUS")
        );
    }

    #[tokio::test]
    async fn logical_dns_rules_combine_their_sub_rules() {
        let a = serde_json::json!({"domain_suffix": ["a.test"]});
        let x = serde_json::json!({"domain_keyword": ["x"]});
        let logical = |mode: &str, invert: bool, rules: &[&serde_json::Value]| serde_json::json!({"type": "logical", "mode": mode, "invert": invert, "rules": rules});
        let not_x = serde_json::json!({"domain_keyword": ["x"], "invert": true});
        let blind = serde_json::json!({"port": [53], "__unmodelled": "port"});
        for (rule, want) in [
            (
                logical("and", false, &[&a, &x]),
                [true, false, false, false],
            ),
            (logical("or", false, &[&a, &x]), [true, true, true, false]),
            (logical("and", true, &[&a, &x]), [false, true, true, true]),
            (logical("or", true, &[&a, &x]), [false, false, false, true]),
            (
                logical("and", false, &[&a, &not_x]),
                [false, true, false, false],
            ),
            (
                logical("or", false, &[&logical("and", true, &[&a]), &x]),
                [true, false, true, true],
            ),
            (
                logical("or", false, &[&blind, &a]),
                [true, true, false, false],
            ),
            (logical("and", false, &[&blind, &a]), [false; 4]),
            (
                logical(
                    "and",
                    false,
                    &[&a, &serde_json::json!({"match_response": false})],
                ),
                [true, true, false, false],
            ),
        ] {
            let mut full = rule.clone();
            full["action"] = "predefined".into();
            full["rcode"] = 4.into();
            let last = serde_json::json!({"action": "predefined", "rcode": 5});
            let srv = rules_server(serde_json::json!([full, last])).unwrap();
            for (name, hit) in ["x.a.test", "b.a.test", "x.test", "b.test"]
                .into_iter()
                .zip(want)
            {
                let rcode = answer_of(&srv, name).await.unwrap().0;
                assert_eq!(rcode, if hit { 4 } else { 5 }, "{name} {rule}");
            }
        }
    }

    #[tokio::test]
    async fn a_logical_dns_rule_waits_for_every_answer_it_reads() {
        let fast = upstream(0, |_| Some([1, 1, 1, 1])).await;
        let slow = upstream(60, |n| match n {
            "both.test" => Some([2, 2, 2, 2]),
            _ => Some([3, 3, 3, 3]),
        })
        .await;
        let proxy = upstream(0, |_| Some([9, 9, 9, 9])).await;
        let ports = [("fast", fast), ("slow", slow), ("proxy", proxy)];
        let reads = |tag: serde_json::Value, ip: &str| serde_json::json!({"match_response": tag, "ip_cidr": [ip]});
        for (slow_tag, race) in [(Some("s"), false), (Some("s"), true), (None, true)] {
            let bound = slow_tag.map_or(true.into(), serde_json::Value::from);
            let mut ask = serde_json::json!({"action": "evaluate", "server": "slow"});
            if let Some(tag) = slow_tag {
                ask["tag"] = tag.into();
            }
            let rules = serde_json::json!([
                {"action": "evaluate", "server": "fast", "tag": "f"},
                ask,
                {"type": "logical", "mode": "and", "race": race, "server": "proxy",
                 "rules": [reads("f".into(), "1.1.1.1"), reads(bound, "2.2.2.2")]}
            ]);
            let srv = chain_server(&ports, rules).unwrap();
            let what = format!("{slow_tag:?} {race}");
            let both = answer_of(&srv, "both.test").await;
            assert_eq!(both, Some((0, vec![9, 9, 9, 9])), "{what}");
            let one = answer_of(&srv, "one.test").await;
            assert_eq!(one, Some((0, vec![1, 1, 1, 1])), "{what}");
        }
        for race in [false, true] {
            let rules = serde_json::json!([
                {"action": "evaluate", "server": "slow"},
                {"type": "logical", "mode": "or", "race": race, "action": "respond",
                 "rules": [reads(true.into(), "2.2.2.2")]},
                {"server": "proxy"}
            ]);
            let srv = chain_server(&ports, rules).unwrap();
            let both = answer_of(&srv, "both.test").await;
            assert_eq!(both, Some((0, vec![2, 2, 2, 2])), "{race}");
            let one = answer_of(&srv, "one.test").await;
            assert_eq!(one, Some((0, vec![9, 9, 9, 9])), "{race}");
        }
    }

    #[tokio::test]
    async fn a_dns_rule_does_not_wait_for_an_answer_it_never_reads() {
        let fast = upstream(0, |_| Some([1, 1, 1, 1])).await;
        let slow = upstream(2000, |_| Some([3, 3, 3, 3])).await;
        let ports = [("fast", fast), ("slow", slow)];
        for race in [false, true] {
            let rules = serde_json::json!([
                {"action": "evaluate", "server": "slow"},
                {"action": "evaluate", "server": "fast", "tag": "f"},
                {"match_response": "f", "ip_cidr": ["1.1.1.1"], "race": race, "action": "respond"}
            ]);
            let srv = chain_server(&ports, rules).unwrap();
            let start = std::time::Instant::now();
            let got = answer_of(&srv, "a.test").await;
            assert_eq!(got, Some((0, vec![1, 1, 1, 1])), "{race}");
            assert!(start.elapsed() < Duration::from_secs(1), "{race}");
        }
    }

    #[tokio::test]
    async fn a_race_rule_answers_while_a_later_rule_still_waits() {
        let quick = upstream(0, |_| Some([4, 4, 4, 4])).await;
        let fast = upstream(100, |_| Some([1, 1, 1, 1])).await;
        let slow = upstream(2000, |_| Some([3, 3, 3, 3])).await;
        let ports = [("quick", quick), ("fast", fast), ("slow", slow)];
        for settle in [false, true] {
            let mut rules = vec![
                serde_json::json!({"action": "evaluate", "server": "fast", "tag": "f"}),
                serde_json::json!({"action": "evaluate", "server": "slow", "tag": "s"}),
                serde_json::json!({"match_response": "f", "race": true, "server": "quick"}),
                serde_json::json!({"match_response": "s", "action": "respond"}),
            ];
            if settle {
                rules.insert(
                    1,
                    serde_json::json!({"match_response": "f", "response_rcode": "NXDOMAIN", "server": "quick"}),
                );
            }
            let srv = chain_server(&ports, rules.into()).unwrap();
            let start = std::time::Instant::now();
            let got = answer_of(&srv, "a.test").await;
            assert_eq!(got, Some((0, vec![4, 4, 4, 4])), "{settle}");
            assert!(start.elapsed() < Duration::from_secs(1), "{settle}");
        }
    }

    #[test]
    fn broken_logical_and_response_dns_rules_fail_like_the_reference() {
        let d = serde_json::json!({"domain": ["a.b"]});
        let logical = |rules: serde_json::Value| serde_json::json!({"type": "logical", "mode": "and", "rules": rules, "server": "up"});
        let with = |mut rule: serde_json::Value, key: &str, value: serde_json::Value| {
            rule[key] = value;
            rule
        };
        let ip = |bound: serde_json::Value| serde_json::json!({"match_response": bound, "ip_cidr": ["1.1.1.1"], "server": "up"});
        let sub_ip = |bound: serde_json::Value| serde_json::json!({"match_response": bound, "ip_cidr": ["1.1.1.1"]});
        let anon = serde_json::json!({"action": "evaluate", "server": "up"});
        let tagged = with(anon.clone(), "tag", "t".into());
        let needs = "response-based matching requires a preceding evaluate action";
        let fields = "Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled";
        for (rules, want) in [
            (
                vec![with(logical(serde_json::json!([d])), "mode", "xor".into())],
                "parse dns rule[0]: unknown logical mode: xor".to_string(),
            ),
            (
                vec![logical(serde_json::json!([]))],
                "parse dns rule[0]: missing conditions".into(),
            ),
            (
                vec![logical(serde_json::json!([d, {"invert": true}]))],
                "parse dns rule[0]: missing conditions".into(),
            ),
            (
                vec![logical(serde_json::json!([d, {"domain": [""]}]))],
                "parse dns rule[0]: sub rule[1]: domain: empty item is not allowed".into(),
            ),
            (
                vec![logical(serde_json::json!([d, logical(serde_json::json!([d, {"rule_set": ["zz"]}]))]))],
                "dns rule[0]: sub rule[1]: sub rule[1]: rule-set not found: zz".into(),
            ),
            (
                vec![with(
                    with(logical(serde_json::json!([d])), "race", true.into()),
                    "action",
                    "evaluate".into(),
                )],
                "parse dns rule[0]: `race` requires a final action".into(),
            ),
            (
                vec![with(logical(serde_json::json!([d])), "race", true.into())],
                "parse dns rule[0]: `race` requires `match_response` in sub-rules".into(),
            ),
            (
                vec![logical(serde_json::json!([{"ip_cidr": ["1.1.1.1"]}, {"query_type": ["A"]}]))],
                format!("validate dns rule[0]: sub rule[0]: {fields}"),
            ),
            (
                vec![serde_json::json!({"response_rcode": "NXDOMAIN", "server": "up"})],
                format!("validate dns rule[0]: {fields}"),
            ),
            (vec![ip(true.into())], format!("dns rule[0]: {needs}")),
            (
                vec![logical(serde_json::json!([sub_ip(true.into())]))],
                format!("dns rule[0]: {needs}"),
            ),
            (
                vec![with(logical(serde_json::json!([d])), "action", "respond".into())],
                format!("dns rule[0]: {needs}"),
            ),
            (
                vec![tagged.clone(), ip(true.into())],
                format!("dns rule[1]: {needs} without `tag`; use `match_response` with an evaluate tag to reference a tagged result"),
            ),
            (
                vec![anon.clone(), ip("t".into())],
                "dns rule[1]: undefined evaluate tag: t".into(),
            ),
            (
                vec![anon, logical(serde_json::json!([sub_ip("t".into())]))],
                "dns rule[1]: undefined evaluate tag: t".into(),
            ),
            (
                vec![tagged.clone(), tagged.clone()],
                "dns rule[1]: duplicate evaluate tag: t".into(),
            ),
            (
                vec![tagged, with(logical(serde_json::json!([sub_ip("t".into())])), "action", "respond".into())],
                "validate dns rule[1]: respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule".into(),
            ),
        ] {
            let got = rules_server(rules.clone().into()).err();
            let got = got.map(|e| format!("{e:#}"));
            assert_eq!(got, Some(format!("initialize dns router: {want}")));
        }
        let legacy = serde_json::json!([{"ip_cidr": ["1.1.1.1"], "server": "up"}]);
        assert!(rules_server(legacy).is_ok());
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "up", "server": "127.0.0.1"}, {"type": "fakeip", "tag": "f"}],
            "rules": [{"domain": ["a"], "action": "evaluate", "server": "f"}]
        }))
        .unwrap();
        let err = DnsServer::from_config(&cfg, None, None).err().unwrap();
        assert_eq!(
            format!("{err:#}"),
            "initialize dns router: dns rule[0]: evaluate action cannot use fakeip server: f"
        );
    }

    #[tokio::test]
    async fn dns_rules_match_client_address_and_domain_regex() {
        let lan = RuleSetData::from_bytes(
            "lan",
            "source",
            br#"{"version":2,"rules":[{"ip_cidr":["10.7.0.0/16"]}]}"#,
        )
        .unwrap();
        let sets = Arc::new(RuleSets::new(HashMap::from([(
            "lan".to_string(),
            Arc::new(lan),
        )])));
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "up", "server": "127.0.0.1", "server_port": 1}],
            "rules": [
                {"source_ip_cidr": ["192.168.50.0/24"], "action": "predefined", "rcode": 3},
                {"domain_regex": ["^ads\\."], "action": "predefined", "rcode": 4},
                {"domain_regex": ["^Big\\."], "action": "predefined", "rcode": 4},
                {"rule_set": ["lan"], "action": "predefined", "rcode": 1},
                {"rule_set": ["lan"], "rule_set_ip_cidr_match_source": true,
                 "action": "predefined", "rcode": 5},
                {"action": "predefined", "rcode": 2}
            ]
        }))
        .unwrap();
        let srv = DnsServer::from_config_with_deps(&cfg, None, None, sets, None).unwrap();
        let rcode = |name: &'static str, client: Option<&'static str>| {
            let srv = &srv;
            async move {
                let q = make_query(9, name, QTYPE_A);
                srv.handle_query(&q, client.map(|c| c.parse().unwrap()))
                    .await
                    .unwrap()[3]
                    & 0x0F
            }
        };
        assert_eq!(rcode("x.lan", Some("192.168.50.7")).await, 3);
        assert_eq!(rcode("x.lan", Some("::ffff:192.168.50.7")).await, 3);
        assert_eq!(rcode("x.lan", Some("192.168.90.10")).await, 2);
        assert_eq!(rcode("x.lan", None).await, 2);
        assert_eq!(rcode("ads.example.org", Some("192.168.90.10")).await, 4);
        assert_eq!(rcode("big.example.org", Some("192.168.90.10")).await, 2);
        assert_eq!(rcode("example.org", Some("192.168.90.10")).await, 2);
        assert_eq!(rcode("x.lan", Some("10.7.3.3")).await, 5);
    }

    async fn upstream(
        delay_ms: u64,
        answer: impl Fn(&str) -> Option<[u8; 4]> + Send + Sync + 'static,
    ) -> u16 {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = sock.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let pkt = buf[..n].to_vec();
                let (sock, answer) = (Arc::clone(&sock), Arc::clone(&answer));
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let Some((name, qtype, qend)) = parse_dns_question(&pkt) else {
                        return;
                    };
                    let reply = match answer(&name) {
                        Some(ip) => build_address_response(&pkt, qend, qtype, &ip),
                        None => build_empty_rcode_response(&pkt, qend, RCODE_NXDOMAIN),
                    };
                    let _ = sock.send_to(&reply, peer).await;
                });
            }
        });
        port
    }

    fn chain_server(ports: &[(&str, u16)], rules: serde_json::Value) -> Result<DnsServer> {
        let servers: Vec<_> = ports
            .iter()
            .map(|(tag, port)| {
                serde_json::json!({"type": "udp", "tag": tag, "server": "127.0.0.1", "server_port": port})
            })
            .collect();
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": servers,
            "rules": rules,
            "final": ports[0].0
        }))
        .unwrap();
        DnsServer::from_config(&cfg, None, None)
    }

    async fn answer_of(srv: &DnsServer, name: &str) -> Option<(u8, Vec<u8>)> {
        let q = make_query(7, name, QTYPE_A);
        let r = tokio::time::timeout(Duration::from_secs(5), srv.handle_query(&q, None))
            .await
            .expect("query hung")?;
        let rcode = r[3] & 0x0F;
        let ancount = u16::from_be_bytes([r[6], r[7]]);
        Some((
            rcode,
            if ancount > 0 {
                r[r.len() - 4..].to_vec()
            } else {
                vec![]
            },
        ))
    }

    async fn two_family_upstream(v4: &'static [u8], v6: &'static [u8]) -> (u16, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                seen.fetch_add(1, AtomicOrdering::SeqCst);
                let (_, qtype, qend) = parse_dns_question(&buf[..n]).unwrap();
                let ip = if qtype == QTYPE_A { v4 } else { v6 };
                let reply = match ip {
                    [] => build_empty_rcode_response(&buf[..n], qend, RCODE_NXDOMAIN),
                    ip => build_address_response(&buf[..n], qend, qtype, ip),
                };
                sock.send_to(&reply, peer).await.unwrap();
            }
        });
        (port, asked)
    }

    async fn found(srv: &DnsServer, name: &str, opts: LookupOptions) -> Vec<String> {
        let me = "10.0.0.2".parse().unwrap();
        let ips = tokio::time::timeout(Duration::from_secs(5), srv.lookup(name, me, "tcp", &opts));
        match ips.await.unwrap() {
            Ok(ips) => ips.iter().map(IpAddr::to_string).collect(),
            Err(e) => vec![format!("{e:#}")],
        }
    }

    fn strategy(name: &str) -> LookupOptions {
        LookupOptions {
            strategy: Some(name.into()),
            ..Default::default()
        }
    }

    const V6_ONE: &[u8] = &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    #[tokio::test]
    async fn a_lookup_orders_families_by_strategy() {
        let (port, _) = two_family_upstream(&[192, 0, 2, 1], V6_ONE).await;
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": port}],
            "strategy": "ipv4_only"
        }))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, None, None).unwrap();
        for (opts, want) in [
            (LookupOptions::default(), &["192.0.2.1"][..]),
            (strategy("ipv6_only"), &["2001:db8::1"]),
            (strategy("prefer_ipv4"), &["192.0.2.1", "2001:db8::1"]),
            (strategy("prefer_ipv6"), &["2001:db8::1", "192.0.2.1"]),
        ] {
            assert_eq!(found(&srv, "x.test", opts.clone()).await, want, "{opts:?}");
        }
    }

    #[tokio::test]
    async fn a_lookup_survives_one_failed_family_but_not_two() {
        let (half, _) = two_family_upstream(&[192, 0, 2, 1], &[]).await;
        let (none, _) = two_family_upstream(&[], &[]).await;
        let srv = chain_server(&[("half", half), ("none", none)], serde_json::json!([])).unwrap();
        let on = |tag: &str| LookupOptions {
            server: Some(tag.into()),
            ..Default::default()
        };
        assert_eq!(found(&srv, "x.test", on("half")).await, ["192.0.2.1"]);
        assert_eq!(
            found(&srv, "x.test", on("none")).await,
            ["(exchange4: NXDOMAIN | exchange6: NXDOMAIN)"]
        );
        let one = LookupOptions {
            strategy: Some("ipv6_only".into()),
            ..on("half")
        };
        assert_eq!(found(&srv, "x.test", one).await, ["NXDOMAIN"]);
    }

    #[tokio::test]
    async fn a_lookup_walks_the_dns_rules_and_steps_over_fakeip() {
        let (one, _) = two_family_upstream(&[192, 0, 2, 1], &[]).await;
        let (two, _) = two_family_upstream(&[192, 0, 2, 2], &[]).await;
        let udp = |tag: &str, port: u16| serde_json::json!({"type": "udp", "tag": tag, "server": "127.0.0.1", "server_port": port});
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {"type": "fakeip", "tag": "f", "inet4_range": "198.18.0.0/15"},
                udp("one", one), udp("two", two)
            ],
            "rules": [
                {"domain": ["no.test"], "action": "reject"},
                {"query_type": ["A", "AAAA"], "server": "f"},
                {"source_ip_cidr": ["10.0.0.2"], "network": "tcp", "domain": ["x.test"], "server": "two"}
            ],
            "final": "one"
        }))
        .unwrap();
        let pool = FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".into(),
            inet6_range: "fc00::/18".into(),
        });
        let pool = Some(Arc::new(pool.unwrap()));
        let srv = DnsServer::from_config(&cfg, pool, None).unwrap();
        assert_eq!(
            found(&srv, "x.test", LookupOptions::default()).await,
            ["192.0.2.2"]
        );
        assert_eq!(
            found(&srv, "y.test", LookupOptions::default()).await,
            ["192.0.2.1"]
        );
        assert_eq!(
            found(&srv, "no.test", LookupOptions::default()).await,
            ["(exchange4: REFUSED | exchange6: REFUSED)"]
        );
    }

    #[tokio::test]
    async fn a_lookup_sends_its_client_subnet() {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = up.local_addr().unwrap().port();
        let srv = chain_server(&[("u", port)], serde_json::json!([])).unwrap();
        let opts = LookupOptions {
            client_subnet: Some(parse_edns_client_subnet("192.0.2.0/24").unwrap()),
            timeout: Some(Duration::from_millis(200)),
            ..strategy("ipv4_only")
        };
        found(&srv, "x.test", opts).await;
        let mut b = [0u8; 512];
        let n = up.try_recv(&mut b).unwrap();
        let want = [0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2];
        assert!(b[..n].windows(want.len()).any(|w| w == want));
    }

    #[tokio::test]
    async fn a_lookup_honours_its_cache_and_timeout_options() {
        let (port, asked) = two_family_upstream(&[192, 0, 2, 1], &[]).await;
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mute = silent.local_addr().unwrap().port();
        let srv = chain_server(&[("u", port), ("mute", mute)], serde_json::json!([])).unwrap();
        for (disable_cache, total) in [(false, 1), (false, 1), (true, 2), (true, 3)] {
            let opts = LookupOptions {
                disable_cache,
                ..strategy("ipv4_only")
            };
            assert_eq!(found(&srv, "x.test", opts).await, ["192.0.2.1"]);
            assert_eq!(asked.load(AtomicOrdering::SeqCst), total);
        }
        let started = Instant::now();
        let opts = LookupOptions {
            server: Some("mute".into()),
            timeout: Some(Duration::from_millis(100)),
            ..Default::default()
        };
        assert_eq!(
            found(&srv, "x.test", opts).await,
            ["context deadline exceeded"]
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    async fn dead_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap().port()
    }

    fn antipoison_rules() -> serde_json::Value {
        serde_json::json!([
            {"action": "evaluate", "server": "direct", "tag": "awgm-dns-ap"},
            {"match_response": "awgm-dns-ap", "ip_cidr": ["0.0.0.0/32", "10.10.34.34/32"],
             "action": "route", "server": "proxy"},
            {"match_response": "awgm-dns-ap", "action": "respond"},
            {"action": "evaluate", "server": "proxy", "tag": "awgm-dns-apf"},
            {"match_response": "awgm-dns-apf", "action": "respond"}
        ])
    }

    #[tokio::test]
    async fn antipoison_chain_reasks_the_proxy_only_for_poisoned_answers() {
        let direct = upstream(0, |n| match n {
            "bad.test" => Some([0, 0, 0, 0]),
            "gone.test" => None,
            _ => Some([1, 2, 3, 4]),
        })
        .await;
        let proxy = upstream(0, |_| Some([5, 6, 7, 8])).await;
        let srv =
            chain_server(&[("direct", direct), ("proxy", proxy)], antipoison_rules()).unwrap();
        assert_eq!(
            answer_of(&srv, "good.test").await,
            Some((0, vec![1, 2, 3, 4]))
        );
        assert_eq!(
            answer_of(&srv, "bad.test").await,
            Some((0, vec![5, 6, 7, 8]))
        );
        assert_eq!(answer_of(&srv, "gone.test").await, Some((3, vec![])));
        let anon = chain_server(
            &[("proxy", proxy), ("direct", direct)],
            serde_json::json!([
                {"server": "nope"},
                {"action": "evaluate", "server": "direct"},
                {"action": "respond"}
            ]),
        )
        .unwrap();
        assert_eq!(
            answer_of(&anon, "good.test").await,
            Some((0, vec![1, 2, 3, 4]))
        );

        let srv = chain_server(
            &[("direct", dead_port().await), ("proxy", proxy)],
            antipoison_rules(),
        )
        .unwrap();
        assert_eq!(
            answer_of(&srv, "good.test").await,
            Some((0, vec![5, 6, 7, 8]))
        );
    }

    #[tokio::test]
    async fn match_response_rule_sets_test_ip_cidr_against_the_answer() {
        let direct = upstream(0, |n| match n {
            "bad.test" => Some([1, 2, 3, 9]),
            _ => Some([9, 9, 9, 9]),
        })
        .await;
        let proxy = upstream(0, |_| Some([5, 6, 7, 8])).await;
        let poison = RuleSetData::from_bytes(
            "poison",
            "source",
            br#"{"version":2,"rules":[{"ip_cidr":["1.2.3.0/24"]}]}"#,
        )
        .unwrap();
        let lan = RuleSetData::from_bytes(
            "lan",
            "source",
            br#"{"version":2,"rules":[{"ip_cidr":["10.7.0.0/16", "9.9.9.0/24"]}]}"#,
        )
        .unwrap();
        let sets = Arc::new(RuleSets::new(HashMap::from([
            ("poison".to_string(), Arc::new(poison)),
            ("lan".to_string(), Arc::new(lan)),
        ])));
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {"type": "udp", "tag": "direct", "server": "127.0.0.1", "server_port": direct},
                {"type": "udp", "tag": "proxy", "server": "127.0.0.1", "server_port": proxy}
            ],
            "rules": [
                {"action": "evaluate", "server": "direct", "tag": "ev"},
                {"match_response": "ev", "rule_set": ["lan"], "rule_set_ip_cidr_match_source": true,
                 "action": "predefined", "rcode": 5},
                {"match_response": "ev", "rule_set": ["poison"], "action": "route", "server": "proxy"},
                {"match_response": "ev", "action": "respond"}
            ],
            "final": "direct"
        }))
        .unwrap();
        let srv = DnsServer::from_config_with_deps(&cfg, None, None, sets, None).unwrap();
        assert_eq!(
            answer_of(&srv, "bad.test").await,
            Some((0, vec![5, 6, 7, 8]))
        );
        assert_eq!(
            answer_of(&srv, "good.test").await,
            Some((0, vec![9, 9, 9, 9]))
        );
        let from = |client: &'static str| {
            let srv = &srv;
            async move {
                let q = make_query(8, "good.test", QTYPE_A);
                srv.handle_query(&q, Some(client.parse().unwrap()))
                    .await
                    .unwrap()[3]
                    & 0x0F
            }
        };
        assert_eq!(from("10.7.0.1").await, 5);
        assert_eq!(from("192.168.1.1").await, 0);
    }

    #[tokio::test]
    async fn response_addresses_and_domains_of_one_rule_are_alternatives() {
        let up = upstream(0, |n| match n {
            "bad.test" => Some([1, 2, 3, 9]),
            _ => Some([9, 9, 9, 9]),
        })
        .await;
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": up}],
            "rules": [
                {"action": "evaluate", "server": "u", "tag": "ev"},
                {"match_response": "ev", "domain": ["named.test"], "ip_cidr": ["1.2.3.0/24"],
                 "action": "predefined", "rcode": 5},
                {"match_response": "ev", "action": "respond"}
            ],
            "final": "u"
        }))
        .unwrap();
        let srv = DnsServer::from_config_with_deps(&cfg, None, None, Arc::default(), None).unwrap();
        for (name, rcode) in [("bad.test", 5), ("named.test", 5), ("good.test", 0)] {
            let q = make_query(8, name, QTYPE_A);
            let reply = srv.handle_udp_query(&q, None).await.unwrap();
            assert_eq!(reply[3] & 0x0F, rcode, "{name}");
        }
    }

    #[tokio::test]
    async fn rule_set_entries_share_groups_with_dns_rules_and_see_the_transport() {
        let set = |rules: &str| {
            let raw = format!(r#"{{"version": 2, "rules": {rules}}}"#);
            Arc::new(RuleSetData::from_bytes("t", "source", raw.as_bytes()).unwrap())
        };
        let sets = Arc::new(RuleSets::new(HashMap::from([
            ("one".to_string(), set(r#"[{"domain": ["a.test"]}]"#)),
            (
                "two".to_string(),
                set(r#"[{"domain": ["a.test"]}, {"domain": ["c.test"]}]"#),
            ),
            (
                "stream".to_string(),
                set(r#"[{"network": "tcp", "domain": ["d.test"]}]"#),
            ),
            (
                "lan".to_string(),
                set(r#"[{"source_ip_cidr": ["10.7.0.0/16"], "domain": ["e.test"]}]"#),
            ),
        ])));
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": 9}],
            "rules": [
                {"query_type": [1], "domain": ["b.test"], "rule_set": ["one"], "action": "predefined", "rcode": 1},
                {"query_type": [28], "domain": ["b.test", "c.test"], "rule_set": ["two"], "action": "predefined", "rcode": 1},
                {"query_type": [16], "rule_set": ["stream"], "action": "predefined", "rcode": 1},
                {"query_type": [15], "rule_set": ["lan"], "source_ip_cidr": ["10.8.0.0/16"], "action": "predefined", "rcode": 1},
                {"action": "predefined", "rcode": 3}
            ],
            "final": "u"
        }))
        .unwrap();
        let srv = DnsServer::from_config_with_deps(&cfg, None, None, sets, None).unwrap();
        let hits = |qtype: u16, client: &'static str| {
            let srv = &srv;
            async move {
                let mut out = String::new();
                for name in ["a.test", "b.test", "c.test", "d.test", "e.test"] {
                    let q = make_query(8, name, qtype);
                    let client: IpAddr = client.parse().unwrap();
                    let udp = srv.handle_udp_query(&q, Some(client)).await.unwrap()[3] & 0x0F;
                    let tcp = srv.handle_tcp_query(&q, client).await.unwrap()[3] & 0x0F;
                    out.push(match (udp, tcp) {
                        (1, 1) => 'H',
                        (3, 1) => 'T',
                        (3, 3) => '-',
                        other => panic!("{other:?}"),
                    });
                }
                out
            }
        };
        assert_eq!(hits(1, "10.0.0.1").await, "HH---");
        assert_eq!(hits(28, "10.0.0.1").await, "--H--");
        assert_eq!(hits(16, "10.0.0.1").await, "---T-");
        assert_eq!(hits(15, "10.7.0.1").await, "----H");
        assert_eq!(hits(15, "10.8.0.1").await, "----H");
        assert_eq!(hits(15, "10.9.0.1").await, "-----");
    }

    fn resilient_rules() -> serde_json::Value {
        serde_json::json!([
            {"action": "evaluate", "server": "direct", "tag": "awgm-dns-rd"},
            {"action": "evaluate", "server": "proxy", "tag": "awgm-dns-rp"},
            {"match_response": "awgm-dns-rd", "response_rcode": "NOERROR", "race": true, "action": "respond"},
            {"match_response": "awgm-dns-rp", "response_rcode": "NOERROR", "race": true, "action": "respond"}
        ])
    }

    fn timed_server(port: u16, timeout: Option<&str>) -> DnsServer {
        let mut cfg = serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": port}],
            "final": "u"
        });
        if let Some(t) = timeout {
            cfg["timeout"] = serde_json::json!(t);
        }
        DnsServer::from_config(&serde_json::from_value(cfg).unwrap(), None, None).unwrap()
    }

    #[tokio::test]
    async fn dns_timeout_bounds_the_whole_exchange() {
        let port = upstream(900, |_| Some([1, 2, 3, 4])).await;
        let srv = timed_server(port, Some("300ms"));
        let started = Instant::now();
        let got = answer_of(&srv, "slow.test").await;
        assert!(started.elapsed() < Duration::from_millis(800));
        assert_ne!(got.map(|(_, a)| a), Some(vec![1, 2, 3, 4]));
    }

    #[tokio::test]
    async fn dns_timeout_covers_the_tcp_retry_after_a_truncated_answer() {
        let (udp, tcp) = udp_and_tcp_on_one_port().await;
        let sa = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                let (_, _, qend) = parse_dns_question(&buf[..n]).unwrap();
                let mut cut = build_address_response(&buf[..n], qend, QTYPE_A, &[1, 1, 1, 1]);
                cut[2] |= 0x02;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = udp.send_to(&cut, peer).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut c, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut lb = [0u8; 2];
                    c.read_exact(&mut lb).await.unwrap();
                    let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                    c.read_exact(&mut q).await.unwrap();
                    let (_, _, qend) = parse_dns_question(&q).unwrap();
                    let full = build_address_response(&q, qend, QTYPE_A, &[2, 2, 2, 2]);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = c.write_all(&(full.len() as u16).to_be_bytes()).await;
                    let _ = c.write_all(&full).await;
                });
            }
        });
        let srv = timed_server(sa.port(), Some("300ms"));
        let got = answer_of(&srv, "big.test").await;
        assert_ne!(got.map(|(_, a)| a), Some(vec![2, 2, 2, 2]));
    }

    #[tokio::test]
    async fn upstream_steps_use_the_exchange_budget() {
        let inner = DNS_TIMEOUT
            .scope(Duration::from_secs(25), async { upstream_timeout() })
            .await;
        assert_eq!(inner, Duration::from_secs(25));
        assert_eq!(upstream_timeout(), Duration::from_secs(10));
    }

    fn self_signed_server(alpn: &[u8]) -> rustls::ServerConfig {
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let cert = ibbur_crypto::tls::generate_self_signed_p256_cert(&key).unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let mut tls =
            rustls::ServerConfig::builder_with_provider(ibbur_crypto::tls::crypto_provider())
                .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.into()),
                )
                .unwrap();
        tls.alpn_protocols = vec![alpn.to_vec()];
        tls
    }

    const SELF_SIGNED_KEY_PIN: &str = "zpfsINQ2YaGbIVyy43ammNC0qiqltMeFTpFr0FCC/O4=";

    #[test]
    fn a_bad_tls_option_names_its_dns_server() {
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({"servers": [
            {"type": "local", "tag": "l"},
            {"type": "https", "tag": "d", "server": "192.0.2.1", "tls": {"min_version": "2"}}
        ]}))
        .unwrap();
        let err = DnsServer::from_config(&cfg, None, None).err().unwrap();
        assert_eq!(
            format!("{err:#}"),
            "initialize DNS server[1]: parse min_version: unknown tls version:2"
        );
    }

    #[tokio::test]
    async fn dns_over_tls_honours_alpn_versions_and_pins() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(self_signed_server(b"awgm-dot")));
        tokio::spawn(async move {
            loop {
                let (c, _) = l.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(c).await else {
                    continue;
                };
                let conn = tls.get_ref().1;
                let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
                tx.send((alpn, conn.protocol_version())).unwrap();
                let mut lb = [0u8; 2];
                tls.read_exact(&mut lb).await.unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                tls.read_exact(&mut q).await.unwrap();
                let (_, _, qend) = parse_dns_question(&q).unwrap();
                let rep = build_address_response(&q, qend, QTYPE_A, &[8, 8, 4, 4]);
                tls.write_all(&(rep.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                tls.write_all(&rep).await.unwrap();
                tls.flush().await.unwrap();
            }
        });
        let ask = async |pin: &str| {
            let cfg: DnsConfig = serde_json::from_value(serde_json::json!({"servers": [{
                "type": "tls", "tag": "d", "server": "127.0.0.1", "server_port": port,
                "tls": {
                    "alpn": "awgm-dot", "max_version": "1.2",
                    "certificate_public_key_sha256": [pin]
                }
            }]}))
            .unwrap();
            let srv = DnsServer::from_config(&cfg, None, None).unwrap();
            answer_of(&srv, "pin.test").await
        };
        assert_eq!(ask(SELF_SIGNED_KEY_PIN).await, Some((0, vec![8, 8, 4, 4])));
        assert_eq!(
            rx.recv().await.unwrap(),
            (
                Some(b"awgm-dot".to_vec()),
                Some(rustls::ProtocolVersion::TLSv1_2)
            )
        );
        assert_ne!(ask("AAAA").await, Some((0, vec![8, 8, 4, 4])));
    }

    fn doq_server(alpn: &[u8]) -> quinn::Endpoint {
        let tls = self_signed_server(alpn);
        let qcfg = quinn_proto::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        quinn::Endpoint::new(
            ibbur_crypto::quic_crypto::new_pure_endpoint_config().unwrap(),
            Some(quinn::ServerConfig::with_crypto(Arc::new(qcfg))),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    }

    struct RelayPkt(UdpSocket);

    impl PacketStream for RelayPkt {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, std::io::Result<usize>> {
            Box::pin(self.0.send(data))
        }
        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let (n, from) = self.0.recv_from(buf).await?;
                Ok((n, TargetAddr::Ip(from)))
            })
        }
    }

    struct UdpRelayOb {
        to: SocketAddr,
        seen: Mutex<Vec<TargetAddr>>,
        picked: Mutex<Option<String>>,
    }

    impl Outbound for UdpRelayOb {
        fn tag(&self) -> &str {
            "det"
        }
        fn kind(&self) -> &'static str {
            "Mock"
        }
        fn selected(&self) -> Option<String> {
            self.picked.lock().unwrap().clone()
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async { bail!("tcp not expected") })
        }
        fn dial_udp<'a>(
            &'a self,
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            self.seen.lock().unwrap().push(target.clone());
            Box::pin(async move {
                let s = UdpSocket::bind("127.0.0.1:0").await?;
                s.connect(self.to).await?;
                Ok(Box::new(RelayPkt(s)) as Box<dyn PacketStream>)
            })
        }
    }

    struct DetLookup(OutboundRef);

    impl OutboundLookup for DetLookup {
        fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
            (tag == "det").then(|| Arc::clone(&self.0))
        }
    }

    struct DoqVia {
        ob: Arc<UdpRelayOb>,
        srv: DnsServer,
        port: u16,
        _lookup: Arc<dyn OutboundLookup>,
    }

    fn doq_via_detour(server_alpn: &str, own_alpn: &[&str]) -> DoqVia {
        let server = doq_server(server_alpn.as_bytes());
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Some(inc) = server.accept().await {
                let Ok(conn) = inc.await else { continue };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut lb = [0u8; 2];
                    recv.read_exact(&mut lb).await.unwrap();
                    let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                    recv.read_exact(&mut q).await.unwrap();
                    let (_, _, qend) = parse_dns_question(&q).unwrap();
                    let rep = build_address_response(&q, qend, QTYPE_A, &[9, 9, 9, 9]);
                    send.write_all(&(rep.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&rep).await.unwrap();
                    send.finish().unwrap();
                }
            }
        });
        let ob = Arc::new(UdpRelayOb {
            to: SocketAddr::from(([127, 0, 0, 1], port)),
            seen: Mutex::new(Vec::new()),
            picked: Mutex::new(None),
        });
        let lookup: Arc<dyn OutboundLookup> = Arc::new(DetLookup(ob.clone()));
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "quic", "tag": "q", "server": "192.0.2.7", "server_port": port,
                "detour": "det", "tls": {"enabled": true, "alpn": own_alpn, "certificate_public_key_sha256": SELF_SIGNED_KEY_PIN}}],
            "final": "q"
        }))
        .unwrap();
        let srv = DnsServer::from_config_with_deps(
            &cfg,
            None,
            None,
            Arc::new(RuleSets::default()),
            Some(Arc::downgrade(&lookup)),
        )
        .unwrap();
        DoqVia {
            ob,
            srv,
            port,
            _lookup: lookup,
        }
    }

    #[tokio::test]
    async fn doq_with_a_detour_runs_quic_through_the_detour_outbound() {
        let DoqVia {
            ob,
            srv,
            port,
            _lookup,
        } = doq_via_detour("doq", &[]);
        let got = answer_of(&srv, "x.test").await;
        assert_eq!(got.map(|(_, a)| a), Some(vec![9, 9, 9, 9]));
        assert!(
            ob.seen
                .lock()
                .unwrap()
                .contains(&TargetAddr::Ip(SocketAddr::from(([192, 0, 2, 7], port))))
        );
    }

    #[tokio::test]
    async fn doq_offers_the_alpn_of_the_config() {
        let via = doq_via_detour("awgm-doq", &["awgm-doq"]);
        let got = answer_of(&via.srv, "x.test").await;
        assert_eq!(got.map(|(_, a)| a), Some(vec![9, 9, 9, 9]));
    }

    #[tokio::test]
    async fn a_pooled_doq_connection_is_dropped_when_the_detour_group_switches() {
        let via = doq_via_detour("doq", &[]);
        let dials_after = async |name: &str| {
            assert!(answer_of(&via.srv, name).await.is_some());
            via.ob.seen.lock().unwrap().len()
        };
        *via.ob.picked.lock().unwrap() = Some("a".into());
        assert_eq!(dials_after("one.test").await, 1);
        assert_eq!(dials_after("two.test").await, 1);
        *via.ob.picked.lock().unwrap() = Some("b".into());
        assert_eq!(dials_after("three.test").await, 2);
        assert_eq!(dials_after("four.test").await, 2);
    }

    #[test]
    fn doq_and_doh3_with_a_detour_are_accepted() {
        let lookup: Arc<dyn OutboundLookup> = Arc::new(DetLookup(Arc::new(UdpRelayOb {
            to: "127.0.0.1:1".parse().unwrap(),
            seen: Mutex::new(Vec::new()),
            picked: Mutex::new(None),
        })));
        for server in [
            serde_json::json!({"type": "h3", "tag": "h", "server": "192.0.2.7", "detour": "det"}),
            serde_json::json!({"tag": "h", "address": "h3://192.0.2.7/dns-query", "detour": "det"}),
            serde_json::json!({"tag": "h", "address": "quic://192.0.2.7", "detour": "det"}),
        ] {
            let cfg: DnsConfig =
                serde_json::from_value(serde_json::json!({"servers": [server], "final": "h"}))
                    .unwrap();
            DnsServer::from_config_with_deps(
                &cfg,
                None,
                None,
                Arc::new(RuleSets::default()),
                Some(Arc::downgrade(&lookup)),
            )
            .unwrap();
        }
    }

    async fn counting_upstream() -> (u16, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let port = upstream(300, move |_| {
            Some(if h.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                [1, 1, 1, 1]
            } else {
                [2, 2, 2, 2]
            })
        })
        .await;
        (port, hits)
    }

    fn optimistic_server(port: u16, optimistic: Option<serde_json::Value>) -> Arc<DnsServer> {
        let mut cfg = serde_json::json!({
            "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": port}],
            "final": "u"
        });
        if let Some(o) = optimistic {
            cfg["optimistic"] = o;
        }
        DnsServer::from_config(&serde_json::from_value(cfg).unwrap(), None, None)
            .unwrap()
            .shared()
    }

    fn age_cache(srv: &DnsServer, by: Duration) {
        for (_, v) in srv.cache.as_ref().unwrap().lock().unwrap().iter_mut() {
            v.expires_at = Instant::now() - by;
        }
    }

    struct CacheDir(std::path::PathBuf);

    impl CacheDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("ibbur-dns-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn file(&self) -> Arc<CacheFile> {
            Arc::new(CacheFile::new(self.0.join("cache.db")))
        }
    }

    impl Drop for CacheDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_stored_answer_outlives_a_restart_with_the_time_it_has_left() {
        let dir = CacheDir::new("restart");
        let (port, hits) = counting_upstream().await;
        let srv = optimistic_server(port, None);
        let cache = srv.persist_cache(dir.file()).unwrap();
        ask(&srv).await;
        for (_, v) in srv.cache.as_ref().unwrap().lock().unwrap().iter_mut() {
            v.expires_at = Instant::now() + Duration::from_secs(100);
        }
        drop(srv);
        cache.save();
        let srv = optimistic_server(port, None);
        srv.persist_cache(dir.file());
        let (a, ttl, _) = ask(&srv).await;
        assert_eq!(a, vec![1, 1, 1, 1]);
        assert!((97..=100).contains(&ttl), "{ttl}");
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_stored_answer_past_its_ttl_comes_back_only_inside_the_optimistic_window() {
        let minute = Some(serde_json::json!({"enabled": true, "timeout": "60s"}));
        for (age, before, after, want) in [
            (30, &minute, &minute, vec![1, 1, 1, 1]),
            (30, &minute, &None, vec![2, 2, 2, 2]),
            (
                90,
                &minute,
                &Some(serde_json::json!(true)),
                vec![2, 2, 2, 2],
            ),
        ] {
            let dir = CacheDir::new("stale");
            let (port, _) = counting_upstream().await;
            let srv = optimistic_server(port, before.clone());
            let cache = srv.persist_cache(dir.file()).unwrap();
            ask(&srv).await;
            age_cache(&srv, Duration::from_secs(age));
            cache.save();
            let srv = optimistic_server(port, after.clone());
            srv.persist_cache(dir.file());
            for (_, v) in srv.cache.as_ref().unwrap().lock().unwrap().iter() {
                assert!(v.expires_at <= Instant::now() - Duration::from_secs(age));
            }
            assert_eq!(ask(&srv).await.0, want, "{age} {after:?}");
        }
    }

    #[tokio::test]
    async fn a_flushed_cache_is_gone_from_the_file_too() {
        let dir = CacheDir::new("flush");
        let (port, _) = counting_upstream().await;
        let srv = optimistic_server(port, None);
        let cache = srv.persist_cache(dir.file()).unwrap();
        ask(&srv).await;
        cache.save();
        srv.clear_cache();
        let srv = optimistic_server(port, None);
        srv.persist_cache(dir.file());
        assert_eq!(ask(&srv).await.0, vec![2, 2, 2, 2]);
    }

    fn put_reply(srv: &DnsServer, tag: &str, name: &str, ecs: Option<&str>) {
        srv.cache.as_ref().unwrap().lock().unwrap().put(
            (
                tag.to_string(),
                name.to_string(),
                QTYPE_A,
                ecs.map(|e| parse_edns_client_subnet(e).unwrap()),
            ),
            CachedDnsReply {
                wire: vec![7; 20],
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
    }

    fn cached_keys(srv: &DnsServer) -> Vec<DnsCacheKey> {
        let cache = srv.cache.as_ref().unwrap().lock().unwrap();
        cache.iter().map(|(k, _)| k.clone()).collect()
    }

    #[test]
    fn stored_answers_keep_their_subnet_and_order_and_local_servers_are_left_out() {
        let dir = CacheDir::new("keys");
        let server = || {
            let cfg = serde_json::json!({"servers": [
                {"type": "udp", "tag": "u", "server": "127.0.0.1"},
                {"type": "local", "tag": "sys"}
            ]});
            DnsServer::from_config(&serde_json::from_value(cfg).unwrap(), None, None).unwrap()
        };
        let srv = server();
        let cache = srv.persist_cache(dir.file()).unwrap();
        put_reply(&srv, "u", "a.test", Some("192.0.2.0/24"));
        put_reply(&srv, "u", "a.test", Some("2001:db8::/56"));
        put_reply(&srv, "u", "a.test", None);
        let want = cached_keys(&srv);
        put_reply(&srv, "sys", "a.test", None);
        put_reply(&srv, "__local__", "a.test", None);
        cache.save();
        let srv = server();
        srv.persist_cache(dir.file());
        assert_eq!(want.len(), 3);
        assert_eq!(cached_keys(&srv), want);
    }

    #[test]
    fn a_cut_or_foreign_snapshot_is_ignored() {
        let dir = CacheDir::new("cut");
        let srv = optimistic_server(1, None);
        let cache = srv.persist_cache(dir.file()).unwrap();
        put_reply(&srv, "u", "a.test", Some("192.0.2.0/24"));
        cache.save();
        let whole = dir.file().get("dns_cache", "replies").unwrap();
        let loaded = |bytes: &[u8]| {
            dir.file().put("dns_cache", "replies", bytes).unwrap();
            let srv = optimistic_server(1, None);
            srv.persist_cache(dir.file());
            cached_keys(&srv).len()
        };
        assert_eq!(loaded(&whole), 1);
        for cut in 0..whole.len() {
            assert_eq!(loaded(&whole[..cut]), 0, "{cut}");
        }
        let expires = whole.len() - 20 - 4 - 8;
        for secs in [u64::MAX, i64::MAX as u64, 1 << 40] {
            let mut far = whole.clone();
            far[expires..expires + 8].copy_from_slice(&secs.to_be_bytes());
            assert_eq!(loaded(&far), 0, "{secs}");
        }
        for (_, v) in srv.cache.as_ref().unwrap().lock().unwrap().iter_mut() {
            v.wire.truncate(11);
        }
        cache.save();
        let headless = dir.file().get("dns_cache", "replies").unwrap();
        assert_eq!(loaded(&headless), 0);
    }

    async fn ask(srv: &DnsServer) -> (Vec<u8>, u32, Duration) {
        let t = Instant::now();
        let r = srv
            .handle_query(&make_query(7, "opt.test", QTYPE_A), None)
            .await
            .unwrap();
        (r[r.len() - 4..].to_vec(), reply_ttl(&r), t.elapsed())
    }

    #[tokio::test]
    async fn optimistic_serves_a_stale_answer_at_once_and_refreshes_it_once() {
        let (port, hits) = counting_upstream().await;
        let srv = optimistic_server(port, Some(serde_json::json!(true)));
        assert_eq!(ask(&srv).await.0, vec![1, 1, 1, 1]);
        age_cache(&srv, Duration::from_secs(60));
        let (a, ttl, took) = ask(&srv).await;
        assert_eq!((a, ttl), (vec![1, 1, 1, 1], 1));
        assert!(took < Duration::from_millis(150), "{took:?}");
        assert_eq!(ask(&srv).await.0, vec![1, 1, 1, 1]);
        tokio::time::sleep(Duration::from_millis(700)).await;
        let (a, _, took) = ask(&srv).await;
        assert_eq!(a, vec![2, 2, 2, 2]);
        assert!(took < Duration::from_millis(150), "{took:?}");
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 2);
    }

    #[tokio::test]
    async fn without_optimistic_an_expired_answer_is_fetched_again() {
        let (port, _) = counting_upstream().await;
        let srv = optimistic_server(port, None);
        ask(&srv).await;
        age_cache(&srv, Duration::from_secs(60));
        assert_eq!(ask(&srv).await.0, vec![2, 2, 2, 2]);
    }

    #[tokio::test]
    async fn optimistic_timeout_bounds_how_stale_an_answer_may_be() {
        let (port, _) = counting_upstream().await;
        let srv = optimistic_server(
            port,
            Some(serde_json::json!({"enabled": true, "timeout": "10s"})),
        );
        ask(&srv).await;
        age_cache(&srv, Duration::from_secs(11));
        assert_eq!(ask(&srv).await.0, vec![2, 2, 2, 2]);
        let srv = optimistic_server(port, Some(serde_json::json!(true)));
        ask(&srv).await;
        age_cache(&srv, Duration::from_secs(3 * 24 * 3600 - 60));
        assert_eq!(ask(&srv).await.1, 1);
    }

    #[test]
    fn optimistic_conflicts_with_disable_cache() {
        let cfg = serde_json::json!({"servers": [{"type": "local", "tag": "l"}],
            "optimistic": true, "disable_cache": true});
        let err = DnsServer::from_config(&serde_json::from_value(cfg).unwrap(), None, None)
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "`optimistic` is conflict with `disable_cache`"
        );
        for off in [
            serde_json::json!(false),
            serde_json::json!({"enabled": false}),
        ] {
            let cfg = serde_json::json!({"servers": [{"type": "local", "tag": "l"}],
                "optimistic": off, "disable_cache": true});
            DnsServer::from_config(&serde_json::from_value(cfg).unwrap(), None, None).unwrap();
        }
    }

    fn rr(name: &[u8], ty: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut v = name.to_vec();
        v.extend_from_slice(&ty.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&ttl.to_be_bytes());
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    #[test]
    fn resolv_conf_is_read_like_the_reference() {
        let conf = |text: &str, listen: Option<&str>| {
            let c = parse_resolv_conf(text, listen.map(|l| l.parse().unwrap()));
            let servers: Vec<_> = c.servers.iter().map(|s| s.to_string()).collect();
            (
                servers.join(" "),
                c.references_self,
                c.timeout.as_secs(),
                c.attempts,
            )
        };
        let plain = |s: &str| (s.to_string(), false, 5, 2);
        for empty in ["", "search lan\n", "nameserver\n", "nameserver dns.lan\n"] {
            assert_eq!(conf(empty, None), plain("127.0.0.1:53 [::1]:53"));
        }
        assert_eq!(
            conf(
                "#nameserver 9.9.9.1\n;nameserver 9.9.9.2\nnameserversx 9.9.9.3\n\
                 nameserver 192.0.2.1 # x\n nameserver\t2001:db8::1\n\
                 nameserver 192.0.2.3\nnameserver 192.0.2.4\n",
                None
            ),
            plain("192.0.2.1:53 [2001:db8::1]:53 192.0.2.3:53")
        );
        assert_eq!(
            conf(
                "nameserver 192.0.2.1\noptions rotate timeout:1 attempts:3\n",
                None
            ),
            ("192.0.2.1:53".into(), false, 1, 3)
        );
        assert_eq!(
            conf(
                "options timeout:0 attempts:-4\noptions timeout:x attempts:\n",
                None
            ),
            ("127.0.0.1:53 [::1]:53".into(), false, 1, 1)
        );
        assert_eq!(conf("", Some("[::]:53")), (String::new(), true, 5, 2));
        assert_eq!(
            conf("", Some("127.0.0.1:53")),
            ("[::1]:53".into(), true, 5, 2)
        );
        assert_eq!(
            conf(
                "nameserver 127.0.0.1\nnameserver 192.0.2.1\n",
                Some("0.0.0.0:53")
            ),
            ("192.0.2.1:53".into(), true, 5, 2)
        );
    }

    #[test]
    fn hosts_names_are_answered_without_an_upstream() {
        let hosts = "127.0.0.1 localhost\n#192.0.2.9 nas.lan\n192.0.2.1 other NAS.lan. # nas2\n\
                     bogus nas.lan\n2001:db8::1 nas.lan\n192.0.2.2\tnas.lan\n192.0.2.7 v4.lan\n";
        let ask = |name: &str, qtype| answer_from_hosts(hosts, &make_query(3, name, qtype));
        let r = ask("Nas.Lan", QTYPE_A).unwrap();
        assert_eq!(
            extract_dns_answer_ips(&r, QTYPE_A),
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse().unwrap()
            ]
        );
        assert_eq!((&r[..4], ttls(&r)), (&[0, 3, 0x85, 0x80][..], vec![600; 2]));
        let r = ask("nas.lan", QTYPE_AAAA).unwrap();
        assert_eq!(
            extract_dns_answer_ips(&r, QTYPE_AAAA),
            ["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert!(ttls(&ask("v4.lan", QTYPE_AAAA).unwrap()).is_empty());
        assert!(ask("nas2", QTYPE_A).is_none());
        assert!(ask("lan", QTYPE_A).is_none());
        assert!(ask("nas.lan", 65).is_none());
    }

    #[tokio::test]
    async fn a_hosts_server_answers_from_its_table_then_its_files() {
        let dir = std::env::temp_dir().join(format!("ibbur-hosts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (one, two) = (dir.join("one"), dir.join("two"));
        std::fs::write(&one, "192.0.2.1 a.test\n192.0.2.2 b.test\n").unwrap();
        std::fs::write(&two, "192.0.2.3 b.test\n2001:db8::3 c.test\n").unwrap();
        let server = |body: serde_json::Value| {
            let cfg = serde_json::from_value(serde_json::json!({"servers": [body]})).unwrap();
            DnsServer::from_config(&cfg, None, None)
        };
        let srv = server(
            serde_json::json!({"type": "hosts", "tag": "h", "path": [one, two],
            "predefined": {"A.Test.": "192.0.2.9", "d.test": ["192.0.2.4", "2001:db8::4"], "e.test": []}}),
        );
        let srv = srv.unwrap();
        let ask = async |name: &str, qtype| {
            let r = srv.handle_query(&make_query(1, name, qtype), None).await;
            let r = r.unwrap();
            let ips = extract_dns_answer_ips(&r, qtype);
            (
                r[3],
                ips.iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };
        for (name, qtype, want) in [
            ("a.test", QTYPE_A, (0x80, "192.0.2.9")),
            ("a.test", QTYPE_AAAA, (0x80, "")),
            ("b.test", QTYPE_A, (0x80, "192.0.2.2")),
            ("c.test", QTYPE_AAAA, (0x80, "2001:db8::3")),
            ("c.test", QTYPE_A, (0x80, "")),
            ("d.test", QTYPE_AAAA, (0x80, "2001:db8::4")),
            ("e.test", QTYPE_A, (0x80, "")),
            ("f.test", QTYPE_A, (3, "")),
            ("a.test", 16, (3, "")),
        ] {
            assert_eq!(
                ask(name, qtype).await,
                (want.0, want.1.to_string()),
                "{name} {qtype}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
        let bad = serde_json::json!({"type": "hosts", "tag": "h", "predefined": {"a": "zz"}});
        assert!(server(bad).is_err());
        let system = server(serde_json::json!({"type": "hosts", "tag": "h"})).unwrap();
        let r = system
            .handle_query(&make_query(1, "localhost", QTYPE_A), None)
            .await;
        assert!(r.unwrap().ends_with(&[127, 0, 0, 1]));
    }

    #[tokio::test]
    async fn local_server_reads_the_hosts_file() {
        let cfg: DnsConfig =
            serde_json::from_value(serde_json::json!({"servers": [{"type": "local", "tag": "l"}]}))
                .unwrap();
        let srv = DnsServer::from_config(&cfg, None, None).unwrap();
        let q = make_query(1, "localhost", QTYPE_A);
        let r = srv.handle_query(&q, None).await.unwrap();
        assert_eq!(&r[r.len() - 4..], &[127, 0, 0, 1]);
        assert!(r[2] == 0x85 && ttls(&r).iter().all(|t| *t == 600));
    }

    #[tokio::test]
    async fn a_silent_system_resolver_is_skipped_and_retried() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let conf = SystemDns {
            servers: vec![silent.local_addr().unwrap(), live.local_addr().unwrap()],
            references_self: false,
            timeout: Duration::from_millis(200),
            attempts: 2,
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            live.recv_from(&mut buf).await.unwrap();
            let (n, peer) = live.recv_from(&mut buf).await.unwrap();
            let reply = build_address_response(&buf[..n], n, QTYPE_A, &[192, 0, 2, 5]);
            live.send_to(&reply, peer).await.unwrap();
        });
        let q = make_query(4, "x.test", QTYPE_A);
        let mark = SockMark::default();
        let r = exchange_local(&conf, &q, &mark).await.unwrap();
        assert_eq!(&r[r.len() - 4..], &[192, 0, 2, 5]);
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            silent.try_recv_from(&mut buf).unwrap();
        }
        assert!(silent.try_recv_from(&mut buf).is_err());
        let none = SystemDns {
            servers: vec![],
            ..conf
        };
        let err = exchange_local(&none, &q, &mark).await.unwrap_err();
        assert_eq!(err.to_string(), "no local DNS resolvers available");
    }

    #[tokio::test]
    async fn malformed_and_discovery_queries_never_reach_an_upstream() {
        let (srv, hits) = fixed_upstream(msg(0, [&[a_rr(60)], &[], &[]])).await;
        let q = make_query(0x0102, "ttl.test", QTYPE_A);
        let mut two = [&q[..], &q[12..]].concat();
        let end = two.len();
        two[5] = 2;
        two[11] = 1;
        two.extend(opt_rr(1232, 0, &[]));
        let r = srv.handle_query(&two, None).await.unwrap();
        assert_eq!(
            (&r[..12], &r[12..]),
            (&[1, 2, 0x80, 1, 0, 2, 0, 0, 0, 0, 0, 0][..], &two[12..end])
        );
        let mut none = q[..12].to_vec();
        none[5] = 0;
        let r = srv.handle_query(&none, None).await.unwrap();
        assert_eq!(r, [1, 2, 0x80, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut short_extra = with_extra(q.clone(), &[opt_rr(1232, 0, &[])]);
        short_extra.pop();
        for bad in [&[0xff; 40][..], &q[..q.len() - 1], &short_extra, &q[..11]] {
            assert!(srv.handle_query(bad, None).await.is_none());
        }
        for (rd, flags) in [(0, 0x80), (1, 0x81)] {
            let mut q = make_query(7, "_DNS.resolver.arpa", 64);
            q[2] = rd;
            let r = srv.handle_query(&q, None).await.unwrap();
            assert_eq!((&r[..4], &r[4..]), (&[0, 7, flags, 0x80][..], &q[4..]));
        }
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 0);
        for (name, qtype) in [
            ("_dns.resolver.arpa", QTYPE_A),
            ("_dnsx.arpa", 64),
            ("x._dns.arpa", 64),
            ("_dns", 64),
        ] {
            srv.handle_query(&make_query(8, name, qtype), None).await;
        }
        let mut counted = make_query(9, "counted.test", QTYPE_A);
        counted[11] = 1;
        assert!(srv.handle_query(&counted, None).await.is_some());
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 5);
    }

    #[test]
    fn a_pointer_into_a_removed_hint_is_left_alone() {
        let mut hint = vec![0, 1, 0, 0, 6];
        hint.extend_from_slice(&400u16.to_be_bytes());
        hint.extend_from_slice(&[1; 400]);
        let mut p = msg(0, [&[rr(&[0xC0, 12], 65, 60, &hint)], &[], &[]]);
        p[7] = 2;
        p.extend(rr(&[0xC0, 0xFF], 1, 60, &[1, 2, 3, 4]));
        drop_address_hint(&mut p, SVCB_IPV6HINT);
        let mut want = msg(0, [&[rr(&[0xC0, 12], 65, 60, &[0, 1, 0])], &[], &[]]);
        want[7] = 2;
        want.extend(rr(&[0xC0, 0xFF], 1, 60, &[1, 2, 3, 4]));
        assert_eq!(p, want);
    }

    #[tokio::test]
    async fn https_answers_lose_the_address_hints_of_the_unused_family() {
        let param = |key: u16, v: &[u8]| {
            [&key.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat()
        };
        let svcb = |params: &[Vec<u8>]| [&[0, 1, 1, b't', 0][..], &params.concat()].concat();
        let (alpn, v4, v6, ech) = (
            param(1, b"\x02h2"),
            param(4, &[192, 0, 2, 1]),
            param(6, &[7; 32]),
            param(9, b"x"),
        );
        let build = |params: &[Vec<u8>]| {
            let mut p = msg(0, [&[], &[], &[]]);
            p[7] = 3;
            p[9] = 3;
            p[11] = 1;
            p.extend(rr(&[0xC0, 12], 65, 60, &svcb(params)));
            let cname_at = p.len();
            p.extend(rr(&[0xC0, 12], 5, 60, b"\x03cdn\xC0\x0C"));
            let cdn = 0xC000 | (cname_at + 12) as u16;
            let to_cdn = cdn.to_be_bytes();
            p.extend(rr(&to_cdn, 65, 60, &svcb(params)));
            let mut soa = [&to_cdn[..], &to_cdn].concat();
            soa.extend([0; 20]);
            p.extend(rr(&to_cdn, 6, 60, &soa));
            p.extend(rr(&[0xC0, 12], 5, 60, &to_cdn));
            p.extend(rr(&[0xC0, 12], 15, 60, &[&[0, 9][..], &to_cdn].concat()));
            p.extend(rr(b"\x02\xC3\xBF\x00", 1, 60, &[1, 2, 3, 4]));
            p
        };
        let all = [alpn.clone(), v4.clone(), v6.clone(), ech.clone()];
        for (strategy, want) in [
            ("ipv4_only", vec![alpn.clone(), v4, ech.clone()]),
            ("ipv6_only", vec![alpn, v6, ech]),
            ("prefer_ipv4", all.to_vec()),
        ] {
            let (port, _) = raw_upstream(build(&all)).await;
            let cfg = serde_json::from_value(serde_json::json!({
                "servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": port}],
                "strategy": strategy
            }))
            .unwrap();
            let srv = DnsServer::from_config(&cfg, None, None).unwrap();
            let q = make_query(9, "ttl.test", 65);
            for _ in 0..2 {
                let mut r = srv.handle_query(&q, None).await.unwrap();
                set_reply_ttl(&mut r, 60);
                assert_eq!(r[q.len()..], build(&want)[q.len()..], "{strategy}");
            }
        }
    }

    fn msg(rcode: u8, sections: [&[Vec<u8>]; 3]) -> Vec<u8> {
        let mut p = make_query(9, "ttl.test", QTYPE_A);
        p[2] = 0x81;
        p[3] = 0x80 | rcode;
        for (i, records) in sections.iter().enumerate() {
            p[7 + 2 * i] = records.len() as u8;
            p.extend(records.concat());
        }
        p
    }

    fn a_rr(ttl: u32) -> Vec<u8> {
        rr(&[0xC0, 12], 1, ttl, &[192, 0, 2, 1])
    }

    fn soa_rr(ttl: u32, minimum: u32) -> Vec<u8> {
        let mut rdata = b"\x00\x00".to_vec();
        for n in [11, 12, 13, 14, minimum] {
            rdata.extend_from_slice(&n.to_be_bytes());
        }
        rr(&[0xC0, 12], 6, ttl, &rdata)
    }

    fn ttls(pkt: &[u8]) -> Vec<u32> {
        let (_, sections) = rr_spans(pkt).unwrap();
        sections
            .iter()
            .flatten()
            .map(|r| u32::from_be_bytes(pkt[r.1 + 4..r.1 + 8].try_into().unwrap()))
            .collect()
    }

    #[test]
    fn reply_ttl_is_the_smallest_nonzero_one_or_the_soa_minimum() {
        let ns = |ttl| rr(&[0xC0, 12], 2, ttl, b"\x00");
        let opt = opt_rr(1232, 0x8000, &[]);
        for (sections, want) in [
            (
                [vec![a_rr(300)], vec![ns(60)], vec![a_rr(20), opt.clone()]],
                20,
            ),
            ([vec![a_rr(300)], vec![ns(60)], vec![opt.clone()]], 60),
            ([vec![a_rr(0), a_rr(90)], vec![], vec![]], 90),
            ([vec![a_rr(90), a_rr(0)], vec![], vec![]], 90),
            ([vec![a_rr(0)], vec![], vec![]], 0),
            ([vec![a_rr(100)], vec![soa_rr(900, 5)], vec![]], 100),
            ([vec![], vec![soa_rr(900, 45)], vec![]], 45),
            ([vec![], vec![soa_rr(30, 45)], vec![]], 30),
            ([vec![], vec![ns(7), soa_rr(900, 45)], vec![a_rr(3)]], 45),
            ([vec![], vec![soa_rr(900, 0)], vec![]], 0),
            ([vec![], vec![ns(70)], vec![]], 70),
            ([vec![], vec![], vec![opt]], 0),
        ] {
            let p = msg(0, [&sections[0], &sections[1], &sections[2]]);
            assert_eq!(reply_ttl(&p), want, "{:?}", ttls(&p));
        }
        assert_eq!(reply_ttl(&msg(0, [&[a_rr(9)], &[], &[]])[..40]), 0);
    }

    async fn fixed_upstream(reply: Vec<u8>) -> (DnsServer, Arc<AtomicUsize>) {
        let (port, hits) = raw_upstream(reply).await;
        let srv = chain_server(&[("u", port)], serde_json::json!([])).unwrap();
        (srv, hits)
    }

    async fn raw_upstream(reply: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let h = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_, peer)) = sock.recv_from(&mut buf).await {
                h.fetch_add(1, AtomicOrdering::SeqCst);
                let mut r = reply.clone();
                r[..2].copy_from_slice(&buf[..2]);
                let _ = sock.send_to(&r, peer).await;
            }
        });
        (port, hits)
    }

    fn cached_for(srv: &DnsServer) -> Option<u64> {
        let cache = srv.cache.as_ref().unwrap().lock().unwrap();
        cache
            .iter()
            .next()
            .map(|(_, v)| (v.expires_at - Instant::now()).as_secs())
    }

    #[tokio::test]
    async fn every_record_carries_the_reply_ttl() {
        let reply = msg(
            0,
            [
                &[a_rr(300), a_rr(200)],
                &[rr(&[0xC0, 12], 2, 100, b"\x00")],
                &[a_rr(150), opt_rr(1232, 0, &[])],
            ],
        );
        let (srv, hits) = fixed_upstream(reply).await;
        let q = with_extra(make_query(1, "ttl.test", QTYPE_A), &[opt_rr(1232, 0, &[])]);
        let r = srv.handle_query(&q, None).await.unwrap();
        assert_eq!(ttls(&r), [100, 100, 100, 100, 0]);
        for (left_ms, want) in [(42_500, 42), (900, 0)] {
            for (_, v) in srv.cache.as_ref().unwrap().lock().unwrap().iter_mut() {
                v.expires_at = Instant::now() + Duration::from_millis(left_ms);
            }
            let r = srv.handle_query(&q, None).await.unwrap();
            assert_eq!(ttls(&r), [want, want, want, want, 0]);
        }
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test]
    async fn answers_are_cached_for_exactly_their_ttl() {
        for (reply, want) in [
            (msg(0, [&[a_rr(2)], &[], &[]]), Some(2)),
            (msg(0, [&[a_rr(86_400)], &[], &[]]), Some(86_400)),
            (msg(3, [&[], &[soa_rr(900, 600)], &[]]), Some(600)),
            (msg(0, [&[], &[soa_rr(900, 2)], &[]]), Some(2)),
            (msg(0, [&[a_rr(0)], &[], &[]]), None),
            (msg(3, [&[], &[], &[]]), None),
            (msg(2, [&[a_rr(50)], &[], &[]]), None),
        ] {
            let (srv, _) = fixed_upstream(reply.clone()).await;
            let q = make_query(1, "ttl.test", QTYPE_A);
            srv.handle_query(&q, None).await.unwrap();
            let by_query = cached_for(&srv);
            let (srv, _) = fixed_upstream(reply).await;
            let _ = srv.resolve_server_qtype(Some(0), "ttl.test", QTYPE_A).await;
            for got in [by_query, cached_for(&srv)] {
                assert_eq!(got.map(|s| s + 1), want);
            }
        }
    }

    #[tokio::test]
    async fn synthesized_replies_carry_the_reference_flags_and_ttl() {
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".into(),
                inet6_range: "fc00::/18".into(),
            })
            .unwrap(),
        );
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [
                {"type": "udp", "tag": "u", "server": "127.0.0.1"},
                {"type": "fakeip", "tag": "f", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
            ],
            "rules": [
                {"domain": ["no.test"], "action": "reject"},
                {"domain": ["f.test"], "server": "f"}
            ],
            "final": "u"
        }))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, Some(pool), None).unwrap();
        for qtype in [QTYPE_A, QTYPE_AAAA] {
            let mut q = make_query(1, "f.test", qtype);
            q[2] = 0;
            let r = srv.handle_query(&q, None).await.unwrap();
            assert_eq!((&r[2..4], ttls(&r)), (&[0x85, 0x80][..], vec![600]));
        }
        let q = make_query(1, "no.test", QTYPE_A);
        let r = srv.handle_query(&q, None).await.unwrap();
        assert_eq!((&r[2..4], r.len()), (&[0x80, 5][..], q.len()));
    }

    #[test]
    fn answer_records_are_written_like_miekg_dns() {
        let mut p = vec![0, 7, 0x81, 0x80, 0, 1, 0, 6, 0, 1, 0, 2];
        p.extend_from_slice(b"\x01a\x04test\x00\x00\x01\x00\x01");
        let at = [0xC0, 12];
        p.extend(rr(&at, 5, 300, b"\x03cdn\xC0\x0E"));
        p.extend(rr(&at, 1, 60, &[198, 18, 0, 2]));
        p.extend(rr(
            &at,
            28,
            60,
            &[0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        ));
        p.extend(rr(&at, 16, 10, b"\x05hi \"x\x02yo"));
        p.extend(rr(&at, 15, 10, &[0, 10, 2, b'm', b'x', 0xC0, 14]));
        p.extend(rr(&at, 65280, 10, b"abc"));
        p.extend(rr(
            b"\x00",
            6,
            900,
            &[
                &b"\x02ns\x00\x04root\x00"[..],
                &1u32.to_be_bytes(),
                &2u32.to_be_bytes(),
                &3u32.to_be_bytes(),
                &4u32.to_be_bytes(),
                &5u32.to_be_bytes(),
            ]
            .concat(),
        ));
        p.extend(rr(b"\x00", 41, 0, b""));
        p.extend(rr(b"\x04a'$\x01\x00", 1, 7, &[1, 2, 3, 4]));
        assert_eq!(
            rr_log_lines(&p),
            vec![
                "CNAME a.test. 300 IN CNAME cdn.test.",
                "A a.test. 60 IN A 198.18.0.2",
                "AAAA a.test. 60 IN AAAA fc00::2",
                "TXT a.test. 10 IN TXT \"hi \\\"x\" \"yo\"",
                "MX a.test. 10 IN MX 10 mx.test.",
                "TYPE65280 a.test. 10 IN TYPE65280 \\# 3 616263",
                "SOA . 900 IN SOA ns. root. 1 2 3 4 5",
                "A a\\'$\\001. 7 IN A 1.2.3.4",
            ]
        );
        assert!(rr_log_lines(&p[..p.len() - 3]).is_empty());
    }

    struct DnsCapture(Mutex<Vec<(log::Level, String)>>);

    impl log::Log for DnsCapture {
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

    fn dns_logs(needle: &str) -> Vec<String> {
        dns_logs_at(log::Level::Info, needle)
    }

    fn dns_logs_at(level: log::Level, needle: &str) -> Vec<String> {
        static CAP: std::sync::OnceLock<&'static DnsCapture> = std::sync::OnceLock::new();
        let cap = CAP.get_or_init(|| {
            let cap: &'static DnsCapture = Box::leak(Box::new(DnsCapture(Default::default())));
            let _ = log::set_logger(cap);
            log::set_max_level(log::LevelFilter::Trace);
            cap
        });
        cap.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, m)| *l == level && m.contains(needle))
            .map(|(_, m)| m.clone())
            .collect()
    }

    #[tokio::test]
    async fn answers_are_logged_as_exchanged_cached_optimistic_and_refreshed() {
        dns_logs("");
        let port = upstream(0, |_| Some([1, 2, 3, 4])).await;
        let srv = optimistic_server(port, Some(serde_json::json!(true)));
        let q = make_query(7, "logged.test", QTYPE_A);
        srv.handle_query(&q, None).await.unwrap();
        srv.handle_query(&q, None).await.unwrap();
        age_cache(&srv, Duration::from_secs(60));
        srv.handle_query(&q, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            dns_logs(" logged.test."),
            vec![
                "dns: exchanged A logged.test. 600 IN A 1.2.3.4",
                "dns: cached A logged.test. 599 IN A 1.2.3.4",
                "dns: optimistic A logged.test. 1 IN A 1.2.3.4",
                "dns: refreshed A logged.test. 600 IN A 1.2.3.4",
            ]
        );
        assert_eq!(
            dns_logs_at(log::Level::Debug, " logged.test"),
            vec![
                "dns: exchange logged.test. IN A",
                "dns: exchanged logged.test NOERROR 600",
                "dns: exchange logged.test. IN A",
                "dns: cached logged.test NOERROR 599",
                "dns: exchange logged.test. IN A",
                "dns: optimistic logged.test NOERROR",
                "dns: refreshed logged.test NOERROR 600",
            ]
        );
    }

    #[tokio::test]
    async fn fakeip_answers_are_logged_as_exchanged() {
        dns_logs("");
        let pool = Arc::new(
            FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".into(),
                inet6_range: "fc00::/18".into(),
            })
            .unwrap(),
        );
        let cfg: DnsConfig = serde_json::from_value(serde_json::json!({
            "servers": [{"type": "fakeip", "tag": "f"}], "final": "f"
        }))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, Some(pool), None).unwrap();
        srv.handle_query(&make_query(7, "fake-logged.test", QTYPE_A), None)
            .await
            .unwrap();
        assert_eq!(
            dns_logs("fake-logged.test"),
            vec!["dns: exchanged A fake-logged.test. 600 IN A 198.18.0.2"]
        );
    }

    #[tokio::test]
    async fn default_dns_timeout_waits_ten_seconds_like_the_reference() {
        let port = upstream(4500, |_| Some([5, 6, 7, 8])).await;
        let srv = timed_server(port, None);
        let q = make_query(9, "slow.test", QTYPE_A);
        let r = tokio::time::timeout(Duration::from_secs(12), srv.handle_query(&q, None))
            .await
            .expect("query hung")
            .expect("no answer");
        assert_eq!(&r[r.len() - 4..], &[5, 6, 7, 8]);
    }

    #[tokio::test]
    async fn resilient_chain_answers_with_the_first_good_response() {
        let fast_ok = upstream(0, |_| Some([1, 1, 1, 1])).await;
        let slow_ok = upstream(300, |_| Some([2, 2, 2, 2])).await;
        let fast_nx = upstream(0, |_| None).await;

        let srv = chain_server(
            &[("direct", slow_ok), ("proxy", fast_ok)],
            resilient_rules(),
        )
        .unwrap();
        let t = Instant::now();
        assert_eq!(answer_of(&srv, "a.test").await, Some((0, vec![1, 1, 1, 1])));
        assert!(t.elapsed() < Duration::from_millis(250));

        let srv = chain_server(
            &[("direct", fast_ok), ("proxy", slow_ok)],
            resilient_rules(),
        )
        .unwrap();
        assert_eq!(answer_of(&srv, "a.test").await, Some((0, vec![1, 1, 1, 1])));

        let srv = chain_server(
            &[("direct", fast_nx), ("proxy", slow_ok)],
            resilient_rules(),
        )
        .unwrap();
        assert_eq!(answer_of(&srv, "a.test").await, Some((0, vec![2, 2, 2, 2])));

        let mut rules = resilient_rules();
        rules
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"action": "predefined", "rcode": "REFUSED"}));
        let srv = chain_server(&[("direct", slow_ok), ("proxy", fast_nx)], rules).unwrap();
        assert_eq!(answer_of(&srv, "a.test").await, Some((0, vec![2, 2, 2, 2])));

        let srv = chain_server(
            &[("direct", fast_nx), ("proxy", dead_port().await)],
            resilient_rules(),
        )
        .unwrap();
        assert_eq!(answer_of(&srv, "a.test").await, Some((3, vec![])));
    }

    #[test]
    fn bad_chain_rules_fail_the_config() {
        let err = |rule: serde_json::Value| {
            chain_server(&[("direct", 1)], serde_json::json!([rule]))
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default()
        };
        assert!(
            err(serde_json::json!({"race": true, "server": "direct"}))
                .ends_with("`race` requires `match_response`")
        );
        assert!(err(serde_json::json!({"action": "evaluate"})).ends_with("missing server field"));
        assert!(
            err(serde_json::json!({"action": "nope"})).ends_with("unknown DNS rule action: nope")
        );
    }

    #[test]
    fn unknown_dns_rule_set_tags_fail_the_config() {
        let err = rules_server(serde_json::json!([
            {"domain": ["a.test"], "server": "up"},
            {"rule_set": ["typo"], "server": "up"}
        ]))
        .err()
        .map(|e| format!("{e:#}"));
        assert_eq!(
            err.as_deref(),
            Some("initialize dns router: dns rule[1]: rule-set not found: typo")
        );
    }
}
