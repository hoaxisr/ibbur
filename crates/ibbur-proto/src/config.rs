use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Accepts either a single string or a list of strings (sing-box JSON idiom).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct StringOrVec(pub Vec<String>);

impl<'de> Deserialize<'de> for StringOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<Option<String>>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(s) => Ok(StringOrVec(vec![s])),
            OneOrMany::Many(v) => Ok(StringOrVec(
                v.into_iter().map(Option::unwrap_or_default).collect(),
            )),
        }
    }
}

/// Accepts either a single u16 or a list of u16 (sing-box `port` rule field).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PortOrVec(pub Vec<u16>);

impl<'de> Deserialize<'de> for PortOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(u16),
            Many(Vec<Option<u16>>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(p) => Ok(PortOrVec(vec![p])),
            OneOrMany::Many(v) => Ok(PortOrVec(
                v.into_iter().map(Option::unwrap_or_default).collect(),
            )),
        }
    }
}

/// Accepts DNS query type(s) as strings (`"A"`, `"AAAA"`, `"HTTPS"`) or numeric RR codes (`1`, `28`, `65`).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct QueryTypeOrVec(pub Vec<String>);

impl<'de> Deserialize<'de> for QueryTypeOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Atom {
            Str(String),
            Num(u16),
        }
        impl Atom {
            fn into_string(self) -> String {
                match self {
                    Atom::Str(s) => s,
                    Atom::Num(n) => n.to_string(),
                }
            }
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(Atom),
            Many(Vec<Atom>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(a) => Ok(QueryTypeOrVec(vec![a.into_string()])),
            OneOrMany::Many(v) => Ok(QueryTypeOrVec(
                v.into_iter().map(Atom::into_string).collect(),
            )),
        }
    }
}

/// Accepts a u32 integer (`42`), a decimal string (`"42"`), or an inclusive range (`"100-200"`).
/// Empty string parses as `(0, 0)`. Used for AWG `h1..h4`, `content_padding_addition`, and timers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UintRangeField {
    pub min: u32,
    pub max: u32,
}

impl UintRangeField {
    pub const fn single(v: u32) -> Self {
        Self { min: v, max: v }
    }

    pub const fn range(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn is_zero(self) -> bool {
        self.min == 0 && self.max == 0
    }

    pub const fn contains(self, v: u32) -> bool {
        self.min <= v && v <= self.max
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self::single(0));
        }
        if let Some((a, b)) = s.split_once('-') {
            let lo: u32 = a
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid range start in '{raw}'"))?;
            let hi: u32 = b
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid range end in '{raw}'"))?;
            if lo > hi {
                bail!("invalid range '{raw}' (min > max)");
            }
            Ok(Self { min: lo, max: hi })
        } else {
            let v: u32 = s
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid uint value '{raw}'"))?;
            Ok(Self::single(v))
        }
    }
}

impl Serialize for UintRangeField {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_str(&self.min.to_string())
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for UintRangeField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(u32),
            Str(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Num(v) => Ok(UintRangeField::single(v)),
            Raw::Str(s) => UintRangeField::parse_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

/// Accepts Cloudflare WARP WireGuard `reserved` as either a 3-byte array `[a, b, c]` or base64 string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedField(pub [u8; 3]);

impl Serialize for ReservedField {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ReservedField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bytes(Vec<u8>),
            Str(String),
        }
        let bytes = match Raw::deserialize(deserializer)? {
            Raw::Bytes(v) => v,
            Raw::Str(s) => {
                let t = s.trim();
                base64::engine::general_purpose::STANDARD
                    .decode(t)
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
                    .map_err(serde::de::Error::custom)?
            }
        };
        if bytes.len() != 3 {
            return Err(serde::de::Error::custom(format!(
                "wireguard reserved must be exactly 3 bytes, got {}",
                bytes.len()
            )));
        }
        Ok(ReservedField([bytes[0], bytes[1], bytes[2]]))
    }
}

/// Top-level `sing-box`-compatible configuration plus optional `endpoints`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    pub route: Option<RouteConfig>,
    #[serde(default)]
    pub experimental: Option<ExperimentalConfig>,
    #[serde(default)]
    pub http_clients: Vec<HttpClientConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpClientConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    #[serde(flatten, default)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn go_zero_field(key: &str, v: &serde_json::Value) -> bool {
    use serde_json::Value;
    let duration = matches!(
        key,
        "connect_timeout"
            | "tcp_keep_alive"
            | "tcp_keep_alive_interval"
            | "fallback_delay"
            | "idle_timeout"
            | "keep_alive_period"
    );
    match v {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ if matches!(
            key,
            "tls"
                | "udp_fragment"
                | "stream_receive_window"
                | "connection_receive_window"
                | "inet4_bind_address"
                | "inet6_bind_address"
                | "network_strategy"
                | "finalmask"
        ) =>
        {
            false
        }
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) if duration => {
            crate::duration::parse_go_duration_strict(s.trim_start_matches('-'), key)
                .is_ok_and(|d| d.is_zero())
        }
        Value::String(s) if key == "routing_mark" => {
            let digits = ["0x", "0X", "0b", "0B", "0o", "0O"]
                .iter()
                .find_map(|p| s.strip_prefix(p))
                .unwrap_or(s);
            digits.bytes().all(|b| b == b'0' || b == b'_')
        }
        Value::String(s) if key == "domain_strategy" => s.is_empty() || s == "as_is",
        Value::String(s) => {
            s.is_empty() && !matches!(key, "network_type" | "fallback_network_type")
        }
    }
}

impl HttpClientRef {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Tag(t) => t.is_empty(),
            Self::Inline(c) => {
                c.tag.is_empty()
                    && c.detour.as_deref().is_none_or(str::is_empty)
                    && c.domain_resolver.is_none()
                    && c.extra.iter().all(|(k, v)| go_zero_field(k, v))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HttpClientRef {
    Tag(String),
    Inline(HttpClientConfig),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheFileConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub store_fakeip: bool,
    #[serde(default)]
    pub store_dns: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub timestamp: bool,
}

impl LogConfig {
    pub fn filter(&self) -> Result<log::LevelFilter> {
        use log::LevelFilter::*;
        Ok(match self.level.as_str() {
            _ if self.disabled => Off,
            "" | "trace" => Trace,
            "debug" => Debug,
            "info" => Info,
            "warn" | "warning" => Warn,
            "error" => Error,
            "fatal" | "panic" => Off,
            l => bail!("create log factory: parse log level: unknown log level: {l}"),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    #[serde(default, rename = "final")]
    pub final_server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub reverse_mapping: bool,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub cache_capacity: Option<usize>,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub optimistic: Option<DnsOptimistic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DnsOptimistic {
    Flag(bool),
    Options {
        #[serde(default)]
        enabled: bool,
        #[serde(default)]
        timeout: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsServerConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, rename = "type")]
    pub server_type: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub path: StringOrVec,
    #[serde(default)]
    pub predefined: HashMap<String, StringOrVec>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default, deserialize_with = "mark")]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub inet4_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub inet6_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub address_resolver: Option<String>,
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(default)]
    pub inet4_range: Option<String>,
    #[serde(default)]
    pub inet6_range: Option<String>,
}

impl DnsServerConfig {
    /// Returns true if this DNS server entry declares a FakeIP server (either via sing-box 1.12
    /// `"type": "fakeip"` or legacy `"address": "fakeip"`).
    pub fn is_fakeip_server(&self) -> bool {
        if let Some(st) = self
            .server_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            st.eq_ignore_ascii_case("fakeip")
        } else {
            self.address
                .as_deref()
                .or(self.server.as_deref())
                .map(str::trim)
                .is_some_and(|a| a.eq_ignore_ascii_case("fakeip"))
        }
    }

    pub fn is_rcode_server(&self) -> bool {
        if let Some(st) = self
            .server_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            st.eq_ignore_ascii_case("rcode")
        } else {
            self.address
                .as_deref()
                .or(self.server.as_deref())
                .map(str::trim)
                .is_some_and(|a| {
                    a.as_bytes()
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"rcode://"))
                })
        }
    }

    fn check_address(&self) -> Result<()> {
        if self.is_fakeip_server() {
            if trimmed(&self.inet4_range).is_none() && trimmed(&self.inet6_range).is_none() {
                bail!("at least one of inet4_range or inet6_range must be set");
            }
            return Ok(());
        }
        let (port, needs_name) = match self.server_type.as_deref().unwrap_or("") {
            "udp" | "tcp" => (53, false),
            "tls" | "quic" => (853, true),
            "https" | "h3" => (443, true),
            _ => return Ok(()),
        };
        if trimmed(&self.server).is_some() {
            return Ok(());
        }
        let named = self
            .tls
            .as_ref()
            .is_some_and(|t| t.insecure || trimmed(&t.server_name).is_some());
        if needs_name && !named {
            bail!("missing server_name or insecure=true");
        }
        let port = self.server_port.filter(|p| *p != 0).unwrap_or(port);
        bail!("invalid server address: :{port}")
    }
}

impl DnsConfig {
    fn final_tag(&self) -> Option<&str> {
        self.final_server.as_deref().filter(|t| !t.is_empty())
    }

    /// Resolves the effective FakeIP configuration across both legacy (`dns.fakeip.enabled: true`)
    /// and sing-box 1.12 typed servers (`{"type": "fakeip", "inet4_range": ..., "inet6_range": ...}`).
    pub fn effective_fakeip_config(&self) -> Option<FakeIpConfig> {
        let srv = self.servers.iter().find(|s| s.is_fakeip_server())?;
        let mut fip = FakeIpConfig {
            enabled: true,
            ..FakeIpConfig::default()
        };
        if let Some(v4) = srv
            .inet4_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fip.inet4_range = v4.to_string();
        }
        if let Some(v6) = srv
            .inet6_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fip.inet6_range = v6.to_string();
        }
        Some(fip)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hysteria2Realm {
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub realm_id: String,
    #[serde(default)]
    pub stun_servers: StringOrVec,
    #[serde(default)]
    pub ip_version: i64,
    #[serde(default)]
    pub port_mapping: Option<Hysteria2RealmPortMapping>,
    #[serde(default)]
    pub http_client: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hysteria2RealmPortMapping {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub lifetime: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsRuleConfig {
    #[serde(
        default,
        rename = "__unmodelled",
        skip_serializing_if = "Option::is_none"
    )]
    pub unmodelled: Option<String>,
    #[serde(default, rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    #[serde(default)]
    pub domain: StringOrVec,
    #[serde(default)]
    pub domain_suffix: StringOrVec,
    #[serde(default)]
    pub domain_keyword: StringOrVec,
    #[serde(default)]
    pub domain_regex: StringOrVec,
    #[serde(default)]
    pub source_ip_cidr: StringOrVec,
    #[serde(default)]
    pub rule_set: StringOrVec,
    #[serde(default)]
    pub rule_set_ip_cidr_match_source: bool,
    #[serde(default)]
    pub query_type: QueryTypeOrVec,
    #[serde(default)]
    pub outbound: StringOrVec,
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub match_response: Option<serde_json::Value>,
    #[serde(default)]
    pub ip_cidr: StringOrVec,
    #[serde(default)]
    pub response_rcode: Option<serde_json::Value>,
    #[serde(default)]
    pub race: bool,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub rcode: Option<serde_json::Value>,
    #[serde(default)]
    pub answer: StringOrVec,
    #[serde(default)]
    pub ns: StringOrVec,
    #[serde(default)]
    pub extra: StringOrVec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeIpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_fakeip_v4")]
    pub inet4_range: String,
    #[serde(default = "default_fakeip_v6")]
    pub inet6_range: String,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            inet4_range: default_fakeip_v4(),
            inet6_range: default_fakeip_v6(),
        }
    }
}

fn default_fakeip_v4() -> String {
    "198.18.0.0/15".to_string()
}

fn default_fakeip_v6() -> String {
    "fc00::/18".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundConfig {
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<InboundUser>,
    #[serde(default)]
    pub network: StringOrVec,
    #[serde(default)]
    pub override_address: Option<String>,
    #[serde(default)]
    pub override_port: Option<u16>,
    #[serde(default)]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
    // TUN-specific fields (supports both sing-box 1.10+ `address` and legacy `inet4_address`/`inet6_address`)
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub address: StringOrVec,
    #[serde(default)]
    pub inet4_address: StringOrVec,
    #[serde(default)]
    pub inet6_address: StringOrVec,
    #[serde(default)]
    pub inet4_route_address: StringOrVec,
    #[serde(default)]
    pub inet6_route_address: StringOrVec,
    #[serde(default)]
    pub inet4_route_exclude_address: StringOrVec,
    #[serde(default)]
    pub inet6_route_exclude_address: StringOrVec,
    #[serde(default)]
    pub gso: bool,
    #[serde(default)]
    pub dns_mode: Option<String>,
    #[serde(default)]
    pub dns_address: StringOrVec,
    #[serde(default, deserialize_with = "udp_timeout_compat")]
    pub udp_timeout: Option<std::time::Duration>,
    #[serde(default)]
    pub udp_nat_max: u32,
    #[serde(default)]
    pub sniff_timeout: Option<String>,
    #[serde(default)]
    pub udp_disable_domain_unmapping: bool,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default, deserialize_with = "mark")]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub external_configuration: bool,
}

pub fn parse_mark(s: &str) -> Option<u32> {
    let s = s.to_ascii_lowercase();
    let (digits, radix) = match s.as_bytes() {
        [b'0', b'x', ..] => (&s[2..], 16),
        [b'0', b'o', ..] => (&s[2..], 8),
        [b'0', b'b', ..] => (&s[2..], 2),
        [b'0', _, ..] => (&s[1..], 8),
        [b'_', ..] => return None,
        _ => (&s[..], 10),
    };
    if digits.contains("__") || digits.ends_with('_') || digits.contains('+') {
        return None;
    }
    u32::from_str_radix(&digits.replace('_', ""), radix).ok()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RawUdpOverTcp")]
pub struct UdpOverTcp {
    pub enabled: bool,
    pub version: u8,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawUdpOverTcp {
    Enabled(bool),
    Options {
        #[serde(default)]
        enabled: bool,
        #[serde(default)]
        version: u8,
    },
}

impl From<RawUdpOverTcp> for UdpOverTcp {
    fn from(raw: RawUdpOverTcp) -> Self {
        match raw {
            RawUdpOverTcp::Enabled(enabled) => Self {
                enabled,
                version: 0,
            },
            RawUdpOverTcp::Options { enabled, version } => Self { enabled, version },
        }
    }
}

pub fn go_base64(s: &str) -> Result<Vec<u8>> {
    let s = s.replace(['\r', '\n'], "");
    let lenient = GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
    let decoded = GeneralPurpose::new(&base64::alphabet::STANDARD, lenient).decode(&s);
    decoded.map_err(|e| anyhow!("illegal base64 data in {s:?}: {e}"))
}

fn base64_list<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<StringOrVec, D::Error> {
    let list = StringOrVec::deserialize(d)?;
    for item in &list.0 {
        go_base64(item).map_err(serde::de::Error::custom)?;
    }
    Ok(list)
}

fn mark<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u32>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Number(u32),
        Text(String),
    }
    match Option::<Raw>::deserialize(d)? {
        None => Ok(None),
        Some(Raw::Number(n)) => Ok(Some(n)),
        Some(Raw::Text(t)) => parse_mark(&t).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!("strconv.ParseUint: parsing {t:?}: invalid syntax"))
        }),
    }
}

fn udp_timeout_compat<'de, D>(de: D) -> std::result::Result<Option<std::time::Duration>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Secs(u64),
        Text(String),
    }
    let d = match Raw::deserialize(de)? {
        Raw::Secs(n) => std::time::Duration::from_secs(n),
        Raw::Text(t) => crate::duration::parse_go_duration_strict(&t, "udp_timeout")
            .map_err(serde::de::Error::custom)?,
    };
    Ok(Some(d).filter(|d| !d.is_zero()))
}

impl InboundConfig {
    pub fn wants_network(&self, name: &str) -> bool {
        self.network.0.is_empty() || self.network.0.iter().any(|n| n == name)
    }

    fn refuse_legacy(&self) -> Result<()> {
        let timeout = match self.sniff_timeout.as_deref() {
            Some(t) => !crate::duration::parse_go_duration_strict(t, "sniff_timeout")?.is_zero(),
            None => false,
        };
        let strategy = self
            .domain_strategy
            .as_deref()
            .is_some_and(|d| !d.is_empty() && d != "as_is");
        if self.sniff
            || self.sniff_override_destination
            || timeout
            || strategy
            || self.udp_disable_domain_unmapping
        {
            bail!(
                "legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-legacy-inbound-fields-to-rule-actions"
            );
        }
        if self.inbound_type != "tun" {
            return Ok(());
        }
        if [
            &self.inet4_address,
            &self.inet6_address,
            &self.inet4_route_address,
            &self.inet6_route_address,
            &self.inet4_route_exclude_address,
            &self.inet6_route_exclude_address,
        ]
        .iter()
        .any(|v| !v.0.is_empty())
        {
            bail!(
                "legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0"
            );
        }
        if self.gso {
            bail!(
                "GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiplexBrutalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiplexConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub min_streams: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub padding: bool,
    #[serde(default)]
    pub brutal: Option<MultiplexBrutalConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboundConfig {
    #[serde(rename = "type")]
    pub outbound_type: String,
    #[serde(default)]
    pub tag: String,

    // Common dialer options
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, alias = "port")]
    pub server_port: Option<u16>,
    #[serde(default, deserialize_with = "mark")]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub inet4_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub inet6_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalmask: Option<crate::finalmask::FinalMaskConfig>,

    // Shadowsocks / Naive / Mieru credentials
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub plugin_opts: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub udp_over_tcp: UdpOverTcp,

    // NaiveProxy
    #[serde(default, alias = "extra-headers")]
    pub extra_headers: HashMap<String, String>,
    #[serde(default, alias = "insecure-concurrency")]
    pub insecure_concurrency: Option<u32>,
    #[serde(default)]
    pub quic: bool,
    #[serde(default, alias = "quic-congestion-control")]
    pub quic_congestion_control: Option<String>,

    // Mieru
    #[serde(default, alias = "port-range")]
    pub port_range: Option<String>,
    #[serde(default, alias = "server-ports")]
    pub server_ports: StringOrVec,
    #[serde(default)]
    pub multiplexing: Option<String>,
    #[serde(default)]
    pub traffic_pattern: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,

    // VLESS / VMess / TUIC
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, alias = "alterId")]
    pub alter_id: Option<u16>,
    #[serde(default)]
    pub global_padding: bool,
    #[serde(default)]
    pub authenticated_length: bool,
    #[serde(default)]
    pub multiplex: Option<MultiplexConfig>,

    // Hysteria2 / TUIC
    #[serde(default)]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub down_mbps: Option<u64>,
    #[serde(default)]
    pub obfs: Option<ObfsConfig>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub heartbeat: Option<String>,

    // TLS / REALITY / Transport (accepts either a structured sing-box transport object
    // or a plain string like `"TCP"`/`"UDP"` for Mieru)
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub transport: Option<TransportField>,

    // SOCKS5 / HTTP outbound options
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub disable_version_fallback: bool,
    #[serde(default)]
    pub version: Option<serde_json::Value>,
    #[serde(default)]
    pub network: StringOrVec,
    #[serde(default)]
    pub headers: HashMap<String, StringOrVec>,

    // AnyTLS options
    #[serde(default)]
    pub idle_session_check_interval: Option<String>,
    #[serde(default)]
    pub idle_session_timeout: Option<String>,
    #[serde(default)]
    pub min_idle_session: Option<usize>,
    #[serde(default)]
    pub padding_scheme: Vec<String>,

    // Common dial fields
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    // Legacy WireGuard / AWG / MASQUE fields when declared under `outbounds` instead of `endpoints`
    #[serde(default, alias = "local_address")]
    pub address: StringOrVec,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default, alias = "preshared_key")]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
    #[serde(default)]
    pub peers: Vec<EndpointPeerConfig>,
    #[serde(default)]
    pub jc: Option<u32>,
    #[serde(default)]
    pub jmin: Option<u32>,
    #[serde(default)]
    pub jmax: Option<u32>,
    #[serde(default)]
    pub s1: Option<u32>,
    #[serde(default)]
    pub s2: Option<u32>,
    #[serde(default)]
    pub s3: Option<u32>,
    #[serde(default)]
    pub s4: Option<u32>,
    #[serde(default)]
    pub h1: Option<UintRangeField>,
    #[serde(default)]
    pub h2: Option<UintRangeField>,
    #[serde(default)]
    pub h3: Option<UintRangeField>,
    #[serde(default)]
    pub h4: Option<UintRangeField>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub content_padding_addition: Option<UintRangeField>,
    #[serde(default)]
    pub random_trailers: bool,
    #[serde(default)]
    pub disable_cookies: bool,
    #[serde(default)]
    pub rekey_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub rekey_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub reject_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub keepalive_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub max_handshake_attempts: Option<UintRangeField>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_v4: Option<String>,
    #[serde(default)]
    pub endpoint_v6: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v4: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v6: Option<String>,
    #[serde(default, alias = "remote_public_key")]
    pub endpoint_pub_key: Option<String>,
    #[serde(default)]
    pub use_http2: bool,
    #[serde(default)]
    pub connect_uri: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub keepalive: Option<String>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    // Selector / URLTest / Fallback
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub tolerance: Option<u16>,
    #[serde(default)]
    pub interrupt_exist_connections: bool,
    #[serde(default)]
    pub idle_timeout: Option<String>,
    #[serde(default, deserialize_with = "bandwidth_test_or_empty")]
    pub bandwidth_test: Option<BandwidthTestConfig>,
    #[serde(default)]
    pub keep_alive_period: Option<String>,
    #[serde(default)]
    pub stream_receive_window: Option<crate::bytes::MemoryBytes>,
    #[serde(default)]
    pub connection_receive_window: Option<crate::bytes::MemoryBytes>,
    #[serde(default)]
    pub max_concurrent_streams: Option<u32>,
    #[serde(default)]
    pub disable_path_mtu_discovery: bool,
    #[serde(default)]
    pub bbr_profile: Option<String>,
    #[serde(default)]
    pub hop_interval: Option<String>,
    #[serde(default)]
    pub hop_interval_max: Option<String>,
    #[serde(default)]
    pub brutal_debug: bool,
    #[serde(default)]
    pub disable_chrome_parrot: bool,
    #[serde(default)]
    pub realm: Option<Hysteria2Realm>,

    // Native DPI Desync (`type: "desync"` — sing-box / awgm-box & firc compatible flat fields)
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub split_pos: Option<String>,
    #[serde(default)]
    pub fake_sni: Option<String>,
    #[serde(default)]
    pub fake_sni_pool: Vec<String>,
    #[serde(default)]
    pub fake_host: Option<String>,
    #[serde(default)]
    pub repeats: Option<u32>,
    #[serde(default)]
    pub ttl: Option<u32>,
    #[serde(default)]
    pub fooling: Option<String>,
    #[serde(default)]
    pub autottl: Option<bool>,
    #[serde(default)]
    pub tlsrec_first: Option<bool>,
    #[serde(default)]
    pub udp_mode: Option<String>,
    #[serde(default)]
    pub udp_ttl: Option<u32>,
    #[serde(default)]
    pub udp_repeats: Option<u32>,
    #[serde(default)]
    pub auto_tune: Option<bool>,
    #[serde(default)]
    pub adaptive: Option<DesyncAdaptiveConfig>,
    #[serde(default)]
    pub tlsrec_pos: Option<String>,
    #[serde(default)]
    pub segment_order: Option<String>,
    #[serde(default)]
    pub fake_placement: Option<String>,
    #[serde(default)]
    pub fake_delay: Option<String>,
    #[serde(default)]
    pub fake_tls_random: Option<bool>,
    #[serde(default)]
    pub fake_tls_size: Option<u32>,
    #[serde(default)]
    pub fake_tls_template: Option<String>,
    #[serde(default)]
    pub http_mod: Option<String>,
    #[serde(default)]
    pub hostfake_mode: Option<String>,
    #[serde(default)]
    pub quic_desync: Option<bool>,
    #[serde(default)]
    pub quic_repeats: Option<u32>,
    #[serde(default)]
    pub desync2: Option<serde_json::Value>,
    #[serde(default)]
    pub desync: Option<serde_json::Value>,
    #[serde(default)]
    pub quic_split_pos: Option<String>,
    #[serde(default)]
    pub quic_order: Option<String>,
    #[serde(default)]
    pub foreign_interface: Option<String>,
    #[serde(default, alias = "fallback_outbound", alias = "fallback")]
    pub desync_fallback: Option<String>,
}

fn go_int(v: &serde_json::Value) -> Option<i64> {
    v.as_f64()
        .filter(|f| f.fract() == 0.0 && f.abs() < 9_223_372_036_854_775_808.0)
        .map(|f| f as i64)
}

pub fn rule_set_format(path: &str) -> &'static str {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    if path.ends_with(".srs") {
        "binary"
    } else if path.ends_with(".json") {
        "source"
    } else {
        ""
    }
}

fn single_tag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Tag {
        Name(String),
        List([String; 1]),
    }
    Tag::deserialize(d).map(|t| match t {
        Tag::Name(t) | Tag::List([t]) => t,
    })
}

pub fn rule_set_decode_error(root: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    let sets = root.pointer("/route/rule_set")?.as_array()?;
    for (i, rs) in sets.iter().enumerate().filter(|(_, rs)| rs.is_object()) {
        let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
        let tags = match rs.get("tag") {
            Some(Value::Array(tags)) => tags.iter().map(|t| text(Some(t))).collect(),
            tag => vec![text(tag)],
        };
        let kind = text(rs.get("type"));
        let inline = matches!(kind.as_str(), "" | "inline");
        let mut format = text(rs.get("format"));
        if format.is_empty() {
            let source = if kind == "local" { "path" } else { "url" };
            format = rule_set_format(&text(rs.get(source))).to_string();
        }
        let e = match format.as_str() {
            _ if tags.is_empty() || tags.iter().any(String::is_empty) => "missing tag".to_string(),
            _ if inline && tags.len() > 1 => {
                "inline rule-set does not support multiple tags".to_string()
            }
            _ if inline => continue,
            "source" | "binary" => continue,
            "" => "missing format".to_string(),
            other => format!("unknown rule-set format: {other}"),
        };
        return Some(format!("route.rule_set[{i}]: {e}"));
    }
    None
}

pub fn listed_value_decode_error(root: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    let items = |v: &Value| -> Vec<String> {
        let list = v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice);
        let list = list.iter().filter(|v| v.is_string() || v.is_null());
        list.map(|v| v.as_str().unwrap_or_default().to_string())
            .collect()
    };
    let servers = root.pointer("/dns/servers").and_then(Value::as_array);
    for (i, v) in servers.into_iter().flatten().enumerate() {
        let path = v
            .get("path")
            .filter(|p| !p.is_null() && !crate::keys::value_empty(p));
        if matches!(v["type"].as_str(), Some("https" | "h3"))
            && let Some(path) = path.filter(|p| !p.is_string())
        {
            return Some(format!(
                "dns.servers[{i}].path: json: cannot unmarshal {} into Go struct field RemoteHTTPSDNSServerOptions.path of type string",
                json_kind(path)
            ));
        }
        let names = v.get("predefined").and_then(Value::as_object);
        for ips in names.into_iter().flat_map(|n| n.values()) {
            let bad = |ip: &String| !ip.is_empty() && crate::addr::parse_zoned_ip(ip).is_none();
            let Some(ip) = items(ips).into_iter().find(bad) else {
                continue;
            };
            let e = format!("ParseAddr({ip:?}): unable to parse IP");
            let e = match ips.is_array() {
                true => {
                    format!("json: cannot unmarshal array into Go value of type **netip.Addr | {e}")
                }
                false => format!(
                    "{e} | json: cannot unmarshal string into Go value of type []netip.Addr"
                ),
            };
            return Some(format!(
                "dns.servers[{i}].predefined: decode json object content: ({e})"
            ));
        }
    }
    for section in ["inbounds", "outbounds"] {
        let entries = root.get(section).and_then(Value::as_array);
        for (i, v) in entries.into_iter().flatten().enumerate() {
            let networks = v
                .get("network")
                .filter(|n| !n.is_null())
                .map(items)
                .unwrap_or_default();
            if let Some(n) = networks.iter().find(|n| *n != "tcp" && *n != "udp") {
                return Some(format!("{section}[{i}].network: unknown network: {n}"));
            }
        }
    }
    None
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    use serde_json::Value;
    match v {
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "null",
    }
}

pub fn outbound_version_decode_error(root: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    for (i, ob) in root.get("outbounds")?.as_array()?.iter().enumerate() {
        let Some(v) = ob
            .get("version")
            .filter(|v| !v.is_null() && !crate::keys::value_empty(v))
        else {
            continue;
        };
        match ob.get("type").and_then(Value::as_str) {
            Some("socks") if !v.is_string() => {
                return Some(format!(
                    "outbounds[{i}].version: json: cannot unmarshal {} into Go struct field SOCKSOutboundOptions.version of type string",
                    json_kind(v)
                ));
            }
            Some("http") => {
                let n = go_int(v);
                let Some(n) = n else {
                    let what = match v {
                        Value::Number(x) => format!("number {x}"),
                        other => json_kind(other).to_string(),
                    };
                    return Some(format!(
                        "outbounds[{i}].version: json: cannot unmarshal {what} into Go struct field _HTTPOutboundOptions.version of type int"
                    ));
                };
                if !(0..=3).contains(&n) {
                    return Some(format!("outbounds[{i}]: unknown HTTP version: {n}"));
                }
            }
            _ => {}
        }
    }
    None
}

impl OutboundConfig {
    pub fn http_version(&self) -> Option<i64> {
        self.version.as_ref().and_then(go_int)
    }

    pub fn version_text(&self) -> Option<String> {
        self.version.as_ref().map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        })
    }
}

/// Adaptive learning & cache tuning options for `type: "desync"` outbounds
/// (mirrors `awg-manager/internal/singbox/router.DesyncAdaptive`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesyncAdaptiveConfig {
    #[serde(default)]
    pub max_attempts: Option<usize>,
    #[serde(default)]
    pub max_concurrent: Option<usize>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub max_buffer: Option<usize>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub fallback_while_learning: Option<bool>,
    #[serde(default)]
    pub fallback_target: Option<String>,
}

impl OutboundConfig {
    /// Converts a legacy `wireguard` / `awg` / `masque` entry in `outbounds` into an `EndpointConfig`.
    pub fn to_endpoint_config(&self) -> EndpointConfig {
        EndpointConfig {
            endpoint_type: self.outbound_type.clone(),
            tag: self.tag.clone(),
            address: self.address.clone(),
            mtu: self.mtu,
            routing_mark: self.routing_mark,
            bind_interface: self.bind_interface.clone(),
            inet4_bind_address: self.inet4_bind_address,
            inet6_bind_address: self.inet6_bind_address,
            detour: self.detour.clone(),
            connect_timeout: self.connect_timeout.clone(),
            tcp_fast_open: self.tcp_fast_open,
            domain_resolver: self.domain_resolver.clone(),
            system: None,
            private_key: self.private_key.clone(),
            listen_port: self.listen_port,
            peers: self.peers.clone(),
            server: self.server.clone(),
            server_port: self.server_port,
            peer_public_key: self.peer_public_key.clone(),
            pre_shared_key: self.pre_shared_key.clone(),
            reserved: self.reserved,
            jc: self.jc,
            jmin: self.jmin,
            jmax: self.jmax,
            s1: self.s1,
            s2: self.s2,
            s3: self.s3,
            s4: self.s4,
            h1: self.h1,
            h2: self.h2,
            h3: self.h3,
            h4: self.h4,
            i1: self.i1.clone(),
            i2: self.i2.clone(),
            i3: self.i3.clone(),
            i4: self.i4.clone(),
            i5: self.i5.clone(),
            header_protection_key: self.header_protection_key.clone(),
            content_padding_addition: self.content_padding_addition,
            random_trailers: self.random_trailers,
            disable_cookies: self.disable_cookies,
            rekey_after_time: self.rekey_after_time,
            rekey_timeout: self.rekey_timeout,
            reject_after_time: self.reject_after_time,
            keepalive_timeout: self.keepalive_timeout,
            max_handshake_attempts: self.max_handshake_attempts,
            endpoint: self.endpoint.clone(),
            endpoint_v4: self.endpoint_v4.clone(),
            endpoint_v6: self.endpoint_v6.clone(),
            endpoint_h2_v4: self.endpoint_h2_v4.clone(),
            endpoint_h2_v6: self.endpoint_h2_v6.clone(),
            endpoint_pub_key: self.endpoint_pub_key.clone(),
            transport: self
                .transport
                .as_ref()
                .and_then(|t| t.as_name())
                .map(str::to_string),
            use_http2: self.use_http2,
            connect_uri: self.connect_uri.clone(),
            protocol: self.protocol.clone(),
            sni: self.sni.clone(),
            tls: self.tls.clone(),
            ipv4: self.ipv4.clone(),
            ipv6: self.ipv6.clone(),
            keepalive: self.keepalive.clone(),
            initial_packet_size: self.initial_packet_size,
            extra_headers: self.extra_headers.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }
}

/// WireGuard / AmneziaWG peer entry inside `endpoints[].peers` (sing-box 1.11+ & RouteBox `16-awg3.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointPeerConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub public_key: String,
    #[serde(default, alias = "pre_shared_key")]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub allowed_ips: StringOrVec,
    #[serde(default, alias = "persistent_keepalive")]
    pub persistent_keepalive_interval: Option<UintRangeField>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
}

/// Top-level `sing-box` 1.11+ / `awg-manager` (`16-awg3.json`) endpoint configuration supporting
/// `"type": "wireguard"`, `"type": "awg"` (1.0 / 1.5 / 2.0 / 3.0 / 3.1), and `"type": "masque"` (H3 / H2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointConfig {
    #[serde(rename = "type")]
    pub endpoint_type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default, alias = "local_address")]
    pub address: StringOrVec,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default, deserialize_with = "mark")]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub inet4_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub inet6_bind_address: Option<IpAddr>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    #[serde(default, alias = "useIntegratedTun")]
    pub system: Option<bool>,

    // WireGuard / AmneziaWG 1.0–3.1
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub peers: Vec<EndpointPeerConfig>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, alias = "port")]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default, alias = "preshared_key")]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
    #[serde(default)]
    pub jc: Option<u32>,
    #[serde(default)]
    pub jmin: Option<u32>,
    #[serde(default)]
    pub jmax: Option<u32>,
    #[serde(default)]
    pub s1: Option<u32>,
    #[serde(default)]
    pub s2: Option<u32>,
    #[serde(default)]
    pub s3: Option<u32>,
    #[serde(default)]
    pub s4: Option<u32>,
    #[serde(default)]
    pub h1: Option<UintRangeField>,
    #[serde(default)]
    pub h2: Option<UintRangeField>,
    #[serde(default)]
    pub h3: Option<UintRangeField>,
    #[serde(default)]
    pub h4: Option<UintRangeField>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub content_padding_addition: Option<UintRangeField>,
    #[serde(default)]
    pub random_trailers: bool,
    #[serde(default)]
    pub disable_cookies: bool,
    #[serde(default)]
    pub rekey_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub rekey_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub reject_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub keepalive_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub max_handshake_attempts: Option<UintRangeField>,

    // MASQUE (Cloudflare WARP / usque & RFC 9484 CONNECT-IP over H3/QUIC or H2/TCP)
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_v4: Option<String>,
    #[serde(default)]
    pub endpoint_v6: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v4: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v6: Option<String>,
    #[serde(default, alias = "remote_public_key")]
    pub endpoint_pub_key: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub use_http2: bool,
    #[serde(default)]
    pub connect_uri: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub keepalive: Option<String>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    #[serde(default, alias = "extra-headers")]
    pub extra_headers: HashMap<String, String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl EndpointConfig {
    /// Returns true when a MASQUE endpoint is configured to use HTTP/2 over TCP+TLS.
    pub fn masque_uses_h2(&self) -> bool {
        if self.use_http2 {
            return true;
        }
        self.transport
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| t.eq_ignore_ascii_case("h2") || t.eq_ignore_ascii_case("http2"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObfsConfig {
    #[serde(rename = "type")]
    pub obfs_type: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_packet_size: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_size: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub disable_sni: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub alpn: StringOrVec,
    #[serde(default)]
    pub certificate: StringOrVec,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub max_version: Option<String>,
    #[serde(default, deserialize_with = "base64_list")]
    pub certificate_sha256: StringOrVec,
    #[serde(default, deserialize_with = "base64_list")]
    pub certificate_public_key_sha256: StringOrVec,
    #[serde(default)]
    pub fragment: bool,
    #[serde(default)]
    pub record_fragment: bool,
    #[serde(default)]
    pub utls: Option<UtlsConfig>,
    #[serde(default)]
    pub ech: Option<EchConfig>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pq_signature_schemes_enabled: bool,
    #[serde(default)]
    pub dynamic_record_sizing_disabled: bool,
    #[serde(default)]
    pub config: StringOrVec,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub query_server_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UtlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_utls_fp")]
    pub fingerprint: String,
}

fn default_utls_fp() -> String {
    "chrome".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_x25519mlkem768: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TransportField {
    Name(String),
    Config(Box<TransportConfig>),
}

impl TransportField {
    pub fn as_config(&self) -> Option<&TransportConfig> {
        match self {
            TransportField::Config(c) => Some(c.as_ref()),
            TransportField::Name(_) => None,
        }
    }

    pub fn as_name(&self) -> Option<&str> {
        match self {
            TransportField::Name(s) => Some(s.as_str()),
            TransportField::Config(_) => None,
        }
    }
}

/// Parses a Mieru port range (`"start-end"` or `"start:end"`), validating `1 <= start <= end <= 65535`.
pub fn parse_port_range(range: &str) -> Result<(u16, u16)> {
    let trimmed = range.trim();
    let Some((s, e)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) else {
        bail!("invalid port_range '{range}' (expected 'start-end')");
    };
    let start: u16 = s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid start port in port_range '{range}'"))?;
    let end: u16 = e
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid end port in port_range '{range}'"))?;
    if start == 0 || start > end {
        bail!("invalid port_range '{range}' (requires 1 <= start <= end <= 65535)");
    }
    Ok((start, end))
}

/// Parses a single Mieru `server_ports` item: either a single port (`"10071"`) or a range
/// (`"10072-10074"` / `"10072:10074"`), validating `1 <= start <= end <= 65535`.
pub fn parse_port_spec_item(raw: &str) -> Result<(u16, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty server_ports entry");
    }
    if trimmed.contains('-') || trimmed.contains(':') {
        return parse_port_range(trimmed);
    }
    let port: u16 = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port '{raw}' in server_ports"))?;
    if port == 0 {
        bail!("invalid port '0' in server_ports");
    }
    Ok((port, port))
}

/// Validates HTTP/2 & HTTP/3 custom headers (`extra_headers`): checks RFC 7230 token names,
/// visible ASCII/HTAB values, and rejects forbidden H2/H3 connection-specific or `host` headers.
pub fn validate_http_extra_headers(headers: &HashMap<String, String>) -> Result<()> {
    const FORBIDDEN: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "host",
        "padding",
        "padding-type-request",
        "proxy-authorization",
    ];
    for (raw_k, raw_v) in headers {
        // RFC 7230 OWS trimming (SP / HTAB only, so leading/trailing CR/LF are rejected)
        let k = raw_k.trim_matches(|c| c == ' ' || c == '\t');
        if k.is_empty()
            || !k.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
        {
            bail!("invalid HTTP extra header name '{raw_k}'");
        }
        let lower = k.to_ascii_lowercase();
        if FORBIDDEN.contains(&lower.as_str()) {
            bail!("forbidden HTTP/2/3 extra header '{k}'");
        }
        let v = raw_v.trim_matches(|c| c == ' ' || c == '\t');
        if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
            bail!("invalid HTTP extra header value for '{k}'");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportConfig {
    #[serde(rename = "type")]
    pub transport_type: String,
    #[serde(default)]
    pub host: StringOrVec,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, StringOrVec>,
    #[serde(default)]
    pub extra: Option<serde_json::Value>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub max_early_data: Option<usize>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(flatten)]
    pub rest: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DomainResolverObj {
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
}

/// Accepts both legacy string tag (`"dns-local"`) and sing-box 1.12 object
/// (`{"server": "dns-awg-awg20", "strategy": "prefer_ipv4"}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DomainResolverField {
    Tag(String),
    Object(DomainResolverObj),
}

impl DomainResolverField {
    pub fn server(&self) -> Option<&str> {
        match self {
            Self::Tag(s) => {
                let t = s.trim();
                (!t.is_empty()).then_some(t)
            }
            Self::Object(o) => o.server.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        }
    }

    pub fn strategy(&self) -> Option<&str> {
        match self {
            Self::Tag(_) => None,
            Self::Object(o) => o
                .strategy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    #[serde(default)]
    pub rule_set: Vec<RuleSetConfig>,
    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,
    #[serde(default)]
    pub auto_detect_interface: bool,
    #[serde(default, deserialize_with = "mark")]
    pub default_mark: Option<u32>,
    #[serde(default)]
    pub default_domain_resolver: Option<DomainResolverField>,
    #[serde(default)]
    pub default_http_client: Option<String>,
    #[serde(default)]
    pub default_interface: Option<String>,
}

impl RouteConfig {
    pub fn default_bind_interface(&self) -> Option<String> {
        self.default_interface
            .clone()
            .filter(|i| !i.is_empty() && !self.auto_detect_interface)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRuleConfig {
    #[serde(
        default,
        rename = "__unmodelled",
        skip_serializing_if = "Option::is_none"
    )]
    pub unmodelled: Option<String>,
    #[serde(default, rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    #[serde(default)]
    pub inbound: StringOrVec,
    #[serde(default)]
    pub network: StringOrVec,
    #[serde(default)]
    pub protocol: StringOrVec,
    #[serde(default)]
    pub client: StringOrVec,
    #[serde(default)]
    pub domain: StringOrVec,
    #[serde(default)]
    pub domain_suffix: StringOrVec,
    #[serde(default)]
    pub domain_keyword: StringOrVec,
    #[serde(default)]
    pub domain_regex: StringOrVec,
    #[serde(default)]
    pub ip_cidr: StringOrVec,
    #[serde(default)]
    pub source_ip_cidr: StringOrVec,
    #[serde(default)]
    pub auth_user: StringOrVec,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default)]
    pub ip_version: Option<u8>,
    #[serde(default)]
    pub port: PortOrVec,
    #[serde(default)]
    pub port_range: StringOrVec,
    #[serde(default)]
    pub rule_set: StringOrVec,
    #[serde(default)]
    pub rule_set_ip_cidr_match_source: bool,
    #[serde(default)]
    pub source_mac_address: StringOrVec,
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub sniffer: StringOrVec,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub udp_timeout: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub disable_optimistic_cache: bool,
    #[serde(default)]
    pub rewrite_ttl: Option<u32>,
    #[serde(default)]
    pub client_subnet: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSetConfig {
    #[serde(deserialize_with = "single_tag")]
    pub tag: String,
    #[serde(rename = "type", default)]
    pub source_type: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub rules: Vec<serde_json::Value>,
    #[serde(default)]
    pub update_interval: Option<String>,
    #[serde(default)]
    pub download_detour: Option<String>,
    #[serde(default)]
    pub http_client: Option<HttpClientRef>,
    #[serde(default)]
    pub initial_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub clash_api: Option<ClashApiConfig>,
    #[serde(default)]
    pub cache_file: Option<CacheFileConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashApiConfig {
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub default_mode: Option<String>,
}

/// Helper: validates a 32-byte WireGuard / AmneziaWG key (base64 or 64-char hex).
pub fn validate_wg_key_str(raw: &str, label: &str) -> Result<()> {
    if raw.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    match wg_key_len(raw, label)? {
        32 => Ok(()),
        n => bail!("{label} must decode to 32 bytes (got {n})"),
    }
}

pub fn wg_key_len(raw: &str, label: &str) -> Result<usize> {
    let t = raw.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(32);
    }
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .map(|key| key.len())
        .map_err(|_| anyhow::anyhow!("{label} must be a 32-byte base64 or 64-char hex key"))
}

/// Validates an IP address or CIDR string (`"10.10.0.2"` or `"10.10.0.2/32"` or `"fd01::2/128"`).
pub fn parse_ip_or_cidr(raw: &str) -> Result<(IpAddr, u8)> {
    let s = raw.trim();
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: IpAddr = ip_s
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP address in CIDR '{raw}'"))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid prefix length in CIDR '{raw}'"))?;
        let max_pfx = if ip.is_ipv4() { 32 } else { 128 };
        if pfx > max_pfx {
            bail!("CIDR prefix /{pfx} exceeds /{max_pfx} in '{raw}'");
        }
        Ok((ip, pfx))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP address '{raw}'"))?;
        let pfx = if ip.is_ipv4() { 32 } else { 128 };
        Ok((ip, pfx))
    }
}

/// Splits `"host:port"`, `"[ipv6]:port"`, or `"host"` (with fallback default port) into `(host, port)`.
pub fn split_host_port_default(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty host/endpoint");
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let Some((ip6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in '{raw}'");
        };
        ip6.parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 address in '{raw}'"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("invalid port in '{raw}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid endpoint '{raw}'");
        };
        if port == 0 {
            bail!("port cannot be 0 in '{raw}'");
        }
        return Ok((ip6.to_string(), port));
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        if default_port == 0 {
            bail!("missing port for IPv6 endpoint '{raw}'");
        }
        return Ok((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') {
            bail!("unbracketed IPv6 or malformed host:port '{raw}'");
        }
        let port: u16 = p
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in '{raw}'"))?;
        if h.trim().is_empty() || port == 0 {
            bail!("invalid host:port '{raw}'");
        }
        return Ok((h.trim().to_string(), port));
    }
    if default_port == 0 {
        bail!("missing port for endpoint '{raw}'");
    }
    Ok((s.to_string(), default_port))
}

/// Validates an AmneziaWG 1.5–3.1 CPS (`I1..I5`) template string:
/// supports `<b>`, `<r>`, `<rc>`, `<rd>`, `<t>`, `<c>`, `<wt>`, `<d>`, `<ds>`, `<dz>`.
pub fn validate_awg_cps_spec(spec: &str) -> Result<()> {
    let mut rem = spec;
    while let Some(start) = rem.find('<') {
        let after = &rem[start + 1..];
        let Some(end) = after.find('>') else {
            bail!("AWG CPS template missing closing '>'");
        };
        let tag = after[..end].trim();
        let mut parts = tag.split_whitespace();
        let Some(key) = parts.next() else {
            bail!("AWG CPS template contains empty tag '<>'");
        };
        let val = parts.next().unwrap_or("");
        if parts.next().is_some() {
            bail!("AWG CPS tag '<{tag}>' has unexpected extra arguments");
        }
        match key {
            "b" => {
                let hex_str = val
                    .strip_prefix("0x")
                    .or_else(|| val.strip_prefix("0X"))
                    .unwrap_or(val);
                if hex_str.is_empty()
                    || !hex_str.len().is_multiple_of(2)
                    || !hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    bail!("AWG CPS <b {val}> requires non-empty even hex bytes");
                }
            }
            "r" | "rc" | "rd" | "dz" => {
                let n: usize = val.parse().map_err(|_| {
                    anyhow::anyhow!("AWG CPS <{key} {val}> requires integer length")
                })?;
                if n > 1450 {
                    bail!("AWG CPS <{key} {n}> length exceeds 1450 bytes");
                }
            }
            "wt" => {
                let ms: u64 = val.parse().map_err(|_| {
                    anyhow::anyhow!("AWG CPS <wt {val}> requires integer milliseconds")
                })?;
                if ms > 30_000 {
                    bail!("AWG CPS <wt {ms}> delay exceeds 30000 ms");
                }
            }
            "t" | "c" | "d" | "ds" => {
                if !val.is_empty() {
                    bail!("AWG CPS <{key}> does not take an argument");
                }
            }
            other => bail!("unsupported AWG CPS tag '<{other}>'"),
        }
        rem = &after[end + 1..];
    }
    Ok(())
}

/// Validates a `wireguard`, `awg` (1.0–3.1), or `masque` endpoint configuration.
pub fn validate_endpoint_config(ep: &EndpointConfig) -> Result<()> {
    match ep.endpoint_type.as_str() {
        "wireguard" | "awg" => {
            let pk = ep.private_key.as_deref().unwrap_or("");
            if pk.is_empty() {
                bail!("missing private key");
            }
            validate_wg_key_str(
                pk,
                &format!("{} '{}' private_key", ep.endpoint_type, ep.tag),
            )?;

            for a in &ep.address.0 {
                parse_ip_or_cidr(a).map_err(|e| {
                    anyhow::anyhow!(
                        "{} '{}' invalid address '{}': {e}",
                        ep.endpoint_type,
                        ep.tag,
                        a
                    )
                })?;
            }

            if ep.peers.is_empty() {
                // Legacy flat WireGuard peer fields
                let peer_pk = ep.peer_public_key.as_deref().unwrap_or("");
                if !peer_pk.is_empty() || ep.server.as_deref().is_some_and(|s| !s.is_empty()) {
                    validate_wg_key_str(
                        peer_pk,
                        &format!("{} '{}' peer_public_key", ep.endpoint_type, ep.tag),
                    )?;
                }
                if let Some(psk) = ep
                    .pre_shared_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    validate_wg_key_str(
                        psk,
                        &format!("{} '{}' pre_shared_key", ep.endpoint_type, ep.tag),
                    )?;
                }
            } else {
                for (idx, p) in ep.peers.iter().enumerate() {
                    let n = wg_key_len(
                        &p.public_key,
                        &format!("{} '{}' peers[{idx}].public_key", ep.endpoint_type, ep.tag),
                    )?;
                    if ep.endpoint_type == "wireguard" {
                        if n != 32 {
                            bail!("invalid public key for peer {idx}, required 32 bytes, got {n}");
                        }
                        if p.allowed_ips.0.is_empty() {
                            bail!("missing allowed ips for peer {idx}");
                        }
                    }
                    if let Some(psk) = p
                        .preshared_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        wg_key_len(
                            psk,
                            &format!(
                                "{} '{}' peers[{idx}].preshared_key",
                                ep.endpoint_type, ep.tag
                            ),
                        )?;
                    }
                    let has_addr_port = p
                        .address
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                        && p.port.unwrap_or(0) != 0;
                    let has_ep = p
                        .endpoint
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty());
                    if has_ep
                        && !has_addr_port
                        && let Some(raw_ep) = p.endpoint.as_deref()
                    {
                        split_host_port_default(raw_ep, p.port.unwrap_or(0)).map_err(|e| {
                            anyhow::anyhow!(
                                "{} '{}' peers[{idx}] invalid endpoint: {e}",
                                ep.endpoint_type,
                                ep.tag
                            )
                        })?;
                    }
                    for cidr in &p.allowed_ips.0 {
                        parse_ip_or_cidr(cidr).map_err(|e| {
                            anyhow::anyhow!(
                                "{} '{}' peers[{idx}] invalid allowed_ips '{}': {e}",
                                ep.endpoint_type,
                                ep.tag,
                                cidr
                            )
                        })?;
                    }
                    if let Some(ka) = p.persistent_keepalive_interval
                        && ka.max > u16::MAX as u32
                    {
                        bail!(
                            "{} '{}' peers[{idx}].persistent_keepalive_interval exceeds 65535",
                            ep.endpoint_type,
                            ep.tag
                        );
                    }
                }
            }

            // AWG 1.0–3.1 obfuscation parameter validation
            let s1 = ep.s1.unwrap_or(0);
            let s2 = ep.s2.unwrap_or(0);
            let s3 = ep.s3.unwrap_or(0);
            let s4 = ep.s4.unwrap_or(0);
            for (name, val) in [("s1", s1), ("s2", s2), ("s3", s3), ("s4", s4)] {
                if val > 1280 {
                    bail!(
                        "{} '{}' {name}={val} exceeds 1280 bytes",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            if let Some(hpk) = ep
                .header_protection_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_wg_key_str(
                    hpk,
                    &format!("{} '{}' header_protection_key", ep.endpoint_type, ep.tag),
                )?;
                if s1 < 12 || s2 < 12 || s3 < 12 || s4 < 12 {
                    bail!(
                        "{} '{}': header_protection_key requires s1..s4 >= 12 (got s1={s1}, s2={s2}, s3={s3}, s4={s4})",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            let h1 = ep
                .h1
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(1));
            let h2 = ep
                .h2
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(2));
            let h3 = ep
                .h3
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(3));
            let h4 = ep
                .h4
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(4));
            let hs = [("h1", h1), ("h2", h2), ("h3", h3), ("h4", h4)];
            for (name, r) in hs {
                if r.min == 0 {
                    bail!(
                        "{} '{}' {name} range cannot include 0",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            for i in 0..hs.len() {
                for j in (i + 1)..hs.len() {
                    if hs[i].1.overlaps(hs[j].1) {
                        bail!(
                            "{} '{}' {} and {} ranges overlap",
                            ep.endpoint_type,
                            ep.tag,
                            hs[i].0,
                            hs[j].0
                        );
                    }
                }
            }
            if let Some(jc) = ep.jc {
                if jc > 128 {
                    bail!(
                        "{} '{}' jc={jc} exceeds maximum allowed 128",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
                if jc > 0 {
                    let jmin = ep.jmin.unwrap_or(0);
                    let jmax = ep.jmax.unwrap_or(0);
                    if jmin > jmax || jmax > 1450 {
                        bail!(
                            "{} '{}' invalid junk sizes jmin={jmin} jmax={jmax} (require jmin <= jmax <= 1450)",
                            ep.endpoint_type,
                            ep.tag
                        );
                    }
                }
            }
            for (name, spec_opt) in [
                ("i1", ep.i1.as_deref()),
                ("i2", ep.i2.as_deref()),
                ("i3", ep.i3.as_deref()),
                ("i4", ep.i4.as_deref()),
                ("i5", ep.i5.as_deref()),
            ] {
                if let Some(spec) = spec_opt.map(str::trim).filter(|s| !s.is_empty()) {
                    validate_awg_cps_spec(spec).map_err(|e| {
                        anyhow::anyhow!("{} '{}' invalid {name}: {e}", ep.endpoint_type, ep.tag)
                    })?;
                }
            }
            for (name, r_opt) in [
                ("content_padding_addition", ep.content_padding_addition),
                ("rekey_after_time", ep.rekey_after_time),
                ("rekey_timeout", ep.rekey_timeout),
                ("reject_after_time", ep.reject_after_time),
                ("keepalive_timeout", ep.keepalive_timeout),
                ("max_handshake_attempts", ep.max_handshake_attempts),
            ] {
                if let Some(r) = r_opt
                    && r.max > u16::MAX as u32
                {
                    bail!(
                        "{} '{}' {name} max ({}) exceeds 65535",
                        ep.endpoint_type,
                        ep.tag,
                        r.max
                    );
                }
            }
        }
        "masque" => {
            if let Some(tr) = ep
                .transport
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ok = tr.eq_ignore_ascii_case("h3")
                    || tr.eq_ignore_ascii_case("quic")
                    || tr.eq_ignore_ascii_case("http3")
                    || tr.eq_ignore_ascii_case("h2")
                    || tr.eq_ignore_ascii_case("http2");
                if !ok {
                    bail!(
                        "masque '{}' unsupported transport '{}' (expected h3/quic or h2/http2)",
                        ep.tag,
                        tr
                    );
                }
            }
            let h2 = ep.masque_uses_h2();
            let has_host = ep
                .server
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
                || ep
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || (h2
                    && (ep
                        .endpoint_h2_v4
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                        || ep
                            .endpoint_h2_v6
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty())))
                || ep
                    .endpoint_v4
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || ep
                    .endpoint_v6
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
            if !has_host {
                bail!(
                    "masque '{}' missing server / endpoint / endpoint_v4",
                    ep.tag
                );
            }
            if let Some(raw_ep) = ep
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                split_host_port_default(raw_ep, ep.server_port.unwrap_or(443))
                    .map_err(|e| anyhow::anyhow!("masque '{}' invalid endpoint: {e}", ep.tag))?;
            }
            for a in &ep.address.0 {
                parse_ip_or_cidr(a).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid address '{}': {e}", ep.tag, a)
                })?;
            }
            if let Some(v4) = ep.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (ip, _) = parse_ip_or_cidr(v4).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid ipv4 '{}': {e}", ep.tag, v4)
                })?;
                if !ip.is_ipv4() {
                    bail!("masque '{}' ipv4 '{}' is not IPv4", ep.tag, v4);
                }
            }
            if let Some(v6) = ep.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (ip, _) = parse_ip_or_cidr(v6).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid ipv6 '{}': {e}", ep.tag, v6)
                })?;
                if !ip.is_ipv6() {
                    bail!("masque '{}' ipv6 '{}' is not IPv6", ep.tag, v6);
                }
            }
            validate_http_extra_headers(&ep.extra_headers)
                .map_err(|e| anyhow::anyhow!("masque '{}': {e}", ep.tag))?;
        }
        other => bail!("unsupported endpoint type '{}' (tag '{}')", other, ep.tag),
    }
    Ok(())
}

pub fn user_uuid(s: &str) -> uuid::Uuid {
    uuid::Uuid::parse_str(s)
        .unwrap_or_else(|_| uuid::Uuid::new_v5(&uuid::Uuid::nil(), s.as_bytes()))
}

fn trimmed(tag: &Option<String>) -> Option<&str> {
    tag.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl OutboundConfig {
    fn is_group(&self) -> bool {
        matches!(
            self.outbound_type.as_str(),
            "selector" | "urltest" | "fallback"
        )
    }

    pub fn validate(&self) -> Result<()> {
        let ob = self;
        if let Some(tr) = ob.transport.as_ref().and_then(TransportField::as_config)
            && tr.transport_type == "xhttp"
        {
            crate::xhttp::XhttpOptions::from_transport(tr)?;
        }
        match ob.outbound_type.as_str() {
            "direct" | "block" | "dns" => {}
            "shadowsocks" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("shadowsocks outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("shadowsocks outbound '{}' missing server_port", ob.tag);
                }
                if ob.method.as_deref().unwrap_or("").is_empty() {
                    bail!("shadowsocks outbound '{}' missing method", ob.tag);
                }
                if ob.password.is_none() {
                    bail!("shadowsocks outbound '{}' missing password", ob.tag);
                }
            }
            "vless" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("vless outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("vless outbound '{}' missing server_port", ob.tag);
                }
                if let Some(tf) = &ob.transport
                    && tf.as_config().is_none()
                {
                    bail!(
                        "vless outbound '{}' transport must be a transport object",
                        ob.tag
                    );
                }
                if ob.multiplex.as_ref().is_some_and(|m| m.enabled)
                    && ob
                        .flow
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|f| !f.is_empty())
                {
                    bail!(
                        "vless outbound '{}' cannot combine flow with multiplex",
                        ob.tag
                    );
                }
                if let Some(pe) = ob
                    .packet_encoding
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !pe.eq_ignore_ascii_case("xudp")
                {
                    bail!(
                        "vless outbound '{}' unsupported packet_encoding '{}' (expected xudp)",
                        ob.tag,
                        pe
                    );
                }
            }
            "vmess" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("vmess outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("vmess outbound '{}' missing server_port", ob.tag);
                }
                if ob.alter_id.unwrap_or(0) != 0 {
                    bail!(
                        "vmess outbound '{}' legacy alter_id != 0 is deprecated/insecure; use AEAD (alter_id = 0)",
                        ob.tag
                    );
                }
                if let Some(sec) = ob
                    .security
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match sec.to_ascii_lowercase().as_str() {
                        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" => {}
                        other => bail!(
                            "vmess outbound '{}' unsupported security '{}'",
                            ob.tag,
                            other
                        ),
                    }
                }
                if let Some(pe) = ob
                    .packet_encoding
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match pe.to_ascii_lowercase().as_str() {
                        "xudp" | "packetaddr" => {}
                        other => bail!(
                            "vmess outbound '{}' unsupported packet_encoding '{}' (expected xudp or packetaddr)",
                            ob.tag,
                            other
                        ),
                    }
                }
                if let Some(tf) = &ob.transport
                    && tf.as_config().is_none()
                {
                    bail!(
                        "vmess outbound '{}' transport must be a transport object",
                        ob.tag
                    );
                }
            }
            "hysteria2" if ob.realm.is_some() => {}
            "hysteria2" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("hysteria2 outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 && ob.server_ports.0.is_empty() {
                    bail!("hysteria2 outbound '{}' missing server_port", ob.tag);
                }
            }
            "tuic" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("tuic outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("tuic outbound '{}' missing server_port", ob.tag);
                }
                let u = ob.uuid.as_deref().unwrap_or("");
                if uuid::Uuid::parse_str(u).is_err() {
                    bail!("tuic outbound '{}' has invalid uuid '{}'", ob.tag, u);
                }
            }
            "naive" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("naive outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("naive outbound '{}' missing server_port", ob.tag);
                }
                validate_http_extra_headers(&ob.extra_headers)
                    .map_err(|e| anyhow::anyhow!("naive outbound '{}': {e}", ob.tag))?;
            }
            "mieru" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("mieru outbound '{}' missing server", ob.tag);
                }
                let has_port = ob.server_port.unwrap_or(0) != 0;
                let range_opt = ob
                    .port_range
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let has_server_ports = !ob.server_ports.0.is_empty();
                if !has_port && range_opt.is_none() && !has_server_ports {
                    bail!(
                        "mieru outbound '{}' requires server_port/port, port_range, or server_ports",
                        ob.tag
                    );
                }
                if range_opt.is_some() && (has_port || has_server_ports) {
                    bail!(
                        "mieru outbound '{}' cannot combine port_range with server_port or server_ports",
                        ob.tag
                    );
                }
                if let Some(range) = range_opt {
                    parse_port_range(range)
                        .map_err(|e| anyhow::anyhow!("mieru outbound '{}': {e}", ob.tag))?;
                }
                for spec in &ob.server_ports.0 {
                    parse_port_spec_item(spec)
                        .map_err(|e| anyhow::anyhow!("mieru outbound '{}': {e}", ob.tag))?;
                }
                let user = ob.username.as_deref().unwrap_or("");
                if user.is_empty() {
                    bail!("mieru outbound '{}' missing username", ob.tag);
                }
                if user.len() > 64 {
                    bail!(
                        "mieru outbound '{}' username exceeds 64 bytes ({})",
                        ob.tag,
                        user.len()
                    );
                }
                if ob.password.as_deref().unwrap_or("").is_empty() {
                    bail!("mieru outbound '{}' missing password", ob.tag);
                }
                if let Some(level) = ob.multiplexing.as_deref().filter(|l| !l.is_empty())
                    && !matches!(
                        level,
                        "MULTIPLEXING_DEFAULT"
                            | "MULTIPLEXING_OFF"
                            | "MULTIPLEXING_LOW"
                            | "MULTIPLEXING_MIDDLE"
                            | "MULTIPLEXING_HIGH"
                    )
                {
                    bail!("invalid multiplexing level: {level}");
                }
                if let Some(tf) = &ob.transport {
                    let tname = tf.as_name().ok_or_else(|| {
                        anyhow::anyhow!(
                            "mieru outbound '{}' transport must be \"TCP\" or \"UDP\"",
                            ob.tag
                        )
                    })?;
                    if !tname.eq_ignore_ascii_case("TCP") && !tname.eq_ignore_ascii_case("UDP") {
                        bail!(
                            "mieru outbound '{}' unsupported transport '{}' (expected TCP or UDP)",
                            ob.tag,
                            tname
                        );
                    }
                }
            }
            "trojan" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("trojan outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("trojan outbound '{}' missing server_port", ob.tag);
                }
                if ob.password.as_deref().unwrap_or("").is_empty() {
                    bail!("trojan outbound '{}' missing password", ob.tag);
                }
                if let Some(tf) = &ob.transport
                    && tf.as_config().is_none()
                {
                    bail!(
                        "trojan outbound '{}' transport must be a transport object",
                        ob.tag
                    );
                }
            }
            "anytls" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("anytls outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("anytls outbound '{}' missing server_port", ob.tag);
                }
                if ob.password.as_deref().unwrap_or("").is_empty() {
                    bail!("anytls outbound '{}' missing password", ob.tag);
                }
            }
            "socks" | "socks5" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("socks outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("socks outbound '{}' missing server_port", ob.tag);
                }
                if let Some(ver) = ob.version_text().filter(|s| !s.is_empty())
                    && ver != "5"
                {
                    bail!(
                        "socks outbound '{}' unsupported SOCKS version '{}' (only version '5' is supported)",
                        ob.tag,
                        ver
                    );
                }
            }
            "http" => {
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("http outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("http outbound '{}' missing server_port", ob.tag);
                }
            }
            "trusttunnel" => {
                if ob.quic {
                    bail!(
                        "trusttunnel outbound '{}' does not support quic=true (HTTP/2 only)",
                        ob.tag
                    );
                }
                if ob.server.as_deref().unwrap_or("").is_empty() {
                    bail!("trusttunnel outbound '{}' missing server", ob.tag);
                }
                if ob.server_port.unwrap_or(0) == 0 {
                    bail!("trusttunnel outbound '{}' missing server_port", ob.tag);
                }
                if ob.username.as_deref().unwrap_or("").is_empty()
                    || ob.password.as_deref().unwrap_or("").is_empty()
                {
                    bail!(
                        "trusttunnel outbound '{}' missing username or password",
                        ob.tag
                    );
                }
            }
            "selector" | "urltest" | "fallback" => {}
            "wireguard" | "awg" | "masque" => {
                if ob.outbound_type == "masque"
                    && let Some(tf) = &ob.transport
                    && tf.as_name().is_none()
                {
                    bail!(
                        "masque outbound '{}' transport must be a string ('h3' or 'h2')",
                        ob.tag
                    );
                }
                validate_endpoint_config(&ob.to_endpoint_config())?;
            }
            "desync2" => {}
            "desync" => {
                if let Some(ttl) = ob.ttl
                    && !(1..=255).contains(&ttl)
                {
                    bail!(
                        "desync outbound '{}': ttl and udp_ttl must be 1..255 (got ttl={ttl})",
                        ob.tag
                    );
                }
                if let Some(udp_ttl) = ob.udp_ttl
                    && !(1..=255).contains(&udp_ttl)
                {
                    bail!(
                        "desync outbound '{}': ttl and udp_ttl must be 1..255 (got udp_ttl={udp_ttl})",
                        ob.tag
                    );
                }
                if let Some(r) = ob.repeats
                    && r > 16
                {
                    bail!(
                        "desync outbound '{}': repeats must be 0..=16 (got {r})",
                        ob.tag
                    );
                }
                if let Some(r) = ob.udp_repeats
                    && r > 16
                {
                    bail!(
                        "desync outbound '{}': udp_repeats must be 0..=16 (got {r})",
                        ob.tag
                    );
                }
                if let Some(r) = ob.quic_repeats
                    && r > 16
                {
                    bail!(
                        "desync outbound '{}': quic_repeats must be 0..=16 (got {r})",
                        ob.tag
                    );
                }
                if let Some(ad) = &ob.adaptive {
                    if ad.max_buffer == Some(0) {
                        bail!(
                            "desync outbound '{}': adaptive.max_buffer must be > 0",
                            ob.tag
                        );
                    }
                    if let Some(ma) = ad.max_attempts
                        && !(1..=64).contains(&ma)
                    {
                        bail!(
                            "desync outbound '{}': adaptive.max_attempts must be 1..=64 (got {ma})",
                            ob.tag
                        );
                    }
                    if let Some(mc) = ad.max_concurrent
                        && !(1..=64).contains(&mc)
                    {
                        bail!(
                            "desync outbound '{}': adaptive.max_concurrent must be 1..=64 (got {mc})",
                            ob.tag
                        );
                    }
                    if let Some(me) = ad.max_entries
                        && !(1..=16384).contains(&me)
                    {
                        bail!(
                            "desync outbound '{}': adaptive.max_entries must be 1..=16384 (got {me})",
                            ob.tag
                        );
                    }
                }
            }
            other => {
                bail!("unknown outbound type: {other}");
            }
        }
        if let Some(mux) = &ob.multiplex
            && mux.enabled
        {
            if !matches!(
                ob.outbound_type.as_str(),
                "vless" | "vmess" | "trojan" | "shadowsocks"
            ) {
                bail!(
                    "outbound '{}' ({}) does not support multiplex",
                    ob.tag,
                    ob.outbound_type
                );
            }
            if let Some(proto) = mux
                .protocol
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !matches!(
                    proto.to_ascii_lowercase().as_str(),
                    "h2mux" | "smux" | "yamux"
                )
            {
                bail!(
                    "outbound '{}' unsupported multiplex protocol '{}' (expected h2mux, smux, or yamux)",
                    ob.tag,
                    proto
                );
            }
            if mux.brutal.as_ref().is_some_and(|b| b.enabled) {
                bail!(
                    "outbound '{}' multiplex.brutal requires kernel TCP Brutal module and is not supported",
                    ob.tag
                );
            }
            if mux.max_streams.unwrap_or(0) > 0
                && (mux.max_connections.unwrap_or(0) > 0 || mux.min_streams.unwrap_or(0) > 0)
            {
                bail!(
                    "outbound '{}' multiplex cannot combine max_streams with max_connections or min_streams",
                    ob.tag
                );
            }
        }
        Ok(())
    }
}

pub fn check_http_clients(clients: &[HttpClientConfig]) -> Result<()> {
    let mut seen = HashSet::new();
    for client in clients {
        if client.tag.is_empty() {
            bail!("missing http client tag");
        }
        if !seen.insert(client.tag.as_str()) {
            bail!("duplicate http client tag: {}", client.tag);
        }
    }
    Ok(())
}

fn host_is_domain(h: &str) -> bool {
    let h = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h);
    crate::addr::parse_zoned_ip(h).is_none()
}

fn go_split_host(s: &str) -> Option<&str> {
    let colon = s.rfind(':')?;
    let (host, after_open, after_close) = if s.starts_with('[') {
        let end = s.find(']')?;
        if end + 1 != colon {
            return None;
        }
        (&s[1..end], 1, end + 1)
    } else {
        let host = &s[..colon];
        if host.contains(':') {
            return None;
        }
        (host, 0, colon + 1)
    };
    if s[after_open..].contains('[') || s[after_close..].contains(']') {
        return None;
    }
    Some(host)
}

fn socksaddr_is_domain(s: &str) -> bool {
    let host = go_split_host(s).unwrap_or(s);
    !host.is_empty() && host_is_domain(host)
}

fn client_dial(
    detour: Option<&str>,
    resolver: Option<&str>,
    dns_tags: &HashSet<&str>,
) -> std::result::Result<bool, String> {
    match resolver.filter(|t| !t.is_empty()) {
        Some(t) if !dns_tags.contains(t) => Err(format!("domain resolver not found: {t}")),
        Some(_) => Ok(false),
        None => Ok(detour.is_none_or(str::is_empty)),
    }
}

fn shared_client_dial(
    c: &HttpClientConfig,
    dns_tags: &HashSet<&str>,
) -> std::result::Result<bool, String> {
    client_dial(
        c.detour.as_deref(),
        c.domain_resolver.as_ref().and_then(|r| r.server()),
        dns_tags,
    )
    .map_err(|e| format!("create shared http_client[{}]: {e}", c.tag))
}

const TUN_STACK_DEPRECATED: &str = "`stack` option in TUN is deprecated in sing-box 1.15.0 and will be removed in sing-box 1.17.0, checkout documentation for migration: https://sing-box.sagernet.org/migration/#migrate-tun-stack";

fn deprecation(allowed: bool) -> Result<()> {
    if !allowed {
        crate::std_log("ERROR", MISSING_DOMAIN_RESOLVER_DEPRECATED);
        bail!(
            "to continuing using this feature, set environment variable ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true"
        );
    }
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| crate::std_log("WARN", MISSING_DOMAIN_RESOLVER_DEPRECATED));
    Ok(())
}

fn stun_is_domain(ob: &OutboundConfig) -> bool {
    ob.outbound_type == "hysteria2"
        && ob
            .realm
            .as_ref()
            .is_some_and(|r| r.stun_servers.0.iter().any(|s| socksaddr_is_domain(s)))
}

fn dialer_resolves_domains(ob: &OutboundConfig) -> bool {
    let server_is_domain = || {
        ob.server
            .as_deref()
            .is_some_and(|h| !h.is_empty() && host_is_domain(h))
    };
    let (remote_is_domain, resolver_on_detour) = match ob.outbound_type.as_str() {
        "direct" | "desync" | "desync2" => (true, false),
        "naive" => (true, true),
        "hysteria2" => (server_is_domain() || stun_is_domain(ob), stun_is_domain(ob)),
        "selector" | "urltest" | "fallback" | "block" | "dns" | "masque" => (false, false),
        _ => (server_is_domain(), false),
    };
    remote_is_domain
        && (resolver_on_detour || ob.detour.as_deref().is_none_or(str::is_empty))
        && ob
            .domain_resolver
            .as_ref()
            .and_then(|r| r.server())
            .is_none()
}

fn endpoint_resolves_domains(ep: &EndpointConfig) -> bool {
    let remote_is_domain = match ep.endpoint_type.as_str() {
        "wireguard" | "awg" => ep
            .peers
            .iter()
            .any(|p| host_is_domain(p.address.as_deref().unwrap_or(""))),
        _ => false,
    };
    remote_is_domain
        && ep
            .domain_resolver
            .as_ref()
            .and_then(|r| r.server())
            .is_none()
}

const MISSING_DOMAIN_RESOLVER_DEPRECATED: &str = "missing `route.default_domain_resolver` or `domain_resolver` in dial fields is deprecated in sing-box 1.12.0 and will be removed in sing-box 1.14.0, checkout documentation for migration: https://sing-box.sagernet.org/migration/#migrate-outbound-dns-rule-items-to-domain-resolver";

fn go_parse_bool_true(v: &str) -> bool {
    matches!(v, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

pub fn deprecated_feature_enabled(name: &str) -> bool {
    std::env::var(format!("ENABLE_DEPRECATED_{name}")).is_ok_and(|v| go_parse_bool_true(&v))
}

impl Config {
    pub fn from_json_str(s: &str) -> Result<Self> {
        let cfg: Config = serde_json::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn uses_fallback_direct(&self) -> bool {
        self.outbounds.is_empty() && self.route_final().is_none()
    }

    pub fn default_outbound_tag(&self) -> String {
        self.route_final()
            .or_else(|| self.outbounds.first().map(|o| o.tag.as_str()))
            .unwrap_or("direct")
            .to_string()
    }

    pub fn route_final(&self) -> Option<&str> {
        self.route
            .as_ref()
            .and_then(|r| r.final_outbound.as_deref())
            .filter(|f| !f.is_empty())
    }

    fn needs_domain_resolver(&self) -> bool {
        self.route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref())
            .and_then(|r| r.server())
            .is_none()
            && self.dns.as_ref().map_or(0, |d| d.servers.len()) >= 2
    }

    fn dns_tags(&self) -> HashSet<&str> {
        self.dns
            .iter()
            .flat_map(|d| &d.servers)
            .map(|s| s.tag.as_str())
            .collect()
    }

    pub fn start_http_clients(&self, deprecated_allowed: bool) -> Result<()> {
        let needed = self.needs_domain_resolver();
        let dns_tags = self.dns_tags();
        let shared = |t: &str| self.http_clients.iter().find(|c| c.tag == t);
        let default_unknown = self
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref())
            .and_then(|r| r.server())
            .filter(|t| !dns_tags.contains(t));
        let fallback = |prefix: &str| -> Result<()> {
            if let Some(z) = default_unknown {
                bail!("{prefix}default domain resolver not found: {z}");
            }
            if needed {
                deprecation(deprecated_allowed)?;
            }
            Ok(())
        };
        let check = |c: &HttpClientConfig, prefix: &str| -> Result<()> {
            match shared_client_dial(c, &dns_tags) {
                Err(e) => bail!("{prefix}{e}"),
                Ok(true) => fallback(&format!("{prefix}create shared http_client[{}]: ", c.tag)),
                Ok(false) => Ok(()),
            }
        };
        let route = self.route.as_ref();
        let prefix = "start service: start http-client: resolve default http client: ";
        let default = match route
            .and_then(|r| r.default_http_client.as_deref())
            .filter(|t| !t.is_empty())
        {
            Some(t) => {
                Some(shared(t).ok_or_else(|| anyhow!("{prefix}http_client not found: {t}"))?)
            }
            None => self.http_clients.first(),
        };
        if let Some(c) = default {
            check(c, prefix)?;
        }
        for (i, rs) in route.iter().flat_map(|r| &r.rule_set).enumerate() {
            let Some(hc) = rs.http_client.as_ref().filter(|h| !h.is_empty()) else {
                continue;
            };
            if rs.source_type != "remote" {
                continue;
            }
            let prefix = format!(
                "start service: start router: initialize rule-set[{i}]: create rule-set http client: "
            );
            if rs.download_detour.as_deref().is_some_and(|d| !d.is_empty()) {
                bail!("{prefix}http_client is conflict with deprecated download_detour field");
            }
            match hc {
                HttpClientRef::Tag(t) => {
                    let c =
                        shared(t).ok_or_else(|| anyhow!("{prefix}http_client not found: {t}"))?;
                    check(c, &prefix)?;
                }
                HttpClientRef::Inline(c) => match client_dial(
                    c.detour.as_deref(),
                    c.domain_resolver.as_ref().and_then(|r| r.server()),
                    &dns_tags,
                ) {
                    Err(e) => bail!("{prefix}{e}"),
                    Ok(true) => fallback(&prefix)?,
                    Ok(false) => {}
                },
            }
        }
        Ok(())
    }

    fn realm_client_dial(
        &self,
        i: usize,
        ob: &OutboundConfig,
        dns_tags: &HashSet<&str>,
    ) -> Result<Option<(String, bool)>> {
        let Some(realm) = ob
            .realm
            .as_ref()
            .filter(|_| ob.outbound_type == "hysteria2")
        else {
            return Ok(None);
        };
        let ctx = |e: String| anyhow!("initialize outbound[{i}]: create realm http client: {e}");
        if let Some(serde_json::Value::String(t)) = &realm.http_client
            && !t.is_empty()
        {
            let c = self
                .http_clients
                .iter()
                .find(|c| c.tag == *t)
                .ok_or_else(|| ctx(format!("http_client not found: {t}")))?;
            let dial = shared_client_dial(c, dns_tags).map_err(ctx)?;
            return Ok(Some((format!("create shared http_client[{t}]: "), dial)));
        }
        let hc = realm.http_client.clone().unwrap_or_default();
        let resolver = match hc.get("domain_resolver") {
            Some(serde_json::Value::String(t)) => Some(t.as_str()),
            Some(v) => v.get("server").and_then(|t| t.as_str()),
            None => None,
        };
        let dial = client_dial(
            hc.get("detour").and_then(|t| t.as_str()),
            resolver,
            dns_tags,
        )
        .map_err(ctx)?;
        Ok(Some((String::new(), dial)))
    }

    pub fn check_domain_resolvers(&self, deprecated_allowed: bool) -> Result<bool> {
        let needed = self.needs_domain_resolver();
        let dns_tags = self.dns_tags();
        let mut reported = false;
        let mut report = || -> Result<()> {
            if needed {
                deprecation(deprecated_allowed)?;
                reported = true;
            }
            Ok(())
        };
        if self.endpoints.iter().any(endpoint_resolves_domains) {
            report()?;
        }
        for (i, ob) in self.outbounds.iter().enumerate() {
            if dialer_resolves_domains(ob) {
                if needed && (ob.outbound_type == "naive" || stun_is_domain(ob)) {
                    bail!(
                        "initialize outbound[{i}]: missing domain resolver for domain server address"
                    );
                }
                report()?;
            }
            if let Some((_, true)) = self.realm_client_dial(i, ob, &dns_tags)? {
                report()?;
            }
        }
        if self.uses_fallback_direct() {
            report()?;
        }
        Ok(reported)
    }

    pub fn validate(&self) -> Result<()> {
        check_http_clients(&self.http_clients)?;
        self.check_items()?;
        self.check_references()?;
        self.check_rule_targets()
    }

    pub fn check_items(&self) -> Result<()> {
        let mut outbound_tags = HashSet::new();
        if self.uses_fallback_direct() {
            outbound_tags.insert("direct");
        }
        for tag in self
            .outbounds
            .iter()
            .map(|o| &o.tag)
            .chain(self.endpoints.iter().map(|e| &e.tag))
        {
            if !outbound_tags.insert(tag.as_str()) {
                bail!("duplicate outbound/endpoint tag: {tag}");
            }
        }

        let mut dns_server_tags: HashSet<&str> = HashSet::new();
        let mut forwarding_dns_tags: HashSet<&str> = HashSet::new();
        if let Some(dns) = &self.dns {
            let default_tag = dns.final_tag();
            let mut has_fakeip = false;
            for (i, srv) in dns.servers.iter().enumerate() {
                srv.check_address()
                    .with_context(|| format!("initialize DNS server[{i}]"))?;
                let tag = srv.tag.as_str();
                if !tag.is_empty() && !dns_server_tags.insert(tag) {
                    bail!("initialize DNS server[{i}]: duplicate DNS server tag: {tag}");
                }
                if srv.is_fakeip_server() {
                    if default_tag.map_or(i == 0, |t| t == tag) {
                        bail!("initialize DNS server[{i}]: default server cannot be fakeip");
                    }
                    if has_fakeip {
                        bail!(
                            "initialize DNS server[{i}]: multiple fakeip server are not supported"
                        );
                    }
                    has_fakeip = true;
                } else if !tag.is_empty() && !srv.is_rcode_server() {
                    forwarding_dns_tags.insert(tag);
                }
                if let Some(cs) = srv
                    .client_subnet
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parse_ip_or_cidr(cs).map_err(|e| {
                        anyhow::anyhow!(
                            "dns server '{}' invalid client_subnet '{cs}': {e}",
                            srv.tag
                        )
                    })?;
                }
            }
            if let Some(cs) = dns
                .client_subnet
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parse_ip_or_cidr(cs)
                    .map_err(|e| anyhow::anyhow!("dns.client_subnet '{cs}' invalid: {e}"))?;
            }
            for rule in &dns.rules {
                if let Some(cs) = rule
                    .client_subnet
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parse_ip_or_cidr(cs).map_err(|e| {
                        anyhow::anyhow!("dns rule invalid client_subnet '{cs}': {e}")
                    })?;
                }
            }
        }

        for (i, ep) in self.endpoints.iter().enumerate() {
            validate_endpoint_config(ep).with_context(|| format!("initialize endpoint[{i}]"))?;
        }
        for (i, ep) in self.endpoints.iter().enumerate() {
            if let Some(dr_tag) = ep.domain_resolver.as_ref().and_then(|r| r.server()) {
                if !dns_server_tags.contains(dr_tag) {
                    bail!("initialize endpoint[{i}]: domain resolver not found: {dr_tag}");
                }
                if !forwarding_dns_tags.contains(dr_tag) {
                    bail!(
                        "endpoint '{}' domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                        ep.tag,
                        dr_tag
                    );
                }
            }
        }
        let mut inbound_tags = HashSet::new();
        for (i, ib) in self.inbounds.iter().enumerate() {
            ib.refuse_legacy()
                .with_context(|| format!("inbounds[{i}]"))?;
            if !ib.tag.is_empty() && !inbound_tags.insert(ib.tag.as_str()) {
                bail!("duplicate inbound tag '{}'", ib.tag);
            }
            match ib.inbound_type.as_str() {
                "socks" | "socks5" | "http" | "mixed" | "tproxy" | "redirect" | "direct"
                | "tun" => {}
                other => {
                    bail!("unsupported inbound type '{}' (tag '{}')", other, ib.tag);
                }
            }
            if ib.inbound_type == "tun" && ib.stack.as_deref().is_some_and(|s| !s.is_empty()) {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| crate::std_log("WARN", TUN_STACK_DEPRECATED));
            }
        }

        for ob in &self.outbounds {
            ob.validate()?;
        }
        for (i, ob) in self.outbounds.iter().enumerate() {
            if let Some(dr_tag) = ob.domain_resolver.as_ref().and_then(|r| r.server()) {
                if !dns_server_tags.contains(dr_tag) {
                    bail!("initialize outbound[{i}]: domain resolver not found: {dr_tag}");
                }
                if !forwarding_dns_tags.contains(dr_tag) {
                    bail!(
                        "outbound '{}' domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                        ob.tag,
                        dr_tag
                    );
                }
            }
        }
        if let Some(dr_tag) = self
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref())
            .and_then(|r| r.server())
        {
            if !dns_server_tags.contains(dr_tag) {
                if let Some(i) = self.endpoints.iter().position(endpoint_resolves_domains) {
                    bail!("initialize endpoint[{i}]: default domain resolver not found: {dr_tag}");
                }
                let dns_tags = self.dns_tags();
                for (i, ob) in self.outbounds.iter().enumerate() {
                    if dialer_resolves_domains(ob) {
                        bail!(
                            "initialize outbound[{i}]: default domain resolver not found: {dr_tag}"
                        );
                    }
                    if let Some((p, true)) = self.realm_client_dial(i, ob, &dns_tags)? {
                        bail!(
                            "initialize outbound[{i}]: create realm http client: {p}default domain resolver not found: {dr_tag}"
                        );
                    }
                }
                if self.uses_fallback_direct() {
                    bail!(
                        "create direct outbound for fallback: default domain resolver not found: {dr_tag}"
                    );
                }
            } else if !forwarding_dns_tags.contains(dr_tag) {
                bail!(
                    "route.default_domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                    dr_tag
                );
            }
        }
        self.check_domain_resolvers(deprecated_feature_enabled("MISSING_DOMAIN_RESOLVER"))?;

        Ok(())
    }

    pub fn check_references(&self) -> Result<()> {
        if let Some(fin) = self.route_final()
            && !self.has_outbound(fin)
        {
            bail!("default outbound not found: {fin}");
        }
        self.check_dependencies()?;
        if let Some(fin) = self.dns.as_ref().and_then(DnsConfig::final_tag)
            && !self.dns_tags().contains(fin)
        {
            bail!("default DNS server not found: {fin}");
        }
        if let Some(dns) = &self.dns {
            let tags = self.dns_tags();
            for (i, rule) in dns.rules.iter().enumerate() {
                if let Some(tag) = rule.server.as_deref().filter(|t| !t.trim().is_empty())
                    && !tags.contains(tag.trim())
                    && !(tags.is_empty() && tag == "local")
                {
                    bail!("initialize dns router: dns rule[{i}]: server not found: {tag}");
                }
            }
        }
        Ok(())
    }

    fn has_outbound(&self, tag: &str) -> bool {
        self.outbounds.iter().any(|o| o.tag == tag)
            || self.endpoints.iter().any(|e| e.tag == tag)
            || (tag == "direct" && self.uses_fallback_direct())
    }

    fn check_dependencies(&self) -> Result<()> {
        let mut nodes: Vec<(&str, Vec<&str>)> = Vec::new();
        for ob in &self.outbounds {
            let mut deps: Vec<&str> = Vec::new();
            if ob.is_group() {
                deps.extend(ob.outbounds.iter().map(String::as_str));
            }
            deps.extend(trimmed(&ob.detour));
            nodes.push((&ob.tag, deps));
        }
        if self.uses_fallback_direct() {
            nodes.push(("direct", Vec::new()));
        }
        for ep in &self.endpoints {
            nodes.push((&ep.tag, trimmed(&ep.detour).into_iter().collect()));
        }

        let mut sorted: HashSet<&str> = HashSet::new();
        loop {
            let before = sorted.len();
            for (tag, deps) in &nodes {
                if deps.iter().all(|d| sorted.contains(d)) {
                    sorted.insert(tag);
                }
            }
            if sorted.len() == before {
                break;
            }
        }
        let Some(mut node) = nodes.iter().find(|(tag, _)| !sorted.contains(tag)) else {
            return Ok(());
        };
        let mut tree = vec![node.0];
        while let Some(&next) = node.1.iter().find(|d| !sorted.contains(*d)) {
            if tree.contains(&next) {
                bail!(
                    "circular outbound dependency: {} -> {next}",
                    tree.join(" -> ")
                );
            }
            let Some(found) = nodes.iter().find(|(tag, _)| *tag == next) else {
                bail!("dependency[{next}] not found for outbound[{}]", node.0);
            };
            tree.push(next);
            node = found;
        }
        Ok(())
    }

    pub fn check_rule_targets(&self) -> Result<()> {
        let dns_tags = self.dns_tags();
        for (i, rule) in self.route.iter().flat_map(|r| &r.rules).enumerate() {
            if let Some(tag) = rule.outbound.as_deref().filter(|t| !t.is_empty())
                && !self.has_outbound(tag)
            {
                bail!("initialize router: rule[{i}]: outbound not found: {tag}");
            }
            if rule.action.as_deref() == Some("resolve")
                && let Some(tag) = rule.server.as_deref().filter(|t| !t.is_empty())
                && !dns_tags.contains(tag)
                && !(dns_tags.is_empty() && tag == "local")
            {
                bail!("initialize router: rule[{i}]: DNS server not found: {tag}");
            }
        }
        Ok(())
    }

    pub fn check_peer_keys(&self) -> Result<()> {
        let short = |key: &str| wg_key_len(key, "").is_ok_and(|n| n != 32);
        for ep in &self.endpoints {
            let (kind, tag) = (&ep.endpoint_type, &ep.tag);
            let fault = ep
                .peers
                .iter()
                .find_map(|p| match p.preshared_key.as_deref() {
                    _ if short(&p.public_key) => Some("get peer by public key"),
                    Some(psk) if !psk.trim().is_empty() && short(psk) => Some("set preshared key"),
                    _ => None,
                });
            match fault {
                Some(fault) if kind == "awg" => bail!(
                    "start service: start outbound: start endpoint/awg[{tag}]: set ipc config: IPC error -22: failed to {fault}: hex string does not fit the slice"
                ),
                Some(fault) => bail!(
                    "start service: start outbound: start endpoint/{kind}[{tag}]: setup wireguard: failed to {fault}"
                ),
                None => {}
            }
        }
        Ok(())
    }

    pub fn check_start(&self) -> Result<()> {
        let sets: HashSet<&str> = self
            .route
            .iter()
            .flat_map(|r| &r.rule_set)
            .map(|s| s.tag.as_str())
            .collect();
        fn missing<'a>(r: &'a RouteRuleConfig, sets: &HashSet<&str>) -> Option<&'a str> {
            r.rule_set
                .0
                .iter()
                .map(String::as_str)
                .find(|t| !sets.contains(t))
                .or_else(|| r.rules.iter().find_map(|c| missing(c, sets)))
        }
        for (i, rule) in self.route.iter().flat_map(|r| &r.rules).enumerate() {
            if let Some(tag) = missing(rule, &sets) {
                bail!(
                    "start service: start router: initialize rule[{i}]: rule-set not found: {tag}"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhttp_transport_options_are_checked_at_load() {
        let bad = r#"{"outbounds":[{"type":"vless","tag":"v","server":"a.test","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","transport":{"type":"xhttp","mode":"stream-one","download":{"path":"/d"}}}]}"#;
        let e = Config::from_json_str(bad).unwrap_err();
        assert!(
            format!("{e:#}").contains(r#"can not use "download" in "stream-one" mode"#),
            "{e:#}"
        );
    }

    #[test]
    fn hysteria2_with_server_ports_needs_no_server_port() {
        let ok = r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"a.test","server_ports":["20000:20009"]}]}"#;
        assert!(Config::from_json_str(ok).is_ok());
        let bad = r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"a.test"}]}"#;
        assert!(Config::from_json_str(bad).is_err());
    }

    #[test]
    fn parses_singbox_style_config() {
        let raw = r#"{
            "log": {"level": "info"},
            "inbounds": [
                {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080}
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"], "default": "direct"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ".example.com", "outbound": "direct"},
                    {"domain_suffix": ["a.org", "b.org"], "port": [80, 443], "outbound": "proxy"}
                ],
                "final": "proxy"
            },
            "experimental": {
                "clash_api": {"external_controller": "127.0.0.1:9090"}
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.outbounds.len(), 3);
        assert_eq!(
            cfg.route.as_ref().unwrap().rules[0].domain_suffix.0,
            vec![".example.com"]
        );
        assert_eq!(cfg.route.as_ref().unwrap().rules[1].port.0, vec![80, 443]);
    }

    #[test]
    fn rejects_cyclic_selector_groups() {
        let raw = r#"{
            "outbounds": [
                {"type": "selector", "tag": "g1", "outbounds": ["g2"]},
                {"type": "selector", "tag": "g2", "outbounds": ["g1"]}
            ]
        }"#;
        let err = Config::from_json_str(raw).unwrap_err().to_string();
        assert_eq!(err, "circular outbound dependency: g1 -> g2 -> g1");
    }

    #[test]
    fn mieru_multiplexing_accepts_only_the_reference_levels() {
        let cfg = |level: &str| {
            Config::from_json_str(&format!(
                r#"{{"outbounds":[{{"type":"mieru","tag":"m","server":"a","server_port":1,"transport":"TCP","username":"u","password":"p","multiplexing":"{level}"}}]}}"#
            ))
        };
        for ok in [
            "",
            "MULTIPLEXING_DEFAULT",
            "MULTIPLEXING_OFF",
            "MULTIPLEXING_LOW",
            "MULTIPLEXING_MIDDLE",
            "MULTIPLEXING_HIGH",
        ] {
            assert!(cfg(ok).is_ok(), "{ok}");
        }
        for bad in ["HIGH", "medium", "OFF", "multiplexing_high"] {
            let err = format!("{:#}", cfg(bad).unwrap_err());
            assert!(
                err.contains(&format!("invalid multiplexing level: {bad}")),
                "{err}"
            );
        }
    }

    #[test]
    fn validates_naive_and_mieru_configs() {
        let valid = r#"{
            "outbounds": [
                {
                    "type": "naive", "tag": "n-h2",
                    "server": "example.com", "server_port": 443,
                    "username": "u", "password": "p",
                    "extra_headers": {"User-Agent": "Custom"},
                    "insecure_concurrency": 2
                },
                {
                    "type": "naive", "tag": "n-h3",
                    "server": "example.com", "server_port": 443,
                    "quic": true, "quic_congestion_control": "bbr"
                },
                {
                    "type": "mieru", "tag": "m-tcp",
                    "server": "example.com", "server_port": 8443,
                    "transport": "TCP", "username": "alice", "password": "secret",
                    "multiplexing": "MULTIPLEXING_HIGH"
                },
                {
                    "type": "mieru", "tag": "m-udp-range",
                    "server": "example.com", "port-range": "2000-2010",
                    "transport": "UDP", "username": "alice", "password": "secret",
                    "mtu": 1400
                },
                {
                    "type": "mieru", "tag": "m-udp-server-ports",
                    "server": "example.com", "server_ports": ["10072-10074", "10080"],
                    "transport": "UDP", "username": "alice", "password": "secret"
                },
                {
                    "type": "mieru", "tag": "m-tcp-mixed-ports",
                    "server": "example.com", "server_port": 10071, "server_ports": ["10072:10074"],
                    "transport": "TCP", "username": "alice", "password": "secret"
                }
            ]
        }"#;
        let cfg = Config::from_json_str(valid).unwrap();
        assert_eq!(cfg.outbounds.len(), 6);
        assert_eq!(cfg.outbounds[3].port_range.as_deref(), Some("2000-2010"));
        assert_eq!(
            cfg.outbounds[4].server_ports.0,
            vec!["10072-10074".to_string(), "10080".to_string()]
        );
        assert_eq!(cfg.outbounds[5].server_port, Some(10071));
        assert_eq!(
            cfg.outbounds[5].server_ports.0,
            vec!["10072:10074".to_string()]
        );

        // Invalid: mieru with both port and port_range
        let both_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad",
                "server": "example.com", "server_port": 8443, "port_range": "2000-2010",
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(both_ports).is_err());

        // Invalid: mieru with bad server_ports item or combining port_range + server_ports
        let bad_server_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad-sp",
                "server": "example.com", "server_ports": ["10074-10072"],
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_server_ports).is_err());

        let range_and_server_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad-combo",
                "server": "example.com", "port_range": "2000-2010", "server_ports": ["3000-3005"],
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(range_and_server_ports).is_err());

        // Invalid: mieru with reversed port_range
        let bad_range = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad2",
                "server": "example.com", "port_range": "2010-2000",
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_range).is_err());

        // Invalid: mieru with non-TCP/UDP transport
        let bad_transport = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad3",
                "server": "example.com", "server_port": 8443,
                "transport": "QUIC", "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_transport).is_err());

        // Invalid: naive missing server_port
        let bad_naive = r#"{
            "outbounds": [{
                "type": "naive", "tag": "n-bad",
                "server": "example.com"
            }]
        }"#;
        assert!(Config::from_json_str(bad_naive).is_err());

        // Valid: mieru with server_port and empty port_range "", plus colon range
        let empty_range = r#"{
            "outbounds": [
                {
                    "type": "mieru", "tag": "m-empty-range",
                    "server": "example.com", "server_port": 8443, "port_range": "  ",
                    "username": "alice", "password": "secret"
                },
                {
                    "type": "mieru", "tag": "m-colon-range",
                    "server": "example.com", "port_range": "2000:2010",
                    "username": "alice", "password": "secret"
                }
            ]
        }"#;
        assert!(Config::from_json_str(empty_range).is_ok());

        // Invalid: mieru with username > 64 bytes or object transport
        let long_user = format!(
            r#"{{"outbounds":[{{"type":"mieru","tag":"m-u","server":"example.com","server_port":8443,"username":"{}","password":"s"}}]}}"#,
            "a".repeat(65)
        );
        assert!(Config::from_json_str(&long_user).is_err());

        let obj_transport = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-obj-t",
                "server": "example.com", "server_port": 8443,
                "transport": {"type": "TCP"},
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(obj_transport).is_err());

        // Invalid: naive forbidden hop-by-hop / Naive-managed / CRLF extra_headers
        for bad_hdrs in [
            r#"{"Connection": "keep-alive"}"#,
            r#"{"Host": "evil.example"}"#,
            r#"{"Padding": "override"}"#,
            r#"{"Proxy-Authorization": "Basic abc"}"#,
            r#"{"X-Test": "ok\r\nInjected: 1"}"#,
            r#"{"X-Test": "trailing-lf\n"}"#,
            r#"{"Bad Name": "val"}"#,
        ] {
            let raw = format!(
                r#"{{"outbounds":[{{"type":"naive","tag":"n-hdr","server":"example.com","server_port":443,"extra_headers":{bad_hdrs}}}]}}"#
            );
            assert!(
                Config::from_json_str(&raw).is_err(),
                "expected invalid extra_headers to fail: {bad_hdrs}"
            );
        }

        // Invalid: vless with string transport instead of transport object
        let bad_vless_tr = r#"{
            "outbounds": [{
                "type": "vless", "tag": "v-bad-tr",
                "server": "example.com", "server_port": 443,
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "transport": "xhttp"
            }]
        }"#;
        assert!(Config::from_json_str(bad_vless_tr).is_err());
    }

    #[test]
    fn unknown_dns_final_or_rule_server_fails_without_any_dns_servers() {
        let fin =
            r#"{"dns": {"final": "my-dns"}, "outbounds": [{"type": "direct", "tag": "direct"}]}"#;
        assert!(Config::from_json_str(fin).is_err());
        let rule = r#"{"dns": {"rules": [{"domain": ["example.com"], "server": "dns-doh"}]}}"#;
        assert!(Config::from_json_str(rule).is_err());
    }

    #[test]
    fn rules_may_name_the_fallback_direct_only_when_nothing_else_is_configured() {
        let rule = |extra: &str| {
            format!(
                r#"{{{extra}"route": {{"rules": [{{"inbound": ["a"], "outbound": "direct"}}]}}}}"#
            )
        };
        assert!(Config::from_json_str(&rule("")).is_ok());
        assert!(
            Config::from_json_str(&rule(r#""outbounds": [{"type": "block", "tag": "b"}], "#))
                .is_err()
        );
        let other = r#"{"route": {"rules": [{"inbound": ["a"], "outbound": "proxy"}]}}"#;
        assert!(Config::from_json_str(other).is_err());
    }

    #[test]
    fn an_unknown_dns_detour_passes_check_like_the_reference() {
        let cfg =
            r#"{"dns":{"servers":[{"type":"udp","tag":"d","server":"1.1.1.1","detour":"X"}]}}"#;
        assert!(Config::from_json_str(cfg).is_ok());
    }

    #[test]
    fn listening_inbounds_without_a_port_pass_check_like_the_reference() {
        for kind in ["socks", "http", "mixed", "tproxy", "redirect"] {
            let cfg = format!(r#"{{"inbounds":[{{"type":"{kind}","tag":"a"}}]}}"#);
            assert!(Config::from_json_str(&cfg).is_ok(), "{kind}");
        }
    }

    #[test]
    fn a_resolving_dialer_without_any_domain_resolver_fails_once_dns_has_two_servers() {
        let two = r#""dns":{"servers":[{"tag":"a","type":"udp","server":"1.1.1.1"},{"tag":"b","type":"udp","server":"9.9.9.9"}]}"#;
        let one = r#""dns":{"servers":[{"tag":"a","type":"udp","server":"1.1.1.1"}]}"#;
        let err = |body: String| {
            serde_json::from_str::<Config>(&format!("{{{body}}}"))
                .unwrap()
                .check_domain_resolvers(false)
                .err()
                .map(|e| e.to_string())
        };
        let msg = "to continuing using this feature, set environment variable ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true";
        assert_eq!(err(two.to_string()).as_deref(), Some(msg));
        assert_eq!(
            err(format!(
                r#"{two},"outbounds":[{{"type":"direct","tag":"d"}}]"#
            ))
            .as_deref(),
            Some(msg)
        );
        assert_eq!(err(one.to_string()), None);
        assert_eq!(
            err(format!(
                r#"{two},"outbounds":[{{"type":"direct","tag":"d","domain_resolver":"a"}}]"#
            )),
            None
        );
        assert_eq!(
            err(format!(
                r#"{two},"outbounds":[{{"type":"socks","tag":"s","server":"10.0.0.1","server_port":1}}]"#
            )),
            None
        );
        assert_eq!(
            err(format!(
                r#"{two},"route":{{"default_domain_resolver":"a"}}"#
            )),
            None
        );
    }

    #[test]
    fn http_clients_need_a_unique_tag() {
        let err = |c: &str| {
            Config::from_json_str(&format!(r#"{{"http_clients":{c}}}"#))
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(err(r#"[{"tag":"a"},{"tag":"b"}]"#), None);
        assert_eq!(
            err(r#"[{"tag":"a"},{"tag":"a"}]"#).as_deref(),
            Some("duplicate http client tag: a")
        );
        assert_eq!(
            err(r#"[{"tag":"a"},{}]"#).as_deref(),
            Some("missing http client tag")
        );
    }

    #[test]
    fn the_fallback_direct_ignores_endpoints_and_an_empty_final() {
        let wg = r#"{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=","peers":[{"address":"1.2.3.4","port":51820,"public_key":"Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=","allowed_ips":["0.0.0.0/0"]}]}"#;
        let rule = r#""route":{"rules":[{"inbound":["a"],"outbound":"direct"}]}"#;
        let endpoints_only = format!(r#"{{"endpoints":[{wg}],{rule}}}"#);
        let cfg = Config::from_json_str(&endpoints_only).unwrap();
        assert!(cfg.uses_fallback_direct());
        assert_eq!(cfg.default_outbound_tag(), "direct");
        let empty_final =
            r#"{"route":{"final":"","rules":[{"inbound":["a"],"outbound":"direct"}]}}"#;
        assert_eq!(
            Config::from_json_str(empty_final)
                .unwrap()
                .default_outbound_tag(),
            "direct"
        );
        let block = r#"{"outbounds":[{"type":"block","tag":"b"}],"route":{"final":""}}"#;
        assert_eq!(
            Config::from_json_str(block).unwrap().default_outbound_tag(),
            "b"
        );
        let fin = r#"{"outbounds":[{"type":"block","tag":"b"},{"type":"block","tag":"c"}],"route":{"final":"c"}}"#;
        assert_eq!(
            Config::from_json_str(fin).unwrap().default_outbound_tag(),
            "c"
        );
        let dr = format!(
            r#"{{"endpoints":[{wg}],"dns":{{"servers":[{{"tag":"a","type":"udp","server":"1.1.1.1"}}]}},"route":{{"default_domain_resolver":"zz"}}}}"#
        );
        assert_eq!(
            Config::from_json_str(&dr).unwrap_err().to_string(),
            "create direct outbound for fallback: default domain resolver not found: zz"
        );
    }

    #[test]
    fn the_final_dns_server_is_compared_as_written() {
        let err = |tag: &str, fin: &str| {
            let cfg = format!(
                r#"{{"dns":{{"servers":[{{"type":"local","tag":"{tag}"}}],"final":"{fin}"}}}}"#
            );
            Config::from_json_str(&cfg).map_or_else(|e| format!("{e:#}"), |_| String::new())
        };
        assert_eq!(err(" l ", " l "), "");
        assert_eq!(err("l", ""), "");
        assert_eq!(err("l", " l"), "default DNS server not found:  l");
        assert_eq!(err("l", " "), "default DNS server not found:  ");
    }

    #[test]
    fn endpoint_detours_are_checked_against_the_fallback_direct_too() {
        let err = |detour: &str| {
            let cfg = format!(
                r#"{{"endpoints":[{{"type":"wireguard","tag":"w","private_key":"YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=","detour":"{detour}"}}]}}"#
            );
            Config::from_json_str(&cfg).map_or_else(|e| format!("{e:#}"), |_| String::new())
        };
        assert_eq!(err("direct"), "");
        assert_eq!(err("q"), "dependency[q] not found for outbound[w]");
        assert_eq!(err("w"), "circular outbound dependency: w -> w");
    }

    #[test]
    fn a_resolve_rule_may_name_the_fallback_local_server_only_without_servers() {
        let rule = r#"{"route":{"rules":[{"action":"resolve","server":"local"}]}}"#;
        assert!(Config::from_json_str(rule).is_ok());
        assert_eq!(
            Config::from_json_str(&rule.replace("local", "other"))
                .unwrap_err()
                .to_string(),
            "initialize router: rule[0]: DNS server not found: other"
        );
        assert_eq!(
            Config::from_json_str(&rule.replace(
                r#"{"route""#,
                r#"{"dns":{"servers":[{"type":"local","tag":"x"}]},"route""#
            ))
            .unwrap_err()
            .to_string(),
            "initialize router: rule[0]: DNS server not found: local"
        );
    }

    #[test]
    fn a_rule_set_named_in_a_nested_rule_must_exist_at_start() {
        let cfg = |inner: &str| {
            Config::from_json_str(&format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"d"}}],"route":{{
                    "rule_set":[{{"type":"inline","tag":"known","rules":[{{"domain":["a.test"]}}]}}],
                    "rules":[{{"action":"sniff"}},{{"type":"logical","mode":"or","outbound":"d","rules":[{{"rule_set":["known"]}},{{"rule_set":["{inner}"]}}]}}]}}}}"#
            ))
            .unwrap()
        };
        assert!(cfg("known").check_start().is_ok());
        assert_eq!(
            cfg("typo").check_start().unwrap_err().to_string(),
            "start service: start router: initialize rule[1]: rule-set not found: typo"
        );
    }

    #[test]
    fn dns_servers_that_cannot_work_are_blamed_by_index() {
        let err = |servers: &str| {
            let cfg = format!(
                r#"{{"dns":{{"servers":[{servers}]}},"route":{{"default_domain_resolver":"l"}}}}"#
            );
            Config::from_json_str(&cfg).map_or_else(|e| format!("{e:#}"), |_| String::new())
        };
        let local = r#"{"type":"local","tag":"l"}"#;
        let fake =
            |tag: &str| format!(r#"{{"type":"fakeip","tag":"{tag}","inet6_range":"fc00::/18"}}"#);
        assert_eq!(err(&format!("{local},{}", fake("f"))), "");
        assert_eq!(
            err(&format!("{},{local}", fake("f"))),
            "initialize DNS server[0]: default server cannot be fakeip"
        );
        let last = format!(
            r#"{{"dns":{{"servers":[{},{local}],"final":"l"}},"route":{{"default_domain_resolver":"l"}}}}"#,
            fake("f")
        );
        assert!(Config::from_json_str(&last).is_ok());
        assert_eq!(
            Config::from_json_str(&last.replace(r#""final":"l""#, r#""final":"f""#))
                .map_or_else(|e| format!("{e:#}"), |_| String::new()),
            "initialize DNS server[0]: default server cannot be fakeip"
        );
        assert_eq!(
            err(&format!("{local},{},{}", fake("f"), fake("g"))),
            "initialize DNS server[2]: multiple fakeip server are not supported"
        );
        assert_eq!(
            err(&format!(r#"{local},{{"type":"fakeip","tag":"f"}}"#)),
            "initialize DNS server[1]: at least one of inet4_range or inet6_range must be set"
        );
        for (kind, port) in [
            ("udp", 53),
            ("tcp", 53),
            ("tls", 853),
            ("quic", 853),
            ("https", 443),
            ("h3", 443),
        ] {
            let server =
                |extra: &str| err(&format!(r#"{local},{{"type":"{kind}","tag":"x"{extra}}}"#));
            assert_eq!(server(r#","server":"192.0.2.53""#), "");
            assert_eq!(
                server(r#","tls":{"server_name":"a.test"}"#),
                format!("initialize DNS server[1]: invalid server address: :{port}")
            );
            assert_eq!(
                server(r#","server_port":5353,"tls":{"insecure":true}"#),
                "initialize DNS server[1]: invalid server address: :5353"
            );
            if port != 53 {
                assert_eq!(
                    server(""),
                    "initialize DNS server[1]: missing server_name or insecure=true"
                );
            }
        }
    }

    #[test]
    fn dns_rules_may_name_the_fallback_local_server_only_without_servers() {
        let rule = r#"{"dns":{"rules":[{"domain":["a.com"],"server":"local"}]}}"#;
        assert!(Config::from_json_str(rule).is_ok());
        assert!(Config::from_json_str(&rule.replace("\"local\"", "\" local\"")).is_err());
        assert!(Config::from_json_str(r#"{"dns":{"final":"local"}}"#).is_err());
        let with = r#"{"dns":{"servers":[{"tag":"x","type":"udp","server":"1.1.1.1"}],"rules":[{"domain":["a.com"],"server":"local"}]}}"#;
        assert!(Config::from_json_str(with).is_err());
    }

    #[test]
    fn resolving_dialers_follow_the_reference_detour_and_endpoint_rules() {
        let cfg = |body: &str| -> Config {
            serde_json::from_str(&format!(
                r#"{{"dns":{{"servers":[{{"tag":"a","type":"udp","server":"1.1.1.1"}},{{"tag":"b","type":"udp","server":"9.9.9.9"}}]}},{body}}}"#
            ))
            .unwrap()
        };
        let socks = r#"{"type":"socks","tag":"s","server":"10.0.0.1","server_port":1}"#;
        let deprecated = "to continuing using this feature, set environment variable ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true";
        let hard = |what: &str| {
            format!("initialize {what}: missing domain resolver for domain server address")
        };
        let wg = |extra: &str, addr: &str| {
            format!(r#"{{"type":"wireguard","tag":"wg"{extra},"peers":[{{"address":"{addr}"}}]}}"#)
        };
        let hy2 = |ob: &str, realm: &str| {
            format!(
                r#""outbounds":[{socks},{{"type":"hysteria2","tag":"h","password":"p","tls":{{"enabled":true}}{ob},"realm":{{"server_url":"https://r.example","realm_id":"x"{realm}}}}}]"#
            )
        };
        let ok = || (Ok(false), Ok(false));
        let warn = || (Err(deprecated.to_string()), Ok(true));
        let fatal = |m: String| (Err(m.clone()), Err(m));
        for (body, want) in [
            (
                format!(r#""outbounds":[{socks},{{"type":"desync","tag":"d"}}]"#),
                warn(),
            ),
            (
                format!(r#""outbounds":[{socks},{{"type":"desync2","tag":"d"}}]"#),
                warn(),
            ),
            (
                format!(
                    r#""outbounds":[{socks},{{"type":"naive","tag":"n","server":"n.example","server_port":443,"detour":"s"}}]"#
                ),
                fatal(hard("outbound[1]")),
            ),
            (
                format!(
                    r#""outbounds":[{socks},{{"type":"masque","tag":"m","server":"m.example"}},{{"type":"naive","tag":"n","server":"1.2.3.4","server_port":443}}]"#
                ),
                fatal(hard("outbound[2]")),
            ),
            (
                format!(
                    r#""outbounds":[{socks},{{"type":"desync","tag":"d"}},{{"type":"naive","tag":"n","server":"n.example","server_port":443}}]"#
                ),
                (Err(deprecated.to_string()), Err(hard("outbound[2]"))),
            ),
            (
                r#""outbounds":[{"type":"desync","tag":"d"}],"endpoints":[{"type":"masque","tag":"m","server":"m.example"}]"#.to_string(),
                warn(),
            ),
            (
                format!(
                    r#""outbounds":[{socks},{{"type":"trojan","tag":"t","server":"t.example","server_port":443,"detour":"s"}}]"#
                ),
                ok(),
            ),
            (
                r#""outbounds":[{"type":"socks","tag":"s","server":"fe80::1%eth0","server_port":1}]"#.to_string(),
                ok(),
            ),
            (
                format!(
                    r#""outbounds":[{socks}],"endpoints":[{}],"route":{{"final":"s"}}"#,
                    wg("", "wg.example")
                ),
                warn(),
            ),
            (
                format!(
                    r#""outbounds":[{socks}],"endpoints":[{}],"route":{{"final":"s"}}"#,
                    wg(r#","detour":"s""#, "wg.example")
                ),
                warn(),
            ),
            (
                format!(
                    r#""outbounds":[{socks}],"endpoints":[{}],"route":{{"final":"s"}}"#,
                    wg(r#","detour":"s""#, "1.2.3.4")
                ),
                ok(),
            ),
            (
                format!(
                    r#""outbounds":[{socks}],"endpoints":[{}],"route":{{"final":"s"}}"#,
                    wg(r#","domain_resolver":"a""#, "wg.example")
                ),
                ok(),
            ),
            (format!(r#""endpoints":[{}]"#, wg("", "1.2.3.4")), warn()),
            (format!(r#""outbounds":[{socks}]"#), ok()),
            (hy2(r#","detour":"s""#, r#","stun_servers":["stun.example:3478"]"#), fatal(hard("outbound[1]"))),
            (hy2("", r#","stun_servers":["stun.example:3478"],"http_client":{"detour":"s"}"#), fatal(hard("outbound[1]"))),
            (hy2(r#","domain_resolver":"a""#, r#","stun_servers":["stun.example:3478"]"#), warn()),
            (hy2("", r#","stun_servers":["1.2.3.4:3478"]"#), warn()),
            (hy2("", r#","stun_servers":["[::1]:3478"]"#), warn()),
            (hy2("", r#","stun_servers":["[[::1]]:3478"]"#), fatal(hard("outbound[1]"))),
            (hy2("", r#","stun_servers":["[::1]:34:78"]"#), fatal(hard("outbound[1]"))),
            (hy2("", r#","stun_servers":["[::1]:[3478"]"#), fatal(hard("outbound[1]"))),
            (hy2("", r#","stun_servers":["[::1]:3478]"]"#), fatal(hard("outbound[1]"))),
            (format!(r#"{},"http_clients":[{{"tag":"g","detour":"s"}}]"#, hy2("", r#","http_client":"""#)), warn()),
            (format!(r#"{},"http_clients":[{{"tag":"g","detour":"s"}}]"#, hy2("", r#","http_client":"g""#)), ok()),
            (format!(r#"{},"http_clients":[{{"tag":"k","detour":"s"}},{{"tag":"g"}}]"#, hy2("", r#","http_client":"g""#)), warn()),
            (hy2("", r#","http_client":"g""#), fatal("initialize outbound[1]: create realm http client: http_client not found: g".to_string())),
            (
                format!(r#"{},"http_clients":[{{"tag":"g","detour":"s","domain_resolver":"zz"}}]"#, hy2("", r#","http_client":"g""#)),
                fatal("initialize outbound[1]: create realm http client: create shared http_client[g]: domain resolver not found: zz".to_string()),
            ),
            (hy2(r#","domain_resolver":"a""#, ""), warn()),
            (hy2("", r#","http_client":{"detour":"s"}"#), ok()),
            (hy2("", r#","http_client":{"domain_resolver":"a"}"#), ok()),
            (hy2("", r#","http_client":{"domain_resolver":"zz"}"#), fatal("initialize outbound[1]: create realm http client: domain resolver not found: zz".to_string())),
        ] {
            let c = cfg(&body);
            let got = |allowed| c.check_domain_resolvers(allowed).map_err(|e| e.to_string());
            assert_eq!((got(false), got(true)), want, "{body}");
        }
        let with_default = cfg(
            r#""outbounds":[{"type":"desync","tag":"d"}],"route":{"default_domain_resolver":"a"}"#,
        );
        assert!(matches!(
            with_default.check_domain_resolvers(false),
            Ok(false)
        ));
        let unknown_default = |realm: &str, clients: &str| {
            Config::from_json_str(&format!(
                r#"{{"dns":{{"servers":[{{"tag":"a","type":"udp","server":"1.1.1.1"}}]}},"http_clients":[{clients}],"route":{{"default_domain_resolver":"zz"}},"outbounds":[{{"type":"socks","tag":"s","server":"10.0.0.1","server_port":1}},{{"type":"hysteria2","tag":"h","password":"p","tls":{{"enabled":true}},"realm":{{"server_url":"https://r.example","realm_id":"x"{realm}}}}}]}}"#
            ))
            .unwrap_err()
            .to_string()
        };
        assert_eq!(
            unknown_default(r#","http_client":"g""#, r#"{"tag":"g"}"#),
            "initialize outbound[1]: create realm http client: create shared http_client[g]: default domain resolver not found: zz"
        );
        assert_eq!(
            unknown_default("", r#"{"tag":"g","detour":"s"}"#),
            "initialize outbound[1]: create realm http client: default domain resolver not found: zz"
        );
        assert_eq!(
            unknown_default(r#","http_client":"q""#, r#"{"tag":"g"}"#),
            "initialize outbound[1]: create realm http client: http_client not found: q"
        );
        let one_dns: Config = serde_json::from_str(r#"{"outbounds":[{"type":"hysteria2","tag":"h","password":"p","tls":{"enabled":true},"realm":{"server_url":"https://r.example","realm_id":"x","http_client":{"domain_resolver":"zz"}}}]}"#).unwrap();
        assert_eq!(
            one_dns
                .check_domain_resolvers(true)
                .unwrap_err()
                .to_string(),
            "initialize outbound[0]: create realm http client: domain resolver not found: zz"
        );
        let two = r#"{"tag":"a","type":"udp","server":"1.1.1.1"},{"tag":"b","type":"udp","server":"9.9.9.9"}"#;
        let one = r#"{"tag":"a","type":"udp","server":"1.1.1.1"}"#;
        let start = |servers: &str, body: &str| {
            serde_json::from_str::<Config>(&format!(
                r#"{{"dns":{{"servers":[{servers}]}},{body}}}"#
            ))
            .unwrap()
            .start_http_clients(false)
            .map_err(|e| e.to_string())
        };
        let rs = |hc: &str| {
            format!(
                r#""route":{{"rule_set":[{{"type":"remote","tag":"r","url":"https://a/x.srs","http_client":"{hc}"}}]}}"#
            )
        };
        let deprecated = Err("to continuing using this feature, set environment variable ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true".to_string());
        let rs1 = |extra: &str| {
            format!(
                r#""route":{{"rule_set":[{{"type":"local","tag":"l","path":"/l.srs"}},{{"type":"remote","tag":"r","url":"https://a/x.srs"{extra}}}]}}"#
            )
        };
        let at1 = |e: &str| {
            Err(format!(
                "start service: start router: initialize rule-set[1]: create rule-set http client: {e}"
            ))
        };
        for (servers, body, want) in [
            (two, r#""http_clients":[{"tag":"g","detour":"s"},{"tag":"h"}]"#.to_string(), Ok(())),
            (two, r#""http_clients":[{"tag":"h"},{"tag":"g","detour":"s"}],"route":{"default_http_client":"g"}"#.to_string(), Ok(())),
            (two, format!(r#""http_clients":[{{"tag":"h","detour":"s"}},{{"tag":"k"}}],{}"#, rs("h")), Ok(())),
            (two, r#""http_clients":[{"tag":"h"},{"tag":"g","detour":"s"}]"#.to_string(), deprecated.clone()),
            (two, format!(r#""http_clients":[{{"tag":"k","detour":"s"}},{{"tag":"h"}}],{}"#, rs("h")), deprecated.clone()),
            (two, r#""http_clients":[{"tag":"h","domain_resolver":"a"}]"#.to_string(), Ok(())),
            (one, r#""http_clients":[{"tag":"h"}]"#.to_string(), Ok(())),
            (
                one,
                r#""http_clients":[{"tag":"h","detour":"s"}],"route":{"default_http_client":"zz"}"#.to_string(),
                Err("start service: start http-client: resolve default http client: http_client not found: zz".to_string()),
            ),
            (
                one,
                r#""http_clients":[{"tag":"h","detour":"s","domain_resolver":"zz"}]"#.to_string(),
                Err("start service: start http-client: resolve default http client: create shared http_client[h]: domain resolver not found: zz".to_string()),
            ),
            (
                one,
                format!(r#""http_clients":[{{"tag":"k","detour":"s"}},{{"tag":"h","detour":"s","domain_resolver":"zz"}}],{}"#, rs("h")),
                Err("start service: start router: initialize rule-set[0]: create rule-set http client: create shared http_client[h]: domain resolver not found: zz".to_string()),
            ),
            (
                one,
                rs("nope"),
                Err("start service: start router: initialize rule-set[0]: create rule-set http client: http_client not found: nope".to_string()),
            ),
            (
                one,
                format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","download_detour":"s","http_client":"k""#)),
                at1("http_client is conflict with deprecated download_detour field"),
            ),
            (one, rs1(r#","download_detour":"s","http_client":{"detour":"s"}"#), at1("http_client is conflict with deprecated download_detour field")),
            (one, rs1(r#","download_detour":"s","http_client":{}"#), Ok(())),
            (one, rs1(r#","http_client":{"detour":"s","domain_resolver":"zz"}"#), at1("domain resolver not found: zz")),
            (two, rs1(r#","http_client":{"version":2}"#), deprecated.clone()),
            (two, rs1(r#","http_client":{"domain_resolver":{"server":"a","strategy":"ipv4_only"}}"#), Ok(())),
            (two, rs1(r#","http_client":{"detour":"s"}"#), Ok(())),
            (one, format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":"""#)), Ok(())),
            (one, rs1(r#","http_client":"nope""#), at1("http_client not found: nope")),
            (two, format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":{"version":0}"#)), Ok(())),
            (two, format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":{"tcp_fast_open":false}"#)), Ok(())),
            (
                one,
                format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":{"connect_timeout":"0s"}"#))
                    .replace(r#""route":{"#, r#""route":{"default_domain_resolver":"zz","#),
                Ok(()),
            ),
            (one, format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","download_detour":"s","http_client":{"version":0}"#)), Ok(())),
            (two, format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":{"udp_fragment":false}"#)), deprecated.clone()),
            (
                one,
                r#""http_clients":[{"tag":"h"}],"route":{"default_domain_resolver":"zz"}"#.to_string(),
                Err("start service: start http-client: resolve default http client: create shared http_client[h]: default domain resolver not found: zz".to_string()),
            ),
            (
                one,
                format!(r#""http_clients":[{{"tag":"k","detour":"s"}}],{}"#, rs1(r#","http_client":{"version":2}"#)).replace(r#""route":{"#, r#""route":{"default_domain_resolver":"zz","#),
                at1("default domain resolver not found: zz"),
            ),
            (one, r#""http_clients":[{"tag":"h","detour":"s"}],"route":{"default_domain_resolver":"zz"}"#.to_string(), Ok(())),
        ] {
            assert_eq!(start(servers, &body), want, "{body}");
        }
        let one_server: Config = serde_json::from_str(r#"{"dns":{"servers":[{"tag":"a","type":"udp","server":"1.1.1.1"}]},"outbounds":[{"type":"naive","tag":"n","server":"n.example","server_port":443}]}"#).unwrap();
        assert!(matches!(
            one_server.check_domain_resolvers(false),
            Ok(false)
        ));
    }

    #[test]
    fn only_a_balanced_bracket_pair_marks_an_ip_host() {
        for h in ["1.2.3.4", "::1", "[::1]", "fe80::1%eth0", "[fe80::1%eth0]"] {
            assert!(!host_is_domain(h), "{h}");
        }
        for h in ["a.example", "1.2.3.4]", "[1.2.3.4", "[[::1]]", "[1.2.3.4]x"] {
            assert!(host_is_domain(h), "{h}");
        }
    }

    #[test]
    fn an_unknown_default_domain_resolver_passes_until_something_needs_it() {
        let socks = r#"{"type":"socks","tag":"s","server":"10.0.0.1","server_port":1}"#;
        let wg = r#"{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=","peers":[{"address":"1.2.3.4","port":1,"public_key":"Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=","allowed_ips":["0.0.0.0/0"]}]}"#;
        let dns = r#""dns":{"servers":[{"tag":"a","type":"udp","server":"1.1.1.1"}]},"#;
        for body in [
            format!(r#"{{{dns}"outbounds":[{socks}],"route":{{"default_domain_resolver":"zz"}}}}"#),
            format!(r#"{{"outbounds":[{socks}],"route":{{"default_domain_resolver":"zz"}}}}"#),
            format!(
                r#"{{{dns}"endpoints":[{wg}],"outbounds":[{socks}],"route":{{"default_domain_resolver":"zz"}}}}"#
            ),
        ] {
            assert!(Config::from_json_str(&body).is_ok(), "{body}");
        }
    }

    #[test]
    fn rule_sets_fail_decode_like_the_reference() {
        let doc = |rs: &str| {
            format!(r#"{{"route":{{"rule_set":[{{"tag":"ok","rules":[{{"port":[1]}}]}},{rs}]}}}}"#)
        };
        for (rs, want) in [
            (
                r#"{"type":"remote","url":"https://x/y.srs"}"#,
                "missing tag",
            ),
            (r#"{"tag":[],"rules":[]}"#, "missing tag"),
            (r#"{"tag":["a",""],"rules":[]}"#, "missing tag"),
            (
                r#"{"tag":["a","b"],"rules":[]}"#,
                "inline rule-set does not support multiple tags",
            ),
            (
                r#"{"type":"remote","tag":"a","url":"https://x/y"}"#,
                "missing format",
            ),
            (
                r#"{"type":"local","tag":"a","path":"/x.dat","url":"/y.srs"}"#,
                "missing format",
            ),
            (
                r#"{"type":"local","tag":"a","path":"/x.srs","format":"zz"}"#,
                "unknown rule-set format: zz",
            ),
        ] {
            let v = serde_json::from_str(&doc(rs)).unwrap();
            let want = format!("route.rule_set[1]: {want}");
            assert_eq!(rule_set_decode_error(&v), Some(want), "{rs}");
        }
        for rs in [
            r#"{"type":"remote","tag":"a","url":"https://x/y.srs?z=1"}"#,
            r#"{"type":"remote","tag":"a","url":"https://x/y","format":"source"}"#,
            r#"{"type":"local","tag":["a"],"path":"/x.json"}"#,
            r#"{"type":"","tag":["a"],"rules":[]}"#,
        ] {
            let v = serde_json::from_str(&doc(rs)).unwrap();
            assert_eq!(rule_set_decode_error(&v), None, "{rs}");
            let cfg: Config = serde_json::from_value(v).unwrap();
            assert_eq!(cfg.route.unwrap().rule_set[1].tag, "a", "{rs}");
        }
    }

    #[test]
    fn outbound_versions_fail_decode_like_the_reference() {
        let at = |ob: &str| {
            outbound_version_decode_error(
                &serde_json::from_str(&format!(
                    r#"{{"outbounds":[{{"type":"direct","tag":"d"}},{ob}]}}"#
                ))
                .unwrap(),
            )
        };
        let socks = "json: cannot unmarshal number into Go struct field SOCKSOutboundOptions.version of type string";
        let http = |t: &str| {
            format!(
                "json: cannot unmarshal {t} into Go struct field _HTTPOutboundOptions.version of type int"
            )
        };
        for (ob, want) in [
            (r#"{"type":"socks","version":5}"#, Some(format!("outbounds[1].version: {socks}"))),
            (r#"{"type":"socks","version":true}"#, Some("outbounds[1].version: json: cannot unmarshal bool into Go struct field SOCKSOutboundOptions.version of type string".to_string())),
            (r#"{"type":"socks","version":"5"}"#, None),
            (r#"{"type":"socks","version":"4"}"#, None),
            (r#"{"type":"http","version":"1"}"#, Some(format!("outbounds[1].version: {}", http("string")))),
            (r#"{"type":"http","version":1.5}"#, Some(format!("outbounds[1].version: {}", http("number 1.5")))),
            (r#"{"type":"http","version":4}"#, Some("outbounds[1]: unknown HTTP version: 4".to_string())),
            (r#"{"type":"http","version":-1}"#, Some("outbounds[1]: unknown HTTP version: -1".to_string())),
            (r#"{"type":"http","version":5.0}"#, Some("outbounds[1]: unknown HTTP version: 5".to_string())),
            (r#"{"type":"http","version":3}"#, None),
            (r#"{"type":"http","version":0}"#, None),
            (r#"{"type":"http"}"#, None),
            (r#"{"type":"vless","version":"x"}"#, None),
            (r#"{"type":"http","version":[]}"#, None),
            (r#"{"type":"socks","version":{}}"#, None),

        ] {
            assert_eq!(at(ob), want, "{ob}");
        }
        for big in ["99999999999999999999", "1e30", "-1e19"] {
            assert!(
                at(&format!(r#"{{"type":"http","version":{big}}}"#)).is_some_and(
                    |e| e.starts_with("outbounds[1].version: json: cannot unmarshal number")
                ),
                "{big}"
            );
        }
    }

    #[test]
    fn an_http_client_is_empty_like_go_reflect_is_zero() {
        let parse = |v: &str| serde_json::from_str::<HttpClientRef>(v).unwrap();
        for v in [
            r#""""#,
            "{}",
            r#"{"detour":""}"#,
            r#"{"version":0}"#,
            r#"{"connect_timeout":"0s"}"#,
            r#"{"idle_timeout":"0ms"}"#,
            r#"{"routing_mark":"0"}"#,
            r#"{"routing_mark":0}"#,
            r#"{"engine":""}"#,
            r#"{"tcp_fast_open":false}"#,
            r#"{"headers":{}}"#,
            r#"{"tls":{}}"#,
            r#"{"udp_fragment":null}"#,
            r#"{"network_type":[]}"#,
            r#"{"idle_timeout":"-0s"}"#,
            r#"{"connect_timeout":"+0"}"#,
            r#"{"connect_timeout":".0s"}"#,
            r#"{"fallback_delay":"0μs"}"#,
            r#"{"tcp_keep_alive":"0.0000000001s"}"#,
            r#"{"connect_timeout":"0h0m0s"}"#,
            r#"{"routing_mark":"0x0"}"#,
            r#"{"routing_mark":"0b0"}"#,
            r#"{"routing_mark":"0O0"}"#,
            r#"{"routing_mark":"0x_0"}"#,
            r#"{"routing_mark":"000_0"}"#,
            r#"{"domain_strategy":"as_is"}"#,
            r#"{"domain_strategy":""}"#,
            r#"{"version":0.0}"#,
        ] {
            assert!(parse(v).is_empty(), "{v}");
        }
        for v in [
            r#""g""#,
            r#"{"tag":"g"}"#,
            r#"{"detour":"s"}"#,
            r#"{"domain_resolver":""}"#,
            r#"{"udp_fragment":false}"#,
            r#"{"stream_receive_window":0}"#,
            r#"{"tls":{"enabled":false}}"#,
            r#"{"version":2}"#,
            r#"{"headers":{"a":["b"]}}"#,
            r#"{"connect_timeout":"1s"}"#,
            r#"{"connect_timeout":"0.000000001s"}"#,
            r#"{"engine":"0"}"#,
            r#"{"bind_interface":"0s"}"#,
            r#"{"netns":"0.0"}"#,
            r#"{"protect_path":"0abc"}"#,
            r#"{"network_type":""}"#,
            r#"{"fallback_network_type":""}"#,
            r#"{"routing_mark":"0x1"}"#,
            r#"{"routing_mark":"0b1"}"#,
            r#"{"connect_timeout":"0.0000000001h"}"#,
            r#"{"domain_strategy":"prefer_ipv4"}"#,
            r#"{"udp_fragment":true}"#,
        ] {
            assert!(!parse(v).is_empty(), "{v}");
        }
    }

    #[test]
    fn an_endpoint_is_blamed_first_for_an_unknown_default_domain_resolver() {
        let wg = r#"{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=","peers":[{"address":"wg.example","port":1,"public_key":"Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=","allowed_ips":["0.0.0.0/0"]}]}"#;
        let body = format!(
            r#"{{"endpoints":[{wg}],"outbounds":[{{"type":"direct","tag":"d"}}],"route":{{"default_domain_resolver":"zz"}}}}"#
        );
        assert_eq!(
            Config::from_json_str(&body).unwrap_err().to_string(),
            "initialize endpoint[0]: default domain resolver not found: zz"
        );
    }

    #[test]
    fn deprecated_feature_switches_parse_like_go_parse_bool() {
        for v in ["1", "t", "T", "TRUE", "true", "True"] {
            assert!(go_parse_bool_true(v), "{v}");
        }
        for v in ["", "0", "yes", "on", "tRUE", " true", "2"] {
            assert!(!go_parse_bool_true(v), "{v}");
        }
    }

    #[test]
    fn validates_new_outbounds_detour_cycles_and_dns_query_types() {
        let valid = r#"{
            "dns": {
                "servers": [
                    {"tag": "cf", "type": "https", "server": "1.1.1.1", "detour": "proxy"},
                    {"tag": "fip", "type": "fakeip", "inet4_range": "198.18.0.0/15"}
                ],
                "rules": [
                    {"query_type": ["A", 28], "server": "fip"}
                ],
                "final": "cf"
            },
            "route": {"default_domain_resolver": "cf"},
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "socks", "tag": "hop", "server": "127.0.0.1", "server_port": 1080, "version": "5"},
                {"type": "http", "tag": "http-out", "server": "127.0.0.1", "server_port": 8080, "detour": "hop"},
                {"type": "trojan", "tag": "tj", "server": "example.com", "server_port": 443, "password": "pw", "detour": "hop"},
                {"type": "anytls", "tag": "atls", "server": "example.com", "server_port": 443, "password": "pw", "detour": "hop"},
                {"type": "fallback", "tag": "proxy", "outbounds": ["tj", "atls", "http-out"]}
            ]
        }"#;
        let cfg = Config::from_json_str(valid).unwrap();
        assert_eq!(
            cfg.dns.as_ref().unwrap().rules[0].query_type.0,
            vec!["A", "28"]
        );

        // Detour cycle must be rejected
        let detour_cycle = r#"{
            "outbounds": [
                {"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1080, "detour": "b"},
                {"type": "http", "tag": "b", "server": "127.0.0.1", "server_port": 8080, "detour": "a"}
            ]
        }"#;
        assert!(Config::from_json_str(detour_cycle).is_err());

        // Mixed group + detour cycle must be rejected
        let mixed_cycle = r#"{
            "outbounds": [
                {"type": "socks", "tag": "s1", "server": "127.0.0.1", "server_port": 1080, "detour": "grp"},
                {"type": "fallback", "tag": "grp", "outbounds": ["s1"]}
            ]
        }"#;
        assert!(Config::from_json_str(mixed_cycle).is_err());
    }

    #[test]
    fn a_wireguard_peer_needs_a_key_and_allowed_ips_an_awg_peer_no_allowed_ips() {
        let key = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=";
        let check = |kind: &str, private: &str, peer: &str| {
            let cfg = format!(
                r#"{{"endpoints":[{{"type":"{kind}","tag":"w"{private},"peers":[{{"allowed_ips":["::/0"],"public_key":"{key}"}},{{{peer}}}]}}]}}"#
            );
            Config::from_json_str(&cfg).map_or_else(|e| format!("{e:#}"), |_| String::new())
        };
        let private = format!(r#","private_key":"{key}""#);
        let keyed = format!(r#""public_key":"{key}""#);
        assert_eq!(
            check("wireguard", &private, &keyed),
            "initialize endpoint[0]: missing allowed ips for peer 1"
        );
        assert_eq!(check("awg", &private, &keyed), "");
        assert_eq!(
            check("wireguard", &private, r#""allowed_ips":["::/0"]"#),
            "initialize endpoint[0]: invalid public key for peer 1, required 32 bytes, got 0"
        );
        for kind in ["wireguard", "awg"] {
            assert_eq!(
                check(kind, "", &keyed),
                "initialize endpoint[0]: missing private key"
            );
        }
    }

    #[test]
    fn a_blank_preshared_key_does_not_stop_the_start() {
        let key = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=";
        for (psk, starts) in [("", true), ("AAAA", false)] {
            let cfg = format!(
                r#"{{"endpoints":[{{"type":"awg","tag":"w","private_key":"{key}","peers":[{{"public_key":"{key}","preshared_key":"{psk}"}}]}}]}}"#
            );
            let cfg = Config::from_json_str(&cfg).unwrap();
            assert_eq!(cfg.check_peer_keys().is_ok(), starts, "{psk}");
        }
    }

    #[test]
    fn validates_awg31_wireguard_and_masque_endpoints() {
        let valid_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let raw = format!(
            r#"{{
            "endpoints": [
                {{
                    "type": "awg",
                    "tag": "awg-amsterdam",
                    "address": ["10.10.0.2/32"],
                    "private_key": "{valid_key}",
                    "mtu": 1408,
                    "jc": 4, "jmin": 40, "jmax": 70,
                    "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                    "h1": "100-200", "h2": "300-400", "h3": 500, "h4": "600",
                    "i1": "<b 0xde>", "i2": "<r 20>", "i3": "<c>", "i4": "<t>", "i5": "<wt 100>",
                    "header_protection_key": "{valid_key}",
                    "content_padding_addition": "32-64",
                    "random_trailers": true,
                    "disable_cookies": true,
                    "rekey_after_time": "120-150",
                    "useIntegratedTun": false,
                    "peers": [
                        {{
                            "address": "vpn.example.com",
                            "port": 51820,
                            "public_key": "{valid_key}",
                            "preshared_key": "{valid_key}",
                            "allowed_ips": ["0.0.0.0/0"],
                            "persistent_keepalive_interval": "20-30"
                        }}
                    ]
                }},
                {{
                    "type": "masque",
                    "tag": "warp-h3",
                    "endpoint_v4": "162.159.198.1",
                    "ipv4": "172.16.0.2",
                    "transport": "h3"
                }},
                {{
                    "type": "masque",
                    "tag": "warp-h2",
                    "server": "162.159.198.2",
                    "server_port": 443,
                    "transport": "h2",
                    "detour": "direct"
                }}
            ],
            "outbounds": [
                {{"type": "direct", "tag": "direct"}},
                {{"type": "selector", "tag": "proxy", "outbounds": ["awg-amsterdam", "warp-h3", "warp-h2"]}}
            ],
            "route": {{"final": "awg-amsterdam"}}
        }}"#
        );
        let cfg = Config::from_json_str(&raw).unwrap();
        assert_eq!(cfg.endpoints.len(), 3);
        assert!(cfg.endpoints[0].random_trailers);
        assert!(cfg.endpoints[0].disable_cookies);
        assert_eq!(cfg.endpoints[0].h1, Some(UintRangeField::range(100, 200)));
        assert!(!cfg.endpoints[1].masque_uses_h2());
        assert!(cfg.endpoints[2].masque_uses_h2());

        // header_protection_key with s1 < 12 must be rejected
        let bad_hpk = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg", "tag": "bad-hpk", "address": ["10.0.0.2/32"],
                "private_key": "{valid_key}",
                "s1": 11, "s2": 12, "s3": 12, "s4": 12,
                "header_protection_key": "{valid_key}",
                "peers": [{{"address": "1.2.3.4", "port": 51820, "public_key": "{valid_key}"}}]
            }}]
        }}"#
        );
        assert!(Config::from_json_str(&bad_hpk).is_err());

        // Overlapping h1 / h2 must be rejected
        let overlap_h = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg", "tag": "bad-h", "address": ["10.0.0.2/32"],
                "private_key": "{valid_key}",
                "h1": "100-200", "h2": "200-300",
                "peers": [{{"address": "1.2.3.4", "port": 51820, "public_key": "{valid_key}"}}]
            }}]
        }}"#
        );
        assert!(Config::from_json_str(&overlap_h).is_err());
    }

    fn with_inbound(ib: &str) -> Result<Config> {
        Config::from_json_str(&format!(
            r#"{{"inbounds":[{ib}],"outbounds":[{{"type":"direct","tag":"d"}}]}}"#
        ))
    }

    #[test]
    fn legacy_inbound_fields_are_refused_like_sing_box_1_13() {
        for ib in [
            r#"{"type":"mixed","tag":"m","listen_port":1080,"sniff":true}"#,
            r#"{"type":"tproxy","tag":"t","listen_port":1080,"sniff_override_destination":true}"#,
            r#"{"type":"redirect","tag":"r","listen_port":1080,"sniff_timeout":"300ms"}"#,
            r#"{"type":"socks","tag":"s","listen_port":1080,"domain_strategy":"prefer_ipv4"}"#,
            r#"{"type":"http","tag":"h","listen_port":1080,"udp_disable_domain_unmapping":true}"#,
            r#"{"type":"tun","tag":"t","address":["172.19.0.1/30"],"sniff":true}"#,
        ] {
            let err = format!("{:#}", with_inbound(ib).unwrap_err());
            assert!(
                err.contains("legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-legacy-inbound-fields-to-rule-actions"),
                "{ib}: {err}"
            );
        }
    }

    #[test]
    fn zero_valued_legacy_inbound_fields_are_accepted() {
        for ib in [
            r#"{"type":"mixed","tag":"m","listen_port":1080,"sniff":false,"sniff_override_destination":false}"#,
            r#"{"type":"redirect","tag":"r","listen_port":1080,"sniff_timeout":"0s","domain_strategy":"as_is"}"#,
            r#"{"type":"tun","tag":"t","address":["172.19.0.1/30"],"inet4_address":[],"gso":false}"#,
        ] {
            with_inbound(ib).unwrap();
        }
    }

    #[test]
    fn inbound_udp_timeout_takes_seconds_or_a_duration() {
        let t = |v: &str| {
            with_inbound(&format!(
                r#"{{"type":"tun","tag":"t","address":["172.19.0.1/30"],"udp_timeout":{v},"udp_nat_max":64}}"#
            ))
            .map(|c| (c.inbounds[0].udp_timeout, c.inbounds[0].udp_nat_max))
        };
        let d = std::time::Duration::from_secs;
        assert_eq!(t("300").unwrap(), (Some(d(300)), 64));
        assert_eq!(t(r#""10m""#).unwrap(), (Some(d(600)), 64));
        assert_eq!(t(r#""1m30s""#).unwrap(), (Some(d(90)), 64));
        assert_eq!(t("0").unwrap(), (None, 64));
        assert!(t(r#""soon""#).is_err());
        assert!(t("-5").is_err());
        let plain =
            with_inbound(r#"{"type":"tun","tag":"t","address":["172.19.0.1/30"]}"#).unwrap();
        assert_eq!(
            (plain.inbounds[0].udp_timeout, plain.inbounds[0].udp_nat_max),
            (None, 0)
        );
    }

    #[test]
    fn legacy_tun_address_fields_and_gso_are_refused() {
        for field in [
            "inet4_address",
            "inet6_address",
            "inet4_route_address",
            "inet6_route_address",
            "inet4_route_exclude_address",
            "inet6_route_exclude_address",
        ] {
            let ib = format!(r#"{{"type":"tun","tag":"t","{field}":["10.0.0.1/30"]}}"#);
            let err = format!("{:#}", with_inbound(&ib).unwrap_err());
            assert!(
                err.contains("legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0"),
                "{field}: {err}"
            );
        }
        let err = format!(
            "{:#}",
            with_inbound(r#"{"type":"tun","tag":"t","address":["172.19.0.1/30"],"gso":true}"#)
                .unwrap_err()
        );
        assert!(
            err.contains(
                "GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0"
            ),
            "{err}"
        );
    }

    #[test]
    fn certificate_pins_must_be_padded_base64() {
        let read = |pin: serde_json::Value| {
            serde_json::from_value::<TlsConfig>(serde_json::json!({
                "certificate_public_key_sha256": pin
            }))
        };
        let pins = read(serde_json::json!(["AAAA", "AQ\n=="])).unwrap();
        let pins = pins.certificate_public_key_sha256.0;
        assert_eq!(go_base64(&pins[0]).unwrap(), [0, 0, 0]);
        assert_eq!(go_base64(&pins[1]).unwrap(), [1]);
        assert_eq!(go_base64("AR==").unwrap(), [1]);
        assert!(read(serde_json::json!("AAA")).is_err());
        assert!(read(serde_json::json!("ab:cd")).is_err());
        assert!(read(serde_json::json!("-_-_")).is_err());
    }

    #[test]
    fn udp_over_tcp_is_a_flag_or_an_object() {
        let read = |v: serde_json::Value| serde_json::from_value::<UdpOverTcp>(v).ok();
        let on = |enabled, version| Some(UdpOverTcp { enabled, version });
        assert_eq!(read(serde_json::json!(true)), on(true, 0));
        assert_eq!(read(serde_json::json!({"version": 2})), on(false, 2));
        assert_eq!(
            read(serde_json::json!({"enabled": true, "version": 1})),
            on(true, 1)
        );
        assert_eq!(read(serde_json::json!({"version": 256})), None);
        assert_eq!(read(serde_json::json!({"enabled": "yes"})), None);
        assert_eq!(read(serde_json::json!("true")), None);
    }

    #[test]
    fn marks_are_read_like_go_integer_literals() {
        for (text, want) in [
            ("0x4d", Some(77)),
            ("0X_4D", Some(77)),
            ("0b101", Some(5)),
            ("0o17", Some(15)),
            ("017", Some(15)),
            ("0_17", Some(15)),
            ("1_000", Some(1000)),
            ("0", Some(0)),
            ("4294967295", Some(u32::MAX)),
            ("4294967296", None),
            ("08", None),
            ("", None),
            ("0x", None),
            ("_1", None),
            ("1__0", None),
            ("1_", None),
            ("+1", None),
            ("-1", None),
            ("0x+1", None),
        ] {
            assert_eq!(parse_mark(text), want, "{text}");
        }
        let cfg = |mark: &str| {
            serde_json::from_str::<Config>(&format!(
                r#"{{"inbounds":[{{"type":"tproxy","tag":"i","listen_port":1,"routing_mark":{mark}}}],
                "outbounds":[{{"type":"direct","tag":"o","routing_mark":{mark}}}],
                "endpoints":[{{"type":"wireguard","tag":"e","routing_mark":{mark}}}],
                "route":{{"default_mark":{mark}}}}}"#
            ))
        };
        for mark in ["77", r#""0x4d""#] {
            let c = cfg(mark).unwrap();
            assert_eq!(c.inbounds[0].routing_mark, Some(77));
            assert_eq!(c.outbounds[0].routing_mark, Some(77));
            assert_eq!(c.endpoints[0].routing_mark, Some(77));
            assert_eq!(c.route.unwrap().default_mark, Some(77));
        }
        assert!(cfg("null").unwrap().outbounds[0].routing_mark.is_none());
        assert!(cfg(r#""zz""#).is_err());
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BandwidthTestConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub min_kbps: i64,
    #[serde(default)]
    pub max_bytes: i64,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
}

fn bandwidth_test_or_empty<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<BandwidthTestConfig>, D::Error> {
    match Option::<serde_json::Value>::deserialize(d)? {
        None => Ok(None),
        Some(serde_json::Value::Object(m)) if m.is_empty() => Ok(None),
        Some(v) => serde_json::from_value(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}
