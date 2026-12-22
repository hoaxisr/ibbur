use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use regex_lite::Regex;
use serde::Serialize;

use ibbur_proto::config::{Config, RouteConfig, RouteRuleConfig};
use ibbur_proto::{Network, TargetAddr};

use crate::autolist::{AutolistEngine, unwrap_v4_mapped};
use crate::dns::{LookupOptions, parse_edns_client_subnet};
use crate::fakeip::FakeIpPool;
use crate::neighbor::{Mac, mac_of, parse_mac};
use crate::ruleset::{
    DESTINATION_ADDRESS, DESTINATION_PORT, Flow, Groups, RuleSetData, RuleSetMap, RuleSets,
    SOURCE_ADDRESS, any_contains, matches_suffix_set, normalize_host, parse_ip_or_cidr,
    parse_port_range, suffix_key,
};

#[derive(Debug, Clone)]
pub struct MatchContext {
    pub inbound: String,
    pub network: Network,
    pub source_ip: Option<IpAddr>,
    pub target: TargetAddr,
    pub protocol: Option<String>,
    /// Domain sniffed from TLS SNI / HTTP Host even when `sniff_override_destination` is false.
    pub sniffed_domain: Option<String>,
    pub client: Option<String>,
    pub auth_user: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    Route,
    Reject,
    HijackDns,
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub outbound: String,
    pub action: RouteAction,
    pub rule: String,
    /// Resolved domain if destination IP was a FakeIP.
    pub resolved_domain: Option<String>,
    pub domain: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub trace: Vec<String>,
    pub udp_timeout: Option<Duration>,
}

impl RouteDecision {
    pub fn unresolved(trace: Vec<String>) -> Self {
        Self {
            outbound: String::new(),
            action: RouteAction::Reject,
            rule: String::new(),
            resolved_domain: None,
            domain: None,
            addresses: Vec::new(),
            trace,
            udp_timeout: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffer {
    Tls,
    Http,
    Quic,
    Dns,
    Stun,
    BitTorrent,
    Dtls,
    Ssh,
    Rdp,
    Ntp,
}

impl Sniffer {
    fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "tls" => Self::Tls,
            "http" => Self::Http,
            "quic" => Self::Quic,
            "dns" => Self::Dns,
            "stun" => Self::Stun,
            "bittorrent" => Self::BitTorrent,
            "dtls" => Self::Dtls,
            "ssh" => Self::Ssh,
            "rdp" => Self::Rdp,
            "ntp" => Self::Ntp,
            other => bail!("unknown sniffer: {other}"),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resume {
    pub index: usize,
    pub udp_timeout: Option<Duration>,
    pub trace: Vec<String>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveRequest {
    pub resume: Resume,
    pub host: String,
    pub options: LookupOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffRequest {
    pub resume: Resume,
    pub sniffers: Vec<Sniffer>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub enum RouteStep {
    Done(RouteDecision),
    Sniff(SniffRequest),
    Resolve(Box<ResolveRequest>),
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

const MAX_LOGICAL_RULE_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalMode {
    And,
    Or,
}

enum RulePredicate {
    Simple(Box<SimplePredicate>),
    Logical {
        mode: LogicalMode,
        rules: Vec<CompiledRule>,
    },
}

struct SimplePredicate {
    inbounds: HashSet<String>,
    networks: HashSet<String>,
    protocols: HashSet<String>,
    clients: HashSet<String>,
    auth_users: HashSet<String>,
    domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regexes: Vec<Regex>,
    ip_cidrs: Vec<IpNet>,
    source_ip_cidrs: Vec<IpNet>,
    source_macs: HashSet<Option<Mac>>,
    ip_is_private: bool,
    ip_version: Option<u8>,
    ports: HashSet<u16>,
    port_ranges: Vec<(u16, u16)>,
    rule_sets: Vec<String>,
    match_source: bool,
}

struct CompiledRule {
    predicate: RulePredicate,
    unmodelled: bool,
    invert: bool,
    sniff: Option<(Vec<Sniffer>, Option<Duration>)>,
    resolve: Option<LookupOptions>,
    options: bool,
    udp_timeout: Option<Duration>,
    action: RouteAction,
    outbound: String,
}

fn lookup_options(r: &RouteRuleConfig) -> Result<LookupOptions> {
    let strategy = match r.strategy.as_deref() {
        None | Some("" | "as_is") => None,
        Some(s @ ("prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only")) => {
            Some(s.to_string())
        }
        Some(other) => bail!("unknown domain strategy: {other}"),
    };
    Ok(LookupOptions {
        server: r.server.clone().filter(|s| !s.is_empty()),
        strategy,
        timeout: parse_timeout(r)?,
        disable_cache: r.disable_cache,
        client_subnet: r
            .client_subnet
            .as_deref()
            .map(parse_edns_client_subnet)
            .transpose()
            .context("client_subnet")?,
    })
}

fn parse_timeout(r: &RouteRuleConfig) -> Result<Option<Duration>> {
    Ok(r.timeout
        .as_deref()
        .map(|t| ibbur_proto::duration::parse_go_duration_strict(t, "timeout"))
        .transpose()?
        .filter(|d| !d.is_zero()))
}

fn protocol_udp_timeout(ctx: &MatchContext) -> Option<Duration> {
    let protocol = ctx.protocol.as_deref().or(match ctx.target.port() {
        53 => Some("dns"),
        123 => Some("ntp"),
        3478 => Some("stun"),
        443 => Some("quic"),
        _ => None,
    })?;
    match protocol {
        "dns" | "ntp" | "stun" => Some(Duration::from_secs(10)),
        "quic" | "dtls" => Some(Duration::from_secs(30)),
        _ => None,
    }
}

fn is_private_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (segs[0] & 0xFFC0) == 0xFE80 // Link-local fe80::/10
        }
    }
}

impl CompiledRule {
    fn compile(r: &RouteRuleConfig, default_outbound: &str, depth: usize) -> Result<Self> {
        if depth > MAX_LOGICAL_RULE_DEPTH {
            bail!("logical route rule exceeded maximum nesting depth ({MAX_LOGICAL_RULE_DEPTH})");
        }
        let is_action = |name: &str| {
            depth == 0
                && r.action
                    .as_deref()
                    .is_some_and(|a| a.trim().eq_ignore_ascii_case(name))
        };
        let is_sniff = is_action("sniff");
        let options = is_action("route-options");
        let resolve = is_action("resolve")
            .then(|| lookup_options(r))
            .transpose()?;
        let sniff = if is_sniff {
            let sniffers = r
                .sniffer
                .0
                .iter()
                .map(|n| Sniffer::parse(n))
                .collect::<Result<Vec<_>>>()
                .context("action")?;
            Some((sniffers, parse_timeout(r)?))
        } else {
            None
        };
        let udp_timeout = r
            .udp_timeout
            .as_deref()
            .map(|t| ibbur_proto::duration::parse_go_duration_strict(t, "udp_timeout"))
            .transpose()?
            .filter(|d| !d.is_zero());

        let rule_type_norm = r
            .rule_type
            .as_deref()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty());
        let is_logical = match rule_type_norm.as_deref() {
            None | Some("default") => false,
            Some("logical") => true,
            Some(other) => {
                bail!("unsupported route rule type '{other}' (expected 'default' or 'logical')")
            }
        };

        let predicate = if is_logical {
            if !r.inbound.0.is_empty()
                || !r.network.0.is_empty()
                || !r.protocol.0.is_empty()
                || !r.client.0.is_empty()
                || !r.auth_user.0.is_empty()
                || !r.domain.0.is_empty()
                || !r.domain_suffix.0.is_empty()
                || !r.domain_keyword.0.is_empty()
                || !r.domain_regex.0.is_empty()
                || !r.ip_cidr.0.is_empty()
                || !r.source_ip_cidr.0.is_empty()
                || !r.source_mac_address.0.is_empty()
                || r.ip_is_private
                || r.ip_version.is_some()
                || !r.port.0.is_empty()
                || !r.port_range.0.is_empty()
                || !r.rule_set.0.is_empty()
            {
                bail!("logical route rule cannot combine leaf match fields with 'rules'");
            }
            let mode = match r
                .mode
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("and") => LogicalMode::And,
                Some("or") => LogicalMode::Or,
                other => bail!(
                    "logical route rule requires mode 'and' or 'or' (got {:?})",
                    other
                ),
            };
            if r.rules.is_empty() {
                bail!("logical route rule must contain at least one sub-rule");
            }
            let mut sub_rules = Vec::with_capacity(r.rules.len());
            for (j, sub) in r.rules.iter().enumerate() {
                sub_rules.push(
                    Self::compile(sub, default_outbound, depth + 1)
                        .with_context(|| format!("sub rule[{j}]"))?,
                );
            }
            RulePredicate::Logical {
                mode,
                rules: sub_rules,
            }
        } else {
            if !r.rules.is_empty() || r.mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
                bail!("route rule sets 'rules' or 'mode' without type='logical'");
            }
            for (name, items) in [("domain", &r.domain), ("domain_suffix", &r.domain_suffix)] {
                if items.0.iter().any(String::is_empty) {
                    bail!("{name}: empty item is not allowed");
                }
            }
            let mut domains = HashSet::new();
            for d in &r.domain.0 {
                domains.insert(normalize_host(d));
            }
            let mut domain_suffixes = HashSet::new();
            for s in &r.domain_suffix.0 {
                domain_suffixes.insert(suffix_key(s));
            }
            let domain_keywords: Vec<String> = r
                .domain_keyword
                .0
                .iter()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty())
                .collect();
            let domain_regexes = r
                .domain_regex
                .0
                .iter()
                .map(|p| crate::ruleset::compile_domain_regex(p))
                .collect::<Result<Vec<_>>>()?;

            let mut ip_cidrs = Vec::new();
            for c in &r.ip_cidr.0 {
                ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            let mut source_ip_cidrs = Vec::new();
            for c in &r.source_ip_cidr.0 {
                source_ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            if let Some(ver) = r.ip_version
                && ver != 4
                && ver != 6
            {
                bail!("invalid route ip_version {ver} (expected 4 or 6)");
            }

            let ports: HashSet<u16> = r.port.0.iter().copied().collect();
            let mut port_ranges = Vec::new();
            for pr in &r.port_range.0 {
                port_ranges.push(parse_port_range(pr)?);
            }

            let inbounds: HashSet<String> = r.inbound.0.iter().cloned().collect();
            let networks: HashSet<String> =
                r.network.0.iter().map(|s| s.to_ascii_lowercase()).collect();
            let protocols: HashSet<String> = r
                .protocol
                .0
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();

            RulePredicate::Simple(Box::new(SimplePredicate {
                inbounds,
                networks,
                protocols,
                clients: r.client.0.iter().cloned().collect(),
                auth_users: r.auth_user.0.iter().cloned().collect(),
                domains,
                domain_suffixes,
                domain_keywords,
                domain_regexes,
                ip_cidrs,
                source_ip_cidrs,
                source_macs: r
                    .source_mac_address
                    .0
                    .iter()
                    .map(|m| parse_mac(m))
                    .collect(),
                ip_is_private: r.ip_is_private,
                ip_version: r.ip_version,
                ports,
                port_ranges,
                rule_sets: r.rule_set.0.clone(),
                match_source: r.rule_set_ip_cidr_match_source,
            }))
        };

        let action = match r
            .action
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("reject") => RouteAction::Reject,
            Some("hijack-dns") => RouteAction::HijackDns,
            _ => RouteAction::Route,
        };
        let outbound = r
            .outbound
            .clone()
            .unwrap_or_else(|| default_outbound.to_string());

        Ok(Self {
            predicate,
            unmodelled: r.unmodelled.is_some(),
            invert: r.invert,
            sniff,
            resolve,
            options,
            udp_timeout,
            action,
            outbound,
        })
    }

    fn matches(&self, ctx: &MatchContext, flow: &Flow<'_>, rule_sets: &RuleSetMap) -> bool {
        let matched = !self.unmodelled
            && match &self.predicate {
                RulePredicate::Logical { mode, rules } => match mode {
                    LogicalMode::And => rules.iter().all(|sr| sr.matches(ctx, flow, rule_sets)),
                    LogicalMode::Or => rules.iter().any(|sr| sr.matches(ctx, flow, rule_sets)),
                },
                RulePredicate::Simple(p) => p.matches(ctx, flow, rule_sets),
            };

        if self.invert { !matched } else { matched }
    }
}

impl SimplePredicate {
    fn matches(&self, ctx: &MatchContext, flow: &Flow<'_>, rule_sets: &RuleSetMap) -> bool {
        let allows = |set: &HashSet<String>, value: Option<&str>| {
            set.is_empty() || value.is_some_and(|v| set.contains(v))
        };
        if !(allows(&self.inbounds, Some(&ctx.inbound))
            && allows(&self.networks, flow.network)
            && allows(&self.protocols, ctx.protocol.as_deref())
            && allows(&self.clients, ctx.client.as_deref())
            && allows(&self.auth_users, ctx.auth_user.as_deref()))
        {
            return false;
        }
        if let Some(ver) = self.ip_version
            && (flow.resolved || !flow.ips.iter().any(|ip| ip.is_ipv4() == (ver == 4)))
        {
            return false;
        }
        if !self.source_macs.is_empty()
            && !flow
                .source
                .and_then(mac_of)
                .is_some_and(|mac| self.source_macs.contains(&Some(mac)))
        {
            return false;
        }

        let mut groups = Groups::default();
        if !self.source_ip_cidrs.is_empty() {
            let hit = any_contains(&self.source_ip_cidrs, flow.source.as_slice());
            groups.require(SOURCE_ADDRESS, hit);
        }
        if !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
        {
            let hit = flow.domain.is_some_and(|d| {
                self.domains.contains(d)
                    || matches_suffix_set(&self.domain_suffixes, d)
                    || self
                        .domain_keywords
                        .iter()
                        .any(|kw| d.contains(kw.as_str()))
                    || self.domain_regexes.iter().any(|re| re.is_match(d))
            });
            groups.require(DESTINATION_ADDRESS, hit);
        }
        if !self.ip_cidrs.is_empty() {
            groups.require(DESTINATION_ADDRESS, any_contains(&self.ip_cidrs, flow.ips));
        }
        if self.ip_is_private {
            let hit = flow.ips.iter().any(|ip| is_private_ip(*ip));
            groups.require(DESTINATION_ADDRESS, hit);
        }
        if !self.ports.is_empty() || !self.port_ranges.is_empty() {
            let hit = self.ports.contains(&flow.port)
                || self
                    .port_ranges
                    .iter()
                    .any(|&(lo, hi)| (lo..=hi).contains(&flow.port));
            groups.require(DESTINATION_PORT, hit);
        }
        if self.rule_sets.is_empty() {
            return groups.done();
        }
        let flow = Flow {
            match_source: self.match_source,
            ..*flow
        };
        self.rule_sets.iter().any(|tag| {
            rule_sets
                .get(tag)
                .is_some_and(|rs| rs.matches_within(&flow, groups))
        })
    }
}

fn infer_autolist_outbound(cfg: &Config, fallback_outbound: &str) -> String {
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "selector" | "urltest" | "fallback"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        !matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "direct" | "block" | "dns"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ep) = cfg.endpoints.first() {
        return ep.tag.clone();
    }
    fallback_outbound.to_string()
}

pub struct Router {
    rules: Vec<CompiledRule>,
    rule_sets: Arc<RuleSets>,
    block_outbounds: HashSet<String>,
    final_outbound: String,
    default_mark: Option<u32>,
    fakeip: Option<Arc<FakeIpPool>>,
    autolist: RwLock<Arc<AutolistEngine>>,
    rules_info: Vec<RuleInfo>,
}

impl Router {
    pub fn from_config(cfg: &Config, fakeip: Option<Arc<FakeIpPool>>) -> Result<Self> {
        let fallback_outbound = cfg.default_outbound_tag();

        let route_cfg: RouteConfig = cfg.route.clone().unwrap_or_default();
        let mut rule_sets = HashMap::new();
        for (i, rs_cfg) in route_cfg.rule_set.iter().enumerate() {
            let data = RuleSetData::from_config(rs_cfg)
                .with_context(|| format!("initialize router: parse rule-set[{i}]"))?;
            rule_sets.insert(rs_cfg.tag.clone(), Arc::new(data));
        }

        fn missing_set<'a>(
            r: &'a RouteRuleConfig,
            sets: &HashMap<String, Arc<RuleSetData>>,
        ) -> Option<&'a str> {
            r.rule_set
                .0
                .iter()
                .find(|t| !sets.contains_key(*t))
                .map(String::as_str)
                .or_else(|| r.rules.iter().find_map(|c| missing_set(c, sets)))
        }
        for (i, r) in route_cfg.rules.iter().enumerate() {
            if let Some(tag) = missing_set(r, &rule_sets) {
                bail!("initialize rule[{i}]: rule-set not found: {tag}");
            }
        }
        let mut rules = Vec::with_capacity(route_cfg.rules.len());
        for (i, r) in route_cfg.rules.iter().enumerate() {
            rules.push(
                CompiledRule::compile(r, &fallback_outbound, 0)
                    .with_context(|| format!("initialize router: parse rule[{i}]"))?,
            );
        }
        let dns_servers = cfg.dns.as_ref().map_or(&[][..], |d| &d.servers);
        for (i, rule) in rules.iter().enumerate() {
            if let Some(tag) = rule.resolve.as_ref().and_then(|o| o.server.as_deref())
                && !dns_servers.iter().any(|s| s.tag == tag)
                && !(dns_servers.is_empty() && tag == "local")
            {
                bail!("initialize router: rule[{i}]: DNS server not found: {tag}");
            }
        }

        let block_outbounds: HashSet<String> = cfg
            .outbounds
            .iter()
            .filter(|o| o.outbound_type.trim().eq_ignore_ascii_case("block"))
            .map(|o| o.tag.clone())
            .collect();

        let autolist_outbound = infer_autolist_outbound(cfg, &fallback_outbound);
        let autolist = Arc::new(AutolistEngine::with_target_outbound(autolist_outbound));

        let rules_info = route_cfg
            .rules
            .iter()
            .map(|r| RuleInfo {
                rule_type: if is_logical_rule(r) {
                    "logical"
                } else {
                    "default"
                }
                .to_string(),
                payload: rule_payload(r),
                proxy: rule_action_text(r, &fallback_outbound),
            })
            .collect();

        Ok(Self {
            rules_info,
            rules,
            rule_sets: Arc::new(RuleSets::new(rule_sets)),
            block_outbounds,
            final_outbound: fallback_outbound,
            default_mark: route_cfg.default_mark,
            fakeip,
            autolist: RwLock::new(autolist),
        })
    }

    /// Builder-style attachment of a custom [`AutolistEngine`] before wrapping `Router` in `Arc`.
    pub fn with_autolist(self, engine: Arc<AutolistEngine>) -> Self {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
        self
    }

    /// Replaces the runtime [`AutolistEngine`] live (even when `Router` is already shared behind `Arc`).
    pub fn attach_autolist(&self, engine: Arc<AutolistEngine>) {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
    }

    /// Returns a handle to the active runtime [`AutolistEngine`].
    pub fn autolist(&self) -> Arc<AutolistEngine> {
        Arc::clone(&self.autolist.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn default_mark(&self) -> Option<u32> {
        self.default_mark
    }

    pub fn rule_sets(&self) -> Arc<RuleSets> {
        Arc::clone(&self.rule_sets)
    }

    pub fn fakeip(&self) -> Option<&Arc<FakeIpPool>> {
        self.fakeip.as_ref()
    }

    pub fn final_outbound(&self) -> &str {
        &self.final_outbound
    }

    pub fn route(&self, ctx: &MatchContext) -> RouteDecision {
        self.route_inner(ctx)
    }

    pub fn route_from(&self, ctx: &MatchContext, start: Resume) -> RouteStep {
        self.evaluate(ctx, start, true)
    }

    fn route_inner(&self, ctx: &MatchContext) -> RouteDecision {
        match self.evaluate(ctx, Resume::default(), false) {
            RouteStep::Done(d) => d,
            RouteStep::Sniff(_) | RouteStep::Resolve(_) => unreachable!(),
        }
    }

    fn evaluate(&self, ctx: &MatchContext, start: Resume, stop_at_sniff: bool) -> RouteStep {
        let mut step = self.decide(ctx, start, stop_at_sniff);
        if let RouteStep::Done(d) = &mut step {
            d.udp_timeout = match ctx.network {
                Network::Udp => d.udp_timeout.or_else(|| protocol_udp_timeout(ctx)),
                _ => None,
            };
        }
        step
    }

    fn trace_match(&self, index: usize, trace: &mut Vec<String>) {
        if log::log_enabled!(log::Level::Debug) {
            let info = &self.rules_info[index];
            let gap = if info.payload.is_empty() { "" } else { " " };
            trace.push(format!(
                "match[{index}] {}{gap}=> {}",
                info.payload, info.proxy
            ));
        }
    }

    fn rule_text(&self, index: usize) -> String {
        let info = &self.rules_info[index];
        format!("{} => {}", info.payload, info.proxy)
    }

    fn decide(&self, ctx: &MatchContext, start: Resume, stop_at_sniff: bool) -> RouteStep {
        let socket_ip = ctx.target.ip().map(unwrap_v4_mapped);
        let mut resolved_domain: Option<String> = None;
        let domain_owned: Option<String> = match &ctx.target {
            TargetAddr::Domain(d, _) => Some(normalize_host(d)).filter(|s| !s.is_empty()),
            TargetAddr::Ip(_) => {
                if let (Some(pool), Some(raw_ip)) = (&self.fakeip, socket_ip)
                    && let Some(d) = pool.lookup_domain(raw_ip)
                {
                    resolved_domain = Some(d.clone());
                    Some(d)
                } else {
                    ctx.sniffed_domain
                        .as_deref()
                        .map(normalize_host)
                        .filter(|s| !s.is_empty())
                }
            }
        };
        // Synthetic FakeIPs (e.g., `fc00::/18` inside ULA `fc00::/7`) are domain placeholders,
        // NOT real destination IPs; omit them from `ip_is_private` / `ip_cidr` / IP `rule_set`
        // matching even if the LRU entry was evicted or the daemon restarted.
        let is_fakeip = match (&self.fakeip, socket_ip) {
            (Some(pool), Some(ip)) => pool.contains(ip),
            _ => false,
        };
        let route_ip = if is_fakeip { None } else { socket_ip };

        let asked_domain = match &ctx.target {
            TargetAddr::Domain(..) => domain_owned.as_deref(),
            TargetAddr::Ip(_) => resolved_domain.as_deref(),
        };
        let addresses = start.addresses;
        let resolved = !addresses.is_empty();
        let flow = Flow {
            domain: domain_owned.as_deref(),
            ips: if resolved {
                &addresses
            } else {
                route_ip.as_slice()
            },
            port: ctx.target.port(),
            network: Some(ctx.network.as_str()),
            source: ctx.source_ip.map(unwrap_v4_mapped),
            match_source: false,
            resolved,
        };

        let mut udp_timeout = start.udp_timeout;
        let mut trace = start.trace;
        if start.index == 0
            && let Some(d) = &resolved_domain
            && log::log_enabled!(log::Level::Debug)
        {
            trace.push(format!("found fakeip domain: {d}"));
        }
        let mut static_decision: Option<RouteDecision> = None;
        let sets = self.rule_sets.snapshot();
        for (index, rule) in self.rules.iter().enumerate().skip(start.index) {
            if let Some((sniffers, timeout)) = &rule.sniff {
                if stop_at_sniff && ctx.protocol.is_none() && rule.matches(ctx, &flow, &sets) {
                    self.trace_match(index, &mut trace);
                    return RouteStep::Sniff(SniffRequest {
                        resume: Resume {
                            index: index + 1,
                            udp_timeout,
                            trace,
                            addresses,
                        },
                        sniffers: sniffers.clone(),
                        timeout: *timeout,
                    });
                }
                continue;
            }
            if let Some(options) = &rule.resolve {
                if stop_at_sniff && rule.matches(ctx, &flow, &sets) {
                    self.trace_match(index, &mut trace);
                    if let Some(host) = asked_domain {
                        return RouteStep::Resolve(Box::new(ResolveRequest {
                            resume: Resume {
                                index: index + 1,
                                udp_timeout,
                                trace,
                                addresses: Vec::new(),
                            },
                            host: host.to_string(),
                            options: options.clone(),
                        }));
                    }
                }
                continue;
            }
            let matched = rule.matches(ctx, &flow, &sets);
            if matched {
                self.trace_match(index, &mut trace);
            }
            if rule.options {
                if matched && rule.udp_timeout.is_some() {
                    udp_timeout = rule.udp_timeout;
                }
                continue;
            }
            if matched {
                if matches!(rule.action, RouteAction::HijackDns | RouteAction::Reject)
                    || self.block_outbounds.contains(&rule.outbound)
                {
                    return RouteStep::Done(RouteDecision {
                        outbound: rule.outbound.clone(),
                        action: rule.action,
                        rule: self.rule_text(index),
                        resolved_domain,
                        domain: domain_owned,
                        addresses,
                        trace,
                        udp_timeout: rule.udp_timeout.or(udp_timeout),
                    });
                }
                static_decision = Some(RouteDecision {
                    outbound: rule.outbound.clone(),
                    action: rule.action,
                    rule: self.rule_text(index),
                    resolved_domain: resolved_domain.clone(),
                    domain: domain_owned.clone(),
                    addresses: addresses.clone(),
                    trace: Vec::new(),
                    udp_timeout: rule.udp_timeout.or(udp_timeout),
                });
                break;
            }
        }

        // Dynamic runtime Autolist check (takes effect immediately without restarting the process).
        let hit = self
            .autolist()
            .check_route(domain_owned.as_deref(), route_ip);
        RouteStep::Done(match (hit, static_decision) {
            (Some(hit), _) => {
                let outbound = if hit.outbound.is_empty() {
                    self.final_outbound.clone()
                } else {
                    hit.outbound
                };
                RouteDecision {
                    rule: format!("autolist={} => route({outbound})", hit.matched_key),
                    outbound,
                    action: RouteAction::Route,
                    resolved_domain,
                    domain: domain_owned,
                    addresses,
                    trace,
                    udp_timeout,
                }
            }
            (None, Some(dec)) => RouteDecision { trace, ..dec },
            (None, None) => RouteDecision {
                outbound: self.final_outbound.clone(),
                action: RouteAction::Route,
                rule: "final".to_string(),
                resolved_domain,
                domain: domain_owned,
                addresses,
                trace,
                udp_timeout,
            },
        })
    }

    pub fn rules_info(&self) -> Vec<RuleInfo> {
        self.rules_info.clone()
    }
}

fn is_logical_rule(r: &RouteRuleConfig) -> bool {
    r.rule_type
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
}

fn list_item(name: &str, values: &[String], cap: Option<&str>) -> Option<String> {
    match values {
        [] => None,
        [one] => Some(format!("{name}={one}")),
        _ => Some(match cap {
            Some(more) if values.len() > 3 => format!("{name}=[{}{more}]", values[..3].join(" ")),
            _ => format!("{name}=[{}]", values.join(" ")),
        }),
    }
}

fn prefix_text(raw: &str) -> String {
    let (addr, bits) = raw.trim().split_once('/').unwrap_or((raw.trim(), ""));
    match addr.parse::<IpAddr>() {
        Ok(ip) if bits.is_empty() => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }),
        Ok(ip) => format!("{ip}/{bits}"),
        Err(_) => raw.to_string(),
    }
}

fn rule_payload(r: &RouteRuleConfig) -> String {
    let body = if is_logical_rule(r) {
        let op = if r.mode.as_deref().map(str::trim) == Some("and") {
            " && "
        } else {
            " || "
        };
        r.rules
            .iter()
            .map(rule_payload)
            .collect::<Vec<_>>()
            .join(op)
    } else {
        let cidrs = |v: &[String]| v.iter().map(|c| prefix_text(c)).collect::<Vec<_>>();
        let ports: Vec<String> = r.port.0.iter().map(u16::to_string).collect();
        [
            list_item("inbound", &r.inbound.0, None),
            r.ip_version.map(|v| format!("ip_version={v}")),
            list_item("network", &r.network.0, None),
            list_item("auth_user", &r.auth_user.0, None),
            list_item("protocol", &r.protocol.0, None),
            list_item("client", &r.client.0, None),
            list_item("domain", &r.domain.0, Some("...")),
            list_item("domain_suffix", &r.domain_suffix.0, Some("...")),
            list_item("domain_keyword", &r.domain_keyword.0, Some("...")),
            list_item("domain_regex", &r.domain_regex.0, Some("")),
            list_item("source_ip_cidr", &cidrs(&r.source_ip_cidr.0), Some("...")),
            list_item("ip_cidr", &cidrs(&r.ip_cidr.0), Some("...")),
            r.ip_is_private.then(|| "ip_is_private=true".to_string()),
            list_item("port", &ports, None),
            list_item("port_range", &r.port_range.0, None),
            list_item("source_mac_address", &r.source_mac_address.0, None),
            list_item("rule_set", &r.rule_set.0, None),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
    };
    if r.invert { format!("!({body})") } else { body }
}

fn rule_action_text(r: &RouteRuleConfig, default_outbound: &str) -> String {
    let parse = |raw: Option<&str>| {
        raw.and_then(|t| ibbur_proto::duration::parse_go_duration_strict(t, "").ok())
            .filter(|d| !d.is_zero())
    };
    let mut options = Vec::new();
    if parse(r.udp_timeout.as_deref()).is_some() {
        options.push("udp-timeout".to_string());
    }
    let outbound = r.outbound.as_deref().unwrap_or(default_outbound);
    let action = r
        .action
        .as_deref()
        .map(|a| a.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match action.as_str() {
        "reject" => match r.method.as_deref().map(str::trim) {
            None | Some("" | "default") => "reject".to_string(),
            Some(m) => format!("reject({m})"),
        },
        "hijack-dns" => action,
        "resolve" => {
            let strategy = r.strategy.clone().filter(|s| s != "as_is");
            let mut parts: Vec<String> = [r.server.clone(), strategy]
                .into_iter()
                .flatten()
                .filter(|s| !s.is_empty())
                .collect();
            if r.disable_cache {
                parts.push("disable_cache".to_string());
            }
            if r.disable_optimistic_cache {
                parts.push("disable_optimistic_cache".to_string());
            }
            parts.extend(r.rewrite_ttl.map(|t| format!("rewrite_ttl={t}")));
            parts.extend(
                parse(r.timeout.as_deref()).map(|t| format!("timeout={}", go_duration_text(t))),
            );
            parts.extend(
                r.client_subnet
                    .as_deref()
                    .map(|c| format!("client_subnet={}", prefix_text(c))),
            );
            if parts.is_empty() {
                action
            } else {
                format!("resolve({})", parts.join(","))
            }
        }
        "sniff" => {
            let mut parts = r.sniffer.0.clone();
            parts.extend(parse(r.timeout.as_deref()).map(go_duration_text));
            if parts.is_empty() {
                "sniff".to_string()
            } else {
                format!("sniff({})", parts.join(","))
            }
        }
        "route-options" => format!("route-options({})", options.join(",")),
        "bypass" => match r.outbound.as_deref() {
            None | Some("") => "bypass()".to_string(),
            Some(o) => format!(
                "bypass({})",
                [vec![o.to_string()], options].concat().join(",")
            ),
        },
        _ => format!(
            "route({})",
            [vec![outbound.to_string()], options].concat().join(",")
        ),
    }
}

fn go_duration_text(d: Duration) -> String {
    fn frac(v: u128, unit: u128, suffix: &str) -> String {
        let (whole, rest) = (v / unit, v % unit);
        if rest == 0 {
            return format!("{whole}{suffix}");
        }
        let width = unit.ilog10() as usize;
        let digits = format!("{rest:0width$}");
        format!("{whole}.{}{suffix}", digits.trim_end_matches('0'))
    }
    let ns = d.as_nanos();
    match ns {
        0 => "0s".to_string(),
        1..=999 => format!("{ns}ns"),
        1_000..=999_999 => frac(ns, 1_000, "µs"),
        1_000_000..=999_999_999 => frac(ns, 1_000_000, "ms"),
        _ => {
            let (h, rest) = (ns / 3_600_000_000_000, ns % 3_600_000_000_000);
            let (m, s) = (rest / 60_000_000_000, rest % 60_000_000_000);
            let mut out = String::new();
            if h > 0 {
                out.push_str(&format!("{h}h"));
            }
            if h > 0 || m > 0 {
                out.push_str(&format!("{m}m"));
            }
            out.push_str(&frac(s, 1_000_000_000, "s"));
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_info_matches_the_reference_clash_rules() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"action": "sniff"}, {"action": "sniff", "sniffer": ["tls", "http"], "timeout": "300ms"}, {"inbound": "in", "action": "route-options", "udp_timeout": "30s"}, {"action": "resolve"}, {"protocol": "dns", "action": "hijack-dns"}, {"domain": ["a.example", "b.example"], "outbound": "alt"}, {"domain_suffix": [".ex"], "action": "route", "outbound": "alt", "udp_timeout": "1m"}, {"ip_cidr": ["10.0.0.0/8"], "action": "reject"}, {"port": [25], "action": "reject", "method": "drop"}, {"type": "logical", "mode": "and", "rules": [{"port": [1]}, {"network": "udp"}], "outbound": "alt"}, {"inbound": ["in", "in2"], "network": ["tcp"], "port": [80, 443], "port_range": ["1000:2000"], "invert": true, "outbound": "alt"}, {"ip_cidr": ["1.1.1.1", "10.0.0.0/8", "fd00::/8", "192.168.0.0/16"], "source_ip_cidr": ["192.168.1.0/24"], "outbound": "alt"}, {"domain_keyword": ["a", "b", "c", "d"], "domain_regex": ["^x$", "^y$", "^z$", "^w$"], "outbound": "alt"}, {"ip_version": 6, "protocol": ["tls", "quic"], "outbound": "alt"}, {"action": "sniff", "timeout": "1m"}, {"domain_suffix": ["x.com"], "domain": ["a.com", "b.com", "c.com", "d.com"], "outbound": "alt"}, {"type": "logical", "mode": "or", "invert": true, "rules": [{"domain": ["q.com"], "invert": true}, {"ip_cidr": ["2001:db8::1"]}], "outbound": "alt"}, {"ip_is_private": true, "outbound": "direct"}, {"action": "bypass", "outbound": "alt", "udp_timeout": "5s"}, {"action": "bypass"}, {"action": "sniff", "timeout": "1500us"}, {"action": "sniff", "timeout": "90m"}, {"action": "sniff", "timeout": "1.5s"}], "final": "direct"}}"#).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let got = serde_json::to_value(router.rules_info()).unwrap();
        let want: serde_json::Value = serde_json::from_str(r#"[{"type": "default", "payload": "", "proxy": "sniff"}, {"type": "default", "payload": "", "proxy": "sniff(tls,http,300ms)"}, {"type": "default", "payload": "inbound=in", "proxy": "route-options(udp-timeout)"}, {"type": "default", "payload": "", "proxy": "resolve"}, {"type": "default", "payload": "protocol=dns", "proxy": "hijack-dns"}, {"type": "default", "payload": "domain=[a.example b.example]", "proxy": "route(alt)"}, {"type": "default", "payload": "domain_suffix=.ex", "proxy": "route(alt,udp-timeout)"}, {"type": "default", "payload": "ip_cidr=10.0.0.0/8", "proxy": "reject"}, {"type": "default", "payload": "port=25", "proxy": "reject(drop)"}, {"type": "logical", "payload": "port=1 && network=udp", "proxy": "route(alt)"}, {"type": "default", "payload": "!(inbound=[in in2] network=tcp port=[80 443] port_range=1000:2000)", "proxy": "route(alt)"}, {"type": "default", "payload": "source_ip_cidr=192.168.1.0/24 ip_cidr=[1.1.1.1/32 10.0.0.0/8 fd00::/8...]", "proxy": "route(alt)"}, {"type": "default", "payload": "domain_keyword=[a b c...] domain_regex=[^x$ ^y$ ^z$]", "proxy": "route(alt)"}, {"type": "default", "payload": "ip_version=6 protocol=[tls quic]", "proxy": "route(alt)"}, {"type": "default", "payload": "", "proxy": "sniff(1m0s)"}, {"type": "default", "payload": "domain=[a.com b.com c.com...] domain_suffix=x.com", "proxy": "route(alt)"}, {"type": "logical", "payload": "!(!(domain=q.com) || ip_cidr=2001:db8::1/128)", "proxy": "route(alt)"}, {"type": "default", "payload": "ip_is_private=true", "proxy": "route(direct)"}, {"type": "default", "payload": "", "proxy": "bypass(alt,udp-timeout)"}, {"type": "default", "payload": "", "proxy": "bypass()"}, {"type": "default", "payload": "", "proxy": "sniff(1.5ms)"}, {"type": "default", "payload": "", "proxy": "sniff(1h30m0s)"}, {"type": "default", "payload": "", "proxy": "sniff(1.5s)"}]"#).unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn auth_user_rules_print_and_match_like_the_reference() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"inbound": "in", "network": "tcp", "auth_user": ["a"], "protocol": "tls", "outbound": "alt"}, {"auth_user": ["b", "c"], "outbound": "alt"}], "final": "direct"}}"#).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let payloads: Vec<String> = router.rules_info().into_iter().map(|r| r.payload).collect();
        assert_eq!(
            payloads,
            [
                "inbound=in network=tcp auth_user=a protocol=tls",
                "auth_user=[b c]"
            ]
        );
        let route = |user: Option<&str>| {
            router
                .route(&MatchContext {
                    inbound: "other".into(),
                    network: Network::Udp,
                    source_ip: None,
                    target: TargetAddr::from_host_port("192.0.2.1", 53),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: user.map(str::to_string),
                })
                .outbound
        };
        assert_eq!(route(Some("c")), "alt");
        assert_eq!(route(Some("b")), "alt");
        assert_eq!(route(Some("a")), "direct");
        assert_eq!(route(None), "direct");
        assert_eq!(route(Some("")), "direct");
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"network": "udp", "outbound": "alt"}], "final": "direct"}}"#).unwrap();
        let plain = Router::from_config(&cfg, None).unwrap();
        let ctx = MatchContext {
            inbound: "other".into(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("192.0.2.1", 53),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: Some("a".into()),
        };
        assert_eq!(plain.route(&ctx).outbound, "alt");
    }

    fn hits(rule: serde_json::Value, sets: serde_json::Value, probes: &[&str]) -> String {
        let mut rule = rule;
        rule["outbound"] = "hit".into();
        let cfg = Config::from_json_str(
            &serde_json::json!({
                "outbounds": [{"type": "direct", "tag": "miss"}, {"type": "direct", "tag": "hit"}],
                "route": {"rules": [rule], "rule_set": sets, "final": "miss"}
            })
            .to_string(),
        )
        .unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        probes
            .iter()
            .map(|p| {
                let (network, p) = match p.strip_prefix("udp ") {
                    Some(rest) => (Network::Udp, rest),
                    None => (Network::Tcp, *p),
                };
                let (host, port) = p.rsplit_once('|').unwrap();
                let got = router.route(&MatchContext {
                    inbound: "in".into(),
                    network,
                    source_ip: Some("192.168.1.7".parse().unwrap()),
                    target: TargetAddr::from_host_port(host, port.parse().unwrap()),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: None,
                });
                if got.outbound == "hit" { 'H' } else { '-' }
            })
            .collect()
    }

    #[test]
    fn destination_fields_of_one_rule_are_alternatives() {
        let probes = [
            "a.test|80",
            "b.org|80",
            "10.1.1.1|80",
            "8.8.8.8|80",
            "9.9.9.9|443",
        ];
        let check = |rule, want: &str| {
            assert_eq!(hits(rule, serde_json::json!([]), &probes), want);
        };
        check(
            serde_json::json!({"domain_suffix": ["test"], "ip_cidr": ["8.8.8.8/32"]}),
            "H--H-",
        );
        check(
            serde_json::json!({"domain": ["b.org"], "ip_is_private": true}),
            "-HH--",
        );
        check(
            serde_json::json!({"ip_cidr": ["9.9.9.9"], "ip_is_private": true}),
            "--H-H",
        );
        check(
            serde_json::json!({"ip_cidr": ["9.9.9.9"], "ip_is_private": true, "port": [80]}),
            "--H--",
        );
        check(
            serde_json::json!({"domain": ["b.org"], "ip_is_private": true, "invert": true}),
            "H--HH",
        );
    }

    #[test]
    fn a_single_rule_set_entry_shares_its_groups_with_the_rule() {
        let probes = [
            "a.test|80",
            "b.org|80",
            "8.8.8.8|80",
            "9.9.9.9|443",
            "c.net|443",
        ];
        let set = |rules: serde_json::Value| serde_json::json!([{"type": "inline", "tag": "s", "rules": rules}]);
        let domains = set(serde_json::json!([{"domain_suffix": ["test"]}]));
        assert_eq!(
            hits(
                serde_json::json!({"domain": ["b.org"], "rule_set": ["s"]}),
                domains.clone(),
                &probes
            ),
            "HH---"
        );
        assert_eq!(
            hits(
                serde_json::json!({"ip_cidr": ["8.8.8.8"], "port": [80], "rule_set": ["s"]}),
                domains.clone(),
                &probes
            ),
            "H-H--"
        );
        assert_eq!(
            hits(
                serde_json::json!({"port": [443], "rule_set": ["s"]}),
                domains,
                &probes
            ),
            "-----"
        );
        let ports = set(serde_json::json!([{"port": [443], "domain": ["a.test"]}]));
        assert_eq!(
            hits(
                serde_json::json!({"domain": ["b.org"], "port": [80], "rule_set": ["s"]}),
                ports.clone(),
                &probes
            ),
            "HH---"
        );
        assert_eq!(
            hits(
                serde_json::json!({"ip_cidr": ["9.9.9.9"], "rule_set": ["s"]}),
                ports,
                &probes
            ),
            "---H-"
        );
        let two = set(serde_json::json!([{"domain": ["a.test"]}, {"domain": ["c.net"]}]));
        assert_eq!(
            hits(
                serde_json::json!({"domain": ["a.test", "b.org"], "rule_set": ["s"]}),
                two,
                &probes
            ),
            "H----"
        );
        let inverted = set(serde_json::json!([{"domain": ["a.test"], "invert": true}]));
        assert_eq!(
            hits(
                serde_json::json!({"domain": ["a.test", "b.org"], "rule_set": ["s"]}),
                inverted,
                &probes
            ),
            "-H---"
        );
    }

    #[test]
    fn rule_set_entries_test_network_and_source() {
        let probes = ["udp 8.8.8.8|50001", "8.8.8.8|50001", "udp 8.8.8.8|53"];
        let one = |entry: serde_json::Value, extra: serde_json::Value| {
            let mut rule = extra;
            rule["rule_set"] = serde_json::json!(["s"]);
            let sets = serde_json::json!([{"type": "inline", "tag": "s", "rules": [entry]}]);
            hits(rule, sets, &probes)
        };
        let udp = serde_json::json!({"network": "udp"});
        assert_eq!(one(udp, serde_json::json!({})), "H-H");
        let voice = serde_json::json!({"network": ["udp"], "port_range": ["50000:50100"]});
        assert_eq!(one(voice.clone(), serde_json::json!({})), "H--");
        let mut inverted = voice;
        inverted["invert"] = true.into();
        assert_eq!(one(inverted, serde_json::json!({})), "-HH");
        let lan = serde_json::json!({"source_ip_cidr": ["192.168.1.0/24"]});
        assert_eq!(one(lan.clone(), serde_json::json!({})), "HHH");
        assert_eq!(
            one(lan, serde_json::json!({"source_ip_cidr": ["10.0.0.0/8"]})),
            "HHH"
        );
        let other = serde_json::json!({"source_ip_cidr": ["192.168.2.0/24"]});
        assert_eq!(one(other, serde_json::json!({})), "---");
        let addresses = serde_json::json!({"ip_cidr": ["192.168.1.7"]});
        assert_eq!(one(addresses.clone(), serde_json::json!({})), "---");
        let by_source = serde_json::json!({"rule_set_ip_cidr_match_source": true});
        assert_eq!(one(addresses.clone(), by_source.clone()), "HHH");
        let elsewhere =
            serde_json::json!({"rule_set_ip_cidr_match_source": true, "domain": ["nope.test"]});
        assert_eq!(one(addresses.clone(), elsewhere), "---");
        let nested = serde_json::json!({"type": "logical", "mode": "or", "rules": [addresses]});
        assert_eq!(one(nested, by_source.clone()), "---");
        let nested = serde_json::json!({"type": "logical", "mode": "or", "rules": [{"ip_cidr": ["8.8.8.8"]}]});
        assert_eq!(one(nested, by_source), "HHH");
    }

    #[test]
    fn mapped_client_addresses_match_ipv4_source_rules() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"source_ip_cidr": ["192.168.1.0/24"], "outbound": "alt"}], "final": "direct"}}"#).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let ctx = MatchContext {
            inbound: "in".into(),
            network: Network::Tcp,
            source_ip: Some("::ffff:192.168.1.7".parse().unwrap()),
            target: TargetAddr::from_host_port("192.0.2.1", 80),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        };
        assert_eq!(router.route(&ctx).outbound, "alt");
    }

    #[test]
    fn source_mac_rules_print_and_match_like_the_reference() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"port_range": ["1:2"], "source_mac_address": ["AA:bb:cc:dd:ee:01"], "outbound": "alt"}, {"source_mac_address": ["typo", "aabbccddee02"], "outbound": "alt"}, {"source_mac_address": "typo", "outbound": "alt"}], "final": "direct"}}"#).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let payloads: Vec<String> = router.rules_info().into_iter().map(|r| r.payload).collect();
        assert_eq!(
            payloads,
            [
                "port_range=1:2 source_mac_address=AA:bb:cc:dd:ee:01",
                "source_mac_address=[typo aabbccddee02]",
                "source_mac_address=typo",
            ]
        );
        let route = |source: Option<&str>, port| {
            router
                .route(&MatchContext {
                    inbound: "in".into(),
                    network: Network::Tcp,
                    source_ip: source.map(|s| s.parse().unwrap()),
                    target: TargetAddr::from_host_port("192.0.2.1", port),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: None,
                })
                .outbound
        };
        assert_eq!(route(Some("fe80::a8bb:ccff:fedd:ee01"), 2), "alt");
        assert_eq!(route(Some("fe80::a8bb:ccff:fedd:ee01"), 3), "direct");
        assert_eq!(route(Some("fe80::a8bb:ccff:fedd:ee02"), 3), "alt");
        assert_eq!(route(Some("fe80::a8bb:ccff:fedd:ee03"), 2), "direct");
        assert_eq!(route(Some("fe80::1"), 2), "direct");
        assert_eq!(route(None, 2), "direct");
        let mixed = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}], "route": {"rules": [{"type": "logical", "mode": "or", "source_mac_address": ["aa:bb:cc:dd:ee:01"], "rules": [{"port": [1]}], "outbound": "direct"}]}}"#).unwrap();
        assert!(Router::from_config(&mixed, None).is_err());
    }

    #[test]
    fn only_the_reference_private_ranges_are_private() {
        let probes = [
            "10.0.0.1|1",
            "172.31.0.1|1",
            "192.168.0.1|1",
            "127.0.0.1|1",
            "169.254.0.1|1",
            "239.0.0.1|1",
            "0.0.0.0|1",
            "fd00::1|1",
            "fe80::1|1",
            "::1|1",
            "ff02::1|1",
            "100.64.0.1|1",
            "0.0.0.1|1",
            "240.0.0.1|1",
            "255.255.255.255|1",
            "2606:4700::1|1",
        ];
        assert_eq!(
            hits(
                serde_json::json!({"ip_is_private": true}),
                serde_json::json!([]),
                &probes
            ),
            "HHHHHHHHHHH-----"
        );
    }

    #[test]
    fn empty_domain_items_fail_like_sing_box() {
        let err = |rules: serde_json::Value| {
            let cfg = Config::from_json_str(
                &serde_json::json!({
                    "outbounds": [{"type": "direct", "tag": "d"}],
                    "route": {"rules": rules}
                })
                .to_string(),
            )
            .unwrap();
            Router::from_config(&cfg, None)
                .err()
                .map(|e| format!("{e:#}"))
        };
        assert_eq!(
            err(serde_json::json!([{"domain": ["x"], "outbound": "d"}, {"domain": [""], "outbound": "d"}])).as_deref(),
            Some("initialize router: parse rule[1]: domain: empty item is not allowed")
        );
        assert_eq!(
            err(serde_json::json!([{"domain_suffix": ["a", ""], "outbound": "d"}])).as_deref(),
            Some("initialize router: parse rule[0]: domain_suffix: empty item is not allowed")
        );
        assert_eq!(
            err(
                serde_json::json!([{"type": "logical", "mode": "and", "outbound": "d",
                "rules": [{"domain": ["a"]}, {"domain": [""]}]}])
            )
            .as_deref(),
            Some(
                "initialize router: parse rule[0]: sub rule[1]: domain: empty item is not allowed"
            )
        );
        assert_eq!(
            err(serde_json::json!([{"domain_keyword": [""], "outbound": "d"}])),
            None
        );
    }
    use ibbur_proto::config::FakeIpConfig;

    #[test]
    fn routes_domain_suffix_cidr_and_fakeip_reverse() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ".blocked.org", "outbound": "block"},
                    {"ip_cidr": "10.0.0.0/8", "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap();

        let fake_ip = pool.allocate_v4("sub.blocked.org");
        let decision = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port(&fake_ip.to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(decision.outbound, "block");
        assert_eq!(decision.resolved_domain.as_deref(), Some("sub.blocked.org"));

        // M7: sniffed_domain matches domain rules without overriding target when FakeIP wasn't used
        let sniff_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", 443),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("www.blocked.org".to_string()),
            client: None,
            auth_user: None,
        });
        assert_eq!(sniff_dec.outbound, "block");
        assert!(sniff_dec.resolved_domain.is_none());
    }

    #[test]
    fn fake_addresses_have_no_ip_version_and_are_not_private() {
        let cfg = Config::from_json_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "direct", "tag": "alt"}], "route": {"rules": [{"ip_version": 4, "outbound": "alt"}, {"ip_version": 6, "outbound": "alt"}, {"ip_is_private": true, "outbound": "alt"}], "final": "direct"}}"#).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap();
        let route = |ip: IpAddr| {
            router
                .route(&MatchContext {
                    inbound: "in".into(),
                    network: Network::Tcp,
                    source_ip: None,
                    target: TargetAddr::from_host_port(&ip.to_string(), 443),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: None,
                })
                .outbound
        };
        assert_eq!(route(pool.allocate_v4("a.test").into()), "direct");
        assert_eq!(route(pool.allocate_v6("a.test").into()), "direct");
        assert_eq!(route("8.8.8.8".parse().unwrap()), "alt");
        assert_eq!(route("2606:4700::1".parse().unwrap()), "alt");
    }

    #[test]
    fn rules_with_unmodelled_matchers_never_match() {
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"or"},{"type":"block","tag":"block"},{"type":"direct","tag":"inv"}],
            "route":{"rules":[{"type":"logical","mode":"or","rules":[{"process_name":["x"]},{"domain":["or.test"]}],"outbound":"or"},
            {"process_name":["x"],"outbound":"block"},{"source_port":[1],"invert":true,"outbound":"inv"}],"final":"direct"}}"#,
        )
        .unwrap();
        ibbur_proto::keys::mark_unmodelled_rules(&mut v);
        let router =
            Router::from_config(&Config::from_json_str(&v.to_string()).unwrap(), None).unwrap();
        let route = |host: &str| {
            router
                .route(&MatchContext {
                    inbound: "in".to_string(),
                    network: Network::Tcp,
                    source_ip: None,
                    target: TargetAddr::from_host_port(host, 443),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: None,
                })
                .outbound
        };
        assert_eq!(route("or.test"), "or");
        assert_eq!(route("a.test"), "inv");
    }

    #[test]
    fn dotted_suffixes_match_only_subdomains() {
        let cfg = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"},{"type":"direct","tag":"set"}],
            "route":{"rule_set":[{"type":"inline","tag":"s","rules":[{"domain_suffix":[".inl.test"]}]}],
            "rules":[{"domain_suffix":[".strict.test"],"outbound":"block"},{"rule_set":["s"],"outbound":"set"},
            {"domain_suffix":["plain.test"],"outbound":"block"}],"final":"direct"}}"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        let route = |host: &str| {
            router
                .route(&MatchContext {
                    inbound: "in".to_string(),
                    network: Network::Tcp,
                    source_ip: None,
                    target: TargetAddr::from_host_port(host, 443),
                    protocol: None,
                    sniffed_domain: None,
                    client: None,
                    auth_user: None,
                })
                .outbound
        };
        assert_eq!(route("strict.test"), "direct");
        assert_eq!(route("a.strict.test"), "block");
        assert_eq!(route("inl.test"), "direct");
        assert_eq!(route("a.inl.test"), "set");
        assert_eq!(route("plain.test"), "block");
        assert_eq!(route("b.plain.test"), "block");
    }

    #[test]
    fn unknown_rule_set_tags_fail_the_config() {
        let err = |rules: &str| {
            let cfg = Config::from_json_str(&format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{
                    "rule_set":[{{"type":"inline","tag":"known","rules":[{{"domain":["a.test"]}}]}}],
                    "rules":{rules}}}}}"#
            ))
            .unwrap();
            Router::from_config(&cfg, None)
                .err()
                .map(|e| format!("{e:#}"))
        };
        assert_eq!(err(r#"[{"rule_set":["known"],"outbound":"direct"}]"#), None);
        assert_eq!(
            err(r#"[{"domain":["x"],"outbound":"direct"},{"rule_set":["typo"],"invert":true,"outbound":"direct"}]"#)
                .as_deref(),
            Some("initialize rule[1]: rule-set not found: typo")
        );
        assert_eq!(
            err(r#"[{"type":"logical","mode":"or","rules":[{"rule_set":["known"]},{"rule_set":["nested"]}],"outbound":"direct"}]"#)
                .as_deref(),
            Some("initialize rule[0]: rule-set not found: nested")
        );
    }

    #[test]
    fn routes_logical_regex_private_ip_version_and_skips_modifiers() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "lan"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"action": "sniff", "inbound": ["in-1"]},
                    {"action": "route-options", "network": "udp"},
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            {"protocol": "dns"},
                            {"port": [53]}
                        ],
                        "action": "hijack-dns"
                    },
                    {"action": "reject", "inbound": ["in-1"], "ip_version": 6},
                    {"domain_regex": ["^[^.]+$"], "outbound": "lan"},
                    {"ip_is_private": true, "outbound": "lan"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();

        // 1. Modifier rules (`sniff`, `route-options`) must NOT short-circuit to `direct`
        let dns_port = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("8.8.8.8", 53),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(dns_port.action, RouteAction::HijackDns);

        // 2. IPv6 rejected by `ip_version: 6`
        let v6_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("2606:4700::1111", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(v6_dec.action, RouteAction::Reject);

        // 3. Single-label hostname matched by `domain_regex: ["^[^.]+$"]`
        let single_label = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("keenetic", 80),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(single_label.outbound, "lan");

        // 4. Private IPv4 matched by `ip_is_private: true`
        let priv_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("192.168.90.1", 80),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(priv_dec.outbound, "lan");

        // 5. Public IPv4 falls through to `final`
        let pub_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(pub_dec.outbound, "direct");

        // 6. IPv4-mapped IPv6 `::ffff:1.1.1.1` must be treated as IPv4 (NOT rejected by ip_version: 6)
        let mapped_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("::ffff:1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(mapped_dec.action, RouteAction::Route);
        assert_eq!(mapped_dec.outbound, "direct");

        // 7. FakeIPv6 (`fc00::/18`) must NOT match `ip_is_private: true` (no VPN bypass),
        // and IPv4-mapped FakeIP (`::ffff:198.18.x.x`) must still reverse-resolve its domain.
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let raw_fip = r#"{
            "outbounds": [
                {"type": "direct", "tag": "lan"},
                {"type": "direct", "tag": "proxy"}
            ],
            "route": {
                "rules": [
                    {"ip_is_private": true, "outbound": "lan"},
                    {"domain_suffix": [".public.test"], "outbound": "proxy"}
                ],
                "final": "lan"
            }
        }"#;
        let fip_router = Router::from_config(
            &Config::from_json_str(raw_fip).unwrap(),
            Some(Arc::clone(&pool)),
        )
        .unwrap();
        let fake_v6 = pool.allocate_v6("app.public.test");
        let fip_v6_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(fake_v6), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(fip_v6_dec.outbound, "proxy");
        assert_eq!(
            fip_v6_dec.resolved_domain.as_deref(),
            Some("app.public.test")
        );

        let fake_v4 = pool.allocate_v4("v4.public.test");
        let mapped_fake_v4 = fake_v4.to_ipv6_mapped();
        let fip_v4_mapped_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(mapped_fake_v4), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(fip_v4_mapped_dec.outbound, "proxy");
        assert_eq!(
            fip_v4_mapped_dec.resolved_domain.as_deref(),
            Some("v4.public.test")
        );

        // Stale/evicted FakeIPv6 (`fc00::dead` inside `fc00::/18`) with sniffed domain
        // must STILL bypass `ip_is_private: true` and match domain rules.
        let stale_fake_v6: std::net::Ipv6Addr = "fc00::dead".parse().unwrap();
        let stale_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(stale_fake_v6), 443)),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("evicted.public.test".to_string()),
            client: None,
            auth_user: None,
        });
        assert_eq!(stale_dec.outbound, "proxy");

        // 8. Reject unknown rule_type, non-logical rule with `rules`, and logical rule with leaf fields
        let bad_type = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logcial","outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_type, None).is_err());

        let bad_nested = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"mode":"or","rules":[{"port":[53]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_nested, None).is_err());

        let bad_logical_leaf = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","domain":["a.test"],"rules":[{"port":[443]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_logical_leaf, None).is_err());
    }

    #[test]
    fn an_inverted_inline_rule_set_matches_until_a_domain_is_known() {
        // 3. Non-inverted rule referencing inline rule_set with inverted domain rule MUST match
        //    on unsniffed IP traffic AND set needs_sniff=true, then flip to final when domain matches .ru
        let cfg3 = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "direct", "tag": "proxy"}
                ],
                "route": {
                    "rule_set": [{
                        "tag": "not-ru",
                        "type": "inline",
                        "rules": [{"domain_suffix": ["ru"], "invert": true}]
                    }],
                    "rules": [{"rule_set": ["not-ru"], "outbound": "proxy"}],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r3 = Router::from_config(&cfg3, None).unwrap();
        let d3 = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(d3.outbound, "proxy");
        assert_eq!(d3.rule, "rule_set=not-ru => route(proxy)");
        let d3_ru = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: Some("ya.ru".to_string()),
            client: None,
            auth_user: None,
        });
        assert_eq!(
            d3_ru.outbound, "direct",
            "inverted inline rule_set must stop matching once sniffed domain is ya.ru"
        );
    }

    #[test]
    fn autolist_runtime_routing_respects_hijack_reject_and_fakeip() {
        use crate::autolist::DpiFailureKind;

        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]}
            ],
            "route": {
                "rules": [
                    {"protocol": ["dns"], "action": "hijack-dns"},
                    {"network": ["udp"], "protocol": ["quic"], "action": "reject"},
                    {"domain_suffix": [".ads.blocked.example.com"], "outbound": "block"},
                    {"domain_suffix": [".ru"], "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Arc::new(Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap());
        assert_eq!(router.autolist().target_outbound(), "vpn-main");

        // Before autolist promotion: unsniffed TCP to public IP does NOT need sniff for autolist
        // (note: static `.ru` rule sets needs_sniff=true here, so verify separately below).
        let before = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(before.outbound, "direct");
        assert_eq!(before.rule, "final");
        assert_eq!(before.domain.as_deref(), Some("blocked.example.com"));

        // Promote via DPI failures -> IMMEDIATELY routes through vpn-main without restart
        let autolist = router.autolist();
        for _ in 0..3 {
            autolist.record_failure(
                Some("blocked.example.com"),
                Some("93.184.216.34".parse().unwrap()),
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        let after = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("sub.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(after.outbound, "vpn-main");
        assert_eq!(
            after.rule,
            "autolist=blocked.example.com => route(vpn-main)"
        );

        // FakeIP reverse-resolved domain also hits autolist and preserves resolved_domain
        let fip = pool.allocate_v4("cdn.blocked.example.com");
        let fip_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V4(fip), 443)),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(fip_dec.outbound, "vpn-main");
        assert!(fip_dec.rule.starts_with("autolist="), "{}", fip_dec.rule);
        assert_eq!(
            fip_dec.resolved_domain.as_deref(),
            Some("cdn.blocked.example.com")
        );

        // Static HijackDns & Reject rules STILL take precedence over Autolist!
        let quic_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: Some("quic".to_string()),
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(quic_dec.action, RouteAction::Reject);

        let dns_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 53),
            protocol: Some("dns".to_string()),
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(dns_dec.action, RouteAction::HijackDns);

        // Explicit static `"type": "block"` outbound rule STILL takes precedence over Autolist!
        let block_sub = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("tracker.ads.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(block_sub.outbound, "block");
        assert_eq!(
            block_sub.rule,
            "domain_suffix=.ads.blocked.example.com => route(block)"
        );

        // Manual add of a `.ru` domain overrides static direct rule immediately
        autolist.add_domain("special.ru", Some(600), None).unwrap();
        let ru_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("special.ru".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
            client: None,
            auth_user: None,
        });
        assert_eq!(ru_dec.outbound, "vpn-main");
        assert!(ru_dec.rule.starts_with("autolist="), "{}", ru_dec.rule);

        // Legacy `"type": "dns"` outbound (DirectOutbound) must NOT be chosen over real proxy/endpoint
        let dns_cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"},
                    {"type": "dns", "tag": "dns-out"}
                ],
                "endpoints": [
                    {"type": "masque", "tag": "warp-h3", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2"}
                ],
                "route": {"final": "direct"}
            }"#,
        )
        .unwrap();
        let r_dns = Router::from_config(&dns_cfg, None).unwrap();
        assert_eq!(r_dns.autolist().target_outbound(), "warp-h3");
    }

    fn sniff_router(rules: &str) -> Result<Router> {
        let raw = format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"direct","tag":"a"}},{{"type":"direct","tag":"b"}}],
            "route":{{"rules":{rules},"final":"direct"}}}}"#
        );
        Router::from_config(&Config::from_json_str(&raw).unwrap(), None)
    }

    fn tcp_ctx(inbound: &str, protocol: Option<&str>, domain: Option<&str>) -> MatchContext {
        MatchContext {
            inbound: inbound.to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", 443),
            protocol: protocol.map(str::to_string),
            sniffed_domain: domain.map(str::to_string),
            client: None,
            auth_user: None,
        }
    }

    fn udp_ctx(port: u16, protocol: Option<&str>) -> MatchContext {
        MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", port),
            protocol: protocol.map(str::to_string),
            sniffed_domain: None,
            client: None,
            auth_user: None,
        }
    }

    fn secs(n: u64) -> Option<Duration> {
        Some(Duration::from_secs(n))
    }

    #[test]
    fn a_client_rule_matches_only_the_named_clients() {
        let r = sniff_router(
            r#"[{"client":["chromium","OpenSSH_9.6"],"outbound":"a"},
                {"client":"firefox","network":"tcp","outbound":"b"}]"#,
        )
        .unwrap();
        let with = |client: Option<&str>, network| {
            let ctx = MatchContext {
                network,
                client: client.map(str::to_string),
                auth_user: None,
                ..udp_ctx(443, Some("quic"))
            };
            r.route(&ctx).outbound
        };
        assert_eq!(with(None, Network::Udp), "direct");
        assert_eq!(with(Some("chromium"), Network::Udp), "a");
        assert_eq!(with(Some("OpenSSH_9.6"), Network::Tcp), "a");
        assert_eq!(with(Some("Chromium"), Network::Udp), "direct");
        assert_eq!(with(Some("firefox"), Network::Udp), "direct");
        assert_eq!(with(Some("firefox"), Network::Tcp), "b");
    }

    #[test]
    fn udp_flows_get_the_reference_protocol_timeouts() {
        let r = sniff_router("[]").unwrap();
        for (port, proto, want) in [
            (5000, Some("dns"), secs(10)),
            (5000, Some("ntp"), secs(10)),
            (5000, Some("stun"), secs(10)),
            (5000, Some("quic"), secs(30)),
            (5000, Some("dtls"), secs(30)),
            (5000, Some("bittorrent"), None),
            (53, None, secs(10)),
            (123, None, secs(10)),
            (3478, None, secs(10)),
            (443, None, secs(30)),
            (443, Some("dns"), secs(10)),
            (8080, None, None),
        ] {
            assert_eq!(
                r.route(&udp_ctx(port, proto)).udp_timeout,
                want,
                "{port} {proto:?}"
            );
        }
        let tcp = MatchContext {
            network: Network::Tcp,
            ..udp_ctx(53, None)
        };
        assert_eq!(r.route(&tcp).udp_timeout, None);
    }

    #[test]
    fn route_options_udp_timeout_overrides_and_the_last_match_wins() {
        let r = sniff_router(
            r#"[{"action":"route-options","network":"udp","udp_timeout":"10m"},
                {"action":"route-options","port":[9999],"udp_timeout":"1m"},
                {"action":"route-options","network":"tcp","udp_timeout":"7s"}]"#,
        )
        .unwrap();
        assert_eq!(r.route(&udp_ctx(53, Some("dns"))).udp_timeout, secs(600));
        assert_eq!(r.route(&udp_ctx(9999, None)).udp_timeout, secs(60));
    }

    #[test]
    fn a_route_rule_may_carry_its_own_udp_timeout() {
        let r = sniff_router(
            r#"[{"action":"route-options","udp_timeout":"10m"},
                {"port":[5000],"outbound":"a","udp_timeout":"2m"},
                {"port":[5001],"outbound":"a"}]"#,
        )
        .unwrap();
        assert_eq!(r.route(&udp_ctx(5000, None)).udp_timeout, secs(120));
        assert_eq!(r.route(&udp_ctx(5001, None)).udp_timeout, secs(600));
    }

    #[test]
    fn route_options_before_a_sniff_pause_survive_the_resume() {
        let r = sniff_router(
            r#"[{"action":"route-options","network":"udp","udp_timeout":"10m"},
                {"action":"sniff"},{"protocol":"dns","outbound":"a"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = r.route_from(&udp_ctx(5000, None), Resume::default()) else {
            panic!("expected sniff");
        };
        let d = done(r.route_from(&udp_ctx(5000, Some("dns")), req.resume));
        assert_eq!((d.outbound.as_str(), d.udp_timeout), ("a", secs(600)));
    }

    #[test]
    fn a_bad_udp_timeout_is_refused() {
        assert!(sniff_router(r#"[{"action":"route-options","udp_timeout":"soon"}]"#).is_err());
    }

    fn done(step: RouteStep) -> RouteDecision {
        match step {
            RouteStep::Done(d) => d,
            other => panic!("expected a decision, got {other:?}"),
        }
    }

    #[test]
    fn a_sniff_rule_pauses_routing_and_resumes_after_it() {
        let router = sniff_router(
            r#"[{"inbound":["x"],"outbound":"a"},
                {"action":"sniff"},
                {"protocol":"tls","domain_suffix":["example.com"],"outbound":"b"}]"#,
        )
        .unwrap();
        assert_eq!(
            done(router.route_from(&tcp_ctx("x", None, None), Resume::default())).outbound,
            "a"
        );
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.resume.index, 2);
        assert!(req.sniffers.is_empty());
        assert_eq!(req.timeout, None);
        let sniffed = tcp_ctx("y", Some("tls"), Some("www.example.com"));
        assert_eq!(
            done(router.route_from(&sniffed, req.resume.clone())).outbound,
            "b"
        );
        let nothing = tcp_ctx("y", None, None);
        assert_eq!(
            done(router.route_from(&nothing, req.resume)).outbound,
            "direct"
        );
    }

    #[test]
    fn rules_before_the_sniff_rule_do_not_see_the_sniffed_protocol() {
        let router = sniff_router(
            r#"[{"protocol":"tls","outbound":"a"},{"action":"sniff"},{"protocol":"tls","outbound":"b"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        let sniffed = tcp_ctx("y", Some("tls"), Some("www.example.com"));
        assert_eq!(done(router.route_from(&sniffed, req.resume)).outbound, "b");
    }

    #[test]
    fn a_flow_with_a_protocol_already_known_skips_further_sniffing() {
        let router = sniff_router(
            r#"[{"action":"sniff"},{"action":"sniff"},{"protocol":"http","outbound":"a"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.resume.index, 1);
        let sniffed = tcp_ctx("y", Some("http"), Some("example.com"));
        assert_eq!(done(router.route_from(&sniffed, req.resume)).outbound, "a");
    }

    #[test]
    fn the_sniffer_list_and_timeout_are_carried_to_the_caller() {
        let router = sniff_router(
            r#"[{"action":"sniff","network":"tcp","sniffer":["tls","bittorrent"],"timeout":"1s"}]"#,
        )
        .unwrap();
        let RouteStep::Sniff(req) = router.route_from(&tcp_ctx("y", None, None), Resume::default())
        else {
            panic!("expected sniff");
        };
        assert_eq!(req.sniffers, vec![Sniffer::Tls, Sniffer::BitTorrent]);
        assert_eq!(req.timeout, Some(Duration::from_secs(1)));
        let mut udp = tcp_ctx("y", None, None);
        udp.network = Network::Udp;
        assert_eq!(
            done(router.route_from(&udp, Resume::default())).outbound,
            "direct"
        );
    }

    #[test]
    fn an_unknown_sniffer_name_is_refused() {
        let err = sniff_router(r#"[{"action":"sniff","sniffer":["tls","bogus"]}]"#)
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("unknown sniffer: bogus"),
            "{err:#}"
        );
    }

    fn resolve_router(rules: &str) -> Result<Router> {
        let raw = format!(
            r#"{{"dns":{{"servers":[{{"type":"local","tag":"d"}}]}},
            "outbounds":[{{"type":"direct","tag":"direct"}},{{"type":"direct","tag":"a"}},{{"type":"direct","tag":"b"}}],
            "route":{{"rules":{rules},"final":"direct"}}}}"#
        );
        Router::from_config(&Config::from_json_str(&raw).unwrap(), None)
    }

    #[test]
    fn a_resolve_rule_must_name_a_known_dns_server() {
        let rules = |tag: &str| {
            format!(r#"[{{"action":"sniff"}},{{"action":"resolve","server":"{tag}"}}]"#)
        };
        let err = |r: Result<Router>| r.err().map(|e| format!("{e:#}"));
        let missing = |tag| {
            Some(format!(
                "initialize router: rule[1]: DNS server not found: {tag}"
            ))
        };
        assert_eq!(err(resolve_router(&rules("d"))), None);
        assert_eq!(err(resolve_router(&rules("local"))), missing("local"));
        assert_eq!(err(sniff_router(&rules("local"))), None);
        assert_eq!(err(sniff_router(&rules("d"))), missing("d"));
    }

    fn domain_ctx(host: &str) -> MatchContext {
        MatchContext {
            target: TargetAddr::Domain(host.into(), 443),
            ..tcp_ctx("y", None, None)
        }
    }

    #[test]
    fn a_resolve_rule_pauses_routing_and_address_rules_see_the_answer() {
        let r = resolve_router(
            r#"[{"action":"route-options","udp_timeout":"7s"},
                {"domain":["r.test"],"action":"resolve","server":"d","strategy":"ipv6_only",
                 "timeout":"3s","disable_cache":true,"client_subnet":"192.0.2.0/24"},
                {"ip_version":4,"outbound":"b"},
                {"ip_cidr":["10.0.0.0/8"],"outbound":"a"},
                {"ip_is_private":true,"action":"reject"}]"#,
        )
        .unwrap();
        let RouteStep::Resolve(req) = r.route_from(&domain_ctx("R.test."), Resume::default())
        else {
            panic!("expected a lookup")
        };
        assert_eq!(req.host, "r.test");
        assert_eq!(
            req.options,
            LookupOptions {
                server: Some("d".into()),
                strategy: Some("ipv6_only".into()),
                timeout: secs(3),
                disable_cache: true,
                client_subnet: Some(parse_edns_client_subnet("192.0.2.0/24").unwrap()),
            }
        );
        assert_eq!(req.resume.udp_timeout, secs(7));
        let with = |ips: &[&str]| {
            let start = Resume {
                addresses: ips.iter().map(|i| i.parse().unwrap()).collect(),
                ..req.resume.clone()
            };
            done(r.route_from(&domain_ctx("r.test"), start))
        };
        let dec = with(&["198.51.100.1", "10.0.0.7"]);
        assert_eq!(dec.outbound, "a");
        assert_eq!(dec.addresses.len(), 2);
        assert_eq!(dec.domain.as_deref(), Some("r.test"));
        assert_eq!(with(&["192.168.1.1"]).action, RouteAction::Reject);
        let last = with(&["198.51.100.1"]);
        assert_eq!(
            (last.outbound.as_str(), last.addresses.len()),
            ("direct", 1)
        );
        for ctx in [domain_ctx("other.test"), tcp_ctx("y", None, Some("r.test"))] {
            assert!(
                done(r.route_from(&ctx, Resume::default()))
                    .addresses
                    .is_empty()
            );
        }
    }

    #[test]
    fn a_sniff_after_a_resolve_keeps_the_addresses() {
        let r = sniff_router(
            r#"[{"action":"resolve"},{"action":"sniff"},{"ip_cidr":["10.0.0.0/8"],"outbound":"a"}]"#,
        )
        .unwrap();
        let RouteStep::Resolve(req) = r.route_from(&domain_ctx("r.test"), Resume::default()) else {
            panic!("expected a lookup")
        };
        let start = Resume {
            addresses: vec!["10.0.0.7".parse().unwrap()],
            ..req.resume
        };
        let RouteStep::Sniff(req) = r.route_from(&domain_ctx("r.test"), start) else {
            panic!("expected a sniff")
        };
        assert_eq!(
            done(r.route_from(&domain_ctx("r.test"), req.resume)).outbound,
            "a"
        );
    }

    #[test]
    fn resolve_options_are_printed_and_checked_like_the_reference() {
        let r = resolve_router(
            r#"[{"action":"resolve","strategy":"as_is"},
                {"action":"resolve","client_subnet":"1.2.3.4","timeout":"90s","rewrite_ttl":60,
                 "disable_optimistic_cache":true,"disable_cache":true,"strategy":"prefer_ipv6","server":"d"}]"#,
        )
        .unwrap();
        let texts: Vec<_> = r.rules_info().into_iter().map(|i| i.proxy).collect();
        assert_eq!(
            texts,
            [
                "resolve",
                "resolve(d,prefer_ipv6,disable_cache,disable_optimistic_cache,rewrite_ttl=60,timeout=1m30s,client_subnet=1.2.3.4/32)",
            ]
        );
        let err = sniff_router(r#"[{"action":"resolve","strategy":"ipv5_only"}]"#).err();
        let err = format!("{:#}", err.unwrap());
        assert!(err.contains("unknown domain strategy: ipv5_only"), "{err}");
    }

    #[test]
    fn plain_route_steps_over_sniff_rules() {
        let router =
            sniff_router(r#"[{"action":"sniff"},{"inbound":["y"],"outbound":"a"}]"#).unwrap();
        assert_eq!(router.route(&tcp_ctx("y", None, None)).outbound, "a");
    }
}
