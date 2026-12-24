use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

#[rustfmt::skip]
mod table;

enum Konst {
    Str(&'static str),
    Int(i64),
}

struct Node {
    types: &'static [&'static str],
    fixed: &'static [(&'static str, &'static Node)],
    all_of: &'static [&'static Node],
    alts: &'static [&'static Node],
    items: Option<&'static Node>,
    extra: Option<&'static Node>,
    closed: bool,
    konst: Option<Konst>,
    type_enum: &'static [&'static str],
    disc: bool,
    open: bool,
    trunc: bool,
}

type Props = Vec<(&'static str, &'static Node)>;

enum Doc {
    Obj(Vec<(String, Doc)>),
    Arr(Vec<Doc>),
    Scalar(Value),
}

impl<'de> Deserialize<'de> for Doc {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(DocVisitor)
    }
}

struct DocVisitor;

impl<'de> Visitor<'de> for DocVisitor {
    type Value = Doc;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("json")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Doc, E> {
        Ok(Doc::Scalar(v.into()))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Doc, E> {
        Ok(Doc::Scalar(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Doc, E> {
        Ok(Doc::Scalar(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Doc, E> {
        Ok(Doc::Scalar(v.into()))
    }

    fn visit_str<E>(self, v: &str) -> Result<Doc, E> {
        Ok(Doc::Scalar(v.into()))
    }

    fn visit_unit<E>(self) -> Result<Doc, E> {
        Ok(Doc::Scalar(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Doc, A::Error> {
        let mut out = Vec::new();
        while let Some(x) = a.next_element()? {
            out.push(x);
        }
        Ok(Doc::Arr(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Doc, A::Error> {
        let mut out = Vec::new();
        while let Some(kv) = a.next_entry()? {
            out.push(kv);
        }
        Ok(Doc::Obj(out))
    }
}

impl Doc {
    fn get(&self, key: &str) -> Option<&Doc> {
        match self {
            Doc::Obj(kv) => kv.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Doc::Obj(_) => "object",
            Doc::Arr(_) => "array",
            Doc::Scalar(Value::Bool(_)) => "boolean",
            Doc::Scalar(Value::Number(_)) => "number",
            Doc::Scalar(Value::Null) => "null",
            Doc::Scalar(_) => "string",
        }
    }

    fn equals(&self, c: &Konst) -> bool {
        match (self, c) {
            (Doc::Scalar(Value::String(a)), Konst::Str(b)) => a == b,
            (Doc::Scalar(Value::Null), Konst::Str(b)) => b.is_empty(),
            (Doc::Scalar(Value::Number(a)), Konst::Int(b)) => a.as_f64() == Some(*b as f64),
            _ => false,
        }
    }
}

impl Node {
    fn get(&self, key: &str) -> Option<&'static Node> {
        self.fixed
            .binary_search_by(|(k, _)| (*k).cmp(key))
            .ok()
            .map(|i| self.fixed[i].1)
    }

    fn accepts(&self, v: &Doc) -> bool {
        let kind = v.kind();
        if !self.types.is_empty() {
            return self
                .types
                .iter()
                .any(|t| *t == kind || (kind == "number" && *t == "integer"));
        }
        if !self.alts.is_empty() {
            return self.alts.iter().any(|b| b.accepts(v));
        }
        self.all_of.is_empty() || kind == "object"
    }

    fn type_may_match(&self, v: &Doc) -> bool {
        match (
            self.get("type").and_then(|t| t.konst.as_ref()),
            v.get("type"),
        ) {
            (Some(c), Some(t)) => t.equals(c),
            (Some(c), None) => matches!(c, Konst::Str("")),
            _ => true,
        }
    }

    fn disc_match(&self, v: &Doc) -> bool {
        let empty = Doc::Scalar(Value::String(String::new()));
        self.fixed.iter().all(|(k, x)| {
            let Some(val) = v.get(k).or((*k == "type").then_some(&empty)) else {
                return true;
            };
            if let Some(c) = &x.konst
                && !val.equals(c)
            {
                return false;
            }
            *k != "type"
                || x.type_enum.is_empty()
                || x.type_enum.iter().any(|e| val.equals(&Konst::Str(e)))
        })
    }
}

fn flat(alts: &[&'static Node], out: &mut Vec<&'static Node>) {
    for b in alts {
        if b.types.is_empty() && !b.alts.is_empty() {
            flat(b.alts, out);
        } else {
            out.push(b);
        }
    }
}

fn pick(n: &Node, v: &Doc) -> Vec<&'static Node> {
    let mut all = Vec::new();
    flat(n.alts, &mut all);
    all.retain(|b| b.accepts(v));
    if !matches!(v, Doc::Obj(_)) {
        return all;
    }
    let disc: Vec<_> = all
        .iter()
        .copied()
        .filter(|b| b.type_may_match(v) && b.disc && b.disc_match(v))
        .collect();
    if !disc.is_empty() {
        return disc;
    }
    all.retain(|b| !b.disc);
    all
}

fn picked_props(n: &Node, v: &Doc, out: &mut Props) {
    for a in n.all_of {
        picked_props(a, v, out);
    }
    if n.types.is_empty() {
        for b in pick(n, v) {
            out.extend_from_slice(b.fixed);
            picked_props(b, v, out);
        }
    }
}

fn check(n: &Node, v: &Doc, path: &str, fold: bool) -> Option<(String, String)> {
    if n.open {
        return None;
    }
    if n.trunc {
        return check_node(n, v, path, true, &["type", "tag"]).map(|(_, k)| (path.to_string(), k));
    }
    check_node(n, v, path, fold, &[])
}

fn check_node(
    n: &Node,
    v: &Doc,
    path: &str,
    fold: bool,
    exact: &[&str],
) -> Option<(String, String)> {
    if !n.alts.is_empty() {
        let mut first = None;
        let picked = pick(n, v);
        if picked.is_empty() {
            return unknown_type(v, path).map(|e| (path.to_string(), e));
        }
        for b in picked {
            match check(b, v, path, fold) {
                None => return None,
                Some(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        return first;
    }
    let kv = match v {
        Doc::Arr(items) => {
            let item = n.items?;
            return items
                .iter()
                .enumerate()
                .find_map(|(i, x)| check(item, x, &format!("{path}[{i}]"), fold));
        }
        Doc::Obj(kv) => kv,
        Doc::Scalar(_) => return None,
    };
    let mut picked: Option<Props> = None;
    for (k, x) in kv {
        let p = if path.is_empty() {
            k.clone()
        } else {
            format!("{path}.{k}")
        };
        let known = n.get(k).or_else(|| {
            let props = picked.get_or_insert_with(|| {
                let mut out = Props::new();
                picked_props(n, v, &mut out);
                out
            });
            let folded = |p: &[(&'static str, &'static Node)]| {
                p.iter()
                    .find(|(pk, _)| !exact.contains(pk) && pk.eq_ignore_ascii_case(k))
                    .map(|(_, s)| *s)
            };
            props
                .iter()
                .find(|(pk, _)| pk == k)
                .map(|(_, s)| *s)
                .or_else(|| fold.then(|| folded(n.fixed).or_else(|| folded(props)))?)
        });
        let err = match (known, n.extra) {
            (Some(s), _) => check(s, x, &p, fold),
            (None, _) if n.closed && p == "dns.fakeip" => {
                Some((path.to_string(), LEGACY_DNS_FAKEIP.to_string()))
            }
            (None, _) if n.closed => Some((p, format!("json: unknown field \"{k}\""))),
            (None, Some(s)) => check(s, x, &p, fold),
            (None, None) => None,
        };
        if err.is_some() {
            return err;
        }
    }
    None
}

const LEGACY_DNS_FAKEIP: &str = "legacy DNS fakeip options are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats";
const LEGACY_DNS_SERVER: &str = "legacy DNS server formats are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats";
const REMOVED_DNS_OUTBOUND: &str = "dns outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use rule actions instead";

fn unknown_type(v: &Doc, path: &str) -> Option<String> {
    let Doc::Obj(_) = v else {
        return None;
    };
    let name = match v.get("type") {
        None | Some(Doc::Scalar(Value::Null)) => "",
        Some(Doc::Scalar(Value::String(t))) => t,
        Some(_) => return None,
    };
    let list = path
        .rsplit('.')
        .next()
        .and_then(|last| last.split('[').next())?;
    let what = match (list, name) {
        ("outbounds", "dns") => return Some(REMOVED_DNS_OUTBOUND.to_string()),
        ("outbounds" | "endpoints", "wireguard" | "awg" | "masque") => return None,
        ("servers", "" | "legacy") => return Some(LEGACY_DNS_SERVER.to_string()),
        ("outbounds", _) => "outbound",
        ("inbounds" | "services", _) => "inbound",
        ("endpoints", _) => "endpoint",
        ("servers" | "transport", _) => "transport",
        ("rule_set", _) => "rule-set",
        ("rules", _) => "rule",
        ("obfs", _) => "obfs",
        ("certificate_providers", _) => "certificate provider",
        ("network_namespaces", _) => "network namespace",
        _ => return None,
    };
    Some(format!("unknown {what} type: {name}"))
}

const UNION_ARRAYS: &[&str] = &[
    "outbounds",
    "inbounds",
    "endpoints",
    "services",
    "certificate_providers",
    "http_clients",
    "network_namespaces",
];

pub fn value_empty(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.values().all(value_empty),
        Value::Array(a) => a.iter().all(value_empty),
        _ => false,
    }
}

fn strip_value(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|_, x| !value_empty(x));
            m.values_mut().for_each(strip_value);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_value),
        _ => {}
    }
}

fn strip_elements(v: Option<&mut Value>) {
    if let Some(Value::Array(a)) = v {
        a.iter_mut().for_each(strip_value);
    }
}

pub fn prune_empty(root: &mut Value) {
    let Some(obj) = root.as_object_mut() else {
        return;
    };
    for k in UNION_ARRAYS {
        strip_elements(obj.get_mut(*k));
    }
    if let Some(route) = obj.get_mut("route").and_then(Value::as_object_mut) {
        strip_elements(route.get_mut("rules"));
        strip_elements(route.get_mut("rule_set"));
    }
    if let Some(dns) = obj.get_mut("dns") {
        strip_value(dns);
    }
}

impl Doc {
    fn empty(&self) -> bool {
        match self {
            Doc::Obj(kv) => kv.iter().all(|(_, v)| v.empty()),
            Doc::Arr(a) => a.iter().all(Doc::empty),
            Doc::Scalar(_) => false,
        }
    }

    fn strip(&mut self) {
        match self {
            Doc::Obj(kv) => {
                kv.retain(|(_, v)| !v.empty());
                kv.iter_mut().for_each(|(_, v)| v.strip());
            }
            Doc::Arr(a) => a.iter_mut().for_each(Doc::strip),
            Doc::Scalar(_) => {}
        }
    }

    fn drop_from_elements(&mut self, key: &str, unwanted: impl Fn(&Doc) -> bool) {
        let Doc::Arr(items) = self else { return };
        for item in items {
            if let Doc::Obj(kv) = item {
                kv.retain(|(k, v)| k != key || !unwanted(v));
            }
        }
    }

    fn is_blank(&self) -> bool {
        match self {
            Doc::Scalar(Value::String(s)) => s.is_empty(),
            Doc::Scalar(v) => v.is_null(),
            _ => false,
        }
    }

    fn strip_elements(&mut self) {
        if let Doc::Arr(a) = self {
            a.iter_mut().for_each(Doc::strip);
        }
    }

    fn prune(&mut self) {
        let Doc::Obj(kv) = self else { return };
        for (k, v) in kv.iter_mut() {
            match k.as_str() {
                "dns" => {
                    v.strip();
                    if let Doc::Obj(dns) = v {
                        dns.iter_mut()
                            .filter(|(dk, _)| dk == "rules")
                            .for_each(|(_, dv)| dv.drop_from_elements("action", Doc::is_blank));
                    }
                }
                "route" => {
                    if let Doc::Obj(route) = v {
                        for (rk, rv) in route.iter_mut() {
                            if rk == "rules" || rk == "rule_set" {
                                rv.strip_elements();
                            }
                            match rk.as_str() {
                                "rules" => rv.drop_from_elements("action", Doc::is_blank),
                                "rule_set" => rv.drop_from_elements("format", |_| true),
                                _ => {}
                            }
                        }
                    }
                }
                k if UNION_ARRAYS.contains(&k) => v.strip_elements(),
                _ => {}
            }
        }
    }
}

const UNMODELLED_EVERYWHERE: &[&str] = &[
    "clash_mode",
    "default_interface_address",
    "dns_search_domain",
    "dns_server_address",
    "geoip",
    "geosite",
    "interface_address",
    "network_interface_address",
    "network_is_constrained",
    "network_is_expensive",
    "network_type",
    "package_name",
    "package_name_regex",
    "preferred_by",
    "process_name",
    "process_path",
    "process_path_regex",
    "rule_set_ipcidr_match_source",
    "source_geoip",
    "source_hostname",
    "source_ip_is_private",
    "source_port",
    "source_port_range",
    "user",
    "user_id",
    "wifi_bssid",
    "wifi_ssid",
];

const UNMODELLED_DNS: &[&str] = &[
    "auth_user",
    "inbound",
    "ip_accept_any",
    "ip_is_private",
    "ip_version",
    "network",
    "port",
    "port_range",
    "protocol",
    "query_client_subnet",
    "query_dnssec",
    "rule_set_ip_cidr_accept_empty",
    "source_mac_address",
];

fn mark_in(rules: Option<&mut Value>, path: &str, extra: &[&str], out: &mut Vec<String>) {
    let Some(Value::Array(rules)) = rules else {
        return;
    };
    for (i, rule) in rules.iter_mut().enumerate() {
        let Value::Object(rule) = rule else {
            continue;
        };
        let hit = rule
            .keys()
            .find(|k| UNMODELLED_EVERYWHERE.contains(&k.as_str()) || extra.contains(&k.as_str()));
        if let Some(k) = hit {
            out.push(format!("{path}[{i}].{k}"));
            let k = Value::String(k.clone());
            rule.insert(UNMODELLED_MARK.to_string(), k);
        }
        mark_in(
            rule.get_mut("rules"),
            &format!("{path}[{i}].rules"),
            extra,
            out,
        );
    }
}

pub const UNMODELLED_MARK: &str = "__unmodelled";

pub fn mark_unmodelled_rules(root: &mut Value) -> Vec<String> {
    let mut out = Vec::new();
    mark_in(
        root.pointer_mut("/route/rules"),
        "route.rules",
        &[],
        &mut out,
    );
    mark_in(
        root.pointer_mut("/dns/rules"),
        "dns.rules",
        UNMODELLED_DNS,
        &mut out,
    );
    out
}

fn unknown_action(raw: &serde_json::Value) -> Option<String> {
    const DNS: &[&str] = &[
        "",
        "route",
        "evaluate",
        "respond",
        "route-options",
        "reject",
        "predefined",
    ];
    const ROUTE: &[&str] = &[
        "",
        "route",
        "route-options",
        "bypass",
        "reject",
        "hijack-dns",
        "sniff",
        "resolve",
    ];
    for (section, allowed, what) in [
        ("dns", DNS, "DNS rule action"),
        ("route", ROUTE, "rule action"),
    ] {
        let Some(rules) = raw
            .pointer(&format!("/{section}/rules"))
            .and_then(|r| r.as_array())
        else {
            continue;
        };
        for (i, rule) in rules.iter().enumerate() {
            if let Some(action) = rule.get("action").and_then(|a| a.as_str())
                && !allowed.contains(&action)
            {
                return Some(format!("{section}.rules[{i}]: unknown {what}: {action}"));
            }
        }
    }
    None
}

const ROUTE_ACTION_KEYS: &[&str] = &[
    "action",
    "fallback_delay",
    "network_strategy",
    "outbound",
    "override_address",
    "override_port",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
    "tls_spoof",
    "tls_spoof_method",
    "udp_connect",
    "udp_disable_domain_unmapping",
    "udp_timeout",
];

const DNS_ACTION_KEYS: &[&str] = &[
    "action",
    "client_subnet",
    "disable_cache",
    "disable_optimistic_cache",
    "race",
    "remove_client_subnet",
    "rewrite_ttl",
    "server",
    "speculative",
    "strategy",
    "tag",
    "timeout",
];

fn nested_action(rules: Option<&Value>, path: &str, keys: &[&str], deep: bool) -> Option<String> {
    let rules = rules?.as_array()?;
    rules.iter().enumerate().find_map(|(i, rule)| {
        let path = format!("{path}[{i}]");
        if deep && rule.as_object()?.keys().any(|k| keys.contains(&k.as_str())) {
            return Some(path);
        }
        let logical = rule.get("type").and_then(Value::as_str) == Some("logical");
        let rules = rule.get("rules").filter(|_| logical);
        nested_action(rules, &format!("{path}.rules"), keys, true)
    })
}

pub fn unknown_key(raw: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    if let Some(e) = unknown_action(&value) {
        return Some(e);
    }
    for (section, keys, what) in [
        ("dns", DNS_ACTION_KEYS, "DNS rule action"),
        ("route", ROUTE_ACTION_KEYS, "rule action"),
    ] {
        let rules = value.pointer(&format!("/{section}/rules"));
        if let Some(path) = nested_action(rules, &format!("{section}.rules"), keys, false) {
            return Some(format!("{path}: {what} is not supported in nested rules"));
        }
    }
    let mut doc: Doc = serde_json::from_str(raw).ok()?;
    doc.prune();
    check(&table::N0, &doc, "", false).map(|(p, e)| format!("{p}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::{mark_unmodelled_rules, unknown_key};

    #[test]
    fn rule_matchers_this_build_lacks_mark_the_rule() {
        let mark = |raw: &str| {
            let mut v: serde_json::Value = serde_json::from_str(raw).unwrap();
            let hits = mark_unmodelled_rules(&mut v);
            (hits, v)
        };
        let (hits, v) = mark(
            r#"{"route":{"rules":[{"domain":["a"],"outbound":"d"},{"source_port":[53],"outbound":"block"},
            {"type":"logical","mode":"and","rules":[{"domain":["a"]},{"process_name":["x"]}],"outbound":"d"}]},
            "dns":{"rules":[{"port":[53],"server":"s"},{"type":"logical","mode":"or","rules":[{"domain":["a"]},{"inbound":["i"]}],"server":"s"}]}}"#,
        );
        assert_eq!(
            hits,
            [
                "route.rules[1].source_port",
                "route.rules[2].rules[1].process_name",
                "dns.rules[0].port",
                "dns.rules[1].rules[1].inbound"
            ]
        );
        assert_eq!(v.pointer("/route/rules/0/__unmodelled"), None);
        assert_eq!(
            v.pointer("/route/rules/1/__unmodelled"),
            Some(&"source_port".into())
        );
        assert_eq!(v.pointer("/route/rules/2/__unmodelled"), None);
        assert_eq!(
            v.pointer("/route/rules/2/rules/1/__unmodelled"),
            Some(&"process_name".into())
        );
        assert_eq!(v.pointer("/dns/rules/0/__unmodelled"), Some(&"port".into()));
        assert_eq!(v.pointer("/dns/rules/1/__unmodelled"), None);
        for ok in [
            r#"{"route":{"rules":[{"type":"logical","mode":"or","rules":[{"port":[53]}],"outbound":"d"}]}}"#,
            r#"{"dns":{"rules":[{"type":"default","domain":["a"],"server":"s"},{"match_response":true,"response_answer":["a. IN A 1.1.1.1"],"action":"respond"}]}}"#,
            r#"{"route":{"rule_set":[{"type":"inline","tag":"t","rules":[{"process_name":["x"]}]}]}}"#,
            r#"{"route":{"rules":[{"inbound":"i","auth_user":["u"],"outbound":"d"}]}}"#,
        ] {
            assert!(mark(ok).0.is_empty(), "{ok}");
        }
        assert_eq!(
            mark(r#"{"dns":{"rules":[{"auth_user":["u"],"server":"s"}]}}"#).0,
            ["dns.rules[0].auth_user"]
        );
    }

    fn rejects(raw: &str, want: &str) {
        assert_eq!(unknown_key(raw).as_deref(), Some(want), "{raw}");
    }

    fn accepts(raw: &str) {
        assert_eq!(unknown_key(raw), None, "{raw}");
    }

    #[test]
    fn unknown_and_removed_types_are_named_like_sing_box() {
        let server = "legacy DNS server formats are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats";
        let vless = |transport: &str| {
            format!(r#"{{"outbounds":[{{"type":"vless","transport":{transport}}}]}}"#)
        };
        for (raw, want) in [
            (
                r#"{"outbounds":[{"type":"direct"},{"type":"zz"}]}"#,
                "outbounds[1]: unknown outbound type: zz",
            ),
            (
                r#"{"outbounds":[{"tag":"a"}]}"#,
                "outbounds[0]: unknown outbound type: ",
            ),
            (
                r#"{"outbounds":[{"type":"dns","tag":"a"}]}"#,
                "outbounds[0]: dns outbound is deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, use rule actions instead",
            ),
            (
                r#"{"inbounds":[{"type":"zz"}]}"#,
                "inbounds[0]: unknown inbound type: zz",
            ),
            (
                r#"{"services":[{"type":"zz"}]}"#,
                "services[0]: unknown inbound type: zz",
            ),
            (
                r#"{"endpoints":[{"type":null,"tag":"a"}]}"#,
                "endpoints[0]: unknown endpoint type: ",
            ),
            (
                r#"{"dns":{"servers":[{"type":"rcode","tag":"a"}]}}"#,
                "dns.servers[0]: unknown transport type: rcode",
            ),
            (
                r#"{"dns":{"servers":[{"tag":"a","address":"1.1.1.1"}]}}"#,
                &format!("dns.servers[0]: {server}"),
            ),
            (
                r#"{"dns":{"servers":[{"type":"legacy"}]}}"#,
                &format!("dns.servers[0]: {server}"),
            ),
            (
                r#"{"dns":{"final":"a","fakeip":{"enabled":true}}}"#,
                "dns: legacy DNS fakeip options are deprecated in sing-box 1.12.0 and removed in sing-box 1.14.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-to-new-dns-server-formats",
            ),
            (
                r#"{"certificate_providers":[{"type":"zz"}]}"#,
                "certificate_providers[0]: unknown certificate provider type: zz",
            ),
            (
                r#"{"network_namespaces":[{"type":"zz"}]}"#,
                "network_namespaces[0]: unknown network namespace type: zz",
            ),
            (
                r#"{"outbounds":[{"type":"hysteria2","obfs":{"password":"p"}}]}"#,
                "outbounds[0].obfs: unknown obfs type: ",
            ),
            (
                &vless(r#"{"type":"zz"}"#),
                "outbounds[0].transport: unknown transport type: zz",
            ),
            (
                &vless(r#"{"path":"/"}"#),
                "outbounds[0].transport: unknown transport type: ",
            ),
            (
                r#"{"route":{"rule_set":[{"type":"zz","tag":"a"}]}}"#,
                "route.rule_set[0]: unknown rule-set type: zz",
            ),
            (
                r#"{"dns":{"rules":[{"action":"respond","server":"a"}]}}"#,
                "dns.rules[0].server: json: unknown field \"server\"",
            ),
            (
                r#"{"route":{"rules":[{"type":"zz"}]}}"#,
                "route.rules[0]: unknown rule type: zz",
            ),
        ] {
            rejects(raw, want);
        }
        for ok in [
            r#"{"outbounds":[{"type":"wireguard","private_key":"k"}]}"#,
            r#"{"outbounds":[{"type":5}]}"#,
            r#"{"route":{"rules":[{"port":[53],"outbound":"a"}],"rule_set":[{"tag":"a","rules":[{"port":[1]}]}]}}"#,
            r#"{"route":{"rule_set":[{"type":null,"tag":"a","rules":[]}],"rules":[{"type":null,"outbound":"a"}]}}"#,
            r#"{"route":{"rules":[{"action":"sniff","sniffer":["dns"]}]}}"#,
            r#"{"dns":{"rules":[{"action":null,"server":"a"}]},"route":{"rules":[{"action":null,"outbound":"a"}]}}"#,
            r#"{"route":{"rule_set":[{"type":"inline","tag":"a","format":"zz"},{"tag":"b","format":"source"}]}}"#,
            &vless("{}"),
        ] {
            accepts(ok);
        }
    }

    #[test]
    fn an_action_inside_a_logical_rule_is_refused_like_in_sing_box() {
        for (section, what, bad) in [
            ("dns", "DNS rule action", "server"),
            ("dns", "DNS rule action", "race"),
            ("route", "rule action", "outbound"),
            ("route", "rule action", "action"),
        ] {
            let leaf = format!(r#"{{"domain":["a"],"{bad}":"x"}}"#);
            let logical =
                |rules: &str| format!(r#"{{"type":"logical","mode":"or","rules":[{rules}]}}"#);
            let config = |rule: &str| format!(r#"{{"{section}":{{"rules":[{rule}]}}}}"#);
            rejects(
                &config(&logical(&format!(r#"{{"domain":["a"]}},{leaf}"#))),
                &format!("{section}.rules[0].rules[1]: {what} is not supported in nested rules"),
            );
            rejects(
                &config(&logical(&logical(&leaf))),
                &format!(
                    "{section}.rules[0].rules[0].rules[0]: {what} is not supported in nested rules"
                ),
            );
        }
        rejects(
            r#"{"route":{"rules":[{"domain":["a"],"rules":[{"outbound":"x"}],"outbound":"d"}]}}"#,
            r#"route.rules[0].rules: json: unknown field "rules""#,
        );
    }

    #[test]
    fn unknown_rule_actions_are_named_like_sing_box() {
        rejects(
            r#"{"route":{"rules":[{"action":"route"},{"action":"bogus"}]}}"#,
            "route.rules[1]: unknown rule action: bogus",
        );
        rejects(
            r#"{"route":{"rules":[{"action":"Reject"}]}}"#,
            "route.rules[0]: unknown rule action: Reject",
        );
        rejects(
            r#"{"dns":{"rules":[{"action":"sniff"}]},"route":{"rules":[{"action":"x"}]}}"#,
            "dns.rules[0]: unknown DNS rule action: sniff",
        );
        for ok in [
            "",
            "route",
            "route-options",
            "bypass",
            "reject",
            "hijack-dns",
            "sniff",
            "resolve",
        ] {
            assert_eq!(
                unknown_key(&format!(r#"{{"route":{{"rules":[{{"action":"{ok}"}}]}}}}"#)),
                None,
                "{ok}"
            );
        }
        for ok in [
            "",
            "route",
            "evaluate",
            "respond",
            "route-options",
            "reject",
            "predefined",
        ] {
            assert_eq!(
                unknown_key(&format!(r#"{{"dns":{{"rules":[{{"action":"{ok}"}}]}}}}"#)),
                None,
                "{ok}"
            );
        }
    }

    #[test]
    fn unknown_keys_are_reported_with_their_path() {
        rejects(r#"{"foo":1}"#, r#"foo: json: unknown field "foo""#);
        rejects(
            r#"{"log":{"level":"warn","foo":1}}"#,
            r#"log.foo: json: unknown field "foo""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"vless","tag":"v","server":"a","server_port":1,"uuid":"6c2d4a4e-7b58-4a3c-9a1f-2f6b1f0c9e11","tls":{"enabled":true,"foo":1}}]}"#,
            r#"outbounds[0].tls.foo: json: unknown field "foo""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"inbound":["x"],"outbound":"d","foo":1}]}}"#,
            r#"route.rules[0].foo: json: unknown field "foo""#,
        );
        rejects(
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","foo":1}}}"#,
            r#"experimental.clash_api.foo: json: unknown field "foo""#,
        );
        rejects(
            r#"{"endpoints":[{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"x","peers":[{"address":"a","port":1,"public_key":"y","allowed_ips":["0.0.0.0/0"],"foo":1}]}]}"#,
            r#"endpoints[0].peers[0].foo: json: unknown field "foo""#,
        );
    }

    #[test]
    fn the_first_unknown_key_in_document_order_is_reported() {
        rejects(
            r#"{"outbounds":[{"type":"direct","tag":"d","zz":1}],"log":{"zz":1}}"#,
            r#"outbounds[0].zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"log":{"zz":1,"aa":1}}"#,
            r#"log.zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"log":{"level":"warn"},"log":{"zz":1}}"#,
            r#"log.zz: json: unknown field "zz""#,
        );
    }

    #[test]
    fn variants_are_chosen_by_their_type() {
        rejects(
            r#"{"outbounds":[{"type":"mieru","tag":"m","server":"a","server_port":1,"username":"u","password":"p","transport":"TCP","zz":1}]}"#,
            r#"outbounds[0].zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"inbounds":[{"type":"tun","tag":"t","interface_name":"x0","address":["172.19.0.1/30"],"platform":{"zz_unk":1}}]}"#,
            r#"inbounds[0].platform.zz_unk: json: unknown field "zz_unk""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"action":"sniff","sniffer":["tls"]},{"type":"logical","mode":"or","rules":[{"inbound":["x"]},{"inbound":["y"],"zz":1}],"outbound":"d"}]}}"#,
            r#"route.rules[1].rules[1].zz: json: unknown field "zz""#,
        );
        accepts(
            r#"{"dns":{"servers":[{"type":"udp","tag":"s","server":"1.1.1.1"}],"rules":[{"inbound":["x"],"server":"s"}]}}"#,
        );
    }

    #[test]
    fn keys_match_with_their_exact_case() {
        rejects(
            r#"{"log":{"Level":"warn"}}"#,
            r#"log.Level: json: unknown field "Level""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"direct","Tag":"d"}]}"#,
            r#"outbounds[0].Tag: json: unknown field "Tag""#,
        );
    }

    #[test]
    fn a_masque_endpoint_is_accepted() {
        accepts(
            r#"{"endpoints":[{"type":"masque","tag":"warp-h3","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#,
        );
    }

    #[test]
    fn quic_only_fields_are_rejected_elsewhere() {
        rejects(
            r#"{"outbounds":[{"type":"http","tag":"h","server":"a","server_port":1,"initial_packet_size":1}]}"#,
            r#"outbounds[0].initial_packet_size: json: unknown field "initial_packet_size""#,
        );
    }

    #[test]
    fn deprecated_fields_missing_from_the_schema_are_known() {
        accepts(
            r#"{"inbounds":[{"type":"tun","tag":"t","interface_name":"x0","address":["172.19.0.1/30"],"stack":"system"}]}"#,
        );
    }

    #[test]
    fn salamander_obfs_takes_any_key_but_gecko_does_not() {
        accepts(
            r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"a","server_port":1,"password":"p","tls":{"enabled":true},"obfs":{"type":"salamander","password":"x","zz_unk":1}}]}"#,
        );
        rejects(
            r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"a","server_port":1,"password":"p","tls":{"enabled":true},"obfs":{"type":"gecko","password":"x","zz_unk":1}}]}"#,
            r#"outbounds[0].obfs.zz_unk: json: unknown field "zz_unk""#,
        );
    }

    #[test]
    fn desync_keys_match_case_insensitively_except_type_and_tag() {
        accepts(r#"{"outbounds":[{"type":"desync","tag":"d","MODE":"split","Split_Pos":"1"}]}"#);
        accepts(r#"{"outbounds":[{"type":"desync2","tag":"x","Socket":{"WSIZE":1}}]}"#);
        rejects(
            r#"{"outbounds":[{"type":"desync","Tag":"d"}]}"#,
            r#"outbounds[0]: json: unknown field "Tag""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"desync","tag":"d","adaptive":{"ZZ":1}}]}"#,
            r#"outbounds[0]: json: unknown field "ZZ""#,
        );
    }

    #[test]
    fn empty_values_are_dropped_inside_union_entries_only() {
        accepts(r#"{"outbounds":[{"type":"direct","tag":"d","zz":{}}]}"#);
        accepts(r#"{"outbounds":[{"type":"direct","tag":"d","zz":[{},[]]}]}"#);
        accepts(r#"{"inbounds":[{"type":"socks","tag":"s","listen_port":1080,"zz":{"a":{}}}]}"#);
        accepts(r#"{"dns":{"zz":{}}}"#);
        accepts(
            r#"{"route":{"rules":[{"type":"logical","mode":"or","rules":[{"inbound":["x"],"zz":{}}],"outbound":"d"}]}}"#,
        );
        rejects(
            r#"{"outbounds":[{"type":"direct","tag":"d","zz":null}]}"#,
            r#"outbounds[0].zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"outbounds":[{"type":"direct","tag":"d","zz":{"a":null}}]}"#,
            r#"outbounds[0].zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"log":{"zz":{}}}"#,
            r#"log.zz: json: unknown field "zz""#,
        );
        rejects(
            r#"{"route":{"zz":{}}}"#,
            r#"route.zz: json: unknown field "zz""#,
        );
        rejects(r#"{"zz":{}}"#, r#"zz: json: unknown field "zz""#);
    }

    #[test]
    fn prune_drops_deep_empty_entries_at_union_sites() {
        let mut v: serde_json::Value = serde_json::from_str(
            r#"{"log":{"a":{}},"outbounds":[{"type":"vless","transport":{"headers":{}},"tls":{"alpn":[]},"finalmask":{"tcp":[{}],"udp":null},"x":[{},{"k":1}]}],"route":{"b":{},"rules":[{"c":[]}]}}"#,
        )
        .unwrap();
        super::prune_empty(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"log":{"a":{}},"outbounds":[{"type":"vless","finalmask":{"udp":null},"x":[{},{"k":1}]}],"route":{"b":{},"rules":[{}]}})
        );
    }

    #[test]
    fn desync_reports_nested_unknown_keys_at_the_outbound() {
        rejects(
            r#"{"outbounds":[{"type":"desync2","tag":"x","socket":{"zz_unk":1}}]}"#,
            r#"outbounds[0]: json: unknown field "zz_unk""#,
        );
    }
}
