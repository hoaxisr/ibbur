use std::process::Command;

fn check(name: &str, body: &str) -> std::process::Output {
    let dir = std::env::temp_dir().join(format!("ibbur-check-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("00-base.json"), body).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ibbur"))
        .args(["--disable-color", "check", "-C"])
        .arg(&dir)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

#[test]
fn valid_config_check_is_silent() {
    let out = check("ok", r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#);
    assert!(out.status.success());
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn invalid_config_check_prints_one_fatal_line_and_exits_1() {
    let out = check("bad", r#"{"outbounds":[{"type":"nosuch","tag":"x"}]}"#);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("FATAL[0000] decode config at "), "{err}");
    assert!(
        err.contains("00-base.json: outbounds[0]: unknown outbound type: nosuch"),
        "{err}"
    );
}

const VLESS: &str = r#""type":"vless","tag":"v","server":"10.0.0.1","server_port":443,"uuid":"8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124""#;

#[test]
fn fragment_finalmask_passes_check() {
    let fm = r#""finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"10-20"}}],"quicParams":{"x":1}}"#;
    let out = check("fm-ok", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn udp_finalmask_fails_check_at_its_outbound() {
    let fm = r#""finalmask":{"udp":[{"type":"fragment","settings":{"length":3}}]}"#;
    let out = check("fm-udp", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("FATAL[0000] decode config at "), "{err}");
    assert!(err.contains("00-base.json: outbounds[0]"), "{err}");
    assert!(
        err.contains("finalmask: udp masks are not supported"),
        "{err}"
    );
}

#[test]
fn finalmask_with_tcp_fast_open_fails_check() {
    let fm =
        r#""tcp_fast_open":true,"finalmask":{"tcp":[{"type":"fragment","settings":{"length":3}}]}"#;
    let out = check("fm-tfo", &format!(r#"{{"outbounds":[{{{VLESS},{fm}}}]}}"#));
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("finalmask is not compatible with tcp_fast_open"),
        "{err}"
    );
}

#[cfg(feature = "desync")]
#[test]
fn desync2_strategy_errors_carry_the_decode_prefix() {
    let out = check(
        "d2-bad",
        r#"{"outbounds":[{"type":"desync2","tag":"d","preset":"split","adaptive":{"bogus":1}}]}"#,
    );
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("00-base.json: outbounds[0]: json: unknown field \"bogus\""),
        "{err}"
    );
}

#[cfg(feature = "desync")]
#[test]
fn desync2_portable_strategy_passes_check() {
    let out = check(
        "d2-ok",
        r#"{"outbounds":[{"type":"desync2","tag":"d","auto_tune":false,"profiles":[{"network":"tcp","stages":[{"kind":"oob","pos":"midsld"}]}]}]}"#,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn first_error(command: &str, name: &str, body: &str) -> String {
    let dir = std::env::temp_dir().join(format!("ibbur-order-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("c.json"), body).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ibbur"))
        .args(["--disable-color", command, "-c"])
        .arg(dir.join("c.json"))
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.success(), err.is_empty(), "{name}: {err}");
    err.trim_end()
        .rsplit("FATAL[0000] ")
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn faults_are_reported_in_the_order_the_reference_builds_the_service() {
    let mut cfg = serde_json::json!({
        "dns": {
            "servers": [
                {"type": "local", "tag": "l"},
                {"type": "udp", "tag": "u"},
                {"type": "local", "tag": "l"}
            ],
            "rules": [
                {"domain": ["a.test"], "server": "l"},
                {"domain": ["b.test"], "server": "nodns"}
            ],
            "final": "nofinal"
        },
        "endpoints": [{"type": "wireguard", "tag": "w"}],
        "outbounds": [
            {"type": "direct", "tag": "d", "detour": "h"},
            {"type": "selector", "tag": "g", "outbounds": ["d", "d"], "default": "q"},
            {"type": "fallback", "tag": "t", "outbounds": ["d", "d", "h"]},
            {"type": "socks", "tag": "h", "server": "192.0.2.1", "server_port": 1, "detour": "t"}
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"domain": ["a.test"]},
                {"rule_set": ["noset"], "outbound": "noout"},
                {"action": "resolve", "server": "nores"}
            ],
            "rule_set": [
                {"type": "inline", "tag": "s", "rules": [{"domain": ["a.test"]}]},
                {"type": "inline", "tag": "s", "rules": [{"domain": ["a.test"]}]},
                {"type": "local", "tag": "f", "path": "/nonexistent.json"}
            ],
            "final": "nofin",
            "default_domain_resolver": "l"
        }
    });
    let mut n = 0;
    let mut next = |cfg: &serde_json::Value, command: &str, want: &str| {
        n += 1;
        assert_eq!(first_error(command, &n.to_string(), &cfg.to_string()), want);
    };
    let steps: [(&str, serde_json::Value, &str); 18] = [
        (
            "",
            serde_json::Value::Null,
            "initialize router: parse rule[1]: missing outbound field",
        ),
        (
            "/route/rules/1/outbound",
            "d".into(),
            "initialize router: duplicate rule-set tag: s",
        ),
        (
            "/route/rule_set/1/tag",
            "s2".into(),
            "initialize router: parse rule-set[2]: open /nonexistent.json: no such file or directory",
        ),
        (
            "/route/rule_set/2",
            serde_json::json!({"type": "inline", "tag": "f", "rules": [{"domain": ["f.test"]}]}),
            "initialize DNS server[1]: invalid server address: :53",
        ),
        (
            "/dns/servers/1/server",
            "192.0.2.53".into(),
            "initialize DNS server[2]: duplicate DNS server tag: l",
        ),
        (
            "/dns/servers/2/tag",
            "l2".into(),
            "initialize endpoint[0]: missing private key",
        ),
        (
            "/endpoints/0/private_key",
            "YNXtAzepDqRv9H52osJVDQnznT5AM11eCC3ESpwSt04=".into(),
            "initialize outbound[0]: `detour` is not supported in direct context",
        ),
        (
            "/outbounds/0/detour",
            "".into(),
            "initialize outbound[1]: duplicate tag: d",
        ),
        (
            "/outbounds/1/outbounds",
            serde_json::json!([]),
            "initialize outbound[1]: missing tags",
        ),
        (
            "/outbounds/1/outbounds",
            serde_json::json!(["d", "nomember"]),
            "default outbound not found: nofin",
        ),
        (
            "/route/final",
            "d".into(),
            "dependency[nomember] not found for outbound[g]",
        ),
        (
            "/outbounds/1/outbounds",
            serde_json::json!(["d"]),
            "circular outbound dependency: t -> h -> t",
        ),
        (
            "/outbounds/3/detour",
            "d".into(),
            "default DNS server not found: nofinal",
        ),
        (
            "/dns/final",
            "l".into(),
            "initialize dns router: dns rule[1]: server not found: nodns",
        ),
        (
            "/dns/rules/1/server",
            "l".into(),
            "initialize router: rule[2]: outbound not found: noout",
        ),
        (
            "/route/rules/2/outbound",
            "w".into(),
            "initialize router: rule[3]: DNS server not found: nores",
        ),
        ("/route/rules/3/server", "l".into(), ""),
        ("/log", serde_json::json!({"disabled": true}), ""),
    ];
    for (at, value, want) in steps {
        if let Some((parent, key)) = at.rsplit_once('/') {
            let slot = cfg.pointer_mut(parent).unwrap();
            match key.parse::<usize>() {
                Ok(i) if slot.is_array() => slot[i] = value,
                _ => slot[key] = value,
            }
        }
        next(&cfg, "check", want);
        if !want.is_empty() {
            next(&cfg, "run", &format!("create service: {want}"));
        }
    }
    next(
        &cfg,
        "run",
        "start service: start outbound: start outbound/selector[g]: default outbound not found: q",
    );
    cfg["outbounds"][1]["default"] = "d".into();
    next(
        &cfg,
        "run",
        "start service: start router: initialize rule[2]: rule-set not found: noset",
    );
}

#[test]
fn the_deprecated_tun_stack_option_is_reported_once() {
    let tun = |n: u8, stack: &str| {
        format!(
            r#"{{"type":"tun","tag":"t{n}","interface_name":"t{n}","address":["10.9.{n}.1/30"]{stack}}}"#
        )
    };
    let cfg = |stack: &str| {
        format!(
            r#"{{"inbounds":[{},{}],"outbounds":[{{"type":"direct","tag":"d"}}]}}"#,
            tun(1, stack),
            tun(2, stack)
        )
    };
    let silent = check("no-stack", &cfg(""));
    assert!(silent.status.success() && silent.stderr.is_empty());
    let out = check("stack", &cfg(r#","stack":"gvisor""#));
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        "WARN[0000] `stack` option in TUN is deprecated in sing-box 1.15.0 and will be removed in sing-box 1.17.0, checkout documentation for migration: https://sing-box.sagernet.org/migration/#migrate-tun-stack\n"
    );
}

#[test]
fn an_untagged_dns_server_is_named_by_its_index() {
    let cfg = |tag: &str| {
        format!(
            r#"{{"dns":{{"servers":[{{"type":"local","tag":"l"}},{{"type":"local"}}],"final":"{tag}"}},"route":{{"default_domain_resolver":"l"}}}}"#
        )
    };
    assert_eq!(first_error("check", "dns-index", &cfg("1")), "");
    assert_eq!(
        first_error("check", "dns-index", &cfg("0")),
        "default DNS server not found: 0"
    );
}

#[test]
fn a_rule_set_without_a_type_is_inline_and_a_file_needs_a_known_format() {
    let cfg = |set: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"d"}}],"route":{{"rule_set":[{set}],"rules":[{{"rule_set":"a","outbound":"d"}}]}}}}"#
        )
    };
    let inline = cfg(r#"{"tag":["a"],"rules":[{"domain":["x.test"]}]}"#);
    assert_eq!(first_error("check", "set-inline", &inline), "");
    let file = cfg(r#"{"type":"local","tag":"a","path":"/nope"}"#);
    let err = first_error("check", "set-format", &file);
    assert!(
        err.ends_with("c.json: route.rule_set[0]: missing format"),
        "{err}"
    );
}

#[test]
fn bad_networks_and_hosts_addresses_are_refused_while_decoding() {
    let hosts = |ips: &str| {
        format!(
            r#"{{"dns":{{"servers":[{{"type":"hosts","tag":"h","predefined":{{"a.test":{ips}}}}}]}},"route":{{"default_domain_resolver":"h"}}}}"#
        )
    };
    let inbound = |kind: &str, network: &str| {
        format!(
            r#"{{"inbounds":[{{"type":"{kind}","tag":"i","listen_port":1053,"network":{network}}}]}}"#
        )
    };
    let socks = |network: &str| {
        format!(
            r#"{{"outbounds":[{{"type":"socks","tag":"s","server":"192.0.2.1","server_port":1,"network":{network}}}]}}"#
        )
    };
    let text = "dns.servers[0].predefined: decode json object content: ";
    let cases = [
        (
            hosts(r#"["192.0.2.1","",null,"fe80::1%lo"]"#),
            String::new(),
        ),
        (
            r#"{"dns":{"servers":[{"type":"https","tag":"h","server":"192.0.2.1","path":["/a","/b"]}]}}"#.into(),
            "dns.servers[0].path: json: cannot unmarshal array into Go struct field RemoteHTTPSDNSServerOptions.path of type string".into(),
        ),
        (
            hosts(r#""zz""#),
            format!(
                r#"{text}(ParseAddr("zz"): unable to parse IP | json: cannot unmarshal string into Go value of type []netip.Addr)"#
            ),
        ),
        (
            hosts(r#"["::1","zz"]"#),
            format!(
                r#"{text}(json: cannot unmarshal array into Go value of type **netip.Addr | ParseAddr("zz"): unable to parse IP)"#
            ),
        ),
        (inbound("direct", r#""udp""#), String::new()),
        (inbound("direct", r#"["tcp","udp"]"#), String::new()),
        (
            inbound("direct", r#"["tcp","TCP"]"#),
            "inbounds[0].network: unknown network: TCP".into(),
        ),
        (inbound("direct", "null"), String::new()),
        (
            inbound("direct", r#"[null,"tcp"]"#),
            "inbounds[0].network: unknown network: ".into(),
        ),
        (
            inbound("tproxy", r#""""#),
            "inbounds[0].network: unknown network: ".into(),
        ),
        (socks(r#"["tcp"]"#), String::new()),
        (
            socks(r#""zz""#),
            "outbounds[0].network: unknown network: zz".into(),
        ),
    ];
    for (i, (cfg, want)) in cases.iter().enumerate() {
        let err = first_error("check", &format!("listed-{i}"), cfg);
        let err = err.split_once("c.json: ").map_or(&*err, |(_, e)| e);
        assert_eq!(err, want.trim_end(), "{cfg}");
    }
}

#[test]
fn a_peer_key_of_the_wrong_length_stops_the_start_and_not_the_check() {
    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    let cfg = |kind: &str, peer: &str| {
        format!(
            r#"{{"endpoints":[{{"type":"{kind}","tag":"w","address":["192.0.2.2/32"],"private_key":"{KEY}","peers":[{{"address":"192.0.2.1","port":1,"allowed_ips":["0.0.0.0/0"]{peer}}}]}}]}}"#
        )
    };
    let start = "start service: start outbound: start endpoint/awg[w]: set ipc config: IPC error -22: failed to";
    let slice = "hex string does not fit the slice";
    let psk = format!(r#","public_key":"{KEY}","preshared_key":"AAAA""#);
    for (name, peer, want) in [
        ("none", "", "get peer by public key"),
        ("short", r#","public_key":"AAAA""#, "get peer by public key"),
        ("psk", &psk, "set preshared key"),
    ] {
        let cfg = cfg("awg", peer);
        assert_eq!(first_error("check", name, &cfg), "", "{name}");
        assert_eq!(
            first_error("run", name, &cfg),
            format!("{start} {want}: {slice}")
        );
    }
    assert_eq!(
        first_error("check", "wg", &cfg("wireguard", r#","public_key":"AAAA""#)),
        "initialize endpoint[0]: invalid public key for peer 0, required 32 bytes, got 3"
    );
    let bad = cfg("awg", r#","public_key":"!!""#);
    assert!(first_error("check", "bad", &bad).starts_with("initialize endpoint[0]: "));
}
