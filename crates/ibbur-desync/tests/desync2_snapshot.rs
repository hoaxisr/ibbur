use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ibbur_desync::v2::adaptive::{Dest, Learner, Outcome, destination_keys};
use ibbur_desync::v2::gojson::to_compact;
use ibbur_desync::v2::snapshot::{Snapshot, control_keys, go_time, partition};
use ibbur_desync::v2::{decode_strategy, options};
use serde_json::{Value, json};

fn reference() -> Value {
    serde_json::from_str(include_str!("data/desync2_stats.json")).unwrap()
}

fn opts(s: &str) -> options::Options {
    options::normalize(decode_strategy(s).unwrap()).unwrap()
}

fn mask(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        let stamp = b[i] == b'"'
            && b.len() > i + 12
            && b[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            && b[i + 5] == b'-'
            && b[i + 11] == b'T';
        if stamp && !s[i..].starts_with("\"0001-01-01T00:00:00Z\"") {
            let end = i + 1 + s[i + 1..].find('"').unwrap();
            out.push_str("\"T\"");
            i = end + 1;
            continue;
        }
        out.push(char::from(b[i]));
        i += 1;
    }
    out
}

const CFG: &str =
    r#"{"preset":"split","auto_tune":true,"adaptive":{"candidates":["tlsrec","fake-md5"]}}"#;

fn learned() -> (Learner, Learner, Vec<String>) {
    let o = opts(CFG);
    let a = Learner::new(&o);
    let u = Learner::new_udp(&o);
    let k = destination_keys(Dest::Domain("example.com"), 443, 0);
    let now = SystemTime::now();
    let id = a.ids.clone();
    let rec = |l: &Learner, k: &[String], id: &str, r: &str, out: Outcome, ms: u64, p: &str| {
        l.record_for(k, id, r, out, Duration::from_millis(ms), now, p);
    };
    rec(
        &a,
        &k,
        &id[0],
        "connect: dial tcp: connection refused",
        Outcome::Failure,
        0,
        "",
    );
    rec(
        &a,
        &k,
        &id[0],
        "early read: i/o timeout",
        Outcome::Failure,
        0,
        "",
    );
    rec(
        &a,
        &k,
        &id[1],
        "server response; transfer unverified",
        Outcome::Handshake,
        3,
        "",
    );
    rec(
        &a,
        &k,
        &id[1],
        "verified transfer",
        Outcome::Verified,
        5,
        "",
    );
    rec(&a, &k, &id[2], "TLS alert", Outcome::Failure, 0, "");
    let ku = destination_keys(Dest::Ip("1.2.3.4".parse().unwrap()), 3478, 0);
    let uid = u.ids.clone();
    rec(
        &u,
        &ku,
        &uid[0],
        "verified UDP transfer",
        Outcome::Verified,
        7,
        "stun",
    );
    rec(
        &u,
        &ku,
        &uid[1],
        "UDP response timeout",
        Outcome::Failure,
        0,
        "quic",
    );
    (a, u, k)
}

#[test]
fn partitions_match_the_reference() {
    let all = reference();
    let mut n = 0;
    for (k, v) in all.as_object().unwrap() {
        let Some(cfg) = k.strip_prefix("partition ") else {
            continue;
        };
        n += 1;
        assert_eq!(partition("dpi", &opts(cfg)), v[0], "{cfg}");
        assert_eq!(v[1], format!("udp:{}", v[0].as_str().unwrap()));
    }
    assert_eq!(n, 3);
}

#[test]
fn stats_match_the_reference_json() {
    let (a, u, _) = learned();
    let o = opts(CFG);
    let p = partition("dpi", &o);
    let now = SystemTime::now();
    let mut s = a.stats(p.clone(), now);
    s.udp = Some(Box::new(u.stats(format!("udp:{p}"), now)));
    let got = to_compact(&s.to_json());
    assert_eq!(mask(&got), mask(reference()["stats"].as_str().unwrap()));
}

#[test]
fn control_actions_match_the_reference() {
    let (a, _, k) = learned();
    let all = reference();
    let steps = all["control"].as_array().unwrap();
    assert_eq!(steps.len(), 7);
    for step in steps {
        let step = step.as_str().unwrap();
        let mut f = step.splitn(4, '|');
        let (action, id, err, want) = (
            f.next().unwrap(),
            f.next().unwrap(),
            f.next().unwrap(),
            f.next().unwrap(),
        );
        let got = a.control(&k[0], action, id, SystemTime::now());
        assert_eq!(got.err().unwrap_or_default(), err, "{action}");
        let mut s = a.stats(String::new(), SystemTime::now());
        s.candidates.clear();
        let entries = to_compact(&s.to_json());
        let start = entries.find("\"entries\":").unwrap() + "\"entries\":".len();
        let end = entries.rfind(",\"active\"").unwrap();
        assert_eq!(mask(&entries[start..end]), mask(want), "{action}");
    }
}

#[test]
fn control_hosts_parse_like_the_reference() {
    let all = reference();
    let cases = all["destinations"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for c in cases {
        let c = c.as_str().unwrap();
        let (host, want) = c.split_once(" => ").unwrap();
        match control_keys(host, 0) {
            Ok(k) => assert_eq!(want.rsplit(' ').next().unwrap(), k[0], "{host}"),
            Err(e) => assert_eq!(want, format!("ERR {e}"), "{host}"),
        }
    }
}

#[test]
fn clear_matches_the_reference() {
    let (a, _, _) = learned();
    a.clear();
    let mut s = a.stats(partition("dpi", &opts(CFG)), SystemTime::now());
    s.candidates.clear();
    assert_eq!(
        to_compact(&s.to_json()),
        reference()["cleared"].as_str().unwrap()
    );
}

#[test]
fn go_time_formats_like_rfc3339_nano() {
    let t = |s: u64, n: u32| go_time(Some(UNIX_EPOCH + Duration::new(s, n)));
    assert_eq!(go_time(None), "0001-01-01T00:00:00Z");
    assert_eq!(t(0, 0), "1970-01-01T00:00:00Z");
    assert_eq!(t(951_782_400, 0), "2000-02-29T00:00:00Z");
    assert_eq!(t(1_798_761_599, 120_000_000), "2026-12-31T23:59:59.12Z");
    assert_eq!(t(4_107_542_400, 1), "2100-03-01T00:00:00.000000001Z");
}

#[test]
fn bounded_snapshots_keep_the_newest_entries_within_budget() {
    let a = Learner::new(&opts(CFG));
    let base = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    for i in 0..70u64 {
        let k = vec![format!("host:h{i:02}.example:443|route:0")];
        a.record(
            &k,
            &a.ids[0],
            "verified transfer",
            Outcome::Verified,
            Duration::ZERO,
            base + Duration::from_secs(i),
        );
    }
    let s = a.stats("p".into(), base + Duration::from_secs(70));
    let (b, used) = s.clone().bounded(1 << 20);
    assert_eq!(b.entry_count, 70);
    assert_eq!(b.entries.len(), 64);
    assert!(b.entries_truncated);
    assert!(b.entries.iter().all(|(k, _, _)| k.as_str() >= "host:h06"));
    assert!(used >= to_compact(&b.to_json()).len());
    assert!(!b.candidates_truncated);
    let cand = to_compact(&ibbur_desync::v2::gojson::J::Obj(s.candidates.clone())).len();
    assert!(!s.clone().bounded(3 * cand).0.candidates_truncated);
    let budget = 3 * cand - 3;
    let (small, used) = s.clone().bounded(budget);
    assert!(small.candidates_truncated);
    assert!(
        small
            .candidates
            .iter()
            .all(|(_, c)| to_compact(c) == r#"{"profiles":[]}"#)
    );
    assert!(used <= budget);
    assert!(!small.entries.is_empty());
    assert!(small.entries.iter().all(|(k, _, _)| k.as_str() >= "host:h"));
    let newest = small.entries.iter().map(|e| e.1).max().unwrap();
    assert_eq!(newest, base + Duration::from_secs(69));
    let (tiny, _) = s.bounded(10);
    assert!(tiny.entries.is_empty());
    assert_eq!(tiny.entry_count, 70);
    let mut long = Snapshot::manual("x".into());
    long.reason = "é".repeat(600);
    assert_eq!(long.bounded(1 << 20).0.reason.len(), 1024);
}

#[test]
fn unban_resets_every_protocol_slot() {
    let (_, u, _) = learned();
    let k = destination_keys(Dest::Ip("1.2.3.4".parse().unwrap()), 3478, 0);
    let id = u.ids[1].clone();
    let now = SystemTime::now();
    u.record_for(
        &k,
        &id,
        "UDP response timeout",
        Outcome::Failure,
        Duration::ZERO,
        now,
        "quic",
    );
    u.control(&k[0], "unban", "", now).unwrap();
    let s = u.state.lock().unwrap();
    let sc = &s.entries[&k[0]].strategies[&id];
    assert_eq!(sc.consecutive_failures, 0);
    assert_eq!(sc.last_failure, None);
    assert_eq!(sc.quic_last_failure, None);
    let quic = sc.quic.as_ref().unwrap();
    assert_eq!(
        (quic.failure, quic.consecutive_failures, quic.last_failure),
        (2, 0, None)
    );
    assert_eq!(sc.stun.as_deref(), Some(&Default::default()));
    assert_eq!(sc.discord.as_deref(), Some(&Default::default()));
}

#[test]
fn a_pin_on_a_fresh_key_seeds_an_empty_score() {
    let a = Learner::new(&opts(CFG));
    let k = control_keys("fresh.example", 0).unwrap();
    a.control(&k[0], "pin", &a.ids[2], SystemTime::now())
        .unwrap();
    let s = a.state.lock().unwrap();
    let e = &s.entries[&k[0]];
    assert_eq!(e.pinned, a.ids[2]);
    assert_eq!(e.strategies.len(), 1);
    assert_eq!(e.strategies[&a.ids[2]], Default::default());
}

#[test]
fn an_all_numeric_name_is_not_a_host() {
    assert_eq!(
        control_keys("123.456", 0),
        Err("host must be a hostname or IP with an optional port".into())
    );
    assert!(control_keys("123.a56", 0).is_ok());
}

fn unpack(bytes: &[u8]) -> (String, Value) {
    let text = std::str::from_utf8(bytes).unwrap();
    let (generation, lines) = text.split_once('\n').unwrap();
    let entries = lines.lines().map(|l| {
        let (k, v): (String, Value) = serde_json::from_str(l).unwrap();
        (k, v)
    });
    (
        generation.into(),
        entries.collect::<serde_json::Map<_, _>>().into(),
    )
}

fn pack(generation: &str, entries: &Value) -> Vec<u8> {
    let mut out = format!("{generation}\n");
    for entry in entries.as_object().unwrap() {
        out += &format!("{}\n", json!(entry));
    }
    out.into_bytes()
}

fn entries(l: &Learner, now: SystemTime) -> Value {
    let s = l.stats("p".into(), now).to_json();
    let mut v: Value = serde_json::from_str(&to_compact(&s)).unwrap();
    v["entries"].take()
}

#[test]
fn a_restored_learner_knows_what_the_old_one_knew() {
    let (a, u, k) = learned();
    let now = SystemTime::now();
    let pinned = control_keys("pinned.org", 0).unwrap();
    a.control(&pinned[0], "pin", &a.ids[2], now).unwrap();
    a.relearn_attempt("cursor", 1, now);
    a.interface_updated();
    a.interface_updated();
    let o = opts(CFG);
    for (old, new) in [(&a, Learner::new(&o)), (&u, Learner::new_udp(&o))] {
        new.interface_updated();
        new.restore(&old.learned(now).unwrap(), now);
        let want = entries(old, now);
        assert!(want.as_object().unwrap().len() >= 3);
        assert_eq!(entries(&new, now), want);
        assert_eq!(new.route_generation(), old.route_generation() + 1);
        assert_eq!(new.ranked(&k, 3, now), old.ranked(&k, 3, now));
    }
    let new = Learner::new(&o);
    assert!(new.learned(now).is_none());
    new.interface_updated();
    assert_eq!(new.learned(now).unwrap(), b"1\n");
}

#[test]
fn only_usable_entries_are_restored() {
    let o = opts(CFG);
    let l = Learner::new(&o);
    let now = SystemTime::now();
    l.record(
        &["k".into()],
        &l.ids[0],
        "r",
        Outcome::Verified,
        Duration::ZERO,
        now,
    );
    let (_, good) = unpack(&l.learned(now).unwrap());
    let entry = &good["k"];
    let score = &entry["strategies"][&l.ids[0]];
    let secs = entry["updated"]["secs_since_epoch"].as_u64().unwrap();
    let with = |change: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        change(&mut v["k"]);
        let l = Learner::new(&o);
        l.restore(&pack("0", &v), now);
        entries(&l, now)
    };
    let at = |s: u64| {
        with(&|e| e["updated"] = json!({"secs_since_epoch": s, "nanos_since_epoch": 0}))
            .as_object()
            .unwrap()
            .len()
    };
    assert_eq!(at(secs - 23 * 3600), 1);
    assert_eq!(at(secs - 25 * 3600), 0);
    assert_eq!(at(secs + 60), 0);
    assert_eq!(
        with(&|e| e["strategies"] = json!({"v2:gone": score})),
        json!({})
    );
    let mixed = with(&|e| e["strategies"]["v2:gone"] = score.clone());
    assert_eq!(mixed["k"]["strategies"].as_object().unwrap().len(), 1);
    let pin = |id: &str| with(&|e| e["pinned"] = json!(id))["k"]["pinned"].clone();
    assert_eq!(pin("v2:gone"), Value::Null);
    assert_eq!(pin(&l.ids[1]), json!(l.ids[1]));
    let cursor = |n: usize| with(&|e| e["relearn_next"] = json!(n))["k"]["relearn_next"].clone();
    assert_eq!(cursor(l.ids.len()), Value::Null);
    assert_eq!(cursor(l.ids.len() - 1), json!(l.ids.len() - 1));
    let many = with(&|e| {
        for i in 0..544 {
            e["strategies"][format!("v2:{i}")] = score.clone();
        }
    });
    assert_eq!(many, json!({}));
    let most = with(&|e| {
        for i in 0..543 {
            e["strategies"][format!("v2:{i}")] = score.clone();
        }
    });
    assert_eq!(most.as_object().unwrap().len(), 1);
    let l = Learner::new(&o);
    for bad in ["", "x", "-1\n", "1\n[\"k\",1]\n[", "1\n\n{}\n"] {
        l.restore(bad.as_bytes(), now);
        assert_eq!(entries(&l, now), json!({}), "{bad}");
    }
    let mut torn = b"0\n[\"torn\",{\"upd\n".to_vec();
    torn.extend_from_slice(&pack("0", &good)[2..]);
    l.restore(&torn, now);
    assert_eq!(entries(&l, now).as_object().unwrap().len(), 1);
}

#[test]
fn a_full_learner_saves_its_newest_entries_within_a_megabyte() {
    let o = opts(CFG);
    let l = Learner::new(&o);
    let t0 = SystemTime::now() - Duration::from_secs(2000);
    let at = |i: u64| t0 + Duration::from_secs(i);
    let reason = "r".repeat(2000);
    for i in 0..1000 {
        let key = [format!("k{i}")];
        l.record(
            &key,
            &l.ids[0],
            &reason,
            Outcome::Verified,
            Duration::ZERO,
            at(i),
        );
    }
    let saved = l.learned(at(1000)).unwrap();
    assert!(
        (1_045_000..=1 << 20).contains(&saved.len()),
        "{}",
        saved.len()
    );
    let new = Learner::new(&o);
    new.restore(&saved, at(1000));
    let kept = entries(&new, at(1000));
    let kept = kept.as_object().unwrap();
    assert!((400..520).contains(&kept.len()), "{}", kept.len());
    for i in 1000 - kept.len()..1000 {
        assert!(kept.contains_key(&format!("k{i}")), "{i}");
    }
}
