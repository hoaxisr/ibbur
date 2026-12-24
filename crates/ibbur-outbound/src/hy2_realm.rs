use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use ibbur_proto::config::TlsConfig;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use crate::direct::DialOptions;
use crate::portmap;
use crate::transport::StreamSecurity;

pub(crate) const HELLO: u8 = 0x01;
pub(crate) const ACK: u8 = 0x02;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const MAGIC: [u8; 8] = *b"HYRLMv1\0";
const SALT: usize = 8;
const MIN_BODY: usize = 8 + 1 + 16;
const MAX_PADDING: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const PUNCH_INTERVAL: Duration = Duration::from_millis(100);
const STUN_ATTEMPTS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub(crate) nonce: [u8; 16],
    pub(crate) obfs: [u8; 32],
}

impl Meta {
    fn random() -> Result<Self> {
        let mut m = Meta {
            nonce: [0; 16],
            obfs: [0; 32],
        };
        ibbur_crypto::random_bytes(&mut m.nonce)?;
        ibbur_crypto::random_bytes(&mut m.obfs)?;
        Ok(m)
    }
}

#[derive(Clone)]
pub(crate) struct Realm {
    pub(crate) server_url: String,
    pub(crate) token: String,
    pub(crate) realm_id: String,
    pub(crate) stun_servers: Vec<String>,
    pub(crate) ip_version: i64,
    pub(crate) port_mapping: Option<portmap::Options>,
    pub(crate) control: DialOptions,
    pub(crate) security: StreamSecurity,
}

pub(crate) type Control = (DialOptions, Option<TlsConfig>);

#[derive(Debug)]
pub(crate) struct Punched {
    pub(crate) sock: std::net::UdpSocket,
    pub(crate) peer: SocketAddr,
    pub(crate) mapping: Option<portmap::Mapping>,
}

fn joined(errs: Vec<String>) -> String {
    match errs.len() {
        1 => errs.into_iter().next().unwrap_or_default(),
        _ => format!("({})", errs.join(" | ")),
    }
}

pub(crate) fn stun_request(tid: &[u8; 12]) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[1] = 0x01;
    m[4..8].copy_from_slice(&COOKIE);
    m[8..].copy_from_slice(tid);
    m
}

pub(crate) fn stun_mapped(data: &[u8], tid: &[u8; 12]) -> Option<SocketAddr> {
    if data.len() < 20 || data[4..8] != COOKIE || data[8..20] != tid[..] {
        return None;
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let mut body = data.get(20..20 + len)?;
    while body.len() >= 4 {
        let kind = u16::from_be_bytes([body[0], body[1]]);
        let vlen = u16::from_be_bytes([body[2], body[3]]) as usize;
        let padded = (vlen + 3) & !3;
        if 4 + padded > body.len() {
            return None;
        }
        let value = &body[4..4 + vlen];
        body = &body[4 + padded..];
        if kind != 0x0020 {
            continue;
        }
        if value.len() < 4 {
            return None;
        }
        let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&COOKIE);
        key[4..].copy_from_slice(tid);
        let ip = match (value[1], value.len()) {
            (1, 8) => {
                let mut o = [0u8; 4];
                o.iter_mut()
                    .enumerate()
                    .for_each(|(i, b)| *b = value[4 + i] ^ key[i]);
                IpAddr::from(o)
            }
            (2, 20) => {
                let mut o = [0u8; 16];
                o.iter_mut()
                    .enumerate()
                    .for_each(|(i, b)| *b = value[4 + i] ^ key[i]);
                IpAddr::from(o)
            }
            _ => return None,
        };
        return Some(SocketAddr::new(ip, port));
    }
    None
}

fn obfuscate(key: &[u8; 32], salt: &[u8], body: &mut [u8]) {
    let k = Sha256::new()
        .chain_update(key)
        .chain_update(salt)
        .finalize();
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= k[i % 32];
    }
}

pub(crate) fn encode_punch(kind: u8, meta: &Meta) -> Vec<u8> {
    let mut rnd = [0u8; SALT + 2 + MAX_PADDING];
    let _ = ibbur_crypto::random_bytes(&mut rnd);
    let pad = (usize::from(rnd[SALT]) << 8 | usize::from(rnd[SALT + 1])) % (MAX_PADDING + 1);
    let mut p = Vec::with_capacity(SALT + MIN_BODY + pad);
    p.extend_from_slice(&rnd[..SALT]);
    p.extend_from_slice(&MAGIC);
    p.push(kind);
    p.extend_from_slice(&meta.nonce);
    p.extend_from_slice(&rnd[SALT + 2..SALT + 2 + pad]);
    let (salt, body) = p.split_at_mut(SALT);
    obfuscate(&meta.obfs, salt, body);
    p
}

pub(crate) fn decode_punch(data: &[u8], meta: &Meta) -> Result<u8> {
    if data.len() < SALT + MIN_BODY {
        bail!("packet too short");
    }
    if data.len() > SALT + MIN_BODY + MAX_PADDING {
        bail!("packet too long");
    }
    let mut body = data[SALT..].to_vec();
    obfuscate(&meta.obfs, &data[..SALT], &mut body);
    if body[..8] != MAGIC {
        bail!("magic mismatch");
    }
    let kind = body[8];
    if kind != HELLO && kind != ACK {
        bail!("unknown punch type: {kind}");
    }
    if body[9..25] != meta.nonce {
        bail!("nonce mismatch");
    }
    Ok(kind)
}

pub(crate) fn candidates(peers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out: Vec<SocketAddr> = peers
        .iter()
        .copied()
        .filter(|a| a.port() != 0 && seen.insert(*a))
        .collect();
    let mut hosts: Vec<(IpAddr, Vec<u16>)> = Vec::new();
    for a in out.iter().filter(|a| a.is_ipv4()) {
        match hosts.iter_mut().find(|(ip, _)| *ip == a.ip()) {
            Some((_, ports)) => ports.push(a.port()),
            None => hosts.push((a.ip(), vec![a.port()])),
        }
    }
    for (ip, mut ports) in hosts {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2 || ports.windows(2).any(|w| w[1] - w[0] > 4) {
            continue;
        }
        let end = (u32::from(ports[ports.len() - 1]) + 4).min(65535);
        let mut added = 0;
        for port in u32::from(ports[0])..=end {
            if added >= 32 {
                break;
            }
            let a = SocketAddr::new(ip, port as u16);
            if seen.insert(a) {
                out.push(a);
                added += 1;
            }
        }
    }
    out
}

fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return Some((host, tail.strip_prefix(':')?));
    }
    let (host, port) = s.rsplit_once(':')?;
    (!host.contains(':')).then_some((host, port))
}

fn go_parse_port(p: &str) -> Result<u16> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        bail!("strconv.ParseUint: parsing {p:?}: invalid syntax");
    }
    p.parse()
        .map_err(|_| anyhow!("strconv.ParseUint: parsing {p:?}: value out of range"))
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

pub(crate) async fn resolve_stun(
    servers: &[String],
    opts: &DialOptions,
    v4: bool,
    v6: bool,
) -> Result<Vec<SocketAddr>> {
    let mut opts = opts.clone();
    match (v4, v6) {
        (true, false) => opts.domain_strategy = Some("ipv4_only".into()),
        (false, true) => opts.domain_strategy = Some("ipv6_only".into()),
        _ => {}
    }
    let mut out = Vec::new();
    for server in servers {
        let (host, port) = split_host_port(server).unwrap_or((server, "3478"));
        let port = go_parse_port(port).map_err(|e| anyhow!("resolve STUN port: {port}: {e}"))?;
        let wanted = |ip: &IpAddr| if ip.is_ipv4() { v4 } else { v6 };
        if let Ok(ip) = host.parse::<IpAddr>() {
            let ip = unmap(ip);
            if wanted(&ip) {
                out.push(SocketAddr::new(ip, port));
            }
            continue;
        }
        let target = ibbur_proto::TargetAddr::Domain(host.to_string(), port);
        let addrs = crate::direct::resolve_target_with_opts(&target, &opts)
            .await
            .map_err(|e| anyhow!("resolve STUN server: {server}: {e}"))?;
        out.extend(addrs.into_iter().filter(|a| wanted(&a.ip())));
    }
    if out.is_empty() {
        bail!("no STUN servers resolved");
    }
    Ok(out)
}

pub(crate) async fn discover(sock: &UdpSocket, servers: &[SocketAddr]) -> Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        bail!("no STUN servers");
    }
    let mut requests = Vec::with_capacity(servers.len());
    for server in servers {
        let mut tid = [0u8; 12];
        ibbur_crypto::random_bytes(&mut tid)?;
        requests.push((*server, tid));
    }
    let mut pending: HashSet<[u8; 12]> = requests.iter().map(|(_, t)| *t).collect();
    let mut result: Vec<SocketAddr> = Vec::new();
    let mut last_err = None;
    let mut buf = [0u8; 1500];
    for wait in STUN_ATTEMPTS {
        if pending.is_empty() {
            break;
        }
        let mut errs = Vec::new();
        let mut sent = 0;
        for (server, tid) in requests.iter().filter(|(_, t)| pending.contains(t)) {
            match sock.send_to(&stun_request(tid), server).await {
                Ok(_) => sent += 1,
                Err(e) => errs.push(format!("send STUN request to {server}: {e}")),
            }
        }
        if sent == 0 && errs.is_empty() {
            last_err = Some("no STUN requests sent".to_string());
        } else if !errs.is_empty() {
            last_err = Some(joined(errs));
        }
        let deadline = Instant::now() + wait;
        while !pending.is_empty() {
            let n = match tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await {
                Err(_) => break,
                Ok(Err(e)) => bail!("read STUN response: {e}"),
                Ok(Ok((n, _))) => n,
            };
            let data = &buf[..n];
            let Some(tid) = data.get(8..20).and_then(|t| <[u8; 12]>::try_from(t).ok()) else {
                continue;
            };
            if n < 20 || data[4..8] != COOKIE || !pending.remove(&tid) {
                continue;
            }
            if let Some(a) = stun_mapped(data, &tid)
                && !result.contains(&a)
            {
                result.push(a);
            }
        }
    }
    if !result.is_empty() {
        return Ok(result);
    }
    Err(anyhow!(
        last_err.unwrap_or_else(|| "no STUN responses received".into())
    ))
}

pub(crate) async fn punch(
    sock: &UdpSocket,
    peers: &[SocketAddr],
    meta: &Meta,
) -> Result<SocketAddr> {
    let targets = candidates(peers);
    if targets.is_empty() {
        bail!("no compatible peer addresses");
    }
    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let mut next = Instant::now();
    let mut buf = vec![0u8; SALT + MIN_BODY + MAX_PADDING];
    loop {
        let now = Instant::now();
        if now >= deadline {
            bail!("punch timeout: context deadline exceeded");
        }
        if now >= next {
            for t in &targets {
                let _ = sock.send_to(&encode_punch(HELLO, meta), t).await;
            }
            next = now + PUNCH_INTERVAL;
        }
        let (n, from) =
            match tokio::time::timeout_at(next.min(deadline), sock.recv_from(&mut buf)).await {
                Err(_) => continue,
                Ok(Err(e)) => bail!("punch read: {e}"),
                Ok(Ok(got)) => got,
            };
        let from = SocketAddr::new(unmap(from.ip()), from.port());
        let Ok(kind) = decode_punch(&buf[..n], meta) else {
            continue;
        };
        if kind == HELLO {
            let _ = sock.send_to(&encode_punch(ACK, meta), from).await;
        }
        return Ok(from);
    }
}

fn decode_meta(nonce: &str, obfs: &str) -> Result<Meta> {
    let n = hex::decode(nonce).map_err(|e| anyhow!("decode nonce: encoding/hex: {e}"))?;
    let nonce: [u8; 16] = n
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("invalid nonce length: {}", n.len()))?;
    let o = hex::decode(obfs).map_err(|e| anyhow!("decode obfs: encoding/hex: {e}"))?;
    let obfs: [u8; 32] = o
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("invalid obfs length: {}", o.len()))?;
    Ok(Meta { nonce, obfs })
}

#[derive(serde::Deserialize)]
struct Wire {
    #[serde(default)]
    addresses: Option<Vec<SocketAddr>>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

#[derive(serde::Deserialize, Default)]
struct WireError {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

impl Realm {
    pub(crate) async fn connect(
        &self,
        addrs: &[SocketAddr],
        meta: &Meta,
    ) -> Result<(Vec<SocketAddr>, Meta)> {
        let url = format!(
            "{}/v1/{}/connect",
            self.server_url,
            crate::transport::go_path_escape(&self.realm_id)
        );
        let body = serde_json::json!({
            "addresses": addrs.iter().map(SocketAddr::to_string).collect::<Vec<_>>(),
            "nonce": hex::encode(meta.nonce),
            "obfs": hex::encode(meta.obfs),
        })
        .to_string();
        let direct = crate::direct::DirectOutbound::new(String::new(), self.control.clone());
        let (status, reply) = crate::download::post_json(
            &direct,
            &self.security,
            &url,
            &self.token,
            &body,
            64 * 1024,
        )
        .await
        .map_err(|e| anyhow!("connect: {e}"))?;
        if !(200..300).contains(&status) {
            let w: WireError = serde_json::from_slice(&reply).unwrap_or_default();
            let mut e = format!("control {status}/{}", w.error);
            if !w.message.is_empty() {
                e = format!("{e}: {}", w.message);
            }
            bail!("connect: {e}");
        }
        let w: Wire =
            serde_json::from_slice(&reply).map_err(|e| anyhow!("connect: decode response: {e}"))?;
        let meta = decode_meta(&w.nonce, &w.obfs)
            .map_err(|e| anyhow!("decode connect response metadata: {e}"))?;
        Ok((w.addresses.unwrap_or_default(), meta))
    }

    pub(crate) async fn establish(&self, opts: &DialOptions) -> Result<Punched> {
        let wanted: &[(&str, bool)] = match self.ip_version {
            4 => &[("v4", true)],
            6 => &[("v6", false)],
            _ => &[("v4", true), ("v6", false)],
        };
        let mut families = Vec::new();
        let mut errs = Vec::new();
        for (name, v4) in wanted {
            match crate::direct::bind_udp_with_opts(!v4, opts) {
                Ok(s) => families.push((*name, *v4, s)),
                Err(e) => errs.push(format!("{name}: {e}")),
            }
        }
        if families.is_empty() {
            bail!("listen UDP for realm: {}", joined(errs));
        }
        let mut mapping = None;
        if let Some(options) = self.port_mapping.clone()
            && let Some((_, _, sock)) = families.iter().find(|f| f.1)
        {
            match portmap::open(sock.local_addr()?.port(), options).await {
                Ok(m) => mapping = Some(m),
                Err(e) => {
                    log::warn!("port mapping unavailable; continuing without it: {e}");
                }
            }
        }
        let need4 = families.iter().any(|f| f.1);
        let need6 = families.iter().any(|f| !f.1);
        let stun = resolve_stun(&self.stun_servers, opts, need4, need6)
            .await
            .map_err(|e| anyhow!("resolve STUN servers: {e}"))?;
        let found = futures_util::future::join_all(families.iter().map(|(_, v4, sock)| {
            let servers: Vec<SocketAddr> = stun
                .iter()
                .copied()
                .filter(|s| s.is_ipv4() == *v4)
                .collect();
            async move { discover(sock, &servers).await }
        }))
        .await;
        let mut surviving = Vec::new();
        let mut local = Vec::new();
        let mut errs = Vec::new();
        for (family, got) in families.into_iter().zip(found) {
            match got {
                Ok(addrs) => {
                    local.extend(addrs);
                    surviving.push(family);
                }
                Err(e) => errs.push(format!("{}: {e}", family.0)),
            }
        }
        if surviving.is_empty() {
            bail!("realm STUN discovery: {}", joined(errs));
        }
        if let Some(m) = &mapping
            && surviving.iter().any(|f| f.1)
            && !local.contains(&m.external)
        {
            local.push(m.external);
        }
        let mine = Meta::random()?;
        let answer = tokio::time::timeout(CONNECT_TIMEOUT, self.connect(&local, &mine));
        let (peers, theirs) = answer
            .await
            .unwrap_or_else(|_| Err(anyhow!("context deadline exceeded")))
            .map_err(|e| anyhow!("realm connect: {e}"))?;
        let mut race: FuturesUnordered<_> = surviving
            .into_iter()
            .map(|(name, v4, sock)| {
                let peers: Vec<SocketAddr> = peers
                    .iter()
                    .copied()
                    .filter(|p| p.is_ipv4() == v4)
                    .collect();
                async move {
                    let got = punch(&sock, &peers, &theirs).await;
                    (name, v4, sock, got)
                }
            })
            .collect();
        let mut errs = Vec::new();
        while let Some((name, v4, sock, got)) = race.next().await {
            match got {
                Ok(peer) => {
                    let sock = sock.into_std()?;
                    sock.connect(peer)?;
                    return Ok(Punched {
                        sock,
                        peer,
                        mapping: mapping.filter(|_| v4),
                    });
                }
                Err(e) => errs.push(format!("{name}: {e}")),
            }
        }
        bail!("realm punch: {}", joined(errs))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TID: [u8; 12] = [
        0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    ];

    fn response(tid: &[u8; 12], attrs: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = attrs.concat();
        let mut m = vec![0x01, 0x01];
        m.extend_from_slice(&(body.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        m.extend_from_slice(tid);
        m.extend_from_slice(&body);
        m
    }

    const SOFTWARE: &[u8] = b"\x80\x22\x00\x10STUN test server";
    const MAPPED_V4: &[u8] = &[
        0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
    ];
    const MAPPED_V6: &[u8] = &[
        0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1,
        0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
    ];

    #[test]
    fn stun_binding_request_and_rfc5769_responses() {
        let req = stun_request(&TID);
        assert_eq!(&req[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(&req[8..], &TID);
        assert_eq!(
            stun_mapped(&response(&TID, &[SOFTWARE, MAPPED_V4]), &TID),
            Some("192.0.2.1:32853".parse().unwrap())
        );
        assert_eq!(
            stun_mapped(&response(&TID, &[SOFTWARE, MAPPED_V6]), &TID),
            Some(
                "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                    .parse()
                    .unwrap()
            )
        );
        let mut other = TID;
        other[0] ^= 1;
        assert_eq!(stun_mapped(&response(&TID, &[MAPPED_V4]), &other), None);
        assert_eq!(stun_mapped(&response(&TID, &[SOFTWARE]), &TID), None);
        let odd: &[u8] = b"\x80\x22\x00\x03abc\0";
        let fingerprint: &[u8] = &[0x80, 0x28, 0x00, 0x04, 1, 2, 3, 4];
        assert_eq!(
            stun_mapped(&response(&TID, &[odd, fingerprint, MAPPED_V4]), &TID),
            Some("192.0.2.1:32853".parse().unwrap())
        );
        let long: &[u8] = &[
            0x00, 0x20, 0x00, 0x0c, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
        ];
        assert_eq!(stun_mapped(&response(&TID, &[long]), &TID), None);
        let mut bad_cookie = response(&TID, &[MAPPED_V4]);
        bad_cookie[4] ^= 1;
        assert_eq!(stun_mapped(&bad_cookie, &TID), None);
        let cut = response(&TID, &[MAPPED_V4]);
        assert_eq!(stun_mapped(&cut[..cut.len() - 1], &TID), None);
        assert_eq!(stun_mapped(&cut[..19], &TID), None);
    }

    pub(crate) fn ref_meta() -> Meta {
        let mut m = Meta {
            nonce: [0; 16],
            obfs: [0; 32],
        };
        for (i, b) in m.nonce.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        for (i, b) in m.obfs.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        m
    }

    #[test]
    fn punch_packets_read_the_reference_encoder_and_round_trip() {
        let meta = ref_meta();
        let hello = hex::decode("04f70ca39eb8d2ceacf89e8e83197aa1c59fe359d5c76ebc41298439c3d50a76443e9da26759276578b2ba7becf24b296a").unwrap();
        let ack =
            hex::decode("ed0e959916aa88f9809571743a6d3a00bf3a9049e764c79968dae53f635a0ebb26aa")
                .unwrap();
        assert_eq!(decode_punch(&hello, &meta).unwrap(), HELLO);
        assert_eq!(decode_punch(&ack, &meta).unwrap(), ACK);
        let mut other = meta;
        other.nonce[15] ^= 1;
        assert_eq!(
            decode_punch(&ack, &other).unwrap_err().to_string(),
            "nonce mismatch"
        );
        let mut other = meta;
        other.obfs[0] ^= 1;
        assert_eq!(
            decode_punch(&ack, &other).unwrap_err().to_string(),
            "magic mismatch"
        );
        assert_eq!(
            decode_punch(&ack[..32], &meta).unwrap_err().to_string(),
            "packet too short"
        );
        assert_eq!(
            decode_punch(&[0u8; 1058], &meta).unwrap_err().to_string(),
            "packet too long"
        );
        let mut lens = std::collections::HashSet::new();
        for kind in [HELLO, ACK].repeat(20) {
            let p = encode_punch(kind, &meta);
            assert!((33..=1057).contains(&p.len()), "{}", p.len());
            lens.insert(p.len());
            assert_eq!(decode_punch(&p, &meta).unwrap(), kind);
        }
        assert!(lens.len() > 1);
        assert_ne!(
            encode_punch(HELLO, &meta)[..8],
            encode_punch(HELLO, &meta)[..8]
        );
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn punch_candidates_dedupe_and_widen_predictable_nat_ports() {
        assert_eq!(
            candidates(&[
                sa("1.1.1.1:1000"),
                sa("1.1.1.1:0"),
                sa("1.1.1.1:1000"),
                sa("[2001:db8::1]:9")
            ]),
            [sa("1.1.1.1:1000"), sa("[2001:db8::1]:9")]
        );
        let got = candidates(&[
            sa("1.1.1.1:1003"),
            sa("1.1.1.1:1000"),
            sa("2.2.2.2:10"),
            sa("2.2.2.2:15"),
        ]);
        let want: Vec<SocketAddr> = [
            "1.1.1.1:1003",
            "1.1.1.1:1000",
            "2.2.2.2:10",
            "2.2.2.2:15",
            "1.1.1.1:1001",
            "1.1.1.1:1002",
            "1.1.1.1:1004",
            "1.1.1.1:1005",
            "1.1.1.1:1006",
            "1.1.1.1:1007",
        ]
        .iter()
        .map(|s| sa(s))
        .collect();
        assert_eq!(got, want);
        let spread: Vec<SocketAddr> = (0..11)
            .map(|i| sa(&format!("3.3.3.3:{}", 1000 + 4 * i)))
            .collect();
        assert_eq!(candidates(&spread).len(), 11 + 32);
        assert_eq!(
            candidates(&[sa("4.4.4.4:65533"), sa("4.4.4.4:65534")]),
            [
                sa("4.4.4.4:65533"),
                sa("4.4.4.4:65534"),
                sa("4.4.4.4:65535")
            ]
        );
        assert_eq!(
            candidates(&[sa("[2001:db8::1]:10"), sa("[2001:db8::1]:11")]).len(),
            2
        );
    }

    #[test]
    fn host_port_splits_like_go() {
        assert_eq!(
            split_host_port("[2001:db8::1]:5"),
            Some(("2001:db8::1", "5"))
        );
        assert_eq!(split_host_port("[2001:db8::1]"), None);
        assert_eq!(split_host_port("2001:db8::1"), None);
        assert_eq!(split_host_port("a.test:5"), Some(("a.test", "5")));
        assert_eq!(split_host_port("a.test"), None);
    }

    #[tokio::test]
    async fn stun_servers_resolve_like_the_reference() {
        let opts = DialOptions::default();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            resolve_stun(
                &s(&[
                    "1.2.3.4",
                    "[2001:db8::1]:5349",
                    "5.6.7.8:19302",
                    "::ffff:9.9.9.9"
                ]),
                &opts,
                true,
                false
            )
            .await
            .unwrap(),
            [sa("1.2.3.4:3478"), sa("5.6.7.8:19302"), sa("9.9.9.9:3478")]
        );
        assert_eq!(
            resolve_stun(&s(&["1.2.3.4", "2001:db8::1"]), &opts, false, true)
                .await
                .unwrap(),
            [sa("[2001:db8::1]:3478")]
        );
        assert_eq!(
            resolve_stun(&s(&["1.2.3.4"]), &opts, false, true)
                .await
                .unwrap_err()
                .to_string(),
            "no STUN servers resolved"
        );
        assert_eq!(
            resolve_stun(&s(&["1.2.3.4:x"]), &opts, true, true)
                .await
                .unwrap_err()
                .to_string(),
            "resolve STUN port: x: strconv.ParseUint: parsing \"x\": invalid syntax"
        );
    }

    struct Strategies(std::sync::Mutex<Vec<String>>);

    impl ibbur_proto::DomainResolver for Strategies {
        fn resolve_host<'a>(
            &'a self,
            _host: &'a str,
            _server_tag: Option<&'a str>,
            strategy: Option<&'a str>,
        ) -> ibbur_proto::BoxFuture<'a, Result<Vec<IpAddr>>> {
            self.0.lock().unwrap().push(strategy.unwrap().into());
            Box::pin(async { Ok(vec!["192.0.2.1".parse()?, "2001:db8::1".parse()?]) })
        }
    }

    #[tokio::test]
    async fn stun_names_are_asked_only_for_the_families_in_use() {
        let seen = std::sync::Arc::new(Strategies(Default::default()));
        let slot: std::sync::Arc<dyn ibbur_proto::DomainResolver> = seen.clone();
        let opts = DialOptions {
            domain_resolver: Some(std::sync::Arc::new(std::sync::RwLock::new(Some(slot)))),
            domain_strategy: Some("prefer_ipv6".into()),
            ..DialOptions::default()
        };
        for (v4, v6) in [(true, false), (false, true), (true, true)] {
            let servers = ["stun.test:3478".to_string()];
            resolve_stun(&servers, &opts, v4, v6).await.unwrap();
        }
        assert_eq!(
            *seen.0.lock().unwrap(),
            ["ipv4_only", "ipv6_only", "prefer_ipv6"]
        );
    }

    pub(crate) async fn stun_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut b = [0u8; 1500];
            while let Ok((n, from)) = s.recv_from(&mut b).await {
                if n < 20 {
                    continue;
                }
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&b[8..20]);
                let SocketAddr::V4(v4) = from else { continue };
                let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
                attr.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
                let ip = v4.ip().octets();
                let cookie = [0x21, 0x12, 0xa4, 0x42];
                attr.extend((0..4).map(|i| ip[i] ^ cookie[i]));
                let _ = s.send_to(&response(&tid, &[SOFTWARE, &attr]), from).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn discovery_learns_the_mapped_address_or_gives_up() {
        let (stun, _task) = stun_server().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(
            discover(&sock, &[stun, stun]).await.unwrap(),
            [sock.local_addr().unwrap()]
        );
        assert_eq!(
            discover(&sock, &[]).await.unwrap_err().to_string(),
            "no STUN servers"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_without_answers_retries_then_fails() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = silent.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = tokio::time::Instant::now();
        let e = discover(&sock, &[to]).await.unwrap_err();
        assert_eq!(e.to_string(), "no STUN responses received");
        assert!(
            start.elapsed() >= Duration::from_millis(6500),
            "{:?}",
            start.elapsed()
        );
        let mut b = [0u8; 64];
        let mut tids = std::collections::HashSet::new();
        for _ in 0..3 {
            let (n, _) = silent.recv_from(&mut b).await.unwrap();
            assert_eq!(n, 20);
            tids.insert(b[8..20].to_vec());
        }
        assert_eq!(tids.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_resends_only_to_servers_that_did_not_answer() {
        let answering = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = (
            answering.local_addr().unwrap(),
            silent.local_addr().unwrap(),
        );
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = sock.local_addr().unwrap();
        let replier = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let mut n = 0;
            while let Ok(Ok((_, from))) =
                tokio::time::timeout(Duration::from_secs(20), answering.recv_from(&mut b)).await
            {
                n += 1;
                let mut tid = [0u8; 12];
                tid.copy_from_slice(&b[8..20]);
                let SocketAddr::V4(v4) = from else { continue };
                let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
                attr.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
                let ip = v4.ip().octets();
                attr.extend((0..4).map(|i| ip[i] ^ COOKIE[i]));
                let _ = answering.send_to(&response(&tid, &[&attr]), from).await;
            }
            n
        });
        assert_eq!(discover(&sock, &[to.0, to.1]).await.unwrap(), [me]);
        assert_eq!(replier.await.unwrap(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn establish_names_every_family_that_found_nothing() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut r = realm("http://127.0.0.1:1");
        r.stun_servers = vec![silent.local_addr().unwrap().to_string()];
        assert_eq!(
            r.establish(&DialOptions::default())
                .await
                .unwrap_err()
                .to_string(),
            "realm STUN discovery: (v4: no STUN responses received | v6: no STUN servers)"
        );
    }

    #[tokio::test]
    async fn punch_answers_hello_with_ack_and_names_the_peer() {
        let meta = ref_meta();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let me = sock.local_addr().unwrap();
        let to = peer.local_addr().unwrap();
        let side = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let (n, from) = peer.recv_from(&mut b).await.unwrap();
            assert_eq!(from, me);
            assert_eq!(decode_punch(&b[..n], &meta).unwrap(), HELLO);
            peer.send_to(&encode_punch(ACK ^ 0x10, &meta), me)
                .await
                .unwrap();
            peer.send_to(b"noise", me).await.unwrap();
            peer.send_to(&encode_punch(HELLO, &meta), me).await.unwrap();
            loop {
                let (n, _) = peer.recv_from(&mut b).await.unwrap();
                if decode_punch(&b[..n], &meta).unwrap() == ACK {
                    break;
                }
            }
        });
        assert_eq!(punch(&sock, &[to], &meta).await.unwrap(), to);
        tokio::time::timeout(Duration::from_secs(5), side)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn punch_gives_up_after_ten_seconds() {
        let meta = ref_meta();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = tokio::time::Instant::now();
        let e = punch(&sock, &[silent.local_addr().unwrap()], &meta)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "punch timeout: context deadline exceeded");
        assert_eq!(start.elapsed().as_secs(), 10);
        let mut b = [0u8; 2048];
        let mut hellos = 0;
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(1), silent.recv_from(&mut b)).await
        {
            assert_eq!(decode_punch(&b[..n], &meta).unwrap(), HELLO);
            hellos += 1;
        }
        assert!((99..=101).contains(&hellos), "{hellos}");
        assert_eq!(
            punch(&sock, &[sa("1.1.1.1:0")], &meta)
                .await
                .unwrap_err()
                .to_string(),
            "no compatible peer addresses"
        );
    }

    pub(crate) async fn control_server(
        replies: Vec<String>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/base/", l.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut c, _) = l.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                loop {
                    let n = c.read(&mut b).await.unwrap();
                    buf.extend_from_slice(&b[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .map_or(0, |v| v.parse::<usize>().unwrap());
                        if body.len() >= len {
                            seen.push(text);
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                c.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });
        (url, task)
    }

    pub(crate) fn http_reply(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn realm(url: &str) -> Realm {
        Realm {
            server_url: url.trim_end_matches('/').to_string(),
            token: "tok".into(),
            realm_id: "r/id 1".into(),
            stun_servers: vec![],
            ip_version: 0,
            port_mapping: None,
            control: DialOptions::default(),
            security: StreamSecurity::None,
        }
    }

    #[tokio::test]
    async fn connect_posts_the_offer_and_reads_the_answer() {
        let peer_nonce = "00112233445566778899aabbccddeeff";
        let peer_obfs = "ff".repeat(32);
        let ok = http_reply(
            "200 OK",
            &format!(
                r#"{{"addresses":["5.6.7.8:9","[2001:db8::2]:10"],"nonce":"{peer_nonce}","obfs":"{peer_obfs}"}}"#
            ),
        );
        let (url, task) = control_server(vec![
            ok,
            http_reply(
                "202 Accepted",
                &format!(r#"{{"addresses":[],"nonce":"{peer_nonce}","obfs":"{peer_obfs}"}}"#),
            ),
            http_reply("403 Forbidden", r#"{"error":"forbidden","message":"nope"}"#),
            http_reply("429 Too Many Requests", r#"{"error":"slow_down"}"#),
            http_reply("200 OK", r#"{"addresses":[],"nonce":"0011","obfs":""}"#),
        ])
        .await;
        let r = realm(&url);
        let meta = ref_meta();
        let (addrs, got) = r
            .connect(&[sa("1.2.3.4:5"), sa("[2001:db8::1]:6")], &meta)
            .await
            .unwrap();
        assert_eq!(addrs, [sa("5.6.7.8:9"), sa("[2001:db8::2]:10")]);
        assert_eq!(hex::encode(got.nonce), peer_nonce);
        assert_eq!(got.obfs, [0xff; 32]);
        assert!(r.connect(&[], &meta).await.is_ok());
        let err = |r: Result<(Vec<SocketAddr>, Meta)>| r.unwrap_err().to_string();
        assert_eq!(
            err(r.connect(&[], &meta).await),
            "connect: control 403/forbidden: nope"
        );
        assert_eq!(
            err(r.connect(&[], &meta).await),
            "connect: control 429/slow_down"
        );
        assert_eq!(
            err(r.connect(&[], &meta).await),
            "decode connect response metadata: invalid nonce length: 2"
        );
        let seen = task.await.unwrap();
        let first = &seen[0];
        let (head, body) = first.split_once("\r\n\r\n").unwrap();
        let mut lines = head.lines();
        assert_eq!(
            lines.next().unwrap(),
            "POST /base/v1/r%2Fid%201/connect HTTP/1.1"
        );
        let headers: Vec<&str> = lines.collect();
        for want in [
            "Authorization: Bearer tok",
            "Content-Type: application/json",
            &format!("Content-Length: {}", body.len()),
        ] {
            assert!(headers.contains(&want), "{headers:?}");
        }
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"addresses": ["1.2.3.4:5", "[2001:db8::1]:6"], "nonce": hex::encode(meta.nonce), "obfs": hex::encode(meta.obfs)})
        );
    }

    #[tokio::test]
    async fn establish_discovers_offers_and_punches_through() {
        let (stun, _stun_task) = stun_server().await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let peer_meta = ref_meta();
        let answer = http_reply(
            "200 OK",
            &format!(
                r#"{{"addresses":["{peer_addr}","[2001:db8::9]:1"],"nonce":"{}","obfs":"{}"}}"#,
                hex::encode(peer_meta.nonce),
                hex::encode(peer_meta.obfs)
            ),
        );
        let (url, control) = control_server(vec![answer]).await;
        let mut r = realm(&url);
        r.stun_servers = vec![stun.to_string()];
        r.ip_version = 4;
        let side = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let (n, from) = peer.recv_from(&mut b).await.unwrap();
            assert_eq!(decode_punch(&b[..n], &peer_meta).unwrap(), HELLO);
            peer.send_to(&encode_punch(HELLO, &peer_meta), from)
                .await
                .unwrap();
            loop {
                let (n, f) = peer.recv_from(&mut b).await.unwrap();
                if f == from && decode_punch(&b[..n], &peer_meta).ok() == Some(ACK) {
                    break;
                }
            }
            peer.send_to(b"after", from).await.unwrap();
            from
        });
        let got = tokio::time::timeout(
            Duration::from_secs(10),
            r.establish(&DialOptions::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got.peer, peer_addr);
        let sock = got.sock;
        let from = tokio::time::timeout(Duration::from_secs(5), side)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sock.local_addr().unwrap().port(), from.port());
        assert_eq!(sock.peer_addr().unwrap(), peer_addr);
        let offer = &control.await.unwrap()[0];
        let body: serde_json::Value =
            serde_json::from_str(offer.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            body["addresses"],
            serde_json::json!([format!("127.0.0.1:{}", from.port())])
        );
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut b = [0u8; 16];
        loop {
            let n = sock.recv(&mut b).unwrap();
            if &b[..n] == b"after" {
                break;
            }
        }
    }

    #[tokio::test]
    async fn establish_reports_each_failed_stage() {
        let mut r = realm("http://127.0.0.1:1");
        r.ip_version = 4;
        r.stun_servers = vec!["::1".into()];
        assert_eq!(
            r.establish(&DialOptions::default())
                .await
                .unwrap_err()
                .to_string(),
            "resolve STUN servers: no STUN servers resolved"
        );
        let (stun, _t) = stun_server().await;
        r.stun_servers = vec![stun.to_string()];
        let (url, _c) = control_server(vec![http_reply(
            "404 Not Found",
            r#"{"error":"not_found"}"#,
        )])
        .await;
        r.server_url = url.trim_end_matches('/').to_string();
        assert_eq!(
            r.establish(&DialOptions::default())
                .await
                .unwrap_err()
                .to_string(),
            "realm connect: connect: control 404/not_found"
        );
        let (url, _c) = control_server(vec![http_reply(
            "200 OK",
            &format!(
                r#"{{"addresses":["[2001:db8::9]:1"],"nonce":"{}","obfs":"{}"}}"#,
                "00".repeat(16),
                "00".repeat(32)
            ),
        )])
        .await;
        r.server_url = url.trim_end_matches('/').to_string();
        assert_eq!(
            r.establish(&DialOptions::default())
                .await
                .unwrap_err()
                .to_string(),
            "realm punch: v4: no compatible peer addresses"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_control_server_fails_the_dial() {
        let (stun, _stun) = stun_server().await;
        let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut r = realm(&format!("http://{}", control.local_addr().unwrap()));
        r.stun_servers = vec![stun.to_string()];
        r.ip_version = 4;
        let start = tokio::time::Instant::now();
        let e = r.establish(&DialOptions::default()).await.unwrap_err();
        assert_eq!(e.to_string(), "realm connect: context deadline exceeded");
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    async fn mapped_realm(
        reply: String,
    ) -> (Realm, portmap::tests::Igd, impl Future<Output = String>) {
        let (igd, net) = portmap::tests::Igd::start(
            &["urn:schemas-upnp-org:device:WANConnectionDevice:1"],
            "urn:schemas-upnp-org:service:WANIPConnection:1",
        )
        .await;
        let (url, control) = control_server(vec![reply]).await;
        let mut r = realm(&url);
        r.ip_version = 4;
        r.port_mapping = Some(portmap::tests::options(net));
        (r, igd, async move { control.await.unwrap().remove(0) })
    }

    async fn answering_peer() -> (String, tokio::task::JoinHandle<()>) {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let meta = ref_meta();
        let answer = http_reply(
            "200 OK",
            &format!(
                r#"{{"addresses":["{}"],"nonce":"{}","obfs":"{}"}}"#,
                peer.local_addr().unwrap(),
                hex::encode(meta.nonce),
                hex::encode(meta.obfs)
            ),
        );
        let side = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((_, from)) = peer.recv_from(&mut b).await {
                let _ = peer.send_to(&encode_punch(HELLO, &meta), from).await;
            }
        });
        (answer, side)
    }

    fn offered(request: &str) -> Vec<String> {
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        serde_json::from_value(body["addresses"].clone()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn the_mapped_address_joins_the_offer_and_lives_with_the_socket() {
        let (stun, _stun) = stun_server().await;
        let (answer, _peer) = answering_peer().await;
        let (mut r, igd, offer) = mapped_realm(answer).await;
        r.stun_servers = vec![stun.to_string()];
        let got = r.establish(&DialOptions::default()).await.unwrap();
        let port = got.sock.local_addr().unwrap().port();
        assert_eq!(igd.arg(0, "NewInternalPort"), port.to_string());
        let mapped = format!("203.0.113.7:{}", igd.arg(0, "NewExternalPort"));
        assert_eq!(
            offered(&offer.await),
            [format!("127.0.0.1:{port}"), mapped.clone()]
        );
        assert_eq!(got.mapping.as_ref().unwrap().external, sa(&mapped));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(igd.calls.lock().unwrap().len(), 1);
        drop(got);
        igd.called(2).await;
        assert!(igd.calls.lock().unwrap()[1].contains("#DeletePortMapping"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_mapped_address_that_stun_also_saw_is_offered_once() {
        let (answer, _peer) = answering_peer().await;
        let (mut r, igd, offer) = mapped_realm(answer).await;
        let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        r.stun_servers = vec![stun.local_addr().unwrap().to_string()];
        let seen = igd.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (_, from) = stun.recv_from(&mut b).await.unwrap();
            let port: u16 = seen.arg(0, "NewExternalPort").parse().unwrap();
            let tid: [u8; 12] = b[8..20].try_into().unwrap();
            let mut attr = vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
            attr.extend_from_slice(&(port ^ 0x2112).to_be_bytes());
            attr.extend([203, 0, 113, 7].iter().zip(COOKIE).map(|(a, c)| a ^ c));
            stun.send_to(&response(&tid, &[&attr]), from).await.unwrap();
        });
        r.establish(&DialOptions::default()).await.unwrap();
        assert_eq!(
            offered(&offer.await),
            [format!("203.0.113.7:{}", igd.arg(0, "NewExternalPort"))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_mapping_is_dropped_when_only_ipv6_works() {
        let Ok(peer) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let stun = UdpSocket::bind("[::1]:0").await.unwrap();
        let meta = ref_meta();
        let answer = http_reply(
            "200 OK",
            &format!(
                r#"{{"addresses":["{}"],"nonce":"{}","obfs":"{}"}}"#,
                peer.local_addr().unwrap(),
                hex::encode(meta.nonce),
                hex::encode(meta.obfs)
            ),
        );
        let (mut r, igd, offer) = mapped_realm(answer).await;
        r.ip_version = 0;
        r.stun_servers = vec![stun.local_addr().unwrap().to_string()];
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            let (_, from) = stun.recv_from(&mut b).await.unwrap();
            let tid: [u8; 12] = b[8..20].try_into().unwrap();
            let reply = response(&tid, &[MAPPED_V4]);
            stun.send_to(&reply, from).await.unwrap();
            let (_, from) = peer.recv_from(&mut b).await.unwrap();
            let _ = peer.send_to(&encode_punch(HELLO, &meta), from).await;
        });
        let got = r.establish(&DialOptions::default()).await.unwrap();
        assert!(got.peer.is_ipv6());
        assert!(got.mapping.is_none());
        assert_eq!(offered(&offer.await).len(), 1);
        igd.called(2).await;
        assert!(igd.calls.lock().unwrap()[1].contains("#DeletePortMapping"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_offer_removes_the_mapping() {
        let (stun, _stun) = stun_server().await;
        let refusal = http_reply("403 Forbidden", r#"{"error":"forbidden"}"#);
        let (mut r, igd, _offer) = mapped_realm(refusal).await;
        r.stun_servers = vec![stun.to_string()];
        let e = r.establish(&DialOptions::default()).await.unwrap_err();
        assert_eq!(
            e.to_string(),
            "realm connect: connect: control 403/forbidden"
        );
        igd.called(2).await;
        assert!(igd.calls.lock().unwrap()[1].contains("#DeletePortMapping"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_mapping_does_not_stop_the_dial() {
        let (stun, _stun) = stun_server().await;
        let (answer, _peer) = answering_peer().await;
        let (mut r, igd, offer) = mapped_realm(answer).await;
        r.stun_servers = vec![stun.to_string()];
        *igd.refused.lock().unwrap() = 3;
        let got = r.establish(&DialOptions::default()).await.unwrap();
        assert!(got.mapping.is_none());
        assert_eq!(
            offered(&offer.await),
            [got.sock.local_addr().unwrap().to_string()]
        );
    }
}
