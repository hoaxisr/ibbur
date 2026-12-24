use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use ibbur_proto::{BoxFuture, LogId, Network, ProxyStream, TargetAddr};
use ibbur_router::ResolveRequest;

use crate::relay::{
    Answers, BROKEN_UPLOAD_LINGER, InboundRuntime, Planned, TcpPlan, Tracked, dial_upstream,
    handle_hijacked_tcp_dns, log_inbound, log_refusal, plan_tcp, resolve, track,
};

const RING_CAP: usize = 64 * 1024;
const UP_CAP: usize = 65535;
const RTO_MIN: Duration = Duration::from_millis(200);
const RTO_MAX: Duration = Duration::from_millis(1000);
const SYN_ACK_RTO: Duration = Duration::from_millis(500);
const SYN_ACK_RTO_LAST: Duration = Duration::from_secs(8);
const VNET_LEN: usize = 10;
const GSO_MAX: usize = 16384;
const IDLE: Duration = Duration::from_secs(120);
const PROBE_EVERY: Duration = Duration::from_secs(30);
const SHRINK_AFTER: Duration = Duration::from_secs(5);
const EARLY_DATA_WAIT: Duration = Duration::from_millis(50);
const FLOW_CAPACITY: usize = 16384;
pub(crate) const TICK: Duration = Duration::from_millis(50);
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

type Key = (SocketAddr, SocketAddr);

pub(crate) struct Ready {
    ids: Mutex<Vec<u32>>,
    pub(crate) notify: Notify,
}

struct FlowWaker {
    id: u32,
    ready: Arc<Ready>,
}

impl Wake for FlowWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.ready
            .ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(self.id);
        self.ready.notify.notify_one();
    }
}

#[derive(Clone)]
pub(crate) struct Opts {
    pub tag: String,
    pub dns_hijack: Vec<IpAddr>,
    pub udp_timeout: Duration,
    pub udp_nat_max: usize,
}

enum Conn {
    Waiting(Pin<Box<tokio::time::Sleep>>),
    Resolving(Box<ResolveRequest>, BoxFuture<'static, Vec<IpAddr>>),
    Dialing(BoxFuture<'static, Result<ProxyStream>>),
    Open(ProxyStream),
}

struct Flow {
    log: LogId,
    key: Key,
    conn: Conn,
    held: bool,
    early: Option<Pin<Box<tokio::time::Sleep>>>,
    waker: Waker,
    rcv_nxt: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    synack_acked: bool,
    client_win: u32,
    wscale: u8,
    ring: Vec<u8>,
    mss: usize,
    live: Liveness,
    probe_win: bool,
    start: usize,
    end: usize,
    up: Vec<u8>,
    out_eof: bool,
    fin_sent: bool,
    fin_acked: bool,
    client_fin: bool,
    shut: bool,
    broken: Option<Instant>,
    dup_acks: u8,
    rto: Duration,
    rto_at: Option<Instant>,
    ack_due: bool,
    last_win: u16,
    dead: bool,
    stat: Option<Tracked>,
    sniff_from: Instant,
    sniff_until: Option<Instant>,
    answers: Answers,
}

impl Flow {
    fn our_win(&self) -> u16 {
        (UP_CAP - self.up.len().min(UP_CAP)) as u16
    }
}

struct Tx {
    fd: i32,
}

impl Tx {
    #[allow(clippy::too_many_arguments)]
    fn send(
        &mut self,
        key: &Key,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        opts: &[u8],
        data: &[u8],
        mss: usize,
    ) {
        let mut h = [0u8; 80];
        let n = header(&mut h, key, seq, ack, flags, win, opts, data, true);
        let gso = data.len() > mss;
        let ipl = ip_len(key);
        let mut v = [0u8; VNET_LEN];
        v[0] = 1;
        v[1] = match (gso, ipl) {
            (false, _) => 0,
            (true, 20) => 1,
            (true, _) => 4,
        };
        v[2..4].copy_from_slice(&(n as u16).to_ne_bytes());
        v[4..6].copy_from_slice(&(if gso { mss as u16 } else { 0 }).to_ne_bytes());
        v[6..8].copy_from_slice(&(ipl as u16).to_ne_bytes());
        v[8..10].copy_from_slice(&16u16.to_ne_bytes());
        let iov = [
            libc::iovec {
                iov_base: v.as_mut_ptr().cast(),
                iov_len: VNET_LEN,
            },
            libc::iovec {
                iov_base: h.as_mut_ptr().cast(),
                iov_len: n,
            },
            libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            },
        ];
        // SAFETY: every iovec points at a live buffer of the stated length for the duration of the call.
        unsafe {
            libc::writev(self.fd, iov.as_ptr(), if data.is_empty() { 2 } else { 3 });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn header(
    h: &mut [u8; 80],
    key: &Key,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    opts: &[u8],
    data: &[u8],
    partial: bool,
) -> usize {
    let (client, remote) = (key.0, key.1);
    let thl = 20 + opts.len();
    let tcp_len = thl + data.len();
    let mut ph = [0u8; 40];
    let (ip_len, ph) = match (client.ip(), remote.ip()) {
        (IpAddr::V4(c), IpAddr::V4(r)) => {
            h[0] = 0x45;
            h[1] = 0;
            h[2..4].copy_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
            h[4..6].fill(0);
            h[6] = 0x40;
            h[7] = 0;
            h[8] = 64;
            h[9] = 6;
            h[10..12].fill(0);
            h[12..16].copy_from_slice(&r.octets());
            h[16..20].copy_from_slice(&c.octets());
            let ipc = fold(sum(&h[..20], 0));
            h[10..12].copy_from_slice(&ipc.to_ne_bytes());
            ph[0..4].copy_from_slice(&r.octets());
            ph[4..8].copy_from_slice(&c.octets());
            ph[9] = 6;
            ph[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            (20, &ph[..12])
        }
        (c, r) => {
            let c = ipv6(c);
            let r = ipv6(r);
            h[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            h[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            h[6] = 6;
            h[7] = 64;
            h[8..24].copy_from_slice(&r.octets());
            h[24..40].copy_from_slice(&c.octets());
            ph[0..32].copy_from_slice(&h[8..40]);
            ph[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            ph[39] = 6;
            (40, &ph[..])
        }
    };
    let t = &mut h[ip_len..ip_len + thl];
    t[0..2].copy_from_slice(&remote.port().to_be_bytes());
    t[2..4].copy_from_slice(&client.port().to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = ((thl / 4) as u8) << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&win.to_be_bytes());
    t[16..20].fill(0);
    t[20..thl].copy_from_slice(opts);
    let c = if partial {
        !fold(sum(ph, 0))
    } else {
        fold(sum(data, sum(t, sum(ph, 0))))
    };
    t[16..18].copy_from_slice(&c.to_ne_bytes());
    ip_len + thl
}

fn ipv6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

fn our_mss(mtu: usize, key: &Key) -> usize {
    mtu.saturating_sub(ip_len(key) + 20).max(536)
}

fn ip_len(key: &Key) -> usize {
    if key.0.is_ipv6() { 40 } else { 20 }
}

fn sum(d: &[u8], mut s: u64) -> u64 {
    let mut w = d.chunks_exact(4);
    for c in &mut w {
        s += u64::from(u32::from_ne_bytes([c[0], c[1], c[2], c[3]]));
    }
    let r = w.remainder();
    if r.len() >= 2 {
        s += u64::from(u16::from_ne_bytes([r[0], r[1]]));
    }
    if r.len() % 2 == 1 {
        s += u64::from(u16::from_ne_bytes([r[r.len() - 1], 0]));
    }
    s
}

fn fold(mut s: u64) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

struct Seg<'a> {
    key: Key,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    wscale: Option<u8>,
    mss: Option<u16>,
    data: &'a [u8],
}

#[derive(Debug, PartialEq)]
enum Live {
    Ok,
    Probe,
    Dead,
}

struct Liveness {
    heard: Instant,
    probed: Option<Instant>,
    probes: u8,
}

impl Liveness {
    fn new(now: Instant) -> Self {
        Self {
            heard: now,
            probed: None,
            probes: 0,
        }
    }
    fn heard(&mut self, now: Instant) {
        *self = Self::new(now);
    }
    fn check(&mut self, now: Instant) -> Live {
        if now.duration_since(self.heard) < IDLE {
            return Live::Ok;
        }
        if self
            .probed
            .is_some_and(|p| now.duration_since(p) < PROBE_EVERY)
        {
            return Live::Ok;
        }
        if self.probes >= 3 {
            return Live::Dead;
        }
        self.probes += 1;
        self.probed = Some(now);
        Live::Probe
    }
}

#[cfg(fuzzing)]
pub(crate) fn fuzz_parse(p: &[u8]) -> bool {
    parse(p).is_some()
}

fn parse(p: &[u8]) -> Option<Seg<'_>> {
    let (src, dst, t) = match p.first()? >> 4 {
        4 => {
            if p.len() < 40 || p[9] != 6 {
                return None;
            }
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
            if ihl < 20 || total < ihl + 20 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
                IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
                &p[ihl..total],
            )
        }
        6 => {
            if p.len() < 60 || p[6] != 6 {
                return None;
            }
            let total = (40 + usize::from(u16::from_be_bytes([p[4], p[5]]))).min(p.len());
            if total < 60 {
                return None;
            }
            let a: [u8; 16] = p[8..24].try_into().ok()?;
            let b: [u8; 16] = p[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(a)),
                IpAddr::V6(Ipv6Addr::from(b)),
                &p[40..total],
            )
        }
        _ => return None,
    };
    let doff = usize::from(t[12] >> 4) * 4;
    if doff < 20 || doff > t.len() {
        return None;
    }
    let mut wscale = None;
    let mut mss = None;
    let mut o = 20;
    while o < doff {
        match t[o] {
            0 => break,
            1 => o += 1,
            k => {
                if o + 1 >= doff {
                    break;
                }
                let l = usize::from(t[o + 1]).max(2);
                if k == 3 && l == 3 && o + 2 < doff {
                    wscale = Some(t[o + 2].min(14));
                }
                if k == 2 && l == 4 && o + 3 < doff {
                    mss = Some(u16::from_be_bytes([t[o + 2], t[o + 3]]));
                }
                o += l;
            }
        }
    }
    Some(Seg {
        key: (
            SocketAddr::new(src, u16::from_be_bytes([t[0], t[1]])),
            SocketAddr::new(dst, u16::from_be_bytes([t[2], t[3]])),
        ),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        win: u16::from_be_bytes([t[14], t[15]]),
        wscale,
        mss,
        data: &t[doff..],
    })
}

pub(crate) struct Engine {
    raw: i32,
    mtu: usize,
    opts: Opts,
    rt: Arc<InboundRuntime>,
    ready: Arc<Ready>,
    flows: HashMap<u32, Flow>,
    by_key: HashMap<Key, u32>,
    next_id: u32,
    iss_key: std::hash::RandomState,
    touched: Vec<u32>,
}

impl Engine {
    pub(crate) fn new(raw: i32, mtu: usize, opts: Opts, rt: Arc<InboundRuntime>) -> Self {
        Self {
            raw,
            mtu,
            opts,
            rt,
            ready: Arc::new(Ready {
                ids: Mutex::new(Vec::new()),
                notify: Notify::new(),
            }),
            flows: HashMap::new(),
            by_key: HashMap::new(),
            next_id: 1,
            iss_key: std::hash::RandomState::new(),
            touched: Vec::new(),
        }
    }

    pub(crate) fn existing(&mut self, ip: &[u8]) -> bool {
        let Some(s) = parse(ip) else { return false };
        let Some(&id) = self.by_key.get(&s.key) else {
            return false;
        };
        self.segment(id, &s);
        true
    }

    fn segment(&mut self, id: u32, s: &Seg<'_>) {
        if s.flags & SYN != 0 && s.flags & ACK == 0 {
            return;
        }
        let Some(f) = self.flows.get_mut(&id) else {
            return;
        };
        if s.flags & RST != 0 {
            self.by_key.remove(&s.key);
            self.flows.remove(&id);
            return;
        }
        if f.held {
            return;
        }
        f.live.heard(Instant::now());
        on_segment(f, s);
        self.touched.push(id);
    }

    pub(crate) fn busy(&self) -> bool {
        !self.flows.is_empty()
    }

    pub(crate) fn ready(&self) -> Arc<Ready> {
        Arc::clone(&self.ready)
    }

    pub(crate) fn woken(&mut self) {
        self.touched
            .append(&mut self.ready.ids.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub(crate) fn packet(&mut self, ip: &[u8]) {
        let Some(s) = parse(ip) else { return };
        let mss = our_mss(self.mtu, &s.key);
        let mut tx = Tx { fd: self.raw };
        if s.flags & SYN != 0 && s.flags & ACK == 0 {
            if self.by_key.contains_key(&s.key) {
                return;
            }
            if self.flows.len() >= FLOW_CAPACITY && !self.evict() {
                return;
            }
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let iss = std::hash::BuildHasher::hash_one(&self.iss_key, (s.key, id)) as u32;
            let waker = Waker::from(Arc::new(FlowWaker {
                id,
                ready: Arc::clone(&self.ready),
            }));
            let log = LogId::new();
            let (peer, dst, tag) = (s.key.0, s.key.1, &self.opts.tag);
            log.sync_scope(|| {
                if self.opts.dns_hijack.contains(&dst.ip()) {
                    log::info!("inbound/tun[{tag}]: inbound DNS connection from {peer}");
                } else {
                    log_inbound("tun", tag, peer, &TargetAddr::Ip(dst), None);
                }
            });
            self.flows.insert(
                id,
                Flow {
                    log,
                    key: s.key,
                    conn: Conn::Waiting(Box::pin(tokio::time::sleep(EARLY_DATA_WAIT))),
                    held: true,
                    early: None,
                    sniff_from: Instant::now(),
                    sniff_until: None,
                    answers: Answers::default(),
                    waker,
                    rcv_nxt: s.seq.wrapping_add(1),
                    iss,
                    snd_una: iss,
                    snd_nxt: iss.wrapping_add(1),
                    synack_acked: false,
                    client_win: u32::from(s.win),
                    wscale: s.wscale.unwrap_or(0),
                    ring: Vec::new(),
                    mss: s.mss.map_or(536, usize::from).clamp(64, mss),
                    live: Liveness::new(Instant::now()),
                    probe_win: false,
                    start: 0,
                    end: 0,
                    up: Vec::new(),
                    out_eof: false,
                    fin_sent: false,
                    fin_acked: false,
                    client_fin: false,
                    shut: false,
                    broken: None,
                    dup_acks: 0,
                    rto: SYN_ACK_RTO,
                    rto_at: None,
                    ack_due: false,
                    last_win: 0,
                    dead: false,
                    stat: None,
                },
            );
            self.by_key.insert(s.key, id);
            self.touched.push(id);
            return;
        }
        let Some(&id) = self.by_key.get(&s.key) else {
            if s.flags & RST == 0 {
                let seq = if s.flags & ACK != 0 { s.ack } else { 0 };
                let ack = s.seq.wrapping_add(s.data.len() as u32);
                tx.send(&s.key, seq, ack, RST | ACK, 0, &[], &[], mss);
            }
            return;
        };
        self.segment(id, &s);
    }

    fn evict(&mut self) -> bool {
        let victim = self
            .flows
            .iter()
            .take(64)
            .find(|(_, f)| f.dead)
            .or_else(|| self.flows.iter().take(64).find(|(_, f)| !f.synack_acked))
            .map(|(&id, _)| id);
        let Some(f) = victim.and_then(|id| self.flows.remove(&id)) else {
            return false;
        };
        self.by_key.remove(&f.key);
        true
    }

    pub(crate) fn tick(&mut self) {
        let now = Instant::now();
        let mtu = self.mtu;
        let mut gone = Vec::new();
        for (id, f) in self.flows.iter_mut() {
            if f.stat.as_ref().is_some_and(|c| c.is_closed())
                || f.broken
                    .is_some_and(|t| now.duration_since(t) >= BROKEN_UPLOAD_LINGER)
            {
                f.dead = true;
                self.touched.push(*id);
            }
            if f.rto_at.is_some_and(|t| t <= now) {
                f.snd_nxt = f.snd_una;
                if f.fin_sent && !f.fin_acked {
                    f.fin_sent = false;
                }
                f.rto *= 2;
                if f.synack_acked {
                    f.rto = f.rto.min(RTO_MAX);
                } else if f.rto > SYN_ACK_RTO_LAST {
                    f.dead = true;
                }
                f.rto_at = None;
                f.probe_win = true;
                self.touched.push(*id);
            }
            let mut tx = Tx { fd: self.raw };
            let mss = our_mss(mtu, &f.key);
            match f.live.check(now) {
                Live::Ok => {}
                Live::Probe => {
                    let win = f.our_win();
                    tx.send(
                        &f.key,
                        f.snd_una.wrapping_sub(1),
                        f.rcv_nxt,
                        ACK,
                        win,
                        &[],
                        &[],
                        mss,
                    )
                }
                Live::Dead => {
                    tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                    gone.push(*id);
                }
            }
            if f.start == f.end
                && f.up.is_empty()
                && !f.ring.is_empty()
                && now.duration_since(f.live.heard) > SHRINK_AFTER
            {
                f.ring = Vec::new();
                f.start = 0;
                f.end = 0;
                f.up = Vec::new();
            }
        }
        for id in gone {
            if let Some(f) = self.flows.remove(&id) {
                self.by_key.remove(&f.key);
            }
        }
    }

    pub(crate) fn flush(&mut self) {
        self.touched.sort_unstable();
        self.touched.dedup();
        for id in std::mem::take(&mut self.touched) {
            let Some(f) = self.flows.get_mut(&id) else {
                continue;
            };
            let mut tx = Tx { fd: self.raw };
            drive(f, &mut tx, our_mss(self.mtu, &f.key), &self.rt, &self.opts);
            if f.dead || (f.fin_acked && f.client_fin && f.shut) {
                self.by_key.remove(&f.key);
                self.flows.remove(&id);
            }
        }
    }
}

fn on_segment(f: &mut Flow, s: &Seg<'_>) {
    if s.flags & ACK != 0 {
        if !f.synack_acked {
            if s.ack == f.iss.wrapping_add(1) {
                f.synack_acked = true;
                f.snd_una = s.ack;
                f.snd_nxt = s.ack;
                f.rto_at = None;
                f.rto = RTO_MIN;
            } else {
                return;
            }
        } else if after(s.ack, f.snd_una) && !after(s.ack, f.snd_nxt) {
            let mut acked = s.ack.wrapping_sub(f.snd_una) as usize;
            let data = f.end - f.start;
            if acked > data {
                f.fin_acked = true;
                acked = data;
            }
            f.start += acked;
            if f.start == f.end {
                f.start = 0;
                f.end = 0;
            }
            f.snd_una = s.ack;
            f.dup_acks = 0;
            f.rto = RTO_MIN;
            f.rto_at = if f.snd_una == f.snd_nxt {
                None
            } else {
                Some(Instant::now() + f.rto)
            };
        } else if s.ack == f.snd_una && s.data.is_empty() && f.snd_nxt != f.snd_una {
            f.dup_acks += 1;
            if f.dup_acks == 3 {
                f.snd_nxt = f.snd_una;
                if f.fin_sent && !f.fin_acked {
                    f.fin_sent = false;
                }
            }
        }
        f.client_win = u32::from(s.win) << f.wscale;
    }
    if !s.data.is_empty() {
        if s.seq == f.rcv_nxt && !f.client_fin {
            let take = s.data.len().min(UP_CAP - f.up.len());
            f.up.extend_from_slice(&s.data[..take]);
            f.rcv_nxt = f.rcv_nxt.wrapping_add(take as u32);
        }
        f.ack_due = true;
    }
    if s.flags & FIN != 0 && s.seq.wrapping_add(s.data.len() as u32) == f.rcv_nxt && !f.client_fin {
        f.rcv_nxt = f.rcv_nxt.wrapping_add(1);
        f.client_fin = true;
        f.ack_due = true;
    }
}

enum Dial {
    Go(Conn),
    Wait(Duration),
    Refuse,
    Silence,
}

fn sleep_until(at: Instant, cx: &mut Context<'_>) -> Conn {
    let mut s = Box::pin(tokio::time::sleep_until(at.into()));
    let _ = s.as_mut().poll(cx);
    Conn::Waiting(s)
}

fn send_synack(f: &mut Flow, tx: &mut Tx, mss: usize) {
    if f.rto_at.is_some() {
        return;
    }
    let mss_opt = (mss as u16).to_be_bytes();
    let opts = [2, 4, mss_opt[0], mss_opt[1], 1, 3, 3, 0];
    let win = UP_CAP as u16;
    tx.send(&f.key, f.iss, f.rcv_nxt, SYN | ACK, win, &opts, &[], mss);
    f.rto_at = Some(Instant::now() + f.rto);
}

fn dial(f: &mut Flow, rt: &Arc<InboundRuntime>, o: &Opts, expired: bool) -> Dial {
    let peer = f.key.0;
    let target = TargetAddr::Ip(f.key.1);
    let log = f.log;
    let plan = if o.dns_hijack.contains(&f.key.1.ip()) {
        let dns = rt.dns.clone();
        Ok(Planned::Ready(dns.map_or(TcpPlan::Reject, TcpPlan::Dns)))
    } else {
        log.sync_scope(|| plan_tcp(rt, &o.tag, None, peer, target, &f.up, expired, &f.answers))
    };
    match plan {
        Err(e) => {
            log::debug!("tun tcp {} -> {} error: {e:#}", f.key.0, f.key.1);
            Dial::Refuse
        }
        Ok(Planned::Wait(limit)) => Dial::Wait(limit),
        Ok(Planned::Resolve(req)) => {
            let found = log.sync_scope(|| resolve(rt, &req, peer.ip(), Network::Tcp));
            Dial::Go(Conn::Resolving(req, Box::pin(log.scope(found))))
        }
        Ok(Planned::Ready(TcpPlan::Drop)) if f.held => Dial::Silence,
        Ok(Planned::Ready(TcpPlan::Reject | TcpPlan::Drop)) => Dial::Refuse,
        Ok(Planned::Ready(TcpPlan::Dns(dns))) => {
            let (ours, theirs) = tokio::io::duplex(UP_CAP);
            tokio::spawn(log.scope(async move {
                let _ = handle_hijacked_tcp_dns(theirs, Vec::new(), &dns, peer.ip()).await;
            }));
            Dial::Go(Conn::Dialing(Box::pin(async move {
                Ok(Box::new(ours) as ProxyStream)
            })))
        }
        Ok(Planned::Ready(TcpPlan::Dial(d))) => {
            f.stat = Some(track(rt, "tcp", "tun", &o.tag, peer, &d.target, &d.dec));
            Dial::Go(Conn::Dialing(Box::pin(log.scope(dial_upstream(rt, &d)))))
        }
    }
}

fn send_ack(f: &mut Flow, tx: &mut Tx, mss: usize) {
    let win = f.our_win();
    if f.ack_due || (win > f.last_win && win - f.last_win >= 4096) {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, ACK, win, &[], &[], mss);
        f.ack_due = false;
        f.last_win = win;
    }
}

fn drive(f: &mut Flow, tx: &mut Tx, mss: usize, rt: &Arc<InboundRuntime>, o: &Opts) {
    if f.dead {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
        return;
    }
    if !f.held && !f.synack_acked {
        send_synack(f, tx, mss);
        return;
    }
    let waker = f.waker.clone();
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Conn::Resolving(req, found) = &mut f.conn {
            let Poll::Ready(ips) = found.as_mut().poll(&mut cx) else {
                if !f.held {
                    send_ack(f, tx, mss);
                }
                return;
            };
            f.answers.add(req, ips);
            f.sniff_from = Instant::now();
            f.conn = sleep_until(f.sniff_from, &mut cx);
        }
        let Conn::Waiting(sleep) = &mut f.conn else {
            break;
        };
        if !f.held {
            let fired = sleep.as_mut().poll(&mut cx).is_ready();
            if f.up.is_empty() && !f.client_fin && !fired {
                return;
            }
        }
        let now = Instant::now();
        let expired =
            f.client_fin || f.up.len() >= UP_CAP || f.sniff_until.is_some_and(|t| now >= t);
        match dial(f, rt, o, expired) {
            Dial::Go(c) => f.conn = c,
            Dial::Wait(_) if f.held => {
                f.held = false;
                f.sniff_from = Instant::now();
                f.conn = sleep_until(f.sniff_from + EARLY_DATA_WAIT, &mut cx);
                send_synack(f, tx, mss);
                return;
            }
            Dial::Wait(limit) => {
                let until = f.sniff_from + limit;
                if f.sniff_until != Some(until) {
                    f.sniff_until = Some(until);
                    f.conn = sleep_until(until, &mut cx);
                    continue;
                }
                send_ack(f, tx, mss);
                return;
            }
            Dial::Silence => {
                f.dead = true;
                return;
            }
            Dial::Refuse => {
                f.dead = true;
                tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                return;
            }
        }
    }
    if let Conn::Dialing(fut) = &mut f.conn {
        match fut.as_mut().poll(&mut cx) {
            Poll::Pending => {
                if !f.held {
                    send_ack(f, tx, mss);
                }
                return;
            }
            Poll::Ready(Err(e)) => {
                log::debug!("tun tcp {} -> {} error: {e:#}", f.key.0, f.key.1);
                tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
                f.dead = true;
                return;
            }
            Poll::Ready(Ok(st)) => f.conn = Conn::Open(st),
        }
        if f.held {
            f.held = false;
            f.early = Some(Box::pin(tokio::time::sleep(EARLY_DATA_WAIT)));
            send_synack(f, tx, mss);
            return;
        }
    }
    if let Some(wait) = &mut f.early {
        let fired = wait.as_mut().poll(&mut cx).is_ready();
        if f.up.is_empty() && !f.client_fin && !fired {
            return;
        }
        f.early = None;
    }
    let Conn::Open(st) = &mut f.conn else { return };
    while !f.up.is_empty() && f.broken.is_none() {
        match Pin::new(&mut *st).poll_write(&mut cx, &f.up) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
                f.broken = Some(Instant::now());
            }
            Poll::Ready(Ok(n)) => {
                f.up.drain(..n);
                if let Some(c) = &f.stat {
                    rt.stats.add_upload(c, n as u64);
                }
            }
            Poll::Pending => break,
        }
    }
    if f.up.is_empty() && f.client_fin && !f.shut {
        match Pin::new(&mut *st).poll_shutdown(&mut cx) {
            Poll::Ready(_) => f.shut = true,
            Poll::Pending => {}
        }
    }
    let _ = Pin::new(&mut *st).poll_flush(&mut cx);
    if !f.out_eof && f.ring.is_empty() {
        f.ring = vec![0u8; RING_CAP];
    }
    while !f.out_eof {
        if f.end == RING_CAP && f.start > 0 {
            f.ring.copy_within(f.start..f.end, 0);
            f.end -= f.start;
            f.start = 0;
        }
        if f.end == RING_CAP {
            break;
        }
        let mut rb = ReadBuf::new(&mut f.ring[f.end..]);
        match Pin::new(&mut *st).poll_read(&mut cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    f.out_eof = true;
                } else {
                    f.end += n;
                    if let Some(c) = &f.stat {
                        rt.stats.add_download(c, n as u64);
                    }
                }
            }
            Poll::Ready(Err(e)) => {
                f.log.sync_scope(|| log_refusal(&e));
                f.broken.get_or_insert_with(Instant::now);
                f.out_eof = true;
            }
            Poll::Pending => break,
        }
    }
    if f.broken.is_some() && f.out_eof && f.start == f.end {
        f.dead = true;
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, RST | ACK, 0, &[], &[], mss);
        return;
    }
    let win = f.our_win();
    loop {
        let inflight = f.snd_nxt.wrapping_sub(f.snd_una) as usize;
        let unsent = (f.end - f.start).saturating_sub(inflight);
        let room = if f.client_win == 0 && f.probe_win {
            1
        } else {
            (f.client_win as usize).saturating_sub(inflight)
        };
        f.probe_win = false;
        let n = unsent.min(room).min(GSO_MAX);
        if n == 0 {
            break;
        }
        let off = f.start + inflight;
        let flags = if n == unsent { ACK | PSH } else { ACK };
        tx.send(
            &f.key,
            f.snd_nxt,
            f.rcv_nxt,
            flags,
            win,
            &[],
            &f.ring[off..off + n],
            f.mss,
        );
        f.snd_nxt = f.snd_nxt.wrapping_add(n as u32);
        f.ack_due = false;
        f.last_win = win;
        if f.rto_at.is_none() {
            f.rto_at = Some(Instant::now() + f.rto);
        }
    }
    let inflight = f.snd_nxt.wrapping_sub(f.snd_una) as usize;
    if f.client_win == 0 && inflight == 0 && f.end > f.start && f.rto_at.is_none() {
        f.rto_at = Some(Instant::now() + f.rto);
    }
    let all_sent = inflight == f.end - f.start;
    if f.out_eof && all_sent && !f.fin_sent && f.broken.is_none() {
        tx.send(&f.key, f.snd_nxt, f.rcv_nxt, FIN | ACK, win, &[], &[], mss);
        f.snd_nxt = f.snd_nxt.wrapping_add(1);
        f.fin_sent = true;
        f.ack_due = false;
        f.last_win = win;
        if f.rto_at.is_none() {
            f.rto_at = Some(Instant::now() + f.rto);
        }
    }
    send_ack(f, tx, mss);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn be_sum(d: &[u8]) -> u32 {
        d.chunks(2)
            .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
            .sum()
    }

    fn be_ok(s: u32) -> bool {
        let mut s = s;
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        s == 0xffff
    }

    #[test]
    fn built_segments_carry_valid_ip_and_tcp_checksums() {
        let key = (
            "192.0.2.201:40000".parse().unwrap(),
            "198.51.100.7:9000".parse().unwrap(),
        );
        for len in [0usize, 1, 2, 3, 5, 1460] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let opts = if len == 0 {
                vec![2, 4, 5, 0xb4, 1, 3, 3, 0]
            } else {
                vec![]
            };
            let mut h = [0u8; 80];
            let n = header(
                &mut h,
                &key,
                0xfedc_ba98,
                0x0123_4567,
                ACK | PSH,
                4321,
                &opts,
                &data,
                false,
            );
            assert_eq!(n, 40 + opts.len());
            assert!(be_ok(be_sum(&h[..20])));
            let mut seg = h[20..n].to_vec();
            seg.extend_from_slice(&data);
            let pseudo = be_sum(&[198, 51, 100, 7, 192, 0, 2, 201]) + 6 + seg.len() as u32;
            assert!(be_ok(pseudo + be_sum(&seg)), "len {len}");
            let mut hp = [0u8; 80];
            header(
                &mut hp,
                &key,
                0xfedc_ba98,
                0x0123_4567,
                ACK | PSH,
                4321,
                &opts,
                &data,
                true,
            );
            let mut done = hp[20..n].to_vec();
            done.extend_from_slice(&data);
            let fin = fold(sum(&done, 0));
            done[16..18].copy_from_slice(&fin.to_ne_bytes());
            assert_eq!(done, seg, "partial len {len}");
            let pkt = [&h[..n], &data[..]].concat();
            let p = parse(&pkt).unwrap();
            assert_eq!(
                (p.key, p.seq, p.ack, p.win, p.data),
                ((key.1, key.0), 0xfedc_ba98, 0x0123_4567, 4321, &data[..])
            );
        }
    }

    #[tokio::test]
    async fn syn_ack_isns_are_unpredictable_across_engines_and_flows() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let engine = || {
            let rt = Arc::new(InboundRuntime {
                router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
                outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
                dns: None,
                stats: ibbur_proto::StatsRegistry::new(),
            });
            let opts = Opts {
                tag: "tun-in".into(),
                dns_hijack: Vec::new(),
                udp_timeout: Duration::from_secs(300),
                udp_nat_max: 1024,
            };
            Engine::new(-1, 1500, opts, rt)
        };
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let iss = |e: &mut Engine, port: u16| {
            let src = SocketAddr::new(IpAddr::from([10, 0, 0, 2]), port);
            let mut h = [0u8; 80];
            let len = header(&mut h, &(dst, src), 1000, 0, SYN, 65535, &[], &[], false);
            e.packet(&h[..len]);
            e.flows[&e.by_key[&(src, dst)]].iss
        };
        let (mut a, mut b) = (engine(), engine());
        let first = [iss(&mut a, 40000), iss(&mut b, 40000)];
        assert_ne!(first[0], first[1]);
        let mut seen: Vec<u32> = (40001..40009).map(|p| iss(&mut a, p)).collect();
        seen.push(first[0]);
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 9);
        let src = SocketAddr::new(IpAddr::from([10, 0, 0, 2]), 40000);
        let old = a.by_key.remove(&(src, dst)).unwrap();
        a.flows.remove(&old);
        assert_ne!(iss(&mut a, 40000), first[0]);
    }

    #[tokio::test]
    async fn the_flow_table_is_capped_like_the_reference() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let opts = Opts {
            tag: "tun-in".into(),
            dns_hijack: Vec::new(),
            udp_timeout: Duration::from_secs(300),
            udp_nat_max: 1024,
        };
        let mut e = Engine::new(-1, 1500, opts, rt);
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let syn = |e: &mut Engine, n: u32| {
            let src = SocketAddr::new(
                IpAddr::from((0x0a00_0000u32 | (n >> 16)).to_be_bytes()),
                n as u16,
            );
            let mut h = [0u8; 80];
            let len = header(&mut h, &(dst, src), 1000, 0, SYN, 65535, &[], &[], false);
            e.packet(&h[..len]);
            e.by_key.contains_key(&(src, dst))
        };
        for n in 0..FLOW_CAPACITY as u32 + 100 {
            assert!(syn(&mut e, n));
        }
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        assert_eq!(e.by_key.len(), FLOW_CAPACITY);
        for f in e.flows.values_mut() {
            f.synack_acked = true;
        }
        assert!(!syn(&mut e, 900_000));
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        let victim = *e.flows.keys().next().unwrap();
        e.flows.get_mut(&victim).unwrap().dead = true;
        assert!(syn(&mut e, 900_001));
        assert!(!e.flows.contains_key(&victim));
        assert_eq!(e.flows.len(), FLOW_CAPACITY);
        assert_eq!(e.by_key.len(), FLOW_CAPACITY);
    }

    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::io::AsRawFd;
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Peer {
        fd: AsyncFd<OwnedFd>,
        key: Key,
    }

    struct Got {
        vnet: [u8; VNET_LEN],
        seq: u32,
        ack: u32,
        flags: u8,
        mss: Option<u16>,
        data: Vec<u8>,
    }

    impl Peer {
        async fn send(&self, seq: u32, ack: u32, flags: u8, win: u16, opts: &[u8], data: &[u8]) {
            let mut h = [0u8; 80];
            let n = header(
                &mut h,
                &(self.key.1, self.key.0),
                seq,
                ack,
                flags,
                win,
                opts,
                data,
                false,
            );
            let pkt = [&[0u8; VNET_LEN][..], &h[..n], data].concat();
            let w = unsafe { libc::write(self.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            assert_eq!(w as usize, pkt.len());
        }

        async fn recv(&self, wait: Duration) -> Option<Got> {
            let mut b = vec![0u8; 70000];
            let n = tokio::time::timeout(wait, async {
                loop {
                    let mut g = self.fd.readable().await.unwrap();
                    let n =
                        unsafe { libc::read(self.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                    if n > 0 {
                        return n as usize;
                    }
                    g.clear_ready();
                }
            })
            .await
            .ok()?;
            let s = parse(&b[VNET_LEN..n]).unwrap();
            assert_eq!(s.key, (self.key.1, self.key.0));
            Some(Got {
                vnet: b[..VNET_LEN].try_into().unwrap(),
                seq: s.seq,
                ack: s.ack,
                flags: s.flags,
                mss: s.mss,
                data: s.data.to_vec(),
            })
        }

        async fn until(&self, what: impl Fn(&Got) -> bool) -> Got {
            let end = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let left = end.saturating_duration_since(tokio::time::Instant::now());
                let g = self
                    .recv(left)
                    .await
                    .expect("no matching segment from the loop");
                if what(&g) {
                    return g;
                }
            }
        }
    }

    async fn start(listen: SocketAddr) -> Peer {
        start_with(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            listen,
        )
        .await
        .0
    }

    async fn start_with(cfg: &str, listen: SocketAddr) -> (Peer, Arc<InboundRuntime>) {
        let cfg = ibbur_proto::Config::from_json_str(cfg).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: cfg
                .dns
                .as_ref()
                .map(|d| Arc::new(ibbur_router::DnsServer::from_config(d, None, None).unwrap())),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        (spawn(Arc::clone(&rt), listen), rt)
    }

    fn spawn(rt: Arc<InboundRuntime>, listen: SocketAddr) -> Peer {
        spawn_with(rt, listen, Vec::new())
    }

    fn spawn_with(rt: Arc<InboundRuntime>, listen: SocketAddr, dns_hijack: Vec<IpAddr>) -> Peer {
        spawn_opts(
            rt,
            listen,
            Opts {
                tag: "tun-in".into(),
                dns_hijack,
                udp_timeout: Duration::from_secs(300),
                udp_nat_max: 1024,
            },
        )
    }

    fn spawn_opts(rt: Arc<InboundRuntime>, listen: SocketAddr, opts: Opts) -> Peer {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: fds[0] is a fresh socketpair end owned only by this AsyncFd.
        let ours = unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fds[0])) }.unwrap();
        tokio::spawn(crate::tun::serve(ours, 1500, opts, rt));
        Peer {
            // SAFETY: fds[1] is a fresh socketpair end owned only by this AsyncFd.
            fd: unsafe { AsyncFd::register(OwnedFd::from_raw_fd(fds[1])) }.unwrap(),
            key: (
                if listen.is_ipv6() {
                    "[fd00::1]:40000"
                } else {
                    "192.0.2.1:40000"
                }
                .parse()
                .unwrap(),
                listen,
            ),
        }
    }

    struct Fixed {
        to: SocketAddr,
        seen: Mutex<Vec<TargetAddr>>,
    }

    impl ibbur_proto::Outbound for Fixed {
        fn tag(&self) -> &str {
            "fixed"
        }
        fn kind(&self) -> &'static str {
            "fixed"
        }
        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            self.seen.lock().unwrap().push(target.clone());
            Box::pin(async move {
                Ok(Box::new(tokio::net::TcpStream::connect(self.to).await?) as ProxyStream)
            })
        }
    }

    fn fixed_rt(to: SocketAddr) -> (Arc<InboundRuntime>, Arc<Fixed>) {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"fixed"}],"route":{"final":"fixed"}}"#,
        )
        .unwrap();
        let fixed = Arc::new(Fixed {
            to,
            seen: Mutex::new(Vec::new()),
        });
        let ob: ibbur_proto::OutboundRef = fixed.clone();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_entries(vec![("fixed".into(), ob)]),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        (rt, fixed)
    }

    struct Tunnel(Mutex<Option<tokio::sync::oneshot::Receiver<ibbur_proto::L3Channel>>>);

    impl ibbur_proto::Outbound for Tunnel {
        fn tag(&self) -> &str {
            "tunnel"
        }
        fn kind(&self) -> &'static str {
            "tunnel"
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async { anyhow::bail!("l3 only") })
        }
        fn supports_l3(&self) -> bool {
            true
        }
        fn l3_families(&self) -> (bool, bool) {
            (true, true)
        }
        fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<ibbur_proto::L3Channel>> {
            let opened = self.0.lock().unwrap().take().unwrap();
            Box::pin(async move { Ok(opened.await?) })
        }
    }

    #[tokio::test]
    async fn ipv6_fragments_of_a_client_pass_a_tunnel_with_a_smaller_mtu() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"tunnel"}],"route":{"final":"tunnel"}}"#,
        )
        .unwrap();
        let (open, opened) = tokio::sync::oneshot::channel();
        let ob: ibbur_proto::OutboundRef = Arc::new(Tunnel(Mutex::new(Some(opened))));
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_entries(vec![("tunnel".into(), ob)]),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let peer = spawn(rt, "[2001:db8::1]:443".parse().unwrap());
        let body: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let datagram = |data: &[u8]| {
            let (from, to) = peer.key;
            crate::tun::build_ip_udp_packet(from.ip(), from.port(), to.ip(), to.port(), data)
                .unwrap()
        };
        let send = |pkt: &[u8]| {
            let pkt = [&[0u8; VNET_LEN][..], pkt].concat();
            let w = unsafe { libc::write(peer.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            assert_eq!(w as usize, pkt.len());
        };
        let fragments = || ibbur_outbound::frag::split(datagram(&body), 1280);

        fragments().iter().for_each(|f| send(f));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (tx, mut sent) = tokio::sync::mpsc::channel(16);
        let (_replies, rx) = tokio::sync::mpsc::channel(1);
        let info = ibbur_proto::L3TunnelInfo {
            local_v4: None,
            local_v6: Some("fd01::2".parse().unwrap()),
            mtu: 1380,
            nat_port_min: 40_000,
            nat_port_max: 40_999,
        };
        assert!(open.send(ibbur_proto::L3Channel { info, tx, rx }).is_ok());
        let mut join = ibbur_outbound::frag::Defrag::default();
        for round in 0..2 {
            if round == 1 {
                send(&datagram(&[1; 1400]));
                fragments().iter().for_each(|f| send(f));
            }
            let whole = loop {
                let f = within(sent.recv()).await.unwrap();
                assert!(f.len() <= 1380 && f[6] == 44);
                if let Some(whole) = join.push(&f, Instant::now()) {
                    break whole;
                }
            };
            let nat = u16::from_be_bytes([whole[40], whole[41]]);
            let expected = crate::tun::build_ip_udp_packet(
                "fd01::2".parse().unwrap(),
                nat,
                peer.key.1.ip(),
                443,
                &body,
            );
            assert_eq!(whole, expected.unwrap());
        }
        let mut b = [0u8; 2048];
        let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
        assert_eq!((n > 0, b[VNET_LEN + 6], b[VNET_LEN + 40]), (true, 58, 2));
        let more = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
        assert!(more < 0);
    }

    struct Prepared(Mutex<Option<ProxyStream>>);

    impl ibbur_proto::Outbound for Prepared {
        fn tag(&self) -> &str {
            "prepared"
        }
        fn kind(&self) -> &'static str {
            "prepared"
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            let st = self.0.lock().unwrap().take().unwrap();
            Box::pin(async move { Ok(st) })
        }
    }

    pub(crate) fn prepared_runtime(st: ProxyStream) -> Arc<InboundRuntime> {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"prepared"}],"route":{"final":"prepared"}}"#,
        )
        .unwrap();
        let ob: ibbur_proto::OutboundRef = Arc::new(Prepared(Mutex::new(Some(st))));
        Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_entries(vec![(
                "prepared".into(),
                ob,
            )]),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        })
    }

    fn prepared_peer(st: ProxyStream) -> Peer {
        spawn(prepared_runtime(st), "192.0.2.9:80".parse().unwrap())
    }

    fn broken_upload_peer() -> (Peer, tokio::io::DuplexStream) {
        let (origin, upstream) = tokio::io::duplex(4096);
        let st = crate::relay::tests::WritesFail(upstream);
        (prepared_peer(Box::new(st)), origin)
    }

    async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("timed out")
    }

    async fn open(peer: &Peer, opts: &[u8], win: u16) -> (u32, u32) {
        peer.send(1000, 0, SYN, 65535, opts, &[]).await;
        let sa = peer.until(|g| g.flags & SYN != 0).await;
        let ours = if peer.key.0.is_ipv6() { 1440 } else { 1460 };
        assert_eq!((sa.ack, sa.mss), (1001, Some(ours)));
        peer.send(1001, sa.seq.wrapping_add(1), ACK, win, &[], &[])
            .await;
        (1001, sa.seq.wrapping_add(1))
    }

    #[tokio::test]
    async fn segments_are_cut_to_the_mss_the_client_announced() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(&[7u8; 8000]).await.unwrap();
            c
        });
        open(&peer, &[2, 4, 0x02, 0x18], 65535).await;
        let _c = within(srv).await.unwrap();
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert!(d.data.len() > 536);
        assert_eq!(d.vnet[1], 1);
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 536);
    }

    #[tokio::test]
    async fn without_an_mss_option_the_rfc_default_is_used() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(&[7u8; 8000]).await.unwrap();
            c
        });
        open(&peer, &[], 65535).await;
        let _c = within(srv).await.unwrap();
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 536);
    }

    #[tokio::test]
    async fn a_closed_window_is_probed_until_it_opens() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(b"hello").await.unwrap();
            c
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 0).await;
        let _c = within(srv).await.unwrap();
        let p = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((p.seq, p.data.as_slice()), (sseq, &b"h"[..]));
        peer.send(cseq, sseq, ACK, 65535, &[], &[]).await;
        let mut got = Vec::new();
        while got.len() < 5 {
            let d = peer.until(|g| !g.data.is_empty()).await;
            if d.seq == sseq.wrapping_add(got.len() as u32) {
                got.extend_from_slice(&d.data);
            }
        }
        assert_eq!(got, b"hello");
    }

    #[tokio::test]
    async fn upload_reaches_the_server_in_order() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = vec![0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            b
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let a = peer.until(|g| g.ack == cseq.wrapping_add(3)).await;
        assert_eq!(a.flags & ACK, ACK);
        assert_eq!(within(srv).await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn an_answer_sent_before_the_upload_broke_is_delivered_then_reset() {
        let (peer, mut origin) = broken_upload_peer();
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::io::AsyncWriteExt::write_all(&mut origin, b"413")
            .await
            .unwrap();
        drop(origin);
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(
            (d.data.as_slice(), d.seq, d.flags & RST),
            (&b"413"[..], sseq, 0)
        );
        assert!(peer.recv(Duration::from_millis(100)).await.is_none());
        let end = sseq.wrapping_add(3);
        peer.send(cseq.wrapping_add(3), end, ACK, 65535, &[], &[])
            .await;
        let r = peer.until(|g| g.flags & RST != 0).await;
        assert_eq!((r.seq, r.data.len()), (end, 0));
    }

    #[tokio::test]
    async fn bytes_read_before_an_upstream_reset_are_sent_before_the_reset() {
        let down = tokio::io::AsyncReadExt::chain(&b"413"[..], crate::relay::tests::ReadsFail);
        let peer = prepared_peer(Box::new(tokio::io::join(down, tokio::io::sink())));
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let d = peer
            .until(|g| !g.data.is_empty() || g.flags & RST != 0)
            .await;
        assert_eq!((d.data.as_slice(), d.flags & RST), (&b"413"[..], 0));
        let end = sseq.wrapping_add(3);
        peer.send(cseq.wrapping_add(3), end, ACK, 65535, &[], &[])
            .await;
        assert_eq!(peer.until(|g| g.flags & RST != 0).await.seq, end);
    }

    #[tokio::test]
    async fn a_refusal_after_the_dial_is_logged_with_the_flow_id() {
        crate::relay::tests::captured_logs();
        let down = crate::relay::tests::Refuses("tun flow");
        let peer = prepared_peer(Box::new(tokio::io::join(down, tokio::io::sink())));
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        peer.until(|g| g.flags & RST != 0).await;
        let ids = crate::relay::tests::refusals("tun flow");
        let from = format!("inbound connection from {}", peer.key.0);
        let opened = crate::relay::tests::logged(log::Level::Info, &from);
        assert_eq!(ids.len(), 1);
        assert!(
            opened
                .iter()
                .filter_map(|m| crate::relay::tests::split_prefix(m))
                .any(|(id, _)| id == ids[0])
        );
    }

    #[tokio::test]
    async fn a_broken_upload_resets_the_client_when_the_upstream_stays_silent() {
        let (peer, _origin) = broken_upload_peer();
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        peer.until(|g| g.flags & RST != 0).await;
    }

    #[test]
    fn a_silent_flow_is_probed_then_dropped_and_an_answer_keeps_it() {
        let t0 = Instant::now();
        let mut l = Liveness::new(t0);
        assert_eq!(l.check(t0 + IDLE - Duration::from_secs(1)), Live::Ok);
        assert_eq!(l.check(t0 + IDLE), Live::Probe);
        assert_eq!(l.check(t0 + IDLE + Duration::from_secs(1)), Live::Ok);
        assert_eq!(l.check(t0 + IDLE + PROBE_EVERY), Live::Probe);
        l.heard(t0 + IDLE + PROBE_EVERY + Duration::from_secs(1));
        assert_eq!(l.check(t0 + IDLE + PROBE_EVERY * 2), Live::Ok);
        let t1 = t0 + IDLE + PROBE_EVERY + Duration::from_secs(1);
        assert_eq!(l.check(t1 + IDLE), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY * 2), Live::Probe);
        assert_eq!(l.check(t1 + IDLE + PROBE_EVERY * 3), Live::Dead);
    }

    #[tokio::test]
    async fn the_sniffed_http_host_decides_the_route() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"domain":["blocked.test"],"action":"reject"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(
            cseq,
            sseq,
            ACK | PSH,
            65535,
            &[],
            b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n",
        )
        .await;
        peer.until(|g| g.flags & RST != 0).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err()
        );

        let peer = Peer {
            fd: peer.fd,
            key: ("192.0.2.1:40001".parse().unwrap(), peer.key.1),
        };
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let req = b"GET / HTTP/1.1\r\nHost: fine.test\r\n\r\n";
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], req).await;
        let (mut c, _) = within(l.accept()).await.unwrap();
        let mut b = vec![0u8; req.len()];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, req);
    }

    #[tokio::test]
    async fn a_client_hello_split_over_two_segments_is_sniffed_whole() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"domain":["blocked.test"],"action":"reject"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let ch = crate::sniff::client_hello(Some("blocked.test"));
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &ch[..20])
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        peer.send(cseq + 20, sseq, ACK | PSH, 65535, &[], &ch[20..])
            .await;
        peer.until(|g| g.flags & RST != 0).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), l.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_silent_client_is_dialed_when_the_sniff_time_is_already_over() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff","timeout":"10ms"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        within(l.accept()).await.unwrap();
    }

    #[tokio::test]
    async fn a_silent_client_is_dialed_once_the_sniff_timeout_passes() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff","timeout":"400ms"}],"final":"direct"}}"#;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, _rt) = start_with(cfg, l.local_addr().unwrap()).await;
        let t0 = Instant::now();
        open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        within(l.accept()).await.unwrap();
        let waited = t0.elapsed();
        assert!(waited >= Duration::from_millis(350), "{waited:?}");
    }

    async fn refused(peer: &Peer) {
        peer.send(1000, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[])
            .await;
        let g = within(peer.recv(Duration::from_secs(5))).await.unwrap();
        assert_eq!((g.flags & (SYN | RST | ACK), g.ack), (RST | ACK, 1001));
    }

    #[tokio::test]
    async fn a_client_is_refused_before_the_handshake_by_a_rule_or_a_closed_port() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap();
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"ip_cidr":["127.0.0.0/8"],"action":"reject"}],"final":"direct"}}"#;
        refused(&start_with(cfg, to).await.0).await;
        let (rt, fake) = fake_rt("gone.test", r#"[{"action":"resolve"}]"#);
        refused(&spawn(rt, SocketAddr::new(fake, to.port()))).await;
        drop(l);
        refused(&start(to).await).await;
    }

    async fn refused_udp(peer: &Peer, to: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
        send_udp(peer, peer.key.0, to, data);
        let mut b = vec![0u8; 2000];
        let n = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await
        .ok()?;
        Some(b[VNET_LEN..n].to_vec())
    }

    #[tokio::test]
    async fn a_rejected_datagram_is_answered_with_port_unreachable_and_a_dropped_one_is_not() {
        let rules = r#"[{"network":"udp","port":[7],"action":"reject","method":"drop"},{"network":"udp","action":"reject"}]"#;
        let v4 = spawn(udp_rt(rules), "192.0.2.9:9".parse().unwrap());
        for _ in 0..2 {
            let r = refused_udp(&v4, v4.key.1, b"ping").await.unwrap();
            assert_eq!(
                (r[9], &r[12..16], &r[16..20]),
                (1, &[192, 0, 2, 9][..], &[192, 0, 2, 1][..])
            );
            assert_eq!(&r[20..22], &[3, 3]);
            assert_eq!(fold(sum(&r[..20], 0)), 0);
            assert_eq!(fold(sum(&r[20..], 0)), 0);
            let quoted = &r[28..];
            assert_eq!(
                (quoted[9], &quoted[12..16], &quoted[16..20]),
                (17, &[192, 0, 2, 1][..], &[192, 0, 2, 9][..])
            );
            assert_eq!(&quoted[20..24], &[0x9c, 0x40, 0, 9]);
        }
        assert!(
            refused_udp(&v4, "192.0.2.9:7".parse().unwrap(), b"ping")
                .await
                .is_none()
        );
        assert!(
            refused_udp(&v4, "224.0.0.251:5353".parse().unwrap(), b"ping")
                .await
                .is_none()
        );
        assert!(
            refused_udp(&v4, "255.255.255.255:9".parse().unwrap(), b"ping")
                .await
                .is_none()
        );

        let v6 = spawn(udp_rt(rules), "[2001:db8::9]:9".parse().unwrap());
        let r = refused_udp(&v6, v6.key.1, b"ping").await.unwrap();
        assert_eq!((r[6], &r[40..42]), (58, &[1, 4][..]));
        assert_eq!((&r[8..24], &r[24..40]), (&r[72..88], &r[56..72]));
        let pseudo = (58 + r.len() as u16 - 40).to_be();
        assert_eq!(fold(sum(&r[8..], u64::from(pseudo))), 0);
        assert_eq!(&r[88..92], &[0x9c, 0x40, 0, 9]);
        assert!(
            refused_udp(&v6, "[ff02::fb]:5353".parse().unwrap(), b"ping")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_client_that_never_acks_is_given_up_after_five_syn_acks() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = origin.local_addr().unwrap();
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let opts = Opts {
            tag: "tun-in".into(),
            dns_hijack: Vec::new(),
            udp_timeout: Duration::from_secs(300),
            udp_nat_max: 1024,
        };
        let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let flags = || {
            let mut b = [0u8; 256];
            let n = theirs.recv(&mut b).ok()?;
            Some(parse(&b[VNET_LEN..n]).unwrap().flags)
        };
        let mut e = Engine::new(ours.as_raw_fd(), 1500, opts, Arc::clone(&rt));
        let mut h = [0u8; 80];
        let client = "192.0.2.1:40000".parse().unwrap();
        let n = header(&mut h, &(dst, client), 1000, 0, SYN, 65535, &[], &[], false);
        e.packet(&h[..n]);
        let (mut upstream, _) = within(async {
            loop {
                e.woken();
                e.flush();
                if e.flows.values().any(|f| f.rto_at.is_some()) {
                    break origin.accept().await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        for wait in [500, 1000, 2000, 4000, 8000].map(Duration::from_millis) {
            assert_eq!((flags(), flags()), (Some(SYN | ACK), None));
            let f = e.flows.values_mut().next().unwrap();
            let left = f.rto_at.unwrap() - Instant::now();
            assert!(left <= wait && left > wait - Duration::from_millis(400));
            e.tick();
            e.flush();
            assert_eq!(flags(), None);
            e.flows.values_mut().next().unwrap().rto_at = Some(Instant::now());
            e.tick();
            e.flush();
        }
        assert_eq!((flags(), flags()), (Some(RST | ACK), None));
        assert!(e.flows.is_empty() && e.by_key.is_empty());
        assert!(rt.stats.snapshot().connections.is_empty());
        let read = within(upstream.read(&mut [0u8; 1])).await;
        assert!(matches!(read, Ok(0)));
    }

    #[tokio::test]
    async fn a_dropped_client_gets_no_answer_to_its_syn() {
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"port":[9],"action":"reject","method":"drop"}],"final":"direct"}}"#;
        let (peer, _rt) = start_with(cfg, "127.0.0.1:9".parse().unwrap()).await;
        for _ in 0..2 {
            peer.send(1000, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[])
                .await;
            assert!(peer.recv(Duration::from_millis(200)).await.is_none());
        }
    }

    #[tokio::test]
    async fn a_drop_rule_behind_a_matched_sniff_rule_resets_the_client() {
        for (sniff, port) in [
            (r#"{"action":"sniff"}"#, 25),
            (r#"{"action":"sniff","sniffer":["quic"]}"#, 9),
        ] {
            let cfg = format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
                "route":{{"rules":[{sniff},{{"port":[{port}],"action":"reject","method":"drop"}}],
                "final":"direct"}}}}"#
            );
            let (peer, _rt) = start_with(&cfg, SocketAddr::from(([127, 0, 0, 1], port))).await;
            refused(&peer).await;
        }
    }

    struct Gated {
        dials: Mutex<Vec<tokio::sync::oneshot::Receiver<ProxyStream>>>,
        started: std::sync::atomic::AtomicUsize,
    }

    impl ibbur_proto::Outbound for Gated {
        fn tag(&self) -> &str {
            "gated"
        }
        fn kind(&self) -> &'static str {
            "gated"
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            self.started
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let gate = self.dials.lock().unwrap().pop();
            Box::pin(async move { Ok(gate.expect("a second dial").await?) })
        }
    }

    #[tokio::test]
    async fn the_handshake_waits_for_the_server_and_a_repeated_syn_does_not_dial_again() {
        let (open_gate, gate) = tokio::sync::oneshot::channel();
        let ob = Arc::new(Gated {
            dials: Mutex::new(vec![gate]),
            started: Default::default(),
        });
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"gated"}],"route":{"final":"gated"}}"#,
        )
        .unwrap();
        let entry: ibbur_proto::OutboundRef = ob.clone();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_entries(vec![(
                "gated".into(),
                entry,
            )]),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let peer = spawn(rt, "192.0.2.9:80".parse().unwrap());
        for _ in 0..2 {
            peer.send(1000, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[])
                .await;
            assert!(peer.recv(Duration::from_millis(150)).await.is_none());
        }
        assert_eq!(ob.started.load(std::sync::atomic::Ordering::SeqCst), 1);
        let (ours, mut origin) = tokio::io::duplex(1024);
        assert!(open_gate.send(Box::new(ours) as ProxyStream).is_ok());
        let sa = peer.until(|_| true).await;
        assert_eq!((sa.flags & (SYN | ACK | RST), sa.ack), (SYN | ACK, 1001));
        let seq = sa.seq.wrapping_add(1);
        peer.send(1001, seq, ACK | PSH, 65535, &[], b"abc").await;
        let mut b = [0u8; 3];
        within(origin.read_exact(&mut b)).await.unwrap();
        assert_eq!(&b, b"abc");
    }

    struct Ops(Arc<Mutex<Vec<&'static str>>>);

    impl tokio::io::AsyncRead for Ops {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.0.lock().unwrap().push("read");
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for Ops {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().push("write");
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.0.lock().unwrap().push("flush");
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn the_first_client_bytes_go_out_before_the_first_flush() {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let peer = prepared_peer(Box::new(Ops(Arc::clone(&ops))));
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(ops.lock().unwrap().is_empty());
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(ops.lock().unwrap().first(), Some(&"write"));

        let ops = Arc::new(Mutex::new(Vec::new()));
        let peer = prepared_peer(Box::new(Ops(Arc::clone(&ops))));
        open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(ops.lock().unwrap().first(), Some(&"flush"));
    }

    #[tokio::test]
    async fn a_failed_tun_dial_is_logged_as_an_error_naming_the_outbound() {
        crate::relay::tests::captured_logs();
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = dead.local_addr().unwrap();
        drop(dead);
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"tun-dial-probe"}],
            "route":{"final":"tun-dial-probe"}}"#;
        let (peer, _rt) = start_with(cfg, to).await;
        refused(&peer).await;
        let want =
            format!("connection: open connection to {to} using outbound/direct[tun-dial-probe]: ");
        let id = within(async {
            loop {
                if let Some(id) = crate::relay::tests::logged(log::Level::Error, "tun-dial-probe")
                    .iter()
                    .filter_map(|m| crate::relay::tests::split_prefix(m))
                    .find(|(_, rest)| rest.starts_with(&want))
                    .map(|(id, _)| id)
                {
                    break id;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let inbound: Vec<_> = crate::relay::tests::logged(log::Level::Info, "inbound/tun[tun-in]")
            .iter()
            .filter_map(|m| crate::relay::tests::split_prefix(m).map(|(i, r)| (i, r.to_string())))
            .filter(|(i, _)| *i == id)
            .map(|(_, r)| r)
            .collect();
        assert_eq!(
            inbound,
            vec![
                format!(
                    "inbound/tun[tun-in]: inbound connection from {}",
                    peer.key.0
                ),
                format!("inbound/tun[tun-in]: inbound connection to {to}"),
            ]
        );
    }

    #[tokio::test]
    async fn a_server_that_speaks_first_is_reached_without_client_data() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = start(l.local_addr().unwrap()).await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            c.write_all(b"220 hi").await.unwrap();
            c
        });
        let (_, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((d.seq, d.data.as_slice()), (sseq, &b"220 hi"[..]));
        drop(srv);
    }

    #[tokio::test]
    async fn a_flow_is_listed_with_its_bytes_and_the_api_can_close_it() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, rt) = start_with(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
            l.local_addr().unwrap(),
        )
        .await;
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(b"hello").await.unwrap();
            c
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(d.data, b"hello");
        peer.send(
            cseq.wrapping_add(3),
            sseq.wrapping_add(5),
            ACK,
            65535,
            &[],
            &[],
        )
        .await;
        let _c = within(srv).await.unwrap();
        let snap = rt.stats.snapshot();
        assert_eq!(snap.connections.len(), 1);
        let c = &snap.connections[0];
        assert_eq!(
            (
                c.metadata.conn_type.as_str(),
                c.metadata.source_port.as_str(),
                c.upload,
                c.download
            ),
            ("tun/tun-in", "40000", 3, 5)
        );
        assert_eq!(c.chains, vec!["direct".to_string()]);
        rt.stats.close_all();
        peer.until(|g| g.flags & RST != 0).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(rt.stats.snapshot().connections.is_empty());
    }

    #[tokio::test]
    async fn hijacked_dns_over_tcp_is_answered_by_the_dns_server() {
        let cfg = r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"port":53,"action":"hijack-dns"}],"final":"direct"}}"#;
        let (peer, _rt) = start_with(cfg, "127.0.0.1:53".parse().unwrap()).await;
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03ads\x07blocked\x00\x00\x01\x00\x01");
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &msg).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!(
            usize::from(u16::from_be_bytes([d.data[0], d.data[1]])),
            d.data.len() - 2
        );
        assert_eq!((&d.data[2..4], d.data[5] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    fn dns_rt() -> Arc<InboundRuntime> {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"network":"tcp","action":"reject"}],"final":"direct"}}"#,
        )
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None)
                    .unwrap(),
            )),
            stats: ibbur_proto::StatsRegistry::new(),
        })
    }

    fn hijack_lines(first: &str) -> Vec<String> {
        use crate::relay::tests::{logged, split_prefix};
        let opened = logged(log::Level::Info, first);
        let (id, _) = split_prefix(&opened[0]).unwrap();
        [log::Level::Info, log::Level::Debug]
            .iter()
            .flat_map(|l| logged(*l, ""))
            .filter_map(|m| split_prefix(&m).map(|(i, r)| (i, r.to_string())))
            .filter(|(i, r)| *i == id && (r.contains("inbound") || r.contains("dns: exchange ")))
            .map(|(_, r)| r)
            .collect()
    }

    fn ads_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x03ads\x07blocked\x00\x00\x01\x00\x01");
        q
    }

    #[tokio::test]
    async fn udp_to_the_tun_dns_address_is_answered_without_any_route_rule() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None)
                    .unwrap(),
            )),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        crate::relay::tests::captured_logs();
        let dns_ip: IpAddr = "192.0.2.202".parse().unwrap();
        let peer = spawn_with(rt, SocketAddr::new(dns_ip, 5353), vec![dns_ip]);
        let client = peer.key.0;
        let pkt =
            crate::tun::build_ip_udp_packet(client.ip(), client.port(), dns_ip, 5353, &ads_query())
                .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let ip = &b[VNET_LEN..n];
        assert_eq!((&ip[12..16], ip[9]), (&[192, 0, 2, 202][..], 17));
        let dns = &ip[28..];
        assert_eq!((&dns[..2], dns[3] & 0x0f), (&[0x12, 0x34][..], 5));
        assert_eq!(
            hijack_lines("inbound DNS packet"),
            [
                format!("inbound/tun[tun-in]: inbound DNS packet from {client}"),
                "dns: exchange ads.blocked. IN A".to_string(),
            ]
        );
        let plain = format!("inbound packet connection to {dns_ip}:5353");
        assert!(crate::relay::tests::logged(log::Level::Info, &plain).is_empty());
    }

    #[tokio::test]
    async fn tcp_to_the_tun_dns_address_is_answered_before_any_route_rule() {
        crate::relay::tests::captured_logs();
        let dns_ip: IpAddr = "192.0.2.202".parse().unwrap();
        let peer = spawn_with(dns_rt(), SocketAddr::new(dns_ip, 5353), vec![dns_ip]);
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        let q = ads_query();
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], &msg).await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        assert_eq!((&d.data[2..4], d.data[5] & 0x0f), (&[0x12, 0x34][..], 5));
        assert_eq!(
            hijack_lines("inbound DNS connection"),
            [
                format!(
                    "inbound/tun[tun-in]: inbound DNS connection from {}",
                    peer.key.0
                ),
                "dns: exchange ads.blocked. IN A".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn a_sniffed_dns_datagram_to_any_port_is_hijacked_by_protocol() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"domain":["ads.blocked"],"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}],
                "final":"direct"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(
                ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None)
                    .unwrap(),
            )),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let dst: SocketAddr = "192.0.2.77:5300".parse().unwrap();
        let peer = spawn(rt, dst);
        let client = peer.key.0;
        let pkt = crate::tun::build_ip_udp_packet(
            client.ip(),
            client.port(),
            dst.ip(),
            dst.port(),
            &ads_query(),
        )
        .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let dns = &b[VNET_LEN + 28..n];
        assert_eq!((&dns[..2], dns[3] & 0x0f), (&[0x12, 0x34][..], 5));
    }

    #[tokio::test]
    async fn a_quic_hello_over_two_datagrams_routes_by_its_server_name() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}],
            "route":{"rules":[{"action":"sniff"},
                {"protocol":"quic","domain":["split.example.com"],"outbound":"direct"}],
                "final":"block"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let peer = spawn(rt, addr);
        let hs = crate::sniff::tests::quic_hello("split.example.com");
        let (a, b) = hs.split_at(40);
        let p1 = crate::sniff::tests::initial(
            ibbur_desync::parser::QuicVersion::V1,
            0,
            &crate::sniff::tests::crypto(0, a),
        );
        let p2 = crate::sniff::tests::initial(
            ibbur_desync::parser::QuicVersion::V1,
            1,
            &crate::sniff::tests::crypto(40, b),
        );
        let client = peer.key.0;
        for d in [&p1, &p2] {
            let pkt = crate::tun::build_ip_udp_packet(
                client.ip(),
                client.port(),
                addr.ip(),
                addr.port(),
                d,
            )
            .unwrap();
            let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
            let w =
                unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
            assert_eq!(w as usize, framed.len());
        }
        let got = within(async {
            let mut b = vec![0u8; 2000];
            let mut got = Vec::new();
            for _ in 0..2 {
                let n = echo.recv(&mut b).await.unwrap();
                got.push(b[..n].to_vec());
            }
            got
        })
        .await;
        assert_eq!(got, vec![p1, p2]);
    }

    fn fake_rt(name: &str, rules: &str) -> (Arc<InboundRuntime>, IpAddr) {
        let pool = Arc::new(
            ibbur_router::FakeIpPool::from_config(&ibbur_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".into(),
                inet6_range: "fc00::/18".into(),
            })
            .unwrap(),
        );
        let fake = IpAddr::V4(pool.allocate_v4(name));
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"dns":{{"servers":[{{"type":"local","tag":"l"}}],
                "rules":[{{"domain":["r.test"],"action":"predefined","answer":["r.test. IN A 127.0.0.1"]}},
                    {{"domain":["s.test"],"action":"predefined","answer":["s.test. IN A 127.0.0.1"]}},{{"action":"reject"}}]}},
                "outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":{rules}}}}}"#
        ))
        .unwrap();
        let dns = ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None);
        let rt = InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, Some(pool)).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(dns.unwrap())),
            stats: ibbur_proto::StatsRegistry::new(),
        };
        (Arc::new(rt), fake)
    }

    const RESOLVED_ONLY: &str = r#"[{"action":"resolve"},{"action":"sniff"},{"ip_cidr":["127.0.0.1/32"],"outbound":"direct"},{"action":"reject"}]"#;

    #[tokio::test]
    async fn a_fake_address_is_resolved_and_dialed_at_the_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (rt, fake) = fake_rt("r.test", RESOLVED_ONLY);
        let peer = spawn(rt, SocketAddr::new(fake, port));
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"hello").await;
        let (mut c, _) = within(l.accept()).await.unwrap();
        let mut b = [0u8; 5];
        within(c.read_exact(&mut b)).await.unwrap();
        assert_eq!(&b, b"hello");

        let (rt, fake) = fake_rt("gone.test", RESOLVED_ONLY);
        refused(&spawn(rt, SocketAddr::new(fake, port))).await;
    }

    #[tokio::test]
    async fn udp_to_a_fake_address_goes_to_the_answer_and_back() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let (rt, fake) = fake_rt("r.test", RESOLVED_ONLY);
        let to = SocketAddr::new(fake, port);
        let peer = spawn(rt, to);
        send_udp(&peer, peer.key.0, to, b"ping");
        let from = sender(&echo).await;
        echo.send_to(b"pong", from).await.unwrap();
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let ip = &b[VNET_LEN..n];
        let IpAddr::V4(want) = fake else { panic!() };
        assert_eq!(&ip[12..16], &want.octets());
        assert_eq!(&ip[28..], b"pong");
    }

    #[tokio::test]
    async fn a_sniff_after_a_slow_lookup_waits_its_own_time() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let dns = crate::relay::tests::dns_upstream(500, 0).await;
        let (rt, fake) = fake_rt("slow.test", crate::relay::tests::RESOLVE_THEN_SNIFF);
        let cfg = serde_json::json!({"servers": [{"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": dns}], "strategy": "ipv4_only"});
        let cfg = serde_json::from_value(cfg).unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::clone(&rt.router),
            outbounds: Arc::clone(&rt.outbounds),
            dns: Some(Arc::new(
                ibbur_router::DnsServer::from_config(&cfg, None, None).unwrap(),
            )),
            stats: Arc::clone(&rt.stats),
        });
        let peer = spawn(rt, SocketAddr::new(fake, port));
        let (cseq, sseq) = open(&peer, &[2, 4, 0x05, 0xb4], 65535).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let req = b"GET / HTTP/1.1\r\nHost: slow.test\r\n\r\n";
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], req).await;
        peer.until(|g| g.flags & RST != 0).await;
        let dialed = tokio::time::timeout(Duration::from_millis(100), l.accept()).await;
        assert!(dialed.is_err());
    }

    fn udp_rt(rules: &str) -> Arc<InboundRuntime> {
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],
            "route":{{"rules":{rules},"final":"direct"}}}}"#
        ))
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        })
    }

    fn udp_opts(timeout_ms: u64, nat_max: usize) -> Opts {
        Opts {
            tag: "tun-in".into(),
            dns_hijack: Vec::new(),
            udp_timeout: Duration::from_millis(timeout_ms),
            udp_nat_max: nat_max,
        }
    }

    fn send_udp(peer: &Peer, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let pkt = crate::tun::build_ip_udp_packet(from.ip(), from.port(), to.ip(), to.port(), data)
            .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
    }

    async fn sender(echo: &tokio::net::UdpSocket) -> SocketAddr {
        let mut b = [0u8; 64];
        within(echo.recv_from(&mut b)).await.unwrap().1
    }

    #[tokio::test]
    async fn a_fragmented_udp_datagram_reaches_the_upstream_whole() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(300_000, 1024));
        let data: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let pkt = crate::tun::build_ip_udp_packet(
            peer.key.0.ip(),
            peer.key.0.port(),
            addr.ip(),
            addr.port(),
            &data,
        )
        .unwrap();
        let body = &pkt[20..];
        for from in [1480, 0, 2960] {
            let to = (from + 1480).min(body.len());
            let mut f = [&pkt[..20], &body[from..to]].concat();
            let n = f.len() as u16;
            f[2..4].copy_from_slice(&n.to_be_bytes());
            let mf = if to < body.len() { 0x2000u16 } else { 0 };
            f[6..8].copy_from_slice(&(mf | (from / 8) as u16).to_be_bytes());
            let framed = [&[0u8; VNET_LEN][..], &f].concat();
            let w =
                unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
            assert_eq!(w as usize, framed.len());
        }
        let mut b = vec![0u8; 4096];
        let (n, from) = within(echo.recv_from(&mut b)).await.unwrap();
        assert_eq!(&b[..n], &data[..]);
        echo.send_to(&data, from).await.unwrap();
        let mut d = ibbur_outbound::frag::Defrag::default();
        let joined = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n <= 0 {
                    g.clear_ready();
                    continue;
                }
                let f = &b[VNET_LEN..n as usize];
                assert!(f.len() <= 1500);
                if let Some(w) = d.push(f, Instant::now()) {
                    return w;
                }
            }
        })
        .await;
        assert_eq!(&joined[28..], &data[..]);
        assert_eq!(&joined[12..16], &[127, 0, 0, 1]);
    }

    async fn listed(rt: &InboundRuntime, n: usize) -> Vec<serde_json::Value> {
        within(async {
            loop {
                let all = rt.stats.snapshot().connections;
                if all.len() == n {
                    return all
                        .into_iter()
                        .map(|c| serde_json::to_value(c).unwrap())
                        .collect();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    #[tokio::test]
    async fn a_udp_flow_is_listed_counted_and_closed_on_request() {
        crate::relay::tests::captured_logs();
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let rt = udp_rt("[]");
        let peer = spawn_opts(Arc::clone(&rt), addr, udp_opts(300_000, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        echo.send_to(b"reply", first).await.unwrap();
        within(async {
            while rt.stats.totals() != (3, 5) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let c = listed(&rt, 1).await.remove(0);
        assert_eq!((&c["upload"], &c["download"]), (&3.into(), &5.into()));
        assert_eq!(c["metadata"]["network"], "udp");
        assert_eq!(c["metadata"]["type"], "tun/tun-in");
        assert_eq!(c["metadata"]["sourceIP"], client.ip().to_string());
        assert_eq!(c["metadata"]["destinationPort"], addr.port().to_string());
        let opened = crate::relay::tests::logged(
            log::Level::Info,
            &format!("inbound/tun[tun-in]: inbound packet connection to {addr}"),
        );
        assert_eq!(opened.len(), 1);
        rt.stats.close_all();
        listed(&rt, 0).await;
        send_udp(&peer, client, addr, b"two");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn an_l3_forwarded_flow_is_listed_counted_logged_and_closed_on_request() {
        crate::relay::tests::captured_logs();
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"endpoints":[{"type":"wireguard","tag":"l3-leaf","address":["10.0.0.2/32"],
            "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "peers":[{"address":"127.0.0.1","port":9,"allowed_ips":["0.0.0.0/0"],
            "public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}],
            "outbounds":[{"type":"selector","tag":"l3-sel","outbounds":["l3-leaf"]}],
            "route":{"final":"l3-sel"}}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let dst: SocketAddr = "192.0.2.9:4500".parse().unwrap();
        let peer = spawn_opts(Arc::clone(&rt), dst, udp_opts(300_000, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, dst, b"0123456789");
        listed(&rt, 1).await;
        send_udp(&peer, client, dst, b"0123456789");
        within(async {
            while rt.stats.totals() != (76, 0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        peer.send(7, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[]).await;
        let all = listed(&rt, 2).await;
        let by = |n: &str| {
            all.iter()
                .find(|c| c["metadata"]["network"] == n)
                .unwrap()
                .clone()
        };
        assert_eq!(by("udp")["upload"], 76);
        assert_eq!(by("tcp")["upload"], 44);
        assert_eq!(by("tcp")["rule"], "final");
        assert_eq!(
            by("tcp")["chains"],
            serde_json::json!(["l3-leaf", "l3-sel"])
        );
        peer.send(7, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[]).await;
        within(async {
            while rt.stats.totals() != (164, 0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let again = listed(&rt, 2).await;
        assert!(again.iter().any(|c| c["id"] == by("tcp")["id"]));
        peer.send(8, 1, FIN | ACK, 65535, &[], &[]).await;
        peer.send(9, 0, SYN, 65535, &[2, 4, 0x05, 0xb4], &[]).await;
        within(async {
            while rt.stats.totals() != (248, 0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        let reused = listed(&rt, 2).await;
        assert!(reused.iter().all(|c| c["id"] != by("tcp")["id"]));
        let lines: Vec<String> = crate::relay::tests::logged(log::Level::Info, "[l3-leaf]")
            .iter()
            .filter_map(|m| crate::relay::tests::split_prefix(m).map(|(_, r)| r.to_string()))
            .collect();
        let line = |n: &str| {
            format!(
                "router: pre-match: forward {n} connection from {client} to {dst} via outbound/wireguard[l3-leaf]"
            )
        };
        assert_eq!(lines, [line("udp"), line("tcp"), line("tcp")]);

        rt.stats.close_all();
        peer.send(10, 1, ACK, 65535, &[], &[]).await;
        peer.until(|g| g.flags & RST != 0).await;
        send_udp(&peer, client, dst, b"x");
        within(async {
            while listed(&rt, 1).await[0]["upload"] != 29 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_udp_flow_idle_past_the_route_options_timeout_is_dialed_again() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let rt = udp_rt(r#"[{"action":"route-options","network":"udp","udp_timeout":"1s"}]"#);
        let peer = spawn_opts(rt, addr, udp_opts(300_000, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        send_udp(&peer, client, addr, b"two");
        assert_eq!(sender(&echo).await, first);
        tokio::time::sleep(Duration::from_millis(1600)).await;
        send_udp(&peer, client, addr, b"three");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn the_inbound_udp_timeout_applies_without_a_route_option() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(800, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        tokio::time::sleep(Duration::from_millis(1300)).await;
        send_udp(&peer, client, addr, b"two");
        assert_ne!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn replies_alone_keep_a_udp_flow_alive() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(800, 1024));
        let client = peer.key.0;
        send_udp(&peer, client, addr, b"one");
        let first = sender(&echo).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            echo.send_to(b"tick", first).await.unwrap();
        }
        send_udp(&peer, client, addr, b"two");
        assert_eq!(sender(&echo).await, first);
    }

    #[tokio::test]
    async fn a_full_udp_table_evicts_the_oldest_flow() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = spawn_opts(udp_rt("[]"), addr, udp_opts(300_000, 1));
        let a = peer.key.0;
        let b = SocketAddr::new(a.ip(), a.port() + 1);
        send_udp(&peer, a, addr, b"a1");
        let first = sender(&echo).await;
        send_udp(&peer, b, addr, b"b1");
        sender(&echo).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        send_udp(&peer, a, addr, b"a2");
        assert_ne!(sender(&echo).await, first);
    }

    async fn recv_udp(peer: &Peer, wait_ms: u64) -> Option<(SocketAddr, Vec<u8>)> {
        let mut b = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_millis(wait_ms), async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await
        .ok()?;
        let ip = &b[VNET_LEN..n];
        assert_eq!((ip[0], ip[9]), (0x45, 17));
        let from = SocketAddr::from((
            <[u8; 4]>::try_from(&ip[12..16]).unwrap(),
            u16::from_be_bytes([ip[20], ip[21]]),
        ));
        Some((from, ip[28..].to_vec()))
    }

    async fn echo_on(addr: &str) -> (tokio::net::UdpSocket, SocketAddr) {
        let s = tokio::net::UdpSocket::bind(addr).await.unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    #[tokio::test]
    async fn one_client_port_keeps_one_outer_port_and_hears_every_sender() {
        for rules in ["[]", r#"[{"action":"sniff"}]"#] {
            let (a, a_addr) = echo_on("127.0.0.1:0").await;
            let (b, b_addr) = echo_on("127.0.0.2:0").await;
            let (c, c_addr) = echo_on("127.0.0.3:0").await;
            let rt = udp_rt(rules);
            let peer = spawn_opts(Arc::clone(&rt), a_addr, udp_opts(300_000, 1024));
            let client = peer.key.0;
            send_udp(&peer, client, a_addr, b"a");
            let outer = sender(&a).await;
            for _ in 0..2 {
                send_udp(&peer, client, b_addr, b"b");
                assert_eq!(sender(&b).await, outer);
            }
            send_udp(&peer, client, a_addr, b"a2");
            assert_eq!(sender(&a).await, outer);
            for (s, from) in [(&b, b_addr), (&a, a_addr), (&c, c_addr)] {
                s.send_to(b"hi", outer).await.unwrap();
                assert_eq!(recv_udp(&peer, 5000).await, Some((from, b"hi".to_vec())));
            }
            assert_eq!(listed(&rt, 1).await.len(), 1);
            let other = SocketAddr::new(client.ip(), client.port() + 1);
            send_udp(&peer, other, a_addr, b"o");
            assert_ne!(sender(&a).await, outer);
        }
    }

    #[tokio::test]
    async fn a_new_destination_of_a_live_client_port_still_meets_the_reject_rules() {
        let (a, a_addr) = echo_on("127.0.0.1:0").await;
        for (sniff, port) in [("", 9), (r#"{"action":"sniff"},"#, 9)] {
            let rules = format!(r#"[{sniff}{{"port":[{port}],"action":"reject"}}]"#);
            let peer = spawn_opts(udp_rt(&rules), a_addr, udp_opts(300_000, 1024));
            send_udp(&peer, peer.key.0, a_addr, b"a");
            let outer = sender(&a).await;
            for _ in 0..2 {
                let r = refused_udp(&peer, "127.0.0.2:9".parse().unwrap(), b"ping");
                let r = r.await.unwrap();
                assert_eq!((r[9], &r[20..22]), (1, &[3, 3][..]));
            }
            send_udp(&peer, peer.key.0, a_addr, b"a");
            assert_eq!(sender(&a).await, outer);
        }
    }

    #[tokio::test]
    async fn dns_from_a_live_client_port_is_answered_and_not_relayed() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}],
                "final":"direct"}}"#,
        )
        .unwrap();
        let dns = ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None);
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(dns.unwrap())),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let (a, a_addr) = echo_on("127.0.0.1:0").await;
        let own: SocketAddr = "192.0.2.202:5353".parse().unwrap();
        let peer = spawn_with(rt, a_addr, vec![own.ip()]);
        send_udp(&peer, peer.key.0, a_addr, b"a");
        let outer = sender(&a).await;
        for server in [own, "192.0.2.77:5300".parse().unwrap()] {
            send_udp(&peer, peer.key.0, server, &ads_query());
            let (from, answer) = recv_udp(&peer, 5000).await.unwrap();
            assert_eq!((from, &answer[..2]), (server, &[0x12, 0x34][..]));
        }
        send_udp(&peer, peer.key.0, a_addr, b"a");
        assert_eq!(sender(&a).await, outer);
    }

    #[tokio::test]
    async fn a_client_port_first_refused_can_still_reach_another_destination() {
        let (a, a_addr) = echo_on("127.0.0.1:0").await;
        let rules = r#"[{"port":[9],"action":"reject","method":"drop"}]"#;
        let peer = spawn_opts(udp_rt(rules), a_addr, udp_opts(300_000, 1024));
        send_udp(&peer, peer.key.0, "127.0.0.2:9".parse().unwrap(), b"x");
        send_udp(&peer, peer.key.0, a_addr, b"a");
        sender(&a).await;
    }

    #[tokio::test]
    async fn each_fake_address_of_one_client_port_answers_as_itself() {
        let (a, a_addr) = echo_on("127.0.0.1:0").await;
        let (b, b_addr) = echo_on("127.0.0.2:0").await;
        let (c, _) = echo_on("127.0.0.3:0").await;
        let (rt, one) = fake_rt("r.test", r#"[{"action":"resolve"}]"#);
        let pool = Arc::clone(rt.router.fakeip().unwrap());
        let two = IpAddr::V4(pool.allocate_v4("s.test"));
        let (one, two) = (
            SocketAddr::new(one, a_addr.port()),
            SocketAddr::new(two, a_addr.port()),
        );
        let peer = spawn(rt, one);
        let client = peer.key.0;
        send_udp(&peer, client, one, b"1");
        let outer = sender(&a).await;
        send_udp(&peer, client, b_addr, b"b");
        assert_eq!(sender(&b).await, outer);
        for (s, from) in [
            (&a, one),
            (&b, b_addr),
            (
                &c,
                SocketAddr::new(one.ip(), c.local_addr().unwrap().port()),
            ),
        ] {
            s.send_to(b"hi", outer).await.unwrap();
            assert_eq!(recv_udp(&peer, 5000).await, Some((from, b"hi".to_vec())));
        }
        let (d, d_addr) = echo_on("127.0.0.1:0").await;
        let one_more = SocketAddr::new(one.ip(), d_addr.port());
        send_udp(&peer, client, one_more, b"d");
        assert_eq!(sender(&d).await, outer);
        d.send_to(b"d", outer).await.unwrap();
        assert_eq!(recv_udp(&peer, 5000).await, Some((one_more, b"d".to_vec())));
        send_udp(&peer, client, two, b"2");
        let second = sender(&a).await;
        assert_ne!(second, outer);
        a.send_to(b"2", second).await.unwrap();
        assert_eq!(recv_udp(&peer, 5000).await, Some((two, b"2".to_vec())));
    }

    #[tokio::test]
    async fn an_outbound_with_one_target_per_stream_gets_a_stream_per_destination() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = ibbur_proto::Config::from_json_str(&format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"v","server":"127.0.0.1","server_port":{},
            "uuid":"11111111-2222-3333-4444-555555555555","packet_encoding":""}}],"route":{{"final":"v"}}}}"#,
            l.local_addr().unwrap().port()
        ))
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let dst = |n: u8| SocketAddr::from(([192, 0, 2, n], 3000 + u16::from(n)));
        let peer = spawn(rt, dst(1));
        for n in [1, 2] {
            let mut up = None;
            for _ in 0..20 {
                send_udp(&peer, peer.key.0, dst(n), &[n; 3]);
                send_udp(&peer, peer.key.0, dst(3 - n), &[9; 3]);
                send_udp(&peer, peer.key.0, dst(n), &[n; 3]);
                let wait = Duration::from_millis(200);
                if let Ok(s) = tokio::time::timeout(wait, l.accept()).await {
                    up = Some(s.unwrap().0);
                    break;
                }
            }
            let mut up = up.expect("no stream for the destination");
            let mut h = [0u8; 26 + 5 + 5];
            within(up.read_exact(&mut h)).await.unwrap();
            assert_eq!((h[17], h[18]), (0, 2));
            let port = dst(n).port().to_be_bytes();
            assert_eq!(h[19..26], [port[0], port[1], 1, 192, 0, 2, n]);
            assert_eq!(h[26..], [0, 3, n, n, n, 0, 3, n, n, n]);
            up.write_all(&[0, 0, 0, 2, b'o', b'k']).await.unwrap();
            assert_eq!(recv_udp(&peer, 5000).await, Some((dst(n), b"ok".to_vec())));
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                while up.read(&mut b).await.is_ok_and(|n| n > 0) {}
            });
        }
    }

    #[tokio::test]
    async fn a_udp_datagram_is_relayed_and_answered_through_the_same_tun() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = echo.local_addr().unwrap();
        let peer = start(addr).await;
        let srv = tokio::spawn(async move {
            let mut b = [0u8; 64];
            let (n, from) = echo.recv_from(&mut b).await.unwrap();
            echo.send_to(&[&b"re:"[..], &b[..n]].concat(), from)
                .await
                .unwrap();
            b[..n].to_vec()
        });
        let client = peer.key.0;
        let pkt = crate::tun::build_ip_udp_packet(
            client.ip(),
            client.port(),
            addr.ip(),
            addr.port(),
            b"ping",
        )
        .unwrap();
        let framed = [&[0u8; VNET_LEN][..], &pkt].concat();
        let w = unsafe { libc::write(peer.fd.as_raw_fd(), framed.as_ptr().cast(), framed.len()) };
        assert_eq!(w as usize, framed.len());
        assert_eq!(within(srv).await.unwrap(), b"ping");
        let mut b = vec![0u8; 2000];
        let n = within(async {
            loop {
                let mut g = peer.fd.readable().await.unwrap();
                let n = unsafe { libc::read(peer.fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
                if n > 0 {
                    return n as usize;
                }
                g.clear_ready();
            }
        })
        .await;
        let ip = &b[VNET_LEN..n];
        assert_eq!((ip[0] >> 4, ip[9]), (4, 17));
        assert_eq!(
            (&ip[12..16], &ip[16..20]),
            (&[127, 0, 0, 1][..], &[192, 0, 2, 1][..])
        );
        assert_eq!(u16::from_be_bytes([ip[20], ip[21]]), addr.port());
        assert_eq!(u16::from_be_bytes([ip[22], ip[23]]), 40000);
        assert_eq!(&ip[28..], b"re:ping");
    }

    #[test]
    fn built_ipv6_segments_carry_a_valid_tcp_checksum() {
        let key: Key = (
            "[fd00::1]:40000".parse().unwrap(),
            "[2001:db8::7]:443".parse().unwrap(),
        );
        for len in [0usize, 1, 3, 1220] {
            let data: Vec<u8> = (0..len).map(|i| (i * 5 + 1) as u8).collect();
            let mut h = [0u8; 80];
            let n = header(&mut h, &key, 7, 9, ACK | PSH, 512, &[], &data, false);
            assert_eq!(n, 60);
            assert_eq!((h[0] >> 4, h[6], h[7]), (6, 6, 64));
            assert_eq!(usize::from(u16::from_be_bytes([h[4], h[5]])), 20 + len);
            assert_eq!(
                &h[8..24],
                &"2001:db8::7"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
            );
            assert_eq!(
                &h[24..40],
                &"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
            );
            let mut seg = h[40..n].to_vec();
            seg.extend_from_slice(&data);
            let pseudo = be_sum(&h[8..40]) + 6 + seg.len() as u32;
            assert!(be_ok(pseudo + be_sum(&seg)), "len {len}");
            let pkt = [&h[..n], &data[..]].concat();
            let p = parse(&pkt).unwrap();
            assert_eq!(
                (p.key, p.seq, p.ack, p.data),
                ((key.1, key.0), 7, 9, &data[..])
            );
        }
    }

    #[tokio::test]
    async fn ipv6_flows_are_terminated_with_tcpv6_offload() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (rt, fixed) = fixed_rt(l.local_addr().unwrap());
        let target: SocketAddr = "[2001:db8::7]:443".parse().unwrap();
        let peer = spawn(rt, target);
        let srv = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&[9u8; 8000]).await.unwrap();
            (c, b)
        });
        let (cseq, sseq) = open(&peer, &[2, 4, 0x04, 0xc4], 65535).await;
        peer.send(cseq, sseq, ACK | PSH, 65535, &[], b"abc").await;
        let d = peer.until(|g| !g.data.is_empty()).await;
        let (_c, got) = within(srv).await.unwrap();
        assert_eq!(&got, b"abc");
        assert_eq!(d.data.len(), 8000);
        assert_eq!(d.vnet[1], 4);
        assert_eq!(u16::from_ne_bytes([d.vnet[4], d.vnet[5]]), 1220);
        assert_eq!(u16::from_ne_bytes([d.vnet[6], d.vnet[7]]), 40);
        assert_eq!(*fixed.seen.lock().unwrap(), vec![TargetAddr::Ip(target)]);
    }
}
