use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_atomic::AtomicU64;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use ibbur_proto::{LogId, TargetAddr};
use ibbur_router::{RouteAction, RouteDecision};

use crate::relay::{
    InboundRuntime, UdpInbox, dial_target, log_inbound_packets, normalize_sockaddr, open_udp,
    udp_dial_target,
};
use crate::tproxy::SpoofedReply;

const MAX_JOINED: usize = 1024;

const SESSION_QUEUE_BYTES: usize = 212_992;
const TOTAL_QUEUE_BYTES: usize = 32 << 20;
const DATAGRAM_OVERHEAD: usize = 128;

struct Queue {
    used: AtomicUsize,
    total: Arc<AtomicUsize>,
}

struct Queued {
    queue: Arc<Queue>,
    cost: usize,
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.queue.used.fetch_sub(self.cost, Ordering::Relaxed);
        self.queue.total.fetch_sub(self.cost, Ordering::Relaxed);
    }
}

pub(crate) struct Datagram {
    pub data: Vec<u8>,
    pub dst: SocketAddr,
    queued: Option<Queued>,
}

impl Datagram {
    pub(crate) fn taken(mut self) -> Self {
        self.queued = None;
        self
    }
}

type UdpKey = (SocketAddr, Option<SocketAddr>);

struct UdpEntry {
    tx: mpsc::UnboundedSender<Datagram>,
    queue: Arc<Queue>,
    first: SocketAddr,
    joined: HashSet<SocketAddr>,
    one_target: Arc<AtomicBool>,
    last_active_secs: Arc<AtomicU64>,
}

impl UdpEntry {
    fn takes(&self, dst: SocketAddr) -> bool {
        self.first == dst
            || (self.joined.contains(&dst) && !self.one_target.load(Ordering::Relaxed))
    }

    fn enqueue(&self, dst: SocketAddr, payload: &[u8]) {
        let Queue { used, total } = &*self.queue;
        let waiting = used.load(Ordering::Relaxed);
        if waiting >= SESSION_QUEUE_BYTES
            || (waiting > 0 && total.load(Ordering::Relaxed) >= TOTAL_QUEUE_BYTES)
        {
            return;
        }
        let cost = payload.len() + DATAGRAM_OVERHEAD;
        used.fetch_add(cost, Ordering::Relaxed);
        total.fetch_add(cost, Ordering::Relaxed);
        let _ = self.tx.send(Datagram {
            data: payload.to_vec(),
            dst,
            queued: Some(Queued {
                queue: Arc::clone(&self.queue),
                cost,
            }),
        });
    }
}

pub(crate) struct UdpSession {
    rx: mpsc::UnboundedReceiver<Datagram>,
    one_target: Arc<AtomicBool>,
    last_active_secs: Arc<AtomicU64>,
    epoch: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Share {
    Peer,
    Address,
    Nothing,
}

impl Share {
    pub(crate) fn of(rt: &InboundRuntime, dst: SocketAddr) -> Self {
        match rt.router.fakeip().is_some_and(|p| p.contains(dst.ip())) {
            true => Self::Address,
            false => Self::Peer,
        }
    }
}

pub(crate) struct UdpSessions {
    map: HashMap<UdpKey, UdpEntry>,
    max: usize,
    queued: Arc<AtomicUsize>,
    epoch: Instant,
    last_sweep: Instant,
}

impl UdpSessions {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            max,
            queued: Arc::default(),
            epoch: Instant::now(),
            last_sweep: Instant::now(),
        }
    }

    fn make_room(&mut self) {
        if self.map.len() < self.max {
            return;
        }
        self.sweep();
        if self.map.len() >= self.max
            && let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, v)| v.last_active_secs.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
        {
            self.map.remove(&oldest);
        }
    }

    pub(crate) fn sweep(&mut self) {
        self.map.retain(|_, s| !s.tx.is_closed());
        self.last_sweep = Instant::now();
    }

    pub(crate) fn push(&self, peer: SocketAddr, dst: SocketAddr, payload: &[u8]) -> bool {
        let entry = [(peer, None), (peer, Some(dst))]
            .iter()
            .filter_map(|k| self.map.get(k))
            .find(|e| e.takes(dst) && !e.tx.is_closed());
        let Some(entry) = entry else {
            return false;
        };
        let now_secs = self.epoch.elapsed().as_secs();
        entry.last_active_secs.store(now_secs, Ordering::Relaxed);
        entry.enqueue(dst, payload);
        true
    }

    pub(crate) fn open(
        &mut self,
        peer: SocketAddr,
        dst: SocketAddr,
        share: Share,
        payload: &[u8],
    ) -> Option<UdpSession> {
        if self.last_sweep.elapsed() >= Duration::from_secs(10) {
            self.sweep();
        }
        let live = match self.map.get_mut(&(peer, None)) {
            Some(e) if !e.tx.is_closed() => {
                let joins = match share {
                    Share::Peer => true,
                    Share::Address => e.first.ip() == dst.ip(),
                    Share::Nothing => false,
                };
                if joins && !e.one_target.load(Ordering::Relaxed) {
                    if e.joined.len() >= MAX_JOINED {
                        e.joined.clear();
                    }
                    e.joined.insert(dst);
                    self.push(peer, dst, payload);
                    return None;
                }
                true
            }
            _ => false,
        };
        let key = (peer, (live || share == Share::Nothing).then_some(dst));
        self.map.remove(&key);
        self.make_room();
        let (tx, rx) = mpsc::unbounded_channel();
        let last_active_secs = Arc::new(AtomicU64::new(self.epoch.elapsed().as_secs()));
        let one_target = Arc::new(AtomicBool::new(false));
        let entry = UdpEntry {
            tx,
            queue: Arc::new(Queue {
                used: AtomicUsize::new(0),
                total: Arc::clone(&self.queued),
            }),
            first: dst,
            joined: HashSet::new(),
            one_target: Arc::clone(&one_target),
            last_active_secs: Arc::clone(&last_active_secs),
        };
        entry.enqueue(dst, payload);
        self.map.insert(key, entry);
        Some(UdpSession {
            rx,
            one_target,
            last_active_secs,
            epoch: self.epoch,
        })
    }
}

struct Peers {
    orig: SocketAddr,
    dial: TargetAddr,
    fake: bool,
    real: Mutex<HashSet<IpAddr>>,
}

impl Peers {
    fn new(orig: SocketAddr, dial: TargetAddr, dec: &RouteDecision) -> Self {
        Self {
            orig,
            dial,
            fake: dec.resolved_domain.is_some(),
            real: Mutex::new(HashSet::new()),
        }
    }

    fn real(&self) -> std::sync::MutexGuard<'_, HashSet<IpAddr>> {
        self.real.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn target(&self, dst: SocketAddr) -> TargetAddr {
        if dst == self.orig {
            return self.dial.clone();
        }
        if dst.ip() != self.orig.ip() {
            if self.fake {
                self.real().insert(dst.ip());
            }
            return TargetAddr::Ip(dst);
        }
        match &self.dial {
            TargetAddr::Ip(a) => TargetAddr::Ip(SocketAddr::new(a.ip(), dst.port())),
            TargetAddr::Domain(d, _) => TargetAddr::Domain(d.clone(), dst.port()),
        }
    }

    fn sender(&self, from: &TargetAddr) -> SocketAddr {
        let from = match from {
            TargetAddr::Ip(a) => normalize_sockaddr(*a),
            TargetAddr::Domain(_, port) => return SocketAddr::new(self.orig.ip(), *port),
        };
        let known = match (&self.dial, self.fake) {
            (TargetAddr::Ip(d), _) if normalize_sockaddr(*d) == from => return self.orig,
            (_, true) => !self.real().contains(&from.ip()),
            (TargetAddr::Ip(d), false) => d.ip().to_canonical() == from.ip(),
            (TargetAddr::Domain(..), false) => true,
        };
        match known {
            true => SocketAddr::new(self.orig.ip(), from.port()),
            false => from,
        }
    }
}

pub(crate) enum UdpReply {
    Spoofed(SpoofedReply),
    Listener(Arc<UdpSocket>, SocketAddr),
    Tun {
        tx: mpsc::Sender<Vec<u8>>,
        peer: SocketAddr,
        max: usize,
    },
}

impl UdpReply {
    async fn send(&mut self, data: &[u8], from: SocketAddr) -> std::io::Result<()> {
        match self {
            Self::Spoofed(s) => s.send(data, from).await,
            Self::Listener(s, peer) => s.send_to(data, *peer).await.map(|_| ()),
            Self::Tun { tx, peer, max } => {
                if data.len() > *max {
                    return Ok(());
                }
                let to = *peer;
                match crate::tun::build_ip_udp_packet(
                    from.ip(),
                    from.port(),
                    to.ip(),
                    to.port(),
                    data,
                ) {
                    Some(pkt) => tx
                        .send(pkt)
                        .await
                        .map_err(|_| std::io::ErrorKind::BrokenPipe.into()),
                    None => Ok(()),
                }
            }
        }
    }

    async fn refuse(&self, asked: &Datagram) {
        if let Self::Tun { tx, peer, .. } = self
            && let Some(pkt) = crate::tun::build_ip_udp_packet(
                peer.ip(),
                peer.port(),
                asked.dst.ip(),
                asked.dst.port(),
                &asked.data,
            )
            && let Some(answer) = crate::l3_nat::port_unreachable(&pkt)
        {
            let _ = tx.send(answer).await;
        }
    }
}

pub(crate) struct UdpInbound {
    pub kind: String,
    pub tag: String,
    pub timeout: Duration,
}

pub(crate) struct UdpFlow {
    pub peer: SocketAddr,
    pub dst: SocketAddr,
    pub target: TargetAddr,
    pub to_dns: bool,
}

pub(crate) async fn serve_udp(
    rt: Arc<InboundRuntime>,
    inbound: Arc<UdpInbound>,
    flow: UdpFlow,
    session: UdpSession,
    mut reply: UdpReply,
) {
    let (kind, tag) = (&inbound.kind, &inbound.tag);
    let UdpFlow {
        peer,
        dst,
        target,
        to_dns,
    } = flow;
    let touch = || {
        let now = session.epoch.elapsed().as_secs();
        session.last_active_secs.store(now, Ordering::Relaxed);
    };
    let mut rx = UdpInbox::new(session.rx);
    let dec = match to_dns {
        true => None,
        false => {
            log_inbound_packets(kind, tag, peer, &target);
            Some(rx.route(&rt, tag, peer.ip(), &target).await)
        }
    };
    if let Some(d) = dec.as_ref().filter(|d| d.action == RouteAction::Reject) {
        if !d.drop
            && let Some(asked) = rx.recv().await
        {
            reply.refuse(&asked).await;
        }
        return;
    }
    let Some(dec) = dec.filter(|d| d.action != RouteAction::HijackDns) else {
        let Some(dns) = &rt.dns else {
            return;
        };
        while let Ok(Some(query)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            touch();
            let answer = async {
                if to_dns {
                    log::info!("inbound/{kind}[{tag}]: inbound DNS packet from {peer}");
                }
                dns.handle_udp_query(&query.data, Some(peer.ip())).await
            };
            let answer = match to_dns {
                true => LogId::new().scope(answer).await,
                false => answer.await,
            };
            if let Some(answer) = answer
                && reply.send(&answer, query.dst).await.is_err()
            {
                break;
            }
        }
        return;
    };

    let dial_target = dial_target(&dec, target);
    let Some(link) = open_udp(&rt, kind, tag, peer, dial_target.clone(), &dec).await else {
        return;
    };
    session.one_target.store(!link.multi, Ordering::Relaxed);
    let one_target = !link.multi;
    let peers = Arc::new(Peers::new(dst, udp_dial_target(&dec, &dial_target), &dec));
    let link = Arc::new(link);
    let (link_rx, peers_rx) = (Arc::clone(&link), Arc::clone(&peers));
    let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(8);

    let mut rx_task = tokio::spawn(async move {
        let mut rbuf = vec![0u8; 65_535];
        while let Ok((rn, from)) = link_rx.recv_from(&mut rbuf).await {
            let _ = down_act_tx.try_send(());
            let from = peers_rx.sender(&from);
            if reply.send(&rbuf[..rn], from).await.is_err() && from == dst {
                break;
            }
        }
    });

    let idle = dec.udp_timeout.unwrap_or(inbound.timeout);
    let deadline = tokio::time::sleep(idle);
    let closed = link.closed();
    tokio::pin!(deadline, closed);

    loop {
        tokio::select! {
            _ = &mut closed => break,
            _ = &mut rx_task => break,
            _ = &mut deadline => break,
            act = down_act_rx.recv() => {
                if act.is_none() {
                    break;
                }
                touch();
                deadline.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            res = rx.recv() => {
                let Some(asked) = res else {
                    break;
                };
                if one_target && asked.dst != dst {
                    continue;
                }
                touch();
                deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                if link.send_to(&asked.data, &peers.target(asked.dst)).await.is_err() {
                    break;
                }
            }
        }
    }
    rx_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], port))
    }

    fn dst(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 9], port))
    }

    fn aged(t: &UdpSessions, key: UdpKey, secs: u64) {
        t.map[&key].last_active_secs.store(secs, Ordering::Relaxed);
    }

    #[test]
    fn a_new_peer_over_the_cap_takes_the_place_of_the_least_recent_one() {
        let mut t = UdpSessions::new(2);
        let mut a = t.open(peer(1), dst(53), Share::Peer, b"a").unwrap();
        let b = t.open(peer(2), dst(53), Share::Peer, b"b").unwrap();
        aged(&t, (peer(1), None), 5);
        aged(&t, (peer(2), None), 1);
        assert!(t.open(peer(3), dst(53), Share::Peer, b"c").is_some());
        assert_eq!(t.map.len(), 2);
        assert!(b.rx.is_closed());
        let first = a.rx.try_recv().unwrap();
        assert_eq!((&first.data[..], first.dst), (&b"a"[..], dst(53)));
        assert!(!a.rx.is_closed());
    }

    #[test]
    fn a_finished_session_leaves_before_a_live_one_is_evicted() {
        let mut t = UdpSessions::new(2);
        let a = t.open(peer(1), dst(53), Share::Peer, b"a").unwrap();
        drop(t.open(peer(2), dst(53), Share::Peer, b"b"));
        aged(&t, (peer(2), None), 9);
        assert!(!t.push(peer(2), dst(53), b"b"));
        let _c = t.open(peer(3), dst(53), Share::Peer, b"c").unwrap();
        assert!(!a.rx.is_closed());
        assert_eq!(t.map.len(), 2);
    }

    #[test]
    fn a_destination_joins_the_session_of_its_peer_unless_it_must_stand_alone() {
        let mut t = UdpSessions::new(9);
        let mut s = t.open(peer(1), dst(1), Share::Peer, b"1").unwrap();
        assert!(!t.push(peer(1), dst(2), b"2"));
        assert!(t.open(peer(1), dst(2), Share::Peer, b"2").is_none());
        assert!(t.push(peer(1), dst(2), b"3"));
        let mut alone = t.open(peer(1), dst(3), Share::Nothing, b"4").unwrap();
        assert!(t.push(peer(1), dst(3), b"5"));
        assert!(t.open(peer(1), dst(4), Share::Address, b"6").is_none());
        let other = SocketAddr::from(([192, 0, 2, 10], 1));
        assert!(t.open(peer(1), other, Share::Address, b"7").is_some());
        let mut got = Vec::new();
        while let Ok(d) = s.rx.try_recv() {
            got.push((d.data[0], d.dst.port()));
        }
        assert_eq!(got, [(b'1', 1), (b'2', 2), (b'3', 2), (b'6', 4)]);
        assert_eq!(alone.rx.try_recv().unwrap().data, b"4");
        assert_eq!(alone.rx.try_recv().unwrap().data, b"5");
        s.one_target.store(true, Ordering::Relaxed);
        assert!(!t.push(peer(1), dst(2), b"8"));
        assert!(t.push(peer(1), dst(1), b"9"));
        assert!(t.open(peer(1), dst(2), Share::Peer, b"8").is_some());
    }

    #[test]
    fn a_datagram_marks_its_session_as_the_recent_one() {
        let mut t = UdpSessions::new(9);
        let _s = t.open(peer(1), dst(1), Share::Peer, b"1").unwrap();
        aged(&t, (peer(1), None), 99);
        assert!(t.push(peer(1), dst(1), b"2"));
        let last = &t.map[&(peer(1), None)].last_active_secs;
        assert_eq!(last.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_session_queues_as_many_bytes_as_a_socket_of_the_reference() {
        let mut t = UdpSessions::new(9);
        let mut s = t.open(peer(1), dst(1), Share::Peer, &[0; 1372]).unwrap();
        for _ in 0..300 {
            assert!(t.push(peer(1), dst(1), &[0; 1372]));
        }
        let mut got = 0;
        while s.rx.try_recv().is_ok() {
            got += 1;
        }
        assert_eq!(got, 212_992 / 1500 + 1);
        t.push(peer(1), dst(1), b"again");
        assert_eq!(s.rx.try_recv().unwrap().data, b"again");
        assert_eq!(t.queued.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_datagram_taken_for_sending_leaves_the_queue_and_a_sniffed_one_does_not() {
        let mut t = UdpSessions::new(9);
        let s = t.open(peer(1), dst(1), Share::Peer, &[0; 72]).unwrap();
        t.push(peer(1), dst(1), &[0; 72]);
        let cfg = r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#;
        let cfg = ibbur_proto::Config::from_json_str(cfg).unwrap();
        let rt = InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        };
        let mut rx = UdpInbox::new(s.rx);
        rx.route(&rt, "t", peer(1).ip(), &TargetAddr::Ip(dst(1)))
            .await;
        assert_eq!(t.queued.load(Ordering::Relaxed), 400);
        let _first = rx.recv().await.unwrap();
        assert_eq!(t.queued.load(Ordering::Relaxed), 200);
        let _second = rx.recv().await.unwrap();
        assert_eq!(t.queued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn all_queues_together_are_bounded_and_a_closed_session_gives_its_bytes_back() {
        let mut t = UdpSessions::new(1000);
        let mut open = Vec::new();
        for p in 0..200 {
            open.push(t.open(peer(p), dst(1), Share::Peer, &[0; 60_000]).unwrap());
            for _ in 0..3 {
                t.push(peer(p), dst(1), &[0; 60_000]);
            }
        }
        let full = t.queued.load(Ordering::Relaxed);
        assert!(
            (32 << 20..(32 << 20) + 65 * 60_128).contains(&full),
            "{full}"
        );
        assert!(open[199].rx.try_recv().is_ok());
        assert!(open[199].rx.try_recv().is_err());
        drop(open);
        assert_eq!(t.queued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_session_cap_is_1024_unless_the_config_sets_one() {
        for (extra, max) in [("", 1024), (r#","udp_nat_max":7"#, 7)] {
            let cfg = format!(r#"{{"type":"tproxy","tag":"t","listen_port":1{extra}}}"#);
            let cfg = serde_json::from_str(&cfg).unwrap();
            assert_eq!(crate::relay::udp_nat_max(&cfg), max);
        }
    }

    #[test]
    fn an_answer_of_the_dialed_address_comes_from_the_one_the_client_asked() {
        let mut dec = RouteDecision::unresolved(Vec::new());
        let dial = TargetAddr::Ip("127.0.0.1:5353".parse().unwrap());
        let p = Peers::new(dst(53), dial.clone(), &dec);
        assert_eq!(p.sender(&dial), dst(53));
        assert_eq!(p.target(dst(53)), dial);
        dec.resolved_domain = Some("a.test".into());
        let p = Peers::new(dst(53), TargetAddr::Domain("a.test".into(), 53), &dec);
        assert_eq!(p.target(dst(54)), TargetAddr::Domain("a.test".into(), 54));
    }

    fn tun_reply(max: usize) -> (UdpReply, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(8);
        let peer = peer(1);
        (UdpReply::Tun { tx, peer, max }, rx)
    }

    #[tokio::test]
    async fn an_answer_over_the_limit_of_the_tun_is_dropped() {
        let (mut reply, mut out) = tun_reply(100);
        reply.send(&[1; 101], dst(1)).await.unwrap();
        reply.send(&[2; 100], dst(1)).await.unwrap();
        assert_eq!(out.recv().await.unwrap()[28..], [2; 100]);
    }

    #[tokio::test]
    async fn only_a_failed_answer_of_the_first_destination_ends_the_session() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let to = a.local_addr().unwrap();
        let mut t = UdpSessions::new(9);
        let session = t.open(peer(1), to, Share::Peer, b"1").unwrap();
        let (reply, answers) = tun_reply(1400);
        drop(answers);
        let inbound = Arc::new(UdpInbound {
            kind: "tun".into(),
            tag: "t".into(),
            timeout: Duration::from_secs(300),
        });
        let flow = UdpFlow {
            peer: peer(1),
            dst: to,
            target: TargetAddr::Ip(to),
            to_dns: false,
        };
        let served = tokio::spawn(serve_udp(rt, inbound, flow, session, reply));
        let mut buf = [0u8; 8];
        let (_, outer) = a.recv_from(&mut buf).await.unwrap();
        b.send_to(b"x", outer).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!served.is_finished());
        a.send_to(b"x", outer).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), served);
        end.await.unwrap().unwrap();
    }

    #[test]
    fn a_session_alone_does_not_become_the_one_others_join() {
        let mut t = UdpSessions::new(9);
        let _alone = t.open(peer(1), dst(1), Share::Nothing, b"1").unwrap();
        let _shared = t.open(peer(1), dst(2), Share::Peer, b"2").unwrap();
        assert!(t.open(peer(1), dst(3), Share::Peer, b"3").is_none());
    }

    #[test]
    fn the_joined_destinations_of_one_peer_are_bounded() {
        let mut t = UdpSessions::new(9);
        let _s = t.open(peer(1), dst(0), Share::Peer, b"").unwrap();
        for p in 1..=MAX_JOINED as u16 + 1 {
            assert!(t.open(peer(1), dst(p), Share::Peer, b"").is_none());
        }
        assert_eq!(t.map[&(peer(1), None)].joined.len(), 1);
    }

    #[tokio::test]
    async fn hijacked_queries_of_one_peer_are_answered_from_the_server_each_one_asked() {
        let cfg = ibbur_proto::Config::from_json_str(
            r#"{"dns":{"servers":[{"tag":"local","address":"udp://127.0.0.1:9"}],
                "rules":[{"action":"reject"}],"final":"local"},
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"action":"hijack-dns"}]}}"#,
        )
        .unwrap();
        let dns = ibbur_router::DnsServer::from_config(cfg.dns.as_ref().unwrap(), None, None);
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&cfg, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&cfg).unwrap(),
            dns: Some(Arc::new(dns.unwrap())),
            stats: ibbur_proto::StatsRegistry::new(),
        });
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x03ads\x04test\x00\x00\x01\x00\x01");
        let mut t = UdpSessions::new(9);
        let session = t.open(peer(1), dst(53), Share::Peer, &query).unwrap();
        let other = SocketAddr::from(([192, 0, 2, 10], 5353));
        assert!(t.open(peer(1), other, Share::Peer, &query).is_none());
        let (tx, mut answers) = mpsc::channel(8);
        let inbound = Arc::new(UdpInbound {
            kind: "tproxy".into(),
            tag: "t".into(),
            timeout: Duration::from_secs(300),
        });
        let flow = UdpFlow {
            peer: peer(1),
            dst: dst(53),
            target: TargetAddr::Ip(dst(53)),
            to_dns: false,
        };
        let reply = UdpReply::Tun {
            tx,
            peer: peer(1),
            max: 1400,
        };
        tokio::spawn(serve_udp(rt, inbound, flow, session, reply));
        for from in [dst(53), other] {
            let a = tokio::time::timeout(Duration::from_secs(5), answers.recv()).await;
            let a = a.unwrap().unwrap();
            let SocketAddr::V4(want) = from else { panic!() };
            assert_eq!(a[12..16], want.ip().octets());
            assert_eq!(a[20..22], want.port().to_be_bytes());
        }
    }
}
