use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use portable_atomic::AtomicU64;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

use ibbur_proto::config::InboundConfig;
use ibbur_proto::{LogId, TargetAddr};
use ibbur_router::RouteAction;

use crate::relay::{
    InboundRuntime, UdpInbox, dial_target, log_inbound_packets, normalize_sockaddr, open_udp,
    parse_listen_addr, relay_tcp, udp_dial_target,
};

pub async fn run_tproxy_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    ready: crate::manager::Ready,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("0.0.0.0");
    let port = cfg.listen_port.unwrap_or(0);
    let bind_addr = parse_listen_addr(host, port)?;

    let (want_tcp, want_udp) = (cfg.wants_network("tcp"), cfg.wants_network("udp"));

    let cfg = Arc::new(cfg);
    let (tcp_bound, tcp_rx) = tokio::sync::oneshot::channel();
    let (udp_bound, udp_rx) = tokio::sync::oneshot::channel();
    let signal = async move {
        if tcp_rx.await.is_ok() && udp_rx.await.is_ok() {
            ready.done();
        }
        Ok::<(), anyhow::Error>(())
    };
    let tcp = async {
        match want_tcp {
            true => run_tproxy_tcp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), tcp_bound).await,
            false => {
                let _ = tcp_bound.send(());
                Ok(())
            }
        }
    };
    let udp = async {
        match want_udp {
            true => run_tproxy_udp(bind_addr, Arc::clone(&cfg), Arc::clone(&rt), udp_bound).await,
            false => {
                let _ = udp_bound.send(());
                Ok(())
            }
        }
    };
    tokio::try_join!(tcp, udp, signal)?;
    Ok(())
}

async fn run_tproxy_tcp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    crate::manager::bind_device((&sock).into(), cfg.bind_interface.as_deref())?;
    ibbur_outbound::direct::enable_keepalive(socket2::SockRef::from(&sock))?;
    sock.bind(&bind_addr.into())?;
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    let listener = TcpListener::from_std(std_listener)?;
    let _ = bound.send(());
    log::info!(
        "TPROXY TCP inbound '{}' listening on {}",
        cfg.tag,
        bind_addr
    );

    loop {
        let (stream, peer) =
            crate::manager::accept_with_backoff(&cfg.tag, || listener.accept()).await;
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let orig_dst = match stream.local_addr() {
            Ok(addr) => normalize_sockaddr(addr),
            Err(e) => {
                log::debug!("TPROXY TCP '{}' local_addr error for {peer}: {e}", cfg.tag);
                continue;
            }
        };
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let target = TargetAddr::Ip(orig_dst);
            if let Err(e) =
                relay_tcp(rt_c, &cfg_c.tag, "tproxy", peer, stream, target, None, None).await
            {
                log::debug!("tproxy {} -> {} error: {e:#}", peer, orig_dst);
            }
        });
    }
}

pub(crate) type UdpKey = (SocketAddr, SocketAddr);

struct UdpEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_active_secs: Arc<AtomicU64>,
}

pub(crate) struct UdpSession {
    rx: mpsc::Receiver<Vec<u8>>,
    last_active_secs: Arc<AtomicU64>,
    epoch: Instant,
}

pub(crate) struct UdpSessions {
    map: HashMap<UdpKey, UdpEntry>,
    max: usize,
    epoch: Instant,
    last_sweep: Instant,
}

impl UdpSessions {
    pub(crate) fn new(cfg: &InboundConfig) -> Self {
        Self {
            map: HashMap::new(),
            max: crate::relay::udp_nat_max(cfg),
            epoch: Instant::now(),
            last_sweep: Instant::now(),
        }
    }

    fn make_room(&mut self) {
        if self.map.len() < self.max {
            return;
        }
        self.map.retain(|_, s| !s.tx.is_closed());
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

    pub(crate) fn feed(&mut self, key: UdpKey, payload: Vec<u8>) -> Option<UdpSession> {
        let now_secs = self.epoch.elapsed().as_secs();
        if self.last_sweep.elapsed() >= Duration::from_secs(10) {
            self.map.retain(|_, s| !s.tx.is_closed());
            self.last_sweep = Instant::now();
        }
        if let Some(entry) = self.map.get(&key) {
            if !entry.tx.is_closed() {
                entry.last_active_secs.store(now_secs, Ordering::Relaxed);
                let _ = entry.tx.try_send(payload);
                return None;
            }
            self.map.remove(&key);
        }
        self.make_room();
        let (tx, rx) = mpsc::channel(32);
        let _ = tx.try_send(payload);
        let last_active_secs = Arc::new(AtomicU64::new(now_secs));
        let entry = UdpEntry {
            tx,
            last_active_secs: Arc::clone(&last_active_secs),
        };
        self.map.insert(key, entry);
        Some(UdpSession {
            rx,
            last_active_secs,
            epoch: self.epoch,
        })
    }
}

pub(crate) enum UdpReply {
    Spoofed(ReplySock),
    Listener(Arc<UdpSocket>, SocketAddr),
}

impl UdpReply {
    async fn send(&self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Spoofed(s) => s.send(data).await,
            Self::Listener(s, peer) => s.send_to(data, peer).await.map(|_| ()),
        }
    }
}

pub(crate) async fn serve_udp(
    rt: Arc<InboundRuntime>,
    cfg: Arc<InboundConfig>,
    peer: SocketAddr,
    target: TargetAddr,
    session: UdpSession,
    reply: impl FnOnce() -> Result<UdpReply>,
) {
    let (kind, tag) = (&cfg.inbound_type, &cfg.tag);
    log_inbound_packets(kind, tag, peer, &target);
    let touch = || {
        let now = session.epoch.elapsed().as_secs();
        session.last_active_secs.store(now, Ordering::Relaxed);
    };
    let mut rx = UdpInbox::new(session.rx);
    let dec = rx.route(&rt, tag, peer.ip(), &target).await;
    if dec.action == RouteAction::Reject
        || (dec.action == RouteAction::HijackDns && rt.dns.is_none())
    {
        return;
    }
    let reply = match reply() {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log::debug!("{kind} udp bind reply socket for {peer} failed: {e:#}");
            return;
        }
    };
    if let (RouteAction::HijackDns, Some(dns)) = (&dec.action, &rt.dns) {
        while let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
            touch();
            if let Some(answer) = dns.handle_udp_query(&pkt, Some(peer.ip())).await
                && reply.send(&answer).await.is_err()
            {
                break;
            }
        }
        return;
    }

    let dial_target = dial_target(&dec, target);
    let Some(link) = open_udp(&rt, kind, tag, peer, dial_target.clone(), &dec).await else {
        return;
    };
    let dial_target = udp_dial_target(&dec, &dial_target);
    let pkt_arc = Arc::new(link);
    let pkt_rx = Arc::clone(&pkt_arc);
    let reply_rx = Arc::clone(&reply);
    let expected_target = dial_target.clone();
    let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(8);

    let mut rx_task = tokio::spawn(async move {
        let mut rbuf = vec![0u8; 65_535];
        while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
            if matches!(*reply_rx, UdpReply::Spoofed(_))
                && !sender_matches_expected(&expected_target, &from_addr)
            {
                continue;
            }
            let _ = down_act_tx.try_send(());
            if reply_rx.send(&rbuf[..rn]).await.is_err() {
                break;
            }
        }
    });

    let idle = dec
        .udp_timeout
        .or(cfg.udp_timeout)
        .unwrap_or(Duration::from_secs(300));
    let deadline = tokio::time::sleep(idle);
    let closed = pkt_arc.closed();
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
                let Some(data) = res else {
                    break;
                };
                touch();
                deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                if pkt_arc.send_to(&data, &dial_target).await.is_err() {
                    break;
                }
            }
        }
    }
    rx_task.abort();
}

#[cfg(target_os = "linux")]
async fn run_tproxy_udp(
    bind_addr: SocketAddr,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
    bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    set_recv_orig_dst_addr(&sock, bind_addr.is_ipv6())?;
    crate::manager::bind_device((&sock).into(), cfg.bind_interface.as_deref())?;
    if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
        // Best-effort enable IPv4 transparent + origdst on dual-stack `[::]` socket.
        let _ = set_ip_transparent(&sock, false);
        let _ = set_recv_orig_dst_addr(&sock, false);
    }
    sock.bind(&bind_addr.into())?;

    let std_udp: std::net::UdpSocket = sock.into();
    let listener = UdpSocket::from_std(std_udp)?;
    let _ = bound.send(());
    let reply_mark = cfg.routing_mark.or_else(|| rt.router.default_mark());
    log::info!(
        "TPROXY UDP inbound '{}' listening on {} (reply_mark={:?})",
        cfg.tag,
        bind_addr,
        reply_mark
    );

    let mut table = UdpSessions::new(&cfg);
    let mut buf = vec![0u8; 65_535];

    loop {
        let (n, peer, orig_dst) = loop {
            listener.readable().await?;
            match listener.try_io(Interest::READABLE, || {
                recv_tproxy_udp(listener.as_raw_fd(), &mut buf)
            }) {
                Ok(v) => break v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    log::debug!("tproxy udp recvmsg error: {e}");
                    continue;
                }
            }
        };

        let peer = normalize_sockaddr(peer);
        let orig_dst = normalize_sockaddr(orig_dst);
        if peer.is_ipv6() != orig_dst.is_ipv6() {
            continue;
        }
        let Some(session) = table.feed((peer, orig_dst), buf[..n].to_vec()) else {
            continue;
        };
        let iface = cfg.bind_interface.clone();
        let reply = move || {
            ReplySock::bind(orig_dst, peer, reply_mark, iface.as_deref()).map(UdpReply::Spoofed)
        };
        let target = TargetAddr::Ip(orig_dst);
        let (rt, cfg) = (Arc::clone(&rt), Arc::clone(&cfg));
        tokio::spawn(LogId::new().scope(serve_udp(rt, cfg, peer, target, session, reply)));
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_tproxy_udp(
    _bind_addr: SocketAddr,
    _cfg: Arc<InboundConfig>,
    _rt: Arc<InboundRuntime>,
    _bound: tokio::sync::oneshot::Sender<()>,
) -> Result<()> {
    anyhow::bail!("TPROXY UDP is only supported on Linux")
}

#[cfg(any(target_os = "linux", test))]
fn sender_matches_expected(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_sockaddr(*got) == normalize_sockaddr(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct ReplySock {
    sock: UdpSocket,
    src: SocketAddr,
    peer: SocketAddr,
}

impl ReplySock {
    fn bind(
        orig_dst: SocketAddr,
        peer: SocketAddr,
        mark: Option<u32>,
        iface: Option<&str>,
    ) -> Result<Self> {
        let src = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
        let ipv6 = src.is_ipv6();
        let bind_ip: std::net::IpAddr = if ipv6 {
            std::net::Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1).into()
        } else {
            std::net::Ipv4Addr::new(192, 0, 0, 8).into()
        };
        let sock = Socket::new(
            if ipv6 { Domain::IPV6 } else { Domain::IPV4 },
            Type::DGRAM,
            Some(Protocol::UDP),
        )?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        if ipv6 {
            let _ = sock.set_only_v6(true);
        }
        if let Some(m) = mark
            && m != 0
        {
            sock.set_mark(m)?;
        }
        set_ip_transparent(&sock, ipv6)?;
        crate::manager::bind_device((&sock).into(), iface)?;
        sock.bind(&SocketAddr::new(bind_ip, src.port()).into())?;
        let std_udp: std::net::UdpSocket = sock.into();
        Ok(Self {
            sock: UdpSocket::from_std(std_udp)?,
            src,
            peer: SocketAddr::new(peer.ip().to_canonical(), peer.port()),
        })
    }

    async fn send(&self, data: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        self.sock
            .async_io(tokio::io::Interest::WRITABLE, || {
                send_from(self.sock.as_raw_fd(), data, self.src.ip(), self.peer)
            })
            .await
            .map(|_| ())
    }
}

#[cfg(target_os = "linux")]
fn send_from(
    fd: std::os::unix::io::RawFd,
    data: &[u8],
    src: std::net::IpAddr,
    peer: SocketAddr,
) -> std::io::Result<usize> {
    let peer: socket2::SockAddr = peer.into();
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cbuf = AlignedCmsgBuf([0u8; 256]);
    let (level, kind, info): (libc::c_int, libc::c_int, Vec<u8>) = match src {
        std::net::IpAddr::V4(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in_pktinfo>()];
            info[4..8].copy_from_slice(&ip.octets());
            (libc::SOL_IP, libc::IP_PKTINFO, info)
        }
        std::net::IpAddr::V6(ip) => {
            let mut info = vec![0u8; std::mem::size_of::<libc::in6_pktinfo>()];
            info[..16].copy_from_slice(&ip.octets());
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info)
        }
    };
    // SAFETY: msghdr points at live locals; the control buffer is aligned and large enough for one cmsg.
    let n = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = peer.as_ptr() as *mut libc::c_void;
        msg.msg_namelen = peer.len();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(info.len() as u32) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = kind;
        (*cmsg).cmsg_len = libc::CMSG_LEN(info.len() as u32) as _;
        std::ptr::copy_nonoverlapping(info.as_ptr(), libc::CMSG_DATA(cmsg), info.len());
        libc::sendmsg(fd, &msg, 0)
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(not(target_os = "linux"))]
fn send_from(
    _fd: std::os::unix::io::RawFd,
    _data: &[u8],
    _src: std::net::IpAddr,
    _peer: SocketAddr,
) -> std::io::Result<usize> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(target_os = "linux")]
#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 256]);

#[cfg(target_os = "linux")]
fn recv_tproxy_udp(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let peer = sockaddr_storage_to_std(&name, msg.msg_namelen)?;

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = read_unaligned(cmsg);
            let data = libc::CMSG_DATA(cmsg);
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin = read_unaligned(data.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                }
            } else if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin6 = read_unaligned(data.cast::<libc::sockaddr_in6>());
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message",
        )
    })?;
    Ok((rc as usize, peer, orig_dst))
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let fam = storage.ss_family as libc::c_int;
    if fam == libc::AF_INET && (len as usize) >= size_of::<libc::sockaddr_in>() {
        let sin = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>())
        };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else if fam == libc::AF_INET6 && (len as usize) >= size_of::<libc::sockaddr_in6>() {
        let sin6 = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {fam}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_ip_transparent(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("setsockopt IP_TRANSPARENT failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_recv_orig_dst_addr(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt IP_RECVORIGDSTADDR failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_ip_transparent(_sock: &Socket, _ipv6: bool) -> Result<()> {
    anyhow::bail!("TPROXY IP_TRANSPARENT is only supported on Linux")
}

#[cfg(test)]
mod tests {

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn replies_leave_from_the_original_destination_through_an_isolated_socket() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        for (client, orig, bound) in [
            ("127.0.0.1:0", "203.0.113.5:53", "192.0.0.8:53"),
            ("[::1]:0", "[2001:db8::5]:443", "[100::1]:443"),
        ] {
            let client = UdpSocket::bind(client).await.unwrap();
            let peer = client.local_addr().unwrap();
            let orig: SocketAddr = orig.parse().unwrap();
            let a = ReplySock::bind(orig, peer, None, None).unwrap();
            let b = ReplySock::bind(orig, peer, None, None).unwrap();
            for s in [&a, &b] {
                assert_eq!(s.sock.local_addr().unwrap(), bound.parse().unwrap());
                assert!(s.sock.peer_addr().is_err());
            }
            a.send(b"one").await.unwrap();
            b.send(b"two").await.unwrap();
            let mut buf = [0u8; 16];
            for want in [&b"one"[..], &b"two"[..]] {
                let (n, from) = client.recv_from(&mut buf).await.unwrap();
                assert_eq!((&buf[..n], from), (want, orig));
            }
        }
    }
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tproxy_sockets_bind_to_the_inbound_interface() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        assert!(
            std::process::Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let orig: SocketAddr = "[2001:db8::5]:443".parse().unwrap();
        let peer = client.local_addr().unwrap();
        let lo = ReplySock::bind(orig, peer, None, Some("lo")).unwrap();
        assert_eq!(
            socket2::SockRef::from(&lo.sock)
                .device()
                .unwrap()
                .as_deref(),
            Some(&b"lo"[..])
        );
        assert!(ReplySock::bind(orig, peer, None, Some("ibbur-nope0")).is_err());
        let ac =
            ibbur_proto::Config::from_json_str(r#"{"outbounds":[{"type":"direct","tag":"d"}]}"#)
                .unwrap();
        let rt = Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        });
        for net in ["tcp", "udp"] {
            let cfg: InboundConfig = serde_json::from_str(&format!(
                r#"{{"type":"tproxy","tag":"t","listen":"::1","listen_port":0,"network":"{net}","bind_interface":"ibbur-nope0"}}"#
            ))
            .unwrap();
            let ready = crate::manager::Ready::idle();
            let res = tokio::time::timeout(
                Duration::from_secs(2),
                run_tproxy_inbound(cfg, Arc::clone(&rt), ready),
            )
            .await;
            assert!(matches!(res, Ok(Err(_))), "{net}");
        }
    }

    fn session(last: u64) -> (UdpEntry, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(1);
        let s = UdpEntry {
            tx,
            last_active_secs: Arc::new(AtomicU64::new(last)),
        };
        (s, rx)
    }

    fn tproxy_cfg(extra: &str) -> InboundConfig {
        serde_json::from_str(&format!(
            r#"{{"type":"tproxy","tag":"tp","listen_port":1{extra}}}"#
        ))
        .unwrap()
    }

    fn key(port: u16) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::from(([10, 0, 0, 1], port)),
            "1.1.1.1:53".parse().unwrap(),
        )
    }

    #[test]
    fn udp_nat_max_caps_the_sessions_and_evicts_the_least_recent() {
        let mut t = UdpSessions::new(&tproxy_cfg(r#","udp_nat_max":2"#));
        let (old, old_rx) = session(1);
        let (new, _new_rx) = session(5);
        t.map.insert(key(1), old);
        t.map.insert(key(2), new);
        t.make_room();
        assert_eq!(t.map.len(), 1);
        assert!(t.map.contains_key(&key(2)));
        assert!(old_rx.is_closed());
    }

    #[test]
    fn a_new_peer_over_the_cap_takes_the_place_of_an_old_one() {
        let mut t = UdpSessions::new(&tproxy_cfg(r#","udp_nat_max":1"#));
        let mut first = t.feed(key(1), vec![1]).unwrap();
        let second = t.feed(key(2), vec![2]);
        assert!(second.is_some());
        assert_eq!(t.map.len(), 1);
        assert_eq!(first.rx.try_recv(), Ok(vec![1]));
        assert!(first.rx.is_closed());
    }

    #[test]
    fn without_udp_nat_max_tproxy_keeps_as_many_sessions_as_tun() {
        let mut t = UdpSessions::new(&tproxy_cfg(""));
        let mut rxs = Vec::new();
        for p in 0..1023 {
            let (s, rx) = session(p as u64);
            t.map.insert(key(p), s);
            rxs.push(rx);
        }
        t.make_room();
        assert_eq!(t.map.len(), 1023);
        let (s, rx) = session(2000);
        t.map.insert(key(5000), s);
        rxs.push(rx);
        t.make_room();
        assert_eq!(t.map.len(), 1023);
        assert!(!t.map.contains_key(&key(0)));
    }

    #[test]
    fn sender_matches_expected_handles_v4_v6_and_domain() {
        let exp_ip = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:53".parse().unwrap())
        ));
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("[::ffff:8.8.8.8]:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("1.1.1.1:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:5353".parse().unwrap())
        ));

        let exp_dom = TargetAddr::Domain("dns.google".to_string(), 53);
        assert!(sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("DNS.GOOGLE".to_string(), 53)
        ));
        assert!(!sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("evil.test".to_string(), 53)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sockaddr_storage_to_std_decodes_network_byte_order() {
        use std::mem::{size_of, zeroed};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 53u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(192, 0, 2, 10)).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                sin,
            );
        }
        let sa = sockaddr_storage_to_std(&storage, size_of::<libc::sockaddr_in>() as _).unwrap();
        assert_eq!(
            sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );

        let mut storage6: libc::sockaddr_storage = unsafe { zeroed() };
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let sin6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: v6.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage6 as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                sin6,
            );
        }
        let sa6 = sockaddr_storage_to_std(&storage6, size_of::<libc::sockaddr_in6>() as _).unwrap();
        assert_eq!(sa6, SocketAddr::new(IpAddr::V6(v6), 443));
    }
}
