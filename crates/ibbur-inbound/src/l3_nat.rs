//! Stateful L3 NAT (IPv4 + IPv6, TCP / UDP / ICMP) with RFC 1624 incremental checksum updates,
//! TCP SYN/SYN-ACK MSS clamping, ICMP PMTUD synthesis, and ICMP error reverse translation.
//!
//! Used by `tun.rs` to forward raw IP packets straight from `/dev/net/tun` into L3 tunnel
//! outbounds (`wireguard`, `awg`, `masque`) without terminating TCP in `smoltcp`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ibbur_proto::L3TunnelInfo;

const MAX_L3_NAT_ENTRIES: usize = crate::tun::MAX_L3_PINNED_FLOWS + 1024;
const EVICT_BATCH: usize = 64;
const ICMP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NatFlowKey {
    proto: u8,
    client_ip: IpAddr,
    client_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct NatEntry {
    key: NatFlowKey,
    flows: u32,
    last_active: Instant,
}

impl NatEntry {
    fn is_icmp(&self) -> bool {
        matches!(self.key.proto, IPPROTO_ICMP | IPPROTO_ICMPV6)
    }
}

/// Outcome of attempting to NAT-translate an outbound IP packet from `/dev/net/tun` to an L3 tunnel.
#[derive(Debug, PartialEq, Eq)]
pub enum OutboundNatAction {
    /// Packet was rewritten in-place and is ready to transmit into the L3 tunnel.
    Forward,
    /// Packet exceeded the tunnel MTU (IPv4 DF or IPv6); write this synthesized ICMP PMTUD error
    /// back into `/dev/net/tun` so Linux immediately reduces PMTU / TCP MSS.
    SendIcmpBack(Vec<u8>),
    ForwardMany(Vec<Vec<u8>>),
    /// Packet cannot be L3-forwarded (unsupported IP version/protocol, missing local address family,
    /// fragmented IPv4, or NAT table exhaustion).
    Drop,
}

pub struct L3NatTable {
    info: L3TunnelInfo,
    fwd: HashMap<NatFlowKey, u16>,
    rev: HashMap<(u8, u16), NatEntry>,
    udp_clients: HashMap<(IpAddr, u16), u16>,
    next_port: u16,
}

impl L3NatTable {
    pub fn new(info: L3TunnelInfo) -> Self {
        Self {
            info,
            fwd: HashMap::new(),
            rev: HashMap::new(),
            udp_clients: HashMap::new(),
            next_port: info.nat_port_min,
        }
    }

    pub fn info(&self) -> L3TunnelInfo {
        self.info
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rev.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rev.is_empty()
    }

    pub fn prune_icmp(&mut self, now: Instant) {
        self.rev.retain(|_, e| {
            let keep =
                !e.is_icmp() || now.saturating_duration_since(e.last_active) < ICMP_IDLE_TIMEOUT;
            if !keep {
                self.fwd.remove(&e.key);
            }
            keep
        });
    }

    /// Removes a specific flow mapping from both forward and reverse NAT tables so delayed
    /// packets from a previously attached L3 tunnel cannot collide with a re-routed connection.
    pub fn remove_flow(
        &mut self,
        proto: u8,
        client_ip: IpAddr,
        client_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> bool {
        let key = NatFlowKey {
            proto,
            client_ip,
            client_port,
            dst_ip,
            dst_port,
        };
        let Some(nat_port) = self.fwd.remove(&key) else {
            return false;
        };
        if let Some(entry) = self.rev.get_mut(&(proto, nat_port)) {
            entry.flows -= 1;
            if entry.flows == 0 {
                self.rev.remove(&(proto, nat_port));
                if proto == IPPROTO_UDP {
                    self.udp_clients.remove(&(client_ip, client_port));
                }
            } else if entry.key == key {
                let mut rest = self.fwd.iter();
                if let Some((k, _)) = rest.find(|(k, p)| k.proto == proto && **p == nat_port) {
                    entry.key = *k;
                }
            }
        }
        true
    }

    pub fn udp_anchor(&self, client_ip: IpAddr, client_port: u16) -> Option<(IpAddr, u16)> {
        let nat_port = self.udp_clients.get(&(client_ip, client_port))?;
        let key = self.rev.get(&(IPPROTO_UDP, *nat_port))?.key;
        Some((key.dst_ip, key.dst_port))
    }

    fn quoted_client(
        &self,
        proto: u8,
        nat_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<(IpAddr, u16)> {
        let mut key = self.rev.get(&(proto, nat_port))?.key;
        (key.dst_ip, key.dst_port) = (dst_ip, dst_port);
        (self.fwd.get(&key) == Some(&nat_port)).then_some((key.client_ip, key.client_port))
    }

    fn evict_oldest(&mut self) {
        let mut order: Vec<_> = self
            .rev
            .iter()
            .map(|(k, e)| ((!e.is_icmp(), e.last_active), *k))
            .collect();
        let n = EVICT_BATCH.min(order.len());
        if n == 0 {
            return;
        }
        order.select_nth_unstable(n - 1);
        for (_, k) in &order[..n] {
            if let Some(e) = self.rev.remove(k) {
                self.fwd.remove(&e.key);
                if k.0 == IPPROTO_UDP {
                    let client = (e.key.client_ip, e.key.client_port);
                    self.udp_clients.remove(&client);
                }
                if e.flows > 1 {
                    self.fwd.retain(|f, p| (f.proto, *p) != *k);
                }
            }
        }
    }

    fn get_or_alloc(&mut self, key: NatFlowKey, now: Instant) -> Option<u16> {
        if let Some(&nat_port) = self.fwd.get(&key) {
            if let Some(entry) = self.rev.get_mut(&(key.proto, nat_port)) {
                entry.last_active = now;
                return Some(nat_port);
            }
            self.fwd.remove(&key);
        }

        if self.fwd.len() >= MAX_L3_NAT_ENTRIES {
            self.evict_oldest();
        }

        let client = (key.client_ip, key.client_port);
        if key.proto == IPPROTO_UDP
            && let Some(&nat_port) = self.udp_clients.get(&client)
            && let Some(entry) = self.rev.get_mut(&(IPPROTO_UDP, nat_port))
        {
            entry.flows += 1;
            entry.last_active = now;
            self.fwd.insert(key, nat_port);
            return Some(nat_port);
        }

        if self.info.nat_port_min > self.info.nat_port_max {
            return None;
        }
        let span = usize::from(self.info.nat_port_max - self.info.nat_port_min) + 1;
        let mut port = self
            .next_port
            .clamp(self.info.nat_port_min, self.info.nat_port_max);
        for _ in 0..span {
            let candidate = port;
            port = if port >= self.info.nat_port_max {
                self.info.nat_port_min
            } else {
                port + 1
            };
            if !self.rev.contains_key(&(key.proto, candidate)) {
                self.next_port = port;
                self.fwd.insert(key, candidate);
                if key.proto == IPPROTO_UDP {
                    self.udp_clients.insert(client, candidate);
                }
                self.rev.insert(
                    (key.proto, candidate),
                    NatEntry {
                        key,
                        flows: 1,
                        last_active: now,
                    },
                );
                return Some(candidate);
            }
        }
        None
    }

    /// Rewrites an outbound IPv4/IPv6 packet from `/dev/net/tun` in-place so its source IP
    /// becomes the tunnel's local address and its source port / ICMP Echo ID becomes an
    /// exclusively allocated NAT port in `[nat_port_min, nat_port_max]`.
    pub fn translate_outbound(
        &mut self,
        pkt: &mut Vec<u8>,
        now: Instant,
        joined: bool,
    ) -> OutboundNatAction {
        if pkt.is_empty() {
            return OutboundNatAction::Drop;
        }
        match pkt[0] >> 4 {
            4 => self.translate_outbound_v4(pkt, now),
            6 => self.translate_outbound_v6(pkt, now, joined),
            _ => OutboundNatAction::Drop,
        }
    }

    fn translate_outbound_v4(&mut self, pkt: &mut Vec<u8>, now: Instant) -> OutboundNatAction {
        let Some(local_v4) = self.info.local_v4 else {
            return OutboundNatAction::Drop;
        };
        if pkt.len() < 20 {
            return OutboundNatAction::Drop;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return OutboundNatAction::Drop;
        }
        pkt.truncate(total_len);
        // Drop IPv4 fragments (offset != 0 or MF != 0)
        let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag & 0x3fff) != 0 {
            return OutboundNatAction::Drop;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        // Synthesize ICMPv4 Fragmentation Needed if packet exceeds tunnel MTU with DF set.
        // Prefer `dst_ip` as sender so Linux strict `rp_filter=1` on policy-routed TUNs accepts it,
        // and never emit ICMP errors for multicast/broadcast/unspecified source addresses (RFC 1812).
        let split = total_len > self.info.mtu && (frag & 0x4000) == 0;
        if total_len > self.info.mtu && !split {
            let src_valid =
                !src_ip.is_multicast() && !src_ip.is_broadcast() && !src_ip.is_unspecified();
            let dst_valid =
                !dst_ip.is_multicast() && !dst_ip.is_broadcast() && !dst_ip.is_unspecified();
            if src_valid
                && dst_valid
                && !(proto == IPPROTO_ICMP && total_len > ihl && pkt[ihl] != 8)
            {
                let sender = if dst_ip != src_ip { dst_ip } else { local_v4 };
                return OutboundNatAction::SendIcmpBack(build_icmpv4_unreachable(
                    sender,
                    src_ip,
                    4,
                    self.info.mtu.min(u16::MAX as usize) as u16,
                    pkt,
                    ihl,
                ));
            }
            return OutboundNatAction::Drop;
        }

        let action = match proto {
            IPPROTO_TCP => {
                if total_len < ihl + 20 {
                    return OutboundNatAction::Drop;
                }
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let flags = pkt[ihl + 13];
                let key = NatFlowKey {
                    proto: IPPROTO_TCP,
                    client_ip: IpAddr::V4(src_ip),
                    client_port: src_port,
                    dst_ip: IpAddr::V4(dst_ip),
                    dst_port,
                };
                let Some(nat_port) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                // Rewrite IPv4 src_ip + IPv4 header checksum
                let old_src = src_ip.octets();
                let new_src = local_v4.octets();
                pkt[12..16].copy_from_slice(&new_src);
                let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                let new_ip_csum = csum_update_bytes(old_ip_csum, &old_src, &new_src);
                pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                // Rewrite TCP src_port + TCP checksum (pseudo-header src_ip + src_port)
                pkt[ihl..ihl + 2].copy_from_slice(&nat_port.to_be_bytes());
                let old_tcp_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
                let mut new_tcp_csum = csum_update_bytes(old_tcp_csum, &old_src, &new_src);
                new_tcp_csum = csum_update_u16(new_tcp_csum, src_port, nat_port);
                pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp_csum.to_be_bytes());

                // Clamp TCP MSS on SYN to prevent downstream MTU blackholes
                if (flags & 0x02) != 0 {
                    let max_mss = self
                        .info
                        .mtu
                        .saturating_sub(40)
                        .clamp(536, u16::MAX as usize) as u16;
                    clamp_tcp_mss(&mut pkt[ihl..], max_mss);
                }
                OutboundNatAction::Forward
            }
            IPPROTO_UDP => {
                if total_len < ihl + 8 {
                    return OutboundNatAction::Drop;
                }
                let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
                if udp_len < 8 || ihl + udp_len > total_len {
                    return OutboundNatAction::Drop;
                }
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let key = NatFlowKey {
                    proto: IPPROTO_UDP,
                    client_ip: IpAddr::V4(src_ip),
                    client_port: src_port,
                    dst_ip: IpAddr::V4(dst_ip),
                    dst_port,
                };
                let Some(nat_port) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                let old_src = src_ip.octets();
                let new_src = local_v4.octets();
                pkt[12..16].copy_from_slice(&new_src);
                let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                let new_ip_csum = csum_update_bytes(old_ip_csum, &old_src, &new_src);
                pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                pkt[ihl..ihl + 2].copy_from_slice(&nat_port.to_be_bytes());
                let old_udp_csum = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
                if old_udp_csum != 0 {
                    let mut new_udp_csum = csum_update_bytes(old_udp_csum, &old_src, &new_src);
                    new_udp_csum = csum_update_u16(new_udp_csum, src_port, nat_port);
                    if new_udp_csum == 0 {
                        new_udp_csum = 0xffff;
                    }
                    pkt[ihl + 6..ihl + 8].copy_from_slice(&new_udp_csum.to_be_bytes());
                }
                OutboundNatAction::Forward
            }
            IPPROTO_ICMP => {
                // ICMPv4 Echo Request (type 8)
                if total_len < ihl + 8 || pkt[ihl] != 8 {
                    return OutboundNatAction::Drop;
                }
                let echo_id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
                let key = NatFlowKey {
                    proto: IPPROTO_ICMP,
                    client_ip: IpAddr::V4(src_ip),
                    client_port: echo_id,
                    dst_ip: IpAddr::V4(dst_ip),
                    dst_port: 0,
                };
                let Some(nat_id) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                let old_src = src_ip.octets();
                let new_src = local_v4.octets();
                pkt[12..16].copy_from_slice(&new_src);
                let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                let new_ip_csum = csum_update_bytes(old_ip_csum, &old_src, &new_src);
                pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                pkt[ihl + 4..ihl + 6].copy_from_slice(&nat_id.to_be_bytes());
                let old_icmp_csum = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let new_icmp_csum = csum_update_u16(old_icmp_csum, echo_id, nat_id);
                pkt[ihl + 2..ihl + 4].copy_from_slice(&new_icmp_csum.to_be_bytes());
                OutboundNatAction::Forward
            }
            _ => OutboundNatAction::Drop,
        };
        self.split_if(split, action, pkt)
    }

    fn translate_outbound_v6(
        &mut self,
        pkt: &mut Vec<u8>,
        now: Instant,
        joined: bool,
    ) -> OutboundNatAction {
        let Some(local_v6) = self.info.local_v6 else {
            return OutboundNatAction::Drop;
        };
        if pkt.len() < 40 {
            return OutboundNatAction::Drop;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let total_len = 40 + payload_len;
        if total_len > pkt.len() {
            return OutboundNatAction::Drop;
        }
        pkt.truncate(total_len);
        let next_hdr = pkt[6];
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&pkt[8..24]);
        let src_ip = Ipv6Addr::from(src_bytes);
        let mut dst_bytes = [0u8; 16];
        dst_bytes.copy_from_slice(&pkt[24..40]);
        let dst_ip = Ipv6Addr::from(dst_bytes);

        if total_len > self.info.mtu && !joined {
            // Never emit ICMPv6 error in response to an ICMPv6 error (types 0..127)
            // or multicast/unspecified src/dst (RFC 4443 §2.4(e)); prefer `dst_ip` for rp_filter.
            let src_valid = !src_ip.is_multicast() && !src_ip.is_unspecified();
            let dst_valid = !dst_ip.is_multicast() && !dst_ip.is_unspecified();
            if src_valid
                && dst_valid
                && !(next_hdr == IPPROTO_ICMPV6 && total_len > 40 && pkt[40] < 128)
            {
                let sender = if dst_ip != src_ip { dst_ip } else { local_v6 };
                return OutboundNatAction::SendIcmpBack(build_icmpv6_error(
                    sender,
                    src_ip,
                    [2, 0],
                    self.info.mtu as u32,
                    pkt,
                ));
            }
            return OutboundNatAction::Drop;
        }

        let action = match next_hdr {
            IPPROTO_TCP => {
                if total_len < 60 {
                    return OutboundNatAction::Drop;
                }
                let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                let flags = pkt[53];
                let key = NatFlowKey {
                    proto: IPPROTO_TCP,
                    client_ip: IpAddr::V6(src_ip),
                    client_port: src_port,
                    dst_ip: IpAddr::V6(dst_ip),
                    dst_port,
                };
                let Some(nat_port) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                let new_src = local_v6.octets();
                pkt[8..24].copy_from_slice(&new_src);
                pkt[40..42].copy_from_slice(&nat_port.to_be_bytes());
                let old_tcp_csum = u16::from_be_bytes([pkt[56], pkt[57]]);
                let mut new_tcp_csum = csum_update_bytes(old_tcp_csum, &src_bytes, &new_src);
                new_tcp_csum = csum_update_u16(new_tcp_csum, src_port, nat_port);
                pkt[56..58].copy_from_slice(&new_tcp_csum.to_be_bytes());

                if (flags & 0x02) != 0 {
                    let max_mss = self
                        .info
                        .mtu
                        .saturating_sub(60)
                        .clamp(516, u16::MAX as usize) as u16;
                    clamp_tcp_mss(&mut pkt[40..], max_mss);
                }
                OutboundNatAction::Forward
            }
            IPPROTO_UDP => {
                if total_len < 48 {
                    return OutboundNatAction::Drop;
                }
                let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
                if udp_len < 8 || 40 + udp_len > total_len {
                    return OutboundNatAction::Drop;
                }
                // RFC 8200 §8.1: IPv6 UDP zero checksum is invalid and MUST be discarded.
                let old_udp_csum = u16::from_be_bytes([pkt[46], pkt[47]]);
                if old_udp_csum == 0 {
                    return OutboundNatAction::Drop;
                }
                let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                let key = NatFlowKey {
                    proto: IPPROTO_UDP,
                    client_ip: IpAddr::V6(src_ip),
                    client_port: src_port,
                    dst_ip: IpAddr::V6(dst_ip),
                    dst_port,
                };
                let Some(nat_port) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                let new_src = local_v6.octets();
                pkt[8..24].copy_from_slice(&new_src);
                pkt[40..42].copy_from_slice(&nat_port.to_be_bytes());
                let mut new_udp_csum = csum_update_bytes(old_udp_csum, &src_bytes, &new_src);
                new_udp_csum = csum_update_u16(new_udp_csum, src_port, nat_port);
                if new_udp_csum == 0 {
                    new_udp_csum = 0xffff;
                }
                pkt[46..48].copy_from_slice(&new_udp_csum.to_be_bytes());
                OutboundNatAction::Forward
            }
            IPPROTO_ICMPV6 => {
                // ICMPv6 Echo Request (type 128)
                if total_len < 48 || pkt[40] != 128 {
                    return OutboundNatAction::Drop;
                }
                let echo_id = u16::from_be_bytes([pkt[44], pkt[45]]);
                let key = NatFlowKey {
                    proto: IPPROTO_ICMPV6,
                    client_ip: IpAddr::V6(src_ip),
                    client_port: echo_id,
                    dst_ip: IpAddr::V6(dst_ip),
                    dst_port: 0,
                };
                let Some(nat_id) = self.get_or_alloc(key, now) else {
                    return OutboundNatAction::Drop;
                };

                let new_src = local_v6.octets();
                pkt[8..24].copy_from_slice(&new_src);
                pkt[44..46].copy_from_slice(&nat_id.to_be_bytes());
                let old_csum = u16::from_be_bytes([pkt[42], pkt[43]]);
                let mut new_csum = csum_update_bytes(old_csum, &src_bytes, &new_src);
                new_csum = csum_update_u16(new_csum, echo_id, nat_id);
                pkt[42..44].copy_from_slice(&new_csum.to_be_bytes());
                OutboundNatAction::Forward
            }
            _ => OutboundNatAction::Drop,
        };
        self.split_if(joined, action, pkt)
    }

    fn split_if(
        &self,
        split: bool,
        action: OutboundNatAction,
        pkt: &mut Vec<u8>,
    ) -> OutboundNatAction {
        if split && matches!(action, OutboundNatAction::Forward) {
            return OutboundNatAction::ForwardMany(ibbur_outbound::frag::split(
                std::mem::take(pkt),
                self.info.mtu,
            ));
        }
        action
    }

    /// Rewrites an inbound IPv4/IPv6 packet from the L3 tunnel in-place back to the original
    /// client IP and source port / ICMP Echo ID. Returns `true` if matched and ready for `/dev/net/tun`.
    pub fn translate_inbound(&mut self, pkt: &mut Vec<u8>, now: Instant) -> bool {
        if pkt.is_empty() {
            return false;
        }
        match pkt[0] >> 4 {
            4 => self.translate_inbound_v4(pkt, now),
            6 => self.translate_inbound_v6(pkt, now),
            _ => false,
        }
    }

    fn translate_inbound_v4(&mut self, pkt: &mut Vec<u8>, now: Instant) -> bool {
        if pkt.len() < 20 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return false;
        }
        pkt.truncate(total_len);
        let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag & 0x3fff) != 0 {
            return false;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let old_dst = [pkt[16], pkt[17], pkt[18], pkt[19]];

        match proto {
            IPPROTO_TCP => {
                if total_len < ihl + 20 {
                    return false;
                }
                let remote_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let nat_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let flags = pkt[ihl + 13];
                let Some(entry) = self.rev.get_mut(&(IPPROTO_TCP, nat_port)) else {
                    return false;
                };
                if entry.key.dst_ip != IpAddr::V4(src_ip) || entry.key.dst_port != remote_port {
                    return false;
                }
                let IpAddr::V4(client_v4) = entry.key.client_ip else {
                    return false;
                };
                let client_port = entry.key.client_port;
                entry.last_active = now;

                let new_dst = client_v4.octets();
                pkt[16..20].copy_from_slice(&new_dst);
                let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                let new_ip_csum = csum_update_bytes(old_ip_csum, &old_dst, &new_dst);
                pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                pkt[ihl + 2..ihl + 4].copy_from_slice(&client_port.to_be_bytes());
                let old_tcp_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
                let mut new_tcp_csum = csum_update_bytes(old_tcp_csum, &old_dst, &new_dst);
                new_tcp_csum = csum_update_u16(new_tcp_csum, nat_port, client_port);
                pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp_csum.to_be_bytes());

                if (flags & 0x02) != 0 {
                    let max_mss = self
                        .info
                        .mtu
                        .saturating_sub(40)
                        .clamp(536, u16::MAX as usize) as u16;
                    clamp_tcp_mss(&mut pkt[ihl..], max_mss);
                }
                true
            }
            IPPROTO_UDP => {
                if total_len < ihl + 8 {
                    return false;
                }
                let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
                if udp_len < 8 || ihl + udp_len > total_len {
                    return false;
                }
                let nat_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let Some(entry) = self.rev.get_mut(&(IPPROTO_UDP, nat_port)) else {
                    return false;
                };
                let IpAddr::V4(client_v4) = entry.key.client_ip else {
                    return false;
                };
                let client_port = entry.key.client_port;
                entry.last_active = now;

                let new_dst = client_v4.octets();
                pkt[16..20].copy_from_slice(&new_dst);
                let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                let new_ip_csum = csum_update_bytes(old_ip_csum, &old_dst, &new_dst);
                pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                pkt[ihl + 2..ihl + 4].copy_from_slice(&client_port.to_be_bytes());
                let old_udp_csum = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
                if old_udp_csum != 0 {
                    let mut new_udp_csum = csum_update_bytes(old_udp_csum, &old_dst, &new_dst);
                    new_udp_csum = csum_update_u16(new_udp_csum, nat_port, client_port);
                    if new_udp_csum == 0 {
                        new_udp_csum = 0xffff;
                    }
                    pkt[ihl + 6..ihl + 8].copy_from_slice(&new_udp_csum.to_be_bytes());
                }
                true
            }
            IPPROTO_ICMP => {
                if total_len < ihl + 8 {
                    return false;
                }
                match pkt[ihl] {
                    // ICMPv4 Echo Reply
                    0 => {
                        let nat_id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
                        let Some(entry) = self.rev.get_mut(&(IPPROTO_ICMP, nat_id)) else {
                            return false;
                        };
                        if entry.key.dst_ip != IpAddr::V4(src_ip) {
                            return false;
                        }
                        let IpAddr::V4(client_v4) = entry.key.client_ip else {
                            return false;
                        };
                        let client_id = entry.key.client_port;
                        entry.last_active = now;

                        let new_dst = client_v4.octets();
                        pkt[16..20].copy_from_slice(&new_dst);
                        let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                        let new_ip_csum = csum_update_bytes(old_ip_csum, &old_dst, &new_dst);
                        pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                        pkt[ihl + 4..ihl + 6].copy_from_slice(&client_id.to_be_bytes());
                        let old_icmp_csum = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                        let new_icmp_csum = csum_update_u16(old_icmp_csum, nat_id, client_id);
                        pkt[ihl + 2..ihl + 4].copy_from_slice(&new_icmp_csum.to_be_bytes());
                        true
                    }
                    // ICMPv4 Error (Dest Unreachable / Time Exceeded / Parameter Problem)
                    3 | 11 | 12 if total_len >= ihl + 8 + 20 + 8 => {
                        let inner_off = ihl + 8;
                        if pkt[inner_off] >> 4 != 4 {
                            return false;
                        }
                        let inner_frag =
                            u16::from_be_bytes([pkt[inner_off + 6], pkt[inner_off + 7]]);
                        if (inner_frag & 0x1fff) != 0 {
                            return false;
                        }
                        let inner_ihl = ((pkt[inner_off] & 0x0f) as usize) * 4;
                        if inner_ihl < 20 || total_len < inner_off + inner_ihl + 8 {
                            return false;
                        }
                        let inner_proto = pkt[inner_off + 9];
                        let inner_dst = Ipv4Addr::new(
                            pkt[inner_off + 16],
                            pkt[inner_off + 17],
                            pkt[inner_off + 18],
                            pkt[inner_off + 19],
                        );
                        let (nat_port, inner_dst_port, is_icmp_echo) = match inner_proto {
                            IPPROTO_TCP | IPPROTO_UDP => (
                                u16::from_be_bytes([
                                    pkt[inner_off + inner_ihl],
                                    pkt[inner_off + inner_ihl + 1],
                                ]),
                                u16::from_be_bytes([
                                    pkt[inner_off + inner_ihl + 2],
                                    pkt[inner_off + inner_ihl + 3],
                                ]),
                                false,
                            ),
                            IPPROTO_ICMP if pkt[inner_off + inner_ihl] == 8 => (
                                u16::from_be_bytes([
                                    pkt[inner_off + inner_ihl + 4],
                                    pkt[inner_off + inner_ihl + 5],
                                ]),
                                0,
                                true,
                            ),
                            _ => return false,
                        };
                        let inner_dst = IpAddr::V4(inner_dst);
                        let Some((IpAddr::V4(client_v4), client_port)) =
                            self.quoted_client(inner_proto, nat_port, inner_dst, inner_dst_port)
                        else {
                            return false;
                        };
                        let client_bytes = client_v4.octets();

                        // 1. Rewrite outer IPv4 dst_ip + header checksum
                        pkt[16..20].copy_from_slice(&client_bytes);
                        let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
                        let new_ip_csum = csum_update_bytes(old_ip_csum, &old_dst, &client_bytes);
                        pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

                        // 2. Rewrite inner IPv4 src_ip + inner header checksum
                        let old_inner_src = [
                            pkt[inner_off + 12],
                            pkt[inner_off + 13],
                            pkt[inner_off + 14],
                            pkt[inner_off + 15],
                        ];
                        pkt[inner_off + 12..inner_off + 16].copy_from_slice(&client_bytes);
                        let old_inner_csum =
                            u16::from_be_bytes([pkt[inner_off + 10], pkt[inner_off + 11]]);
                        let new_inner_csum =
                            csum_update_bytes(old_inner_csum, &old_inner_src, &client_bytes);
                        pkt[inner_off + 10..inner_off + 12]
                            .copy_from_slice(&new_inner_csum.to_be_bytes());

                        // 3. Rewrite inner src_port / Echo ID
                        if is_icmp_echo {
                            pkt[inner_off + inner_ihl + 4..inner_off + inner_ihl + 6]
                                .copy_from_slice(&client_port.to_be_bytes());
                        } else {
                            pkt[inner_off + inner_ihl..inner_off + inner_ihl + 2]
                                .copy_from_slice(&client_port.to_be_bytes());
                        }

                        // 4. Recompute outer ICMPv4 checksum cleanly over the small ICMP error body
                        pkt[ihl + 2..ihl + 4].fill(0);
                        let icmp_csum = fold_checksum(checksum_sum(&pkt[ihl..total_len]));
                        pkt[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn translate_inbound_v6(&mut self, pkt: &mut Vec<u8>, now: Instant) -> bool {
        if pkt.len() < 40 {
            return false;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let total_len = 40 + payload_len;
        if total_len > pkt.len() {
            return false;
        }
        pkt.truncate(total_len);
        let next_hdr = pkt[6];
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&pkt[8..24]);
        let src_ip = Ipv6Addr::from(src_bytes);
        let mut old_dst = [0u8; 16];
        old_dst.copy_from_slice(&pkt[24..40]);

        match next_hdr {
            IPPROTO_TCP => {
                if total_len < 60 {
                    return false;
                }
                let remote_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                let nat_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                let flags = pkt[53];
                let Some(entry) = self.rev.get_mut(&(IPPROTO_TCP, nat_port)) else {
                    return false;
                };
                if entry.key.dst_ip != IpAddr::V6(src_ip) || entry.key.dst_port != remote_port {
                    return false;
                }
                let IpAddr::V6(client_v6) = entry.key.client_ip else {
                    return false;
                };
                let client_port = entry.key.client_port;
                entry.last_active = now;

                let new_dst = client_v6.octets();
                pkt[24..40].copy_from_slice(&new_dst);
                pkt[42..44].copy_from_slice(&client_port.to_be_bytes());
                let old_tcp_csum = u16::from_be_bytes([pkt[56], pkt[57]]);
                let mut new_tcp_csum = csum_update_bytes(old_tcp_csum, &old_dst, &new_dst);
                new_tcp_csum = csum_update_u16(new_tcp_csum, nat_port, client_port);
                pkt[56..58].copy_from_slice(&new_tcp_csum.to_be_bytes());

                if (flags & 0x02) != 0 {
                    let max_mss = self
                        .info
                        .mtu
                        .saturating_sub(60)
                        .clamp(516, u16::MAX as usize) as u16;
                    clamp_tcp_mss(&mut pkt[40..], max_mss);
                }
                true
            }
            IPPROTO_UDP => {
                if total_len < 48 {
                    return false;
                }
                let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
                if udp_len < 8 || 40 + udp_len > total_len {
                    return false;
                }
                let old_udp_csum = u16::from_be_bytes([pkt[46], pkt[47]]);
                if old_udp_csum == 0 {
                    return false;
                }
                let nat_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                let Some(entry) = self.rev.get_mut(&(IPPROTO_UDP, nat_port)) else {
                    return false;
                };
                let IpAddr::V6(client_v6) = entry.key.client_ip else {
                    return false;
                };
                let client_port = entry.key.client_port;
                entry.last_active = now;

                let new_dst = client_v6.octets();
                pkt[24..40].copy_from_slice(&new_dst);
                pkt[42..44].copy_from_slice(&client_port.to_be_bytes());
                let mut new_udp_csum = csum_update_bytes(old_udp_csum, &old_dst, &new_dst);
                new_udp_csum = csum_update_u16(new_udp_csum, nat_port, client_port);
                if new_udp_csum == 0 {
                    new_udp_csum = 0xffff;
                }
                pkt[46..48].copy_from_slice(&new_udp_csum.to_be_bytes());
                true
            }
            IPPROTO_ICMPV6 => {
                if total_len < 48 {
                    return false;
                }
                match pkt[40] {
                    // ICMPv6 Echo Reply
                    129 => {
                        let nat_id = u16::from_be_bytes([pkt[44], pkt[45]]);
                        let Some(entry) = self.rev.get_mut(&(IPPROTO_ICMPV6, nat_id)) else {
                            return false;
                        };
                        if entry.key.dst_ip != IpAddr::V6(src_ip) {
                            return false;
                        }
                        let IpAddr::V6(client_v6) = entry.key.client_ip else {
                            return false;
                        };
                        let client_id = entry.key.client_port;
                        entry.last_active = now;

                        let new_dst = client_v6.octets();
                        pkt[24..40].copy_from_slice(&new_dst);
                        pkt[44..46].copy_from_slice(&client_id.to_be_bytes());
                        let old_csum = u16::from_be_bytes([pkt[42], pkt[43]]);
                        let mut new_csum = csum_update_bytes(old_csum, &old_dst, &new_dst);
                        new_csum = csum_update_u16(new_csum, nat_id, client_id);
                        pkt[42..44].copy_from_slice(&new_csum.to_be_bytes());
                        true
                    }
                    // ICMPv6 Error (Dest Unreachable / Packet Too Big / Time Exceeded / Param Problem)
                    1..=4 if total_len >= 48 + 40 + 8 => {
                        let inner_off = 48;
                        if pkt[inner_off] >> 4 != 6 {
                            return false;
                        }
                        let inner_proto = pkt[inner_off + 6];
                        let mut inner_dst_bytes = [0u8; 16];
                        inner_dst_bytes.copy_from_slice(&pkt[inner_off + 24..inner_off + 40]);
                        let inner_dst = Ipv6Addr::from(inner_dst_bytes);
                        let (nat_port, inner_dst_port, is_icmp_echo) = match inner_proto {
                            IPPROTO_TCP | IPPROTO_UDP => (
                                u16::from_be_bytes([pkt[inner_off + 40], pkt[inner_off + 41]]),
                                u16::from_be_bytes([pkt[inner_off + 42], pkt[inner_off + 43]]),
                                false,
                            ),
                            IPPROTO_ICMPV6 if pkt[inner_off + 40] == 128 => (
                                u16::from_be_bytes([pkt[inner_off + 44], pkt[inner_off + 45]]),
                                0,
                                true,
                            ),
                            _ => return false,
                        };
                        let inner_dst = IpAddr::V6(inner_dst);
                        let Some((IpAddr::V6(client_v6), client_port)) =
                            self.quoted_client(inner_proto, nat_port, inner_dst, inner_dst_port)
                        else {
                            return false;
                        };
                        let client_bytes = client_v6.octets();
                        pkt[24..40].copy_from_slice(&client_bytes);
                        pkt[inner_off + 8..inner_off + 24].copy_from_slice(&client_bytes);
                        if is_icmp_echo {
                            pkt[inner_off + 44..inner_off + 46]
                                .copy_from_slice(&client_port.to_be_bytes());
                        } else {
                            pkt[inner_off + 40..inner_off + 42]
                                .copy_from_slice(&client_port.to_be_bytes());
                        }
                        // Recompute ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 body
                        pkt[42..44].fill(0);
                        let sum = checksum_sum(&src_bytes)
                            + checksum_sum(&client_bytes)
                            + (payload_len as u32)
                            + u32::from(IPPROTO_ICMPV6)
                            + checksum_sum(&pkt[40..total_len]);
                        let csum = fold_checksum(sum);
                        pkt[42..44].copy_from_slice(&csum.to_be_bytes());
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// RFC 1624 Eq. 3 incremental one's-complement checksum update for a 2-byte aligned word.
#[inline]
fn csum_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = u32::from(!old_csum) + u32::from(!old_val) + u32::from(new_val);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn csum_update_bytes(old_csum: u16, old_bytes: &[u8], new_bytes: &[u8]) -> u16 {
    let mut csum = old_csum;
    let (old_chunks, _) = old_bytes.as_chunks::<2>();
    let (new_chunks, _) = new_bytes.as_chunks::<2>();
    for (o, n) in old_chunks.iter().zip(new_chunks.iter()) {
        let ov = u16::from_be_bytes(*o);
        let nv = u16::from_be_bytes(*n);
        if ov != nv {
            csum = csum_update_u16(csum, ov, nv);
        }
    }
    csum
}

fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Clamps the TCP MSS option (kind=2, len=4) on SYN/SYN-ACK packets in-place and updates
/// the TCP checksum incrementally (handling both even and odd option alignments).
fn clamp_tcp_mss(tcp: &mut [u8], max_mss: u16) {
    if tcp.len() < 20 {
        return;
    }
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset <= 20 || data_offset > tcp.len() {
        return;
    }
    let mut idx = 20usize;
    while idx < data_offset {
        let kind = tcp[idx];
        match kind {
            0 => break, // End of Option List
            1 => {
                idx += 1;
            }
            _ => {
                if idx + 1 >= data_offset {
                    break;
                }
                let opt_len = tcp[idx + 1] as usize;
                if opt_len < 2 || idx + opt_len > data_offset {
                    break;
                }
                if kind == 2 && opt_len == 4 {
                    let mss_off = idx + 2;
                    let orig_mss = u16::from_be_bytes([tcp[mss_off], tcp[mss_off + 1]]);
                    if orig_mss > max_mss {
                        tcp[mss_off..mss_off + 2].copy_from_slice(&max_mss.to_be_bytes());
                        let old_csum = u16::from_be_bytes([tcp[16], tcp[17]]);
                        let new_csum = if mss_off.is_multiple_of(2) {
                            csum_update_u16(old_csum, orig_mss, max_mss)
                        } else {
                            csum_update_u16(old_csum, orig_mss.swap_bytes(), max_mss.swap_bytes())
                        };
                        tcp[16..18].copy_from_slice(&new_csum.to_be_bytes());
                    }
                    break;
                }
                idx += opt_len;
            }
        }
    }
}

pub(crate) fn port_unreachable(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.first()? >> 4 == 4 {
        let src = Ipv4Addr::from(<[u8; 4]>::try_from(pkt.get(12..16)?).ok()?);
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(pkt.get(16..20)?).ok()?);
        if src.is_unspecified() || src.is_multicast() || dst.is_multicast() || dst.is_broadcast() {
            return None;
        }
        return Some(build_icmpv4_unreachable(dst, src, 3, 0, pkt, 20));
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(pkt.get(8..24)?).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(pkt.get(24..40)?).ok()?);
    if src.is_unspecified() || src.is_multicast() || dst.is_multicast() {
        return None;
    }
    Some(build_icmpv6_error(dst, src, [1, 4], 0, pkt))
}

fn build_icmpv4_unreachable(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    code: u8,
    next_hop_mtu: u16,
    orig_pkt: &[u8],
    orig_ihl: usize,
) -> Vec<u8> {
    let quote_len = orig_pkt.len().min(orig_ihl + 8);
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut out = vec![0u8; total_len];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[8] = 64;
    out[9] = IPPROTO_ICMP;
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = fold_checksum(checksum_sum(&out[..20]));
    out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    out[20] = 3; // Destination Unreachable
    out[21] = code;
    out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
    out[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_csum = fold_checksum(checksum_sum(&out[20..]));
    out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    out
}

fn build_icmpv6_error(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    kind: [u8; 2],
    mtu: u32,
    orig_pkt: &[u8],
) -> Vec<u8> {
    // RFC 4443 §3.2: a resulting ICMPv6 error must not exceed minimum IPv6 MTU (1280)
    let quote_len = orig_pkt.len().min(1280 - 48);
    let icmp_len = 8 + quote_len;
    let mut out = vec![0u8; 40 + icmp_len];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    out[6] = IPPROTO_ICMPV6;
    out[7] = 64;
    out[8..24].copy_from_slice(&src_ip.octets());
    out[24..40].copy_from_slice(&dst_ip.octets());

    out[40..42].copy_from_slice(&kind);
    out[44..48].copy_from_slice(&mtu.to_be_bytes());
    out[48..48 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let sum = checksum_sum(&src_ip.octets())
        + checksum_sum(&dst_ip.octets())
        + (icmp_len as u32)
        + u32::from(IPPROTO_ICMPV6)
        + checksum_sum(&out[40..]);
    let csum = fold_checksum(sum);
    out[42..44].copy_from_slice(&csum.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn oversized_ipv4_without_df_is_natted_then_fragmented_to_the_tunnel_mtu() {
        let mut nat = L3NatTable::new(test_info());
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let dst = Ipv4Addr::new(8, 8, 8, 8);
        let payload: Vec<u8> = (0..1372).map(|i| (i * 13) as u8).collect();
        let mut pkt =
            crate::tun::build_ip_udp_packet(IpAddr::V4(src), 5000, IpAddr::V4(dst), 53, &payload)
                .unwrap();
        assert_eq!(pkt.len(), 1400);
        pkt[6] = 0;
        pkt[10..12].fill(0);
        let c = crate::tun::internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&c.to_be_bytes());
        let OutboundNatAction::ForwardMany(frags) =
            nat.translate_outbound(&mut pkt, Instant::now(), false)
        else {
            panic!("expected fragments");
        };
        assert_eq!(frags.len(), 2);
        assert!(frags.iter().all(|f| f.len() <= 1280));
        let mut defrag = ibbur_outbound::frag::Defrag::default();
        let whole = frags
            .iter()
            .filter_map(|f| defrag.push(f, Instant::now()))
            .next()
            .unwrap();
        let nat_port = u16::from_be_bytes([whole[20], whole[21]]);
        assert!((40_000..=45_999).contains(&nat_port));
        let want = crate::tun::build_ip_udp_packet(
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
            nat_port,
            IpAddr::V4(dst),
            53,
            &payload,
        )
        .unwrap();
        assert_eq!(&whole[12..20], &want[12..20]);
        assert_eq!(&whole[20..], &want[20..]);
    }

    #[test]
    fn a_full_table_evicts_pings_before_tcp_and_udp_flows() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();
        let key = |i: u32| NatFlowKey {
            proto: [IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_ICMPV6, IPPROTO_UDP][i as usize % 4],
            client_ip: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (i >> 16))),
            client_port: i as u16,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 443,
        };
        for i in 0..MAX_L3_NAT_ENTRIES as u32 {
            let at = now + Duration::from_millis(u64::from(i));
            nat.get_or_alloc(key(i), at).unwrap();
        }
        let later = now + Duration::from_secs(10);
        for i in 0..200 {
            nat.get_or_alloc(key(1_000_001 + 4 * i), later).unwrap();
        }
        assert!((MAX_L3_NAT_ENTRIES - EVICT_BATCH..=MAX_L3_NAT_ENTRIES).contains(&nat.len()));
        let gone: Vec<u32> = (0..MAX_L3_NAT_ENTRIES as u32)
            .filter(|i| !nat.fwd.contains_key(&key(*i)))
            .collect();
        assert_eq!(gone, (0..256).map(|i| i * 2).collect::<Vec<u32>>());
    }

    fn udp(src: &str, dst: &str) -> Vec<u8> {
        let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        let (from, to) = (src.ip(), dst.ip());
        let mut pkt =
            crate::tun::build_ip_udp_packet(from, src.port(), to, dst.port(), b"hi").unwrap();
        if src.is_ipv4() {
            pkt[4..6].fill(0);
            pkt[10..12].fill(0);
            let csum = fold_checksum(checksum_sum(&pkt[..20]));
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        pkt
    }

    fn sent_from(nat: &mut L3NatTable, src: &str, dst: &str) -> u16 {
        let mut pkt = udp(src, dst);
        let action = nat.translate_outbound(&mut pkt, Instant::now(), false);
        assert_eq!(action, OutboundNatAction::Forward);
        let l4 = if pkt[0] >> 4 == 4 { 20 } else { 40 };
        u16::from_be_bytes([pkt[l4], pkt[l4 + 1]])
    }

    fn forget(nat: &mut L3NatTable, src: &str, dst: &str) -> bool {
        let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
        nat.remove_flow(IPPROTO_UDP, src.ip(), src.port(), dst.ip(), dst.port())
    }

    #[test]
    fn a_udp_client_keeps_one_port_and_hears_any_sender() {
        for (client, other, local, [a, b, a2, stranger]) in [
            (
                "192.168.1.10:5000",
                "192.168.1.10:5001",
                "172.16.0.2",
                ["1.1.1.1:3478", "2.2.2.2:3478", "1.1.1.1:99", "3.3.3.3:7"],
            ),
            (
                "[fd00::a]:5000",
                "[fd00::b]:5000",
                "[fd01::2]",
                [
                    "[2001::1]:3478",
                    "[2001::2]:3478",
                    "[2001::1]:99",
                    "[2001::3]:7",
                ],
            ),
        ] {
            let mut nat = L3NatTable::new(test_info());
            let port = sent_from(&mut nat, client, a);
            assert_eq!(sent_from(&mut nat, client, b), port);
            assert_eq!(sent_from(&mut nat, client, a2), port);
            assert_ne!(sent_from(&mut nat, other, a), port);
            assert_eq!(nat.len(), 2);

            let answer = udp(stranger, &format!("{local}:{port}"));
            let mut pkt = answer.clone();
            assert!(nat.translate_inbound(&mut pkt, Instant::now()));
            assert_eq!(pkt, udp(stranger, client));

            for dst in [a, b] {
                assert!(forget(&mut nat, client, dst));
                assert!(!forget(&mut nat, client, dst));
                assert!(nat.translate_inbound(&mut answer.clone(), Instant::now()));
            }
            assert_eq!(sent_from(&mut nat, client, b), port);
            assert!(forget(&mut nat, client, b) && forget(&mut nat, client, a2));
            assert!(!nat.translate_inbound(&mut answer.clone(), Instant::now()));
            assert_eq!(nat.udp_clients.len(), 1);
            assert_ne!(sent_from(&mut nat, client, a), port);
            assert_eq!(nat.len(), 2);
        }
    }

    #[test]
    fn an_icmp_error_reaches_a_udp_client_only_about_its_own_destinations() {
        let (client, a, b) = ("192.168.1.10:5000", "1.1.1.1:3478", "2.2.2.2:3478");
        let (client6, a6, b6) = ("[fd00::a]:5000", "[2001::1]:3478", "[2001::2]:3478");
        let mut nat = L3NatTable::new(test_info());
        for (client, local, asked, others) in [
            (client, "172.16.0.2", [a, b], ["2.2.2.2:1", "3.3.3.3:3478"]),
            (
                client6,
                "[fd01::2]",
                [a6, b6],
                ["[2001::2]:1", "[2001::3]:3478"],
            ),
        ] {
            let port = asked.map(|dst| sent_from(&mut nat, client, dst))[0];
            let mut error = |dst: &str| {
                let sent = udp(&format!("{local}:{port}"), dst);
                let mut pkt = port_unreachable(&sent).unwrap();
                nat.translate_inbound(&mut pkt, Instant::now())
                    .then_some(pkt)
            };
            for dst in asked {
                let checksums = if local.starts_with('[') {
                    [42, 94]
                } else {
                    [22, 54]
                };
                let mut quoted = error(dst).unwrap();
                let mut want = port_unreachable(&udp(client, dst)).unwrap();
                for at in checksums {
                    quoted[at..at + 2].fill(0);
                    want[at..at + 2].fill(0);
                }
                assert_eq!(quoted, want);
            }
            for dst in others {
                assert!(error(dst).is_none(), "{dst}");
            }
        }
    }

    #[test]
    fn tcp_from_the_port_of_a_udp_client_keeps_its_own_flows() {
        let now = Instant::now();
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let dst = |i: u8| IpAddr::V4(Ipv4Addr::new(1, 1, 1, i));
        let key = |proto, client_port, i| NatFlowKey {
            proto,
            client_ip: client,
            client_port,
            dst_ip: dst(i),
            dst_port: 443,
        };
        let (tcp, udp) = (IPPROTO_TCP, IPPROTO_UDP);
        for _ in 0..20 {
            let mut nat = L3NatTable::new(test_info());
            let port = nat.get_or_alloc(key(udp, 5000, 0), now).unwrap();
            nat.next_port = port;
            let ports = [0, 1, 2].map(|i| nat.get_or_alloc(key(tcp, 5000, i), now).unwrap());
            assert_eq!(ports, [port, port + 1, port + 2]);
            nat.get_or_alloc(key(udp, 5001, 1), now).unwrap();
            assert_eq!(nat.get_or_alloc(key(udp, 5000, 9), now), Some(port));
            assert!(nat.remove_flow(udp, client, 5000, dst(0), 443));
            assert_eq!(nat.udp_anchor(client, 5000), Some((dst(9), 443)));
            for i in 0..3 {
                assert!(nat.remove_flow(tcp, client, 5000, dst(i), 443));
            }
            assert_eq!(nat.get_or_alloc(key(udp, 5000, 3), now), Some(port));
            assert_eq!((nat.fwd.len(), nat.rev.len()), (3, 2));
        }
    }

    #[test]
    fn an_evicted_udp_client_takes_all_its_flows_along() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();
        let key = |client: u32, dst: u32| NatFlowKey {
            proto: IPPROTO_UDP,
            client_ip: IpAddr::V4(Ipv4Addr::from(client)),
            client_port: 7,
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            dst_port: 443,
        };
        for dst in 0..10 {
            nat.get_or_alloc(key(0, dst), now).unwrap();
        }
        nat.get_or_alloc(key(2, 0), now).unwrap();
        let tcp = NatFlowKey {
            proto: IPPROTO_TCP,
            ..key(2, 0)
        };
        nat.get_or_alloc(tcp, now).unwrap();
        let later = now + Duration::from_secs(1);
        nat.get_or_alloc(key(2, 1), later).unwrap();
        for client in 13..MAX_L3_NAT_ENTRIES as u32 {
            let at = now + Duration::from_millis(500);
            nat.get_or_alloc(key(client, 0), at).unwrap();
        }
        assert_eq!(nat.fwd.len(), MAX_L3_NAT_ENTRIES);
        nat.get_or_alloc(key(1, 0), later).unwrap();
        assert!((0..10).all(|dst| !nat.fwd.contains_key(&key(0, dst))));
        assert!((0..2).all(|dst| nat.fwd.contains_key(&key(2, dst))));
        assert!(!nat.fwd.contains_key(&tcp));
        let clients = MAX_L3_NAT_ENTRIES - 10 - EVICT_BATCH + 1;
        assert_eq!((nat.len(), nat.fwd.len()), (clients, clients + 1));
        assert_eq!(nat.udp_clients.len(), clients);
    }

    #[test]
    fn only_pings_expire_inside_the_table() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();
        for proto in [IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP] {
            let key = NatFlowKey {
                proto,
                client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                client_port: 7,
                dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                dst_port: 0,
            };
            nat.get_or_alloc(key, now).unwrap();
        }
        nat.prune_icmp(now + Duration::from_secs(9));
        assert_eq!((nat.fwd.len(), nat.rev.len()), (4, 4));
        nat.prune_icmp(now + Duration::from_secs(10));
        assert_eq!((nat.fwd.len(), nat.rev.len()), (2, 2));
        assert!(nat.rev.values().all(|e| !e.is_icmp()));
    }

    #[test]
    #[ignore]
    fn bench_new_flows_at_capacity() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();
        let key = |i: u32| NatFlowKey {
            proto: IPPROTO_UDP,
            client_ip: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (i >> 16))),
            client_port: i as u16,
            dst_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            dst_port: 53,
        };
        for i in 0..MAX_L3_NAT_ENTRIES as u32 {
            nat.get_or_alloc(key(i), now).unwrap();
        }
        let n = 20_000u32;
        let t = Instant::now();
        for i in 0..n {
            let at = now + Duration::from_millis(u64::from(i));
            nat.get_or_alloc(key(1_000_000 + i), at).unwrap();
        }
        let per = t.elapsed().as_nanos() / u128::from(n);
        assert!((MAX_L3_NAT_ENTRIES - EVICT_BATCH..=MAX_L3_NAT_ENTRIES).contains(&nat.len()));
        println!("new_flow_at_capacity_ns={per}");
    }

    fn test_info() -> L3TunnelInfo {
        L3TunnelInfo {
            local_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            local_v6: Some("fd01::2".parse().unwrap()),
            mtu: 1280,
            nat_port_min: 40_000,
            nat_port_max: 45_999,
        }
    }

    fn verify_ipv4_tcp_checksum(pkt: &[u8]) -> u16 {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let tcp = &pkt[ihl..];
        let sum = checksum_sum(&pkt[12..16])
            + checksum_sum(&pkt[16..20])
            + u32::from(IPPROTO_TCP)
            + (tcp.len() as u32)
            + checksum_sum(tcp);
        fold_checksum(sum)
    }

    fn verify_ipv6_l4_checksum(pkt: &[u8], proto: u8) -> u16 {
        let body = &pkt[40..];
        let sum = checksum_sum(&pkt[8..24])
            + checksum_sum(&pkt[24..40])
            + (body.len() as u32)
            + u32::from(proto)
            + checksum_sum(body);
        fold_checksum(sum)
    }

    fn make_ipv4_tcp_syn(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        mss: u16,
        leading_nop: bool,
    ) -> Vec<u8> {
        let opts: Vec<u8> = if leading_nop {
            // Odd-aligned MSS option: NOP (1B) + MSS (4B) + 3x NOP padding -> 8B options
            vec![1, 2, 4, (mss >> 8) as u8, mss as u8, 1, 1, 1]
        } else {
            vec![2, 4, (mss >> 8) as u8, mss as u8]
        };
        let tcp_len = 20 + opts.len();
        let total = 20 + tcp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let ip_csum = fold_checksum(checksum_sum(&p[..20]));
        p[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = ((tcp_len / 4) as u8) << 4;
        p[33] = 0x02; // SYN
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..40 + opts.len()].copy_from_slice(&opts);
        let tcp_csum = verify_ipv4_tcp_checksum(&p);
        p[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        p
    }

    #[test]
    fn ipv4_tcp_nat_mss_clamp_even_and_odd_alignment_and_roundtrip() {
        for leading_nop in [false, true] {
            let mut nat = L3NatTable::new(test_info());
            let now = Instant::now();
            let client = Ipv4Addr::new(192, 168, 90, 50);
            let remote = Ipv4Addr::new(1, 1, 1, 1);

            let mut syn = make_ipv4_tcp_syn(client, 51234, remote, 443, 1460, leading_nop);
            assert_eq!(verify_ipv4_tcp_checksum(&syn), 0);
            assert_eq!(
                nat.translate_outbound(&mut syn, now, false),
                OutboundNatAction::Forward
            );

            // Source rewritten to tunnel local_v4 + NAT port 40_000
            assert_eq!(&syn[12..16], &[172, 16, 0, 2]);
            let nat_port = u16::from_be_bytes([syn[20], syn[21]]);
            assert_eq!(nat_port, 40_000);
            // MSS clamped to 1280 - 40 = 1240
            let mss_off = if leading_nop { 43 } else { 42 };
            assert_eq!(u16::from_be_bytes([syn[mss_off], syn[mss_off + 1]]), 1240);
            // Both IPv4 header and TCP checksums remain exact 0 after incremental updates
            assert_eq!(fold_checksum(checksum_sum(&syn[..20])), 0);
            assert_eq!(verify_ipv4_tcp_checksum(&syn), 0);

            // Synthesize inbound SYN-ACK from remote to (172.16.0.2, nat_port)
            let mut synack = make_ipv4_tcp_syn(
                remote,
                443,
                Ipv4Addr::new(172, 16, 0, 2),
                nat_port,
                1440,
                leading_nop,
            );
            synack[33] = 0x12; // SYN+ACK
            synack[36..38].fill(0);
            let c = verify_ipv4_tcp_checksum(&synack);
            synack[36..38].copy_from_slice(&c.to_be_bytes());

            assert!(nat.translate_inbound(&mut synack, now));
            assert_eq!(&synack[16..20], &client.octets());
            assert_eq!(u16::from_be_bytes([synack[22], synack[23]]), 51234);
            assert_eq!(
                u16::from_be_bytes([synack[mss_off], synack[mss_off + 1]]),
                1240
            );
            assert_eq!(fold_checksum(checksum_sum(&synack[..20])), 0);
            assert_eq!(verify_ipv4_tcp_checksum(&synack), 0);

            // Spoofed packet from wrong remote IP must be rejected
            let mut spoof = make_ipv4_tcp_syn(
                Ipv4Addr::new(9, 9, 9, 9),
                443,
                Ipv4Addr::new(172, 16, 0, 2),
                nat_port,
                1240,
                false,
            );
            assert!(!nat.translate_inbound(&mut spoof, now));
        }
    }

    #[test]
    fn ipv4_and_ipv6_icmp_echo_and_pmtud_synthesis() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();

        // 1. IPv4 ICMP Echo Request -> Reply roundtrip
        let mut echo4 = vec![0u8; 28];
        echo4[0] = 0x45;
        echo4[2..4].copy_from_slice(&28u16.to_be_bytes());
        echo4[8] = 64;
        echo4[9] = IPPROTO_ICMP;
        echo4[12..16].copy_from_slice(&[192, 168, 90, 5]);
        echo4[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let ip_c = fold_checksum(checksum_sum(&echo4[..20]));
        echo4[10..12].copy_from_slice(&ip_c.to_be_bytes());
        echo4[20] = 8; // Echo Request
        echo4[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        echo4[26..28].copy_from_slice(&1u16.to_be_bytes());
        let icmp_c = fold_checksum(checksum_sum(&echo4[20..]));
        echo4[22..24].copy_from_slice(&icmp_c.to_be_bytes());

        assert_eq!(
            nat.translate_outbound(&mut echo4, now, false),
            OutboundNatAction::Forward
        );
        assert_eq!(&echo4[12..16], &[172, 16, 0, 2]);
        let nat_id = u16::from_be_bytes([echo4[24], echo4[25]]);
        assert_eq!(fold_checksum(checksum_sum(&echo4[..20])), 0);
        assert_eq!(fold_checksum(checksum_sum(&echo4[20..])), 0);

        // Turn into Echo Reply from 8.8.8.8 -> 172.16.0.2
        echo4[12..16].copy_from_slice(&[8, 8, 8, 8]);
        echo4[16..20].copy_from_slice(&[172, 16, 0, 2]);
        echo4[10..12].fill(0);
        let ip_c = fold_checksum(checksum_sum(&echo4[..20]));
        echo4[10..12].copy_from_slice(&ip_c.to_be_bytes());
        echo4[20] = 0; // Echo Reply
        echo4[22..24].fill(0);
        let icmp_c = fold_checksum(checksum_sum(&echo4[20..]));
        echo4[22..24].copy_from_slice(&icmp_c.to_be_bytes());

        assert!(nat.translate_inbound(&mut echo4, now));
        assert_eq!(&echo4[16..20], &[192, 168, 90, 5]);
        assert_eq!(u16::from_be_bytes([echo4[24], echo4[25]]), 0x1234);
        assert_eq!(fold_checksum(checksum_sum(&echo4[..20])), 0);
        assert_eq!(fold_checksum(checksum_sum(&echo4[20..])), 0);

        // 2. Oversized IPv4 DF packet (> 1280 MTU) synthesizes ICMPv4 Fragmentation Needed (MTU=1280)
        let mut big = vec![0u8; 1400];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&1400u16.to_be_bytes());
        big[6] = 0x40; // DF
        big[8] = 64;
        big[9] = IPPROTO_TCP;
        big[12..16].copy_from_slice(&[192, 168, 90, 5]);
        big[16..20].copy_from_slice(&[1, 1, 1, 1]);
        match nat.translate_outbound(&mut big, now, false) {
            OutboundNatAction::SendIcmpBack(icmp) => {
                assert_eq!(icmp[9], IPPROTO_ICMP);
                assert_eq!(icmp[20], 3);
                assert_eq!(icmp[21], 4);
                assert_eq!(u16::from_be_bytes([icmp[26], icmp[27]]), 1280);
                assert_eq!(&icmp[16..20], &[192, 168, 90, 5]);
                assert_eq!(fold_checksum(checksum_sum(&icmp[..20])), 0);
                assert_eq!(fold_checksum(checksum_sum(&icmp[20..])), 0);
            }
            other => panic!("expected SendIcmpBack, got {other:?}"),
        }

        // 3. IPv6 ICMPv6 Echo Request -> Reply + checksum check
        let cli6: Ipv6Addr = "fd00:90::10".parse().unwrap();
        let rem6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut echo6 = vec![0u8; 48];
        echo6[0] = 0x60;
        echo6[4..6].copy_from_slice(&8u16.to_be_bytes());
        echo6[6] = IPPROTO_ICMPV6;
        echo6[7] = 64;
        echo6[8..24].copy_from_slice(&cli6.octets());
        echo6[24..40].copy_from_slice(&rem6.octets());
        echo6[40] = 128; // Echo Request
        echo6[44..46].copy_from_slice(&0x5678u16.to_be_bytes());
        let c6 = verify_ipv6_l4_checksum(&echo6, IPPROTO_ICMPV6);
        echo6[42..44].copy_from_slice(&c6.to_be_bytes());

        assert_eq!(
            nat.translate_outbound(&mut echo6, now, false),
            OutboundNatAction::Forward
        );
        assert_eq!(
            &echo6[8..24],
            &"fd01::2".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(verify_ipv6_l4_checksum(&echo6, IPPROTO_ICMPV6), 0);

        // Turn into ICMPv6 Echo Reply
        let tun6: Ipv6Addr = "fd01::2".parse().unwrap();
        echo6[8..24].copy_from_slice(&rem6.octets());
        echo6[24..40].copy_from_slice(&tun6.octets());
        echo6[40] = 129;
        echo6[42..44].fill(0);
        let c6 = verify_ipv6_l4_checksum(&echo6, IPPROTO_ICMPV6);
        echo6[42..44].copy_from_slice(&c6.to_be_bytes());

        assert!(nat.translate_inbound(&mut echo6, now));
        assert_eq!(&echo6[24..40], &cli6.octets());
        assert_eq!(u16::from_be_bytes([echo6[44], echo6[45]]), 0x5678);
        assert_eq!(verify_ipv6_l4_checksum(&echo6, IPPROTO_ICMPV6), 0);
        let _ = nat_id;
    }

    #[test]
    fn inbound_icmpv4_error_translates_outer_and_embedded_inner_headers() {
        let mut nat = L3NatTable::new(test_info());
        let now = Instant::now();
        let client = Ipv4Addr::new(192, 168, 90, 9);
        let remote = Ipv4Addr::new(8, 8, 8, 8);
        let mut syn = make_ipv4_tcp_syn(client, 44444, remote, 443, 1240, false);
        assert_eq!(
            nat.translate_outbound(&mut syn, now, false),
            OutboundNatAction::Forward
        );

        // Remote router sends ICMPv4 Time Exceeded (type 11) quoting the NATed SYN header + 8 bytes
        let quote = &syn[..28];
        let err_len = (20 + 8 + quote.len()) as u16;
        let mut err = vec![0u8; err_len as usize];
        err[0] = 0x45;
        err[2..4].copy_from_slice(&err_len.to_be_bytes());
        err[8] = 64;
        err[9] = IPPROTO_ICMP;
        err[12..16].copy_from_slice(&[10, 20, 30, 40]); // intermediate router IP
        err[16..20].copy_from_slice(&[172, 16, 0, 2]);
        let ipc = fold_checksum(checksum_sum(&err[..20]));
        err[10..12].copy_from_slice(&ipc.to_be_bytes());
        err[20] = 11; // Time Exceeded
        err[28..].copy_from_slice(quote);
        let icmpc = fold_checksum(checksum_sum(&err[20..]));
        err[22..24].copy_from_slice(&icmpc.to_be_bytes());

        assert!(nat.translate_inbound(&mut err, now));
        assert_eq!(&err[16..20], &client.octets());
        assert_eq!(&err[28 + 12..28 + 16], &client.octets());
        assert_eq!(u16::from_be_bytes([err[28 + 20], err[28 + 21]]), 44444);
        assert_eq!(fold_checksum(checksum_sum(&err[..20])), 0);
        assert_eq!(fold_checksum(checksum_sum(&err[28..48])), 0);
        assert_eq!(fold_checksum(checksum_sum(&err[20..])), 0);
    }

    #[test]
    fn nat_edge_cases_syn_reuse_rp_filter_pmtud_zero_v6_csum_and_bad_range() {
        // 1. Inverted port range must return Drop without panic or infinite loop
        let bad_info = L3TunnelInfo {
            local_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            local_v6: None,
            mtu: 1280,
            nat_port_min: 50_000,
            nat_port_max: 40_000,
        };
        let mut bad_nat = L3NatTable::new(bad_info);
        let now = Instant::now();
        let mut syn = make_ipv4_tcp_syn(
            Ipv4Addr::new(192, 168, 90, 5),
            12345,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            1460,
            false,
        );
        assert_eq!(
            bad_nat.translate_outbound(&mut syn, now, false),
            OutboundNatAction::Drop
        );

        let mut nat = L3NatTable::new(test_info());

        // 3. PMTUD ICMPv4 error uses dst_ip as sender (rp_filter=1 safe) and skips multicast src
        let mut big = vec![0u8; 1400];
        big[0] = 0x45;
        big[2..4].copy_from_slice(&1400u16.to_be_bytes());
        big[6] = 0x40;
        big[8] = 64;
        big[9] = IPPROTO_TCP;
        big[12..16].copy_from_slice(&[192, 168, 90, 5]);
        big[16..20].copy_from_slice(&[1, 1, 1, 1]);
        match nat.translate_outbound(&mut big, now, false) {
            OutboundNatAction::SendIcmpBack(icmp) => {
                assert_eq!(
                    &icmp[12..16],
                    &[1, 1, 1, 1],
                    "PMTUD sender must prefer dst_ip"
                );
            }
            other => panic!("expected SendIcmpBack, got {other:?}"),
        }
        big[12..16].copy_from_slice(&[224, 0, 0, 1]); // multicast src
        assert_eq!(
            nat.translate_outbound(&mut big, now, false),
            OutboundNatAction::Drop
        );
        big[12..16].copy_from_slice(&[192, 168, 90, 5]);
        big[16..20].copy_from_slice(&[224, 0, 0, 251]); // multicast dst (RFC 1812)
        assert_eq!(
            nat.translate_outbound(&mut big, now, false),
            OutboundNatAction::Drop
        );
        big[16..20].copy_from_slice(&[255, 255, 255, 255]); // broadcast dst
        assert_eq!(
            nat.translate_outbound(&mut big, now, false),
            OutboundNatAction::Drop
        );
        // Oversized IPv6 packet to multicast dst must also be dropped (RFC 4443 §2.4(e.3))
        let mut big6 = vec![0u8; 1400];
        big6[0] = 0x60;
        big6[4..6].copy_from_slice(&(1360u16).to_be_bytes());
        big6[6] = IPPROTO_TCP;
        big6[7] = 64;
        big6[8..24].copy_from_slice(&"fd00:90::10".parse::<Ipv6Addr>().unwrap().octets());
        big6[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            nat.translate_outbound(&mut big6, now, false),
            OutboundNatAction::Drop
        );

        // 4. IPv6 UDP with zero checksum (RFC 8200 §8.1 invalid) must be dropped
        let mut udp6 = vec![0u8; 52];
        udp6[0] = 0x60;
        udp6[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp6[6] = IPPROTO_UDP;
        udp6[7] = 64;
        udp6[8..24].copy_from_slice(&"fd00:90::10".parse::<Ipv6Addr>().unwrap().octets());
        udp6[24..40].copy_from_slice(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        udp6[40..42].copy_from_slice(&12345u16.to_be_bytes());
        udp6[42..44].copy_from_slice(&53u16.to_be_bytes());
        udp6[44..46].copy_from_slice(&12u16.to_be_bytes());
        udp6[46..48].fill(0); // invalid zero checksum
        assert_eq!(
            nat.translate_outbound(&mut udp6, now, false),
            OutboundNatAction::Drop
        );

        // 5. Removing a flow drops delayed inbound packets from the previous L3 tunnel
        let client_ip = Ipv4Addr::new(192, 168, 90, 5);
        let remote_ip = Ipv4Addr::new(1, 1, 1, 1);
        let mut syn_re = make_ipv4_tcp_syn(client_ip, 60001, remote_ip, 443, 1460, false);
        assert_eq!(
            nat.translate_outbound(&mut syn_re, now, false),
            OutboundNatAction::Forward
        );
        let nat_port = u16::from_be_bytes([syn_re[20], syn_re[21]]);
        // Pure SYN on same outbound reuses the exact same nat_port
        let mut syn_retry = make_ipv4_tcp_syn(client_ip, 60001, remote_ip, 443, 1460, false);
        assert_eq!(
            nat.translate_outbound(&mut syn_retry, now, false),
            OutboundNatAction::Forward
        );
        assert_eq!(u16::from_be_bytes([syn_retry[20], syn_retry[21]]), nat_port);
        // After remove_flow (re-routed to another outbound), late SYN-ACK from old tunnel is dropped
        assert!(nat.remove_flow(
            IPPROTO_TCP,
            IpAddr::V4(client_ip),
            60001,
            IpAddr::V4(remote_ip),
            443,
        ));
        let mut late_synack = make_ipv4_tcp_syn(
            remote_ip,
            443,
            Ipv4Addr::new(172, 16, 0, 2),
            nat_port,
            1460,
            false,
        );
        late_synack[33] = 0x12; // SYN|ACK
        assert!(!nat.translate_inbound(&mut late_synack, now));
    }
}
