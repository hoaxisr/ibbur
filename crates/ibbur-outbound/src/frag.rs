use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use crate::ip_stack::ipv4_header_checksum;

const TTL: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 64;
const MAX_PARTS: usize = 128;
const MAX_HELD: usize = 1 << 20;
const V6_HEADER: usize = 40;
const V6_FRAGMENT: u8 = 44;

pub fn is_fragment(pkt: &[u8]) -> bool {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => pkt.len() >= 20 && u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0,
        Some(6) => pkt.len() >= V6_HEADER + 8 && pkt[6] == V6_FRAGMENT,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    v6: bool,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    proto: u8,
    id: u32,
}

struct Fragment<'a> {
    key: Key,
    head: &'a [u8],
    data: &'a [u8],
    off: usize,
    more: bool,
}

impl<'a> Fragment<'a> {
    fn parse(pkt: &'a [u8]) -> Option<Self> {
        if !is_fragment(pkt) {
            return None;
        }
        if pkt[0] >> 4 == 6 {
            let addr = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[at..at + 16]).unwrap());
            let len = V6_HEADER + u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let field = u16::from_be_bytes([pkt[42], pkt[43]]);
            return Some(Self {
                key: Key {
                    v6: true,
                    src: addr(8),
                    dst: addr(24),
                    proto: pkt[40],
                    id: u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]),
                },
                head: &pkt[..V6_HEADER],
                data: pkt.get(V6_HEADER + 8..len)?,
                off: (field & 0xfff8) as usize,
                more: field & 1 != 0,
            });
        }
        let addr = |at: usize| {
            Ipv4Addr::new(pkt[at], pkt[at + 1], pkt[at + 2], pkt[at + 3]).to_ipv6_mapped()
        };
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 {
            return None;
        }
        let data = pkt.get(ihl..len)?;
        let field = u16::from_be_bytes([pkt[6], pkt[7]]);
        Some(Self {
            key: Key {
                v6: false,
                src: addr(12),
                dst: addr(16),
                proto: pkt[9],
                id: u16::from_be_bytes([pkt[4], pkt[5]]).into(),
            },
            head: &pkt[..ihl],
            data,
            off: (field & 0x1fff) as usize * 8,
            more: field & 0x2000 != 0,
        })
    }
}

struct Partial {
    born: Instant,
    head: Option<Vec<u8>>,
    total: Option<usize>,
    parts: Vec<(usize, Vec<u8>)>,
}

impl Partial {
    fn held(&self) -> usize {
        self.parts.iter().map(|(_, d)| d.len()).sum()
    }
}

#[derive(Default)]
pub struct Defrag {
    pending: HashMap<Key, Partial>,
}

impl Defrag {
    fn drop_oldest(&mut self) {
        let oldest = self
            .pending
            .iter()
            .min_by_key(|(_, p)| p.born)
            .map(|(k, _)| *k);
        if let Some(k) = oldest {
            self.pending.remove(&k);
        }
    }

    pub fn push(&mut self, pkt: &[u8], now: Instant) -> Option<Vec<u8>> {
        let f = Fragment::parse(pkt)?;
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.born) < TTL);
        if f.data.is_empty() {
            return None;
        }
        if !self.pending.contains_key(&f.key) && self.pending.len() >= MAX_PENDING {
            self.drop_oldest();
        }
        while self.pending.values().map(Partial::held).sum::<usize>() + f.data.len() > MAX_HELD {
            self.drop_oldest();
        }
        let p = self.pending.entry(f.key).or_insert_with(|| Partial {
            born: now,
            head: None,
            total: None,
            parts: Vec::new(),
        });
        if f.off == 0 {
            p.head = Some(f.head.to_vec());
        }
        let end = f.off + f.data.len();
        let moved = !f.more && p.total.is_some_and(|t| t != end);
        if !f.more {
            p.total = Some(end);
        }
        p.parts.push((f.off, f.data.to_vec()));
        p.parts.sort_by_key(|(o, _)| *o);
        let (mut reach, mut hole) = (0, false);
        for (o, d) in &p.parts {
            hole |= *o > reach;
            reach = reach.max(o + d.len());
        }
        if moved || reach > p.total.unwrap_or(65535).min(65535) || p.parts.len() > MAX_PARTS {
            self.pending.remove(&f.key);
            return None;
        }
        let (Some(head), Some(total)) = (&p.head, p.total) else {
            return None;
        };
        if hole {
            return None;
        }
        let mut out = head.clone();
        out.resize(head.len() + total, 0);
        for (o, d) in &p.parts {
            out[head.len() + o..][..d.len()].copy_from_slice(d);
        }
        let ihl = head.len();
        self.pending.remove(&f.key);
        if f.key.v6 {
            out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
            out[6] = f.key.proto;
            return Some(out);
        }
        let n = u16::try_from(out.len()).ok()?;
        out[2..4].copy_from_slice(&n.to_be_bytes());
        out[6] &= 0x40;
        out[7] = 0;
        let c = ipv4_header_checksum(&out[..ihl]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
        Some(out)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

fn split_v6(pkt: Vec<u8>, mtu: usize) -> Vec<Vec<u8>> {
    let step = mtu.saturating_sub(V6_HEADER + 8) & !7;
    if step == 0 {
        return vec![pkt];
    }
    let mut id = [0u8; 4];
    let _ = ibbur_crypto::random_bytes(&mut id);
    let (head, body) = pkt.split_at(V6_HEADER);
    (0..body.len())
        .step_by(step)
        .map(|off| {
            let end = (off + step).min(body.len());
            let field = off as u16 | u16::from(end < body.len());
            let mut f = Vec::with_capacity(V6_HEADER + 8 + end - off);
            f.extend_from_slice(head);
            f[4..6].copy_from_slice(&((8 + end - off) as u16).to_be_bytes());
            f[6] = V6_FRAGMENT;
            f.extend_from_slice(&[head[6], 0]);
            f.extend_from_slice(&field.to_be_bytes());
            f.extend_from_slice(&id);
            f.extend_from_slice(&body[off..end]);
            f
        })
        .collect()
}

pub fn split(pkt: Vec<u8>, mtu: usize) -> Vec<Vec<u8>> {
    let Some(&b0) = pkt.first() else {
        return vec![pkt];
    };
    if pkt.len() > mtu && b0 >> 4 == 6 {
        return split_v6(pkt, mtu);
    }
    let ihl = ((b0 & 0x0f) as usize) * 4;
    let step = mtu.saturating_sub(ihl) & !7;
    if pkt.len() <= mtu || b0 >> 4 != 4 || ihl < 20 || ihl > pkt.len() || step == 0 {
        return vec![pkt];
    }
    let body = &pkt[ihl..];
    (0..body.len())
        .step_by(step)
        .map(|off| {
            let end = (off + step).min(body.len());
            let mut f = [&pkt[..ihl], &body[off..end]].concat();
            let n = f.len() as u16;
            f[2..4].copy_from_slice(&n.to_be_bytes());
            let more = if end < body.len() { 0x2000 } else { 0 };
            f[6..8].copy_from_slice(&(more | (off / 8) as u16).to_be_bytes());
            let c = ipv4_header_checksum(&f[..ihl]);
            f[10..12].copy_from_slice(&c.to_be_bytes());
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_leaves_packets_with_a_bad_header_whole() {
        assert_eq!(split(Vec::new(), 576), [Vec::<u8>::new()]);
        assert_eq!(split(vec![0x40; 55], 48), [vec![0x40; 55]]);
        assert_eq!(split(vec![0x4f; 51], 40), [vec![0x4f; 51]]);
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        crate::ip_stack::internet_checksum_fold(crate::ip_stack::internet_checksum_sum(data))
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7) as u8).collect()
    }

    fn whole(len: usize) -> Vec<u8> {
        let mut p = crate::ip_stack::build_ipv4_udp_packet(
            "10.0.0.2".parse().unwrap(),
            4000,
            "192.0.2.9".parse().unwrap(),
            53,
            &bytes(len),
            7,
        )
        .unwrap();
        p[6] = 0;
        let c = ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn whole6(len: usize) -> Vec<u8> {
        crate::ip_stack::build_ipv6_udp_packet(
            "fd00::2".parse().unwrap(),
            4000,
            "2001:db8::9".parse().unwrap(),
            53,
            &bytes(len),
        )
        .unwrap()
    }

    #[test]
    fn an_ipv6_packet_over_the_mtu_splits_into_fragments_that_join_back() {
        let p = whole6(3000);
        assert!(!is_fragment(&p));
        let parts = split(p.clone(), 1408);
        assert_eq!(
            parts.iter().map(Vec::len).collect::<Vec<_>>(),
            [48 + 1360, 48 + 1360, 48 + 288]
        );
        let ids: std::collections::HashSet<_> = parts.iter().map(|f| f[44..48].to_vec()).collect();
        assert_eq!(ids.len(), 1);
        for (f, field) in parts.iter().zip([1u16, 1360 | 1, 2720]) {
            assert!(is_fragment(f));
            assert_eq!(f[4..6], ((f.len() - 40) as u16).to_be_bytes());
            assert_eq!(f[6..8], [44, 64]);
            assert_eq!(f[8..40], p[8..40]);
            assert_eq!(f[40..42], [17, 0]);
            assert_eq!(f[42..44], field.to_be_bytes());
        }
        let mut d = Defrag::default();
        let now = Instant::now();
        assert_eq!(d.push(&parts[2], now), None);
        assert_eq!(d.push(&parts[0], now), None);
        assert_eq!(d.push(&parts[1], now), Some(p));
        assert!(d.is_empty());
        let fits = whole6(1360);
        assert_eq!(split(fits.clone(), 1408), std::slice::from_ref(&fits));
        assert_eq!(split(fits.clone(), 55), std::slice::from_ref(&fits));
        assert_eq!(split(vec![0x60; 39], 20), [vec![0x60; 39]]);
        assert_ne!(
            split(fits.clone(), 1300)[0][44..48],
            split(fits, 1300)[0][44..48]
        );
    }

    #[test]
    fn a_flood_of_repeated_fragments_holds_a_bounded_amount() {
        let p = whole(65000);
        let mut d = Defrag::default();
        let now = Instant::now();
        for i in 0..20_000u16 {
            let mut f = cut(&p, 0, 1480);
            f[4..6].copy_from_slice(&(i % 64).to_be_bytes());
            d.push(&f, now);
            assert!(d.pending.values().all(|p| p.parts.len() <= 128));
        }
        let held: usize = d.pending.values().map(Partial::held).sum();
        assert!(held <= 1 << 20, "{held}");
        let small = whole(2000);
        d.push(&cut(&small, 0, 1480), now + Duration::from_millis(1));
        assert_eq!(
            d.push(&cut(&small, 1480, 9999), now + Duration::from_millis(1)),
            Some(small)
        );
    }

    #[test]
    fn a_part_of_another_datagram_is_never_joined() {
        let now = Instant::now();
        let (p4, p6) = (whole(2000), whole6(2000));
        let v4 = vec![cut(&p4, 0, 1480), cut(&p4, 1480, 9999)];
        let v6 = split(p6.clone(), 1500);
        for (p, parts, fields) in [(p4, v4, [12, 16, 9, 4]), (p6, v6, [8, 24, 40, 44])] {
            for at in fields {
                let mut d = Defrag::default();
                let mut other = parts[1].clone();
                other[at] ^= 1;
                assert_eq!(d.push(&parts[0], now), None);
                assert_eq!(d.push(&other, now), None, "{at}");
                assert_eq!(d.push(&parts[1], now), Some(p.clone()), "{at}");
            }
        }
    }

    #[test]
    fn an_ipv4_part_and_an_ipv6_part_with_mapped_addresses_do_not_join() {
        let (p, now) = (whole(2000), Instant::now());
        let mut six = vec![0x60, 0, 0, 0, 2, 24, 44, 64];
        for at in [12, 16] {
            let a = Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
            six.extend(a.to_ipv6_mapped().octets());
        }
        six.extend([17, 0, 5, 200, 0, 0, p[4], p[5]]);
        six.extend(&p[20 + 1480..]);
        assert_eq!(six.len(), 40 + 2 * 256 + 24);
        let mut d = Defrag::default();
        assert_eq!(d.push(&cut(&p, 0, 1480), now), None);
        assert_eq!(d.push(&six, now), None);
        assert_eq!(d.push(&cut(&p, 1480, 9999), now), Some(p));
    }

    #[test]
    fn padding_and_reserved_bits_of_an_ipv6_fragment_are_ignored() {
        let (p, now) = (whole6(2000), Instant::now());
        let mut parts = split(p.clone(), 1500);
        parts[1].extend([9; 5]);
        parts[1][43] |= 6;
        let mut d = Defrag::default();
        assert_eq!(d.push(&parts[1], now), None);
        assert_eq!(d.push(&parts[0], now), Some(p));
        assert!(!is_fragment(&parts[0][..47]));
    }

    #[test]
    fn a_contradicting_or_empty_part_is_not_used() {
        let (p, now) = (whole(3000), Instant::now());
        let short = whole(2000);
        let last = cut(&p, 2960, 9999);
        let shifted = |more: u8| {
            let mut f = last.clone();
            f[6] |= more;
            f[7] += 1;
            f
        };
        for bad in [cut(&short, 1480, 9999), shifted(0), shifted(0x20)] {
            let mut d = Defrag::default();
            assert_eq!(d.push(&last, now), None);
            assert_eq!(d.push(&bad, now), None);
            assert!(d.is_empty());
        }
        let mut d = Defrag::default();
        assert_eq!(d.push(&cut(&p, 1480, 1480), now), None);
        assert!(d.is_empty());
    }

    #[test]
    fn a_long_header_cannot_push_the_joined_packet_past_64k() {
        let now = Instant::now();
        let mut first = whole(1472);
        first.splice(20..20, [1; 40]);
        first[0] = 0x4f;
        first[2..4].copy_from_slice(&1540u16.to_be_bytes());
        first[6] = 0x20;
        let mut d = Defrag::default();
        assert_eq!(d.push(&first, now), None);
        let p = whole(65500);
        for from in (1480..65508).step_by(1480) {
            assert_eq!(d.push(&cut(&p, from, from + 1480), now), None);
        }
        assert!(d.is_empty());
    }

    fn cut(pkt: &[u8], from: usize, to: usize) -> Vec<u8> {
        let body = &pkt[20..];
        let to = to.min(body.len());
        let mut f = [&pkt[..20], &body[from..to]].concat();
        let n = f.len() as u16;
        f[2..4].copy_from_slice(&n.to_be_bytes());
        let mf = if to < body.len() { 0x2000 } else { 0 };
        f[6..8].copy_from_slice(&(mf | (from / 8) as u16).to_be_bytes());
        f[10..12].fill(0);
        let c = internet_checksum(&f[..20]);
        f[10..12].copy_from_slice(&c.to_be_bytes());
        f
    }

    #[test]
    fn a_packet_over_the_mtu_splits_into_fragments_that_join_back() {
        let p = whole(3000);
        let parts = split(p.clone(), 1500);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|f| f.len() <= 1500 && is_fragment(f)));
        assert_eq!(
            parts.iter().map(|f| f.len() - 20).sum::<usize>(),
            p.len() - 20
        );
        assert!(parts.iter().all(|f| internet_checksum(&f[..20]) == 0));
        let mut d = Defrag::default();
        let now = Instant::now();
        assert_eq!(d.push(&parts[0], now), None);
        assert_eq!(d.push(&parts[1], now), None);
        assert_eq!(d.push(&parts[2], now), Some(p));
        let small = whole(1472);
        assert_eq!(split(small.clone(), 1500), vec![small]);
        assert_eq!(split(whole(1000), 1000).len(), 2);
    }

    #[test]
    fn fragments_in_any_order_give_back_the_whole_packet() {
        let p = whole(3000);
        let parts = [cut(&p, 0, 1480), cut(&p, 1480, 2960), cut(&p, 2960, 9999)];
        assert!(parts.iter().all(|f| is_fragment(f)));
        assert!(!is_fragment(&p));
        let now = Instant::now();
        let mut d = Defrag::default();
        assert_eq!(d.push(&parts[2], now), None);
        assert_eq!(d.push(&parts[0], now), None);
        assert_eq!(d.push(&parts[1], now), Some(p.clone()));
        assert_eq!(d.push(&parts[1], now), None);
    }

    #[test]
    fn overlapping_and_repeated_fragments_still_join() {
        let p = whole(2000);
        let mut d = Defrag::default();
        let now = Instant::now();
        assert_eq!(d.push(&cut(&p, 0, 1000), now), None);
        assert_eq!(d.push(&cut(&p, 0, 1000), now), None);
        assert_eq!(d.push(&cut(&p, 1600, 9999), now), None);
        assert_eq!(
            d.push(&cut(&p, 800, 1608), now + Duration::from_millis(2900)),
            Some(p)
        );
    }

    #[test]
    fn a_hole_or_a_stale_first_part_never_joins() {
        let p = whole(3000);
        let mut d = Defrag::default();
        let now = Instant::now();
        d.push(&cut(&p, 0, 1480), now);
        assert_eq!(d.push(&cut(&p, 2960, 9999), now), None);
        d.push(&cut(&p, 1480, 2960), now + Duration::from_secs(3));
        assert_eq!(
            d.push(&cut(&p, 0, 1480), now + Duration::from_secs(3)),
            None
        );
        assert_eq!(
            d.push(&cut(&p, 2960, 9999), now + Duration::from_secs(3)),
            Some(p)
        );
    }

    #[test]
    fn fragments_of_different_datagrams_do_not_mix() {
        let mut a = whole(2000);
        a[4..6].copy_from_slice(&[0, 8]);
        a[10..12].fill(0);
        let c = internet_checksum(&a[..20]);
        a[10..12].copy_from_slice(&c.to_be_bytes());
        let mut b = whole(2000);
        b[4..6].copy_from_slice(&[0, 9]);
        let b = {
            let mut h = b.clone();
            h[10..12].fill(0);
            let c = internet_checksum(&h[..20]);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            h
        };
        let mut d = Defrag::default();
        let now = Instant::now();
        d.push(&cut(&a, 0, 1480), now);
        assert_eq!(d.push(&cut(&b, 1480, 9999), now), None);
        assert_eq!(d.push(&cut(&b, 0, 1480), now), Some(b));
        assert_eq!(d.push(&cut(&a, 1480, 9999), now), Some(a));
    }

    #[test]
    fn a_datagram_past_64k_is_dropped() {
        let p = whole(100);
        let mut last = cut(&p, 0, 9999);
        last[6..8].copy_from_slice(&(8184u16).to_be_bytes());
        let mut d = Defrag::default();
        assert_eq!(d.push(&last, Instant::now()), None);
        assert!(d.is_empty());
    }

    #[test]
    fn pending_datagrams_are_capped_and_the_oldest_goes_first() {
        let p = whole(2000);
        let mut d = Defrag::default();
        let now = Instant::now();
        let part = |id: u16, from, to| {
            let mut f = cut(&p, from, to);
            f[4..6].copy_from_slice(&id.to_be_bytes());
            f
        };
        for id in 0..200u16 {
            let at = now + Duration::from_millis(id.into());
            d.push(&part(id, 0, 1480), at);
        }
        assert_eq!(d.len(), 64);
        let at = now + Duration::from_millis(200);
        assert_eq!(d.push(&part(135, 1480, 9999), at), None);
        assert!(d.push(&part(199, 1480, 9999), at).is_some());
        assert!(d.push(&part(137, 1480, 9999), at).is_some());
    }
}
