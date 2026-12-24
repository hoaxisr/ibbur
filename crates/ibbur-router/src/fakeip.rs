use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;

use ibbur_proto::config::FakeIpConfig;

struct PoolInner {
    v4_net: Ipv4Net,
    v4_base: u32,
    v4_size: u32,
    v4_cursor: u32,
    v6_net: Ipv6Net,
    v6_base: u128,
    v6_size: u128,
    v6_cursor: u128,
    domain_to_v4: LruCache<String, Ipv4Addr>,
    v4_to_domain: LruCache<Ipv4Addr, String>,
    domain_to_v6: LruCache<String, Ipv6Addr>,
    v6_to_domain: LruCache<Ipv6Addr, String>,
}

/// Thread-safe bidirectional FakeIP allocator (`198.18.0.0/15` + `fc00::/18`) with bounded LRU memory.
pub struct FakeIpPool {
    inner: Mutex<PoolInner>,
    v4_net: Ipv4Net,
    v6_net: Ipv6Net,
    dirty: AtomicBool,
}

const SNAPSHOT_MAGIC: &[u8] = b"fakeip 1\n";

impl FakeIpPool {
    pub fn from_config(cfg: &FakeIpConfig) -> Result<Self> {
        let v4_net: Ipv4Net = cfg.inet4_range.parse().map_err(|e| {
            anyhow::anyhow!("invalid fakeip inet4_range '{}': {e}", cfg.inet4_range)
        })?;
        let v6_net: Ipv6Net = cfg.inet6_range.parse().map_err(|e| {
            anyhow::anyhow!("invalid fakeip inet6_range '{}': {e}", cfg.inet6_range)
        })?;

        let v4_base = u32::from(v4_net.network());
        let v4_host_bits = 32u32.saturating_sub(v4_net.prefix_len() as u32);
        let v4_size = if v4_host_bits >= 31 {
            u32::MAX / 2
        } else {
            (1u32 << v4_host_bits).saturating_sub(4)
        };
        if v4_size < 16 {
            bail!("fakeip inet4_range '{}' too small", cfg.inet4_range);
        }

        let v6_base = u128::from(v6_net.network());
        let v6_host_bits = 128u32.saturating_sub(v6_net.prefix_len() as u32);
        let v6_size: u128 = if v6_host_bits >= 32 {
            1u128 << 30
        } else {
            (1u128 << v6_host_bits).saturating_sub(4)
        };
        if v6_size < 16 {
            bail!("fakeip inet6_range '{}' too small", cfg.inet6_range);
        }

        let v4_cap = NonZeroUsize::new((v4_size.saturating_sub(2) as usize).min(65_536)).unwrap();
        let v6_cap = NonZeroUsize::new((v6_size.saturating_sub(2).min(65_536)) as usize).unwrap();
        Ok(Self {
            v4_net,
            v6_net,
            dirty: AtomicBool::new(false),
            inner: Mutex::new(PoolInner {
                v4_net,
                v4_base,
                v4_size,
                v4_cursor: 2, // skip .0 and .1 (gateway)
                v6_net,
                v6_base,
                v6_size,
                v6_cursor: 2,
                domain_to_v4: LruCache::new(v4_cap),
                v4_to_domain: LruCache::new(v4_cap),
                domain_to_v6: LruCache::new(v6_cap),
                v6_to_domain: LruCache::new(v6_cap),
            }),
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => self.v6_net.contains(&v6),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let key = normalize_domain(domain);
        let mut g = self.inner.lock().unwrap();
        if let Some(&ip) = g.domain_to_v4.get(&key) {
            g.v4_to_domain.get(&ip);
            return ip;
        }
        // L11: When at capacity, recycle the true LRU IP (never overwriting MRU slots on wrap).
        let ip = if g.v4_to_domain.len() >= g.v4_to_domain.cap().get() {
            let (lru_ip, lru_domain) = g.v4_to_domain.pop_lru().unwrap();
            g.domain_to_v4.pop(&lru_domain);
            lru_ip
        } else {
            let mut chosen = Ipv4Addr::from(g.v4_base.wrapping_add(2));
            for _ in 0..g.v4_size {
                let offset = g.v4_cursor;
                g.v4_cursor += 1;
                if g.v4_cursor >= g.v4_size {
                    g.v4_cursor = 2;
                }
                let cand = Ipv4Addr::from(g.v4_base.wrapping_add(offset));
                if !g.v4_to_domain.contains(&cand) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };
        if let Some((evicted_ip, old_domain)) = g.v4_to_domain.push(ip, key.clone())
            && (evicted_ip != ip || old_domain != key)
        {
            g.domain_to_v4.pop(&old_domain);
        }
        if let Some((evicted_domain, evicted_ip)) = g.domain_to_v4.push(key, ip)
            && evicted_ip != ip
        {
            let _ = evicted_domain;
            g.v4_to_domain.pop(&evicted_ip);
        }
        let _ = g.v4_net;
        self.dirty.store(true, Ordering::Release);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = normalize_domain(domain);
        let mut g = self.inner.lock().unwrap();
        if let Some(&ip) = g.domain_to_v6.get(&key) {
            g.v6_to_domain.get(&ip);
            return ip;
        }
        let ip = if g.v6_to_domain.len() >= g.v6_to_domain.cap().get() {
            let (lru_ip, lru_domain) = g.v6_to_domain.pop_lru().unwrap();
            g.domain_to_v6.pop(&lru_domain);
            lru_ip
        } else {
            let mut chosen = Ipv6Addr::from(g.v6_base.wrapping_add(2));
            let steps = g.v6_size.min(65_540) as usize;
            for _ in 0..steps {
                let offset = g.v6_cursor;
                g.v6_cursor += 1;
                if g.v6_cursor >= g.v6_size {
                    g.v6_cursor = 2;
                }
                let cand = Ipv6Addr::from(g.v6_base.wrapping_add(offset));
                if !g.v6_to_domain.contains(&cand) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };
        if let Some((evicted_ip, old_domain)) = g.v6_to_domain.push(ip, key.clone())
            && (evicted_ip != ip || old_domain != key)
        {
            g.domain_to_v6.pop(&old_domain);
        }
        if let Some((evicted_domain, evicted_ip)) = g.domain_to_v6.push(key, ip)
            && evicted_ip != ip
        {
            let _ = evicted_domain;
            g.v6_to_domain.pop(&evicted_ip);
        }
        let _ = g.v6_net;
        self.dirty.store(true, Ordering::Release);
        ip
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    pub fn snapshot(&self) -> Vec<u8> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = SNAPSHOT_MAGIC.to_vec();
        for net in [self.v4_net.to_string(), self.v6_net.to_string()] {
            put_bytes(&mut out, net.as_bytes());
        }
        out.extend_from_slice(&(g.v4_to_domain.len() as u32).to_be_bytes());
        for (ip, d) in g.v4_to_domain.iter().rev() {
            out.extend_from_slice(&ip.octets());
            put_bytes(&mut out, d.as_bytes());
        }
        out.extend_from_slice(&(g.v6_to_domain.len() as u32).to_be_bytes());
        for (ip, d) in g.v6_to_domain.iter().rev() {
            out.extend_from_slice(&ip.octets());
            put_bytes(&mut out, d.as_bytes());
        }
        out
    }

    pub fn restore(&self, bytes: &[u8]) -> bool {
        let mut r = Reader(bytes);
        let parsed = (|| {
            r.0 = r.0.strip_prefix(SNAPSHOT_MAGIC)?;
            if r.bytes()? != self.v4_net.to_string().as_bytes()
                || r.bytes()? != self.v6_net.to_string().as_bytes()
            {
                return None;
            }
            let mut v4 = Vec::new();
            for _ in 0..u32::from_be_bytes(r.array()?) {
                let ip = Ipv4Addr::from(r.array::<4>()?);
                v4.push((ip, String::from_utf8(r.bytes()?.to_vec()).ok()?));
            }
            let mut v6 = Vec::new();
            for _ in 0..u32::from_be_bytes(r.array()?) {
                let ip = Ipv6Addr::from(r.array::<16>()?);
                v6.push((ip, String::from_utf8(r.bytes()?.to_vec()).ok()?));
            }
            r.0.is_empty().then_some((v4, v6))
        })();
        let Some((v4, v6)) = parsed else {
            return false;
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for (ip, d) in v4 {
            g.v4_to_domain.push(ip, d.clone());
            g.domain_to_v4.push(d, ip);
        }
        for (ip, d) in v6 {
            g.v6_to_domain.push(ip, d.clone());
            g.domain_to_v6.push(d, ip);
        }
        true
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        let mut g = self.inner.lock().unwrap();
        match ip {
            IpAddr::V4(v4) => {
                let d = g.v4_to_domain.get(&v4).cloned()?;
                g.domain_to_v4.get(&d);
                Some(d)
            }
            IpAddr::V6(v6) => {
                let d = g.v6_to_domain.get(&v6).cloned()?;
                g.domain_to_v6.get(&d);
                Some(d)
            }
        }
    }
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.array()?) as usize;
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
}

pub fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_alloc_and_reverse_lookup() {
        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/18".to_string(),
        })
        .unwrap();
        let ip1 = pool.allocate_v4("Example.COM.");
        let ip2 = pool.allocate_v4("example.com");
        assert_eq!(ip1, ip2);
        assert!(pool.contains(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip1)).as_deref(),
            Some("example.com")
        );

        let ip6 = pool.allocate_v6("ipv6.test");
        assert!(pool.contains(IpAddr::V6(ip6)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V6(ip6)).as_deref(),
            Some("ipv6.test")
        );
    }

    #[test]
    fn fakeip_lru_eviction_keeps_reverse_map_consistent() {
        // /27 has 28 usable slots -> cap=28; allocating 40 distinct domains triggers LRU evictions.
        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/27".to_string(),
            inet6_range: "fc00::/120".to_string(),
        })
        .unwrap();
        let mut last = Vec::new();
        for i in 0..40 {
            let d = format!("d{i}.example.test");
            let ip = pool.allocate_v4(&d);
            assert_eq!(
                pool.lookup_domain(IpAddr::V4(ip)).as_deref(),
                Some(d.as_str())
            );
            last.push((d, ip));
        }
        // Re-allocating an evicted domain must allocate a fresh IP that resolves back to itself.
        let ip_re = pool.allocate_v4("d0.example.test");
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip_re)).as_deref(),
            Some("d0.example.test")
        );

        // L11: Keeping an entry hot via lookup_domain prevents cursor wrap from overwriting it.
        let hot_ip = ip_re;
        for i in 100..115 {
            assert_eq!(
                pool.lookup_domain(IpAddr::V4(hot_ip)).as_deref(),
                Some("d0.example.test")
            );
            let _ = pool.allocate_v4(&format!("extra{i}.example.test"));
        }
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(hot_ip)).as_deref(),
            Some("d0.example.test")
        );
    }

    fn small_pool(v4: &str) -> FakeIpPool {
        FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: v4.to_string(),
            inet6_range: "fc00::/120".to_string(),
        })
        .unwrap()
    }

    #[test]
    fn a_restored_pool_keeps_every_mapping_and_continues_after_them() {
        let a = small_pool("198.18.0.0/27");
        let ips: Vec<_> = ["a.test", "b.test", "c.test"]
            .iter()
            .map(|d| a.allocate_v4(d))
            .collect();
        let v6 = a.allocate_v6("six.test");
        let b = small_pool("198.18.0.0/27");
        assert!(b.restore(&a.snapshot()));
        for (d, ip) in ["a.test", "b.test", "c.test"].iter().zip(&ips) {
            assert_eq!(b.lookup_domain(IpAddr::V4(*ip)).as_deref(), Some(*d));
            assert_eq!(b.allocate_v4(d), *ip);
        }
        assert_eq!(b.lookup_domain(IpAddr::V6(v6)).as_deref(), Some("six.test"));
        assert_eq!(b.allocate_v4("d.test"), a.allocate_v4("d.test"));
        assert!(!ips.contains(&b.allocate_v4("d.test")));
    }

    #[test]
    fn a_restored_pool_evicts_in_the_same_order() {
        let a = small_pool("198.18.0.0/27");
        let cap = (0..).take_while(|i| {
            a.allocate_v4(&format!("d{i}.test"));
            a.inner.lock().unwrap().v4_to_domain.len() == i + 1
        });
        let n = cap.count();
        let first = a.allocate_v4("d0.test");
        let b = small_pool("198.18.0.0/27");
        assert!(b.restore(&a.snapshot()));
        let fresh = b.allocate_v4("new.test");
        assert_eq!(fresh, a.allocate_v4("new.test"));
        assert_eq!(
            b.lookup_domain(IpAddr::V4(first)).as_deref(),
            Some("d0.test")
        );
        assert!(n > 2);
    }

    #[test]
    fn a_snapshot_of_another_range_is_ignored() {
        let a = small_pool("198.18.0.0/27");
        let ip = a.allocate_v4("a.test");
        let b = small_pool("198.18.1.0/27");
        assert!(!b.restore(&a.snapshot()));
        assert!(!b.restore(b"garbage"));
        let other_v6 = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/27".to_string(),
            inet6_range: "fc00::1:0/120".to_string(),
        })
        .unwrap();
        assert!(!other_v6.restore(&a.snapshot()));
        let same = small_pool("198.18.0.0/27");
        let snap = a.snapshot();
        assert!(!same.restore(&[snap.as_slice(), &[0]].concat()));
        assert!(!same.restore(&snap[..snap.len() - 1]));
        assert_eq!(b.lookup_domain(IpAddr::V4(ip)), None);
        assert_eq!(other_v6.lookup_domain(IpAddr::V4(ip)), None);
        assert_eq!(same.lookup_domain(IpAddr::V4(ip)), None);
    }

    #[test]
    fn only_a_new_mapping_marks_the_pool_dirty() {
        let a = small_pool("198.18.0.0/27");
        assert!(!a.take_dirty());
        a.allocate_v4("a.test");
        assert!(a.take_dirty());
        assert!(!a.take_dirty());
        a.allocate_v4("a.test");
        assert!(!a.take_dirty());
        a.allocate_v6("a.test");
        assert!(a.take_dirty());
    }

    #[test]
    fn fakeip_rejects_tiny_ipv6_range() {
        let res = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/126".to_string(),
        });
        assert!(res.is_err());
    }
}
