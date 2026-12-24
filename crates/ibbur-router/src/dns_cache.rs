use std::num::NonZeroUsize;
use std::sync::{Arc, LockResult, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ibbur_proto::cache_file::CacheFile;
use lru::LruCache;

use crate::dns::EdnsClientSubnet;
use crate::fakeip::{Reader, put_bytes};

pub(crate) struct CachedDnsReply {
    pub(crate) wire: Vec<u8>,
    pub(crate) expires_at: Instant,
}

pub(crate) type DnsCacheKey = (String, String, u16, Option<EdnsClientSubnet>);
type Replies = LruCache<DnsCacheKey, CachedDnsReply>;

struct Store {
    file: Arc<CacheFile>,
    stale: Duration,
    local: Vec<String>,
}

pub struct DnsCache {
    replies: Mutex<Replies>,
    store: OnceLock<Store>,
}

const MAGIC: &[u8] = b"dns 1\n";
const BUCKET: &str = "dns_cache";
const KEY: &str = "replies";
const DNS_HEADER: usize = 12;
const LONGEST_TTL: Duration = Duration::from_secs(u32::MAX as u64);

impl DnsCache {
    pub(crate) fn new(capacity: NonZeroUsize) -> Self {
        Self {
            replies: Mutex::new(LruCache::new(capacity)),
            store: OnceLock::new(),
        }
    }

    pub(crate) fn lock(&self) -> LockResult<MutexGuard<'_, Replies>> {
        self.replies.lock()
    }

    pub(crate) fn clear(&self) {
        self.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(store) = self.store.get()
            && let Err(e) = store.file.remove(BUCKET, KEY)
        {
            log::warn!("clear DNS cache: {e}");
        }
    }

    pub(crate) fn persist(&self, file: Arc<CacheFile>, stale: Duration, local: Vec<String>) {
        if let Some(bytes) = file.get(BUCKET, KEY) {
            self.restore(&bytes);
        }
        let _ = self.store.set(Store { file, stale, local });
    }

    pub fn save(&self) {
        let Some(store) = self.store.get() else {
            return;
        };
        if let Err(e) = store.file.put(BUCKET, KEY, &self.snapshot(store)) {
            log::warn!("save cache: {e}");
        }
    }

    fn snapshot(&self, store: &Store) -> Vec<u8> {
        let (now, wall) = (Instant::now(), SystemTime::now());
        let mut out = MAGIC.to_vec();
        let replies = self.lock().unwrap_or_else(|e| e.into_inner());
        for ((tag, name, qtype, ecs), reply) in replies.iter().rev() {
            if store.local.contains(tag) || now >= reply.expires_at + store.stale {
                continue;
            }
            let expires = if reply.expires_at >= now {
                wall + (reply.expires_at - now)
            } else {
                wall - (now - reply.expires_at)
            };
            let expires = expires.duration_since(UNIX_EPOCH).unwrap_or_default();
            put_bytes(&mut out, tag.as_bytes());
            put_bytes(&mut out, name.as_bytes());
            out.extend_from_slice(&qtype.to_be_bytes());
            let mut subnet = Vec::new();
            if let Some(ecs) = ecs {
                subnet.extend_from_slice(&ecs.family.to_be_bytes());
                subnet.push(ecs.source_prefix);
                subnet.extend_from_slice(&ecs.addr);
            }
            put_bytes(&mut out, &subnet);
            out.extend_from_slice(&expires.as_secs().to_be_bytes());
            put_bytes(&mut out, &reply.wire);
        }
        out
    }

    fn restore(&self, bytes: &[u8]) {
        let Some(entries) = parse(bytes) else {
            return;
        };
        let (now, wall) = (Instant::now(), SystemTime::now());
        let mut replies = self.lock().unwrap_or_else(|e| e.into_inner());
        for (key, expires, wire) in entries {
            let Some(at) = UNIX_EPOCH.checked_add(Duration::from_secs(expires)) else {
                continue;
            };
            let expires_at = match at.duration_since(wall) {
                Ok(left) if left <= LONGEST_TTL => now.checked_add(left),
                Ok(_) => None,
                Err(e) => now.checked_sub(e.duration()),
            };
            if let Some(expires_at) = expires_at {
                replies.put(key, CachedDnsReply { wire, expires_at });
            }
        }
    }
}

fn parse(bytes: &[u8]) -> Option<Vec<(DnsCacheKey, u64, Vec<u8>)>> {
    let mut r = Reader(bytes.strip_prefix(MAGIC)?);
    let mut entries = Vec::new();
    while !r.0.is_empty() {
        let tag = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        let name = String::from_utf8(r.bytes()?.to_vec()).ok()?;
        let qtype = u16::from_be_bytes(r.array()?);
        let ecs = match r.bytes()? {
            [] => None,
            [f0, f1, source_prefix, addr @ ..] => Some(EdnsClientSubnet {
                family: u16::from_be_bytes([*f0, *f1]),
                source_prefix: *source_prefix,
                addr: addr.to_vec(),
            }),
            _ => return None,
        };
        let expires = u64::from_be_bytes(r.array()?);
        let wire = r.bytes()?.to_vec();
        if wire.len() < DNS_HEADER {
            return None;
        }
        entries.push(((tag, name, qtype, ecs), expires, wire));
    }
    Some(entries)
}
