use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

pub struct CacheFile {
    path: PathBuf,
}

static LOCK: Mutex<()> = Mutex::new(());

const MAGIC: &[u8] = b"awgm-cache 1\n";

type Records = Vec<(String, String, Vec<u8>)>;

impl CacheFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn from_config(cfg: &crate::config::Config) -> Option<Self> {
        let c = cfg.experimental.as_ref()?.cache_file.as_ref()?;
        c.enabled.then(|| {
            Self::new(
                c.path
                    .clone()
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "cache.db".into()),
            )
        })
    }

    pub fn get(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load()
            .into_iter()
            .find(|(b, k, _)| b == bucket && k == key)
            .map(|(_, _, v)| v)
    }

    pub fn put(&self, bucket: &str, key: &str, value: &[u8]) -> io::Result<()> {
        self.update(bucket, key, Some(value))
    }

    pub fn remove(&self, bucket: &str, key: &str) -> io::Result<()> {
        self.update(bucket, key, None)
    }

    fn update(&self, bucket: &str, key: &str, value: Option<&[u8]>) -> io::Result<()> {
        self.edit(|recs| {
            let before = recs.len();
            recs.retain(|(b, k, _)| !(b == bucket && k == key));
            let removed = recs.len() != before;
            if let Some(v) = value {
                recs.push((bucket.to_string(), key.to_string(), v.to_vec()));
            }
            removed || value.is_some()
        })
    }

    pub fn bucket(&self, bucket: &str) -> BTreeMap<String, Vec<u8>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        take_bucket(&mut self.load(), bucket)
    }

    pub fn edit_bucket(
        &self,
        bucket: &str,
        change: impl FnOnce(&mut BTreeMap<String, Vec<u8>>),
    ) -> io::Result<()> {
        self.edit(|recs| {
            let mut values = take_bucket(recs, bucket);
            let had = !values.is_empty();
            change(&mut values);
            let write = had || !values.is_empty();
            recs.extend(values.into_iter().map(|(k, v)| (bucket.to_string(), k, v)));
            write
        })
    }

    fn edit(&self, change: impl FnOnce(&mut Records) -> bool) -> io::Result<()> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut recs = self.load();
        if !change(&mut recs) {
            return Ok(());
        }
        let mut out = MAGIC.to_vec();
        for (b, k, v) in &recs {
            for field in [b.as_bytes(), k.as_bytes(), v] {
                let len = u32::try_from(field.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "cache value too large")
                })?;
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(field);
            }
        }
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        std::fs::write(&tmp, &out)?;
        std::fs::rename(&tmp, &self.path)
    }

    fn load(&self) -> Records {
        std::fs::read(&self.path)
            .ok()
            .and_then(|b| parse(&b))
            .unwrap_or_default()
    }
}

fn take_bucket(recs: &mut Records, bucket: &str) -> BTreeMap<String, Vec<u8>> {
    let (mine, rest): (Records, Records) = std::mem::take(recs)
        .into_iter()
        .partition(|(b, _, _)| b == bucket);
    *recs = rest;
    mine.into_iter().map(|(_, k, v)| (k, v)).collect()
}

fn parse(bytes: &[u8]) -> Option<Records> {
    let mut rest = bytes.strip_prefix(MAGIC)?;
    let mut take = || -> Option<Vec<u8>> {
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let field = rest.get(4..4 + len)?.to_vec();
        rest = &rest[4 + len..];
        Some(field)
    };
    let mut recs = Vec::new();
    while let Some(b) = take() {
        let k = take()?;
        let v = take()?;
        recs.push((String::from_utf8(b).ok()?, String::from_utf8(k).ok()?, v));
    }
    rest.is_empty().then_some(recs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ibbur-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn values_survive_a_new_handle_and_stay_apart_per_bucket() {
        let p = tmp("roundtrip");
        let c = CacheFile::new(&p);
        assert_eq!(c.get("rule_set", "geo"), None);
        c.put("rule_set", "geo", b"one").unwrap();
        c.put("selected", "geo", b"two").unwrap();
        c.put("rule_set", "geo", &[0u8; 70_000]).unwrap();
        let again = CacheFile::new(&p);
        assert_eq!(again.get("rule_set", "geo"), Some(vec![0u8; 70_000]));
        assert_eq!(again.get("selected", "geo"), Some(b"two".to_vec()));
        again.remove("selected", "geo").unwrap();
        assert_eq!(CacheFile::new(&p).get("selected", "geo"), None);
        assert_eq!(
            CacheFile::new(&p).get("rule_set", "geo").map(|v| v.len()),
            Some(70_000)
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_foreign_or_cut_file_reads_as_empty_and_is_replaced() {
        let p = tmp("foreign");
        std::fs::write(&p, b"\x00\x00\x00\x00\xed\xda\x0c\x0bbbolt page").unwrap();
        let c = CacheFile::new(&p);
        assert_eq!(c.get("rule_set", "geo"), None);
        c.put("rule_set", "geo", b"v").unwrap();
        assert_eq!(c.get("rule_set", "geo"), Some(b"v".to_vec()));
        let mut bytes = std::fs::read(&p).unwrap();
        bytes.pop();
        std::fs::write(&p, &bytes).unwrap();
        assert_eq!(c.get("rule_set", "geo"), None);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn two_handles_of_one_file_do_not_lose_each_others_writes() {
        let p = tmp("handles");
        std::thread::scope(|s| {
            for t in 0..4 {
                let p = &p;
                s.spawn(move || {
                    let c = CacheFile::new(p);
                    for i in 0..50 {
                        c.put("b", &format!("{t}-{i}"), b"v").unwrap();
                    }
                });
            }
        });
        let c = CacheFile::new(&p);
        for t in 0..4 {
            for i in 0..50 {
                assert!(c.get("b", &format!("{t}-{i}")).is_some(), "{t}-{i}");
            }
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn editing_a_bucket_leaves_the_others_alone() {
        let p = tmp("bucket");
        let c = CacheFile::new(&p);
        c.edit_bucket("b", |_| ()).unwrap();
        assert!(!p.exists());
        c.put("a", "k", b"other").unwrap();
        c.edit_bucket("b", |v| {
            v.insert("one".into(), b"1".to_vec());
            v.insert("two".into(), b"2".to_vec());
        })
        .unwrap();
        c.edit_bucket("b", |v| {
            assert_eq!(v.remove("one"), Some(b"1".to_vec()));
        })
        .unwrap();
        assert_eq!(c.bucket("b"), [("two".into(), b"2".to_vec())].into());
        c.edit_bucket("b", |v| v.clear()).unwrap();
        assert!(c.bucket("b").is_empty());
        assert_eq!(c.get("a", "k"), Some(b"other".to_vec()));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn removing_an_absent_value_does_not_touch_the_file() {
        let p = tmp("absent");
        CacheFile::new(&p).remove("b", "k").unwrap();
        assert!(!p.exists());
    }

    #[test]
    fn a_missing_directory_fails_the_write() {
        let c = CacheFile::new("/nonexistent-awgm-dir/cache.db");
        assert!(c.put("rule_set", "geo", b"v").is_err());
    }
}
