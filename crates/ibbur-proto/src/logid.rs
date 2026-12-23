use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

tokio::task_local! {
    static CURRENT: LogId;
}

#[derive(Clone, Copy, Debug)]
pub struct LogId {
    id: u32,
    start: Instant,
}

impl LogId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            id: KEY.get_or_init(RandomState::new).hash_one(n) as u32,
            start: Instant::now(),
        }
    }

    pub fn scope<F: Future>(self, f: F) -> impl Future<Output = F::Output> + use<F> {
        CURRENT.scope(self, f)
    }

    pub fn sync_scope<R>(self, f: impl FnOnce() -> R) -> R {
        CURRENT.sync_scope(self, f)
    }
}

pub fn log_prefix(color: bool) -> String {
    CURRENT
        .try_with(|c| {
            let age = format_elapsed(c.start.elapsed());
            match color {
                true => format!("[\x1b[38;5;{}m{}\x1b[0m {age}] ", id_color(c.id), c.id),
                false => format!("[{} {age}] ", c.id),
            }
        })
        .unwrap_or_default()
}

fn id_color(id: u32) -> u32 {
    let c = (id & 0xff) % 215;
    let (r, g, b) = (c / 36, c % 36 / 6, c % 6);
    let dark = 51 * (2126 * r + 7152 * g + 722 * b) < 600_000;
    16 + if dark { 215 - c } else { c }
}

fn format_elapsed(d: Duration) -> String {
    if d < Duration::from_secs(1) {
        format!("{}ms", d.as_millis())
    } else if d < Duration::from_secs(60) {
        format!("{}.{}s", d.as_secs(), d.as_millis() / 10 % 100)
    } else {
        format!("{}m{}s", d.as_secs() / 60, d.as_secs() % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_is_formatted_like_the_reference() {
        for (ms, want) in [
            (0, "0ms"),
            (7, "7ms"),
            (999, "999ms"),
            (1_000, "1.0s"),
            (1_050, "1.5s"),
            (12_340, "12.34s"),
            (59_999, "59.99s"),
            (60_000, "1m0s"),
            (3_725_000, "62m5s"),
        ] {
            assert_eq!(format_elapsed(Duration::from_millis(ms)), want, "{ms}");
        }
    }

    #[test]
    fn an_id_has_the_colour_the_reference_gives_it() {
        for (id, want) in [
            (0, 231),
            (11, 220),
            (12, 28),
            (40, 191),
            (214, 230),
            (215, 231),
            (255, 191),
            (1256, 33),
        ] {
            assert_eq!(id_color(id), want, "{id}");
        }
        let l = LogId::new();
        let want = format!("[\x1b[38;5;{}m{}\x1b[0m ", id_color(l.id), l.id);
        assert!(l.sync_scope(|| log_prefix(true)).starts_with(&want));
    }

    #[tokio::test]
    async fn only_code_inside_a_scope_gets_the_prefix_of_that_scope() {
        assert_eq!(log_prefix(false), "");
        let (a, b) = (LogId::new(), LogId::new());
        assert_ne!(a.id, b.id);
        let head = |l: LogId| format!("[{} ", l.id);
        a.scope(async {
            assert!(log_prefix(false).starts_with(&head(a)));
            assert!(b.sync_scope(|| log_prefix(false)).starts_with(&head(b)));
            tokio::task::yield_now().await;
            assert!(log_prefix(false).starts_with(&head(a)));
            assert!(log_prefix(false).ends_with("ms] "));
        })
        .await;
        assert_eq!(log_prefix(false), "");
    }
}
