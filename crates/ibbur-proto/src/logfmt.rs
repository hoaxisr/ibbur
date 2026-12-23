use std::ffi::OsString;
use std::fmt::{Display, Write as _};
use std::io::Write as _;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub struct LogFormat {
    pub start: Instant,
    pub color: bool,
    pub timestamp: bool,
    pub seconds: bool,
}

impl LogFormat {
    pub fn line(&self, level: &str, msg: impl Display) -> String {
        let mut s = String::with_capacity(128);
        if self.timestamp {
            s.push_str(&local_time());
        }
        let code = match level {
            _ if !self.color => 0,
            "INFO" => 36,
            "WARN" => 33,
            "DEBUG" | "TRACE" => 37,
            _ => 31,
        };
        let _ = match code {
            0 => write!(s, "{level}"),
            c => write!(s, "\x1b[{c}m{level}\x1b[0m"),
        };
        if self.seconds && !self.timestamp {
            let _ = write!(s, "[{:04}]", self.start.elapsed().as_secs());
        }
        let _ = writeln!(s, " {msg}");
        s
    }
}

fn local_time() -> String {
    // SAFETY: time accepts a null pointer.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: tm is plain data for which all zeroes is a valid value.
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    static LOCAL: OnceLock<bool> = OnceLock::new();
    // SAFETY: both pointers refer to live locals.
    unsafe {
        match LOCAL.get_or_init(|| zone_is_a_file(std::env::var_os("TZ"))) {
            true => libc::localtime_r(&now, &mut t),
            false => libc::gmtime_r(&now, &mut t),
        }
    };
    let min = t.tm_gmtoff / 60;
    format!(
        "{}{:02}{:02} {:04}-{:02}-{:02} {:02}:{:02}:{:02} ",
        if min < 0 { '-' } else { '+' },
        min.abs() / 60,
        min.abs() % 60,
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    )
}

fn zone_is_a_file(tz: Option<OsString>) -> bool {
    let Some(tz) = tz else { return true };
    let tz = tz.to_string_lossy();
    let tz = tz.strip_prefix(':').unwrap_or(&tz);
    !tz.is_empty()
        && [
            "/usr/share/zoneinfo",
            "/usr/share/lib/zoneinfo",
            "/usr/lib/locale/TZ",
            "/etc/zoneinfo",
        ]
        .iter()
        .any(|d| Path::new(d).join(tz).is_file())
}

static STD: OnceLock<LogFormat> = OnceLock::new();

pub fn std_format(color: bool) -> LogFormat {
    *STD.get_or_init(|| LogFormat {
        start: Instant::now(),
        color,
        timestamp: false,
        seconds: true,
    })
}

pub fn std_log(level: &str, msg: impl Display) {
    let line = std_format(true).line(level, msg);
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn format(color: bool, seconds: bool, age: u64) -> LogFormat {
        LogFormat {
            start: Instant::now() - Duration::from_secs(age),
            color,
            timestamp: false,
            seconds,
        }
    }

    #[test]
    fn only_the_level_is_coloured() {
        for (level, code) in [
            ("TRACE", 37),
            ("DEBUG", 37),
            ("INFO", 36),
            ("WARN", 33),
            ("ERROR", 31),
            ("FATAL", 31),
        ] {
            assert_eq!(
                format(true, true, 0).line(level, "x"),
                format!("\x1b[{code}m{level}\x1b[0m[0000] x\n")
            );
        }
    }

    #[test]
    fn seconds_are_padded_to_four_digits_and_grow_past_them() {
        let line = |age| format(false, true, age).line("INFO", "x");
        assert_eq!(line(0), "INFO[0000] x\n");
        assert_eq!(line(75), "INFO[0075] x\n");
        assert_eq!(line(12_345), "INFO[12345] x\n");
    }

    #[test]
    fn a_line_without_seconds_is_the_level_and_the_text() {
        assert_eq!(format(false, false, 9).line("WARN", "x"), "WARN x\n");
    }

    #[test]
    fn a_timestamp_replaces_the_seconds() {
        let f = LogFormat {
            timestamp: true,
            ..format(false, true, 9)
        };
        let line = f.line("WARN", "x");
        let shape: String = line
            .chars()
            .map(|c| if c.is_ascii_digit() { '0' } else { c })
            .collect();
        assert_eq!(
            shape.replace('-', "+"),
            "+0000 0000+00+00 00:00:00 WARN x\n"
        );
    }
}
