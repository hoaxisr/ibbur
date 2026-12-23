use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("ibbur-logfmt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap_or_default()
    }

    fn command(&self, cmd: &str, args: &[&str]) -> Command {
        let file = |n: &str| Stdio::from(std::fs::File::create(self.0.join(n)).unwrap());
        let mut c = Command::new(env!("CARGO_BIN_EXE_ibbur"));
        c.args([cmd, "-c", "c.json"])
            .args(args)
            .current_dir(&self.0)
            .stdout(file("out"))
            .stderr(file("err"));
        c
    }

    fn fails(&self, cmd: &str, body: &str, args: &[&str]) -> String {
        std::fs::write(self.0.join("c.json"), body).unwrap();
        let mut core = Core(self.command(cmd, args).spawn().unwrap());
        let end = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(s) = core.0.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < end, "still running: {body}");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(1), "{body}");
        self.read("err")
    }

    fn start(&self, body: &str, args: &[&str]) -> Core {
        std::fs::write(self.0.join("c.json"), body).unwrap();
        Core(self.command("run", args).spawn().unwrap())
    }

    fn wait(&self, file: &str, want: &str) -> String {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let got = self.read(file);
            if got.contains(want) {
                return got;
            }
            assert!(
                Instant::now() < end,
                "no {want:?} in {file}: {got:?}, err {:?}",
                self.read("err")
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

struct Core(Child);

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Core {
    fn signal(&self, sig: &str) {
        let pid = self.0.id().to_string();
        assert!(
            Command::new("kill")
                .args([sig, &pid])
                .status()
                .unwrap()
                .success()
        );
    }
}

fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 31_000 + (std::process::id() % 40) as u16 * 40;
    std::iter::repeat_with(|| base + NEXT.fetch_add(1, Ordering::Relaxed))
        .find(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .unwrap()
}

fn mixed(tag: &str, port: u16) -> String {
    format!(r#"{{"type":"mixed","tag":"{tag}","listen":"127.0.0.1","listen_port":{port}}}"#)
}

fn config(log: &str, inbounds: &str) -> String {
    format!(
        r#"{{"log":{log},"inbounds":[{inbounds}],"outbounds":[{{"type":"direct","tag":"d"}}]}}"#
    )
}

const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";
const END: &str = "\x1b[0m";

#[test]
fn a_console_line_has_a_coloured_level_and_the_seconds_since_start() {
    let (d, p) = (Dir::new("console"), port());
    let _c = d.start(&config("{}", &mixed("m", p)), &[]);
    let err = d.wait("err", " started (");
    let line = err.lines().find(|l| l.contains("tcp server")).unwrap();
    assert!(line.starts_with(&format!("{CYAN}INFO{END}[000")), "{line}");
    let tail = format!("] inbound/mixed[m]: tcp server started at 127.0.0.1:{p}");
    assert!(line.ends_with(&tail), "{line}");
}

fn zone_file(offset: i32) -> Vec<u8> {
    let mut z = b"TZif".to_vec();
    z.extend([0; 16]);
    for n in [0u32, 0, 0, 0, 1, 4] {
        z.extend(n.to_be_bytes());
    }
    z.extend(offset.to_be_bytes());
    z.extend(b"\0\0XXX\0");
    z
}

fn date(tz: &str) -> String {
    let out = Command::new("date")
        .arg("+%z %Y-%m-%d %H:%M:%S")
        .env("TZ", tz)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn a_timestamp_is_in_the_zone_go_would_pick() {
    let d = Dir::new("stamp");
    let path = |n: &str| d.0.join(n).display().to_string();
    std::fs::write(path("east"), zone_file(19_800)).unwrap();
    std::fs::write(path("west"), zone_file(-12_600)).unwrap();
    let (posix, utc) = ("MSK-3".to_string(), "UTC".to_string());
    let colour = format!("{CYAN}INFO{END}");
    for (tz, date_tz, head, output, file, level) in [
        (posix, utc, "+0000 ", "", "err", &*colour),
        (
            path("east"),
            path("east"),
            "+0530 ",
            "stdout",
            "out",
            &*colour,
        ),
        (
            path("west"),
            path("west"),
            "-0330 ",
            "o.log",
            "o.log",
            "INFO",
        ),
    ] {
        let p = port();
        let log = format!(r#"{{"timestamp":true,"output":"{output}"}}"#);
        std::fs::write(d.0.join("c.json"), config(&log, &mixed("m", p))).unwrap();
        let before = date(&date_tz);
        let _c = Core(d.command("run", &[]).env("TZ", &tz).spawn().unwrap());
        let got = d.wait(file, " started (");
        let after = date(&date_tz);
        let line = got.lines().find(|l| l.contains("tcp server")).unwrap();
        let (stamp, rest) = line.split_at(25);
        assert!(stamp.starts_with(head), "{tz}: {line}");
        assert!(
            *before <= *stamp && *stamp <= *after,
            "{before} {line} {after}"
        );
        let want = format!(" {level} inbound/mixed[m]: tcp server started at 127.0.0.1:{p}");
        assert_eq!(rest, want);
    }
}

#[test]
fn a_log_file_is_appended_to_without_colour_or_seconds() {
    let (d, p) = (Dir::new("file"), port());
    std::fs::write(d.0.join("o.log"), "old\n").unwrap();
    let _c = d.start(&config(r#"{"output":"o.log"}"#, &mixed("m", p)), &[]);
    let log = d.wait("o.log", " started (");
    let want = format!("INFO inbound/mixed[m]: tcp server started at 127.0.0.1:{p}\n");
    assert!(log.starts_with("old\n"), "{log:?}");
    assert!(log.contains(&format!("\n{want}")), "{log:?}");
    assert_eq!(d.read("err"), "");
}

#[test]
fn a_log_file_that_cannot_be_opened_stops_the_start() {
    let d = Dir::new("nofile");
    let cfg = config(r#"{"output":"no/o.log"}"#, "");
    assert_eq!(
        d.fails("run", &cfg, &[]),
        format!(
            "{RED}FATAL{END}[0000] start service: start logger: open no/o.log: no such file or directory\n"
        )
    );
    std::fs::write(d.0.join("c.json"), &cfg).unwrap();
    assert!(d.command("check", &[]).status().unwrap().success());
}

#[test]
fn levels_are_the_reference_names_only() {
    let d = Dir::new("levels");
    let ok = |l: &str| {
        std::fs::write(
            d.0.join("c.json"),
            config(&format!(r#"{{"level":"{l}"}}"#), ""),
        )
        .unwrap();
        d.command("check", &[]).status().unwrap().success()
    };
    for l in [
        "", "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
    ] {
        assert!(ok(l), "{l}");
    }
    let bad = config(r#"{"level":"INFO"}"#, "");
    let why = "create log factory: parse log level: unknown log level: INFO\n";
    let args = &["--disable-color"][..];
    assert_eq!(d.fails("check", &bad, args), format!("FATAL[0000] {why}"));
    assert_eq!(
        d.fails("run", &bad, args),
        format!("FATAL[0000] create service: {why}")
    );
    assert!({
        std::fs::write(
            d.0.join("c.json"),
            config(r#"{"level":"INFO","disabled":true}"#, ""),
        )
        .unwrap();
        d.command("check", &[]).status().unwrap().success()
    });
}

#[test]
fn a_busy_port_is_blamed_on_the_later_inbound_even_with_the_log_disabled() {
    let d = Dir::new("busy");
    for kind in ["mixed", "socks", "http", "redirect", "direct"] {
        let p = port();
        let second = mixed("two", p).replace("mixed", kind);
        let two = format!("{},{second}", mixed("one", p));
        assert_eq!(
            d.fails(
                "run",
                &config(r#"{"disabled":true,"level":"x"}"#, &two),
                &[]
            ),
            format!(
                "{RED}FATAL{END}[0000] start service: start inbound: start inbound/{kind}[two]: listen tcp 127.0.0.1:{p}: bind: address already in use\n"
            )
        );
    }
}

#[test]
fn a_busy_clash_api_port_stops_the_start() {
    let (d, p) = (Dir::new("clash"), port());
    let cfg = config(r#"{"level":"fatal"}"#, &mixed("m", p)).replacen(
        '{',
        &format!(r#"{{"experimental":{{"clash_api":{{"external_controller":"127.0.0.1:{p}"}}}},"#),
        1,
    );
    assert_eq!(
        d.fails("run", &cfg, &["--disable-color"]),
        format!(
            "FATAL[0000] start service: finish-start clash server: external controller listen error: listen tcp 127.0.0.1:{p}: bind: address already in use\n"
        )
    );
}

#[test]
fn a_failed_reload_is_reported_on_stderr_whatever_the_log_output_is() {
    let (d, p) = (Dir::new("reload"), port());
    let c = d.start(
        &config(r#"{"output":"o.log","timestamp":true}"#, &mixed("m", p)),
        &[],
    );
    d.wait("o.log", " started (");
    std::fs::write(
        d.0.join("c.json"),
        config(r#"{"level":"loud"}"#, &mixed("m", p)),
    )
    .unwrap();
    c.signal("-HUP");
    let err = d.wait("err", "\n");
    let tail = "] reload service: create log factory: parse log level: unknown log level: loud\n";
    assert!(err.starts_with(&format!("{RED}ERROR{END}[000")), "{err:?}");
    assert!(err.ends_with(tail), "{err:?}");
    assert!(!d.read("o.log").contains("reload service"));
}

#[test]
fn a_reload_moves_the_log_to_the_new_output() {
    let (d, p) = (Dir::new("move"), port());
    let c = d.start(&config(r#"{"output":"a.log"}"#, &mixed("m", p)), &[]);
    d.wait("a.log", " started (");
    let before = d.read("a.log");
    let cfg = config(r#"{"output":"b.log"}"#, &mixed("m", p));
    std::fs::write(d.0.join("c.json"), cfg).unwrap();
    c.signal("-HUP");
    d.wait("b.log", " started (");
    assert_eq!(d.read("a.log"), before);
    c.signal("-TERM");
}
