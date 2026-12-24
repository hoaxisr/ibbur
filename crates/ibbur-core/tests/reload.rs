use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::time::{Duration, Instant};

struct Core {
    child: Child,
    dir: PathBuf,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 10_000 + (std::process::id() % 1000) as u16 * 20;
    std::iter::repeat_with(|| base + NEXT.fetch_add(1, Ordering::Relaxed))
        .find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok())
        .unwrap()
}

fn config(port: u16) -> String {
    format!(
        r#"{{"log":{{"level":"info"}},"inbounds":[{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":{port}}}],"outbounds":[{{"type":"direct","tag":"direct"}}]}}"#
    )
}

fn start(name: &str, port: u16) -> Core {
    let dir = std::env::temp_dir().join(format!("ibbur-reload-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.json"), config(port)).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ibbur"))
        .args(["run", "-c"])
        .arg(dir.join("config.json"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let core = Core { child, dir };
    assert!(
        wait_until(|| listening(port)),
        "core never listened on {port}"
    );
    core
}

fn write_config(core: &Core, body: &str) {
    std::fs::write(core.dir.join("config.json"), body).unwrap();
}

fn signal(core: &Core, sig: &str) {
    let ok = Command::new("kill")
        .args([sig, &core.child.id().to_string()])
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

fn listening(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn alive(core: &mut Core) -> bool {
    core.child.try_wait().unwrap().is_none()
}

fn stderr_of(mut core: Core) -> String {
    let _ = core.child.kill();
    let _ = core.child.wait();
    let mut s = String::new();
    core.child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    s
}

#[test]
fn sighup_with_valid_config_moves_listener_and_keeps_process() {
    let (a, b) = (free_port(), free_port());
    let mut core = start("valid", a);
    write_config(&core, &config(b));
    signal(&core, "-HUP");
    assert!(wait_until(|| listening(b)), "new port never opened");
    assert!(wait_until(|| !listening(a)), "old port still open");
    assert!(alive(&mut core));
}

#[test]
fn sighup_with_invalid_config_keeps_old_instance_and_logs_reload_error() {
    let a = free_port();
    let mut core = start("invalid", a);
    write_config(&core, "{ not json");
    signal(&core, "-HUP");
    std::thread::sleep(Duration::from_millis(500));
    assert!(alive(&mut core));
    assert!(listening(a));
    let err = stderr_of(core);
    assert!(err.contains("reload service"), "stderr: {err}");
}

#[test]
fn sighup_closes_connections_of_the_old_instance() {
    let a = free_port();
    let mut core = start("conns", a);
    let mut held = TcpStream::connect(("127.0.0.1", a)).unwrap();
    held.write_all(&[5, 1, 0]).unwrap();
    let mut greet = [0u8; 2];
    held.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [5, 0]);
    signal(&core, "-HUP");
    held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    let closed = match held.read(&mut buf) {
        Ok(0) => true,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        Ok(_) => false,
    };
    assert!(closed, "old connection survived the reload");
    assert!(alive(&mut core));
    assert!(wait_until(|| listening(a)));
}

#[test]
fn sigterm_exits_cleanly() {
    let a = free_port();
    let mut core = start("term", a);
    signal(&core, "-TERM");
    assert!(wait_until(|| !alive(&mut core)));
    let status = core.child.wait().unwrap();
    assert!(status.success(), "{status}: {}", stderr_of(core));
}

fn counting_dns() -> (u16, Arc<AtomicU32>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&hits);
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((_, from)) = sock.recv_from(&mut buf) {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            reply.extend_from_slice(QUESTION);
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1]);
            let _ = sock.send_to(&reply, from);
        }
    });
    (port, hits)
}

const QUESTION: &[u8] = b"\x01a\x04test\x00\x00\x01\x00\x01";

fn ask_a(port: u16) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(QUESTION);
    sock.send_to(&query, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).unwrap();
    buf[n - 4..n].to_vec()
}

#[test]
fn sighup_keeps_the_stored_dns_answers() {
    let (a, b, c, dns) = (free_port(), free_port(), free_port(), free_port());
    let (upstream, hits) = counting_dns();
    let core = start("dns", a);
    let config = |port: u16| {
        serde_json::json!({
            "inbounds": [
                {"type": "direct", "tag": "dns", "listen": "127.0.0.1", "listen_port": dns, "network": "udp"},
                {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "dns": {"servers": [
                {"type": "udp", "tag": "u", "server": "127.0.0.1", "server_port": upstream}
            ]},
            "route": {"rules": [{"inbound": ["dns"], "action": "hijack-dns"}]},
            "experimental": {"cache_file": {
                "enabled": true, "path": core.dir.join("cache.db"), "store_dns": true
            }}
        })
        .to_string()
    };
    for port in [b, c] {
        write_config(&core, &config(port));
        signal(&core, "-HUP");
        assert!(wait_until(|| listening(port)), "{port} never opened");
        assert_eq!(ask_a(dns), [192, 0, 2, 1]);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "desync")]
fn http(port: u16, method: &str, path: &str, body: &str) -> serde_json::Value {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    let (_, body) = s.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap_or_default()
}

#[cfg(feature = "desync")]
#[test]
fn sighup_keeps_what_desync_learned() {
    let (a, b, c) = (free_port(), free_port(), free_port());
    let core = start("desync", a);
    let config = |api: u16| {
        serde_json::json!({
            "outbounds": [{"type": "desync2", "tag": "d", "preset": "split", "auto_tune": true}],
            "experimental": {
                "clash_api": {"external_controller": format!("127.0.0.1:{api}")},
                "cache_file": {"enabled": true, "path": core.dir.join("cache.db")}
            }
        })
        .to_string()
    };
    let reload = |api: u16| {
        write_config(&core, &config(api));
        signal(&core, "-HUP");
        assert!(wait_until(|| listening(api)), "{api} never opened");
        http(api, "GET", "/desync2", "")["outbounds"]["d"].clone()
    };
    let fresh = reload(b);
    assert_eq!(fresh["entry_count"], 0);
    let id = fresh["candidates"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap();
    let pin = serde_json::json!({"outbound": "d", "host": "example.com", "strategy": id});
    http(b, "POST", "/desync2/pin", &pin.to_string());
    let kept = reload(c);
    assert_eq!(kept["entry_count"], 1);
    assert_eq!(
        kept["entries"]["host:example.com:443|route:0"]["pinned"],
        id.as_str()
    );
}
