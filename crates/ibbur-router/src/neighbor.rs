use std::collections::HashMap;
use std::io::{Read, Result, Write};
use std::net::IpAddr;
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

pub(crate) type Mac = [u8; 6];
type Table = HashMap<IpAddr, Mac>;

const AF_NETLINK: i32 = 16;
const NETLINK_ROUTE: i32 = 0;
const RTM_NEWNEIGH: u16 = 28;
const HIT_AGE: Duration = Duration::from_secs(1);
const MISS_AGE: Duration = Duration::from_millis(10);

static TABLE: Mutex<Option<(Instant, Table)>> = Mutex::new(None);
static READ_FAILED: Once = Once::new();

pub(crate) fn mac_of(ip: IpAddr) -> Option<Mac> {
    let mut cached = TABLE.lock().unwrap_or_else(|e| e.into_inner());
    lookup(&mut cached, ip, Instant::now(), read_table)
}

fn lookup(
    cached: &mut Option<(Instant, Table)>,
    ip: IpAddr,
    now: Instant,
    read: impl FnOnce() -> Result<Table>,
) -> Option<Mac> {
    let find = |table: &Table| table.get(&ip).copied();
    let known = cached.as_ref().and_then(|(_, table)| find(table));
    let max_age = if known.is_some() { HIT_AGE } else { MISS_AGE };
    let fresh = cached
        .as_ref()
        .is_some_and(|(read_at, _)| now.duration_since(*read_at) < max_age);
    let found = if fresh {
        known
    } else {
        let table = read().unwrap_or_else(|e| {
            READ_FAILED.call_once(|| log::warn!("load neighbor table: {e}"));
            Table::new()
        });
        find(&cached.insert((now, table)).1)
    };
    found.or_else(|| mac_from_eui64(ip))
}

pub(crate) fn parse_mac(text: &str) -> Option<Mac> {
    let (separator, width) = match text.as_bytes().get(2)? {
        b':' => (':', 2),
        b'-' => ('-', 2),
        _ if text.contains('.') => ('.', 4),
        _ => ('.', 12),
    };
    let groups: Vec<&str> = text.split(separator).collect();
    if groups.len() * width != 12
        || groups
            .iter()
            .any(|g| g.len() != width || !g.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let value = u64::from_str_radix(&groups.concat(), 16).ok()?;
    value.to_be_bytes()[2..].try_into().ok()
}

fn mac_from_eui64(ip: IpAddr) -> Option<Mac> {
    let IpAddr::V6(v6) = ip else { return None };
    match v6.octets() {
        [.., a, b, c, 0xff, 0xfe, d, e, f] => Some([a ^ 2, b, c, d, e, f]),
        _ => None,
    }
}

fn read_table() -> Result<Table> {
    let mut socket = Socket::new(
        Domain::from(AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(NETLINK_ROUTE)),
    )?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut request = [0u8; 28];
    request[..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&30u16.to_ne_bytes());
    request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
    socket.write_all(&request)?;
    let mut table = Table::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = socket.read(&mut buf)?;
        if n == 0 || !parse_messages(&buf[..n], &mut table) {
            return Ok(table);
        }
    }
}

fn parse_messages(mut data: &[u8], table: &mut Table) -> bool {
    while let Some((kind, body, rest)) = next_record(data, 16, |h| {
        (
            u32::from_ne_bytes([h[0], h[1], h[2], h[3]]) as usize,
            u16::from_ne_bytes([h[4], h[5]]),
        )
    }) {
        if kind != RTM_NEWNEIGH {
            return false;
        }
        if let Some((ip, mac)) = parse_neighbor(body) {
            table.insert(ip, mac);
        }
        data = rest;
    }
    true
}

fn parse_neighbor(body: &[u8]) -> Option<(IpAddr, Mac)> {
    let mut attrs = body.get(12..)?;
    let (mut ip, mut mac) = (None, None);
    while let Some((kind, value, rest)) = next_record(attrs, 4, |h| {
        (
            u16::from_ne_bytes([h[0], h[1]]) as usize,
            u16::from_ne_bytes([h[2], h[3]]),
        )
    }) {
        match kind {
            1 => {
                ip = <[u8; 4]>::try_from(value)
                    .map(IpAddr::from)
                    .or_else(|_| <[u8; 16]>::try_from(value).map(IpAddr::from))
                    .ok();
            }
            2 => mac = Mac::try_from(value).ok().filter(|m| *m != [0; 6]),
            _ => {}
        }
        attrs = rest;
    }
    Some((ip?, mac?))
}

fn next_record(
    data: &[u8],
    header: usize,
    read: impl Fn(&[u8]) -> (usize, u16),
) -> Option<(u16, &[u8], &[u8])> {
    let (len, kind) = read(data.get(..header)?);
    let body = data.get(header..len)?;
    let rest = data.get(len.next_multiple_of(4)..).unwrap_or_default();
    Some((kind, body, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = [header, body].concat();
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = (4 + value.len()) as u16;
        record(&[len.to_ne_bytes(), kind.to_ne_bytes()].concat(), value)
    }

    fn message(kind: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let body = [vec![0u8; 12], attrs.concat()].concat();
        let mut header = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        header.extend(kind.to_ne_bytes());
        header.resize(16, 0);
        record(&header, &body)
    }

    #[test]
    fn neighbor_messages_give_an_address_and_a_mac() {
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        let IpAddr::V6(raw) = v6 else { unreachable!() };
        let mut table = Table::new();
        let dump = [
            message(
                28,
                &[
                    attr(1, &[10, 0, 0, 2]),
                    attr(2, &[2, 0, 0, 0, 0, 1]),
                    attr(3, &[0; 16]),
                ],
            ),
            message(28, &[attr(1, &[10, 0, 0, 3])]),
            message(28, &[attr(1, &[10, 0, 0, 4]), attr(2, &[0; 4])]),
            message(28, &[attr(1, &[10, 0, 0, 2]), attr(2, &[0; 6])]),
            message(28, &[attr(2, &[2, 0, 0, 0, 0, 7]), attr(1, &raw.octets())]),
        ]
        .concat();
        assert!(parse_messages(&dump, &mut table));
        let want = Table::from([
            (IpAddr::from([10, 0, 0, 2]), [2, 0, 0, 0, 0, 1]),
            (v6, [2, 0, 0, 0, 0, 7]),
        ]);
        assert_eq!(table, want);
        assert!(!parse_messages(&message(3, &[]), &mut table));
        for cut in 0..dump.len() {
            parse_messages(&dump[..cut], &mut Table::new());
        }
        assert!(parse_messages(&[0; 64], &mut Table::new()));
    }

    #[test]
    fn a_known_client_is_read_again_after_a_second_and_an_unknown_one_at_once() {
        let ip = IpAddr::from([10, 0, 0, 2]);
        let (old, new) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let start = Instant::now();
        let after = |ms, table: Table| {
            let mut cached = Some((start, table));
            let now = start + Duration::from_millis(ms);
            let got = lookup(&mut cached, ip, now, || Ok(Table::from([(ip, new)])));
            let (read_at, table) = cached.unwrap();
            assert_eq!(table.get(&ip).copied(), got);
            (got, read_at == now)
        };
        let known = || Table::from([(ip, old)]);
        assert_eq!(after(999, known()), (Some(old), false));
        assert_eq!(after(1000, known()), (Some(new), true));
        assert_eq!(after(9, Table::new()), (None, false));
        assert_eq!(after(10, Table::new()), (Some(new), true));
        let first = lookup(&mut None, ip, start, || Ok(known()));
        assert_eq!(first, Some(old));
        let later = start + HIT_AGE;
        let failed = lookup(&mut Some((start, known())), ip, later, || {
            Err(std::io::ErrorKind::TimedOut.into())
        });
        assert_eq!(failed, None);
    }

    #[test]
    fn lan_clients_are_found_in_the_kernel_table() {
        if std::env::var_os("IBBUR_TUN_TESTS").is_none() {
            return;
        }
        let mut commands = vec![
            "link add nb0 type dummy".to_string(),
            "link set nb0 up".to_string(),
        ];
        for i in 2..=201 {
            commands.push(format!(
                "neigh add 10.9.0.{i} lladdr 02:00:00:00:00:{i:02x} dev nb0"
            ));
        }
        commands.push("neigh add fd09::3 lladdr 02:00:00:00:00:03 dev nb0".to_string());
        for args in commands {
            let status = std::process::Command::new("ip")
                .args(args.split(' '))
                .status();
            assert!(status.unwrap().success(), "{args}");
        }
        *TABLE.lock().unwrap() = None;
        let mac = |ip: &str| mac_of(ip.parse().unwrap());
        for i in 2..=201 {
            assert_eq!(mac(&format!("10.9.0.{i}")), Some([2, 0, 0, 0, 0, i]));
        }
        assert_eq!(mac("fd09::3"), Some([2, 0, 0, 0, 0, 3]));
        assert_eq!(mac("10.9.0.202"), None);
    }

    #[test]
    fn macs_parse_like_go() {
        let mac = Some([0xaa, 0xbb, 0xcc, 0x0d, 0xee, 0xff]);
        for good in [
            "aa:bb:cc:0d:ee:ff",
            "AA-BB-CC-0D-EE-FF",
            "aabb.cc0d.eeff",
            "aabbcc0dEEFF",
        ] {
            assert_eq!(parse_mac(good), mac, "{good}");
        }
        for bad in [
            "",
            "aa",
            "aabbcc0deef",
            "aabbcc0deeff0011",
            "aabbcc.0deeff",
            "aa:bb:cc:d:ee:ff",
            "aa:bb:cc:0d:ee",
            "aa:bb:cc:0d:ee:ff:00:11",
            "aa:bb-cc:0d:ee:ff",
            "+a:bb:cc:0d:ee:ff",
            "é:bb:cc:0d:ee:ff",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn eui64_addresses_carry_their_mac() {
        assert_eq!(
            mac_of("fe80::a8bb:ccff:fe0d:eeff".parse().unwrap()),
            Some([0xaa, 0xbb, 0xcc, 0x0d, 0xee, 0xff])
        );
        assert_eq!(mac_of("fe80::a8bb:ccff:ff0d:eeff".parse().unwrap()), None);
        assert_eq!(mac_of("192.0.2.77".parse().unwrap()), None);
    }
}
