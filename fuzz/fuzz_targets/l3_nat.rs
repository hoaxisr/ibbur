#![no_main]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use ibbur_inbound::l3_nat::L3NatTable;
use ibbur_proto::traits::L3TunnelInfo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut nat = L3NatTable::new(L3TunnelInfo {
        local_v4: Some(Ipv4Addr::new(172, 16, 0, 2)),
        local_v6: Some("fd01::2".parse().unwrap()),
        mtu: 1280,
        nat_port_min: 40_000,
        nat_port_max: 40_015,
    });
    let start = Instant::now();
    let mut rest = data;
    let mut step = 0u64;
    while let [op, hi, lo, tail @ ..] = rest {
        let len = (usize::from(*hi) << 8 | usize::from(*lo)).min(tail.len());
        let mut pkt = tail[..len].to_vec();
        rest = &tail[len..];
        step += 1;
        let now = start + Duration::from_secs(step * u64::from(op >> 2));
        match op & 3 {
            0 => drop(nat.translate_outbound(&mut pkt, now, op & 4 != 0)),
            1 => {
                std::hint::black_box(nat.translate_inbound(&mut pkt, now));
            }
            2 => nat.prune_icmp(now),
            _ => {
                let mut out = pkt.clone();
                drop(nat.translate_outbound(&mut out, now, false));
                std::hint::black_box(nat.translate_inbound(&mut out, now));
            }
        }
    }
});
