use portable_atomic::AtomicU64;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::congestion::{AckEvent, Pacing, PacketInfo};

use crate::bbr::{Bbr, Profile};

const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const NO_RTT_WINDOW: u64 = 10240;
const WINDOW_BDPS: f64 = 2.0;
const BURST_PACKETS: u64 = 10;
const BURST_SECONDS: f64 = 0.004;

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    ts: i64,
    acks: u64,
    losses: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Brutal {
    slots: [Slot; SLOTS],
    ack_rate: f64,
    srtt: Duration,
    mtu: u16,
}

impl Brutal {
    pub(crate) fn new(mtu: u16) -> Self {
        Self {
            slots: [Slot {
                ts: -1,
                ..Slot::default()
            }; SLOTS],
            ack_rate: 1.0,
            srtt: Duration::ZERO,
            mtu,
        }
    }

    pub(crate) fn window(&self, bps: u64) -> u64 {
        if self.srtt.is_zero() {
            return NO_RTT_WINDOW;
        }
        let window = bps as f64 * self.srtt.as_secs_f64() * WINDOW_BDPS / self.ack_rate;
        (window as u64).max(1)
    }

    pub(crate) fn pacing(&self, bps: u64) -> Pacing {
        let rate = bps as f64 / self.ack_rate;
        Pacing {
            bytes_per_second: rate as u64,
            burst_size: ((rate * BURST_SECONDS) as u64).max(BURST_PACKETS * u64::from(self.mtu)),
        }
    }

    pub(crate) fn record(&mut self, elapsed: Duration, acks: u64, losses: u64) {
        let ts = elapsed.as_secs() as i64;
        let slot = &mut self.slots[(ts as usize) % SLOTS];
        if slot.ts == ts {
            slot.acks += acks;
            slot.losses += losses;
        } else {
            *slot = Slot { ts, acks, losses };
        }
        self.update_ack_rate(ts);
    }

    fn update_ack_rate(&mut self, ts: i64) {
        let min_ts = ts - SLOTS as i64;
        let (acks, losses) = self
            .slots
            .iter()
            .filter(|s| s.ts >= min_ts)
            .fold((0, 0), |(a, l), s| (a + s.acks, l + s.losses));
        if acks + losses < MIN_SAMPLES {
            self.ack_rate = 1.0;
            return;
        }
        let rate = acks as f64 / (acks + losses) as f64;
        self.ack_rate = rate.max(MIN_ACK_RATE);
    }
}

pub(crate) type BrutalRate = Arc<AtomicU64>;

pub(crate) struct Hy2CcFactory {
    pub(crate) rate: BrutalRate,
    pub(crate) profile: Profile,
}

impl ControllerFactory for Hy2CcFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Hy2Cc {
            rate: Arc::clone(&self.rate),
            epoch: now,
            mtu: current_mtu,
            bbr: Bbr::new(self.profile, current_mtu),
            brutal: Brutal::new(current_mtu),
        })
    }
}

#[derive(Clone)]
struct Hy2Cc {
    rate: BrutalRate,
    epoch: Instant,
    mtu: u16,
    bbr: Bbr,
    brutal: Brutal,
}

impl Hy2Cc {
    fn bps(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.epoch)
    }

    fn nanos(&self, now: Instant) -> u64 {
        self.elapsed(now).as_nanos() as u64 + 1
    }
}

impl Controller for Hy2Cc {
    fn on_ack(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.brutal.srtt = rtt.get();
        self.bbr.set_path_min_rtt(rtt.min());
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_packet_sent(&mut self, now: Instant, prior: u64, packet: PacketInfo, counted: bool) {
        if self.bps() == 0 {
            self.bbr.on_sent(self.nanos(now), prior, packet, counted);
        }
    }

    fn on_app_limited(&mut self, in_flight: u64) {
        if self.bps() == 0 {
            self.bbr.on_app_limited(in_flight);
        }
    }

    fn on_ack_event(&mut self, event: &AckEvent<'_>) {
        if self.bps() == 0 {
            self.bbr.on_event(self.nanos(event.now), event);
        } else {
            let (acks, losses) = (event.acked.len() as u64, event.lost.len() as u64);
            self.brutal.record(self.elapsed(event.now), acks, losses);
        }
    }

    fn pacing(&self) -> Option<Pacing> {
        Some(match self.bps() {
            0 => self.bbr.pacing(),
            bps => self.brutal.pacing(bps),
        })
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.bbr.set_mtu(new_mtu);
        self.brutal.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        let window = match self.bps() {
            0 => self.bbr.window(),
            bps => self.brutal.window(bps),
        };
        window.saturating_add(self.mtu.into())
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BPS: u64 = 1_250_000;

    fn brutal_with(acks: u64, losses: u64) -> Brutal {
        let mut b = Brutal::new(1200);
        b.srtt = Duration::from_millis(100);
        b.record(Duration::ZERO, acks, 0);
        b.record(Duration::ZERO, 0, losses);
        b
    }

    fn packets(numbers: std::ops::Range<u64>) -> Vec<PacketInfo> {
        let packet = |number| PacketInfo {
            number,
            bytes: 1200,
        };
        numbers.map(packet).collect()
    }

    fn controller(bps: u64) -> Box<dyn Controller> {
        let factory = Arc::new(Hy2CcFactory {
            rate: Arc::new(AtomicU64::new(bps)),
            profile: Profile::parse("standard").unwrap(),
        });
        factory.build(Instant::now(), 1200)
    }

    #[test]
    fn window_without_rtt_is_10240() {
        assert_eq!(Brutal::new(1200).window(BPS), 10240);
    }

    #[test]
    fn window_is_two_bdps_while_samples_are_few() {
        assert_eq!(brutal_with(30, 19).window(BPS), 250_000);
    }

    #[test]
    fn window_and_rate_grow_by_the_ack_rate() {
        let b = brutal_with(45, 5);
        assert_eq!(b.window(BPS), 277_777);
        assert_eq!(b.pacing(BPS).bytes_per_second, 1_388_888);
    }

    #[test]
    fn ack_rate_is_clamped_at_0_8() {
        assert_eq!(brutal_with(40, 20).window(BPS), 312_500);
    }

    #[test]
    fn samples_older_than_five_seconds_are_dropped() {
        let mut b = brutal_with(0, 40);
        b.record(Duration::from_secs(6), 50, 0);
        assert_eq!(b.window(BPS), 250_000);
    }

    #[test]
    fn brutal_burst_is_four_milliseconds_but_at_least_ten_packets() {
        let b = Brutal::new(1200);
        assert_eq!(b.pacing(BPS).burst_size, 12_000);
        assert_eq!(b.pacing(12_500_000).burst_size, 50_000);
    }

    #[test]
    fn the_window_leaves_room_for_the_packet_quinn_adds_before_comparing() {
        assert_eq!(controller(BPS).window(), 10240 + 1200);
        assert_eq!(controller(0).window(), 33 * 1200);
    }

    #[test]
    fn an_absurd_rate_does_not_wrap_the_window() {
        let cc = Hy2Cc {
            rate: Arc::new(AtomicU64::new(u64::MAX)),
            epoch: Instant::now(),
            mtu: 1200,
            bbr: Bbr::new(Profile::parse("").unwrap(), 1200),
            brutal: Brutal {
                srtt: Duration::from_secs(1),
                ..Brutal::new(1200)
            },
        };
        assert_eq!(cc.window(), u64::MAX);
    }

    #[test]
    fn a_larger_mtu_moves_the_window_and_both_bursts() {
        let mut bbr = controller(0);
        bbr.on_mtu_update(1452);
        assert_eq!(bbr.window(), 33 * 1452);
        assert_eq!(bbr.pacing().unwrap().burst_size, 14_520);
        let mut brutal = controller(BPS);
        brutal.on_mtu_update(1452);
        assert_eq!(brutal.window(), 10240 + 1452);
        assert_eq!(brutal.pacing().unwrap().burst_size, 14_520);
    }

    fn round(cc: &mut dyn Controller, start: Instant, numbers: std::ops::Range<u64>, millis: u64) {
        let sent = packets(numbers);
        for (i, p) in sent.iter().enumerate() {
            cc.on_packet_sent(start, i as u64 * 1200, *p, true);
        }
        cc.on_ack_event(&AckEvent {
            now: start + Duration::from_millis(millis),
            prior_in_flight: 60_000,
            acked: &sent[..45],
            lost: &sent[45..],
            least_unacked: sent[49].number + 1,
        });
    }

    #[test]
    fn an_ack_event_feeds_the_controller_that_is_on() {
        for (bps, rate) in [(BPS, 1_388_888), (0, 31_158_000)] {
            let mut cc = controller(bps);
            round(&mut *cc, Instant::now(), 0..50, 5);
            let got = cc.pacing().unwrap().bytes_per_second;
            assert!(got.abs_diff(rate) < rate / 100, "{bps} {got}");
        }
    }

    #[test]
    fn packets_sent_under_brutal_are_unknown_to_bbr() {
        let rate = Arc::new(AtomicU64::new(BPS));
        let factory = Arc::new(Hy2CcFactory {
            rate: Arc::clone(&rate),
            profile: Profile::parse("").unwrap(),
        });
        let start = Instant::now();
        let mut cc = factory.build(start, 1200);
        let sent = packets(0..50);
        for (i, p) in sent.iter().enumerate() {
            cc.on_packet_sent(start, i as u64 * 1200, *p, true);
        }
        rate.store(0, Ordering::Relaxed);
        cc.on_ack_event(&AckEvent {
            now: start + Duration::from_millis(5),
            prior_in_flight: 60_000,
            acked: &sent,
            lost: &[],
            least_unacked: 50,
        });
        assert_eq!(cc.pacing().unwrap().bytes_per_second, 1_107_840);
    }

    #[test]
    fn slow_rounds_end_the_startup_unless_the_sender_had_no_data() {
        for (idle, fast) in [(true, true), (false, false)] {
            let mut cc = controller(0);
            let start = Instant::now();
            round(&mut *cc, start, 0..50, 5);
            for i in 1..4 {
                if idle {
                    cc.on_app_limited(0);
                }
                let at = start + Duration::from_millis(100 * i);
                round(&mut *cc, at, i * 50..(i + 1) * 50, 50);
            }
            let rate = cc.pacing().unwrap().bytes_per_second;
            assert_eq!(rate > 20_000_000, fast, "{idle} {rate}");
        }
    }

    #[test]
    fn a_rate_of_zero_paces_like_bbr() {
        let bbr = controller(0).pacing().unwrap();
        assert_eq!(bbr.bytes_per_second, 1_107_840);
        assert_eq!(bbr.burst_size, 12_000);
        let brutal = controller(BPS).pacing().unwrap();
        assert_eq!(brutal.bytes_per_second, BPS);
    }
}
