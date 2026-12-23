use std::collections::VecDeque;
use std::time::Duration;

use quinn_proto::congestion::{AckEvent, Pacing, PacketInfo};

const MIN_BYTES_PER_SECOND: u64 = 65_536;
const INITIAL_WINDOW_PACKETS: u64 = 32;
const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 20_000;
const MAX_PACKET_BUFFER: u64 = 1452;
const DEFAULT_HIGH_GAIN: f64 = 2.885;
const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_WINDOW: u64 = PACING_GAIN.len() as u64 + 2;
const MIN_RTT_EXPIRY: u64 = 10_000_000_000;
const PROBE_RTT_TIME: u64 = 200_000_000;
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_FULL_LOSS_COUNT: u64 = 8;
const LOSS_THRESHOLD: f64 = 0.02;
const DEFAULT_MIN_RTT: u64 = 100_000_000;
const MAX_BURST_PACKETS: u64 = 10;
const MAX_BURST_TIME: u64 = 2_000_000;
const SECOND: u64 = 1_000_000_000;

fn bandwidth_from_delta(bytes: u64, nanos: u64) -> u64 {
    (bytes.saturating_mul(SECOND) / nanos.max(1)).saturating_mul(8)
}

fn bytes_in(bandwidth: u64, nanos: u64) -> u64 {
    (u128::from(bandwidth) * u128::from(nanos) / u128::from(SECOND * 8)) as u64
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Profile {
    high_gain: f64,
    high_cwnd_gain: f64,
    cwnd_gain: f64,
    startup_rtts: u64,
    drain_to_target: bool,
    detect_overshooting: bool,
    bytes_lost_multiplier: u64,
    ack_aggregation_in_startup: bool,
    overestimate_avoidance: bool,
}

pub(crate) const STANDARD: Profile = Profile {
    high_gain: DEFAULT_HIGH_GAIN,
    high_cwnd_gain: 2.0,
    cwnd_gain: 2.0,
    startup_rtts: 3,
    drain_to_target: false,
    detect_overshooting: false,
    bytes_lost_multiplier: 2,
    ack_aggregation_in_startup: false,
    overestimate_avoidance: false,
};

const CONSERVATIVE: Profile = Profile {
    high_gain: 2.25,
    high_cwnd_gain: 1.75,
    cwnd_gain: 1.75,
    startup_rtts: 2,
    drain_to_target: true,
    detect_overshooting: true,
    bytes_lost_multiplier: 1,
    ack_aggregation_in_startup: false,
    overestimate_avoidance: true,
};

const AGGRESSIVE: Profile = Profile {
    high_gain: 3.0,
    high_cwnd_gain: 2.25,
    cwnd_gain: 2.5,
    startup_rtts: 4,
    drain_to_target: false,
    detect_overshooting: false,
    bytes_lost_multiplier: 2,
    ack_aggregation_in_startup: true,
    overestimate_avoidance: false,
};

impl Profile {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "" | "standard" => Some(STANDARD),
            "conservative" => Some(CONSERVATIVE),
            "aggressive" => Some(AGGRESSIVE),
            _ => None,
        }
    }
}

trait Ranked: Copy + Default {
    fn rank(&self) -> u64;
}

impl Ranked for u64 {
    fn rank(&self) -> u64 {
        *self
    }
}

#[derive(Clone, Copy, Debug)]
struct MaxFilter<T> {
    window: u64,
    best: [(T, u64); 3],
}

impl<T: Ranked> MaxFilter<T> {
    fn new(window: u64) -> Self {
        Self {
            window,
            best: Default::default(),
        }
    }

    fn get(&self) -> T {
        self.best[0].0
    }

    fn clear(&mut self) {
        self.best = Default::default();
    }

    fn reset(&mut self, sample: T, time: u64) {
        self.best = [(sample, time); 3];
    }

    fn update(&mut self, sample: T, time: u64) {
        let age = |at: u64| time.wrapping_sub(at);
        let new = (sample, time);
        let best = &mut self.best;
        if best[0].0.rank() == 0
            || sample.rank() >= best[0].0.rank()
            || age(best[2].1) > self.window
        {
            return self.reset(sample, time);
        }
        if sample.rank() >= best[1].0.rank() {
            best[1] = new;
            best[2] = new;
        } else if sample.rank() >= best[2].0.rank() {
            best[2] = new;
        }
        if age(best[0].1) > self.window {
            *best = [best[1], best[2], new];
            if age(best[0].1) > self.window {
                *best = [best[1], best[2], best[2]];
            }
        } else if best[1].0.rank() == best[0].0.rank() && age(best[1].1) > self.window / 4 {
            best[1] = new;
            best[2] = new;
        } else if best[2].0.rank() == best[1].0.rank() && age(best[2].1) > self.window / 2 {
            best[2] = new;
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ExtraAcked {
    extra: u64,
    bytes: u64,
    nanos: u64,
}

impl Ranked for ExtraAcked {
    fn rank(&self) -> u64 {
        self.extra
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct AckPoint {
    time: u64,
    total_acked: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct SendState {
    app_limited: bool,
    total_sent: u64,
    total_acked: u64,
    in_flight: u64,
}

#[derive(Clone, Copy, Debug)]
struct SentPacket {
    time: u64,
    bytes: u64,
    sent_at_last_acked: u64,
    last_acked_sent_time: u64,
    last_acked_ack_time: u64,
    state: SendState,
}

#[derive(Default)]
struct Sample {
    bandwidth: u64,
    app_limited: bool,
    rtt: Option<u64>,
    last_state: Option<SendState>,
    extra_acked: u64,
}

#[derive(Clone, Debug)]
struct Sampler {
    total_sent: u64,
    total_acked: u64,
    total_lost: u64,
    sent_at_last_acked: u64,
    last_acked_sent_time: u64,
    last_acked_ack_time: u64,
    last_sent: Option<u64>,
    app_limited: bool,
    end_of_app_limited: Option<u64>,
    first: u64,
    packets: VecDeque<Option<SentPacket>>,
    ack_height: MaxFilter<ExtraAcked>,
    epoch_start: u64,
    epoch_bytes: u64,
    acked_at_last_event: u64,
    avoid_overestimate: bool,
    recent: [AckPoint; 2],
    candidates: VecDeque<AckPoint>,
}

impl Sampler {
    fn new(avoid_overestimate: bool) -> Self {
        Self {
            total_sent: 0,
            total_acked: 0,
            total_lost: 0,
            sent_at_last_acked: 0,
            last_acked_sent_time: 0,
            last_acked_ack_time: 0,
            last_sent: None,
            app_limited: false,
            end_of_app_limited: None,
            first: 0,
            packets: VecDeque::new(),
            ack_height: MaxFilter::new(BANDWIDTH_WINDOW),
            epoch_start: 0,
            epoch_bytes: 0,
            acked_at_last_event: 0,
            avoid_overestimate,
            recent: Default::default(),
            candidates: VecDeque::new(),
        }
    }

    fn update_recent(&mut self, time: u64) {
        let [older, newer] = &mut self.recent;
        if time > newer.time {
            *older = *newer;
        }
        *newer = AckPoint {
            time,
            total_acked: self.total_acked,
        };
    }

    fn on_sent(&mut self, now: u64, prior_in_flight: u64, packet: PacketInfo, counted: bool) {
        self.last_sent = Some(packet.number);
        if !counted {
            return;
        }
        self.total_sent += packet.bytes;
        if prior_in_flight == 0 {
            self.last_acked_ack_time = now;
            if self.avoid_overestimate {
                self.recent = Default::default();
                self.update_recent(now);
                self.candidates.clear();
                self.candidates.push_back(self.recent[1]);
            }
            self.sent_at_last_acked = self.total_sent;
            self.last_acked_sent_time = now;
        }
        if self.packets.is_empty() {
            self.first = packet.number;
        }
        let Some(slot) = packet.number.checked_sub(self.first) else {
            return;
        };
        self.packets.resize(slot as usize, None);
        self.packets.push_back(Some(SentPacket {
            time: now,
            bytes: packet.bytes,
            sent_at_last_acked: self.sent_at_last_acked,
            last_acked_sent_time: self.last_acked_sent_time,
            last_acked_ack_time: self.last_acked_ack_time,
            state: SendState {
                app_limited: self.app_limited,
                total_sent: self.total_sent,
                total_acked: self.total_acked,
                in_flight: prior_in_flight + packet.bytes,
            },
        }));
    }

    fn take(&mut self, number: u64) -> Option<SentPacket> {
        let slot = usize::try_from(number.checked_sub(self.first)?).ok()?;
        self.packets.get_mut(slot)?.take()
    }

    fn forget_below(&mut self, number: u64) {
        while self.first < number && self.packets.pop_front().is_some() {
            self.first += 1;
        }
    }

    fn on_app_limited(&mut self) {
        self.app_limited = true;
        self.end_of_app_limited = self.last_sent;
    }

    fn on_event(
        &mut self,
        now: u64,
        event: &AckEvent<'_>,
        max_bandwidth: u64,
        round: u64,
    ) -> Sample {
        let mut lost_state = None;
        for p in event.lost {
            self.total_lost += p.bytes;
            if let Some(sent) = self.take(p.number) {
                lost_state = Some((p.number, sent.state));
            }
        }
        let mut sample = Sample::default();
        let mut acked_state = None;
        for p in event.acked {
            let Some((state, bandwidth, rtt)) = self.on_acked(now, p.number) else {
                continue;
            };
            acked_state = Some((p.number, state));
            if rtt != 0 {
                sample.rtt = Some(sample.rtt.map_or(rtt, |r| r.min(rtt)));
            }
            if bandwidth > sample.bandwidth {
                sample.bandwidth = bandwidth;
                sample.app_limited = state.app_limited;
            }
        }
        sample.last_state = match (lost_state, acked_state) {
            (Some(lost), Some(acked)) if lost.0 > acked.0 => Some(lost.1),
            (lost, acked) => acked.or(lost).map(|(_, state)| state),
        };
        if !event.acked.is_empty() {
            let grew = sample.bandwidth > max_bandwidth;
            sample.extra_acked =
                self.on_event_end(max_bandwidth.max(sample.bandwidth), grew, round);
        }
        self.forget_below(event.least_unacked);
        sample
    }

    fn on_acked(&mut self, now: u64, number: u64) -> Option<(SendState, u64, u64)> {
        let sent = self.take(number)?;
        self.total_acked += sent.bytes;
        self.sent_at_last_acked = sent.state.total_sent;
        self.last_acked_sent_time = sent.time;
        self.last_acked_ack_time = now;
        if self.avoid_overestimate {
            self.update_recent(now);
        }
        if self.app_limited && self.end_of_app_limited.is_none_or(|end| number > end) {
            self.app_limited = false;
        }
        if sent.last_acked_sent_time == 0 {
            return None;
        }
        let send_rate = match sent.time.saturating_sub(sent.last_acked_sent_time) {
            0 => u64::MAX,
            nanos => bandwidth_from_delta(sent.state.total_sent - sent.sent_at_last_acked, nanos),
        };
        let from = self
            .choose_candidate(sent.state.total_acked)
            .unwrap_or(AckPoint {
                time: sent.last_acked_ack_time,
                total_acked: sent.state.total_acked,
            });
        let nanos = now.saturating_sub(from.time);
        if nanos == 0 {
            return None;
        }
        let ack_rate = bandwidth_from_delta(self.total_acked - from.total_acked, nanos);
        Some((
            sent.state,
            send_rate.min(ack_rate),
            now.saturating_sub(sent.time),
        ))
    }

    fn choose_candidate(&mut self, total_acked: u64) -> Option<AckPoint> {
        if !self.avoid_overestimate {
            return None;
        }
        while self
            .candidates
            .get(1)
            .is_some_and(|next| next.total_acked <= total_acked)
        {
            self.candidates.pop_front();
        }
        self.candidates.front().copied()
    }

    fn on_event_end(&mut self, bandwidth: u64, grew: bool, round: u64) -> u64 {
        let newly_acked = self.total_acked - self.acked_at_last_event;
        if newly_acked == 0 {
            return 0;
        }
        self.acked_at_last_event = self.total_acked;
        let extra = self.update_ack_height(bandwidth, grew, round, newly_acked);
        if self.avoid_overestimate && extra == 0 {
            let [older, newer] = self.recent;
            let point = if older.total_acked != 0 { older } else { newer };
            self.candidates.push_back(point);
        }
        extra
    }

    fn update_ack_height(&mut self, bandwidth: u64, grew: bool, round: u64, acked: u64) -> u64 {
        if self.avoid_overestimate && grew {
            let old = self.ack_height.best;
            self.ack_height.clear();
            for (mut event, _) in old {
                let expected = bytes_in(bandwidth, event.nanos);
                if expected < event.bytes {
                    event.extra = event.bytes - expected;
                    self.ack_height.update(event, 0);
                }
            }
        }
        let now = self.last_acked_ack_time;
        let nanos = now.saturating_sub(self.epoch_start);
        let expected = bytes_in(bandwidth, nanos);
        let threshold = if self.avoid_overestimate { 2 } else { 1 };
        if self.epoch_start == 0 || self.epoch_bytes <= expected.saturating_mul(threshold) {
            self.epoch_bytes = acked;
            self.epoch_start = now;
            return 0;
        }
        self.epoch_bytes += acked;
        let extra = self.epoch_bytes - expected;
        let event = ExtraAcked {
            extra,
            bytes: self.epoch_bytes,
            nanos,
        };
        self.ack_height.update(event, round);
        extra
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recovery {
    None,
    Conservation,
    Growth,
}

#[derive(Clone, Debug)]
pub(crate) struct Bbr {
    profile: Profile,
    mode: Mode,
    sampler: Sampler,
    round: u64,
    last_sent: Option<u64>,
    round_end: Option<u64>,
    loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    max_bandwidth: MaxFilter<u64>,
    min_rtt: u64,
    min_rtt_time: u64,
    window: u64,
    initial_window: u64,
    max_window: u64,
    min_window: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    window_gain: f64,
    cycle: usize,
    cycle_start: u64,
    full_bandwidth: bool,
    rounds_without_gain: u64,
    bandwidth_at_last_round: u64,
    exiting_quiescence: bool,
    exit_probe_rtt_at: Option<u64>,
    probe_rtt_round_passed: bool,
    last_sample_app_limited: bool,
    has_full_sample: bool,
    recovery: Recovery,
    end_recovery_at: Option<u64>,
    recovery_window: u64,
    detect_overshooting: bool,
    lost_while_overshooting: u64,
    mtu: u64,
    in_flight: u64,
    path_min_rtt: u64,
    random: fn() -> usize,
}

fn random() -> usize {
    let mut bytes = [0u8; 2];
    let _ = ibbur_crypto::random_bytes(&mut bytes);
    usize::from(u16::from_ne_bytes(bytes))
}

impl Bbr {
    pub(crate) fn new(profile: Profile, mtu: u16) -> Self {
        let mtu = u64::from(mtu);
        Self {
            profile,
            mode: Mode::Startup,
            sampler: Sampler::new(profile.overestimate_avoidance),
            round: 0,
            last_sent: None,
            round_end: None,
            loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bandwidth: MaxFilter::new(BANDWIDTH_WINDOW),
            min_rtt: 0,
            min_rtt_time: 0,
            window: INITIAL_WINDOW_PACKETS * mtu,
            initial_window: INITIAL_WINDOW_PACKETS * mtu,
            max_window: MAX_WINDOW_PACKETS * mtu,
            min_window: MIN_WINDOW_PACKETS * mtu,
            pacing_rate: 0,
            pacing_gain: profile.high_gain,
            window_gain: profile.high_cwnd_gain,
            cycle: 0,
            cycle_start: 0,
            full_bandwidth: false,
            rounds_without_gain: 0,
            bandwidth_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt_at: None,
            probe_rtt_round_passed: false,
            last_sample_app_limited: false,
            has_full_sample: false,
            recovery: Recovery::None,
            end_recovery_at: None,
            recovery_window: MAX_WINDOW_PACKETS * mtu,
            detect_overshooting: profile.detect_overshooting,
            lost_while_overshooting: 0,
            mtu,
            in_flight: 0,
            path_min_rtt: 0,
            random,
        }
    }

    pub(crate) fn on_sent(&mut self, now: u64, prior: u64, packet: PacketInfo, counted: bool) {
        self.last_sent = Some(packet.number);
        self.in_flight = prior;
        if prior == 0 && self.sampler.app_limited {
            self.exiting_quiescence = true;
        }
        self.sampler.on_sent(now, prior, packet, counted);
    }

    pub(crate) fn set_path_min_rtt(&mut self, rtt: Duration) {
        self.path_min_rtt = rtt.as_nanos() as u64;
    }

    pub(crate) fn on_app_limited(&mut self, in_flight: u64) {
        if in_flight < self.window() {
            self.sampler.on_app_limited();
        }
    }

    pub(crate) fn set_mtu(&mut self, mtu: u16) {
        let (old, mtu) = (self.mtu.max(1), u64::from(mtu));
        let (old_min, old_initial) = (self.min_window, self.initial_window);
        self.mtu = mtu;
        self.initial_window = self.initial_window * mtu / old;
        self.max_window = self.max_window * mtu / old;
        self.min_window = MIN_WINDOW_PACKETS * mtu;
        self.window = match self.window {
            w if w == old_min => self.min_window,
            w if w == old_initial => self.initial_window,
            w => w.clamp(self.min_window, self.max_window),
        };
        self.recovery_window = self.recovery_window.clamp(self.min_window, self.max_window);
    }

    pub(crate) fn initial_window(&self) -> u64 {
        self.initial_window
    }

    pub(crate) fn window(&self) -> u64 {
        match (self.mode, self.recovery) {
            (Mode::ProbeRtt, _) => self.min_window,
            (_, Recovery::None) => self.window,
            _ => self.window.min(self.recovery_window),
        }
    }

    pub(crate) fn pacing(&self) -> Pacing {
        let rate = match self.pacing_rate {
            0 => {
                let rate = bandwidth_from_delta(self.initial_window, self.current_min_rtt());
                (self.profile.high_gain * rate as f64) as u64
            }
            rate => rate,
        };
        let bytes_per_second = (rate / 8).max(MIN_BYTES_PER_SECOND);
        let timed = bytes_per_second.saturating_mul(MAX_BURST_TIME) / SECOND;
        Pacing {
            bytes_per_second,
            burst_size: timed.max(MAX_BURST_PACKETS * self.mtu),
        }
    }

    pub(crate) fn on_event(&mut self, now: u64, event: &AckEvent<'_>) {
        let (acked_before, lost_before) = (self.sampler.total_acked, self.sampler.total_lost);
        let gone: u64 = event.acked.iter().chain(event.lost).map(|p| p.bytes).sum();
        self.in_flight = event.prior_in_flight.saturating_sub(gone);
        let has_losses = !event.lost.is_empty();

        let mut round_start = false;
        if let Some(last) = event.acked.last() {
            round_start = self.update_round(last.number);
            self.update_recovery(last.number, has_losses, round_start);
        }

        let best = self.max_bandwidth.get();
        let sample = self.sampler.on_event(now, event, best, self.round);
        if let Some(state) = &sample.last_state {
            self.last_sample_app_limited = state.app_limited;
            self.has_full_sample |= !state.app_limited;
        }
        let acked = self.sampler.total_acked - acked_before;
        let lost = self.sampler.total_lost - lost_before;
        if acked != 0 && (!sample.app_limited || sample.bandwidth > best) {
            self.max_bandwidth.update(sample.bandwidth, self.round);
        }
        let rtt_expired = sample.rtt.is_some_and(|rtt| self.update_min_rtt(now, rtt));
        if has_losses {
            self.loss_events_in_round += 1;
            self.bytes_lost_in_round += lost;
        }

        if self.mode == Mode::ProbeBw {
            self.update_cycle(now, event.prior_in_flight, has_losses);
        }
        if round_start && !self.full_bandwidth {
            self.check_full_bandwidth(sample.last_state.as_ref());
        }
        self.leave_startup_or_drain(now);
        self.update_probe_rtt(now, round_start, rtt_expired);

        self.update_pacing_rate(lost);
        self.update_window(acked, sample.extra_acked);
        self.update_recovery_window(acked, lost);
        if round_start {
            self.loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
    }

    fn current_min_rtt(&self) -> u64 {
        match (self.min_rtt, self.path_min_rtt) {
            (0, 0) => DEFAULT_MIN_RTT,
            (0, path) => path,
            (own, _) => own,
        }
    }

    fn target_window(&self, gain: f64) -> u64 {
        let bdp = bytes_in(self.max_bandwidth.get(), self.current_min_rtt());
        let window = match (gain * bdp as f64) as u64 {
            0 => (gain * self.initial_window as f64) as u64,
            window => window,
        };
        window.max(self.min_window)
    }

    fn update_min_rtt(&mut self, now: u64, sample: u64) -> bool {
        let expired = self.min_rtt != 0 && now > self.min_rtt_time + MIN_RTT_EXPIRY;
        if expired || self.min_rtt == 0 || sample < self.min_rtt {
            self.min_rtt = sample;
            self.min_rtt_time = now;
        }
        expired
    }

    fn enter_startup(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.profile.high_gain;
        self.window_gain = self.profile.high_cwnd_gain;
    }

    fn enter_probe_bandwidth(&mut self, now: u64) {
        self.mode = Mode::ProbeBw;
        self.window_gain = self.profile.cwnd_gain;
        let pick = (self.random)() % (PACING_GAIN.len() - 1);
        self.cycle = if pick >= 1 { pick + 1 } else { pick };
        self.cycle_start = now;
        self.pacing_gain = PACING_GAIN[self.cycle];
    }

    fn update_round(&mut self, last_acked: u64) -> bool {
        let passed = self.round_end.is_none_or(|end| last_acked > end);
        if passed {
            self.round += 1;
            self.round_end = self.last_sent;
        }
        passed
    }

    fn update_cycle(&mut self, now: u64, prior_in_flight: u64, has_losses: bool) {
        let mut advance = now > self.cycle_start + self.current_min_rtt();
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.target_window(self.pacing_gain)
        {
            advance = false;
        }
        let drained = self.in_flight <= self.target_window(1.0);
        if self.pacing_gain < 1.0 && drained {
            advance = true;
        }
        if advance {
            self.cycle = (self.cycle + 1) % PACING_GAIN.len();
            self.cycle_start = now;
            let next = PACING_GAIN[self.cycle];
            if self.profile.drain_to_target && self.pacing_gain < 1.0 && next == 1.0 && !drained {
                return;
            }
            self.pacing_gain = next;
        }
    }

    fn check_full_bandwidth(&mut self, last: Option<&SendState>) {
        if self.last_sample_app_limited {
            return;
        }
        let bandwidth = self.max_bandwidth.get();
        if bandwidth >= (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH_TARGET) as u64 {
            self.bandwidth_at_last_round = bandwidth;
            self.rounds_without_gain = 0;
            if self.profile.ack_aggregation_in_startup {
                self.sampler
                    .ack_height
                    .reset(ExtraAcked::default(), self.round);
            }
            return;
        }
        self.rounds_without_gain += 1;
        self.full_bandwidth =
            self.rounds_without_gain >= self.profile.startup_rtts || self.lost_too_much(last);
    }

    fn lost_too_much(&self, last: Option<&SendState>) -> bool {
        self.loss_events_in_round >= STARTUP_FULL_LOSS_COUNT
            && last.is_some_and(|state| {
                state.in_flight > 0
                    && self.bytes_lost_in_round > (state.in_flight as f64 * LOSS_THRESHOLD) as u64
            })
    }

    fn leave_startup_or_drain(&mut self, now: u64) {
        if self.mode == Mode::Startup && self.full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.profile.high_gain;
            self.window_gain = self.profile.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && self.in_flight <= self.target_window(1.0) {
            self.enter_probe_bandwidth(now);
        }
    }

    fn update_probe_rtt(&mut self, now: u64, round_start: bool, rtt_expired: bool) {
        if rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = None;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            if let Some(exit) = self.exit_probe_rtt_at {
                self.probe_rtt_round_passed |= round_start;
                if now >= exit && self.probe_rtt_round_passed {
                    self.min_rtt_time = now;
                    if self.full_bandwidth {
                        self.enter_probe_bandwidth(now);
                    } else {
                        self.enter_startup();
                    }
                }
            } else if self.in_flight < self.min_window + MAX_PACKET_BUFFER {
                self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
                self.probe_rtt_round_passed = false;
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_recovery(&mut self, last_acked: u64, has_losses: bool, round_start: bool) {
        if !self.full_bandwidth {
            return;
        }
        if has_losses {
            self.end_recovery_at = self.last_sent;
        }
        if self.recovery == Recovery::None {
            if has_losses {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end = self.last_sent;
            }
            return;
        }
        if round_start {
            self.recovery = Recovery::Growth;
        }
        if !has_losses && self.end_recovery_at.is_none_or(|end| last_acked > end) {
            self.recovery = Recovery::None;
        }
    }

    fn update_pacing_rate(&mut self, lost: u64) {
        let bandwidth = self.max_bandwidth.get();
        if bandwidth == 0 {
            return;
        }
        let target = (self.pacing_gain * bandwidth as f64) as u64;
        if self.full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0 && self.path_min_rtt != 0 {
            self.pacing_rate = bandwidth_from_delta(self.initial_window, self.path_min_rtt);
            return;
        }
        if self.detect_overshooting {
            self.lost_while_overshooting += lost;
            let weighted = self.lost_while_overshooting * self.profile.bytes_lost_multiplier;
            if self.pacing_rate > target
                && self.lost_while_overshooting > 0
                && (self.has_full_sample || weighted > self.initial_window)
            {
                let floor = bandwidth_from_delta(self.initial_window, self.current_min_rtt());
                self.pacing_rate = target.max(floor);
                self.lost_while_overshooting = 0;
                self.detect_overshooting = false;
            }
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn update_window(&mut self, acked: u64, extra_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self.target_window(self.window_gain);
        if self.full_bandwidth {
            target += self.sampler.ack_height.get().extra;
            self.window = target.min(self.window + acked);
        } else {
            if self.profile.ack_aggregation_in_startup {
                target += extra_acked;
            }
            if self.window < target || self.sampler.total_acked < self.initial_window {
                self.window += acked;
            }
        }
        self.window = self.window.max(self.min_window).min(self.max_window);
    }

    fn update_recovery_window(&mut self, acked: u64, lost: u64) {
        if self.recovery == Recovery::None {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = (self.in_flight + acked).max(self.min_window);
            return;
        }
        self.recovery_window = match self.recovery_window.checked_sub(lost) {
            Some(window) => window,
            None => self.mtu,
        };
        if self.recovery == Recovery::Growth {
            self.recovery_window += acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.in_flight + acked)
            .max(self.min_window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const MS: u64 = 1_000_000;

    #[derive(Debug)]
    struct Link {
        rate: u64,
        rtt: u64,
        queue: u64,
        loss_per_mille: u64,
        idle_phases: bool,
    }

    struct Flight {
        info: PacketInfo,
        acked_at: u64,
        dropped: bool,
    }

    fn simulate(profile: Profile, link: &Link, millis: u64) -> Vec<(u64, u64, u64)> {
        let epoch = Instant::now();
        let mut bbr = Bbr::new(profile, 1200);
        bbr.random = || 3;
        let mut log = Vec::new();
        let mut flying: VecDeque<Flight> = VecDeque::new();
        let (mut mtu, mut number, mut in_flight) = (1200, 0, 0);
        let (mut free_at, mut seed, mut tokens) = (0, 1u64, 12_000);
        let mut limited_since = None;
        let mut credit = 0;
        for step in 1..=millis * 10 {
            let now = step * MS / 10;
            if step == 3000 {
                mtu = 1452;
                bbr.set_mtu(1452);
            }
            let due = flying
                .iter()
                .filter(|p| !p.dropped && p.acked_at <= now)
                .map(|p| p.info.number)
                .next_back();
            if let Some(largest) = due {
                let prior = in_flight;
                let (mut acked, mut lost) = (Vec::new(), Vec::new());
                flying.retain(|p| {
                    if p.info.number > largest {
                        return true;
                    }
                    if !p.dropped {
                        acked.push(p.info);
                    } else if p.info.number + 3 <= largest {
                        lost.push(p.info);
                    } else {
                        return true;
                    }
                    in_flight -= p.info.bytes;
                    false
                });
                bbr.set_path_min_rtt(Duration::from_nanos(link.rtt));
                let event = AckEvent {
                    now: epoch,
                    prior_in_flight: prior,
                    acked: &acked,
                    lost: &lost,
                    least_unacked: flying.front().map_or(number, |p| p.info.number),
                };
                bbr.on_event(now, &event);
                let tracked = bbr.sampler.packets.len() as u64;
                assert!(tracked <= number - event.least_unacked);
                log.push((now, bbr.window(), bbr.pacing().bytes_per_second));
            }
            let pacing = bbr.pacing();
            tokens = (tokens + pacing.bytes_per_second / 10_000).min(pacing.burst_size);
            let idle = link.idle_phases && (step / 10_000) % 4 == 2;
            credit = match (idle, step % 100) {
                (false, _) => u64::MAX,
                (true, 0) => 2,
                (true, _) => credit.min(2),
            };
            while credit > 0 && in_flight < bbr.window() && tokens >= mtu {
                credit -= 1;
                tokens -= mtu;
                if limited_since.is_some_and(|since| now - since >= 2 * MS) {
                    bbr.on_app_limited(in_flight);
                }
                limited_since = None;
                if number % 50 == 7 {
                    let ack_only = PacketInfo { number, bytes: 40 };
                    bbr.on_sent(now, in_flight, ack_only, false);
                    number += 1;
                }
                let info = PacketInfo { number, bytes: mtu };
                bbr.on_sent(now, in_flight, info, true);
                in_flight += mtu;
                number += 1;
                seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
                let start = now.max(free_at);
                let full = (start - now) * link.rate / SECOND > link.queue;
                let dropped = full || (seed >> 8) % 1000 < link.loss_per_mille;
                if !full {
                    free_at = start + mtu * SECOND / link.rate;
                }
                flying.push_back(Flight {
                    info,
                    acked_at: free_at + link.rtt,
                    dropped,
                });
            }
            let blocked = in_flight >= bbr.window() || tokens < mtu;
            if credit > 0 || blocked {
                limited_since = None;
            } else {
                limited_since.get_or_insert(now);
            }
        }
        log
    }

    fn digest(log: &[(u64, u64, u64)]) -> u64 {
        log.iter()
            .flat_map(|&(now, window, rate)| [now, window, rate])
            .fold(0xcbf2_9ce4_8422_2325, |hash, value| {
                (hash ^ value).wrapping_mul(0x100_0000_01b3)
            })
    }

    #[test]
    fn a_simulated_link_matches_the_reference_sender() {
        let links = [
            ((5_000_000, 10 * MS, 40_000, 0, true), 13_000),
            ((1_250_000, 80 * MS, 400_000, 10, true), 13_000),
            ((12_500_000, 40 * MS, 200_000, 3, false), 3_000),
            ((250_000, 200 * MS, 20_000, 0, false), 13_000),
        ];
        let expected: [(&str, [(usize, u64); 4]); 3] = [
            (
                "standard",
                [
                    (35241, 0x41d3_7ce3_9ee8_5ba3),
                    (8959, 0xdc1a_f66f_2715_3d84),
                    (24430, 0x67f3_0bd3_8f69_dc90),
                    (2126, 0x4cb8_1297_f95d_8c1c),
                ],
            ),
            (
                "conservative",
                [
                    (35184, 0xc34f_5fb7_7ff6_d68b),
                    (8925, 0xae3b_daab_62a3_58b9),
                    (24148, 0xd4be_1b75_de58_016b),
                    (2130, 0x6bf3_66d5_d242_4266),
                ],
            ),
            (
                "aggressive",
                [
                    (35241, 0x0246_82ae_116d_2b89),
                    (8961, 0x5707_711d_b01d_816e),
                    (24529, 0xa228_66d2_fe1e_fe36),
                    (2127, 0x9822_aa8b_f846_3ad3),
                ],
            ),
        ];
        for (name, digests) in expected {
            let profile = Profile::parse(name).unwrap();
            for ((l, millis), (events, hash)) in links.iter().zip(digests) {
                let link = Link {
                    rate: l.0,
                    rtt: l.1,
                    queue: l.2,
                    loss_per_mille: l.3,
                    idle_phases: l.4,
                };
                let log = simulate(profile, &link, *millis);
                assert_eq!((log.len(), digest(&log)), (events, hash), "{name} {link:?}");
            }
        }
    }

    #[test]
    fn a_smaller_datagram_size_rescales_the_windows() {
        let mut bbr = Bbr::new(STANDARD, 1452);
        assert_eq!(bbr.window(), 32 * 1452);
        bbr.set_mtu(1200);
        assert_eq!(bbr.window(), 32 * 1200);
    }

    #[test]
    fn an_empty_profile_name_is_standard() {
        assert_eq!(Profile::parse(""), Some(STANDARD));
        assert_eq!(Profile::parse("fast"), None);
    }
}
