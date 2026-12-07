//! Seeded reference-model verification for `JudgeCooldownStore` rate-limit
//! backoff & bounded per-slot breaker planning (review #27319 + Antinomy #002):
//! - a provider's `Retry-After` (> 0s) backs the slot off immediately, clamped
//!   to `[5s, 900s]`;
//! - otherwise three rate-limited answers within five minutes back it off for
//!   a minute, doubling per repeat after expiry up to 15 minutes;
//! - fresh 429 feedback during an active backoff extends `until` when a longer
//!   `Retry-After` arrives or a strictly later probe (`now > last`) hits 429;
//! - an answer clears everything; a slot quiet for longer than the longest
//!   backoff plus one window starts afresh;
//! - planning under `BreakerPolicy::FailClosed` short-circuits all-Open chains
//!   (empty plan until a short window expires for a Half-Open probe), while
//!   `BreakerPolicy::FailOpenNoAllOpenBypass` probes all slots instead of
//!   granting a zero-probe fail-open bypass.

use mw_core::judge_cooldown::{
    BreakerPolicy, ChainSlot, JudgeCooldownStore, SlotCircuitState, THROTTLE_MAX_SECS,
    THROTTLE_RETRY_AFTER_MIN_SECS, THROTTLE_STREAK,
};

/// Reference model for one slot's rate-limit backoff.
#[derive(Default, Debug)]
struct Rule {
    counted: Vec<i64>,
    backoffs: u32,
    until: i64,
    last: Option<i64>,
}

impl Rule {
    fn rate_limited(&mut self, now: i64, retry_after: Option<u64>) -> Option<i64> {
        if self.until > now {
            if let Some(secs) = retry_after.filter(|s| *s > 0) {
                let clamped = i64::try_from(secs)
                    .unwrap_or(i64::MAX)
                    .clamp(THROTTLE_RETRY_AFTER_MIN_SECS, THROTTLE_MAX_SECS);
                let candidate = now.saturating_add(clamped);
                if candidate > self.until {
                    self.until = candidate;
                    self.last = Some(now);
                    return Some(self.until);
                }
                return None;
            }
            if self.last.is_some_and(|last| now > last) {
                let step =
                    (60i64 << self.backoffs.saturating_sub(1).min(16)).min(THROTTLE_MAX_SECS);
                let candidate = now.saturating_add(step);
                if candidate > self.until {
                    self.until = candidate;
                    self.last = Some(now);
                    return Some(self.until);
                }
            }
            return None;
        }
        if self.last.is_some_and(|last| now - last > 15 * 60 + 5 * 60) {
            *self = Rule::default();
        }
        self.last = Some(now);
        self.counted.push(now);
        let in_window = self
            .counted
            .iter()
            .filter(|at| now - **at <= 5 * 60)
            .count();
        let secs = match retry_after {
            Some(secs) if secs > 0 => i64::try_from(secs)
                .unwrap_or(i64::MAX)
                .clamp(THROTTLE_RETRY_AFTER_MIN_SECS, THROTTLE_MAX_SECS),
            _ if self.backoffs > 0 || in_window >= 3 => {
                (60i64 << self.backoffs.min(10)).min(THROTTLE_MAX_SECS)
            }
            _ => return None,
        };
        self.until = now + secs;
        self.backoffs += 1;
        self.counted.clear();
        Some(self.until)
    }

    fn answered(&mut self) {
        *self = Rule::default();
    }

    fn backing_off(&self, now: i64) -> bool {
        self.until > now
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const SLOTS: [(&str, &str); 2] = [
    ("https://a.example.test/v1", "judge-a"),
    ("https://b.example.test/v1", "judge-b"),
];
const STEPS: &[i64] = &[
    0, 0, 1, 5, 15, 30, 59, 60, 61, 120, 150, 299, 300, 301, 600, 900, 1199, 1200, 1201, 3600,
];
const RETRY_AFTER: &[u64] = &[0, 1, 3, 30, 600, 7200, u64::MAX];

fn providers() -> Vec<(String, String)> {
    SLOTS
        .iter()
        .map(|(endpoint, model)| (endpoint.to_string(), model.to_string()))
        .collect()
}

#[test]
fn seeded_sweep_the_store_follows_the_bounded_breaker_and_throttle_contract() {
    let seed: u64 = 0x2731_9001;
    let cases = 300;
    let mut rng = Rng(seed);
    let (mut armed, mut short_circuited, mut fail_open_probed) = (0u32, 0u32, 0u32);
    for case in 0..cases {
        let store = JudgeCooldownStore::new();
        let mut rules = [Rule::default(), Rule::default()];
        let mut now: i64 = 1_800_000_000;
        let mut log: Vec<String> = Vec::new();
        for _ in 0..60 {
            now += STEPS[rng.below(STEPS.len() as u64) as usize];
            let slot = rng.below(2) as usize;
            let (endpoint, model) = SLOTS[slot];
            match rng.below(10) {
                0..=5 => {
                    let retry_after = (rng.below(10) < 3)
                        .then(|| RETRY_AFTER[rng.below(RETRY_AFTER.len() as u64) as usize]);
                    let got = store.record_rate_limited(endpoint, model, now, retry_after);
                    let want = rules[slot].rate_limited(now, retry_after);
                    log.push(format!(
                        "t+{} slot{slot} 429 ra={retry_after:?} -> {got:?}",
                        now - 1_800_000_000
                    ));
                    assert_eq!(got, want, "seed {seed:#x} case {case}: {log:#?}");
                    if let Some(until) = got {
                        armed += 1;
                        assert!(
                            (THROTTLE_RETRY_AFTER_MIN_SECS..=THROTTLE_MAX_SECS)
                                .contains(&(until - now)),
                            "seed {seed:#x} case {case}: unbounded: {log:#?}"
                        );
                    }
                }
                6 | 7 => {
                    store.record_success(endpoint, model);
                    rules[slot].answered();
                    log.push(format!("t+{} slot{slot} answered", now - 1_800_000_000));
                    assert_eq!(
                        store.active_throttle_until(endpoint, model, now),
                        None,
                        "seed {seed:#x} case {case}: {log:#?}"
                    );
                }
                _ => {
                    store.record_doom(endpoint, model, now);
                    store.record_doom(endpoint, model, now);
                    log.push(format!("t+{} slot{slot} doomed", now - 1_800_000_000));
                }
            }
            for (index, (endpoint, model)) in SLOTS.iter().enumerate() {
                assert_eq!(
                    store.active_throttle_until(endpoint, model, now).is_some(),
                    rules[index].backing_off(now),
                    "seed {seed:#x} case {case}: slot{index} backoff state: {log:#?}"
                );
            }
            let fc_plan =
                store.plan_chain_order_with_policy(&providers(), now, BreakerPolicy::FailClosed);
            let allow_plan = store.plan_chain_order_with_policy(
                &providers(),
                now,
                BreakerPolicy::FailOpenNoAllOpenBypass,
            );
            let states: Vec<SlotCircuitState> = SLOTS
                .iter()
                .map(|(ep, m)| store.circuit_state(ep, m, now))
                .collect();
            let runnable = states.iter().any(|s| {
                matches!(
                    s,
                    SlotCircuitState::Closed | SlotCircuitState::HalfOpenReady { .. }
                )
            });
            if runnable {
                let want: Vec<ChainSlot> = states
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        matches!(
                            s,
                            SlotCircuitState::Closed
                                | SlotCircuitState::HalfOpenReady { .. }
                                | SlotCircuitState::Open {
                                    throttled: true,
                                    ..
                                }
                        )
                    })
                    .map(|(index, _)| ChainSlot {
                        index,
                        ignore_cooling: false,
                    })
                    .collect();
                assert_eq!(fc_plan, want, "seed {seed:#x} case {case}: {log:#?}");
                assert_eq!(allow_plan, want, "seed {seed:#x} case {case}: {log:#?}");
            } else {
                short_circuited += 1;
                fail_open_probed += 1;
                assert!(
                    fc_plan.is_empty(),
                    "seed {seed:#x} case {case}: FailClosed must short-circuit: {log:#?}"
                );
                assert_eq!(
                    allow_plan,
                    vec![
                        ChainSlot {
                            index: 0,
                            ignore_cooling: true,
                        },
                        ChainSlot {
                            index: 1,
                            ignore_cooling: true,
                        },
                    ],
                    "seed {seed:#x} case {case}: FailOpen must probe instead of zero-probe bypass"
                );
            }
        }
    }
    assert!(
        armed > 300 && short_circuited > 50 && fail_open_probed > 50,
        "seed {seed:#x}: armed {armed}, short_circuited {short_circuited}, fail_open_probed {fail_open_probed}"
    );
}

#[test]
fn seeded_sweep_a_slot_that_stays_limited_costs_one_request_per_backoff() {
    let seed: u64 = 0x2731_9002;
    let mut rng = Rng(seed);
    for case in 0..100 {
        let store = JudgeCooldownStore::new();
        let (endpoint, model) = SLOTS[0];
        let mut now: i64 = 1_800_000_000;
        let end = now + 3600;
        let (mut requests, mut since_backoff, mut backoffs) = (0u32, 0u32, 0u32);
        while now < end {
            now += [1, 2, 5, 10, 30, 90][rng.below(6) as usize];
            if store.active_throttle_until(endpoint, model, now).is_some() {
                continue;
            }
            requests += 1;
            since_backoff += 1;
            if store
                .record_rate_limited(endpoint, model, now, None)
                .is_some()
            {
                assert!(
                    (backoffs == 0 && since_backoff <= THROTTLE_STREAK) || since_backoff == 1,
                    "seed {seed:#x} case {case}: {since_backoff} requests before backoff {backoffs}"
                );
                backoffs += 1;
                since_backoff = 0;
            }
        }
        assert!(
            backoffs > 3,
            "seed {seed:#x} case {case}: {backoffs} backoffs in an hour"
        );
        assert!(
            requests <= THROTTLE_STREAK + 12,
            "seed {seed:#x} case {case}: {requests} requests"
        );
    }
}
