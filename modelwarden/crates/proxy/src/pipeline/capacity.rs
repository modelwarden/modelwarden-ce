//! Admission and guard outcomes for the proxy's shared Judge slot.
//! Entry points either acquire it immediately or wait in FIFO order
//! within their own deadline.

use std::time::{Duration, Instant};

use mw_core::config::ModelWardenConfig;
use mw_core::types::{
    HOOK_DEADLINE_EXCEEDED, HeuristicVerdict, JudgeCapacity, JudgeQueuePriority,
    KILL_SWITCH_ACTIVE, LICENSE_CAPACITY_EXHAUSTED, LICENSE_CAPACITY_TIMEOUT,
    LicenseCapacityOutcome,
};

use crate::judge_concurrency::JudgeCapacityError;

/// A hook answers within this budget from its arrival; the
/// budget also names the deadline texts.
pub(crate) const HOOK_END_TO_END_BUDGET: Duration = Duration::from_secs(240);

/// The hook's hard judge guard ends this long before the budget.
pub(crate) const HOOK_HARD_GUARD_MARGIN: Duration = Duration::from_secs(2);

/// Deny text of the kill switch on every path: hook and MCP owner admission,
/// their re-check after the gate, the pipeline after a slot wait, and once
/// the pipeline's final decision is made.
pub(crate) const KILL_SWITCH_DENY_REASON: &str =
    "ModelWarden kill switch is active; tool calls are denied";

/// Recorded as the audit's `judge_verdict_source` when the kill switch,
/// turned on while the judge worked, replaced a non-Deny answer (the judge's
/// original verdict stays recorded on the evaluation).
pub(crate) const KILL_SWITCH_AFTER_JUDGE: &str = "kill_switch_after_judge";

/// Deny text of a hook that could not start its evaluation within the budget
/// because an earlier call of its session still held the session gate.
pub(crate) fn session_wait_reason(budget: Duration) -> String {
    format!(
        "[Judge deadline] Not evaluated within {} s: an earlier call of this session is still being checked.",
        budget.as_secs()
    )
}

/// A hook's end-to-end budget and how it is split. Production uses the
/// default; tests scale it down.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HookBudget {
    pub(crate) budget: Duration,
    /// The judge reserve R; `None` derives it from the admitted config.
    pub(crate) reserve: Option<Duration>,
    /// The hard judge guard ends this long before the budget.
    pub(crate) margin: Duration,
}

impl Default for HookBudget {
    fn default() -> Self {
        Self {
            budget: HOOK_END_TO_END_BUDGET,
            reserve: None,
            margin: HOOK_HARD_GUARD_MARGIN,
        }
    }
}

/// The bounded short-burst floor for in-process waits that are expected to be
/// microseconds long but can queue behind a sibling call's burst.
const BURST_WAIT_FLOOR: Duration = Duration::from_millis(250);

impl HookBudget {
    pub(crate) fn reserve_for(&self, config: &ModelWardenConfig) -> Duration {
        self.reserve
            .unwrap_or_else(|| CapacityPolicy::hook_reserve(config.judge.timeout_ms))
    }

    /// The wait window one bound gets: exactly `B - R` when that is at least
    /// the burst floor, else `min(250 ms, B)`.
    fn floored_window(&self, config: &ModelWardenConfig) -> Duration {
        let floor = BURST_WAIT_FLOOR.min(self.budget);
        self.budget
            .saturating_sub(self.reserve_for(config))
            .max(floor)
    }

    /// When a hook that arrived at `arrival` stops waiting for its session
    /// gate: its slot bound `arrival + B - R`, floored by a short burst so a
    /// high `judge.timeout_ms` (`B <= R`) never false-denies parallel calls at
    /// `t = 0`. A genuinely stalled earlier call still loses at the floor, far
    /// inside `B`, and is reported as `hook_admission:session_wait_timeout`.
    pub(crate) fn admission_deadline(
        &self,
        arrival: Instant,
        config: &ModelWardenConfig,
    ) -> tokio::time::Instant {
        tokio::time::Instant::from_std(arrival) + self.floored_window(config)
    }

    /// Bound for short in-process saved-decision lock captures: shares the
    /// exact same floored window as [`Self::admission_deadline`].
    pub(crate) fn saved_decisions_deadline(
        &self,
        arrival: Instant,
        config: &ModelWardenConfig,
    ) -> tokio::time::Instant {
        tokio::time::Instant::from_std(arrival) + self.floored_window(config)
    }

    pub(crate) fn policy(&self, arrival: Instant, config: &ModelWardenConfig) -> CapacityPolicy {
        CapacityPolicy::hook(arrival, self.budget, self.reserve_for(config), self.margin)
    }
}

/// How the entry point acquires the shared Judge slot. The default is
/// fail-fast. Hooks, the MCP owner, buffered responses, streams, and the
/// bridge use bounded waits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CapacityPolicy {
    /// Queue for the shared slot instead of failing fast.
    pub(crate) wait_for_capacity: bool,
    /// Absolute end of the slot wait (hooks: arrival + budget − reserve).
    pub(crate) slot_deadline: Option<tokio::time::Instant>,
    /// Longest slot wait counted from its start (non-hook paths).
    pub(crate) slot_wait_max: Duration,
    /// Hard bound of the judge call itself (hooks only).
    pub(crate) judge_hard_deadline: Option<tokio::time::Instant>,
    /// The end-to-end budget named in the deadline text.
    pub(crate) budget: Duration,
    /// Arrival of the request, for `admission_wait_ms`.
    pub(crate) arrival: Option<Instant>,
}

impl Default for CapacityPolicy {
    fn default() -> Self {
        Self::fail_fast()
    }
}

impl CapacityPolicy {
    /// `try_acquire` semantics: no queue, no wait.
    pub(crate) fn fail_fast() -> Self {
        Self {
            wait_for_capacity: false,
            slot_deadline: None,
            slot_wait_max: Duration::ZERO,
            judge_hard_deadline: None,
            budget: HOOK_END_TO_END_BUDGET,
            arrival: None,
        }
    }

    /// Wait in FIFO order for at most `judge.timeout_ms`, counted from
    /// the wait's start.
    pub(crate) fn non_hook(config: &ModelWardenConfig) -> Self {
        Self::waiting(Duration::from_millis(config.judge.timeout_ms))
    }

    /// Bound a non-hook wait from its start.
    pub(crate) fn waiting(slot_wait_max: Duration) -> Self {
        Self {
            wait_for_capacity: true,
            slot_wait_max,
            ..Self::fail_fast()
        }
    }

    /// A hook arriving at `arrival` with an end-to-end `budget`: the slot
    /// wait ends at `arrival + budget − reserve` (the judge call's own planned
    /// worst case) and the judge call at `arrival + budget − margin`.
    pub(crate) fn hook(
        arrival: Instant,
        budget: Duration,
        reserve: Duration,
        margin: Duration,
    ) -> Self {
        let start = tokio::time::Instant::from_std(arrival);
        Self {
            wait_for_capacity: true,
            slot_deadline: Some(start + budget.saturating_sub(reserve)),
            slot_wait_max: budget,
            judge_hard_deadline: Some(start + budget.saturating_sub(margin)),
            budget,
            arrival: Some(arrival),
        }
    }

    /// The judge reserve R: no new judge attempt after the evaluation's soft
    /// deadline plus one in-flight attempt of at most `judge.timeout_ms`.
    pub(crate) fn hook_reserve(judge_timeout_ms: u64) -> Duration {
        Duration::from_millis(
            mw_core::judge_driver::EVALUATION_SOFT_DEADLINE_MS.saturating_add(judge_timeout_ms),
        )
    }

    /// When a slot wait starting `now` gives up.
    pub(crate) fn slot_deadline_from(&self, now: tokio::time::Instant) -> tokio::time::Instant {
        let bounded = now + self.slot_wait_max;
        self.slot_deadline
            .map_or(bounded, |deadline| deadline.min(bounded))
    }
}

/// Why a selected judge call did not produce a verdict (other than a judge
/// failure, which stays "judge unavailable").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapacitySkip {
    Timeout { waited: Duration },
    Exhausted,
    KillSwitch,
    Deadline { budget: Duration },
}

impl CapacitySkip {
    pub(crate) fn from_limiter(error: JudgeCapacityError, waited: Duration) -> Self {
        match error {
            JudgeCapacityError::Exhausted => Self::Exhausted,
            JudgeCapacityError::Timeout => Self::Timeout { waited },
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Timeout { .. } => LICENSE_CAPACITY_TIMEOUT,
            Self::Exhausted => LICENSE_CAPACITY_EXHAUSTED,
            Self::KillSwitch => KILL_SWITCH_ACTIVE,
            Self::Deadline { .. } => HOOK_DEADLINE_EXCEEDED,
        }
    }

    /// The limiter's own outcome. Other guard outcomes have their own labels.
    pub(crate) fn outcome(self) -> Option<LicenseCapacityOutcome> {
        match self {
            Self::Timeout { .. } => Some(LicenseCapacityOutcome::Timeout),
            Self::Exhausted => Some(LicenseCapacityOutcome::Exhausted),
            Self::KillSwitch | Self::Deadline { .. } => None,
        }
    }

    /// The client-visible Deny reason.
    pub(crate) fn deny_reason(self, heuristic_verdict: &HeuristicVerdict) -> String {
        let flagged = match heuristic_verdict {
            HeuristicVerdict::Flag(reason) => reason.as_str(),
            _ => "flagged_call",
        };
        match self {
            Self::Timeout { waited } => format!(
                "[Judge capacity full] Not judged: the only judge slot stayed busy for {} s (flagged: {flagged}).",
                // Round instead of truncating when the wait ends slightly early.
                (waited.as_millis() + 500) / 1000
            ),
            Self::Exhausted => format!(
                "[Judge capacity full] Not judged: the only judge slot was busy (flagged: {flagged})."
            ),
            Self::KillSwitch => KILL_SWITCH_DENY_REASON.to_string(),
            Self::Deadline { budget } => format!(
                "[Judge deadline] Not judged within this tool call's {} s budget (flagged: {flagged}).",
                budget.as_secs()
            ),
        }
    }
}

/// What the limiter did, for the evaluation carrier and its audit row.
pub(crate) struct CapacityRecord {
    pub(crate) max: Option<u32>,
    pub(crate) skip: Option<CapacitySkip>,
    /// Queue time and whether the grant came from the queue (waiting paths).
    pub(crate) queued: Option<(Duration, bool)>,
    pub(crate) admission_wait: Option<Duration>,
}

impl CapacityRecord {
    /// Nothing recorded yet for an evaluation that started at `start`.
    pub(crate) fn new(policy: CapacityPolicy, start: Instant) -> Self {
        Self {
            max: None,
            skip: None,
            queued: None,
            admission_wait: policy
                .arrival
                .map(|arrival| start.saturating_duration_since(arrival)),
        }
    }

    /// `None` when the limiter did not intervene and no arrival was recorded,
    /// so ordinary rows stay unchanged.
    pub(crate) fn carrier(&self) -> Option<JudgeCapacity> {
        let skipped_by_limiter = self.skip.and_then(CapacitySkip::outcome);
        if skipped_by_limiter.is_none() && self.queued.is_none() && self.admission_wait.is_none() {
            return None;
        }
        let outcome = skipped_by_limiter.or_else(|| {
            self.queued
                .filter(|(_, from_queue)| *from_queue)
                .map(|_| LicenseCapacityOutcome::GrantedAfterWait)
        });
        let license_queue_wait_ms = match self.skip {
            Some(CapacitySkip::Timeout { waited }) => Some(millis(waited)),
            _ => self.queued.map(|(waited, _)| millis(waited)),
        };
        Some(JudgeCapacity {
            outcome,
            license_queue_wait_ms,
            admission_wait_ms: self.admission_wait.map(millis),
            max: self.max,
            priority: JudgeQueuePriority::Live,
        })
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_deny_text_matches_the_hook_gateway() {
        // hook_gateway::KILL_SWITCH_REASON and the MCP owner use this text.
        assert_eq!(
            KILL_SWITCH_DENY_REASON,
            "ModelWarden kill switch is active; tool calls are denied"
        );
    }

    #[test]
    fn deny_texts_name_the_capacity_reason_never_judge_unavailable() {
        let flagged = HeuristicVerdict::Flag("network_exfil".into());
        for (wait_ms, rounded_secs) in [(30_400, 30), (20_100, 20), (74_957, 75)] {
            let full = CapacitySkip::Timeout {
                waited: Duration::from_millis(wait_ms),
            }
            .deny_reason(&flagged);
            assert_eq!(
                full,
                format!(
                    "[Judge capacity full] Not judged: the only judge slot stayed busy for {rounded_secs} s (flagged: network_exfil)."
                )
            );
        }
        // Fail-fast refusals never claim a wait.
        assert_eq!(
            CapacitySkip::Exhausted.deny_reason(&flagged),
            "[Judge capacity full] Not judged: the only judge slot was busy (flagged: network_exfil)."
        );
        assert_eq!(
            CapacitySkip::Deadline {
                budget: HOOK_END_TO_END_BUDGET
            }
            .deny_reason(&flagged),
            "[Judge deadline] Not judged within this tool call's 240 s budget (flagged: network_exfil)."
        );
        for skip in [
            CapacitySkip::Timeout {
                waited: Duration::ZERO,
            },
            CapacitySkip::Exhausted,
            CapacitySkip::KillSwitch,
            CapacitySkip::Deadline {
                budget: Duration::from_secs(1),
            },
        ] {
            assert!(!skip.deny_reason(&flagged).contains("Judge unavailable"));
            assert!(mw_core::types::CAPACITY_GUARD_SKIP_REASONS.contains(&skip.label()));
        }
    }

    #[test]
    fn hook_policy_derives_its_deadlines_from_arrival() {
        let arrival = Instant::now();
        let policy = CapacityPolicy::hook(
            arrival,
            HOOK_END_TO_END_BUDGET,
            CapacityPolicy::hook_reserve(30_000),
            HOOK_HARD_GUARD_MARGIN,
        );
        let start = tokio::time::Instant::from_std(arrival);
        assert_eq!(policy.slot_deadline, Some(start + Duration::from_secs(165)));
        assert_eq!(
            policy.judge_hard_deadline,
            Some(start + Duration::from_secs(238))
        );
        assert!(policy.wait_for_capacity);
        // The arrival deadline wins over a later per-wait bound.
        assert_eq!(
            policy.slot_deadline_from(start),
            start + Duration::from_secs(165)
        );
        let waiting = CapacityPolicy::waiting(Duration::from_secs(30));
        assert_eq!(
            waiting.slot_deadline_from(start),
            start + Duration::from_secs(30)
        );
        assert!(!CapacityPolicy::default().wait_for_capacity);
    }

    #[test]
    fn capacity_carrier_keeps_the_live_queue_audit_shape() {
        let arrival = Instant::now();
        assert!(
            CapacityRecord::new(CapacityPolicy::fail_fast(), arrival)
                .carrier()
                .is_none()
        );

        let policy = CapacityPolicy::hook(
            arrival,
            HOOK_END_TO_END_BUDGET,
            Duration::from_secs(30),
            HOOK_HARD_GUARD_MARGIN,
        );
        let mut capacity = CapacityRecord::new(policy, arrival + Duration::from_millis(12));
        capacity.max = Some(1);
        capacity.queued = Some((Duration::from_millis(50), true));
        let granted = serde_json::to_value(capacity.carrier().unwrap()).unwrap();
        assert_eq!(
            granted,
            serde_json::json!({
                "outcome": "granted_after_wait",
                "license_queue_wait_ms": 50,
                "admission_wait_ms": 12,
                "max": 1,
                "priority": "live"
            })
        );

        capacity.queued = None;
        capacity.skip = Some(CapacitySkip::from_limiter(
            JudgeCapacityError::Timeout,
            Duration::from_millis(75),
        ));
        let timed_out = capacity.carrier().unwrap();
        assert_eq!(timed_out.outcome, Some(LicenseCapacityOutcome::Timeout));
        assert_eq!(timed_out.license_queue_wait_ms, Some(75));
        assert_eq!(timed_out.priority, JudgeQueuePriority::Live);
    }

    /// Seeded property test for the session-gate and saved-decisions admission
    /// window: sweeps edge values (zero, sub-floor, `B < R`, `B == R`, just
    /// above floor, multi-minute) and pseudo-random `(B, R)` pairs against the
    /// invariants the burst floor must hold for every input.
    #[test]
    fn seeded_property_admission_window_is_floored_bounded_and_monotone() {
        const FLOOR_MS: u64 = 250;
        const SEED: u64 = 0x434F_4E43_3030_325F; // "CONC002_"
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2_000);

        let config = ModelWardenConfig::default_valid();

        // SplitMix64: deterministic, and the seed is printed on failure.
        let mut state = SEED;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        const EDGES_MS: [u64; 14] = [
            0, 1, 249, 250, 251, 300, 1_000, 4_000, 235_000, 240_000, 355_000, 355_001, 790_000,
            3_590_000,
        ];

        let budget_of = |budget: Duration, reserve: Duration| HookBudget {
            budget,
            reserve: Some(reserve),
            margin: Duration::from_millis(2),
        };
        let window = |budget: Duration, reserve: Duration| -> Duration {
            let hb = budget_of(budget, reserve);
            let arrival = Instant::now();
            hb.admission_deadline(arrival, &config)
                .saturating_duration_since(tokio::time::Instant::from_std(arrival))
        };

        for case in 0..cases {
            let budget_ms = if case < EDGES_MS.len() * EDGES_MS.len() {
                EDGES_MS[case % EDGES_MS.len()]
            } else {
                next_u64() % 4_000_000
            };
            let reserve_ms = if case < EDGES_MS.len() * EDGES_MS.len() {
                EDGES_MS[case / EDGES_MS.len()]
            } else {
                next_u64() % 4_000_000
            };
            let budget = Duration::from_millis(budget_ms);
            let reserve = Duration::from_millis(reserve_ms);
            let case_label =
                format!("seed={SEED:#x} case={case} budget={budget_ms}ms reserve={reserve_ms}ms");

            let got = window(budget, reserve);
            let floor = Duration::from_millis(FLOOR_MS).min(budget);
            let nominal = budget.saturating_sub(reserve);
            let want = nominal.max(floor);

            assert_eq!(got, want, "{case_label}");
            assert!(got <= budget, "{case_label}: window exceeds B");
            if budget > Duration::ZERO {
                assert!(got > Duration::ZERO, "{case_label}: zero window for B > 0");
            }
            if nominal >= floor {
                assert_eq!(got, nominal, "{case_label}: B - R must stay exact");
            }

            let hb = budget_of(budget, reserve);
            let arrival = Instant::now();
            assert_eq!(
                hb.saved_decisions_deadline(arrival, &config)
                    .saturating_duration_since(tokio::time::Instant::from_std(arrival)),
                hb.admission_deadline(arrival, &config)
                    .saturating_duration_since(tokio::time::Instant::from_std(arrival)),
                "{case_label}: the two waits must not drift"
            );

            let more = window(budget + Duration::from_millis(1), reserve);
            assert!(
                more >= got,
                "{case_label}: a larger budget shrank the window"
            );

            let policy = hb.policy(arrival, &config);
            assert_eq!(
                policy.slot_deadline,
                Some(tokio::time::Instant::from_std(arrival) + nominal),
                "{case_label}: slot_deadline must stay B - R"
            );
            let now = tokio::time::Instant::now();
            assert!(
                policy.slot_deadline_from(now) <= now + nominal,
                "{case_label}: a slot wait must never exceed B - R"
            );
        }
    }
}
