//! Licence-capacity policy of the judge seam (plan §6.4): whether a judge
//! call waits for a licence slot or fails fast, and what a call that got no
//! slot (or ran out of time) is answered with.

use std::time::{Duration, Instant};

use mw_core::config::ModelWardenConfig;
use mw_core::types::{
    HOOK_DEADLINE_EXCEEDED, HeuristicVerdict, JudgeCapacity, JudgeQueuePriority,
    KILL_SWITCH_ACTIVE, LICENSE_CAPACITY_EXHAUSTED, LICENSE_CAPACITY_LOCKED,
    LICENSE_CAPACITY_TIMEOUT, LicenseCapacityOutcome,
};

use crate::judge_concurrency::{JudgeCapacityError, JudgePriority};

/// A hook answers within this budget from its arrival (owner Q1) when its
/// plugin declares no deadline, and no call gets less time than this unless its
/// own plugin's deadline is shorter (0.2.0 plan `hook-deadline-follows-
/// timeout-020`: the floor of T).
pub(crate) const HOOK_END_TO_END_BUDGET: Duration =
    Duration::from_millis(crate::hook_deadline::HOOK_BUDGET_FLOOR_MS);

/// The hook's hard judge guard ends this long before the budget (§16).
pub(crate) const HOOK_HARD_GUARD_MARGIN: Duration = Duration::from_secs(2);

/// Deny text of the kill switch on every path: hook and MCP owner admission,
/// their re-check after the gate, and the pipeline after a licence wait and
/// once its decision is made (Reviewer R7).
pub(crate) const KILL_SWITCH_DENY_REASON: &str =
    "ModelWarden kill switch is active; tool calls are denied";

/// Reviewer R7 (sweep finding A7): recorded as the audit's
/// `judge_verdict_source` when the kill switch, turned on while the judge
/// worked, replaced the judge's answer (kept in `original_judge_action`).
pub(crate) const KILL_SWITCH_AFTER_JUDGE: &str = "kill_switch_after_judge";

/// Deny text when the licence allows no judge calls (D-Q3).
pub(crate) const CAPACITY_LOCKED_REASON: &str =
    "[Judge capacity locked] Not judged: this licence currently allows no judge calls.";

/// Whole seconds, rounded: a wait that ended a few ms early reads in full.
fn rounded_secs(duration: Duration) -> u128 {
    (duration.as_millis() + 500) / 1000
}

/// A hook's budget floor and how a budget is split (owner Q1, plan S-3); each
/// call's own budget comes from [`HookBudget::call`]. Production uses the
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

impl HookBudget {
    fn reserve_for_timeout(&self, timeout_ms: u64) -> Duration {
        self.reserve
            .unwrap_or_else(|| CapacityPolicy::hook_reserve(timeout_ms))
    }

    /// T for a judge Timeout: one reserve to wait for the session's earlier
    /// call and one to be judged, never below the floor. The wire's
    /// `hook_budget_ms` (verdicts and `/health`).
    pub(crate) fn time_for_timeout(&self, timeout_ms: u64) -> Duration {
        Duration::from_millis(crate::hook_deadline::hook_time_ms(
            millis(self.budget),
            millis(self.reserve_for_timeout(timeout_ms)),
        ))
    }

    /// One call's budget B under `config`: the floor when its plugin declares
    /// no deadline; otherwise T, cut to the declared deadline (clamped for
    /// `client`) less the Ask time `ask` kept inside it. Never more than T.
    pub(crate) fn call(
        &self,
        config: &ModelWardenConfig,
        client: &str,
        declared: Option<Duration>,
        ask: Duration,
    ) -> CallBudget {
        use crate::hook_deadline::{call_budget_ms, client_deadline, max_wait_ms};
        let timeout_ms = config.judge.timeout_ms;
        let time = self.time_for_timeout(timeout_ms);
        let declared_ms = declared.map(millis);
        let budget = Duration::from_millis(call_budget_ms(
            millis(time),
            millis(self.budget),
            declared_ms,
            client,
            millis(ask),
        ));
        CallBudget {
            budget,
            time,
            reserve: self.reserve_for_timeout(timeout_ms),
            margin: self.margin,
            declared: declared_ms
                .map(|declared| Duration::from_millis(declared.min(max_wait_ms(client)))),
            client: client_deadline(client).map_or(client.to_string(), |entry| entry.name.into()),
            timeout: Duration::from_millis(timeout_ms),
        }
    }
}

/// One hook call's budget (B) and what it was cut by, for its waits, its
/// judge guard and its refusal texts.
#[derive(Debug, Clone)]
pub(crate) struct CallBudget {
    /// B: the call's end-to-end budget from its arrival.
    pub(crate) budget: Duration,
    /// T: what the configuration gives a call.
    pub(crate) time: Duration,
    /// The judge reserve R.
    reserve: Duration,
    margin: Duration,
    /// The plugin's declared deadline, clamped for its client.
    declared: Option<Duration>,
    /// The client's name for the refusal text.
    client: String,
    /// The configured judge Timeout.
    timeout: Duration,
}

/// The bounded short-burst floor for in-process waits that are expected to be
/// microseconds long but can queue behind a sibling call's burst.
const BURST_WAIT_FLOOR: Duration = Duration::from_millis(250);

impl CallBudget {
    /// The wait window one bound gets: exactly `B - R` when that is at least
    /// the burst floor, else `min(250 ms, B)`.
    ///
    /// `B - R` is the honest bound whenever it is big enough to contain a
    /// short burst. Below the floor it is microseconds, and two sibling calls
    /// of one agent racing for the same in-process lock (the session gate, a
    /// saved-decision capture) then refuse each other at `t = 0` although the
    /// holder finishes in a few ms. The floor lifts only that sliver: it never
    /// exceeds `B`, so a call is still answered within its budget, and it is
    /// `min(250 ms, B)`, so a small budget is never extended past itself.
    ///
    /// Taking the `max` (rather than replacing `B - R` only when it is zero)
    /// keeps the window monotone in `B` for a fixed `R`. Applying the floor
    /// only when `B <= R` would leave windows of `1..250 ms` unfixed and make
    /// the bound *shrink* as the budget grew past `R`.
    fn floored_window(&self) -> Duration {
        let floor = BURST_WAIT_FLOOR.min(self.budget);
        self.budget.saturating_sub(self.reserve).max(floor)
    }

    /// When a hook that arrived at `arrival` stops waiting for its session
    /// gate (S-6): its slot bound `arrival + B - R`, floored by a short burst.
    ///
    /// Without the floor a high `judge.timeout_ms` with a client deadline that
    /// leaves `B <= R` makes `B - R` zero, so every parallel heuristic-only
    /// call behind a 2 ms sibling is refused at `t = 0` (CONC-002: six
    /// parallel `read_file`s, four denied "waited 0 s"). A genuinely stalled
    /// earlier call still loses at the floor, far inside `B`, and is reported
    /// as `hook_admission:session_wait_timeout` with
    /// [`HOOK_DEADLINE_EXCEEDED`].
    pub(crate) fn admission_deadline(&self, arrival: Instant) -> tokio::time::Instant {
        tokio::time::Instant::from_std(arrival) + self.floored_window()
    }

    /// Bound for short in-process saved-decision lock captures: the same
    /// window as [`Self::admission_deadline`], so the two cannot drift.
    pub(crate) fn saved_decisions_deadline(&self, arrival: Instant) -> tokio::time::Instant {
        tokio::time::Instant::from_std(arrival) + self.floored_window()
    }

    pub(crate) fn policy(&self, arrival: Instant) -> CapacityPolicy {
        CapacityPolicy::hook(arrival, self.budget, self.reserve, self.margin)
    }

    /// Deny text of a call that could not start its evaluation within B
    /// because an earlier call of its session still held the session gate
    /// (S-6), with the real reason when B is below T (plan Design 6).
    pub(crate) fn session_wait_reason(&self, waited: Duration) -> String {
        let waited = rounded_secs(waited);
        let timeout = rounded_secs(self.timeout);
        if self.budget >= self.time {
            return format!(
                "[Judge deadline] Not evaluated: waited {waited} s for an earlier call of this session, which is still being checked (this call's budget is {} s).",
                rounded_secs(self.budget)
            );
        }
        match self.declared {
            None => format!(
                "[Judge deadline] Not evaluated: waited {waited} s for an earlier call of this session. This ModelWarden plugin sends no deadline, so the call has {} s, too short to wait and then judge with Timeout {timeout} s; update the plugin.",
                rounded_secs(self.budget)
            ),
            Some(declared) => format!(
                "[Judge deadline] Not evaluated: waited {waited} s for an earlier call of this session; Timeout {timeout} s no longer fits before {}'s {} s limit.",
                self.client,
                rounded_secs(declared)
            ),
        }
    }

    /// Deny text of a call whose wait for the saved decisions outlasted B.
    pub(crate) fn saved_decisions_reason(&self) -> String {
        format!(
            "[Judge deadline] Not evaluated within {} s: saved-decision settings are being changed; try again.",
            rounded_secs(self.budget)
        )
    }
}

/// How one pipeline's judge calls use the licence limiter. The default fails
/// fast; hooks and the MCP owner (S4), buffered bodies, force-judge and
/// replay (S6), streams and the bridge (S9a) wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CapacityPolicy {
    /// Queue for a licence slot instead of failing fast.
    pub(crate) wait_for_capacity: bool,
    pub(crate) priority: JudgePriority,
    /// Absolute end of the slot wait (hooks: arrival + budget − reserve).
    pub(crate) slot_deadline: Option<tokio::time::Instant>,
    /// Longest slot wait counted from its start (non-hook paths).
    pub(crate) slot_wait_max: Duration,
    /// Hard bound of the judge call itself (hooks: absolute arrival-anchored).
    pub(crate) judge_hard_deadline: Option<tokio::time::Instant>,
    /// Per-evaluation relative hard bound for non-hook paths (buffered HTTP,
    /// streaming SSE, MCP) so no judge evaluation can hang unboundedly.
    pub(crate) judge_hard_timeout: Option<Duration>,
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
            priority: JudgePriority::Live,
            slot_deadline: None,
            slot_wait_max: Duration::ZERO,
            judge_hard_deadline: None,
            judge_hard_timeout: None,
            budget: HOOK_END_TO_END_BUDGET,
            arrival: None,
        }
    }

    /// A non-hook waiting path under `config`: FIFO in `priority`'s class
    /// for at most `judge.timeout_ms`, counted from the wait's start, with a
    /// bounded per-evaluation wall-clock ceiling (`hook_reserve(timeout_ms)`).
    pub(crate) fn non_hook(priority: JudgePriority, config: &ModelWardenConfig) -> Self {
        let reserve = Self::hook_reserve(config.judge.timeout_ms);
        Self {
            judge_hard_timeout: Some(reserve),
            budget: reserve,
            ..Self::waiting(priority, Duration::from_millis(config.judge.timeout_ms))
        }
    }

    /// Streaming (native & bridged SSE) waiting path under `config`: bounds
    /// each judge evaluation to `min(hook_reserve(timeout_ms), stream_idle_timeout_secs)`
    /// so a hanging judge can never freeze an active SSE stream indefinitely.
    pub(crate) fn streaming(priority: JudgePriority, config: &ModelWardenConfig) -> Self {
        let stream_idle =
            Duration::from_secs(config.upstream_timeouts.stream_idle_timeout_secs.max(1));
        let bound = Self::hook_reserve(config.judge.timeout_ms).min(stream_idle);
        Self {
            judge_hard_timeout: Some(bound),
            budget: bound,
            ..Self::waiting(priority, Duration::from_millis(config.judge.timeout_ms))
        }
    }

    /// Non-hook waiting paths: FIFO in `priority`'s class for at most
    /// `slot_wait_max` (`judge.timeout_ms`), counted from the wait's start.
    pub(crate) fn waiting(priority: JudgePriority, slot_wait_max: Duration) -> Self {
        Self {
            wait_for_capacity: true,
            priority,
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
            priority: JudgePriority::Live,
            slot_deadline: Some(start + budget.saturating_sub(reserve)),
            slot_wait_max: budget,
            judge_hard_deadline: Some(start + budget.saturating_sub(margin)),
            judge_hard_timeout: None,
            budget,
            arrival: Some(arrival),
        }
    }

    /// Bounded wall-clock deadline for one judge evaluation starting at `now`,
    /// paired with whether it is a hook's own end-to-end budget
    /// (`HOOK_DEADLINE_EXCEEDED`).
    ///
    /// - Hooks return `(hook_deadline, true)`.
    /// - Non-hook paths return `(now + judge_hard_timeout, false)`.
    /// - Even `fail_fast()` paths receive a bounded `(now + hook_reserve(judge_timeout_ms), false)`
    ///   backstop so no judge evaluation can hang unboundedly.
    pub(crate) fn effective_judge_hard_deadline(
        &self,
        now: tokio::time::Instant,
        judge_timeout_ms: u64,
    ) -> (tokio::time::Instant, bool) {
        if let Some(deadline) = self.judge_hard_deadline {
            (deadline, true)
        } else {
            let timeout = self
                .judge_hard_timeout
                .unwrap_or_else(|| Self::hook_reserve(judge_timeout_ms));
            (now + timeout, false)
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

    pub(crate) fn queue_priority(&self) -> JudgeQueuePriority {
        match self.priority {
            JudgePriority::Live => JudgeQueuePriority::Live,
            JudgePriority::Background => JudgeQueuePriority::Background,
        }
    }
}

/// Why a selected judge call did not produce a verdict (other than a judge
/// failure, which stays "judge unavailable").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapacitySkip {
    Timeout { max: u32, waited: Duration },
    Exhausted { max: u32 },
    Locked,
    KillSwitch,
    Deadline { budget: Duration },
}

impl CapacitySkip {
    pub(crate) fn from_limiter(error: JudgeCapacityError, max: u32, waited: Duration) -> Self {
        match error {
            JudgeCapacityError::Exhausted => Self::Exhausted { max },
            JudgeCapacityError::Timeout => Self::Timeout { max, waited },
            JudgeCapacityError::Locked => Self::Locked,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Timeout { .. } => LICENSE_CAPACITY_TIMEOUT,
            Self::Exhausted { .. } => LICENSE_CAPACITY_EXHAUSTED,
            Self::Locked => LICENSE_CAPACITY_LOCKED,
            Self::KillSwitch => KILL_SWITCH_ACTIVE,
            Self::Deadline { .. } => HOOK_DEADLINE_EXCEEDED,
        }
    }

    /// The licence limiter's own answer (not the kill switch or deadline).
    pub(crate) fn outcome(self) -> Option<LicenseCapacityOutcome> {
        match self {
            Self::Timeout { .. } => Some(LicenseCapacityOutcome::Timeout),
            Self::Exhausted { .. } => Some(LicenseCapacityOutcome::Exhausted),
            Self::Locked => Some(LicenseCapacityOutcome::Locked),
            Self::KillSwitch | Self::Deadline { .. } => None,
        }
    }

    /// The client-visible Deny reason (owner Q2, D-Q3 texts).
    ///
    /// Heuristic `Flag` reason details stay in internal logs and are never
    /// echoed to untrusted clients.
    pub(crate) fn deny_reason(self, heuristic_verdict: &HeuristicVerdict) -> String {
        if let HeuristicVerdict::Flag(reason) = heuristic_verdict {
            tracing::debug!(
                skip = self.label(),
                flag_reason = %reason,
                "capacity skip denied flagged call"
            );
        }
        let flagged = "flagged_call";
        // A one-slot licence (Free) names its only slot (C1, 2026-10-12).
        let slots = |max: u32| {
            if max == 1 {
                "this licence's only judge slot".to_string()
            } else {
                format!("all {max} judge slots of this licence")
            }
        };
        match self {
            Self::Timeout { max, waited } => format!(
                "[Judge capacity full] Not judged: {} stayed busy for {} s (flagged: {flagged}).",
                slots(max),
                // Rounded: a window that ends a few ms early reads in full.
                (waited.as_millis() + 500) / 1000
            ),
            // Fail-fast: no wait happened, so no duration (C1, 2026-10-11).
            Self::Exhausted { max } => format!(
                "[Judge capacity full] Not judged: {} {} busy (flagged: {flagged}).",
                slots(max),
                if max == 1 { "was" } else { "were" }
            ),
            Self::Locked => CAPACITY_LOCKED_REASON.to_string(),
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
    pub(crate) policy: CapacityPolicy,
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
            policy,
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
            Some(CapacitySkip::Timeout { waited, .. }) => Some(millis(waited)),
            _ => self.queued.map(|(waited, _)| millis(waited)),
        };
        Some(JudgeCapacity {
            outcome,
            license_queue_wait_ms,
            admission_wait_ms: self.admission_wait.map(millis),
            max: self.max,
            priority: self.policy.queue_priority(),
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
        let full = CapacitySkip::Timeout {
            max: 3,
            waited: Duration::from_millis(30_400),
        }
        .deny_reason(&flagged);
        assert_eq!(
            full,
            "[Judge capacity full] Not judged: all 3 judge slots of this licence stayed busy for 30 s (flagged: flagged_call)."
        );
        assert!(!full.contains("network_exfil"));
        // Fail-fast refusals never claim a wait (C1, 2026-10-11).
        assert_eq!(
            CapacitySkip::Exhausted { max: 3 }.deny_reason(&flagged),
            "[Judge capacity full] Not judged: all 3 judge slots of this licence were busy (flagged: flagged_call)."
        );
        // A one-slot licence (Free) names its only slot, not "all 1 judge
        // slots" (C1 review of the S7 live proof, 2026-10-12).
        assert_eq!(
            CapacitySkip::Timeout {
                max: 1,
                waited: Duration::from_millis(20_100),
            }
            .deny_reason(&flagged),
            "[Judge capacity full] Not judged: this licence's only judge slot stayed busy for 20 s (flagged: flagged_call)."
        );
        // The wait is rounded, not truncated: a 75 s window that ended a few
        // milliseconds early reads 75 s, not 74 s (§8 proof finding 1).
        assert_eq!(
            CapacitySkip::Timeout {
                max: 3,
                waited: Duration::from_millis(74_957),
            }
            .deny_reason(&flagged),
            "[Judge capacity full] Not judged: all 3 judge slots of this licence stayed busy for 75 s (flagged: flagged_call)."
        );
        assert_eq!(
            CapacitySkip::Exhausted { max: 1 }.deny_reason(&flagged),
            "[Judge capacity full] Not judged: this licence's only judge slot was busy (flagged: flagged_call)."
        );
        assert_eq!(
            CapacitySkip::Locked.deny_reason(&flagged),
            CAPACITY_LOCKED_REASON
        );
        assert_eq!(
            CapacitySkip::Deadline {
                budget: HOOK_END_TO_END_BUDGET
            }
            .deny_reason(&flagged),
            "[Judge deadline] Not judged within this tool call's 240 s budget (flagged: flagged_call)."
        );
        for skip in [
            CapacitySkip::Timeout {
                max: 1,
                waited: Duration::ZERO,
            },
            CapacitySkip::Exhausted { max: 1 },
            CapacitySkip::Locked,
            CapacitySkip::KillSwitch,
            CapacitySkip::Deadline {
                budget: Duration::from_secs(1),
            },
        ] {
            let msg = skip.deny_reason(&flagged);
            assert!(!msg.contains("Judge unavailable"));
            assert!(!msg.contains("network_exfil"));
            assert!(mw_core::types::CAPACITY_GUARD_SKIP_REASONS.contains(&skip.label()));
        }
    }

    #[test]
    fn the_proxys_t_is_the_wire_formula() {
        // `hook_budget_ms` and the Judge page read the dashboard's formula;
        // the proxy's default budget must give the same T.
        for timeout_ms in [0, 30_000, 75_000, 76_000, 190_000, 350_000, 10_000_000] {
            assert_eq!(
                millis(HookBudget::default().time_for_timeout(timeout_ms)),
                crate::hook_deadline::hook_budget_ms(timeout_ms),
                "{timeout_ms}"
            );
        }
    }

    #[test]
    fn a_declared_deadline_is_never_outrun() {
        // Wire contract v1 (#21034): with a declared wait D (clamped to D'),
        // the evaluation, the Ask hold kept inside D' and the margin end
        // within D'. When D' cannot even hold the Ask, B is 0 and the hold is
        // cut to what is left (v1.1). Without D, the 240 s floor.
        use crate::hook_deadline::{
            CLIENT_DEADLINE_MARGIN_MS, CLIENT_DEADLINES, ask_time_ms, max_wait_ms,
        };
        let floor = HookBudget::default();
        let mut config = ModelWardenConfig::default_valid();
        for entry in CLIENT_DEADLINES {
            for timeout_ms in [
                1_000, 30_000, 195_000, 350_000, 1_325_000, 1_747_500, 10_000_000,
            ] {
                config.judge.timeout_ms = timeout_ms;
                let time = floor.time_for_timeout(timeout_ms);
                for hold_secs in [0, 10, 240, entry.ask_hold_secs] {
                    let ask_ms = ask_time_ms(hold_secs);
                    let ask = Duration::from_millis(ask_ms);
                    let legacy = floor.call(&config, entry.client, None, ask);
                    assert_eq!(legacy.budget, HOOK_END_TO_END_BUDGET, "{}", entry.client);
                    for declared_ms in [
                        1,
                        5_000,
                        245_000,
                        550_000,
                        600_000,
                        870_000,
                        1_090_000,
                        3_590_000,
                        u64::MAX,
                    ] {
                        let call = floor.call(
                            &config,
                            entry.client,
                            Some(Duration::from_millis(declared_ms)),
                            ask,
                        );
                        let clamped = declared_ms.min(max_wait_ms(entry.client));
                        let case = format!(
                            "{} Timeout {timeout_ms} hold {hold_secs} declared {declared_ms}",
                            entry.client
                        );
                        assert!(call.budget <= time, "{case}");
                        if clamped >= ask_ms + CLIENT_DEADLINE_MARGIN_MS {
                            assert!(
                                millis(call.budget) + ask_ms + CLIENT_DEADLINE_MARGIN_MS <= clamped,
                                "{case}: B {:?}",
                                call.budget
                            );
                        } else {
                            assert_eq!(call.budget, Duration::ZERO, "{case}");
                        }
                        // A long enough wait gets the whole T.
                        if clamped >= millis(time) + ask_ms + CLIENT_DEADLINE_MARGIN_MS {
                            assert_eq!(call.budget, time, "{case}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_session_wait_refusal_names_what_cut_the_budget() {
        let floor = HookBudget::default();
        let mut config = ModelWardenConfig::default_valid();
        let waited = Duration::from_millis(31_400);
        // The whole T: the earlier call is simply still being checked.
        config.judge.timeout_ms = 30_000;
        assert_eq!(
            floor
                .call(&config, "claude-code", None, Duration::ZERO)
                .session_wait_reason(waited),
            "[Judge deadline] Not evaluated: waited 31 s for an earlier call of this session, which is still being checked (this call's budget is 240 s)."
        );
        // An old plugin under a long Timeout: the floor, and why.
        config.judge.timeout_ms = 350_000;
        assert_eq!(
            floor
                .call(&config, "claude-code", None, Duration::ZERO)
                .session_wait_reason(waited),
            "[Judge deadline] Not evaluated: waited 31 s for an earlier call of this session. This ModelWarden plugin sends no deadline, so the call has 240 s, too short to wait and then judge with Timeout 350 s; update the plugin."
        );
        // A plugin whose agent cannot wait for T: its limit, by name.
        assert_eq!(
            floor
                .call(
                    &config,
                    "codex",
                    Some(Duration::from_secs(870)),
                    Duration::from_secs(245)
                )
                .session_wait_reason(waited),
            "[Judge deadline] Not evaluated: waited 31 s for an earlier call of this session; Timeout 350 s no longer fits before Codex's 870 s limit."
        );
        // A plugin that waits long enough gets T, and the plain text.
        let full = floor.call(
            &config,
            "codex",
            Some(Duration::from_secs(1_640)),
            Duration::from_secs(845),
        );
        assert_eq!(full.budget, Duration::from_secs(790));
        assert!(
            full.session_wait_reason(waited)
                .contains("still being checked")
        );
        // T = Q + R: the session wait ends one reserve before B.
        let arrival = Instant::now();
        assert_eq!(
            full.admission_deadline(arrival),
            tokio::time::Instant::from_std(arrival) + Duration::from_secs(395)
        );
        assert_eq!(
            full.policy(arrival).judge_hard_deadline,
            Some(tokio::time::Instant::from_std(arrival) + Duration::from_secs(788))
        );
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
        assert_eq!(policy.priority, JudgePriority::Live);
        // The arrival deadline wins over a later per-wait bound.
        assert_eq!(
            policy.slot_deadline_from(start),
            start + Duration::from_secs(165)
        );
        let waiting = CapacityPolicy::waiting(JudgePriority::Background, Duration::from_secs(30));
        assert_eq!(
            waiting.slot_deadline_from(start),
            start + Duration::from_secs(30)
        );
        assert!(!CapacityPolicy::default().wait_for_capacity);
    }

    /// CONC-002 (2026-12-05, live Mistral Vibe stress): the session-gate wait and
    /// the saved-decisions wait share one window, `B - R` floored by a short burst.
    ///
    /// Before this, `admission_deadline` was raw `B - R`, so a high
    /// `judge.timeout_ms` with a client deadline leaving `B <= R` gave a `0 ms`
    /// window: six parallel heuristic-`Allow` `read_file`s, 2 ms each, produced
    /// four "waited 0 s" denials. This sweeps the whole `(B, R)` space — zero,
    /// sub-floor, `B < R`, `B == R`, just above, and multi-minute production
    /// values — against the invariants the fix must hold for every input.
    #[test]
    fn seeded_property_admission_window_is_floored_bounded_and_monotone() {
        const FLOOR_MS: u64 = 250;
        const SEED: u64 = 0x434F_4E43_3030_325F; // "CONC002_"
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2_000);

        // SplitMix64: deterministic, and the seed is printed on failure.
        let mut state = SEED;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // Values that matter: zero, one ms either side of the floor and of R, the
        // Vibe case, and multi-minute budgets. Then a random pair per case.
        const EDGES_MS: [u64; 14] = [
            0, 1, 249, 250, 251, 300, 1_000, 4_000, 235_000, 240_000, 355_000, 355_001, 790_000,
            3_590_000,
        ];

        let budget_of = |budget: Duration, reserve: Duration, margin: Duration| CallBudget {
            budget,
            time: budget,
            reserve,
            margin,
            declared: None,
            client: "vibe".to_string(),
            timeout: Duration::from_secs(350),
        };
        let window = |budget: Duration, reserve: Duration| -> Duration {
            let call = budget_of(budget, reserve, Duration::from_millis(2));
            let arrival = Instant::now();
            call.admission_deadline(arrival)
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

            // The exact window the contract promises.
            assert_eq!(got, want, "{case_label}");

            // 1. Never exceeds the call's own budget B.
            assert!(got <= budget, "{case_label}: window exceeds B");
            // 2. A positive budget always waits; never an immediate t=0 denial.
            if budget > Duration::ZERO {
                assert!(got > Duration::ZERO, "{case_label}: zero window for B > 0");
            }
            // 3. Exact B - R whenever that already reaches the floor.
            if nominal >= floor {
                assert_eq!(got, nominal, "{case_label}: B - R must stay exact");
            }
            // 4. Saved-decisions and admission share the window (no drift).
            let call = budget_of(budget, reserve, Duration::from_millis(2));
            let arrival = Instant::now();
            assert_eq!(
                call.saved_decisions_deadline(arrival)
                    .saturating_duration_since(tokio::time::Instant::from_std(arrival)),
                call.admission_deadline(arrival)
                    .saturating_duration_since(tokio::time::Instant::from_std(arrival)),
                "{case_label}: the two waits must not drift"
            );
            // 5. Monotone in B for this reserve.
            let more = window(budget + Duration::from_millis(1), reserve);
            assert!(
                more >= got,
                "{case_label}: a larger budget shrank the window"
            );
            // 6. The judge slot wait is untouched: its stored deadline is still the
            //    raw arrival + B - R, so a call that needs the Judge never blows
            //    past its hook deadline (the burst floor must not leak into it).
            let policy = call.policy(arrival);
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
