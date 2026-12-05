//! Same-binding retry scheduling for `try_chat_binding`,
//! `try_messages_binding` and `try_responses_binding`.
//!
//! The handler captures the original request start before preprocessing and
//! owns one mutable controller with at most one recorded failure state. A
//! retryable binding failure schedules that same binding at `eligible_at`,
//! subject to the request deadline, pass budget and useful-wait floor.
//! Key-shaped failures may rotate local sibling keys inside the current pass;
//! they do not create a binding failure state while a live sibling remains.
//!
//! Deterministic 401/402/403 failures, quota 429 without a short honored wait, and an
//! honored raw Retry-After longer than the remaining request budget mark the
//! binding dead for this request. Otherwise it becomes due at the attempt
//! time plus the maximum of jittered exponential backoff and the jittered
//! honored Retry-After. No recorded schedulable failure means EarlyAbort.
//! Later-pass budget checks preserve the initial pass and in-flight key/send
//! boundaries; the controller neither selects nor iterates other providers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mw_core::config::{ModelWardenConfig, UpstreamRetryConfig};

use crate::failover_log::{DeferredSkip, FollowedBy, RequestDeadCause, SkipReason};
use crate::forward::UpstreamFailure;

/// Escalation window for the two-strike header-less quota rule: a
/// second header-less quota strike for the same provider within this window
/// escalates the cross-request cooldown to the quota cap.
pub(crate) const QUOTA_STRIKE_WINDOW: Duration = Duration::from_secs(300);

/// Immutable per-request retry policy, built from the config snapshot the
/// handler already cloned — never cached in `AppState`, so the kill switch
/// and every budget change take effect on the next request.
#[derive(Debug, Clone)]
pub(crate) struct RetryPolicy {
    pub enabled: bool,
    pub deadline: Duration,
    pub max_passes: u32,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub honor_retry_after: bool,
    pub retry_after_cap: Duration,
    pub quota_cooldown_cap_secs: u64,
}

impl RetryPolicy {
    pub fn from_config(config: &UpstreamRetryConfig) -> Self {
        // Clamp hostile-but-valid magnitudes so every later `Instant +
        // Duration` stays in checked/saturating territory (validation only
        // rejects zeros).
        const MAX_SECS: u64 = u32::MAX as u64;
        Self {
            enabled: config.enabled,
            deadline: Duration::from_secs(config.retry_deadline_secs.min(MAX_SECS)),
            max_passes: config.max_passes,
            backoff_base: Duration::from_millis(config.backoff_base_ms.min(MAX_SECS)),
            backoff_max: Duration::from_millis(config.backoff_max_ms.min(MAX_SECS)),
            honor_retry_after: config.honor_upstream_retry_after,
            retry_after_cap: Duration::from_secs(
                config.upstream_retry_after_cap_secs.min(MAX_SECS),
            ),
            quota_cooldown_cap_secs: config.quota_cooldown_cap_secs,
        }
    }

    /// Honored `Retry-After` for SLEEP and terminal-header purposes: capped
    /// by `upstream_retry_after_cap_secs`, and `None` entirely when honoring
    /// is disabled or the upstream sent no header. Deadness classification
    /// compares the RAW value instead — and only when honoring is enabled
    /// (§4.3; the raw rule is header-derived information).
    pub fn honored(&self, raw_retry_after_secs: Option<u64>) -> Option<Duration> {
        if !self.honor_retry_after {
            return None;
        }
        raw_retry_after_secs.map(|secs| Duration::from_secs(secs).min(self.retry_after_cap))
    }
}

/// Pure exponential-backoff math for pass `pass` (1-based), scaled by
/// `jitter_factor` (clamped to ±0.2). The PRE-JITTER value is capped by
/// `backoff_max`, so the jittered result stays ≤ 1.2× `backoff_max`.
/// Exposed as a pure function so the "jitter applies to the exponential
/// component only" unit tests are deterministic via an injected factor.
pub(crate) fn exponential_component(
    base: Duration,
    max: Duration,
    pass: u32,
    jitter_factor: f64,
) -> Duration {
    let multiplier = 1u64 << (pass.saturating_sub(1)).min(20);
    let raw = base.saturating_mul(multiplier as u32);
    let capped = raw.min(max);
    let factor = 1.0 + jitter_factor.clamp(-0.2, 0.2);
    Duration::try_from_secs_f64((capped.as_secs_f64() * factor).max(0.0)).unwrap_or(Duration::ZERO)
}

/// Dep-free default jitter source: hash the current instant plus a process
/// counter (`rand`/`fastrand` are not mw-proxy dependencies). Maps to
/// [-0.2, 0.2].
pub(crate) fn default_jitter_factor() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    use std::time::UNIX_EPOCH;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_nanos() as u64)
        .unwrap_or_default();
    hasher.write_u64(nanos);
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let unit = (hasher.finish() % 1001) as f64 / 1000.0;
    (unit * 0.4) - 0.2
}

#[derive(Debug, Clone, Copy)]
struct SurvivorState {
    dead: bool,
    dead_reason: Option<SkipReason>,
    eligible_at: Instant,
}

/// What the handler should do after a pass completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassDecision {
    /// Sleep for this long, then run the next pass.
    Continue(Duration),
    /// Budget or pass budget consumed: fall through to the terminal path.
    Exhausted,
    /// The binding has no recorded schedulable failure before the deadline
    /// end minus the floor: terminate without sleeping first.
    EarlyAbort,
}

use crate::route::BindingDiagnostic;

/// One request's retry state, bound once to a diagnostic identity.
#[derive(Debug)]
pub(crate) struct RetryController {
    started: Instant,
    pass: u32,
    binding: BindingDiagnostic,
    state: Option<SurvivorState>,
    deferred_skips: Vec<DeferredSkip>,
    terminal_disposition: Option<FollowedBy>,
}
impl RetryController {
    pub(crate) fn new_at(started: Instant, binding: BindingDiagnostic) -> Self {
        Self {
            started,
            pass: 1,
            binding,
            state: None,
            deferred_skips: Vec::new(),
            terminal_disposition: None,
        }
    }
    pub(crate) fn pass(&self) -> u32 {
        self.pass
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn started(&self) -> Instant {
        self.started
    }
    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_dead(&self) -> bool {
        self.state.is_some_and(|state| state.dead)
    }
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.state.is_none_or(|state| now >= state.eligible_at)
    }
    pub(crate) fn observe_dead_skip(&mut self) -> bool {
        let Some(state) = self.state else {
            return false;
        };
        if !state.dead {
            return false;
        }
        if let Some(reason) = state.dead_reason {
            self.defer_skip(reason, self.pass);
        }
        true
    }
    pub(crate) fn defer_skip(&mut self, reason: SkipReason, pass: u32) {
        if self.deferred_skips.iter().any(|skip| {
            skip.reason == reason
                || matches!(
                    (&skip.reason, &reason),
                    (
                        SkipReason::ContextTooSmall { .. },
                        SkipReason::ContextTooSmall { .. }
                    )
                )
        }) {
            return;
        }
        self.deferred_skips.push(DeferredSkip {
            binding_name: self.binding.name.clone(),
            binding_priority: self.binding.priority,
            binding_model: self.binding.model.clone(),
            account_ref: self.binding.account_ref.clone(),
            reason,
            pass,
        });
    }
    pub(crate) fn note_terminal_attempt(&mut self, followed_by: FollowedBy) {
        self.terminal_disposition = Some(followed_by);
    }
    pub(crate) fn note_terminal_disposition_if_absent(&mut self, followed_by: FollowedBy) {
        self.terminal_disposition.get_or_insert(followed_by);
    }
    pub(crate) fn take_terminal_skips(&mut self) -> Option<(Vec<DeferredSkip>, FollowedBy)> {
        self.terminal_disposition
            .map(|value| (std::mem::take(&mut self.deferred_skips), value))
    }
    pub(crate) fn take_context_skips_for_invalid_request(
        &mut self,
    ) -> Option<(Vec<DeferredSkip>, FollowedBy)> {
        let followed_by = self.terminal_disposition.unwrap_or(FollowedBy::NoAttempt);
        let (context, remaining) = std::mem::take(&mut self.deferred_skips)
            .into_iter()
            .partition(|skip| matches!(skip.reason, SkipReason::ContextTooSmall { .. }));
        self.deferred_skips = remaining;
        (!context.is_empty()).then_some((context, followed_by))
    }

    /// Record one upstream failure. Deadness: 401/402/403
    /// deterministic; quota-classified 429 without a short honored wait;
    /// ANY status whose RAW `Retry-After` exceeds the remaining budget
    /// (pure `Duration` compare — hostile headers can never overflow
    /// `Instant + Duration`). A retryable binding becomes due at
    /// `attempt_time + max(exponential, honored)`.
    pub(crate) fn record_failure(
        &mut self,
        policy: &RetryPolicy,
        failure: &UpstreamFailure,
        now: Instant,
        jitter_factor: f64,
    ) {
        let remaining = policy
            .deadline
            .saturating_sub(now.saturating_duration_since(self.started));
        // Raw-header deadness is header-derived information: gated on
        // `honor_retry_after` (explicit header distrust: with
        // honoring off, the header is never consumed anywhere and a
        // large-header 429 is re-probed with exponential backoff only).
        let raw_dead = policy.honor_retry_after
            && failure
                .retry_after_secs
                .is_some_and(|secs| Duration::from_secs(secs) > remaining);
        let deterministic = failure.status == 401 || failure.status == 402 || failure.status == 403;
        let quota_dead =
            failure.quota_exhausted && policy.honored(failure.retry_after_secs).is_none();
        let dead = deterministic || quota_dead || raw_dead;
        let exponential = exponential_component(
            policy.backoff_base,
            policy.backoff_max,
            self.pass,
            jitter_factor,
        );
        let honored = policy
            .honored(failure.retry_after_secs)
            // Honored waits carry ±10% jitter (half the ±20% factor):
            // concurrent sessions sharing one per-account limiter would
            // otherwise all re-hit at the same advertised instant.
            .map(|value| {
                Duration::try_from_secs_f64(
                    (value.as_secs_f64() * (1.0 + 0.5 * jitter_factor)).max(0.0),
                )
                .unwrap_or(Duration::ZERO)
            })
            .unwrap_or(Duration::ZERO);
        let eligible_at = now + exponential.max(honored);
        let state = self.state.get_or_insert(SurvivorState {
            dead: false,
            dead_reason: None,
            eligible_at: now,
        });
        state.dead = dead;
        state.dead_reason = dead.then_some(SkipReason::RequestDead {
            status: failure.status,
            cause: if deterministic {
                RequestDeadCause::DeterministicStatus
            } else if quota_dead {
                RequestDeadCause::QuotaExhausted
            } else {
                RequestDeadCause::RetryAfterBeyondBudget
            },
        });
        state.eligible_at = eligible_at;
    }
    /// Decide what happens after a completed pass.
    pub(crate) fn inter_pass_decision(&self, policy: &RetryPolicy, now: Instant) -> PassDecision {
        if !policy.enabled || self.pass >= policy.max_passes {
            return PassDecision::Exhausted;
        }
        if now.saturating_duration_since(self.started) >= policy.deadline {
            return PassDecision::Exhausted;
        }
        let Some(eligible_at) = self
            .state
            .filter(|state| !state.dead)
            .map(|state| state.eligible_at)
        else {
            return PassDecision::EarlyAbort;
        };
        // Abort before sleeping when this binding's eligible time reaches the
        // deadline end minus the floor, waiting is pure latency — terminate now.
        let floor = Duration::from_secs(2);
        let Some(latest_useful) = (self.started + policy.deadline).checked_sub(floor) else {
            return PassDecision::Exhausted;
        };
        if eligible_at >= latest_useful {
            return PassDecision::EarlyAbort;
        }
        let wait = eligible_at
            .saturating_duration_since(now)
            .min(latest_useful.saturating_duration_since(now));
        PassDecision::Continue(wait)
    }
    pub(crate) fn advance_pass(&mut self) {
        self.pass += 1;
    }
}

/// Terminal `Retry-After` for the exhausted-request envelope:
/// `max(cooldown, min(raw_upstream_retry_after, cap))`, still clamped ≥1
/// downstream. With `honor_upstream_retry_after: false` the upstream term is
/// omitted entirely (explicit-distrust switch).
pub(crate) fn terminal_retry_after_secs(
    config: &ModelWardenConfig,
    last_upstream_retry_after_secs: Option<u64>,
) -> u64 {
    let base = config.upstream_timeouts.provider_health_cooldown_secs;
    if !config.upstream_retry.honor_upstream_retry_after {
        return base;
    }
    match last_upstream_retry_after_secs {
        Some(raw) => base.max(raw.min(config.upstream_retry.upstream_retry_after_cap_secs)),
        None => base,
    }
}

/// Cross-request quota-cooldown TTL decision: when honoring is
/// enabled and the upstream sent a header, the header is authoritative —
/// `min(raw, quota_cooldown_cap_secs)` immediately (600 s for a 3600 s
/// header). `None` ⇒ the caller falls to the two-strike strike path
/// (`QuotaStrikeStore::record_strike`).
pub(crate) fn authoritative_quota_ttl_secs(
    policy: &RetryPolicy,
    raw_retry_after_secs: Option<u64>,
) -> Option<u64> {
    if policy.honor_retry_after {
        raw_retry_after_secs.map(|raw| raw.min(policy.quota_cooldown_cap_secs))
    } else {
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn controller_for(name: &str, account: Option<&str>) -> RetryController {
        RetryController::new_at(
            Instant::now(),
            BindingDiagnostic {
                name: name.into(),
                priority: 1,
                model: "model".into(),
                account_ref: account.map(str::to_owned),
            },
        )
    }
    fn test_controller() -> RetryController {
        controller_for("p", None)
    }
    fn context_reason() -> SkipReason {
        SkipReason::ContextTooSmall {
            limit: 256,
            limit_source: Default::default(),
            estimated: 128,
            output_reserve: 300,
            method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
            confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
            basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
            effective_transport: crate::context_gate::ContextTransport::Unknown,
        }
    }
    #[test]
    fn no_recorded_failure_cannot_schedule_another_pass() {
        let controller = controller_for("all-keys-already-cooling", None);
        assert!(controller.is_due(controller.started()));
        assert!(!controller.is_dead());
        assert_eq!(
            controller.inter_pass_decision(&policy(), controller.started()),
            PassDecision::EarlyAbort
        );
        assert_eq!(controller.pass(), 1);
    }
    #[test]
    fn supplied_start_is_not_reset_when_binding_becomes_known() {
        let earlier = Instant::now() - Duration::from_secs(10);
        let controller = RetryController::new_at(
            earlier,
            BindingDiagnostic {
                name: "p".into(),
                priority: 7,
                model: "m".into(),
                account_ref: None,
            },
        );
        assert_eq!(controller.started(), earlier);
        assert_eq!(controller.pass(), 1);
        assert!(controller.elapsed() >= Duration::from_secs(10));
    }

    fn policy() -> RetryPolicy {
        RetryPolicy {
            enabled: true,
            deadline: Duration::from_secs(120),
            max_passes: 4,
            backoff_base: Duration::from_millis(500),
            backoff_max: Duration::from_millis(8000),
            honor_retry_after: true,
            retry_after_cap: Duration::from_secs(120),
            quota_cooldown_cap_secs: 600,
        }
    }

    fn failure(status: u16, retry_after: Option<u64>, quota: bool) -> UpstreamFailure {
        UpstreamFailure {
            message: format!("upstream returned {status}: test"),
            retry_after_secs: retry_after,
            quota_exhausted: quota,
            status,
            upstream_body: None,
            upstream_format: None,
            html_body: false,
        }
    }

    // ── exponential component ──

    #[test]
    fn request_dead_skip_preserves_cause_and_first_pass_without_due_noise() {
        for (status, retry_after, quota, cause) in [
            (403, None, false, RequestDeadCause::DeterministicStatus),
            (429, None, true, RequestDeadCause::QuotaExhausted),
            (
                503,
                Some(3600),
                false,
                RequestDeadCause::RetryAfterBeyondBudget,
            ),
        ] {
            let mut controller = controller_for("dead-binding", Some("account-a"));
            let now = controller.started();
            controller.record_failure(&policy(), &failure(status, retry_after, quota), now, 0.0);
            controller.advance_pass();
            assert!(controller.observe_dead_skip());
            let mut other = controller_for("dead-binding", Some("account-b"));
            assert!(
                !other.observe_dead_skip(),
                "another controller/account has no failure"
            );
            assert!(controller.take_terminal_skips().is_none());
            controller.advance_pass();
            assert!(controller.observe_dead_skip());
            controller.note_terminal_attempt(FollowedBy::Exhausted);
            let (skips, disposition) = controller.take_terminal_skips().unwrap();
            assert_eq!(skips.len(), 1);
            assert_eq!(skips[0].pass, 2);
            assert_eq!(skips[0].binding_name, "dead-binding");
            assert_eq!(skips[0].account_ref.as_deref(), Some("account-a"));
            assert_eq!(skips[0].reason, SkipReason::RequestDead { status, cause });
            assert_eq!(disposition, FollowedBy::Exhausted);
            assert!(controller.take_terminal_skips().unwrap().0.is_empty());
        }
        let mut controller = test_controller();
        let now = controller.started();
        controller.record_failure(&policy(), &failure(429, Some(10), false), now, 0.0);
        controller.advance_pass();
        assert!(!controller.is_due(now));
        assert!(!controller.observe_dead_skip());
        controller.note_terminal_attempt(FollowedBy::Exhausted);
        assert!(controller.take_terminal_skips().unwrap().0.is_empty());
    }

    #[test]
    fn provisional_no_attempt_never_overwrites_a_real_terminal_attempt() {
        let mut provisional = test_controller();
        provisional.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        provisional.note_terminal_disposition_if_absent(FollowedBy::Retried);
        assert_eq!(
            provisional.take_terminal_skips().unwrap().1,
            FollowedBy::NoAttempt
        );

        let mut attempted = test_controller();
        attempted.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        attempted.note_terminal_attempt(FollowedBy::Exhausted);
        assert_eq!(
            attempted.take_terminal_skips().unwrap().1,
            FollowedBy::Exhausted
        );
    }

    #[test]
    fn deferred_preflight_context_skip_retains_decision_pass() {
        let mut controller = controller_for("preflight-small", None);
        controller.defer_skip(context_reason(), 1);
        controller.advance_pass();
        controller.note_terminal_attempt(FollowedBy::Exhausted);
        let (skips, disposition) = controller.take_terminal_skips().unwrap();
        assert_eq!(disposition, FollowedBy::Exhausted);
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 1);
    }

    #[test]
    fn invalid_request_drains_only_context_skips_and_preserves_real_disposition() {
        let mut controller = test_controller();
        controller.defer_skip(SkipReason::TimeWindow, 1);
        controller.defer_skip(context_reason(), 1);
        controller.note_terminal_attempt(FollowedBy::Exhausted);
        let (skips, disposition) = controller.take_context_skips_for_invalid_request().unwrap();
        assert_eq!(disposition, FollowedBy::Exhausted);
        assert_eq!(skips.len(), 1);
        assert!(matches!(
            skips[0].reason,
            SkipReason::ContextTooSmall { .. }
        ));
        let (remaining, _) = controller.take_terminal_skips().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].reason, SkipReason::TimeWindow);
    }

    #[test]
    fn context_skip_dedup_keeps_first_binding_decision() {
        let mut controller = controller_for("same-binding", None);
        let first = context_reason();
        controller.defer_skip(first, 1);
        controller.advance_pass();
        let later = match first {
            SkipReason::ContextTooSmall {
                limit,
                limit_source,
                output_reserve,
                method,
                basis,
                effective_transport,
                ..
            } => SkipReason::ContextTooSmall {
                limit,
                limit_source,
                estimated: 96,
                output_reserve,
                method,
                confidence:
                    crate::context_gate::ContextEstimateConfidence::TokenizerAndMediaUncertain,
                basis,
                effective_transport,
            },
            _ => unreachable!(),
        };
        controller.defer_skip(later, 2);
        controller.note_terminal_attempt(FollowedBy::Exhausted);
        let (skips, _) = controller.take_terminal_skips().unwrap();
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 1);
        assert_eq!(skips[0].reason, first);
    }

    #[test]
    fn request_deadness_is_scoped_to_single_controller() {
        let mut first = controller_for("binding", Some("acct"));
        let second = controller_for("binding", Some("acct"));
        assert!(!first.is_dead());
        let now = first.started();
        first.record_failure(&policy(), &failure(403, None, false), now, 0.0);
        assert!(first.is_dead());
        assert!(!second.is_dead());
        assert_eq!(
            first.inter_pass_decision(&policy(), now),
            PassDecision::EarlyAbort
        );
    }

    #[test]
    fn exponential_grows_and_is_capped_by_backoff_max() {
        let base = Duration::from_millis(500);
        let max = Duration::from_millis(8000);
        assert_eq!(
            exponential_component(base, max, 1, 0.0),
            Duration::from_millis(500)
        );
        assert_eq!(
            exponential_component(base, max, 2, 0.0),
            Duration::from_millis(1000)
        );
        assert_eq!(
            exponential_component(base, max, 3, 0.0),
            Duration::from_millis(2000)
        );
        assert_eq!(
            exponential_component(base, max, 4, 0.0),
            Duration::from_millis(4000)
        );
        assert_eq!(
            exponential_component(base, max, 10, 0.0),
            max,
            "exponential growth saturates at backoff_max"
        );
    }

    #[test]
    fn jitter_applies_to_exponential_component_only() {
        let base = Duration::from_millis(500);
        let max = Duration::from_millis(8000);
        // ±20% bounds on the scaled value.
        let low = exponential_component(base, max, 2, -0.2);
        let high = exponential_component(base, max, 2, 0.2);
        assert_eq!(low, Duration::from_millis(800));
        assert_eq!(high, Duration::from_millis(1200));
        // Clamped: out-of-domain factors have no extra effect.
        assert_eq!(
            exponential_component(base, max, 2, 5.0),
            exponential_component(base, max, 2, 0.2)
        );
        // The default source stays inside the ±0.2 domain.
        for _ in 0..64 {
            let factor = default_jitter_factor();
            assert!(
                (-0.2..=0.2).contains(&factor),
                "jitter out of domain: {factor}"
            );
        }
    }

    // ── deadness classification ──

    #[test]
    fn deterministic_auth_statuses_are_dead() {
        let mut controller = test_controller();
        let now = Instant::now();
        for status in [401u16, 402, 403] {
            controller.record_failure(&policy(), &failure(status, None, false), now, 0.0);
            assert!(controller.is_dead(), "{status} must be dead");
        }
    }

    #[test]
    fn quota_without_header_is_dead_and_quota_with_fitting_header_is_not() {
        let mut controller = test_controller();
        let now = Instant::now();
        controller.record_failure(&policy(), &failure(429, None, true), now, 0.0);
        assert!(controller.is_dead(), "header-less quota must be dead");

        let mut controller = test_controller();
        controller.record_failure(&policy(), &failure(429, Some(2), true), now, 0.0);
        assert!(
            !controller.is_dead(),
            "quota with a short honored Retry-After earns an in-request wait"
        );
    }

    #[test]
    fn raw_retry_after_exceeding_budget_is_dead_for_any_status() {
        let mut controller = test_controller();
        let now = Instant::now();
        // Plain 429 (no quota phrases) with a huge header: dead via the raw rule.
        controller.record_failure(&policy(), &failure(429, Some(3600), false), now, 0.0);
        assert!(controller.is_dead());
        // Same for a 503.
        let mut controller = test_controller();
        controller.record_failure(&policy(), &failure(503, Some(3600), false), now, 0.0);
        assert!(controller.is_dead());
    }

    #[test]
    fn transient_failures_and_short_retries_are_never_dead() {
        let mut controller = test_controller();
        let now = Instant::now();
        controller.record_failure(&policy(), &failure(500, None, false), now, 0.0);
        controller.record_failure(&policy(), &failure(429, Some(2), false), now, 0.0);
        // Transport-style mechanical failures (status 0, From<String> default).
        controller.record_failure(&policy(), &failure(0, None, false), now, 0.0);
        assert!(!controller.is_dead());
    }

    #[test]
    fn disabled_honoring_never_consumes_the_header() {
        let mut policy_ = policy();
        policy_.honor_retry_after = false;
        let mut controller = test_controller();
        let now = Instant::now();
        // Header-bearing quota behaves like header-less under honor=false.
        controller.record_failure(&policy_, &failure(429, Some(2), true), now, 0.0);
        assert!(controller.is_dead());
        // With honoring off the header is never consumed anywhere: a
        // large-header 429 is NOT dead — it is re-probed with exponential
        // backoff only.
        let mut controller = test_controller();
        controller.record_failure(&policy_, &failure(429, Some(3600), false), now, 0.0);
        assert!(!controller.is_dead());
        let mut controller = test_controller();
        controller.record_failure(&policy_, &failure(429, Some(30), false), now, 0.0);
        assert!(!controller.is_dead());
    }

    #[test]
    fn independent_account_controllers_keep_distinct_diagnostics() {
        let mut first = controller_for("p", Some("a"));
        let mut second = controller_for("p", Some("b"));
        let now = first.started();
        first.record_failure(&policy(), &failure(403, None, false), now, 0.0);
        assert!(first.is_dead());
        assert!(!second.is_dead());
        first.advance_pass();
        assert!(first.observe_dead_skip());
        first.note_terminal_attempt(FollowedBy::Exhausted);
        let (skips, _) = first.take_terminal_skips().unwrap();
        assert_eq!(skips[0].account_ref.as_deref(), Some("a"));
        assert!(!second.observe_dead_skip());
    }

    // ── pass decisions ──

    #[test]
    fn early_abort_when_every_survivor_is_dead() {
        let policy_ = policy();
        let mut controller = test_controller();
        let now = Instant::now();
        controller.record_failure(&policy(), &failure(429, None, true), now, 0.0);

        assert_eq!(
            controller.inter_pass_decision(&policy_, now),
            PassDecision::EarlyAbort
        );
    }

    #[test]
    fn abort_before_sleep_when_earliest_eligible_reaches_deadline_end() {
        let mut policy_ = policy();
        policy_.deadline = Duration::from_secs(10);
        let mut controller = test_controller();
        let started = controller.started();
        // Failure at start with honored wait of 9s: deadline end − floor(2s)
        // = started+8s < started+9s ⇒ abort now instead of sleeping.
        controller.record_failure(&policy_, &failure(429, Some(9), false), started, 0.0);

        assert_eq!(
            controller.inter_pass_decision(&policy_, started),
            PassDecision::EarlyAbort
        );
    }

    #[test]
    fn exhausted_when_passes_or_deadline_run_out() {
        let mut policy_ = policy();
        policy_.max_passes = 2;
        let mut controller = test_controller();
        let now = Instant::now();
        controller.advance_pass();
        controller.advance_pass();
        assert_eq!(controller.pass(), 3);

        assert_eq!(
            controller.inter_pass_decision(&policy_, now),
            PassDecision::Exhausted
        );
        // Deadline consumed.
        let mut policy_ = policy();
        policy_.deadline = Duration::from_secs(1);
        let mut controller = test_controller();
        controller.started = Instant::now() - Duration::from_secs(2);
        assert_eq!(
            controller.inter_pass_decision(&policy_, Instant::now()),
            PassDecision::Exhausted
        );
        // Kill switch disabled.
        let mut policy_ = policy();
        policy_.enabled = false;
        let controller = test_controller();
        assert_eq!(
            controller.inter_pass_decision(&policy_, Instant::now()),
            PassDecision::Exhausted
        );
    }

    #[test]
    fn continue_sleeps_to_binding_eligibility_clamped_to_floor_margin() {
        let mut controller = test_controller();
        let started = controller.started();
        controller.record_failure(&policy(), &failure(429, Some(1), false), started, 0.0);
        assert_eq!(
            controller.inter_pass_decision(&policy(), started),
            PassDecision::Continue(Duration::from_secs(1))
        );
        assert!(controller.is_due(started + Duration::from_secs(1)));
    }

    // ── terminal Retry-After ──

    #[test]
    fn authoritative_quota_ttl_uses_quota_cap_not_retry_after_cap() {
        let policy_ = policy();
        assert_eq!(
            authoritative_quota_ttl_secs(&policy_, Some(3600)),
            Some(600),
            "header-bearing quota TTL clamps at quota_cooldown_cap_secs (600), not retry_after cap (120)"
        );
        assert_eq!(authoritative_quota_ttl_secs(&policy_, Some(90)), Some(90));
        assert_eq!(authoritative_quota_ttl_secs(&policy_, None), None);
        let mut distrust = policy();
        distrust.honor_retry_after = false;
        assert_eq!(
            authoritative_quota_ttl_secs(&distrust, Some(3600)),
            None,
            "honor=false → two-strike path even with a header"
        );
    }

    #[test]
    fn honored_waits_carry_10_percent_jitter() {
        let mut controller = test_controller();
        let now = Instant::now();
        controller.record_failure(&policy(), &failure(429, Some(2), false), now, 0.2);
        let high = controller.state.as_ref().unwrap().eligible_at;
        let mut controller = test_controller();
        controller.record_failure(&policy(), &failure(429, Some(2), false), now, -0.2);
        let low = controller.state.as_ref().unwrap().eligible_at;
        assert_eq!(high - now, Duration::from_millis(2200), "2s honored +10%");
        assert_eq!(low - now, Duration::from_millis(1800), "2s honored -10%");
    }

    #[test]
    fn from_config_clamps_hostile_magnitudes() {
        let config = UpstreamRetryConfig {
            retry_deadline_secs: 10u64.pow(18),
            backoff_base_ms: 10u64.pow(18),
            backoff_max_ms: 10u64.pow(18),
            upstream_retry_after_cap_secs: 10u64.pow(18),
            quota_cooldown_cap_secs: 10u64.pow(18),
            ..UpstreamRetryConfig::default()
        };
        // The clamp must keep every duration small enough that all later
        // `Instant + Duration` arithmetic stays panic-free.
        let policy_ = RetryPolicy::from_config(&config);
        let now = Instant::now();
        let deadline_end = now
            .checked_add(policy_.deadline)
            .expect("deadline must not overflow");
        let honored = policy_
            .honored(Some(u64::MAX))
            .expect("honored is Some with honoring on");
        let eligible = now.checked_add(honored).expect("honored must not overflow");
        assert!(eligible > now && deadline_end > now);
        assert!(eligible - now <= Duration::from_secs(u32::MAX as u64));
        // And a record_failure + pass decision on the clamped policy must not
        // panic for any status/header combination.
        let mut controller = test_controller();
        controller.record_failure(&policy_, &failure(429, Some(u64::MAX), true), now, 0.2);
        let _ = controller.inter_pass_decision(&policy_, Instant::now());
    }

    #[test]
    fn terminal_retry_after_clamps_and_floors() {
        let mut config = ModelWardenConfig::default_valid();
        assert_eq!(terminal_retry_after_secs(&config, None), 30);
        assert_eq!(
            terminal_retry_after_secs(&config, Some(3600)),
            120,
            "cap applies"
        );
        assert_eq!(
            terminal_retry_after_secs(&config, Some(5)),
            30,
            "cooldown floors"
        );
        config.upstream_timeouts.provider_health_cooldown_secs = 45;
        assert_eq!(terminal_retry_after_secs(&config, Some(3600)), 120);
        config.upstream_retry.honor_upstream_retry_after = false;
        assert_eq!(
            terminal_retry_after_secs(&config, Some(3600)),
            45,
            "honor=false omits the upstream term"
        );
    }
}
