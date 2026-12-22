//! Proxy-internal retry ("ride-through") driver shared by the three
//! forwarding handlers (`try_chat_providers` / `try_messages_providers` /
//! `try_responses_providers`).
//!
//! Design contract (`.internal/plans/proxy-internal-retry-failover.md` §4.3):
//! pass 1 preserves today's response behavior byte-for-byte; when every
//! provider fails with a retryable upstream error and budget remains, the
//! driver sleeps until the earliest survivor's `eligible_at` and re-runs the
//! list. Deadness (never re-probed within this request): deterministic
//! 401/402/403, quota-classified 429 without a short honored `Retry-After`,
//! and ANY failure whose RAW upstream `Retry-After` exceeds the remaining
//! request budget (the raw rule is header-derived, so it too requires
//! `honor_upstream_retry_after`). Survivors become due at `attempt_time +
//! max(jittered exponential backoff, ±10%-jittered honored Retry-After)`;
//! quota-classified 429s without ANY honored header are dead (long-header
//! quota dies via the raw rule instead). The controller is shared across image-plan stages via
//! `Arc<std::sync::Mutex<..>>` so the deadline is genuinely per request; the
//! lock is never held across `.await` (all methods are short sync ops).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use mw_core::config::{ModelWardenConfig, UpstreamRetryConfig};
use mw_core::types::ProviderEntry;

use crate::failover_log::{
    DeferredSkip, ExcludedBindings, FollowedBy, RequestDeadCause, SkipReason,
};
use crate::forward::UpstreamFailure;

/// Escalation window for the two-strike header-less quota rule (§4.4): a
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

/// Upper bounds enforced by [`RetryPolicy::from_config`] (R4-8).
const MAX_RETRY_PASSES: u32 = 16;
const MAX_RETRY_DEADLINE_SECS: u64 = 600;
const MAX_BACKOFF_MS: u64 = 60_000;
const MAX_RETRY_AFTER_CAP_SECS: u64 = 300;
const MAX_QUOTA_COOLDOWN_CAP_SECS: u64 = 86_400;

impl RetryPolicy {
    pub fn from_config(config: &UpstreamRetryConfig) -> Self {
        // Clamp hostile-but-valid magnitudes to sane operational ceilings so
        // every `Instant + Duration` stays panic-free and retry amplification
        // is tightly bounded (R4-8).
        Self {
            enabled: config.enabled,
            deadline: Duration::from_secs(config.retry_deadline_secs.min(MAX_RETRY_DEADLINE_SECS)),
            max_passes: config.max_passes.min(MAX_RETRY_PASSES),
            backoff_base: Duration::from_millis(config.backoff_base_ms.min(MAX_BACKOFF_MS)),
            backoff_max: Duration::from_millis(config.backoff_max_ms.min(MAX_BACKOFF_MS)),
            honor_retry_after: config.honor_upstream_retry_after,
            retry_after_cap: Duration::from_secs(
                config
                    .upstream_retry_after_cap_secs
                    .min(MAX_RETRY_AFTER_CAP_SECS),
            ),
            quota_cooldown_cap_secs: config
                .quota_cooldown_cap_secs
                .min(MAX_QUOTA_COOLDOWN_CAP_SECS),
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
    /// No live survivor is schedulable before the deadline end minus the
    /// floor: abort to the terminal path NOW (never sleep-then-abort).
    EarlyAbort,
}

/// Per-request retry bookkeeping: the deadness/due ledger plus the pass
/// counter and request start instant. The counter is shared across
/// image-plan stages by design (the budget is per request), so a
/// HistoricalFallback stage inherits the passes its predecessor consumed —
/// an exhausted budget degrades later stages to single-attempt.
#[derive(Debug)]
pub(crate) struct RetryController {
    started: Instant,
    pass: u32,
    ledger: HashMap<(String, Option<String>), SurvivorState>,
    deferred_skips: Vec<DeferredSkip>,
    terminal_disposition: Option<FollowedBy>,
    /// R4-4: refuse automatic replay passes when the caller marks a request
    /// non-idempotent or when an upstream may already have accepted the body.
    idempotent_replay_allowed: bool,
    ambiguous_acceptance: bool,
}

impl Default for RetryController {
    fn default() -> Self {
        Self::new()
    }
}

impl RetryController {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            pass: 1,
            ledger: HashMap::new(),
            deferred_skips: Vec::new(),
            terminal_disposition: None,
            idempotent_replay_allowed: true,
            ambiguous_acceptance: false,
        }
    }

    /// Control whether multi-pass automatic replay is permitted for this
    /// request (R4-4: e.g. only when an idempotency key is present).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_idempotent_replay_allowed(&mut self, allowed: bool) {
        self.idempotent_replay_allowed = allowed;
    }

    /// Mark that an upstream may have accepted/executed the request body before
    /// failing; subsequent retry passes must be refused (R4-4).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn mark_ambiguous_acceptance(&mut self) {
        self.ambiguous_acceptance = true;
    }

    pub fn pass(&self) -> u32 {
        self.pass
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Request start instant — test-visible anchor for synthetic timing.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn started(&self) -> Instant {
        self.started
    }

    pub fn is_dead(&self, name: &str, account_ref: Option<&str>) -> bool {
        self.ledger
            .get(&(name.to_string(), account_ref.map(str::to_string)))
            .is_some_and(|state| state.dead)
    }

    pub fn is_due(&self, name: &str, account_ref: Option<&str>, now: Instant) -> bool {
        self.ledger
            .get(&(name.to_string(), account_ref.map(str::to_string)))
            .is_none_or(|state| now >= state.eligible_at)
    }

    /// Keep the first actual later-pass deadness decision per binding/account
    /// across image stages and retry passes. A later success drops these.
    pub fn observe_dead_skip(&mut self, entry: &ProviderEntry) -> bool {
        let Some(state) = self
            .ledger
            .get(&(entry.name.clone(), entry.account_ref.clone()))
        else {
            return false;
        };
        if !state.dead {
            return false;
        }
        if let Some(reason) = state.dead_reason {
            self.defer_skip(entry, reason, self.pass);
        }
        true
    }

    fn defer_skip(&mut self, entry: &ProviderEntry, reason: SkipReason, pass: u32) {
        if !self.deferred_skips.iter().any(|skip| {
            skip.binding_name == entry.name
                && skip.account_ref == entry.account_ref
                && skip.binding_priority == entry.priority
                && skip.binding_model == entry.model
                && (skip.reason == reason
                    || matches!(
                        (&skip.reason, &reason),
                        (
                            SkipReason::ContextTooSmall { .. },
                            SkipReason::ContextTooSmall { .. }
                        )
                    ))
        }) {
            self.deferred_skips.push(DeferredSkip {
                binding_name: entry.name.clone(),
                binding_priority: entry.priority,
                binding_model: entry.model.clone(),
                account_ref: entry.account_ref.clone(),
                reason,
                pass,
            });
        }
    }

    /// Preserve route exclusions with the pass in which each skip decision was
    /// made, while delaying writes until the request finally fails.
    pub fn defer_resolution_skips(&mut self, excluded: &ExcludedBindings, pass: u32) {
        for entry in &excluded.time_window {
            self.defer_skip(entry, SkipReason::TimeWindow, pass);
        }
        for (entry, reason) in excluded
            .cooldown
            .iter()
            .chain(&excluded.context)
            .chain(&excluded.capability)
        {
            self.defer_skip(entry, *reason, pass);
        }
    }

    pub fn defer_context_skips(&mut self, context: &[(ProviderEntry, SkipReason)], pass: u32) {
        for (entry, reason) in context {
            self.defer_skip(entry, *reason, pass);
        }
    }

    /// Called only after a real failed attempt has written its failover row.
    pub fn note_terminal_attempt(&mut self, followed_by: FollowedBy) {
        self.terminal_disposition = Some(followed_by);
    }

    /// Supply a zero-attempt terminal disposition without overwriting a real
    /// upstream attempt recorded by an earlier image-routing stage. A later
    /// real attempt may still replace this provisional disposition.
    pub fn note_terminal_disposition_if_absent(&mut self, followed_by: FollowedBy) {
        self.terminal_disposition.get_or_insert(followed_by);
    }

    pub fn take_terminal_skips(&mut self) -> Option<(Vec<DeferredSkip>, FollowedBy)> {
        self.terminal_disposition
            .map(|followed_by| (std::mem::take(&mut self.deferred_skips), followed_by))
    }

    pub fn take_context_skips_for_invalid_request(
        &mut self,
    ) -> Option<(Vec<DeferredSkip>, FollowedBy)> {
        let followed_by = self.terminal_disposition.unwrap_or(FollowedBy::NoAttempt);
        let (context, remaining) = std::mem::take(&mut self.deferred_skips)
            .into_iter()
            .partition(|skip| matches!(skip.reason, SkipReason::ContextTooSmall { .. }));
        self.deferred_skips = remaining;
        (!context.is_empty()).then_some((context, followed_by))
    }

    /// Record one upstream failure. Deadness (§4.3): 401/402/403
    /// deterministic; quota-classified 429 without a short honored wait;
    /// ANY status whose RAW `Retry-After` exceeds the remaining budget
    /// (pure `Duration` compare — hostile headers can never overflow
    /// `Instant + Duration`). Survivors become due at
    /// `attempt_time + max(exponential, honored)`.
    pub fn record_failure(
        &mut self,
        policy: &RetryPolicy,
        name: &str,
        account_ref: Option<&str>,
        failure: &UpstreamFailure,
        now: Instant,
        jitter_factor: f64,
    ) {
        let remaining = policy
            .deadline
            .saturating_sub(now.saturating_duration_since(self.started));
        // Raw-header deadness is header-derived information: gated on
        // `honor_retry_after` (plan §4.1 explicit-distrust semantics — with
        // honoring off, the header is never consumed anywhere and a
        // large-header 429 is re-probed with exponential backoff only).
        let raw_dead = policy.honor_retry_after
            && failure
                .retry_after_secs
                .is_some_and(|secs| Duration::from_secs(secs) > remaining);
        let deterministic = matches!(failure.status, 401..=403) || failure.non_retryable;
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
        let state = self
            .ledger
            .entry((name.to_string(), account_ref.map(str::to_string)))
            .or_insert(SurvivorState {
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

    /// Mark a binding dead for THIS request only (megaplan W5.2 reactive
    /// 400 floor): a context-overflow 400 is a property of the request
    /// size, not binding health, so the cross-request cooldown store is
    /// deliberately never consulted. The ledger lives on the per-request
    /// controller, so the mark dies with the request.
    pub fn mark_dead_for_request(&mut self, name: &str, account_ref: Option<&str>, now: Instant) {
        let state = self
            .ledger
            .entry((name.to_string(), account_ref.map(str::to_string)))
            .or_insert(SurvivorState {
                dead: false,
                dead_reason: None,
                eligible_at: now,
            });
        state.dead = true;
        state.dead_reason = Some(SkipReason::RequestDead {
            status: 400,
            cause: RequestDeadCause::ContextOverflow,
        });
        state.eligible_at = now;
    }

    /// Align an active (non-dead) binding's `eligible_at` with an external
    /// cooldown (such as when all keys in a pool are cooling in `KeyCooldownStore`)
    /// so `inter_pass_decision` sleeps accurately instead of spinning at `Duration::ZERO`.
    pub fn defer_until(&mut self, name: &str, account_ref: Option<&str>, until: Instant) {
        let state = self
            .ledger
            .entry((name.to_string(), account_ref.map(str::to_string)))
            .or_insert(SurvivorState {
                dead: false,
                dead_reason: None,
                eligible_at: until,
            });
        if !state.dead && until > state.eligible_at {
            state.eligible_at = until;
        }
    }

    /// Mark a binding dead for THIS request after a 429 on the client's own
    /// Claude.ai login (U7). That is the account's usage limit: sending the
    /// same request to the same login on a later pass only adds load to an
    /// account that is already limited, and keeps the client from its own
    /// answer. Other bindings still fail over; nothing is cooled for other
    /// clients (`client_login_failure_is_per_client`).
    pub fn mark_account_rate_limited(
        &mut self,
        name: &str,
        account_ref: Option<&str>,
        now: Instant,
    ) {
        let state = self
            .ledger
            .entry((name.to_string(), account_ref.map(str::to_string)))
            .or_insert(SurvivorState {
                dead: false,
                dead_reason: None,
                eligible_at: now,
            });
        state.dead = true;
        state.dead_reason = Some(SkipReason::RequestDead {
            status: 429,
            cause: RequestDeadCause::AccountRateLimited,
        });
        state.eligible_at = now;
    }

    /// Decide what happens after a completed pass.
    pub fn inter_pass_decision(
        &self,
        policy: &RetryPolicy,
        providers: &[ProviderEntry],
        now: Instant,
    ) -> PassDecision {
        if !policy.enabled
            || !self.idempotent_replay_allowed
            || self.ambiguous_acceptance
            || self.pass >= policy.max_passes
        {
            return PassDecision::Exhausted;
        }
        if now.saturating_duration_since(self.started) >= policy.deadline {
            return PassDecision::Exhausted;
        }
        let earliest_live = providers
            .iter()
            .filter_map(|entry| {
                self.ledger
                    .get(&(entry.name.clone(), entry.account_ref.clone()))
                    .filter(|state| !state.dead)
                    .map(|state| state.eligible_at)
            })
            .min();
        let Some(earliest_live) = earliest_live else {
            // No live survivors: every candidate is dead for this request.
            return PassDecision::EarlyAbort;
        };
        // Abort-before-sleep: when the earliest schedulable moment reaches the
        // deadline end minus the floor, waiting is pure latency — terminate now.
        let floor = Duration::from_secs(2);
        let Some(latest_useful) = (self.started + policy.deadline).checked_sub(floor) else {
            return PassDecision::Exhausted;
        };
        if earliest_live >= latest_useful {
            return PassDecision::EarlyAbort;
        }
        let wait = earliest_live
            .saturating_duration_since(now)
            .min(latest_useful.saturating_duration_since(now));
        PassDecision::Continue(wait)
    }

    pub fn advance_pass(&mut self) {
        self.pass += 1;
    }
}

/// Terminal `Retry-After` for the all-providers-failed envelope:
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

/// Cross-request quota-cooldown TTL decision (§4.4): when honoring is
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
            non_retryable: false,
            status,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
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
            let mut controller = RetryController::new();
            let mut entry = entry_template();
            entry.name = "dead-binding".into();
            entry.account_ref = Some("account-a".into());
            let now = controller.started();
            controller.record_failure(
                &policy(),
                &entry.name,
                entry.account_ref.as_deref(),
                &failure(status, retry_after, quota),
                now,
                0.0,
            );
            controller.advance_pass();
            assert!(controller.observe_dead_skip(&entry));
            let mut sibling = entry.clone();
            sibling.account_ref = Some("account-b".into());
            assert!(
                !controller.observe_dead_skip(&sibling),
                "deadness is account scoped"
            );
            assert!(
                controller.take_terminal_skips().is_none(),
                "no record without an actual terminal attempt"
            );
            controller.advance_pass();
            assert!(controller.observe_dead_skip(&entry));
            controller.note_terminal_attempt(FollowedBy::Exhausted);
            let (skips, disposition) = controller.take_terminal_skips().unwrap();
            assert_eq!(
                skips.len(),
                1,
                "later passes must not duplicate a dead binding"
            );
            assert_eq!(skips[0].pass, 2, "retain the first actual skip pass");
            assert_eq!(skips[0].reason, SkipReason::RequestDead { status, cause });
            assert_eq!(disposition, FollowedBy::Exhausted);
            assert!(
                controller.take_terminal_skips().unwrap().0.is_empty(),
                "emission consumes deferred records"
            );
        }
        let mut controller = RetryController::new();
        let mut entry = entry_template();
        entry.name = "waiting-binding".into();
        let now = controller.started();
        controller.record_failure(
            &policy(),
            &entry.name,
            None,
            &failure(429, Some(10), false),
            now,
            0.0,
        );
        controller.advance_pass();
        assert!(!controller.is_due(&entry.name, None, now));
        assert!(
            !controller.observe_dead_skip(&entry),
            "a live waiting provider is not dead"
        );
        controller.note_terminal_attempt(FollowedBy::Exhausted);
        assert!(controller.take_terminal_skips().unwrap().0.is_empty());
    }

    #[test]
    fn provisional_no_attempt_never_overwrites_a_real_terminal_attempt() {
        let mut provisional = RetryController::new();
        provisional.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        provisional.note_terminal_disposition_if_absent(FollowedBy::Retried);
        assert_eq!(
            provisional.take_terminal_skips().unwrap().1,
            FollowedBy::NoAttempt
        );

        let mut attempted = RetryController::new();
        attempted.note_terminal_disposition_if_absent(FollowedBy::NoAttempt);
        attempted.note_terminal_attempt(FollowedBy::Exhausted);
        assert_eq!(
            attempted.take_terminal_skips().unwrap().1,
            FollowedBy::Exhausted
        );
    }

    #[test]
    fn deferred_preflight_context_skip_retains_decision_pass() {
        let mut controller = RetryController::new();
        let mut entry = entry_template();
        entry.name = "preflight-small".into();
        let excluded = ExcludedBindings {
            context: vec![(
                entry,
                SkipReason::ContextTooSmall {
                    limit: 256,
                    limit_source: Default::default(),
                    estimated: 128,
                    output_reserve: 300,
                    method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
                    confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
                    basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                    effective_transport: crate::context_gate::ContextTransport::Unknown,
                },
            )],
            ..Default::default()
        };

        controller.defer_resolution_skips(&excluded, 1);
        controller.advance_pass();
        controller.note_terminal_attempt(FollowedBy::Exhausted);

        let (skips, disposition) = controller.take_terminal_skips().unwrap();
        assert_eq!(disposition, FollowedBy::Exhausted);
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 1);
    }

    #[test]
    fn invalid_request_drains_only_context_skips_and_preserves_real_disposition() {
        let mut controller = RetryController::new();
        let mut context_entry = entry_template();
        context_entry.name = "context".into();
        let mut scheduled_entry = entry_template();
        scheduled_entry.name = "scheduled".into();
        let excluded = ExcludedBindings {
            time_window: vec![scheduled_entry],
            context: vec![(
                context_entry,
                SkipReason::ContextTooSmall {
                    limit: 256,
                    limit_source: Default::default(),
                    estimated: 128,
                    output_reserve: 300,
                    method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
                    confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
                    basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                    effective_transport: crate::context_gate::ContextTransport::Unknown,
                },
            )],
            ..Default::default()
        };
        controller.defer_resolution_skips(&excluded, 1);
        controller.note_terminal_attempt(FollowedBy::Exhausted);

        let (skips, disposition) = controller
            .take_context_skips_for_invalid_request()
            .expect("context skip should be drained");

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
        let mut controller = RetryController::new();
        let mut entry = entry_template();
        entry.name = "same-binding".into();
        let first_reason = SkipReason::ContextTooSmall {
            limit: 256,
            limit_source: Default::default(),
            estimated: 128,
            output_reserve: 300,
            method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
            confidence: crate::context_gate::ContextEstimateConfidence::TokenizerUncertain,
            basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
            effective_transport: crate::context_gate::ContextTransport::Unknown,
        };
        controller.defer_context_skips(&[(entry.clone(), first_reason)], 1);
        controller.advance_pass();
        controller.defer_context_skips(
            &[(
                entry,
                SkipReason::ContextTooSmall {
                    limit: 256,
                    limit_source: Default::default(),
                    estimated: 96,
                    output_reserve: 300,
                    method: crate::context_gate::ContextEstimateMethod::ParsedCompactJsonBytesDiv4,
                    confidence:
                        crate::context_gate::ContextEstimateConfidence::TokenizerAndMediaUncertain,
                    basis: crate::context_gate::ContextGateBasis::ExplicitOutputReserve,
                    effective_transport: crate::context_gate::ContextTransport::Unknown,
                },
            )],
            2,
        );
        controller.note_terminal_attempt(FollowedBy::Exhausted);

        let (skips, _) = controller.take_terminal_skips().unwrap();
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].pass, 1);
        assert_eq!(skips[0].reason, first_reason);
    }

    #[test]
    fn mark_dead_for_request_is_scoped_to_this_controller() {
        let now = Instant::now();
        let mut controller = RetryController::new();
        assert!(!controller.is_dead("binding", None));
        controller.mark_dead_for_request("binding", Some("acct"), now);
        assert!(controller.is_dead("binding", Some("acct")));
        assert!(!controller.is_dead("binding", None), "account-scoped key");
        assert!(!controller.is_dead("other", Some("acct")));
        // A fresh controller (the next request) is unaffected — the mark
        // dies with the request that made it.
        assert!(!RetryController::new().is_dead("binding", Some("acct")));
        // The mark survives an interleaved record_failure of a survivable
        // class for a DIFFERENT binding only; for the same binding, dead
        // stays dead (record_failure of a non-dead class resets dead — the
        // floor never co-occurs with a later record_failure for the same
        // binding because the 400 advances past it immediately).
        controller.record_failure(
            &policy(),
            "sibling",
            None,
            &failure(500, None, false),
            now,
            0.0,
        );
        assert!(controller.is_dead("binding", Some("acct")));
        assert!(!controller.is_dead("sibling", None));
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
        let mut controller = RetryController::new();
        let now = Instant::now();
        for status in [401u16, 402, 403] {
            controller.record_failure(
                &policy(),
                "p",
                None,
                &failure(status, None, false),
                now,
                0.0,
            );
            assert!(controller.is_dead("p", None), "{status} must be dead");
        }
    }

    #[test]
    fn quota_without_header_is_dead_and_quota_with_fitting_header_is_not() {
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.record_failure(&policy(), "p", None, &failure(429, None, true), now, 0.0);
        assert!(
            controller.is_dead("p", None),
            "header-less quota must be dead"
        );

        let mut controller = RetryController::new();
        controller.record_failure(&policy(), "p", None, &failure(429, Some(2), true), now, 0.0);
        assert!(
            !controller.is_dead("p", None),
            "quota with a short honored Retry-After earns an in-request wait"
        );
    }

    #[test]
    fn raw_retry_after_exceeding_budget_is_dead_for_any_status() {
        let mut controller = RetryController::new();
        let now = Instant::now();
        // Plain 429 (no quota phrases) with a huge header: dead via the raw rule.
        controller.record_failure(
            &policy(),
            "p",
            None,
            &failure(429, Some(3600), false),
            now,
            0.0,
        );
        assert!(controller.is_dead("p", None));
        // Same for a 503.
        let mut controller = RetryController::new();
        controller.record_failure(
            &policy(),
            "p",
            None,
            &failure(503, Some(3600), false),
            now,
            0.0,
        );
        assert!(controller.is_dead("p", None));
    }

    #[test]
    fn transient_failures_and_short_retries_are_never_dead() {
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.record_failure(&policy(), "p", None, &failure(500, None, false), now, 0.0);
        controller.record_failure(
            &policy(),
            "p",
            None,
            &failure(429, Some(2), false),
            now,
            0.0,
        );
        // Transport-style mechanical failures (status 0, From<String> default).
        controller.record_failure(&policy(), "p", None, &failure(0, None, false), now, 0.0);
        assert!(!controller.is_dead("p", None));
    }

    #[test]
    fn disabled_honoring_never_consumes_the_header() {
        let mut policy_ = policy();
        policy_.honor_retry_after = false;
        let mut controller = RetryController::new();
        let now = Instant::now();
        // Header-bearing quota behaves like header-less under honor=false.
        controller.record_failure(&policy_, "p", None, &failure(429, Some(2), true), now, 0.0);
        assert!(controller.is_dead("p", None));
        // With honoring off the header is never consumed anywhere: a
        // large-header 429 is NOT dead — it is re-probed with exponential
        // backoff only (plan §4.1 explicit-distrust semantics).
        let mut controller = RetryController::new();
        controller.record_failure(
            &policy_,
            "p",
            None,
            &failure(429, Some(3600), false),
            now,
            0.0,
        );
        assert!(!controller.is_dead("p", None));
        let mut controller = RetryController::new();
        controller.record_failure(
            &policy_,
            "p",
            None,
            &failure(429, Some(30), false),
            now,
            0.0,
        );
        assert!(!controller.is_dead("p", None));
    }

    #[test]
    fn account_ref_keys_are_distinct() {
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.record_failure(
            &policy(),
            "p",
            Some("a"),
            &failure(429, None, true),
            now,
            0.0,
        );
        assert!(controller.is_dead("p", Some("a")));
        assert!(!controller.is_dead("p", Some("b")));
        assert!(!controller.is_dead("p", None));
    }

    // ── pass decisions ──

    #[test]
    fn early_abort_when_every_survivor_is_dead() {
        let policy_ = policy();
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.record_failure(&policy(), "p", None, &failure(429, None, true), now, 0.0);
        let providers = [ProviderEntry {
            name: "p".into(),
            account_ref: None,
            ..entry_template()
        }];
        assert_eq!(
            controller.inter_pass_decision(&policy_, &providers, now),
            PassDecision::EarlyAbort
        );
    }

    #[test]
    fn abort_before_sleep_when_earliest_eligible_reaches_deadline_end() {
        let mut policy_ = policy();
        policy_.deadline = Duration::from_secs(10);
        let mut controller = RetryController::new();
        let started = controller.started();
        // Failure at start with honored wait of 9s: deadline end − floor(2s)
        // = started+8s < started+9s ⇒ abort now instead of sleeping.
        controller.record_failure(
            &policy_,
            "p",
            None,
            &failure(429, Some(9), false),
            started,
            0.0,
        );
        let providers = [ProviderEntry {
            name: "p".into(),
            account_ref: None,
            ..entry_template()
        }];
        assert_eq!(
            controller.inter_pass_decision(&policy_, &providers, started),
            PassDecision::EarlyAbort
        );
    }

    #[test]
    fn exhausted_when_passes_or_deadline_run_out() {
        let mut policy_ = policy();
        policy_.max_passes = 2;
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.advance_pass();
        controller.advance_pass();
        assert_eq!(controller.pass(), 3);
        let providers = [ProviderEntry {
            name: "p".into(),
            account_ref: None,
            ..entry_template()
        }];
        assert_eq!(
            controller.inter_pass_decision(&policy_, &providers, now),
            PassDecision::Exhausted
        );
        // Deadline consumed.
        let mut policy_ = policy();
        policy_.deadline = Duration::from_secs(1);
        let controller = RetryController::new();
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(
            controller.inter_pass_decision(&policy_, &providers, Instant::now()),
            PassDecision::Exhausted
        );
        // Kill switch disabled.
        let mut policy_ = policy();
        policy_.enabled = false;
        let controller = RetryController::new();
        assert_eq!(
            controller.inter_pass_decision(&policy_, &providers, Instant::now()),
            PassDecision::Exhausted
        );
    }

    #[test]
    fn continue_sleeps_to_earliest_survivor_clamped_to_floor_margin() {
        let policy_ = policy();
        let mut controller = RetryController::new();
        let started = controller.started();
        // Two survivors: p1 due in 1s, p2 in 5s ⇒ wait ≈ 1s (earliest).
        controller.record_failure(
            &policy(),
            "p1",
            None,
            &failure(429, Some(1), false),
            started,
            0.0,
        );
        controller.record_failure(
            &policy(),
            "p2",
            None,
            &failure(429, Some(5), false),
            started,
            0.0,
        );
        let providers = [
            ProviderEntry {
                name: "p1".into(),
                account_ref: None,
                ..entry_template()
            },
            ProviderEntry {
                name: "p2".into(),
                account_ref: None,
                ..entry_template()
            },
        ];
        match controller.inter_pass_decision(&policy_, &providers, started) {
            PassDecision::Continue(wait) => {
                assert!(
                    wait <= Duration::from_secs(1),
                    "earliest survivor wins: {wait:?}"
                );
                assert!(
                    wait >= Duration::from_millis(500),
                    "honored ≥ exp(500ms): {wait:?}"
                );
            }
            other => panic!("expected Continue, got {other:?}"),
        }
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
        let mut controller = RetryController::new();
        let now = Instant::now();
        controller.record_failure(
            &policy(),
            "p",
            None,
            &failure(429, Some(2), false),
            now,
            0.2,
        );
        let high = controller
            .ledger
            .get(&("p".to_string(), None))
            .unwrap()
            .eligible_at;
        let mut controller = RetryController::new();
        controller.record_failure(
            &policy(),
            "p",
            None,
            &failure(429, Some(2), false),
            now,
            -0.2,
        );
        let low = controller
            .ledger
            .get(&("p".to_string(), None))
            .unwrap()
            .eligible_at;
        assert_eq!(high - now, Duration::from_millis(2200), "2s honored +10%");
        assert_eq!(low - now, Duration::from_millis(1800), "2s honored -10%");
    }

    #[test]
    fn from_config_clamps_hostile_magnitudes() {
        let config = UpstreamRetryConfig {
            max_passes: u32::MAX,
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
        let mut controller = RetryController::new();
        controller.record_failure(
            &policy_,
            "p",
            None,
            &failure(429, Some(u64::MAX), true),
            now,
            0.2,
        );
        let _ = controller.inter_pass_decision(&policy_, &[entry_template()], Instant::now());
        assert_eq!(policy_.max_passes, MAX_RETRY_PASSES);
        assert_eq!(
            policy_.deadline,
            Duration::from_secs(MAX_RETRY_DEADLINE_SECS)
        );
        assert_eq!(policy_.backoff_max, Duration::from_millis(MAX_BACKOFF_MS));
        assert_eq!(
            policy_.retry_after_cap,
            Duration::from_secs(MAX_RETRY_AFTER_CAP_SECS)
        );
        assert_eq!(policy_.quota_cooldown_cap_secs, MAX_QUOTA_COOLDOWN_CAP_SECS);
    }

    #[test]
    fn non_idempotent_or_ambiguous_acceptance_refuses_retry_passes() {
        let mut controller = RetryController::new();
        let entry = entry_template();
        let now = controller.started();
        controller.record_failure(
            &policy(),
            &entry.name,
            None,
            &failure(503, None, false),
            now,
            0.0,
        );
        assert!(matches!(
            controller.inter_pass_decision(&policy(), std::slice::from_ref(&entry), now),
            PassDecision::Continue(_)
        ));
        controller.set_idempotent_replay_allowed(false);
        assert_eq!(
            controller.inter_pass_decision(&policy(), std::slice::from_ref(&entry), now),
            PassDecision::Exhausted
        );
        controller.set_idempotent_replay_allowed(true);
        controller.mark_ambiguous_acceptance();
        assert_eq!(
            controller.inter_pass_decision(&policy(), &[entry], now),
            PassDecision::Exhausted
        );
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

    #[test]
    fn permanent_refusals_and_deferred_pool_cooldowns_eliminate_zero_spin_and_retry_waste() {
        let now = Instant::now();
        let mut controller = RetryController::new();
        let non_retryable = UpstreamFailure {
            non_retryable: true,
            ..failure(0, None, false)
        };
        let mut oauth_entry = entry_template();
        oauth_entry.name = "oauth-refused".into();
        controller.record_failure(&policy(), "oauth-refused", None, &non_retryable, now, 0.0);
        assert!(
            controller.is_dead("oauth-refused", None),
            "permanent local OAuth/auth refusal (status: 0, non_retryable: true) must mark binding dead in pass 1"
        );
        assert_eq!(
            controller.inter_pass_decision(&policy(), &[oauth_entry], now),
            PassDecision::EarlyAbort,
            "dead binding must abort immediately rather than burning retry passes"
        );

        let mut pool_ctrl = RetryController::new();
        let mut entry = entry_template();
        entry.name = "pool-binding".into();
        let expiry = now + Duration::from_millis(80);
        pool_ctrl.defer_until("pool-binding", None, expiry);
        match pool_ctrl.inter_pass_decision(&policy(), &[entry], now) {
            PassDecision::Continue(wait) => assert!(
                wait > Duration::ZERO,
                "deferred all-keys-cooling pool must yield positive sleep duration, never 0ms spin: {wait:?}"
            ),
            other => panic!("expected Continue(wait > 0), got {other:?}"),
        }
    }

    fn entry_template() -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: String::new(),
            endpoint: String::new(),
            api_key: String::new(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority: 1,
            model: String::new(),
            chatgpt_subscription: false,
            claude_subscription_endpoint: false,
            account_ref: None,
            time_schedule: None,
            thinking_profile: None,
            transparent_forward: false,
            thinking_wire: None,
            output_limit: None,
            native_thinking_budgets: false,
            thinking_rounding: Default::default(),
            post_quantum_key_exchange: None,
            session_header: None,
            parameter_overrides: None,
        }
    }
}
