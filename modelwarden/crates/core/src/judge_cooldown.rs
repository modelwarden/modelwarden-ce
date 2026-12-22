//! Judge provider per-slot circuit breaker & rate-limit backoff store
//! (plan `judge-chain-self-healing` T11, hardened by Antinomy #002 Neutral B).
//!
//! Each `(endpoint, model)` slot maintains an independent bounded circuit
//! breaker (`Closed -> Open -> single-flight Half-Open`) plus a separate
//! rate-limit backoff state (429s never feed the doom breaker):
//!
//! - **Doom breaker (provider health failures: transport/timeout/5xx/401-403/404-405):**
//!   After [`DOOM_THRESHOLD`] consecutive health failures within
//!   [`DOOM_STREAK_WINDOW_SECS`] (preserving single cold-start tolerance), the
//!   slot transitions to `Open` with a short jittered window
//!   (`15s -> 30s -> 60s -> 120s -> 240s -> 300s`, capped at [`COOLDOWN_MAX_SECS`]).
//!   When `now >= until`, the slot enters `HalfOpenReady`, and exactly **one**
//!   caller atomically acquires a RAII `Drop`-safe [`HalfOpenPermit`] to run a
//!   single recovery probe (`max_retries = 0`, `self_consistency = off`,
//!   timeout `<= 15s`). Concurrent callers arriving while that probe is in
//!   flight skip immediately (`HalfOpenProbing`). Dropping the permit without
//!   recording a verdict or failure releases the Half-Open slot automatically,
//!   so a cancelled or panicked probe can never wedge a slot permanently.
//! - **Rate-limit backoff (HTTP 429 / structured rate-limit responses):**
//!   Never trips the doom breaker. Honors `Retry-After` clamped to
//!   `[5s, 900s]`, or after [`THROTTLE_STREAK`] 429s in [`THROTTLE_WINDOW_SECS`]
//!   backs off `60s -> 120s -> 240s -> 480s -> 900s`. Fresh 429 feedback during
//!   an active backoff extends `until` rather than being discarded.
//! - **Fail-closed vs. `on_error == "allow"` anti-bypass guardrail:**
//!   Under [`BreakerPolicy::FailClosed`] (`on_error != "allow"`), an all-Open
//!   chain (including 1-slot BYO configs and `fallback_on_error: false`) fast-
//!   fails in `<1 ms` into fail-closed arbitration (`Deny`/`Ask`) until a slot's
//!   short Open window expires for a Half-Open probe. Under
//!   [`BreakerPolicy::FailOpenNoAllOpenBypass`] (`on_error == "allow"`), Open
//!   slots are still skipped when a healthy backup exists, but when NO runnable
//!   slot remains the chain refuses to hold a zero-probe fail-open bypass window
//!   and probes instead.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// First Open window duration once [`DOOM_THRESHOLD`] consecutive provider
/// health failures occur (`15s -> 30s -> 60s -> 120s -> 240s -> 300s`).
pub const COOLDOWN_BASE_SECS: i64 = 15;
/// Upper bound for repeated-doom Open windows (5 minutes).
pub const COOLDOWN_MAX_SECS: i64 = 5 * 60;
/// Lower bound for jittered Open windows.
pub const COOLDOWN_MIN_SECS: i64 = 5;
/// Symmetric bounded jitter percentage (±10%) applied to Open windows so
/// simultaneous outages do not synchronize Half-Open probes.
pub const COOLDOWN_JITTER_PCT: i64 = 10;
/// Consecutive provider health failures required before a slot opens.
pub const DOOM_THRESHOLD: u32 = 2;
/// Failures this far apart are not a streak (owner 2026-10-14: distinguish a
/// single cold start from persistent failure).
pub const DOOM_STREAK_WINDOW_SECS: i64 = 5 * 60;

/// Rate-limited answers within [`THROTTLE_WINDOW_SECS`] after which a slot
/// backs off.
pub const THROTTLE_STREAK: u32 = 3;
/// The span [`THROTTLE_STREAK`] rate-limited answers must fall in.
pub const THROTTLE_WINDOW_SECS: i64 = 5 * 60;
/// First rate-limit backoff; each further one with no answer in between doubles it.
pub const THROTTLE_BASE_SECS: i64 = 60;
/// Minimum honoured `Retry-After` backoff duration (`Retry-After.clamp(5s, 900s)`).
pub const THROTTLE_RETRY_AFTER_MIN_SECS: i64 = 5;
/// Longest rate-limit backoff, and the most of a provider's `Retry-After` honoured.
pub const THROTTLE_MAX_SECS: i64 = 15 * 60;

/// Maximum per-request timeout for a Half-Open recovery probe (`min(timeout_ms, 15s)`).
pub const HALF_OPEN_PROBE_MAX_TIMEOUT_MS: u64 = 15_000;

/// Scoped cooldown key: `(endpoint, model, account_scope)` so distinct
/// accounts targeting the same `(endpoint, model)` (e.g. ChatGPT Plus vs
/// ChatGPT Free) maintain completely independent circuit breakers and
/// rate-limit backoffs.
pub type ScopedCooldownKey = (String, String, String);

type CooldownKey = ScopedCooldownKey;

/// How chain planning treats an all-Open chain (no `Closed` or `HalfOpenReady`
/// slot in play).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerPolicy {
    /// Fail-closed (`on_error != "allow"`): honor Open short-circuiting even on
    /// 1-slot chains or total chain outages, fast-failing into fail-closed
    /// arbitration until a slot's short Open window expires for a single-flight
    /// Half-Open probe.
    FailClosed,
    /// Fail-open (`on_error == "allow"`): skip Open slots whenever a healthy or
    /// Half-Open-ready backup exists, but NEVER hold a zero-probe Open bypass
    /// window when no runnable slot remains (Skeptic anti-DoS-to-bypass guard).
    FailOpenNoAllOpenBypass,
}

impl BreakerPolicy {
    /// Derive the breaker policy from `ModelWardenConfig::on_error`.
    pub fn from_on_error(on_error: &str) -> Self {
        if on_error == "allow" {
            Self::FailOpenNoAllOpenBypass
        } else {
            Self::FailClosed
        }
    }
}

/// Observable circuit-breaker state for one `(endpoint, model)` slot at `now`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotCircuitState {
    /// Normal operation: slot accepts traffic freely.
    Closed,
    /// Short-circuited until `until` epoch seconds. `throttled` is `true` when
    /// the active open window is due to 429 rate-limit backoff rather than doom.
    Open { until: i64, throttled: bool },
    /// Open window elapsed (`now >= until`); ready for one caller to acquire
    /// the single-flight [`HalfOpenPermit`].
    HalfOpenReady { throttled: bool },
    /// One caller currently holds the single-flight [`HalfOpenPermit`]; all
    /// concurrent callers skip immediately.
    HalfOpenProbing { throttled: bool },
}

/// One planned chain position for the failover drivers ([`Self::index`] into
/// the caller's provider list) plus its forced-attempt flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainSlot {
    /// Index into the caller's `(endpoint, model)` provider list.
    pub index: usize,
    /// Attempt this slot even while Open. ONLY ever set under
    /// [`BreakerPolicy::FailOpenNoAllOpenBypass`] (`on_error == "allow"`) when
    /// every slot in play is Open/probing, preventing an attacker from
    /// triggering a zero-probe fail-open bypass.
    pub ignore_cooling: bool,
}

/// Result of atomically attempting to enter a judge slot.
#[derive(Debug)]
pub enum SlotAcquisition<'a> {
    /// Slot is `Closed` (or explicitly bypassing Open under `ignore_cooling`).
    Proceed,
    /// Slot transitioned from expired `Open` into single-flight `HalfOpen`.
    /// Caller MUST hold this permit for the probe's duration and execute with
    /// `max_retries = 0`, `self_consistency = off`, and timeout
    /// `<= HALF_OPEN_PROBE_MAX_TIMEOUT_MS`.
    HalfOpenProbe(HalfOpenPermit<'a>),
    /// Slot is currently `Open` or another caller already holds the single-flight
    /// Half-Open probe: skip immediately with zero outbound requests.
    Skip {
        until: Option<i64>,
        throttled: bool,
        half_open_busy: bool,
    },
}

/// RAII Drop-safe single-flight lease for a Half-Open recovery probe.
///
/// Dropping this permit without calling [`JudgeCooldownStore::record_success`],
/// [`JudgeCooldownStore::record_doom`], or [`JudgeCooldownStore::record_rate_limited`]
/// releases the slot's Half-Open lease automatically so a cancelled, timed-out,
/// or panicked probe can NEVER wedge the slot permanently.
#[derive(Debug)]
pub struct HalfOpenPermit<'a> {
    store: &'a JudgeCooldownStore,
    endpoint: String,
    model: String,
    account_scope: String,
    lease_id: u64,
    released: bool,
}

impl HalfOpenPermit<'_> {
    /// Monotonic lease token identifying this Half-Open probe acquisition.
    pub fn lease_id(&self) -> u64 {
        self.lease_id
    }

    /// Explicitly release this Half-Open permit early.
    pub fn release(mut self) {
        self.released = true;
        self.store.release_half_open_lease(
            &self.endpoint,
            &self.model,
            &self.account_scope,
            self.lease_id,
        );
    }
}

impl Drop for HalfOpenPermit<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.store.release_half_open_lease(
                &self.endpoint,
                &self.model,
                &self.account_scope,
                self.lease_id,
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CooldownEntry {
    consecutive_dooms: u32,
    /// Epoch seconds when the current Open window expires.
    until: i64,
    /// Epoch seconds of the latest health failure.
    last_doom: i64,
}

/// A `Retry-After` header's value as seconds from `now` (review #27319):
/// delta-seconds, or an HTTP-date. None for any other text, for zero seconds
/// and for a date not after `now`: none of them starts a backoff. A number
/// too large to read is the longest backoff's, as any above it is.
pub fn parse_retry_after(value: &str, now: i64) -> Option<u64> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(value.parse::<u64>().unwrap_or(u64::MAX)).filter(|secs| *secs > 0);
    }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    u64::try_from(date.timestamp().saturating_sub(now))
        .ok()
        .filter(|secs| *secs > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ThrottleEntry {
    /// The latest rate-limited answers before this one since the slot last
    /// answered or backed off, newest first.
    recent: [Option<i64>; THROTTLE_STREAK as usize - 1],
    /// Epoch seconds of the latest rate-limited answer counted.
    last: i64,
    /// Epoch seconds when the current backoff ends (0: none started).
    until: i64,
    /// Backoffs since the slot last answered; the next one doubles.
    backoffs: u32,
}

impl ThrottleEntry {
    fn fresh(now: i64) -> Self {
        Self {
            recent: [None; THROTTLE_STREAK as usize - 1],
            last: now,
            until: 0,
            backoffs: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SlotState {
    doom: Option<CooldownEntry>,
    throttle: Option<ThrottleEntry>,
    /// Active monotonic lease token when a single-flight Half-Open probe is running.
    half_open_lease: Option<u64>,
}

/// Deterministic symmetric bounded jitter (±[`COOLDOWN_JITTER_PCT`]%) derived
/// from `(endpoint, model, consecutive_dooms, now)` so distinct slots spread
/// recovery probes without global RNG contention or non-determinism.
fn jittered_cooldown_duration(
    endpoint: &str,
    model: &str,
    consecutive_dooms: u32,
    now: i64,
    base_duration: i64,
) -> i64 {
    let max_jitter = (base_duration * COOLDOWN_JITTER_PCT / 100).max(1);
    let span = (2 * max_jitter + 1) as u64;
    // FNV-1a + SplitMix64 finalizer over slot identity, step, and timestamp.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in endpoint
        .bytes()
        .chain(std::iter::once(0xff))
        .chain(model.bytes())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= (u64::from(consecutive_dooms)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    hash ^= (now as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^= hash >> 31;

    let offset = (hash % span) as i64 - max_jitter;
    base_duration
        .saturating_add(offset)
        .clamp(COOLDOWN_MIN_SECS, COOLDOWN_MAX_SECS)
}

/// Thread-safe per-slot judge circuit-breaker & throttle registry.
#[derive(Debug, Default)]
pub struct JudgeCooldownStore {
    slots: Mutex<BTreeMap<CooldownKey, SlotState>>,
    next_lease_id: AtomicU64,
}

/// Process-wide single cooldown/breaker registry (mirrors
/// [`crate::judge_learning::global_learned_store`]).
pub fn global_cooldown_store() -> &'static JudgeCooldownStore {
    static STORE: std::sync::OnceLock<JudgeCooldownStore> = std::sync::OnceLock::new();
    STORE.get_or_init(JudgeCooldownStore::new)
}

impl JudgeCooldownStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lock the slot registry, clearing any in-flight `half_open_lease` on
    /// poison recovery so a panic while holding the lock cannot wedge slots.
    fn lock_slots(&self) -> std::sync::MutexGuard<'_, BTreeMap<CooldownKey, SlotState>> {
        match self.slots.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                for slot in guard.values_mut() {
                    slot.half_open_lease = None;
                }
                guard
            }
        }
    }

    fn prune_stale_locked(slots: &mut BTreeMap<CooldownKey, SlotState>, now: i64) {
        slots.retain(|_, slot| {
            if slot.half_open_lease.is_some() {
                return true;
            }
            let doom_active = slot.doom.is_some_and(|entry| {
                entry.until > now || now.saturating_sub(entry.last_doom) <= DOOM_STREAK_WINDOW_SECS
            });
            let throttle_active = slot.throttle.is_some_and(|entry| {
                entry.until > now
                    || now.saturating_sub(entry.last) <= THROTTLE_MAX_SECS + THROTTLE_WINDOW_SECS
            });
            doom_active || throttle_active
        });
    }

    /// Drop stale slots whose doom streak and rate-limit windows have expired
    /// and which hold no active Half-Open lease.
    pub fn prune_stale(&self, now: i64) {
        let mut slots = self.lock_slots();
        Self::prune_stale_locked(&mut slots, now);
    }

    fn key(endpoint: &str, model: &str, account_scope: &str) -> CooldownKey {
        (
            endpoint.to_string(),
            model.to_string(),
            account_scope.to_string(),
        )
    }

    /// Base (pre-jitter) Open window duration for `consecutive_dooms`:
    /// `15s -> 30s -> 60s -> 120s -> 240s -> 300s`.
    pub fn base_duration_for(consecutive_dooms: u32) -> i64 {
        let doublings = consecutive_dooms.saturating_sub(DOOM_THRESHOLD).min(30);
        COOLDOWN_BASE_SECS
            .saturating_mul(1i64 << doublings)
            .min(COOLDOWN_MAX_SECS)
    }

    fn slot_state_inner(slot: Option<&SlotState>, now: i64) -> SlotCircuitState {
        let Some(slot) = slot else {
            return SlotCircuitState::Closed;
        };
        let doom_tripped = slot
            .doom
            .filter(|entry| entry.consecutive_dooms >= DOOM_THRESHOLD);
        let throttle_tripped = slot.throttle.filter(|entry| {
            entry.until > 0
                && now.saturating_sub(entry.last) <= THROTTLE_MAX_SECS + THROTTLE_WINDOW_SECS
        });

        let doom_open_until = doom_tripped
            .map(|entry| entry.until)
            .filter(|until| *until > now);
        let throttle_open_until = throttle_tripped
            .map(|entry| entry.until)
            .filter(|until| *until > now);

        match (doom_open_until, throttle_open_until) {
            (Some(doom_until), Some(throttle_until)) => SlotCircuitState::Open {
                until: doom_until.max(throttle_until),
                throttled: false,
            },
            (Some(doom_until), None) => SlotCircuitState::Open {
                until: doom_until,
                throttled: false,
            },
            (None, Some(throttle_until)) => SlotCircuitState::Open {
                until: throttle_until,
                throttled: true,
            },
            (None, None) => {
                if doom_tripped.is_some() || throttle_tripped.is_some() {
                    let throttled = doom_tripped.is_none();
                    if slot.half_open_lease.is_some() {
                        SlotCircuitState::HalfOpenProbing { throttled }
                    } else {
                        SlotCircuitState::HalfOpenReady { throttled }
                    }
                } else {
                    SlotCircuitState::Closed
                }
            }
        }
    }

    /// Inspect the current circuit-breaker state for an unscoped slot at `now`.
    pub fn circuit_state(&self, endpoint: &str, model: &str, now: i64) -> SlotCircuitState {
        self.circuit_state_scoped(endpoint, model, "", now)
    }

    /// Inspect the current circuit-breaker state for a scoped
    /// `(endpoint, model, account_scope)` slot at `now`.
    pub fn circuit_state_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
    ) -> SlotCircuitState {
        let slots = self.lock_slots();
        Self::slot_state_inner(slots.get(&Self::key(endpoint, model, account_scope)), now)
    }

    /// Atomically acquire permission to attempt an unscoped slot at `now`.
    pub fn try_acquire_slot(
        &self,
        endpoint: &str,
        model: &str,
        now: i64,
        ignore_cooling: bool,
    ) -> SlotAcquisition<'_> {
        self.try_acquire_slot_scoped(endpoint, model, "", now, ignore_cooling)
    }

    /// Atomically acquire permission to attempt a scoped
    /// `(endpoint, model, account_scope)` slot at `now`.
    pub fn try_acquire_slot_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        ignore_cooling: bool,
    ) -> SlotAcquisition<'_> {
        if ignore_cooling {
            return SlotAcquisition::Proceed;
        }
        let mut slots = self.lock_slots();
        let key = Self::key(endpoint, model, account_scope);
        match Self::slot_state_inner(slots.get(&key), now) {
            SlotCircuitState::Closed => SlotAcquisition::Proceed,
            SlotCircuitState::Open { until, throttled } => SlotAcquisition::Skip {
                until: Some(until),
                throttled,
                half_open_busy: false,
            },
            SlotCircuitState::HalfOpenProbing { throttled } => SlotAcquisition::Skip {
                until: None,
                throttled,
                half_open_busy: true,
            },
            SlotCircuitState::HalfOpenReady { .. } => {
                let lease_id = self
                    .next_lease_id
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                let permit = HalfOpenPermit {
                    store: self,
                    endpoint: endpoint.to_string(),
                    model: model.to_string(),
                    account_scope: account_scope.to_string(),
                    lease_id,
                    released: false,
                };
                if let Some(slot) = slots.get_mut(&key) {
                    slot.half_open_lease = Some(lease_id);
                }
                SlotAcquisition::HalfOpenProbe(permit)
            }
        }
    }

    fn release_half_open_lease(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        lease_id: u64,
    ) {
        let mut slots = self.lock_slots();
        if let Some(slot) = slots.get_mut(&Self::key(endpoint, model, account_scope))
            && slot.half_open_lease == Some(lease_id)
        {
            slot.half_open_lease = None;
        }
    }

    /// Record a provider health failure for an unscoped slot.
    pub fn record_doom(&self, endpoint: &str, model: &str, now: i64) -> Option<i64> {
        self.record_doom_scoped(endpoint, model, "", now)
    }

    /// Record a provider health failure for a scoped `(endpoint, model, account_scope)`
    /// slot. Returns the new Open window expiry when this event crosses
    /// [`DOOM_THRESHOLD`] or extends an existing Open/Half-Open failure streak;
    /// `None` while still below the threshold.
    pub fn record_doom_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
    ) -> Option<i64> {
        self.record_doom_scoped_inner(endpoint, model, account_scope, now, None, false)
    }

    /// Lease-aware variant of [`Self::record_doom_scoped`]: when an active
    /// Half-Open probe lease exists with a different `lease_id`, ignores the
    /// stale failure so it cannot clear or overwrite the newer probe lease.
    pub fn record_doom_scoped_with_lease(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        lease_id: Option<u64>,
    ) -> Option<i64> {
        self.record_doom_scoped_inner(endpoint, model, account_scope, now, lease_id, true)
    }

    fn record_doom_scoped_inner(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        lease_id: Option<u64>,
        enforce_lease: bool,
    ) -> Option<i64> {
        let mut slots = self.lock_slots();
        if slots.len() > 256 {
            Self::prune_stale_locked(&mut slots, now);
        }
        let slot = slots
            .entry(Self::key(endpoint, model, account_scope))
            .or_default();
        if enforce_lease
            && let Some(active) = slot.half_open_lease
            && lease_id != Some(active)
        {
            return None;
        }
        // A Half-Open probe that failed ends its lease and re-opens the slot.
        slot.half_open_lease = None;
        let entry = slot.doom.get_or_insert(CooldownEntry {
            consecutive_dooms: 0,
            until: 0,
            last_doom: now,
        });
        if now.saturating_sub(entry.last_doom) > DOOM_STREAK_WINDOW_SECS {
            entry.consecutive_dooms = 0;
        }
        entry.last_doom = now;
        entry.consecutive_dooms = entry.consecutive_dooms.saturating_add(1);
        if entry.consecutive_dooms >= DOOM_THRESHOLD {
            let base = Self::base_duration_for(entry.consecutive_dooms);
            let duration =
                jittered_cooldown_duration(endpoint, model, entry.consecutive_dooms, now, base);
            entry.until = now.saturating_add(duration);
            Some(entry.until)
        } else {
            None
        }
    }

    /// A successful verdict instantly closes the breaker, clearing doom history,
    /// rate-limit backoff, and any active Half-Open lease.
    pub fn record_success(&self, endpoint: &str, model: &str) {
        self.record_success_scoped(endpoint, model, "");
    }

    /// Scoped [`Self::record_success`] for one `(endpoint, model, account_scope)` slot.
    pub fn record_success_scoped(&self, endpoint: &str, model: &str, account_scope: &str) {
        self.reset_slot_scoped(endpoint, model, account_scope);
    }

    /// Lease-aware variant of [`Self::record_success_scoped`]: when an active
    /// Half-Open probe lease exists with a different `lease_id`, leaves the
    /// slot and its active probe lease intact.
    pub fn record_success_scoped_with_lease(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        lease_id: Option<u64>,
    ) {
        let key = Self::key(endpoint, model, account_scope);
        let mut slots = self.lock_slots();
        if let Some(slot) = slots.get(&key)
            && let Some(active) = slot.half_open_lease
            && lease_id != Some(active)
        {
            return;
        }
        slots.remove(&key);
    }

    /// Reset all breaker, throttle, and Half-Open lease state for every account
    /// scope sharing `(endpoint, model)` (used by dashboard manual reset and
    /// config reload whenever a slot's endpoint, model, or credentials change).
    pub fn reset_slot(&self, endpoint: &str, model: &str) {
        self.clear_endpoint_model(endpoint, model);
    }

    /// Reset all breaker, throttle, and Half-Open lease state for one scoped
    /// `(endpoint, model, account_scope)` slot.
    pub fn reset_slot_scoped(&self, endpoint: &str, model: &str, account_scope: &str) {
        let key = Self::key(endpoint, model, account_scope);
        self.lock_slots().remove(&key);
    }

    /// Clear cooldown, throttle, and Half-Open lease state for every account
    /// scope sharing `(endpoint, model)` (used by dashboard per-model reset).
    pub fn clear_endpoint_model(&self, endpoint: &str, model: &str) {
        self.lock_slots()
            .retain(|(ep, m, _), _| ep != endpoint || m != model);
    }

    /// Record a rate-limited answer (HTTP 429 or structured rate-limit error)
    /// from an unscoped slot at `now`.
    pub fn record_rate_limited(
        &self,
        endpoint: &str,
        model: &str,
        now: i64,
        retry_after_secs: Option<u64>,
    ) -> Option<i64> {
        self.record_rate_limited_scoped(endpoint, model, "", now, retry_after_secs)
    }

    /// Record a rate-limited answer (HTTP 429 or structured rate-limit error)
    /// from a scoped `(endpoint, model, account_scope)` slot at `now`.
    pub fn record_rate_limited_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        retry_after_secs: Option<u64>,
    ) -> Option<i64> {
        self.record_rate_limited_scoped_inner(
            endpoint,
            model,
            account_scope,
            now,
            retry_after_secs,
            None,
            false,
        )
    }

    /// Lease-aware variant of [`Self::record_rate_limited_scoped`]: when an
    /// active Half-Open probe lease exists with a different `lease_id`, leaves
    /// the slot and its active probe lease intact.
    pub fn record_rate_limited_scoped_with_lease(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        retry_after_secs: Option<u64>,
        lease_id: Option<u64>,
    ) -> Option<i64> {
        self.record_rate_limited_scoped_inner(
            endpoint,
            model,
            account_scope,
            now,
            retry_after_secs,
            lease_id,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rate_limited_scoped_inner(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
        retry_after_secs: Option<u64>,
        lease_id: Option<u64>,
        enforce_lease: bool,
    ) -> Option<i64> {
        let mut slots = self.lock_slots();
        if slots.len() > 256 {
            Self::prune_stale_locked(&mut slots, now);
        }
        let slot = slots
            .entry(Self::key(endpoint, model, account_scope))
            .or_default();
        if enforce_lease
            && let Some(active) = slot.half_open_lease
            && lease_id != Some(active)
        {
            return None;
        }
        // A Half-Open probe that hit 429 ends its lease and re-enters backoff.
        slot.half_open_lease = None;
        let entry = slot
            .throttle
            .get_or_insert_with(|| ThrottleEntry::fresh(now));
        if entry.until > now {
            if let Some(secs) = retry_after_secs.filter(|secs| *secs > 0) {
                let clamped = i64::try_from(secs)
                    .unwrap_or(i64::MAX)
                    .clamp(THROTTLE_RETRY_AFTER_MIN_SECS, THROTTLE_MAX_SECS);
                let candidate = now.saturating_add(clamped);
                if candidate > entry.until {
                    entry.until = candidate;
                    entry.last = now;
                    return Some(entry.until);
                }
                return None;
            }
            // A strictly later probe during active backoff (e.g. under
            // `on_error == "allow"`) still got 429: extend from `now` by the
            // active backoff step without runaway-doubling simultaneous bursts.
            if now > entry.last {
                let step = THROTTLE_BASE_SECS
                    .saturating_mul(1i64 << entry.backoffs.saturating_sub(1).min(16))
                    .min(THROTTLE_MAX_SECS);
                let candidate = now.saturating_add(step);
                if candidate > entry.until {
                    entry.until = candidate;
                    entry.last = now;
                    return Some(entry.until);
                }
            }
            return None;
        }

        if now.saturating_sub(entry.last) > THROTTLE_MAX_SECS + THROTTLE_WINDOW_SECS {
            *entry = ThrottleEntry::fresh(now);
        }
        entry.last = now;
        let in_window = 1 + entry
            .recent
            .iter()
            .flatten()
            .filter(|at| now.saturating_sub(**at) <= THROTTLE_WINDOW_SECS)
            .count();
        entry.recent.rotate_right(1);
        entry.recent[0] = Some(now);
        let duration = match retry_after_secs.filter(|secs| *secs > 0) {
            Some(secs) => i64::try_from(secs)
                .unwrap_or(i64::MAX)
                .clamp(THROTTLE_RETRY_AFTER_MIN_SECS, THROTTLE_MAX_SECS),
            None if entry.backoffs > 0 || in_window >= THROTTLE_STREAK as usize => {
                THROTTLE_BASE_SECS
                    .saturating_mul(1i64 << entry.backoffs.min(16))
                    .min(THROTTLE_MAX_SECS)
            }
            None => return None,
        };
        entry.until = now.saturating_add(duration);
        entry.recent = [None; THROTTLE_STREAK as usize - 1];
        entry.backoffs = entry.backoffs.saturating_add(1);
        Some(entry.until)
    }

    /// When the slot's rate-limit backoff ends, if one is running.
    pub fn active_throttle_until(&self, endpoint: &str, model: &str, now: i64) -> Option<i64> {
        self.active_throttle_until_scoped(endpoint, model, "", now)
    }

    /// Scoped [`Self::active_throttle_until`].
    pub fn active_throttle_until_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
    ) -> Option<i64> {
        self.lock_slots()
            .get(&Self::key(endpoint, model, account_scope))
            .and_then(|slot| slot.throttle)
            .map(|entry| entry.until)
            .filter(|until| *until > now)
    }

    pub fn is_cooled(&self, endpoint: &str, model: &str, now: i64) -> bool {
        self.is_cooled_scoped(endpoint, model, "", now)
    }

    pub fn is_cooled_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
    ) -> bool {
        self.active_cooldown_until_scoped(endpoint, model, account_scope, now)
            .is_some()
    }

    /// Remaining doom Open expiry for a slot, if still Open (lazy expiry —
    /// elapsed windows transition to `HalfOpenReady`).
    pub fn active_cooldown_until(&self, endpoint: &str, model: &str, now: i64) -> Option<i64> {
        self.active_cooldown_until_scoped(endpoint, model, "", now)
    }

    /// Scoped [`Self::active_cooldown_until`].
    pub fn active_cooldown_until_scoped(
        &self,
        endpoint: &str,
        model: &str,
        account_scope: &str,
        now: i64,
    ) -> Option<i64> {
        let slots = self.lock_slots();
        let entry = slots
            .get(&Self::key(endpoint, model, account_scope))?
            .doom?;
        if entry.consecutive_dooms < DOOM_THRESHOLD || entry.until <= now {
            return None;
        }
        Some(entry.until)
    }

    /// Whether every in-play unscoped slot is currently `Open` or `HalfOpenProbing`.
    pub fn is_chain_all_open(
        &self,
        providers: &[(String, String)],
        now: i64,
        fallback_on_error: bool,
        policy: BreakerPolicy,
    ) -> bool {
        let scoped: Vec<ScopedCooldownKey> = providers
            .iter()
            .map(|(endpoint, model)| (endpoint.clone(), model.clone(), String::new()))
            .collect();
        self.is_chain_all_open_scoped(&scoped, now, fallback_on_error, policy)
    }

    /// Whether every in-play scoped slot is currently `Open` or `HalfOpenProbing`
    /// under `policy`, so a fail-closed pipeline can shed load in `<1 ms`
    /// before acquiring a `JudgeConcurrencyPermit`.
    pub fn is_chain_all_open_scoped(
        &self,
        providers: &[ScopedCooldownKey],
        now: i64,
        fallback_on_error: bool,
        policy: BreakerPolicy,
    ) -> bool {
        if providers.is_empty() || policy == BreakerPolicy::FailOpenNoAllOpenBypass {
            return false;
        }
        let in_play = if fallback_on_error {
            providers
        } else {
            &providers[..1]
        };
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        in_play.iter().all(|(endpoint, model, scope)| {
            matches!(
                Self::slot_state_inner(slots.get(&Self::key(endpoint, model, scope)), now),
                SlotCircuitState::Open { .. } | SlotCircuitState::HalfOpenProbing { .. }
            )
        })
    }

    /// Default fail-closed chain planning ([`BreakerPolicy::FailClosed`]).
    pub fn plan_chain_order(&self, providers: &[(String, String)], now: i64) -> Vec<ChainSlot> {
        self.plan_chain_order_with_policy(providers, now, BreakerPolicy::FailClosed)
    }

    /// Unscoped [`Self::plan_chain_order_scoped_with_policy`].
    pub fn plan_chain_order_with_policy(
        &self,
        providers: &[(String, String)],
        now: i64,
        policy: BreakerPolicy,
    ) -> Vec<ChainSlot> {
        let scoped: Vec<ScopedCooldownKey> = providers
            .iter()
            .map(|(endpoint, model)| (endpoint.clone(), model.clone(), String::new()))
            .collect();
        self.plan_chain_order_scoped_with_policy(&scoped, now, policy)
    }

    /// Scoped default fail-closed chain planning keyed on `(endpoint, model, account_scope)`.
    pub fn plan_chain_order_scoped(
        &self,
        providers: &[ScopedCooldownKey],
        now: i64,
    ) -> Vec<ChainSlot> {
        self.plan_chain_order_scoped_with_policy(providers, now, BreakerPolicy::FailClosed)
    }

    /// Plan the ordered scoped slots to attempt for one evaluation under `policy`:
    ///
    /// - `Closed` and `HalfOpenReady` slots are runnable and planned in config
    ///   order with `ignore_cooling: false`.
    /// - When at least one runnable slot exists, rate-limited `Open { throttled: true }`
    ///   slots stay in the plan with `ignore_cooling: false` so the attempt gate
    ///   skips them without sending a request while recording `RateLimited`
    ///   observability ahead of the succeeding backup; doomed `Open` and
    ///   `HalfOpenProbing` slots are omitted (and recorded by `note_slots_left_out`
    ///   if no backup succeeds).
    /// - When NO runnable slot exists:
    ///   - [`BreakerPolicy::FailClosed`]: returns an empty plan (`<1 ms` fast-fail
    ///     into fail-closed `Deny`/`Ask` until a short Open window expires for a
    ///     single-flight Half-Open probe).
    ///   - [`BreakerPolicy::FailOpenNoAllOpenBypass`] (`on_error == "allow"`):
    ///     plans every in-play slot with `ignore_cooling: true` so an attacker
    ///     can never trip a zero-probe fail-open bypass window.
    pub fn plan_chain_order_scoped_with_policy(
        &self,
        providers: &[ScopedCooldownKey],
        now: i64,
        policy: BreakerPolicy,
    ) -> Vec<ChainSlot> {
        if providers.is_empty() {
            return Vec::new();
        }
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let states: Vec<SlotCircuitState> = providers
            .iter()
            .map(|(endpoint, model, scope)| {
                Self::slot_state_inner(slots.get(&Self::key(endpoint, model, scope)), now)
            })
            .collect();
        let has_runnable = states.iter().any(|state| {
            matches!(
                state,
                SlotCircuitState::Closed | SlotCircuitState::HalfOpenReady { .. }
            )
        });
        if !has_runnable {
            return match policy {
                BreakerPolicy::FailClosed => Vec::new(),
                BreakerPolicy::FailOpenNoAllOpenBypass => (0..providers.len())
                    .map(|index| ChainSlot {
                        index,
                        ignore_cooling: true,
                    })
                    .collect(),
            };
        }
        states
            .into_iter()
            .enumerate()
            .filter(|(_, state)| {
                matches!(
                    state,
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
            .collect()
    }

    /// [`Self::plan_chain_order`] for one Judge call under
    /// `judge.fallback_on_error` (fail-closed default).
    pub fn plan_judge_call(
        &self,
        providers: &[(String, String)],
        now: i64,
        fallback_on_error: bool,
    ) -> Vec<ChainSlot> {
        self.plan_judge_call_with_policy(
            providers,
            now,
            fallback_on_error,
            BreakerPolicy::FailClosed,
        )
    }

    /// [`Self::plan_chain_order_with_policy`] scoped by `judge.fallback_on_error`.
    pub fn plan_judge_call_with_policy(
        &self,
        providers: &[(String, String)],
        now: i64,
        fallback_on_error: bool,
        policy: BreakerPolicy,
    ) -> Vec<ChainSlot> {
        let in_play = if fallback_on_error {
            providers
        } else {
            &providers[..providers.len().min(1)]
        };
        self.plan_chain_order_with_policy(in_play, now, policy)
    }

    /// Scoped [`Self::plan_judge_call`] keyed on `(endpoint, model, account_scope)`.
    pub fn plan_judge_call_scoped(
        &self,
        providers: &[ScopedCooldownKey],
        now: i64,
        fallback_on_error: bool,
    ) -> Vec<ChainSlot> {
        self.plan_judge_call_scoped_with_policy(
            providers,
            now,
            fallback_on_error,
            BreakerPolicy::FailClosed,
        )
    }

    /// Scoped [`Self::plan_judge_call_with_policy`] keyed on `(endpoint, model, account_scope)`.
    pub fn plan_judge_call_scoped_with_policy(
        &self,
        providers: &[ScopedCooldownKey],
        now: i64,
        fallback_on_error: bool,
        policy: BreakerPolicy,
    ) -> Vec<ChainSlot> {
        let in_play = if fallback_on_error {
            providers
        } else {
            &providers[..providers.len().min(1)]
        };
        self.plan_chain_order_scoped_with_policy(in_play, now, policy)
    }

    /// Clear every breaker entry, rate-limit backoff, and Half-Open lease
    /// (dashboard reset-all action, plan T12).
    pub fn clear_all(&self) {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Snapshot of active doom Open `(endpoint, model, expiry)` triples for
    /// dashboards and alerting.
    pub fn active_snapshot(&self, now: i64) -> Vec<(String, String, i64)> {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter_map(|((endpoint, model, _), slot)| {
                let entry = slot.doom?;
                if entry.consecutive_dooms >= DOOM_THRESHOLD && entry.until > now {
                    Some((endpoint.clone(), model.clone(), entry.until))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Snapshot of active `(endpoint, model, account_scope, expiry)` quads.
    pub fn active_scoped_snapshot(&self, now: i64) -> Vec<(String, String, String, i64)> {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter_map(|((endpoint, model, scope), slot)| {
                let entry = slot.doom?;
                if entry.consecutive_dooms >= DOOM_THRESHOLD && entry.until > now {
                    Some((endpoint.clone(), model.clone(), scope.clone(), entry.until))
                } else {
                    None
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT_A: &str = "https://a.example.test/v1";
    const ENDPOINT_B: &str = "https://b.example.test/v1";
    const MODEL_1: &str = "model-one";
    const MODEL_2: &str = "model-two";
    const MINUTE: i64 = 60;

    fn bounds_for(consecutive_dooms: u32) -> std::ops::RangeInclusive<i64> {
        let base = JudgeCooldownStore::base_duration_for(consecutive_dooms);
        let max_jitter = (base * COOLDOWN_JITTER_PCT / 100).max(1);
        let lo = (base - max_jitter).clamp(COOLDOWN_MIN_SECS, COOLDOWN_MAX_SECS);
        let hi = (base + max_jitter).clamp(COOLDOWN_MIN_SECS, COOLDOWN_MAX_SECS);
        lo..=hi
    }

    #[test]
    fn single_doom_does_not_open_breaker_yet() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, now));
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, now),
            SlotCircuitState::Closed
        );
    }

    #[test]
    fn second_consecutive_doom_opens_short_jittered_window_then_half_open() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store
            .record_doom(ENDPOINT_A, MODEL_1, now)
            .expect("second doom crosses threshold");
        assert!(
            bounds_for(2).contains(&(until - now)),
            "expected ~15s jittered window, got {}s",
            until - now
        );
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now + 1));
        assert!(matches!(
            store.circuit_state(ENDPOINT_A, MODEL_1, now + 1),
            SlotCircuitState::Open {
                throttled: false,
                ..
            }
        ));
        assert!(
            !store.is_cooled(ENDPOINT_A, MODEL_1, until),
            "Open window expires lazily at `until`"
        );
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, until),
            SlotCircuitState::HalfOpenReady { throttled: false }
        );
    }

    #[test]
    fn repeat_dooms_double_and_cap_at_five_minutes() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let second = store.record_doom(ENDPOINT_A, MODEL_1, now).unwrap(); // ~15s
        assert!(bounds_for(2).contains(&(second - now)));

        let third = store.record_doom(ENDPOINT_A, MODEL_1, now + 10).unwrap(); // ~30s
        assert!(bounds_for(3).contains(&(third - (now + 10))));

        let fourth = store.record_doom(ENDPOINT_A, MODEL_1, now + 20).unwrap(); // ~60s
        assert!(bounds_for(4).contains(&(fourth - (now + 20))));

        let fifth = store.record_doom(ENDPOINT_A, MODEL_1, now + 30).unwrap(); // ~120s
        assert!(bounds_for(5).contains(&(fifth - (now + 30))));

        let sixth = store.record_doom(ENDPOINT_A, MODEL_1, now + 40).unwrap(); // ~240s
        assert!(bounds_for(6).contains(&(sixth - (now + 40))));

        let seventh = store.record_doom(ENDPOINT_A, MODEL_1, now + 50).unwrap(); // capped <= 300s
        assert!(bounds_for(7).contains(&(seventh - (now + 50))));
        assert!(seventh - (now + 50) <= COOLDOWN_MAX_SECS);
    }

    #[test]
    fn half_open_is_single_flight_and_drop_safe() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store.record_doom(ENDPOINT_A, MODEL_1, now).unwrap();

        // While Open: skipped immediately.
        assert!(matches!(
            store.try_acquire_slot(ENDPOINT_A, MODEL_1, now + 1, false),
            SlotAcquisition::Skip {
                throttled: false,
                half_open_busy: false,
                ..
            }
        ));

        // At expiry: first caller gets the single-flight Half-Open permit.
        let permit = match store.try_acquire_slot(ENDPOINT_A, MODEL_1, until, false) {
            SlotAcquisition::HalfOpenProbe(permit) => permit,
            other => panic!("expected HalfOpenProbe, got {other:?}"),
        };
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, until),
            SlotCircuitState::HalfOpenProbing { throttled: false }
        );

        // Second concurrent caller skips immediately while permit is held.
        assert!(matches!(
            store.try_acquire_slot(ENDPOINT_A, MODEL_1, until, false),
            SlotAcquisition::Skip {
                throttled: false,
                half_open_busy: true,
                ..
            }
        ));

        // Dropping the permit (simulated cancellation / panic) releases the slot!
        drop(permit);
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, until),
            SlotCircuitState::HalfOpenReady { throttled: false }
        );

        // Next caller can now probe and close the breaker on success.
        let permit2 = match store.try_acquire_slot(ENDPOINT_A, MODEL_1, until, false) {
            SlotAcquisition::HalfOpenProbe(permit) => permit,
            other => panic!("expected HalfOpenProbe after drop, got {other:?}"),
        };
        store.record_success(ENDPOINT_A, MODEL_1);
        drop(permit2);
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, until),
            SlotCircuitState::Closed
        );
        assert!(matches!(
            store.try_acquire_slot(ENDPOINT_A, MODEL_1, until, false),
            SlotAcquisition::Proceed
        ));
    }

    #[test]
    fn success_and_reset_slot_clear_doom_history_and_throttle() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now));

        store.record_success(ENDPOINT_A, MODEL_1);
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, now));
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);

        store.record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(60));
        assert!(
            store
                .active_throttle_until(ENDPOINT_A, MODEL_1, now)
                .is_some()
        );
        store.reset_slot(ENDPOINT_A, MODEL_1);
        assert_eq!(store.active_throttle_until(ENDPOINT_A, MODEL_1, now), None);
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, now),
            SlotCircuitState::Closed
        );
    }

    #[test]
    fn models_on_the_same_endpoint_break_independently() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);

        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now));
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_2, now));
    }

    #[test]
    fn fail_closed_all_open_short_circuits_while_fail_open_refuses_zero_probe_bypass() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let providers = vec![
            (ENDPOINT_A.to_string(), MODEL_1.to_string()),
            (ENDPOINT_B.to_string(), MODEL_2.to_string()),
        ];

        // One slot Open, backup Closed: both policies skip slot 0 and run slot 1.
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until_a = store.record_doom(ENDPOINT_A, MODEL_1, now).unwrap();
        let want_backup = vec![ChainSlot {
            index: 1,
            ignore_cooling: false,
        }];
        assert_eq!(
            store.plan_chain_order_with_policy(&providers, now, BreakerPolicy::FailClosed),
            want_backup
        );
        assert_eq!(
            store.plan_chain_order_with_policy(
                &providers,
                now,
                BreakerPolicy::FailOpenNoAllOpenBypass
            ),
            want_backup
        );

        // Both slots Open: FailClosed fast-fails (empty plan); FailOpen probes
        // (no zero-probe fail-open bypass!).
        store.record_doom(ENDPOINT_B, MODEL_2, now);
        let until_b = store.record_doom(ENDPOINT_B, MODEL_2, now).unwrap();
        assert!(
            store
                .plan_chain_order_with_policy(&providers, now, BreakerPolicy::FailClosed)
                .is_empty()
        );
        assert!(store.is_chain_all_open(&providers, now, true, BreakerPolicy::FailClosed));
        assert!(!store.is_chain_all_open(
            &providers,
            now,
            true,
            BreakerPolicy::FailOpenNoAllOpenBypass
        ));
        assert_eq!(
            store.plan_chain_order_with_policy(
                &providers,
                now,
                BreakerPolicy::FailOpenNoAllOpenBypass
            ),
            vec![
                ChainSlot {
                    index: 0,
                    ignore_cooling: true,
                },
                ChainSlot {
                    index: 1,
                    ignore_cooling: true,
                },
            ]
        );

        // Once earliest Open window elapses, FailClosed plans the HalfOpenReady slot.
        let earliest = until_a.min(until_b);
        assert!(!store.is_chain_all_open(&providers, earliest, true, BreakerPolicy::FailClosed));
        let half_open_plan =
            store.plan_chain_order_with_policy(&providers, earliest, BreakerPolicy::FailClosed);
        assert!(!half_open_plan.is_empty());
        assert!(half_open_plan.iter().all(|slot| !slot.ignore_cooling));
    }

    #[test]
    fn judge_fallback_off_scopes_to_first_slot_and_short_circuits_when_open() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let providers = vec![
            (ENDPOINT_A.to_string(), MODEL_1.to_string()),
            (ENDPOINT_B.to_string(), MODEL_2.to_string()),
        ];
        assert_eq!(
            store.plan_judge_call(&providers, now, false),
            vec![ChainSlot {
                index: 0,
                ignore_cooling: false,
            }]
        );
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);

        // Under FailClosed: slot 0 Open with fallback_on_error: false short-circuits
        // without calling slot 1 or hammering dead slot 0.
        assert!(store.plan_judge_call(&providers, now, false).is_empty());
        // Under FailOpenNoAllOpenBypass: slot 0 is probed (never silent bypass),
        // slot 1 still stays untouched.
        assert_eq!(
            store.plan_judge_call_with_policy(
                &providers,
                now,
                false,
                BreakerPolicy::FailOpenNoAllOpenBypass
            ),
            vec![ChainSlot {
                index: 0,
                ignore_cooling: true,
            }]
        );
        // With fallback_on_error: true, slot 1 is planned normally.
        assert_eq!(
            store.plan_judge_call(&providers, now, true),
            vec![ChainSlot {
                index: 1,
                ignore_cooling: false,
            }]
        );
    }

    #[test]
    fn active_snapshot_reports_only_current_windows() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert!(store.active_snapshot(now).is_empty());

        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store.record_doom(ENDPOINT_A, MODEL_1, now).unwrap();
        let snapshot = store.active_snapshot(now);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(
            snapshot[0],
            (ENDPOINT_A.to_string(), MODEL_1.to_string(), until)
        );
        assert!(store.active_snapshot(until).is_empty());
    }

    #[test]
    fn isolated_cold_start_failures_never_open_the_breaker() {
        let store = JudgeCooldownStore::new();
        let now = 1_000_000;
        for pause in 0..4 {
            let at = now + pause * (DOOM_STREAK_WINDOW_SECS + MINUTE);
            assert_eq!(
                store.record_doom(ENDPOINT_A, MODEL_1, at),
                None,
                "pause {pause}"
            );
            assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, at));
        }
    }

    #[test]
    fn failures_inside_the_streak_window_open_the_breaker() {
        let store = JudgeCooldownStore::new();
        let now = 1_000_000;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
        let second = now + DOOM_STREAK_WINDOW_SECS;
        let until = store
            .record_doom(ENDPOINT_A, MODEL_1, second)
            .expect("exactly at window edge opens breaker");
        assert!(bounds_for(2).contains(&(until - second)));
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, second));
    }

    #[test]
    fn failed_half_open_probe_doubles_window() {
        let store = JudgeCooldownStore::new();
        let now = 1_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store.record_doom(ENDPOINT_A, MODEL_1, now).unwrap();
        let retry = until + MINUTE;
        let next = store.record_doom(ENDPOINT_A, MODEL_1, retry).unwrap();
        assert!(bounds_for(3).contains(&(next - retry)));
    }

    #[test]
    fn three_rate_limits_in_five_minutes_back_off_and_never_open_doom() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_1, now, None),
            None
        );
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_1, now + 100, None),
            None
        );
        let until = store
            .record_rate_limited(ENDPOINT_A, MODEL_1, now + 200, None)
            .expect("third in streak backs off");
        assert_eq!(until, now + 200 + THROTTLE_BASE_SECS);
        assert_eq!(
            store.active_throttle_until(ENDPOINT_A, MODEL_1, now + 201),
            Some(until)
        );
        assert_eq!(
            store.active_throttle_until(ENDPOINT_A, MODEL_1, until),
            None
        );
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, now + 201));
        assert!(store.active_snapshot(now + 201).is_empty());
    }

    #[test]
    fn active_backoff_honors_longer_retry_after_and_later_429_feedback() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let initial = store
            .record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(60))
            .unwrap();
        assert_eq!(initial, now + 60);

        // Simultaneous burst at the exact same second without longer Retry-After
        // does not runaway-double.
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_1, now, None),
            None
        );
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(30)),
            None
        );

        // A longer Retry-After during active backoff extends `until`!
        let extended = store
            .record_rate_limited(ENDPOINT_A, MODEL_1, now + 10, Some(180))
            .expect("longer Retry-After must extend active backoff");
        assert_eq!(extended, now + 10 + 180);
        assert_eq!(
            store.active_throttle_until(ENDPOINT_A, MODEL_1, now + 11),
            Some(extended)
        );

        // A strictly later 429 without Retry-After after a short backoff extends from `now`.
        let other = JudgeCooldownStore::new();
        let short = other
            .record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(20))
            .unwrap();
        assert_eq!(short, now + 20);
        let extended_later = other
            .record_rate_limited(ENDPOINT_A, MODEL_1, now + 10, None)
            .expect("later 429 probe during backoff extends cooldown");
        assert_eq!(extended_later, now + 10 + THROTTLE_BASE_SECS);
    }

    #[test]
    fn retry_after_is_clamped_to_five_seconds_floor_and_fifteen_minute_cap() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(1)),
            Some(now + THROTTLE_RETRY_AFTER_MIN_SECS)
        );
        assert_eq!(
            store.record_rate_limited(ENDPOINT_A, MODEL_2, now, Some(30)),
            Some(now + 30)
        );
        assert_eq!(
            store.record_rate_limited(ENDPOINT_B, MODEL_1, now, Some(86_400)),
            Some(now + THROTTLE_MAX_SECS)
        );
        assert_eq!(
            store.record_rate_limited(ENDPOINT_B, MODEL_2, now, Some(u64::MAX)),
            Some(now + THROTTLE_MAX_SECS)
        );
        let other = JudgeCooldownStore::new();
        assert_eq!(
            other.record_rate_limited(ENDPOINT_A, MODEL_1, now, Some(0)),
            None
        );
    }

    #[test]
    fn retry_after_reads_seconds_and_http_dates() {
        let now = 1_800_000_000;
        assert_eq!(parse_retry_after("120", now), Some(120));
        assert_eq!(parse_retry_after(" 7 ", now), Some(7));
        assert_eq!(parse_retry_after("0", now), None);
        assert_eq!(
            parse_retry_after("99999999999999999999999", now),
            Some(u64::MAX)
        );
        assert_eq!(
            parse_retry_after("Fri, 15 Jan 2027 08:02:00 GMT", now),
            Some(120)
        );
        assert_eq!(
            parse_retry_after("Fri, 15 Jan 2027 08:00:00 GMT", now),
            None
        );
        for junk in ["", "-5", "1.5", "soon", "120s", "+30"] {
            assert_eq!(parse_retry_after(junk, now), None, "{junk:?}");
        }
    }

    /// Deterministic `<2s` seeded property/invariant sweep over the per-slot
    /// `Closed -> Open -> single-flight Half-Open` breaker state machine:
    /// - Single-flight Half-Open exclusivity & Drop-safety (never wedges open)
    /// - 1-slot BYO fail-closed short-circuiting & bounded jittered windows
    /// - `on_error == "allow"` anti-DoS-to-bypass guardrail (never zero-probe all-Open bypass)
    /// - `Retry-After` clamping `[5s, 900s]` & extension during active backoff
    /// - Config-reload `reset_slot` immediate closure
    #[test]
    fn seeded_property_breaker_state_machine_invariants() {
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

        let seed: u64 = 0xA002_B2EA_4E21;
        let mut rng = Rng(seed);
        let slots = [
            ("https://primary.example.test/v1", "judge-primary"),
            ("https://backup.example.test/v1", "judge-backup"),
        ];
        let one_slot = vec![(slots[0].0.to_string(), slots[0].1.to_string())];
        let two_slots: Vec<_> = slots
            .iter()
            .map(|(e, m)| (e.to_string(), m.to_string()))
            .collect();
        let steps = [0i64, 1, 2, 5, 14, 15, 16, 30, 60, 120, 305, 905];
        let retry_afters = [
            None,
            Some(0),
            Some(1),
            Some(3),
            Some(12),
            Some(120),
            Some(3600),
        ];

        let mut half_open_probes = 0u32;
        let mut drop_recoveries = 0u32;
        let mut all_open_fail_closed_skips = 0u32;
        let mut all_open_allow_probes = 0u32;
        let mut reload_resets = 0u32;

        for case in 0..250u32 {
            let store = JudgeCooldownStore::new();
            let mut now = 1_800_000_000i64;
            let mut trace = Vec::new();
            for _step in 0..50 {
                now += steps[rng.below(steps.len() as u64) as usize];
                let idx = rng.below(2) as usize;
                let (ep, model) = slots[idx];
                match rng.below(12) {
                    0..=3 => {
                        // Health failure (5xx / timeout / 401-403).
                        if let Some(until) = store.record_doom(ep, model, now) {
                            let dur = until - now;
                            assert!(
                                (COOLDOWN_MIN_SECS..=COOLDOWN_MAX_SECS).contains(&dur),
                                "seed={seed:#x} case={case} doom duration {dur} out of bounds: {trace:?}"
                            );
                            trace.push(format!("t+{} s{idx} doom -> +{dur}s", now - 1_800_000_000));
                        } else {
                            trace.push(format!(
                                "t+{} s{idx} doom(pre-threshold)",
                                now - 1_800_000_000
                            ));
                        }
                    }
                    4..=6 => {
                        // Rate limit (429).
                        let ra = retry_afters[rng.below(retry_afters.len() as u64) as usize];
                        let prev = store.active_throttle_until(ep, model, now);
                        let got = store.record_rate_limited(ep, model, now, ra);
                        if let Some(until) = got {
                            let dur = until - now;
                            assert!(
                                (THROTTLE_RETRY_AFTER_MIN_SECS..=THROTTLE_MAX_SECS).contains(&dur),
                                "seed={seed:#x} case={case} throttle {dur} out of bounds: {trace:?}"
                            );
                            if let Some(prev_until) = prev {
                                assert!(
                                    until > prev_until,
                                    "seed={seed:#x} case={case} active backoff extension must strictly advance: {trace:?}"
                                );
                            }
                        }
                        trace.push(format!(
                            "t+{} s{idx} 429 ra={ra:?} -> {got:?}",
                            now - 1_800_000_000
                        ));
                    }
                    7 => {
                        // Attempt single-flight Half-Open probe & verify concurrency + Drop safety.
                        let state_before = store.circuit_state(ep, model, now);
                        match store.try_acquire_slot(ep, model, now, false) {
                            SlotAcquisition::HalfOpenProbe(permit) => {
                                half_open_probes += 1;
                                assert!(
                                    matches!(state_before, SlotCircuitState::HalfOpenReady { .. }),
                                    "seed={seed:#x} case={case} permit only from HalfOpenReady: {state_before:?}"
                                );
                                // Single-flight invariant: second caller MUST skip!
                                assert!(
                                    matches!(
                                        store.try_acquire_slot(ep, model, now, false),
                                        SlotAcquisition::Skip {
                                            half_open_busy: true,
                                            ..
                                        }
                                    ),
                                    "seed={seed:#x} case={case} concurrent caller bypassed single-flight!"
                                );
                                match rng.below(3) {
                                    0 => {
                                        // Probe cancelled / dropped without recording: MUST NOT wedge!
                                        drop(permit);
                                        drop_recoveries += 1;
                                        assert!(
                                            matches!(
                                                store.circuit_state(ep, model, now),
                                                SlotCircuitState::HalfOpenReady { .. }
                                            ),
                                            "seed={seed:#x} case={case} dropped permit wedged slot!"
                                        );
                                    }
                                    1 => {
                                        // Probe succeeds: closes breaker.
                                        store.record_success(ep, model);
                                        drop(permit);
                                        assert_eq!(
                                            store.circuit_state(ep, model, now),
                                            SlotCircuitState::Closed
                                        );
                                    }
                                    _ => {
                                        // Probe fails with doom: re-opens & releases lease.
                                        let until = store.record_doom(ep, model, now);
                                        drop(permit);
                                        if let Some(u) = until {
                                            assert!(u > now);
                                        }
                                        assert!(
                                            !matches!(
                                                store.circuit_state(ep, model, now),
                                                SlotCircuitState::HalfOpenProbing { .. }
                                            ),
                                            "seed={seed:#x} case={case} failed probe left lease stuck!"
                                        );
                                    }
                                }
                            }
                            SlotAcquisition::Proceed => {
                                assert_eq!(state_before, SlotCircuitState::Closed);
                            }
                            SlotAcquisition::Skip { .. } => {
                                assert!(matches!(
                                    state_before,
                                    SlotCircuitState::Open { .. }
                                        | SlotCircuitState::HalfOpenProbing { .. }
                                ));
                            }
                        }
                    }
                    8 => {
                        // Config-reload slot reset: MUST immediately return slot to Closed.
                        store.reset_slot(ep, model);
                        reload_resets += 1;
                        assert_eq!(
                            store.circuit_state(ep, model, now),
                            SlotCircuitState::Closed,
                            "seed={seed:#x} case={case} reset_slot must close breaker"
                        );
                    }
                    9 => {
                        store.record_success(ep, model);
                        assert_eq!(
                            store.circuit_state(ep, model, now),
                            SlotCircuitState::Closed
                        );
                    }
                    _ => {
                        // Verify planning invariants for 1-slot BYO & 2-slot chains under BOTH policies.
                        for chain in [&one_slot, &two_slots] {
                            let fc_plan = store.plan_chain_order_with_policy(
                                chain,
                                now,
                                BreakerPolicy::FailClosed,
                            );
                            let allow_plan = store.plan_chain_order_with_policy(
                                chain,
                                now,
                                BreakerPolicy::FailOpenNoAllOpenBypass,
                            );
                            let all_open = store.is_chain_all_open(
                                chain,
                                now,
                                true,
                                BreakerPolicy::FailClosed,
                            );
                            if all_open {
                                all_open_fail_closed_skips += 1;
                                assert!(
                                    fc_plan.is_empty(),
                                    "seed={seed:#x} case={case} FailClosed must short-circuit all-Open chain"
                                );
                                // Anti-DoS-to-bypass invariant: on_error == "allow" NEVER
                                // returns an empty zero-probe bypass plan!
                                all_open_allow_probes += 1;
                                assert_eq!(
                                    allow_plan.len(),
                                    chain.len(),
                                    "seed={seed:#x} case={case} FailOpen must probe all slots when none healthy"
                                );
                                assert!(allow_plan.iter().all(|s| s.ignore_cooling));
                            } else {
                                assert!(
                                    !fc_plan.is_empty(),
                                    "seed={seed:#x} case={case} runnable chain must plan at least one slot"
                                );
                                assert!(fc_plan.iter().all(|s| !s.ignore_cooling));
                                assert_eq!(fc_plan, allow_plan);
                            }
                        }
                    }
                }
            }
        }

        assert!(
            half_open_probes > 20,
            "exercised {half_open_probes} half-open probes"
        );
        assert!(
            drop_recoveries > 5,
            "exercised {drop_recoveries} drop recoveries"
        );
        assert!(
            all_open_fail_closed_skips > 50,
            "exercised {all_open_fail_closed_skips} fail-closed skips"
        );
        assert!(
            all_open_allow_probes > 50,
            "exercised {all_open_allow_probes} fail-open anti-bypass probes"
        );
        assert!(
            reload_resets > 50,
            "exercised {reload_resets} reload resets"
        );
    }

    #[test]
    fn distinct_accounts_on_same_endpoint_and_model_isolate_cooldown_and_throttle() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let endpoint = "https://chatgpt.com/backend-api";
        let model = "gpt-6-luna";
        let plus = "oauth:chatgpt";
        let free = "oauth:chatgpt_free";
        let providers = vec![
            (endpoint.to_string(), model.to_string(), plus.to_string()),
            (endpoint.to_string(), model.to_string(), free.to_string()),
        ];

        // 401/reauth doom on ChatGPT Free cools ONLY ChatGPT Free, NEVER ChatGPT Plus.
        store.record_doom_scoped(endpoint, model, free, now);
        store.record_doom_scoped(endpoint, model, free, now + 1);
        assert!(store.is_cooled_scoped(endpoint, model, free, now + 2));
        assert!(!store.is_cooled_scoped(endpoint, model, plus, now + 2));
        assert_eq!(
            store.plan_chain_order_scoped(&providers, now + 2),
            vec![ChainSlot {
                index: 0,
                ignore_cooling: false,
            }]
        );

        // Reset Free, now throttle ChatGPT Plus via 429 Retry-After: ChatGPT Free stays unthrottled!
        store.record_success_scoped(endpoint, model, free);
        store.record_rate_limited_scoped(endpoint, model, plus, now + 10, Some(120));
        assert!(
            store
                .active_throttle_until_scoped(endpoint, model, plus, now + 11)
                .is_some()
        );
        assert_eq!(
            store.active_throttle_until_scoped(endpoint, model, free, now + 11),
            None
        );
        // Because Free is usable, the chain plan stays non-forced (ignore_cooling = false).
        assert_eq!(
            store.plan_chain_order_scoped(&providers, now + 11),
            vec![
                ChainSlot {
                    index: 0,
                    ignore_cooling: false,
                },
                ChainSlot {
                    index: 1,
                    ignore_cooling: false,
                },
            ]
        );
    }

    #[test]
    fn seeded_multi_account_cooldown_isolation_property_sweep() {
        let mut state: u64 = 0x5EED_0005_C001_D001u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let ep = "https://chatgpt.com/backend-api";
        let model = "gpt-6-luna";
        let scopes = [
            "oauth:acct-0",
            "oauth:acct-1",
            "oauth:acct-2",
            "key:aaaa1111",
        ];
        let mut expected_cooled = [false; 4];
        let mut expected_throttled = [false; 4];

        for step in 0..100 {
            let idx = (next() as usize) % scopes.len();
            let op = next() % 3;
            match op {
                0 => {
                    store.record_doom_scoped(ep, model, scopes[idx], now);
                    store.record_doom_scoped(ep, model, scopes[idx], now);
                    expected_cooled[idx] = true;
                }
                1 => {
                    store.record_rate_limited_scoped(ep, model, scopes[idx], now, Some(90));
                    expected_throttled[idx] = true;
                }
                _ => {
                    store.record_success_scoped(ep, model, scopes[idx]);
                    expected_cooled[idx] = false;
                    expected_throttled[idx] = false;
                }
            }
            for other in 0..scopes.len() {
                assert_eq!(
                    store.is_cooled_scoped(ep, model, scopes[other], now + 1),
                    expected_cooled[other],
                    "seed=0x5EED_0005_C001_D001 step={step} scope={}",
                    scopes[other]
                );
                assert_eq!(
                    store
                        .active_throttle_until_scoped(ep, model, scopes[other], now + 1)
                        .is_some(),
                    expected_throttled[other],
                    "seed=0x5EED_0005_C001_D001 step={step} scope={}",
                    scopes[other]
                );
            }
        }
    }

    #[test]
    fn doom_streak_resets_after_window_even_after_breaker_tripped() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
        assert!(store.record_doom(ENDPOINT_A, MODEL_1, now + 1).is_some());

        // After the streak window elapses, an isolated failure starts a fresh streak.
        let later = now + 1 + DOOM_STREAK_WINDOW_SECS + 1;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, later), None);
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, later));
    }

    #[test]
    fn prune_stale_removes_expired_slots_and_poison_recovery_clears_lease() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.prune_stale(now + DOOM_STREAK_WINDOW_SECS + 1);
        assert!(store.lock_slots().is_empty());

        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store.record_doom(ENDPOINT_A, MODEL_1, now + 1).unwrap();
        let _permit = match store.try_acquire_slot(ENDPOINT_A, MODEL_1, until + 1, false) {
            SlotAcquisition::HalfOpenProbe(permit) => permit,
            other => panic!("expected HalfOpenProbe, got {other:?}"),
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.slots.lock().unwrap();
            panic!("simulated panic while holding slots mutex");
        }));
        // Poison recovery clears stale leases without losing the map.
        assert_eq!(
            store.circuit_state(ENDPOINT_A, MODEL_1, until + 1),
            SlotCircuitState::HalfOpenReady { throttled: false }
        );
    }

    #[test]
    fn r17_j2_stale_attempt_cannot_clear_or_overwrite_active_half_open_lease() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let scope = "acct-a";
        store.record_doom_scoped(ENDPOINT_A, MODEL_1, scope, now);
        let until = store
            .record_doom_scoped(ENDPOINT_A, MODEL_1, scope, now)
            .unwrap();

        let permit_a = match store.try_acquire_slot_scoped(ENDPOINT_A, MODEL_1, scope, until, false)
        {
            SlotAcquisition::HalfOpenProbe(permit) => permit,
            other => panic!("expected HalfOpenProbe, got {other:?}"),
        };
        let lease_a = permit_a.lease_id();
        let stale_lease = lease_a.wrapping_add(99);

        // Older attempt B (no lease or mismatched lease) cannot clear or overwrite A.
        store.record_success_scoped_with_lease(ENDPOINT_A, MODEL_1, scope, None);
        store.record_success_scoped_with_lease(ENDPOINT_A, MODEL_1, scope, Some(stale_lease));
        assert_eq!(
            store.record_doom_scoped_with_lease(ENDPOINT_A, MODEL_1, scope, until + 1, None),
            None
        );
        assert_eq!(
            store.record_doom_scoped_with_lease(
                ENDPOINT_A,
                MODEL_1,
                scope,
                until + 1,
                Some(stale_lease)
            ),
            None
        );
        assert_eq!(
            store.record_rate_limited_scoped_with_lease(
                ENDPOINT_A,
                MODEL_1,
                scope,
                until + 1,
                Some(60),
                None
            ),
            None
        );
        assert_eq!(
            store.record_rate_limited_scoped_with_lease(
                ENDPOINT_A,
                MODEL_1,
                scope,
                until + 1,
                Some(60),
                Some(stale_lease)
            ),
            None
        );
        assert_eq!(
            store.circuit_state_scoped(ENDPOINT_A, MODEL_1, scope, until + 1),
            SlotCircuitState::HalfOpenProbing { throttled: false }
        );

        // The actual lease owner A CAN close the breaker.
        store.record_success_scoped_with_lease(ENDPOINT_A, MODEL_1, scope, Some(lease_a));
        drop(permit_a);
        assert_eq!(
            store.circuit_state_scoped(ENDPOINT_A, MODEL_1, scope, until + 1),
            SlotCircuitState::Closed
        );
    }
}
