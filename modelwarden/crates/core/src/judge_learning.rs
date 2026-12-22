//! Judge learned-fact store with decaying confidence (plan
//! `judge-chain-self-healing` T9).
//!
//! The proxy learns per-`(endpoint, model)` adaptations of its judge chain —
//! the minimal working completion budget, whether a model needs reasoning-
//! channel salvage, and which wire transport an endpoint actually speaks.
//! Facts persist (T10, sidecar) so they survive restarts, but every budget/
//! reasoning fact carries a confidence score that decays over days and drops
//! on errors ("less sure over time"), while a proven transport fact is
//! exempt from decay (an endpoint's shape does not unlearn because it went
//! unused).
//!
//! Cross-process rule: only the proxy process persists learning state; a
//! standalone dashboard holds this store in-memory only.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::judge_core::ProviderTransport;

pub const JUDGE_LEARNING_SCHEMA_VERSION: u16 = 1;

/// Confidence awarded to a freshly learned fact.
const FIRST_LEARN_CONFIDENCE: u8 = 60;
/// Confidence bump per successful use.
const SUCCESS_CONFIDENCE_STEP: u8 = 10;
/// Confidence cap for organically learned facts.
const MAX_ORGANIC_CONFIDENCE: u8 = 95;
/// Confidence drop per failure.
const ERROR_CONFIDENCE_STEP: u8 = 25;
/// Decay in confidence points per idle day (judges can be days apart).
const DECAY_PER_DAY: f64 = 0.5;
/// Decayed confidence at/above which budget+reasoning facts are trusted.
const TRUST_THRESHOLD: f64 = 30.0;
/// Consecutive user_override failures before the override regresses to
/// normal learning (plan T12).
const OVERRIDE_ERROR_REGRESSION: u32 = 3;
/// Downward re-probe cadence for ratcheted budgets, CONSUMED by the T7
/// drivers (`judge_driver::should_re_probe` + `run_provider_attempt`, and the
/// multi-turn sticky-ladder seeding): once a slot has strung together
/// [`RE_PROBE_EVERY_N_SUCCESSES`] consecutive successes while its trusted
/// learned budget sits ABOVE the configured default, the drivers spend their
/// first request at the config default; a verdict there min-ratchets the
/// stored budget downward (resetting nothing further), a no-content outcome
/// continues the attempt at the learned budget, and any error naturally
/// resets the streak counter.
pub const RE_PROBE_EVERY_N_SUCCESSES: u32 = 10;

/// Minimum completion budget allowed for a manual judge override.
pub const MIN_OVERRIDE_MAX_TOKENS: u32 = 256;
/// Maximum byte length allowed for each override key component (`endpoint`, `model`).
pub const MAX_LEARNING_KEY_BYTES: usize = 512;
/// Maximum number of learned slots accepted via manual overrides.
pub const MAX_LEARNED_ENTRIES: usize = 256;

/// Sentinel for [`LearnedAdaptation::effective_max_tokens`]: the fact-set
/// carries shape/reasoning knowledge but NO proven completion budget yet
/// (created via transport-shape or reasoning marks without a successful
/// verdict). Callers fall back to `judge.max_tokens`.
pub const BUDGET_UNKNOWN: u32 = 0;

/// A learned adaptation for one `(endpoint, model)` judge slot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearnedAdaptation {
    /// Minimal observed working completion budget; may sit above OR below the
    /// configured default (reasoning models need more; downward re-probes
    /// lower it — see [`crate::judge_learning::RE_PROBE_EVERY_N_SUCCESSES`]).
    pub effective_max_tokens: u32,
    /// Proven endpoint shape (never inferred from a guess alone).
    pub transport: Option<ProviderTransport>,
    /// Model exhibits the reasoning-exhaustion failure mode (a reasoning
    /// channel was observed and salvaged, or the escalation path fired after
    /// reasoning-bearing empty content). Bare empty content escalates but
    /// does NOT set this flag — see `judge_driver` for the labeling rule.
    pub reasoning_model: bool,
    pub confidence: u8,
    pub success_count: u32,
    pub error_count: u32,
    pub success_streak: u32,
    pub learned_at: i64,
    #[serde(default)]
    pub last_success_at: Option<i64>,
    #[serde(default)]
    pub last_error_at: Option<i64>,
    /// Dashboard-set manual override (plan T12): trusted regardless of decay.
    #[serde(default)]
    pub user_override: bool,
    /// Failures since the override was applied; at [`OVERRIDE_ERROR_REGRESSION`]
    /// the override regresses to organic learning.
    #[serde(default)]
    pub override_errors: u32,
    /// Bounded recent working completion budgets used for upper-quantile
    /// estimation (`BUG-019-06`) so single short probes do not cause
    /// chronic downward thrashing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_working_budgets: Vec<u32>,
}

const BUDGET_SAMPLE_WINDOW: usize = 8;

/// Upper-quartile working budget over `samples` (`p75` via sorted index
/// `((len - 1) * 3) / 4`): ignores single high outliers when enough lower
/// samples exist AND resists downward min-ratchet from one short call.
fn windowed_quantile_budget(samples: &[u32]) -> u32 {
    if samples.is_empty() {
        return BUDGET_UNKNOWN;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = (sorted.len().saturating_sub(1) * 3) / 4;
    sorted[idx].max(1)
}

impl LearnedAdaptation {
    fn fresh(now: i64, working_max_tokens: u32) -> Self {
        let recent_working_budgets = if working_max_tokens == BUDGET_UNKNOWN {
            Vec::new()
        } else {
            vec![working_max_tokens]
        };
        Self {
            effective_max_tokens: working_max_tokens,
            transport: None,
            reasoning_model: false,
            confidence: FIRST_LEARN_CONFIDENCE,
            success_count: 0,
            error_count: 0,
            success_streak: 0,
            learned_at: now,
            last_success_at: None,
            last_error_at: None,
            user_override: false,
            override_errors: 0,
            recent_working_budgets,
        }
    }
}

/// Confidence after idle-time decay, clamped to `[0, raw]`.
///
/// Clock rollback (`last_success_at` in the future relative to `now`) clamps
/// age to zero — never negative, never a confidence gain.
pub fn decayed_confidence(raw: u8, last_success_at: Option<i64>, now: i64) -> f64 {
    let Some(last) = last_success_at else {
        return f64::from(raw);
    };
    let age_days = ((now - last).max(0)) as f64 / 86_400.0;
    (f64::from(raw) - DECAY_PER_DAY * age_days).max(0.0)
}

/// Pure decision helper mirroring the store's `is_trusted`.
///
/// Transport facts are exempt from decay only for transport consumers
/// (`JudgeLearnedStore::learned_transport` reads `entry.transport` directly);
/// budget and reasoning trust always obeys idle decay and error penalties.
pub fn is_trusted_value(entry: &LearnedAdaptation, now: i64) -> bool {
    if entry.user_override {
        return true;
    }
    // Facts anchor on their LEARN time until first proven use, then on their
    // last successful use. A confidence-bearing fact may be "trusted" for
    // shape/reasoning purposes even while its budget is still unknown — the
    // budget gate itself lives in effective_budget_for.
    let has_budget_or_reasoning_fact =
        entry.success_count > 0 || entry.reasoning_model || entry.confidence > 0;
    has_budget_or_reasoning_fact && entry_decayed_confidence(entry, now) >= TRUST_THRESHOLD
}

/// Entry-aware decay wrapper anchoring idle age on `last_success_at`,
/// falling back to `learned_at` for never-succeded facts.
fn entry_decayed_confidence(entry: &LearnedAdaptation, now: i64) -> f64 {
    decayed_confidence(
        entry.confidence,
        Some(entry.last_success_at.unwrap_or(entry.learned_at)),
        now,
    )
}

/// Sidecar-friendly entry form: `(endpoint, model)` tuples cannot be JSON map
/// keys, so persistence uses flattened records (T10 file shape:
/// `{schema_version, entries: [...]}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerializedLearnedEntry {
    pub endpoint: String,
    pub model: String,
    #[serde(flatten)]
    pub adaptation: LearnedAdaptation,
}

pub fn serialize_entries(
    entries: &BTreeMap<LearnedKey, LearnedAdaptation>,
) -> Vec<SerializedLearnedEntry> {
    entries
        .iter()
        .map(|((endpoint, model), adaptation)| SerializedLearnedEntry {
            endpoint: endpoint.clone(),
            model: model.clone(),
            adaptation: adaptation.clone(),
        })
        .collect()
}

pub fn deserialize_entries(
    entries: Vec<SerializedLearnedEntry>,
) -> BTreeMap<LearnedKey, LearnedAdaptation> {
    entries
        .into_iter()
        .map(|entry| ((entry.endpoint, entry.model), entry.adaptation))
        .collect()
}

/// Thread-safe single-instance learned-fact store.
#[derive(Debug, Default)]
pub struct JudgeLearnedStore {
    entries: Mutex<BTreeMap<(String, String), LearnedAdaptation>>,
    /// Monotonic mutation counter consumed by the sidecar persistence loop
    /// (plan T10): any change bumps it; the writer persists on change.
    version: std::sync::atomic::AtomicU64,
}

/// A learned fact keyed by `(endpoint, model)` — never by endpoint alone:
/// two models sharing one endpoint must not cross-contaminate budgets.
pub type LearnedKey = (String, String);

/// Process-wide single instance (plan T9/T10 single-store rule). Both the
/// proxy runtime and dashboard surfaces resolve through this accessor, so
/// one process observes one body of learned facts. Cross-process writes are
/// reserved for the proxy persistence writer alone.
pub fn global_learned_store() -> &'static JudgeLearnedStore {
    static STORE: std::sync::OnceLock<JudgeLearnedStore> = std::sync::OnceLock::new();
    STORE.get_or_init(JudgeLearnedStore::new)
}

impl JudgeLearnedStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn touch(&self) {
        use std::sync::atomic::Ordering;
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    /// Current mutation generation (persistence writers poll this).
    pub fn version(&self) -> u64 {
        use std::sync::atomic::Ordering;
        self.version.load(Ordering::SeqCst)
    }

    fn key(endpoint: &str, model: &str) -> LearnedKey {
        (endpoint.to_string(), model.to_string())
    }

    pub fn get(&self, endpoint: &str, model: &str) -> Option<LearnedAdaptation> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&Self::key(endpoint, model))
            .cloned()
    }

    /// Full snapshot for persistence/dashboard rendering.
    pub fn snapshot(&self) -> BTreeMap<LearnedKey, LearnedAdaptation> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Atomic `(version, snapshot)` pair captured under the entries lock so
    /// persistence writers never acknowledge a generation for stale entries.
    pub fn snapshot_with_version(&self) -> (u64, BTreeMap<LearnedKey, LearnedAdaptation>) {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (self.version(), entries.clone())
    }

    /// Replace all entries (sidecar load path); caller owns validation/pruning.
    pub fn replace_all(&self, entries: BTreeMap<LearnedKey, LearnedAdaptation>) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = entries;
        self.touch();
    }

    /// Effective completion budget for a slot: the learned value when trusted,
    /// otherwise the config default. A learned value is never below the
    /// setting (owner 2026-11-23, after-0.2.0 request 5: raising "Max
    /// completion tokens" did nothing for a model that had learned 2048).
    /// Every request of an evaluation runs at the setting or above, so a
    /// learned value below it can only come from a lower earlier setting;
    /// reading it as the setting is what raising the setting means, and it
    /// leaves the learning that matters (a model that needs more, and the
    /// downward re-probe toward the setting) as it was. A dashboard override
    /// is a per-model owner setting and wins as before, below the setting too.
    pub fn effective_budget_for(
        &self,
        endpoint: &str,
        model: &str,
        config_default: u32,
        now: i64,
    ) -> u32 {
        match self.get(endpoint, model) {
            Some(entry)
                if is_trusted_value(&entry, now)
                    && entry.effective_max_tokens != BUDGET_UNKNOWN =>
            {
                if entry.user_override {
                    entry.effective_max_tokens.max(1)
                } else {
                    entry.effective_max_tokens.max(config_default).max(1)
                }
            }
            _ => config_default,
        }
    }

    /// Proven transport for a slot, if learned (exempt from decay).
    pub fn learned_transport(&self, endpoint: &str, model: &str) -> Option<ProviderTransport> {
        self.get(endpoint, model)?.transport
    }

    /// Whether budget/reasoning facts for a slot may drive attempt behavior.
    pub fn is_trusted(&self, endpoint: &str, model: &str, now: i64) -> bool {
        match self.get(endpoint, model) {
            Some(entry) => is_trusted_value(&entry, now),
            None => false,
        }
    }

    /// Record a successful verdict from `(endpoint, model)` produced by a call
    /// using `working_max_tokens`. Tracks a bounded sliding window (upper
    /// quantile `p75`) rather than min-ratcheting down on every short call;
    /// user overrides are left untouched.
    pub fn record_success(&self, endpoint: &str, model: &str, working_max_tokens: u32, now: i64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = Self::key(endpoint, model);
        let budget = working_max_tokens.max(1);
        match entries.get_mut(&key) {
            Some(entry) => {
                if !entry.user_override {
                    if entry.recent_working_budgets.is_empty()
                        && entry.effective_max_tokens != BUDGET_UNKNOWN
                    {
                        entry
                            .recent_working_budgets
                            .push(entry.effective_max_tokens);
                    }
                    entry.recent_working_budgets.push(budget);
                    if entry.recent_working_budgets.len() > BUDGET_SAMPLE_WINDOW {
                        let excess = entry.recent_working_budgets.len() - BUDGET_SAMPLE_WINDOW;
                        entry.recent_working_budgets.drain(..excess);
                    }
                    entry.effective_max_tokens =
                        windowed_quantile_budget(&entry.recent_working_budgets);
                }
                entry.success_count = entry.success_count.saturating_add(1);
                entry.success_streak = entry.success_streak.saturating_add(1);
                entry.last_success_at = Some(now);
                if !entry.user_override {
                    entry.confidence = entry
                        .confidence
                        .saturating_add(SUCCESS_CONFIDENCE_STEP)
                        .min(MAX_ORGANIC_CONFIDENCE);
                } else {
                    entry.override_errors = 0;
                }
            }
            None => {
                // Founding success: FIRST_LEARN_CONFIDENCE already represents
                // this proven event — do not double-count it.
                let mut fresh = LearnedAdaptation::fresh(now, budget);
                fresh.last_success_at = Some(now);
                fresh.success_count = 1;
                fresh.success_streak = 1;
                entries.insert(key, fresh);
            }
        }
        self.touch();
    }

    /// Record a failure (doom-class or escalation-exhaustion) for a slot.
    pub fn record_error(&self, endpoint: &str, model: &str, now: i64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = Self::key(endpoint, model);
        let Some(entry) = entries.get_mut(&key) else {
            // A FIRST failure carries NO budget information — creating a
            // fact here would seed an unproven (capped) working budget that
            // could be trusted outright (live-E2E finding, plan T17).
            self.touch();
            return;
        };
        entry.error_count = entry.error_count.saturating_add(1);
        entry.success_streak = 0;
        entry.last_error_at = Some(now);
        if entry.user_override {
            entry.override_errors = entry.override_errors.saturating_add(1);
            if entry.override_errors >= OVERRIDE_ERROR_REGRESSION {
                entry.user_override = false;
                entry.override_errors = 0;
                entry.confidence = FIRST_LEARN_CONFIDENCE;
            }
        } else {
            entry.confidence = entry.confidence.saturating_sub(ERROR_CONFIDENCE_STEP);
        }
        self.touch();
    }

    /// Persist a PROVEN transport fact (a Responses retry actually succeeded —
    /// plan guardrail: shaped-error guesses alone never flip transport).
    /// Transport facts are exempt from the decay gate, so no confidence math here.
    pub fn learn_transport(
        &self,
        endpoint: &str,
        model: &str,
        transport: ProviderTransport,
        now: i64,
    ) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries
            .entry(Self::key(endpoint, model))
            .or_insert_with(|| LearnedAdaptation::fresh(now, BUDGET_UNKNOWN));
        entry.transport = Some(transport);
        self.touch();
    }

    /// Mark a slot as exhibiting the reasoning-exhaustion failure mode.
    pub fn mark_reasoning_model(&self, endpoint: &str, model: &str, now: i64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries
            .entry(Self::key(endpoint, model))
            .or_insert_with(|| LearnedAdaptation::fresh(now, BUDGET_UNKNOWN));
        entry.reasoning_model = true;
        self.touch();
    }

    /// Apply a dashboard manual override (plan T12): pins trust at 95 and sets
    /// the given facts; cleared back to organic learning after 3 errors.
    ///
    /// Enforces key-length bounds, map capacity for new entries, and
    /// [`MIN_OVERRIDE_MAX_TOKENS`].
    pub fn try_apply_user_override(
        &self,
        endpoint: &str,
        model: &str,
        max_tokens: Option<u32>,
        transport: Option<ProviderTransport>,
        now: i64,
    ) -> Result<(), &'static str> {
        if endpoint.is_empty() || endpoint.len() > MAX_LEARNING_KEY_BYTES {
            return Err("endpoint must be between 1 and 512 bytes");
        }
        if model.is_empty() || model.len() > MAX_LEARNING_KEY_BYTES {
            return Err("model must be between 1 and 512 bytes");
        }
        if let Some(tokens) = max_tokens
            && tokens < MIN_OVERRIDE_MAX_TOKENS
        {
            return Err("max_tokens must be at least 256");
        }
        let key = Self::key(endpoint, model);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !entries.contains_key(&key) && entries.len() >= MAX_LEARNED_ENTRIES {
            return Err("learned override store is at capacity");
        }
        let entry = entries
            .entry(key)
            .or_insert_with(|| LearnedAdaptation::fresh(now, BUDGET_UNKNOWN));
        entry.user_override = true;
        entry.override_errors = 0;
        entry.confidence = MAX_ORGANIC_CONFIDENCE;
        if let Some(max_tokens) = max_tokens {
            entry.effective_max_tokens = max_tokens;
        }
        if let Some(transport) = transport {
            entry.transport = Some(transport);
        }
        self.touch();
        Ok(())
    }

    /// Apply a dashboard manual override (plan T12): pins trust at 95 and sets
    /// the given facts; cleared back to organic learning after 3 errors.
    pub fn apply_user_override(
        &self,
        endpoint: &str,
        model: &str,
        max_tokens: Option<u32>,
        transport: Option<ProviderTransport>,
        now: i64,
    ) {
        let clamped = max_tokens.map(|tokens| tokens.max(MIN_OVERRIDE_MAX_TOKENS));
        let _ = self.try_apply_user_override(endpoint, model, clamped, transport, now);
    }

    /// Clear one slot's learned facts entirely (dashboard reset action).
    pub fn clear_entry(&self, endpoint: &str, model: &str) -> bool {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = entries.remove(&Self::key(endpoint, model)).is_some();
        self.touch();
        removed
    }

    /// Clear all learned facts (dashboard reset-all action).
    pub fn clear_all(&self) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.clear();
        self.touch();
    }

    /// Drop entries whose `(endpoint, model)` is absent from the CURRENT chain
    /// keys. The caller computes keys from disk `provider_chain` PLUS the
    /// managed-judge candidate when enabled (plan T10) — slot-0 managed
    /// learning must not be orphan-pruned on every restart.
    /// Returns the number of pruned entries.
    pub fn prune_orphans(&self, keep_keys: &BTreeSet<LearnedKey>) -> usize {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = entries.len();
        entries.retain(|key, _| keep_keys.contains(key));
        self.touch();
        before - entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge_core::MAX_JUDGE_BUDGET;

    const ENDPOINT_A: &str = "https://a.example/v1";
    const MODEL_1: &str = "model-one";
    const MODEL_2: &str = "model-two";
    const DAY: i64 = 86_400;

    #[test]
    fn first_learn_confidence_is_sixty_and_caps_floor_hold() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;

        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        let entry = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert_eq!(entry.confidence, FIRST_LEARN_CONFIDENCE);
        assert_eq!(entry.effective_max_tokens, 4096);

        // +10 per success, capped at 95.
        for tick in 1..=5u8 {
            store.record_success(ENDPOINT_A, MODEL_1, 4096, now + i64::from(tick));
        }
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().confidence,
            MAX_ORGANIC_CONFIDENCE
        );
    }

    #[test]
    fn budgets_use_windowed_quantile_without_single_sample_thrashing() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        // A single high-budget outlier does not immediately inflate above 4096.
        store.record_success(ENDPOINT_A, MODEL_1, MAX_JUDGE_BUDGET, now + 1);
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            4096
        );
        // A single short probe (2048) does NOT immediately min-ratchet 4096 down.
        store.record_success(ENDPOINT_A, MODEL_1, 2048, now + 2);
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            4096
        );
        // Sustained smaller working budgets eventually pull the window down to 2048.
        for tick in 3..=10 {
            store.record_success(ENDPOINT_A, MODEL_1, 2048, now + tick);
        }
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            2048
        );
        // And sustained escalations can pull it back up to 4096 when needed.
        for tick in 11..=16 {
            store.record_success(ENDPOINT_A, MODEL_1, 4096, now + tick);
        }
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            4096
        );
    }

    #[test]
    fn errors_drop_confidence_toward_zero_and_reset_streaks() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 2048, now);
        store.record_error(ENDPOINT_A, MODEL_1, now + 1);
        let entry = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert_eq!(
            entry.confidence,
            FIRST_LEARN_CONFIDENCE - ERROR_CONFIDENCE_STEP
        );
        assert_eq!(entry.error_count, 1);
        assert_eq!(entry.success_streak, 0);

        for tick in 2..4 {
            store.record_error(ENDPOINT_A, MODEL_1, now + tick);
        }
        assert_eq!(store.get(ENDPOINT_A, MODEL_1).unwrap().confidence, 0);
    }

    #[test]
    fn decay_across_seven_days_stays_under_five_points() {
        let now = 1_800_000_000;
        // 60 − 7×0.5 = 56.5
        let decayed = decayed_confidence(FIRST_LEARN_CONFIDENCE, Some(now), now + 7 * DAY);
        assert!((decayed - 56.5).abs() < f64::EPSILON);

        // A low-confidence fact decays below trust within ~6 days.
        let decayed_low = decayed_confidence(33, Some(now), now + 7 * DAY);
        assert_eq!(decayed_low, 29.5);
        assert!(decayed_low < TRUST_THRESHOLD);
    }

    #[test]
    fn clock_rollback_clamps_age_without_confidence_gain() {
        let now = 1_800_000_000;
        // last_success_at one day IN THE FUTURE: age clamps to 0.
        let decayed = decayed_confidence(50, Some(now + DAY), now);
        assert!((decayed - 50.0).abs() < f64::EPSILON);
    }

    #[test]
    fn trust_reads_decayed_value_not_raw() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        // Freshly learned: trusted.
        assert!(store.is_trusted(ENDPOINT_A, MODEL_1, now));

        // 65 idle days: 60 − 32.5 → untrusted even though raw stays 60+.
        let later = now + 65 * DAY;
        assert!(!store.is_trusted(ENDPOINT_A, MODEL_1, later));
        assert_eq!(
            store.effective_budget_for(ENDPOINT_A, MODEL_1, 2048, later),
            2048,
            "untrusted facts fall back to the config default"
        );

        // One fresh success refreshes last_success_at → trusted again.
        store.record_success(ENDPOINT_A, MODEL_1, 4096, later);
        assert!(store.is_trusted(ENDPOINT_A, MODEL_1, later));
    }

    #[test]
    fn transport_facts_are_exempt_from_decay_gate() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.learn_transport(ENDPOINT_A, MODEL_1, ProviderTransport::OpenAiResponses, now);
        // Long idle window would decay any budget fact out of trust…
        let much_later = now + 400 * DAY;
        // …but the proven shape still applies.
        assert_eq!(
            store.learned_transport(ENDPOINT_A, MODEL_1),
            Some(ProviderTransport::OpenAiResponses)
        );
        // Budget facts, by contrast, do decay out of trust over the same window:
        store.record_success(ENDPOINT_A, MODEL_2, 4096, now);
        assert!(!store.is_trusted(ENDPOINT_A, MODEL_2, much_later));
    }

    #[test]
    fn same_endpoint_different_models_never_contaminate() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.mark_reasoning_model(ENDPOINT_A, MODEL_1, now);
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now + 1);
        // MODEL_2 gets its own success first, then fails — proving facts
        // stay per-slot rather than per-endpoint.
        store.record_success(ENDPOINT_A, MODEL_2, 2048, now + 2);
        store.record_error(ENDPOINT_A, MODEL_2, now + 3);

        let model_one = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert!(model_one.reasoning_model);
        assert_eq!(model_one.effective_max_tokens, 4096);
        assert_eq!(model_one.error_count, 0);

        let model_two = store.get(ENDPOINT_A, MODEL_2).unwrap();
        assert!(!model_two.reasoning_model);
        assert_eq!(model_two.success_count, 1);
        assert_eq!(model_two.error_count, 1);
    }

    #[test]
    fn first_failure_creates_no_fact_no_budget_inflation() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_error(ENDPOINT_A, MODEL_1, now);
        assert!(
            store.get(ENDPOINT_A, MODEL_1).is_none(),
            "a failed slot with zero successes must not learn an unproven budget"
        );
        assert_eq!(
            store.effective_budget_for(ENDPOINT_A, MODEL_1, 2048, now),
            2048
        );
    }

    #[test]
    fn errors_after_successes_do_not_ratchet_budget_upward() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        store.record_error(ENDPOINT_A, MODEL_1, now + 1);
        let entry = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert_eq!(
            entry.effective_max_tokens, 4096,
            "errors keep the last working budget"
        );
    }

    #[test]
    fn user_overrides_pin_trust_and_regress_after_three_errors() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.apply_user_override(
            ENDPOINT_A,
            MODEL_1,
            Some(MAX_JUDGE_BUDGET),
            Some(ProviderTransport::OpenAiResponses),
            now,
        );
        let entry = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert_eq!(entry.confidence, MAX_ORGANIC_CONFIDENCE);
        assert_eq!(
            store.effective_budget_for(ENDPOINT_A, MODEL_1, 2048, now + 100 * DAY),
            MAX_JUDGE_BUDGET
        );

        store.record_error(ENDPOINT_A, MODEL_1, now + 1);
        store.record_error(ENDPOINT_A, MODEL_1, now + 2);
        assert!(store.get(ENDPOINT_A, MODEL_1).unwrap().user_override);

        store.record_error(ENDPOINT_A, MODEL_1, now + 3);
        let regressed = store.get(ENDPOINT_A, MODEL_1).unwrap();
        assert!(!regressed.user_override);
        assert_eq!(regressed.override_errors, 0);
        assert_eq!(regressed.confidence, FIRST_LEARN_CONFIDENCE);
        // Transport survives regression (still a proven fact).
        assert_eq!(
            regressed.transport,
            Some(ProviderTransport::OpenAiResponses)
        );
    }

    #[test]
    fn prune_orphans_keeps_chain_and_managed_keys_only() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 2048, now);
        store.record_success("https://removed.example/v1", MODEL_2, 2048, now);
        store.record_success("managed://judge", "modelwarden-managed-judge", 1024, now);

        let mut keep = BTreeSet::new();
        keep.insert((ENDPOINT_A.to_string(), MODEL_1.to_string()));
        keep.insert((
            "managed://judge".to_string(),
            "modelwarden-managed-judge".to_string(),
        ));
        let pruned = store.prune_orphans(&keep);

        assert_eq!(pruned, 1);
        let snapshot = store.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert!(snapshot.contains_key(&(ENDPOINT_A.to_string(), MODEL_1.to_string())));
        assert!(snapshot.contains_key(&(
            "managed://judge".to_string(),
            "modelwarden-managed-judge".to_string(),
        )));
    }

    #[test]
    fn serde_roundtrip_preserves_entries() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        store.learn_transport(ENDPOINT_A, MODEL_1, ProviderTransport::OpenAiResponses, now);

        let json = serde_json::to_value(serialize_entries(&store.snapshot())).unwrap();
        let loaded: Vec<SerializedLearnedEntry> = serde_json::from_value(json).unwrap();

        let roundtrip = JudgeLearnedStore::new();
        roundtrip.replace_all(deserialize_entries(loaded));
        let entry = roundtrip.get(ENDPOINT_A, MODEL_1).unwrap();
        assert_eq!(entry.effective_max_tokens, 4096);
        assert_eq!(entry.transport, Some(ProviderTransport::OpenAiResponses));
    }

    #[test]
    fn unknown_slot_reports_default_budget_and_untrusted() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        assert_eq!(
            store.effective_budget_for(ENDPOINT_A, MODEL_1, 2048, now),
            2048
        );
        assert!(!store.is_trusted(ENDPOINT_A, MODEL_1, now));
        assert!(store.learned_transport(ENDPOINT_A, MODEL_1).is_none());
    }

    #[test]
    fn clear_actions_empty_the_store() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 2048, now);
        store.record_success(ENDPOINT_A, MODEL_2, 2048, now);
        assert!(store.clear_entry(ENDPOINT_A, MODEL_1));
        assert_eq!(store.snapshot().len(), 1);
        store.clear_all();
        assert!(store.snapshot().is_empty());
    }
}

// ---------------------------------------------------------------------------
// Sidecar envelope + startup policy (plan T10)
// ---------------------------------------------------------------------------

/// On-disk sidecar shape for `{config}.judge-learning.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearningFileEnvelope {
    pub schema_version: u16,
    pub entries: Vec<SerializedLearnedEntry>,
}

impl LearningFileEnvelope {
    pub fn encode(entries: &BTreeMap<LearnedKey, LearnedAdaptation>) -> Vec<u8> {
        let envelope = Self {
            schema_version: JUDGE_LEARNING_SCHEMA_VERSION,
            entries: serialize_entries(entries),
        };
        serde_json::to_vec_pretty(&envelope).expect("learning envelope serialization cannot fail")
    }

    /// Decode with a strict schema-version gate and value validation; unknown
    /// future versions or oversized/invalid entries are rejected or clamped,
    /// and `user_override` flags from unauthenticated disk bytes are ignored.
    pub fn decode(bytes: &[u8]) -> Result<BTreeMap<LearnedKey, LearnedAdaptation>, String> {
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("judge-learning sidecar parse failed: {error}"))?;
        if envelope.schema_version != JUDGE_LEARNING_SCHEMA_VERSION {
            return Err(format!(
                "judge-learning sidecar schema version {} != supported {}",
                envelope.schema_version, JUDGE_LEARNING_SCHEMA_VERSION
            ));
        }
        if envelope.entries.len() > MAX_LEARNED_ENTRIES {
            return Err(format!(
                "judge-learning sidecar has {} entries, exceeding limit {}",
                envelope.entries.len(),
                MAX_LEARNED_ENTRIES
            ));
        }
        let max_budget = crate::judge_core::MAX_JUDGE_BUDGET;
        let mut sanitized = Vec::with_capacity(envelope.entries.len());
        for mut entry in envelope.entries {
            if entry.endpoint.is_empty()
                || entry.endpoint.len() > MAX_LEARNING_KEY_BYTES
                || entry.model.is_empty()
                || entry.model.len() > MAX_LEARNING_KEY_BYTES
            {
                return Err("judge-learning sidecar contains invalid slot key length".to_string());
            }
            if entry.adaptation.effective_max_tokens != BUDGET_UNKNOWN {
                entry.adaptation.effective_max_tokens =
                    entry.adaptation.effective_max_tokens.clamp(1, max_budget);
            }
            entry.adaptation.confidence = entry.adaptation.confidence.min(MAX_ORGANIC_CONFIDENCE);
            // Sidecars carry no at-rest integrity protection; never trust
            // disk-supplied manual overrides to bypass decay/startup policy.
            entry.adaptation.user_override = false;
            entry.adaptation.override_errors = 0;
            if entry.adaptation.recent_working_budgets.len() > BUDGET_SAMPLE_WINDOW {
                let excess = entry.adaptation.recent_working_budgets.len() - BUDGET_SAMPLE_WINDOW;
                entry.adaptation.recent_working_budgets.drain(..excess);
            }
            for sample in &mut entry.adaptation.recent_working_budgets {
                *sample = (*sample).clamp(1, max_budget);
            }
            sanitized.push(entry);
        }
        Ok(deserialize_entries(sanitized))
    }
}

/// Startup-load policy (plan T10): apply idle decay to every entry, keep
/// trusted facts and user overrides, drop decayed-out entries while recording
/// a warning per dropped fact so the loader can surface them BEFORE pruning.
///
/// Clock rollback is absorbed by [`decayed_confidence`] (age clamped ≥ 0).
pub fn apply_startup_policy(
    loaded: BTreeMap<LearnedKey, LearnedAdaptation>,
    now: i64,
) -> (BTreeMap<LearnedKey, LearnedAdaptation>, Vec<String>) {
    let mut kept = BTreeMap::new();
    let mut warnings = Vec::new();
    for (key, entry) in loaded {
        if entry.user_override {
            kept.insert(key, entry);
            continue;
        }
        let decayed = entry_decayed_confidence(&entry, now);
        if decayed >= TRUST_THRESHOLD {
            kept.insert(key, entry);
        } else {
            warnings.push(format!(
                "learned fact for '{}' × '{}' decayed to {:.1} (below trust {}) — will re-learn",
                key.0, key.1, decayed, TRUST_THRESHOLD as u8
            ));
        }
    }
    (kept, warnings)
}

#[cfg(test)]
mod learning_persistence_tests {
    use super::*;
    use crate::judge_core::MAX_JUDGE_BUDGET;

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    #[test]
    fn envelope_roundtrip_and_schema_gate() {
        let store = JudgeLearnedStore::new();
        store.record_success("https://a/v1", "m1", 4096, NOW);

        let bytes = LearningFileEnvelope::encode(&store.snapshot());
        let decoded = LearningFileEnvelope::decode(&bytes).expect("roundtrip");
        assert_eq!(decoded.len(), 1);
        assert_eq!(
            decoded
                .get(&("https://a/v1".into(), "m1".into()))
                .unwrap()
                .effective_max_tokens,
            4096
        );

        // Future/unknown schema version is rejected outright.
        let mut mutated: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        mutated["schema_version"] = serde_json::from_value(99u16.into()).unwrap();
        let bad_bytes = serde_json::to_vec(&mutated).unwrap();
        assert!(LearningFileEnvelope::decode(&bad_bytes).is_err());

        // Garbage is rejected without panicking.
        assert!(LearningFileEnvelope::decode(b"not json").is_err());
    }

    #[test]
    fn every_mutation_bumps_the_persistence_version() {
        let store = JudgeLearnedStore::new();
        assert_eq!(store.version(), 0);
        store.record_success("https://a/v1", "m1", 2048, NOW);
        let v1 = store.version();
        assert!(v1 > 0);
        store.record_error("https://a/v1", "m2", NOW + 1);
        assert!(store.version() > v1);
        let before = store.version();
        // Read-only paths never bump.
        let _ = store.snapshot();
        let _ = store.get("https://a/v1", "m1");
        let _ = store.is_trusted("https://a/v1", "m1", NOW);
        assert_eq!(store.version(), before);
        store.clear_all();
        assert!(store.version() > before);
    }

    #[test]
    fn version_never_advances_before_entries_lock_mutation_completes() {
        let store = std::sync::Arc::new(JudgeLearnedStore::new());
        store.record_success("https://a/v1", "m1", 4096, NOW);
        let v_before = store.version();
        let guard = store.entries.lock().unwrap();
        let s = store.clone();
        let handle = std::thread::spawn(move || {
            s.clear_all();
        });
        std::thread::yield_now();
        // While the entries lock is held by the reader, version MUST stay at v_before.
        assert_eq!(store.version(), v_before);
        drop(guard);
        handle.join().unwrap();
        let (v_after, snap) = store.snapshot_with_version();
        assert_eq!(v_after, v_before + 1);
        assert!(snap.is_empty());
    }

    #[test]
    fn startup_policy_decays_filters_and_warns() {
        let mut loaded: BTreeMap<LearnedKey, LearnedAdaptation> = BTreeMap::new();

        // Fresh trusted fact survives.
        let mut fresh = LearnedAdaptation::fresh(NOW - DAY, 4096);
        fresh.last_success_at = Some(NOW - DAY);
        fresh.confidence = FIRST_LEARN_CONFIDENCE;
        loaded.insert(("a".into(), "fresh".into()), fresh.clone());

        // Aged-out fact (raw 60, idle 70 days → decayed 25) drops WITH warning.
        let mut stale = LearnedAdaptation::fresh(NOW - 70 * DAY, 4096);
        stale.last_success_at = Some(NOW - 70 * DAY);
        loaded.insert(("a".into(), "stale".into()), stale.clone());

        // User override is immune to decay.
        let mut manual = LearnedAdaptation::fresh(NOW - 90 * DAY, MAX_JUDGE_BUDGET);
        manual.user_override = true;
        manual.confidence = MAX_ORGANIC_CONFIDENCE;
        loaded.insert(("b".into(), "manual".into()), manual);

        let (kept, warnings) = apply_startup_policy(loaded, NOW);
        assert_eq!(kept.len(), 2);
        assert!(kept.contains_key(&("a".into(), "fresh".into())));
        assert!(kept.contains_key(&("b".into(), "manual".into())));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("'stale'"), "warning names the slot");
        assert!(warnings[0].contains("re-learn"));
    }

    #[test]
    fn transport_does_not_make_budget_facts_immortal_or_error_immune() {
        let store = JudgeLearnedStore::new();
        let now = NOW;
        store.learn_transport(
            "https://a/v1",
            "m1",
            ProviderTransport::OpenAiResponses,
            now,
        );
        store.record_success("https://a/v1", "m1", 4096, now);

        // Idle decay de-trusts budget use while transport remains known.
        let later = now + 100 * DAY;
        assert!(!store.is_trusted("https://a/v1", "m1", later));
        assert_eq!(
            store.effective_budget_for("https://a/v1", "m1", 2048, later),
            2048
        );
        assert_eq!(
            store.learned_transport("https://a/v1", "m1"),
            Some(ProviderTransport::OpenAiResponses)
        );

        // Repeated errors also drop confidence below trust even with transport set.
        store.record_success("https://a/v1", "m1", 4096, now);
        for tick in 1..=3 {
            store.record_error("https://a/v1", "m1", now + tick);
        }
        assert!(!store.is_trusted("https://a/v1", "m1", now + 4));
    }

    #[test]
    fn decode_clamps_values_strips_disk_override_and_caps_entries() {
        let mut entry = LearnedAdaptation::fresh(NOW, u32::MAX);
        entry.user_override = true;
        entry.override_errors = 2;
        entry.confidence = 100;
        entry.recent_working_budgets = vec![0; BUDGET_SAMPLE_WINDOW + 3];
        let mut map = BTreeMap::new();
        map.insert(("https://a/v1".into(), "m1".into()), entry);
        let bytes = LearningFileEnvelope::encode(&map);
        let decoded = LearningFileEnvelope::decode(&bytes).expect("clamped decode succeeds");
        let loaded = decoded.get(&("https://a/v1".into(), "m1".into())).unwrap();
        assert_eq!(loaded.effective_max_tokens, MAX_JUDGE_BUDGET);
        assert!(!loaded.user_override);
        assert_eq!(loaded.override_errors, 0);
        assert_eq!(loaded.confidence, MAX_ORGANIC_CONFIDENCE);
        assert_eq!(loaded.recent_working_budgets.len(), BUDGET_SAMPLE_WINDOW);
        assert!(
            loaded
                .recent_working_budgets
                .iter()
                .all(|v| *v >= 1 && *v <= MAX_JUDGE_BUDGET)
        );

        // Excess entries are rejected outright.
        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_LEARNED_ENTRIES {
            too_many.insert(
                ("https://a/v1".into(), format!("m-{i}")),
                LearnedAdaptation::fresh(NOW, 2048),
            );
        }
        let oversized = LearningFileEnvelope::encode(&too_many);
        assert!(LearningFileEnvelope::decode(&oversized).is_err());
    }
}

// ---------------------------------------------------------------------------
// Closed-set static warnings (plan T12)
// ---------------------------------------------------------------------------

/// Operator-facing configuration sanity warnings (CLOSED SET per plan):
/// 1. no caller-authorized Judge identity resolved while heuristic-only mode is off;
/// 2. duplicate `(endpoint, model, account_scope)` slots in the chain;
/// 3. a slot flagged as a reasoning model whose facts are no longer trusted
///    (escalations will burn round-trips every call until it characterizes).
pub fn judge_static_warnings(
    config: &crate::config::ModelWardenConfig,
    learned: &JudgeLearnedStore,
    now: i64,
) -> Vec<String> {
    let identities = config
        .resolve_judge_chain()
        .into_iter()
        .flatten()
        .map(|provider| {
            let scope = provider.judge_account_scope();
            (provider.endpoint, provider.model, scope)
        })
        .collect::<Vec<_>>();
    judge_static_warnings_for_scoped_identities(config, learned, now, &identities)
}

/// Evaluate warnings against unscoped `(endpoint, model)` identities (legacy
/// convenience wrapper; callers with resolved providers should prefer
/// [`judge_static_warnings_for_scoped_identities`]).
pub fn judge_static_warnings_for_identities(
    config: &crate::config::ModelWardenConfig,
    learned: &JudgeLearnedStore,
    now: i64,
    identities: &[(String, String)],
) -> Vec<String> {
    let scoped = identities
        .iter()
        .map(|(endpoint, model)| (endpoint.clone(), model.clone(), String::new()))
        .collect::<Vec<_>>();
    judge_static_warnings_for_scoped_identities(config, learned, now, &scoped)
}

/// Evaluate warnings against scoped `(endpoint, model, account_scope)`
/// identities resolved by the caller's authority. Distinct accounts sharing
/// the same `(endpoint, model)` (e.g. ChatGPT Plus + ChatGPT Free) are NOT
/// flagged as duplicates; genuine duplicates pointing to the same
/// `(endpoint, model, account_scope)` still warn. No raw credential material
/// is required by the learning store.
pub fn judge_static_warnings_for_scoped_identities(
    config: &crate::config::ModelWardenConfig,
    learned: &JudgeLearnedStore,
    now: i64,
    identities: &[(String, String, String)],
) -> Vec<String> {
    let mut warnings = Vec::new();

    if !config.heuristics_only && identities.is_empty() {
        warnings.push(
            "no usable Judge provider was resolved while heuristics_only is false — \
             flagged calls have no judge slot to consult"
                .to_string(),
        );
    }

    // Judge-chain v2: warnings key on the RESOLVED chain including non-secret
    // account scope, so two distinct accounts sharing (endpoint, model) are
    // never falsely flagged as duplicates while genuine same-account duplicates
    // still warn.
    let mut seen_slots: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut warned_trust: BTreeSet<LearnedKey> = BTreeSet::new();
    for (endpoint, model, account_scope) in identities {
        if !seen_slots.insert((endpoint.clone(), model.clone(), account_scope.clone())) {
            warnings.push(format!(
                "duplicate judge chain entry '{endpoint} × {model}' — later slots shadow earlier ones"
            ));
        }
        if warned_trust.insert((endpoint.clone(), model.clone()))
            && let Some(entry) = learned.get(endpoint, model)
            && entry.reasoning_model
            && !is_trusted_value(&entry, now)
        {
            warnings.push(format!(
                "reasoning model '{}' × '{}' lost trust ({} conf) — escalations will re-run until it re-characterizes",
                endpoint,
                model,
                entry_decayed_confidence(&entry, now).round() as u8
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod static_warning_tests {
    use super::*;
    use crate::config::ModelWardenConfig;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn base_config(chain: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "warn-test",
            "heuristics_only": false,
            "route": {},
            "judge": {"provider_chain": chain},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap()
    }

    #[test]
    fn empty_chain_warns_only_when_heuristics_are_live() {
        let config = base_config(json!([]));
        let warnings = judge_static_warnings(&config, global_learned_store(), NOW);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("no usable Judge provider was resolved"));

        let mut config = base_config(json!([]));
        config.heuristics_only = true;
        assert!(judge_static_warnings(&config, global_learned_store(), NOW).is_empty());
    }

    #[test]
    fn caller_authorized_managed_identity_suppresses_raw_chain_absence_warning() {
        let config = base_config(json!([]));
        let learned = JudgeLearnedStore::new();
        let identities = [(
            "https://managed.example/v1".to_string(),
            "managed".to_string(),
        )];
        let warnings = judge_static_warnings_for_identities(&config, &learned, NOW, &identities);
        assert!(
            warnings.is_empty(),
            "resolved managed identity should satisfy Judge availability: {warnings:?}"
        );
    }

    #[test]
    fn enabled_but_unresolved_managed_judge_still_warns() {
        let mut config = base_config(json!([]));
        let learned = JudgeLearnedStore::new();
        config.judge.managed = Some(crate::config::ManagedJudgeConfig {
            enabled: true,
            model: "managed".to_string(),
        });
        let warnings = judge_static_warnings_for_identities(&config, &learned, NOW, &[]);
        assert_eq!(warnings.len(), 1, "got {warnings:?}");
        assert!(warnings[0].contains("no usable Judge provider was resolved"));
    }

    #[test]
    fn invalid_local_reference_warns_after_resolution_drops_the_slot() {
        let config = base_config(json!([{"provider_ref":"missing-provider"}]));
        let learned = JudgeLearnedStore::new();
        let warnings = judge_static_warnings(&config, &learned, NOW);
        assert_eq!(warnings.len(), 1, "got {warnings:?}");
        assert!(warnings[0].contains("no usable Judge provider was resolved"));
    }

    #[test]
    fn duplicate_entries_warn() {
        let dup = json!([
            {"model":"m","endpoint":"https://x/v1","api_key":"k"},
            {"model":"m","endpoint":"https://x/v1","api_key":"k"}
        ]);
        let warnings = judge_static_warnings(&base_config(dup), global_learned_store(), NOW);
        assert!(
            warnings.iter().any(|w| w.contains("duplicate")),
            "got {warnings:?}"
        );
    }

    #[test]
    fn untrusted_reasoning_slot_warns() {
        let chain = json!([{"model":"m","endpoint":"https://r/v1","api_key":"k"}]);
        global_learned_store().mark_reasoning_model("https://r/v1", "m", NOW - 1);
        // Fresh mark is trusted → no third warning beyond possibly none.
        let warnings =
            judge_static_warnings(&base_config(chain.clone()), global_learned_store(), NOW);
        assert!(!warnings.iter().any(|w| w.contains("lost trust")));

        // Age it out (raw stays low from fresh; simulate aged decay window).
        let aged = NOW + 70 * DAY;
        let warnings = judge_static_warnings(&base_config(chain), global_learned_store(), aged);
        assert!(
            warnings.iter().any(|w| w.contains("lost trust")),
            "got {warnings:?}"
        );
        global_learned_store().clear_entry("https://r/v1", "m");
    }

    #[test]
    fn distinct_accounts_on_same_endpoint_and_model_produce_zero_duplicate_warnings() {
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "warn-multi-account",
            "heuristics_only": false,
            "route": {},
            "provider_accounts": {
                "chatgpt": {
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt"},
                    "transports": {
                        "default": {
                            "endpoint": "https://chatgpt.com/backend-api",
                            "format": "openai_responses"
                        }
                    }
                },
                "chatgpt_free": {
                    "auth": {"type": "openai_oauth", "credential_ref": "chatgpt_free"},
                    "transports": {
                        "default": {
                            "endpoint": "https://chatgpt.com/backend-api",
                            "format": "openai_responses"
                        }
                    }
                }
            },
            "provider_models": {
                "chatgpt/gpt-6-luna": {
                    "account_ref": "chatgpt",
                    "transport_ref": "default",
                    "model": "gpt-6-luna"
                },
                "chatgpt_free/gpt-6-luna": {
                    "account_ref": "chatgpt_free",
                    "transport_ref": "default",
                    "model": "gpt-6-luna"
                }
            },
            "judge": {
                "provider_chain": [
                    {"provider_ref": "chatgpt/gpt-6-luna"},
                    {"provider_ref": "chatgpt_free/gpt-6-luna"}
                ]
            },
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let learned = JudgeLearnedStore::new();
        let warnings = judge_static_warnings(&config, &learned, NOW);
        assert!(
            warnings.is_empty(),
            "ChatGPT Plus + ChatGPT Free on same endpoint+model must produce zero duplicate warnings, got: {warnings:?}"
        );

        // Adding a SECOND ChatGPT Plus slot MUST still trigger the genuine duplicate warning!
        let mut with_genuine_dup = config;
        with_genuine_dup
            .judge
            .provider_chain
            .push(serde_json::from_value(json!({"provider_ref": "chatgpt/gpt-6-luna"})).unwrap());
        let dup_warnings = judge_static_warnings(&with_genuine_dup, &learned, NOW);
        assert_eq!(dup_warnings.len(), 1, "got {dup_warnings:?}");
        assert!(dup_warnings[0].contains("duplicate judge chain entry"));
    }
}

#[cfg(test)]
mod unknown_budget_tests {
    use super::*;
    use crate::judge_core::ProviderTransport;

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn transport_only_fact_does_not_inflate_budget() {
        let store = JudgeLearnedStore::new();
        store.learn_transport("https://t/v1", "m", ProviderTransport::OpenAiResponses, NOW);
        assert_eq!(
            store.effective_budget_for("https://t/v1", "m", 2048, NOW),
            2048,
            "unknown budget falls back to config default"
        );
        // But the proven shape IS used.
        assert!(store.learned_transport("https://t/v1", "m").is_some());
    }

    #[test]
    fn reasoning_mark_alone_keeps_default_budget() {
        let store = JudgeLearnedStore::new();
        store.mark_reasoning_model("https://r/v1", "m", NOW);
        assert_eq!(
            store.effective_budget_for("https://r/v1", "m", 2048, NOW),
            2048
        );
        // And a later PROVEN success writes a real budget despite starting unknown.
        store.record_success("https://r/v1", "m", 4096, NOW + 1);
        assert_eq!(
            store.effective_budget_for("https://r/v1", "m", 2048, NOW + 1),
            4096
        );
    }
}

/// Owner 2026-11-23 (after-0.2.0 request 5): raising "Max completion tokens"
/// lifts a learned budget below it; a learned budget above it, and a
/// dashboard override, stay as they were.
#[cfg(test)]
mod setting_floor_tests {
    use super::*;

    const EP: &str = "https://floor.example.test/v1";
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_raised_setting_lifts_a_learned_budget_below_it() {
        let store = JudgeLearnedStore::new();
        store.record_success(EP, "qwen", 2048, NOW);
        assert!(store.is_trusted(EP, "qwen", NOW), "positive control");
        assert_eq!(store.effective_budget_for(EP, "qwen", 2048, NOW), 2048);
        // The owner's 11-23 change: 2048 to 16172.
        assert_eq!(store.effective_budget_for(EP, "qwen", 16_172, NOW), 16_172);
        // The learned fact itself is unchanged; the setting reads over it.
        assert_eq!(store.get(EP, "qwen").unwrap().effective_max_tokens, 2048);
    }

    #[test]
    fn a_learned_budget_above_the_setting_still_wins() {
        let store = JudgeLearnedStore::new();
        store.record_success(EP, "reasoner", 8192, NOW);
        assert_eq!(store.effective_budget_for(EP, "reasoner", 2048, NOW), 8192);
    }

    #[test]
    fn a_dashboard_override_below_the_setting_still_wins() {
        let store = JudgeLearnedStore::new();
        store.apply_user_override(EP, "pinned", Some(1024), None, NOW);
        assert_eq!(store.effective_budget_for(EP, "pinned", 16_172, NOW), 1024);
    }

    #[test]
    fn override_enforces_key_length_min_tokens_and_capacity() {
        const ENDPOINT_A: &str = "https://judge.example.test/v1";
        const MODEL_1: &str = "judge-model";
        let store = JudgeLearnedStore::new();
        let long_key = "a".repeat(MAX_LEARNING_KEY_BYTES + 1);
        assert!(
            store
                .try_apply_user_override("", "m", Some(512), None, 0)
                .is_err()
        );
        assert!(
            store
                .try_apply_user_override(ENDPOINT_A, "", Some(512), None, 0)
                .is_err()
        );
        assert!(
            store
                .try_apply_user_override(&long_key, "m", Some(512), None, 0)
                .is_err()
        );
        assert!(
            store
                .try_apply_user_override(ENDPOINT_A, &long_key, Some(512), None, 0)
                .is_err()
        );
        assert!(
            store
                .try_apply_user_override(
                    ENDPOINT_A,
                    MODEL_1,
                    Some(MIN_OVERRIDE_MAX_TOKENS - 1),
                    None,
                    0
                )
                .is_err()
        );
        // Legacy wrapper clamps up to the minimum floor instead of storing 1.
        store.apply_user_override(ENDPOINT_A, MODEL_1, Some(1), None, 0);
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            MIN_OVERRIDE_MAX_TOKENS
        );
        for i in 1..MAX_LEARNED_ENTRIES {
            let model = format!("m-{i}");
            store
                .try_apply_user_override(ENDPOINT_A, &model, Some(MIN_OVERRIDE_MAX_TOKENS), None, 0)
                .unwrap();
        }
        assert!(
            store
                .try_apply_user_override(ENDPOINT_A, "overflow", Some(512), None, 0)
                .is_err()
        );
        // Updating an existing entry still succeeds at capacity.
        assert!(
            store
                .try_apply_user_override(ENDPOINT_A, MODEL_1, Some(1024), None, 1)
                .is_ok()
        );
    }
}
