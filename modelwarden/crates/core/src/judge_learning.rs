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

/// Sentinel for [`LearnedAdaptation::effective_max_tokens`]: the fact-set
/// carries shape/reasoning knowledge but NO proven completion budget yet
/// (created via transport-shape or reasoning marks without a successful
/// verdict). Callers fall back to `judge.max_tokens`.
pub const BUDGET_UNKNOWN: u32 = 0;

/// A learned adaptation for one `(endpoint, model)` judge slot.
#[derive(Debug, Clone, PartialEq, Serialize)]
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
}

const INVALID_LEARNED_ADAPTATION: &str = "judge-learning adaptation is invalid";
const LEGACY_OVERRIDE_REJECTED: &str = "judge-learning legacy override state is not supported";

/// Deserialize-only compatibility boundary; legacy markers never become Free facts.
#[derive(Deserialize)]
struct LearnedAdaptationWire {
    effective_max_tokens: u32,
    transport: Option<ProviderTransport>,
    reasoning_model: bool,
    confidence: u8,
    success_count: u32,
    error_count: u32,
    success_streak: u32,
    learned_at: i64,
    #[serde(default)]
    last_success_at: Option<i64>,
    #[serde(default)]
    last_error_at: Option<i64>,
    #[serde(default)]
    user_override: bool,
    #[serde(default)]
    override_errors: u32,
}

impl<'de> Deserialize<'de> for LearnedAdaptation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = LearnedAdaptationWire::deserialize(deserializer)
            .map_err(|_| <D::Error as serde::de::Error>::custom(INVALID_LEARNED_ADAPTATION))?;
        if wire.user_override || wire.override_errors != 0 {
            return Err(<D::Error as serde::de::Error>::custom(
                LEGACY_OVERRIDE_REJECTED,
            ));
        }
        Ok(Self {
            effective_max_tokens: wire.effective_max_tokens,
            transport: wire.transport,
            reasoning_model: wire.reasoning_model,
            confidence: wire.confidence,
            success_count: wire.success_count,
            error_count: wire.error_count,
            success_streak: wire.success_streak,
            learned_at: wire.learned_at,
            last_success_at: wire.last_success_at,
            last_error_at: wire.last_error_at,
        })
    }
}

impl LearnedAdaptation {
    fn fresh(now: i64, working_max_tokens: u32) -> Self {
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
pub fn is_trusted_value(entry: &LearnedAdaptation, now: i64) -> bool {
    if entry.transport.is_some() {
        // Proven endpoint-shape facts do not expire with disuse.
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
    /// Logical event generation with the existing wrapping SeqCst policy.
    /// Authoritative persistence captures it together with the entries.
    version: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    test_probe: Mutex<Option<std::sync::Arc<StoreTestProbe>>>,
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

/// Declared after the entries guard, so publication also precedes unlock on unwind.
struct MutationGenerationGuard<'a>(&'a std::sync::atomic::AtomicU64);

impl Drop for MutationGenerationGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreTestEvent {
    BeforeEntriesLock,
    AfterEntriesOperation { changed: bool, entries: usize },
    CaptureBlocked,
    ProbeTimedOut,
}

#[cfg(test)]
#[derive(Debug)]
struct StoreTestProbe {
    events: std::sync::mpsc::Sender<StoreTestEvent>,
    before_lock_resume: Mutex<std::sync::mpsc::Receiver<()>>,
    after_operation_resume: Mutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(test)]
impl StoreTestProbe {
    fn pause(&self, event: StoreTestEvent, resume: &Mutex<std::sync::mpsc::Receiver<()>>) {
        // Nonblocking bounded-size events; the receiver never runs under this lock.
        let _ = self.events.send(event);
        let result = resume
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv_timeout(std::time::Duration::from_secs(5));
        if result.is_err() {
            let _ = self.events.send(StoreTestEvent::ProbeTimedOut);
        }
    }
}

impl JudgeLearnedStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn mutate_entries<R>(
        &self,
        operation: impl FnOnce(&mut BTreeMap<LearnedKey, LearnedAdaptation>) -> R,
    ) -> R {
        #[cfg(test)]
        let probe = self
            .test_probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        #[cfg(test)]
        if let Some(probe) = &probe {
            probe.pause(StoreTestEvent::BeforeEntriesLock, &probe.before_lock_resume);
        }
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let publication = MutationGenerationGuard(&self.version);
        #[cfg(test)]
        let before = probe.as_ref().map(|_| entries.clone());
        let result = operation(&mut entries);
        #[cfg(test)]
        if let Some(probe) = &probe {
            let changed = before.as_ref().is_some_and(|before| before != &*entries);
            probe.pause(
                StoreTestEvent::AfterEntriesOperation {
                    changed,
                    entries: entries.len(),
                },
                &probe.after_operation_resume,
            );
        }
        drop(publication);
        drop(entries);
        result
    }

    /// Advisory logical generation; persist only a coherent snapshot-with-generation pair.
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

    /// Capture an owned map and its matching generation under one entries lock.
    ///
    /// The lock is released before returning; encoding and filesystem work belong
    /// to the caller and must use this captured generation, not a later version read.
    pub fn snapshot_with_generation(&self) -> (BTreeMap<LearnedKey, LearnedAdaptation>, u64) {
        #[cfg(test)]
        let entries = {
            let probe = self
                .test_probe
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            match self.entries.try_lock() {
                Ok(entries) => entries,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if let Some(probe) = &probe {
                        let _ = probe.events.send(StoreTestEvent::CaptureBlocked);
                    }
                    self.entries
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                }
            }
        };
        #[cfg(not(test))]
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = entries.clone();
        let generation = self.version();
        drop(entries);
        (snapshot, generation)
    }

    /// Replace all entries (sidecar load path); caller owns validation/pruning.
    pub fn replace_all(&self, entries: BTreeMap<LearnedKey, LearnedAdaptation>) {
        self.mutate_entries(|current| *current = entries);
    }

    /// Effective completion budget for a slot: the learned value when trusted,
    /// otherwise the config default.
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
                entry.effective_max_tokens.max(1)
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

    /// Record a successful verdict using the minimal observed working budget.
    /// Budgets ratchet only downward; every success retains its logical event.
    pub fn record_success(&self, endpoint: &str, model: &str, working_max_tokens: u32, now: i64) {
        self.mutate_entries(|entries| {
            let key = Self::key(endpoint, model);
            match entries.get_mut(&key) {
                Some(entry) => {
                    entry.effective_max_tokens = if entry.effective_max_tokens == BUDGET_UNKNOWN {
                        // First PROVEN working budget replaces the unknown marker.
                        working_max_tokens.max(1)
                    } else {
                        entry.effective_max_tokens.min(working_max_tokens.max(1))
                    };
                    entry.success_count = entry.success_count.saturating_add(1);
                    entry.success_streak = entry.success_streak.saturating_add(1);
                    entry.last_success_at = Some(now);
                    entry.confidence = entry
                        .confidence
                        .saturating_add(SUCCESS_CONFIDENCE_STEP)
                        .min(MAX_ORGANIC_CONFIDENCE);
                }
                None => {
                    // The founding confidence already represents this proven event.
                    let mut fresh = LearnedAdaptation::fresh(now, working_max_tokens.max(1));
                    fresh.last_success_at = Some(now);
                    fresh.success_count = 1;
                    fresh.success_streak = 1;
                    entries.insert(key, fresh);
                }
            }
        });
    }

    /// Record a failure without inventing a fact or inflating its proven budget.
    pub fn record_error(&self, endpoint: &str, model: &str, now: i64) {
        self.mutate_entries(|entries| {
            let key = Self::key(endpoint, model);
            let Some(entry) = entries.get_mut(&key) else {
                // A first failure creates no fact, but keeps its existing logical event.
                return;
            };
            entry.error_count = entry.error_count.saturating_add(1);
            entry.success_streak = 0;
            entry.last_error_at = Some(now);
            entry.confidence = entry.confidence.saturating_sub(ERROR_CONFIDENCE_STEP);
        });
    }

    /// Persist a PROVEN transport fact; guesses alone never flip transport.
    /// Proven shapes retain the existing use-time trust exception.
    pub fn learn_transport(
        &self,
        endpoint: &str,
        model: &str,
        transport: ProviderTransport,
        now: i64,
    ) {
        self.mutate_entries(|entries| {
            let entry = entries
                .entry(Self::key(endpoint, model))
                .or_insert_with(|| LearnedAdaptation::fresh(now, BUDGET_UNKNOWN));
            entry.transport = Some(transport);
        });
    }

    /// Mark a slot as exhibiting the reasoning-exhaustion failure mode.
    pub fn mark_reasoning_model(&self, endpoint: &str, model: &str, now: i64) {
        self.mutate_entries(|entries| {
            let entry = entries
                .entry(Self::key(endpoint, model))
                .or_insert_with(|| LearnedAdaptation::fresh(now, BUDGET_UNKNOWN));
            entry.reasoning_model = true;
        });
    }

    /// Drop entries absent from the caller's current authorized slot identities.
    /// Every invocation keeps one logical event, including zero-removal calls.
    pub fn prune_orphans(&self, keep_keys: &BTreeSet<LearnedKey>) -> usize {
        self.mutate_entries(|entries| {
            let before = entries.len();
            entries.retain(|key, _| keep_keys.contains(key));
            before - entries.len()
        })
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
    fn budgets_ratchet_only_downward() {
        let store = JudgeLearnedStore::new();
        let now = 1_800_000_000;
        store.record_success(ENDPOINT_A, MODEL_1, 4096, now);
        // Outlier success at a higher budget cannot inflate the fact…
        store.record_success(ENDPOINT_A, MODEL_1, MAX_JUDGE_BUDGET, now + 1);
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            4096
        );
        // …but a smaller working budget lowers it (re-probe benefit).
        store.record_success(ENDPOINT_A, MODEL_1, 2048, now + 2);
        assert_eq!(
            store.get(ENDPOINT_A, MODEL_1).unwrap().effective_max_tokens,
            2048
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
}

// ---------------------------------------------------------------------------
// Sidecar envelope + startup policy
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

    /// Decode with a strict schema-version gate; unknown future versions are
    /// rejected without producing a replacement map for the caller.
    pub fn decode(bytes: &[u8]) -> Result<BTreeMap<LearnedKey, LearnedAdaptation>, String> {
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|_| "judge-learning sidecar parse failed".to_string())?;
        if envelope.schema_version != JUDGE_LEARNING_SCHEMA_VERSION {
            return Err(format!(
                "judge-learning sidecar schema version {} != supported {}",
                envelope.schema_version, JUDGE_LEARNING_SCHEMA_VERSION
            ));
        }
        Ok(deserialize_entries(envelope.entries))
    }
}

/// Startup-load policy: apply idle decay to every entry, keep
/// trusted organic facts, drop decayed-out entries while recording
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
        store.prune_orphans(&BTreeSet::new());
        assert!(store.version() > before);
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

        let (kept, warnings) = apply_startup_policy(loaded, NOW);
        assert_eq!(kept.len(), 1);
        assert!(kept.contains_key(&("a".into(), "fresh".into())));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("'stale'"), "warning names the slot");
        assert!(warnings[0].contains("re-learn"));
    }
}

// ---------------------------------------------------------------------------
// Closed-set static warnings
// ---------------------------------------------------------------------------

/// Operator-facing configuration sanity warnings (CLOSED SET per plan):
/// 1. no caller-authorized Judge identity resolved while heuristic-only mode is off;
/// 2. duplicate `(endpoint, model)` pairs in the chain;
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
        .map(|provider| (provider.endpoint, provider.model))
        .collect::<Vec<_>>();
    judge_static_warnings_for_identities(config, learned, now, &identities)
}

/// Evaluate warnings against identities resolved by the caller's authority.
/// `identities` contains only usable slots admitted by that authority; failed
/// references are omitted. No credential material is required by the learning
/// store.
pub fn judge_static_warnings_for_identities(
    config: &crate::config::ModelWardenConfig,
    learned: &JudgeLearnedStore,
    now: i64,
    identities: &[(String, String)],
) -> Vec<String> {
    let mut warnings = Vec::new();

    if !config.heuristics_only && identities.is_empty() {
        warnings.push(
            "no usable Judge provider was resolved while heuristics_only is false — \
             flagged calls have no judge slot to consult"
                .to_string(),
        );
    }

    // Judge-chain v2: warnings key on the RESOLVED chain — referenced slots
    // key their identity from the catalog, so duplicate-ref and lost-trust
    // checks see the same keys the runtime judges with.
    let mut seen: BTreeSet<LearnedKey> = BTreeSet::new();
    for key in identities {
        let key = key.clone();
        if !seen.insert(key.clone()) {
            warnings.push(format!(
                "duplicate judge chain entry '{} × {}' — later slots shadow earlier ones",
                key.0, key.1
            ));
        }
        if let Some(entry) = learned.get(&key.0, &key.1)
            && entry.reasoning_model
            && !is_trusted_value(&entry, now)
        {
            warnings.push(format!(
                "reasoning model '{}' × '{}' lost trust ({} conf) — escalations will re-run until it re-characterizes",
                key.0,
                key.1,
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
        let learned = JudgeLearnedStore::new();
        learned.mark_reasoning_model("https://r/v1", "m", NOW - 1);
        // Fresh mark is trusted → no third warning beyond possibly none.
        let warnings = judge_static_warnings(&base_config(chain.clone()), &learned, NOW);
        assert!(!warnings.iter().any(|w| w.contains("lost trust")));

        // Age it out (raw stays low from fresh; simulate aged decay window).
        let aged = NOW + 70 * DAY;
        let warnings = judge_static_warnings(&base_config(chain), &learned, aged);
        assert!(
            warnings.iter().any(|w| w.contains("lost trust")),
            "got {warnings:?}"
        );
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

#[cfg(test)]
mod organic_learning_controls {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const ENDPOINT: &str = "https://organic.example.test/v1";

    #[test]
    fn organic_transport_survives_errors_without_manual_override() {
        let store = JudgeLearnedStore::new();
        store.record_success(ENDPOINT, "organic", 4096, NOW);
        store.learn_transport(ENDPOINT, "organic", ProviderTransport::OpenAiResponses, NOW);
        for tick in 1..=3 {
            store.record_error(ENDPOINT, "organic", NOW + tick);
        }
        let entry = store.get(ENDPOINT, "organic").unwrap();
        assert_eq!(entry.transport, Some(ProviderTransport::OpenAiResponses));
        assert_eq!(entry.confidence, 0);
        assert_eq!(entry.error_count, 3);
        assert_eq!(entry.success_count, 1);
        assert_eq!(entry.success_streak, 0);
        assert_eq!(entry.last_error_at, Some(NOW + 3));
        assert_eq!(entry.effective_max_tokens, 4096);
        assert_eq!(
            store.learned_transport(ENDPOINT, "organic"),
            Some(ProviderTransport::OpenAiResponses)
        );
        assert!(store.is_trusted(ENDPOINT, "organic", NOW + 400 * 86_400));
    }

    #[test]
    fn replace_all_hydrates_organic_entries_without_reset_api() {
        let source = JudgeLearnedStore::new();
        source.record_success(ENDPOINT, "one", 4096, NOW);
        source.learn_transport(ENDPOINT, "one", ProviderTransport::OpenAiResponses, NOW);
        source.mark_reasoning_model(ENDPOINT, "two", NOW + 1);
        source.record_success(ENDPOINT, "two", 2048, NOW + 2);
        let encoded = LearningFileEnvelope::encode(&source.snapshot());
        let decoded = LearningFileEnvelope::decode(&encoded).unwrap();
        let target = JudgeLearnedStore::new();
        target.record_success(ENDPOINT, "previous", 1024, NOW);
        let before = target.version();
        target.replace_all(decoded);
        assert_eq!(target.snapshot(), source.snapshot());
        assert_eq!(target.version(), before.wrapping_add(1));
        assert!(target.get(ENDPOINT, "previous").is_none());
        assert_eq!(target.get(ENDPOINT, "one"), source.get(ENDPOINT, "one"));
        assert_eq!(target.get(ENDPOINT, "two"), source.get(ENDPOINT, "two"));
    }
}

#[cfg(test)]
mod legacy_learning_boundary_tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const ENDPOINT_SENTINEL: &str = "https://PRIVATE-LEARNING-ENDPOINT.example.test/v1";
    const MODEL_SENTINEL: &str = "PRIVATE-LEARNING-MODEL";
    const VALUE_SENTINEL: &str = "PRIVATE-LEARNING-MARKER-VALUE";

    #[derive(Clone, Copy, Debug)]
    enum Surface {
        Adaptation,
        Entry,
        Entries,
        Envelope,
        Decode,
    }

    const SURFACES: [Surface; 5] = [
        Surface::Adaptation,
        Surface::Entry,
        Surface::Entries,
        Surface::Envelope,
        Surface::Decode,
    ];

    fn organic() -> LearnedAdaptation {
        let store = JudgeLearnedStore::new();
        store.record_success(ENDPOINT_SENTINEL, MODEL_SENTINEL, 4096, NOW);
        store.learn_transport(
            ENDPOINT_SENTINEL,
            MODEL_SENTINEL,
            ProviderTransport::OpenAiResponses,
            NOW,
        );
        store.mark_reasoning_model(ENDPOINT_SENTINEL, MODEL_SENTINEL, NOW);
        store.get(ENDPOINT_SENTINEL, MODEL_SENTINEL).unwrap()
    }

    fn adaptation_raw(extra_members: &str) -> String {
        let base = serde_json::to_string(&organic()).unwrap();
        format!("{}{extra_members}}}", &base[..base.len() - 1])
    }

    fn entry_raw(adaptation: &str, endpoint: &str, model: &str) -> String {
        format!(
            "{{\"endpoint\":{},\"model\":{},{}",
            serde_json::to_string(endpoint).unwrap(),
            serde_json::to_string(model).unwrap(),
            &adaptation[1..],
        )
    }

    fn raw_for_surface(surface: Surface, adaptation: &str) -> String {
        let entry = entry_raw(adaptation, ENDPOINT_SENTINEL, MODEL_SENTINEL);
        match surface {
            Surface::Adaptation => adaptation.to_owned(),
            Surface::Entry => entry,
            Surface::Entries => format!("[{entry}]"),
            Surface::Envelope | Surface::Decode => {
                format!("{{\"schema_version\":1,\"entries\":[{entry}]}}")
            }
        }
    }

    fn read_surface(surface: Surface, adaptation: &str) -> Result<LearnedAdaptation, String> {
        let raw = raw_for_surface(surface, adaptation);
        match surface {
            Surface::Adaptation => {
                serde_json::from_str::<LearnedAdaptation>(&raw).map_err(|error| error.to_string())
            }
            Surface::Entry => serde_json::from_str::<SerializedLearnedEntry>(&raw)
                .map(|entry| entry.adaptation)
                .map_err(|error| error.to_string()),
            Surface::Entries => serde_json::from_str::<Vec<SerializedLearnedEntry>>(&raw)
                .map(|mut entries| entries.remove(0).adaptation)
                .map_err(|error| error.to_string()),
            Surface::Envelope => serde_json::from_str::<LearningFileEnvelope>(&raw)
                .map(|mut envelope| envelope.entries.remove(0).adaptation)
                .map_err(|error| error.to_string()),
            Surface::Decode => LearningFileEnvelope::decode(raw.as_bytes())
                .map(|entries| entries.into_values().next().unwrap()),
        }
    }

    fn assert_private_error(error: &str) {
        for sentinel in [ENDPOINT_SENTINEL, MODEL_SENTINEL, VALUE_SENTINEL] {
            assert!(
                !error.contains(sentinel),
                "rejection leaked record contents"
            );
        }
    }

    #[test]
    fn safe_legacy_shapes_preserve_all_organic_fields_at_every_surface() {
        let expected = organic();
        for surface in SURFACES {
            for extra in [
                "",
                ",\"user_override\":false,\"override_errors\":0",
                ",\"user_override\":false",
                ",\"override_errors\":0",
                ",\"future_extension\":{\"user_override\":true,\"nested\":[true,null,7]}",
            ] {
                let decoded = read_surface(surface, &adaptation_raw(extra)).unwrap();
                assert_eq!(decoded, expected, "{surface:?}: {extra}");
                let roundtrip = serde_json::to_string(&decoded).unwrap();
                assert_eq!(
                    serde_json::from_str::<LearnedAdaptation>(&roundtrip).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn active_legacy_markers_reject_at_every_surface() {
        for surface in SURFACES {
            for extra in [
                ",\"user_override\":true,\"override_errors\":0",
                ",\"user_override\":false,\"override_errors\":1",
                ",\"override_errors\":1",
                ",\"user_override\":true,\"override_errors\":7",
            ] {
                let error = read_surface(surface, &adaptation_raw(extra)).unwrap_err();
                assert_private_error(&error);
            }
        }
    }

    #[test]
    fn null_legacy_markers_and_wrong_types_reject_at_every_surface() {
        let string_boolean = format!(",\"user_override\":\"{VALUE_SENTINEL}\"");
        let string_counter = format!(",\"override_errors\":\"{VALUE_SENTINEL}\"");
        let object_counter = format!(",\"override_errors\":{{\"{VALUE_SENTINEL}\":true}}");
        let cases = [
            ("user_override_null", ",\"user_override\":null"),
            ("override_errors_null", ",\"override_errors\":null"),
            ("boolean_string", string_boolean.as_str()),
            ("boolean_number", ",\"user_override\":0"),
            ("boolean_array", ",\"user_override\":[]"),
            ("counter_string", string_counter.as_str()),
            ("counter_boolean", ",\"override_errors\":true"),
            ("counter_object", object_counter.as_str()),
            ("counter_array", ",\"override_errors\":[]"),
        ];
        for surface in SURFACES {
            for (name, extra) in cases {
                let result = read_surface(surface, &adaptation_raw(extra));
                assert!(result.is_err(), "{surface:?}: {name}");
                assert_private_error(&result.unwrap_err());
            }
        }
    }

    #[test]
    fn counter_numeric_shapes_preserve_the_typed_u32_contract_at_every_surface() {
        for surface in SURFACES {
            for raw_counter in ["0.0", "1e0", "-0", "4294967296", "\"0\""] {
                // The primitive's typed contract is the oracle, not a new lexical policy.
                let accepted =
                    serde_json::from_str::<u32>(raw_counter).is_ok_and(|value| value == 0);
                let extra = format!(",\"override_errors\":{raw_counter}");
                let result = read_surface(surface, &adaptation_raw(&extra));
                assert_eq!(result.is_ok(), accepted, "{surface:?}: {raw_counter}");
                match result {
                    Ok(value) => assert_eq!(value, organic()),
                    Err(error) => assert_private_error(&error),
                }
            }
        }
    }

    #[test]
    fn raw_duplicate_legacy_markers_reject_even_when_the_last_value_is_safe() {
        for surface in SURFACES {
            for extra in [
                ",\"user_override\":true,\"user_override\":false",
                ",\"user_override\":false,\"user_override\":false",
                ",\"override_errors\":7,\"override_errors\":0",
                ",\"override_errors\":0,\"override_errors\":0",
            ] {
                // Direct raw text preserves duplicates through the flattened entry path.
                let error = read_surface(surface, &adaptation_raw(extra)).unwrap_err();
                assert_private_error(&error);
            }
        }
    }

    #[test]
    fn malformed_organic_wire_errors_are_fixed_at_every_surface() {
        let mut malformed = Vec::new();
        for field in [
            "effective_max_tokens",
            "transport",
            "confidence",
            "last_success_at",
        ] {
            // Construct an invalid organic fixture; no raw legacy input is preprocessed.
            let mut value = serde_json::to_value(organic()).unwrap();
            value[field] = serde_json::json!(VALUE_SENTINEL);
            malformed.push(serde_json::to_string(&value).unwrap());
        }
        let mut missing = serde_json::to_value(organic()).unwrap();
        missing.as_object_mut().unwrap().remove("confidence");
        malformed.push(serde_json::to_string(&missing).unwrap());
        for surface in SURFACES {
            for raw in &malformed {
                let error = read_surface(surface, raw).unwrap_err();
                assert_private_error(&error);
                if !matches!(surface, Surface::Decode) {
                    assert!(error.contains(INVALID_LEARNED_ADAPTATION));
                }
            }
        }
    }

    #[test]
    fn retained_nullable_organic_fields_keep_missing_and_null_semantics() {
        let mut expected = organic();
        expected.transport = None;
        expected.last_success_at = None;
        expected.last_error_at = None;
        let mut missing = serde_json::to_value(organic()).unwrap();
        let mut nulls = missing.clone();
        for field in ["transport", "last_success_at", "last_error_at"] {
            missing.as_object_mut().unwrap().remove(field);
            nulls[field] = serde_json::Value::Null;
        }
        for surface in SURFACES {
            for raw in [
                serde_json::to_string(&missing).unwrap(),
                serde_json::to_string(&nulls).unwrap(),
            ] {
                assert_eq!(
                    read_surface(surface, &raw).unwrap(),
                    expected,
                    "{surface:?}"
                );
            }
        }
    }

    #[test]
    fn new_serialization_contains_no_legacy_marker_fields() {
        let adaptation = organic();
        let entry = SerializedLearnedEntry {
            endpoint: ENDPOINT_SENTINEL.to_owned(),
            model: MODEL_SENTINEL.to_owned(),
            adaptation: adaptation.clone(),
        };
        let envelope = LearningFileEnvelope {
            schema_version: JUDGE_LEARNING_SCHEMA_VERSION,
            entries: vec![entry.clone()],
        };
        for object in [
            serde_json::to_value(&adaptation).unwrap(),
            serde_json::to_value(&entry).unwrap(),
            serde_json::to_value(vec![entry.clone()]).unwrap()[0].clone(),
            serde_json::to_value(&envelope).unwrap()["entries"][0].clone(),
        ] {
            assert!(object.is_object());
            assert!(object.get("user_override").is_none());
            assert!(object.get("override_errors").is_none());
        }
        let encoded = LearningFileEnvelope::encode(&deserialize_entries(vec![entry]));
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(!text.contains("\"user_override\""));
        assert!(!text.contains("\"override_errors\""));
    }

    #[test]
    fn marked_mixed_envelopes_reject_as_whole_values_in_both_orders() {
        let valid = entry_raw(
            &adaptation_raw(""),
            "https://valid.example.test/v1",
            "valid",
        );
        let marked = entry_raw(
            &adaptation_raw(",\"user_override\":true"),
            ENDPOINT_SENTINEL,
            MODEL_SENTINEL,
        );
        let seeded = JudgeLearnedStore::new();
        seeded.record_success("https://kept.example.test/v1", "kept", 2048, NOW);
        let before = seeded.snapshot_with_generation();
        let empty = JudgeLearnedStore::new();
        for (first, second) in [(&valid, &marked), (&marked, &valid)] {
            let vector = format!("[{first},{second}]");
            let raw = format!("{{\"schema_version\":1,\"entries\":{vector}}}");
            let direct = serde_json::from_str::<LearningFileEnvelope>(&raw).unwrap_err();
            assert_private_error(&direct.to_string());
            let decoded = LearningFileEnvelope::decode(raw.as_bytes()).unwrap_err();
            assert_private_error(&decoded);
            assert!(serde_json::from_str::<Vec<SerializedLearnedEntry>>(&vector).is_err());
            assert_eq!(seeded.snapshot_with_generation(), before);
            assert!(empty.snapshot().is_empty());
            assert_eq!(empty.version(), 0);
        }
    }

    #[test]
    fn safe_legacy_and_marker_free_siblings_both_decode_in_both_orders() {
        let first_key = (
            "https://first.example.test/v1".to_owned(),
            "first".to_owned(),
        );
        let second_key = (
            "https://second.example.test/v1".to_owned(),
            "second".to_owned(),
        );
        let safe = entry_raw(
            &adaptation_raw(",\"user_override\":false,\"override_errors\":0"),
            &first_key.0,
            &first_key.1,
        );
        let ordinary = entry_raw(&adaptation_raw(""), &second_key.0, &second_key.1);
        let expected = BTreeMap::from([(first_key, organic()), (second_key, organic())]);
        for (first, second) in [(&safe, &ordinary), (&ordinary, &safe)] {
            let raw = format!("{{\"schema_version\":1,\"entries\":[{first},{second}]}}");
            let direct: LearningFileEnvelope = serde_json::from_str(&raw).unwrap();
            assert_eq!(deserialize_entries(direct.entries), expected);
            assert_eq!(
                LearningFileEnvelope::decode(raw.as_bytes()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn legacy_names_remain_case_sensitive_without_new_alias_authority() {
        for surface in SURFACES {
            let aliases = ",\"User_Override\":true,\"userOverride\":true,\"overrideErrors\":7";
            assert_eq!(
                read_surface(surface, &adaptation_raw(aliases)).unwrap(),
                organic()
            );
            let exact = format!("{aliases},\"user_override\":true");
            let error = read_surface(surface, &adaptation_raw(&exact)).unwrap_err();
            assert_private_error(&error);
        }
    }

    #[test]
    fn envelope_parse_failures_never_echo_record_sentinels() {
        let inputs = [
            format!("not JSON {VALUE_SENTINEL}"),
            format!("{{\"schema_version\":\"{VALUE_SENTINEL}\",\"entries\":[]}}"),
            format!("{{\"schema_version\":1,\"entries\":\"{MODEL_SENTINEL}\"}}"),
        ];
        for raw in inputs {
            let error = LearningFileEnvelope::decode(raw.as_bytes()).unwrap_err();
            assert_eq!(error, "judge-learning sidecar parse failed");
            assert_private_error(&error);
        }
    }
}

#[cfg(test)]
mod generation_capture_tests {
    use super::*;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    const NOW: i64 = 1_800_000_000;
    const ENDPOINT: &str = "https://generation.example.test/v1";
    const GUARD: Duration = Duration::from_secs(5);

    fn attach_probe(
        store: &JudgeLearnedStore,
    ) -> (
        mpsc::Receiver<StoreTestEvent>,
        mpsc::Sender<()>,
        mpsc::Sender<()>,
    ) {
        let (events, receive_events) = mpsc::channel();
        let (before_resume, before_lock_resume) = mpsc::channel();
        let (after_resume, after_operation_resume) = mpsc::channel();
        *store
            .test_probe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(StoreTestProbe {
            events,
            before_lock_resume: Mutex::new(before_lock_resume),
            after_operation_resume: Mutex::new(after_operation_resume),
        }));
        (receive_events, before_resume, after_resume)
    }

    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Success,
        Error,
        Transport,
        Reasoning,
        Replace,
        Prune,
        NoFactError,
        RepeatedTransport,
        RepeatedReasoning,
        EqualReplace,
        ZeroPrune,
        EmptyPrune,
    }

    impl Operation {
        fn setup(self, store: &JudgeLearnedStore) {
            match self {
                Self::Error | Self::EqualReplace | Self::ZeroPrune => {
                    store.record_success(ENDPOINT, "one", 4096, NOW);
                }
                Self::Prune => {
                    store.record_success(ENDPOINT, "one", 4096, NOW);
                    store.record_success(ENDPOINT, "two", 2048, NOW);
                }
                Self::RepeatedTransport => {
                    store.learn_transport(ENDPOINT, "one", ProviderTransport::OpenAiResponses, NOW);
                }
                Self::RepeatedReasoning => store.mark_reasoning_model(ENDPOINT, "one", NOW),
                _ => {}
            }
        }

        fn changes_map(self) -> bool {
            matches!(
                self,
                Self::Success
                    | Self::Error
                    | Self::Transport
                    | Self::Reasoning
                    | Self::Replace
                    | Self::Prune
            )
        }

        fn apply(self, store: &JudgeLearnedStore) {
            match self {
                Self::Success => store.record_success(ENDPOINT, "one", 4096, NOW),
                Self::Error => store.record_error(ENDPOINT, "one", NOW + 1),
                Self::NoFactError => store.record_error(ENDPOINT, "missing", NOW),
                Self::Transport | Self::RepeatedTransport => {
                    store.learn_transport(ENDPOINT, "one", ProviderTransport::OpenAiResponses, NOW)
                }
                Self::Reasoning | Self::RepeatedReasoning => {
                    store.mark_reasoning_model(ENDPOINT, "one", NOW);
                }
                Self::Replace => {
                    let producer = JudgeLearnedStore::new();
                    producer.record_success(ENDPOINT, "replacement", 2048, NOW);
                    store.replace_all(producer.snapshot());
                }
                Self::EqualReplace => store.replace_all(store.snapshot()),
                Self::Prune | Self::ZeroPrune => {
                    let keep = BTreeSet::from([(ENDPOINT.to_owned(), "one".to_owned())]);
                    store.prune_orphans(&keep);
                }
                Self::EmptyPrune => {
                    store.prune_orphans(&BTreeSet::new());
                }
            }
        }
    }

    #[test]
    fn retained_logical_operations_keep_their_exact_event_counts() {
        let store = JudgeLearnedStore::new();
        assert_eq!(store.version(), 0);
        store.record_error(ENDPOINT, "missing", NOW);
        assert_eq!(store.version(), 1);
        assert!(store.snapshot().is_empty());
        store.record_success(ENDPOINT, "one", 4096, NOW);
        assert_eq!(store.version(), 2);
        store.record_success(ENDPOINT, "one", 4096, NOW);
        assert_eq!(store.version(), 3);
        store.learn_transport(ENDPOINT, "one", ProviderTransport::OpenAiResponses, NOW);
        assert_eq!(store.version(), 4);
        store.learn_transport(ENDPOINT, "one", ProviderTransport::OpenAiResponses, NOW);
        assert_eq!(store.version(), 5);
        store.mark_reasoning_model(ENDPOINT, "one", NOW);
        assert_eq!(store.version(), 6);
        store.mark_reasoning_model(ENDPOINT, "one", NOW);
        assert_eq!(store.version(), 7);
        let equal = store.snapshot();
        store.replace_all(equal.clone());
        assert_eq!(store.version(), 8);
        assert_eq!(store.snapshot(), equal);
        let keep = BTreeSet::from([(ENDPOINT.to_owned(), "one".to_owned())]);
        assert_eq!(store.prune_orphans(&keep), 0);
        assert_eq!(store.version(), 9);
        assert_eq!(store.prune_orphans(&BTreeSet::new()), 1);
        assert_eq!(store.version(), 10);
        assert_eq!(store.prune_orphans(&BTreeSet::new()), 0);
        assert_eq!(store.version(), 11);
    }

    #[test]
    fn snapshot_with_generation_is_read_only_and_owned() {
        let store = JudgeLearnedStore::new();
        store.record_success(ENDPOINT, "one", 4096, NOW);
        let expected = store.snapshot();
        let generation = store.version();
        for _ in 0..3 {
            let (snapshot, captured_generation) = store.snapshot_with_generation();
            assert_eq!(snapshot, expected);
            assert_eq!(captured_generation, generation);
            let _ = store.get(ENDPOINT, "one");
            let _ = store.effective_budget_for(ENDPOINT, "one", 2048, NOW);
            let _ = store.learned_transport(ENDPOINT, "one");
            let _ = store.is_trusted(ENDPOINT, "one", NOW);
            assert_eq!(store.version(), generation);
        }
        let (owned, captured_generation) = store.snapshot_with_generation();
        store.record_error(ENDPOINT, "one", NOW + 1);
        assert_eq!(owned, expected);
        assert_eq!(captured_generation, generation);
        assert_ne!(owned, store.snapshot());
    }

    #[test]
    fn actual_producers_publish_after_entries_operation_and_before_capture_unlocks() {
        for operation in [
            Operation::Success,
            Operation::Error,
            Operation::Transport,
            Operation::Reasoning,
            Operation::Replace,
            Operation::Prune,
        ] {
            observe_operation_publication(operation);
        }
    }

    #[test]
    fn no_fact_repeated_equal_and_zero_prune_events_publish_under_the_same_lock() {
        for operation in [
            Operation::NoFactError,
            Operation::RepeatedTransport,
            Operation::RepeatedReasoning,
            Operation::EqualReplace,
            Operation::ZeroPrune,
            Operation::EmptyPrune,
        ] {
            observe_operation_publication(operation);
        }
    }

    fn observe_operation_publication(operation: Operation) {
        let store = Arc::new(JudgeLearnedStore::new());
        operation.setup(&store);
        let before = store.snapshot();
        let generation = store.version();
        let (events, before_resume, after_resume) = attach_probe(&store);
        let (producer_done, producer_finished) = mpsc::channel();
        let producer_store = store.clone();
        let producer = std::thread::spawn(move || {
            operation.apply(&producer_store);
            let _ = producer_done.send(());
        });

        assert_eq!(
            events.recv_timeout(GUARD).unwrap(),
            StoreTestEvent::BeforeEntriesLock,
            "{operation:?}"
        );
        assert_eq!(store.version(), generation);
        assert_eq!(store.snapshot(), before);
        before_resume.send(()).unwrap();
        match events.recv_timeout(GUARD).unwrap() {
            StoreTestEvent::AfterEntriesOperation { changed, entries } => {
                assert_eq!(changed, operation.changes_map(), "{operation:?}");
                if operation.changes_map() {
                    assert!(entries > 0, "{operation:?}");
                }
            }
            event => panic!("unexpected producer event for {operation:?}: {event:?}"),
        }
        // The real entries operation has finished, but publication is paused
        // while that same entries guard remains held.
        assert_eq!(store.version(), generation);
        assert!(matches!(
            store.entries.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        let capture_store = store.clone();
        let (captured, receive_capture) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let pair = capture_store.snapshot_with_generation();
            let _ = captured.send(pair);
        });
        assert_eq!(
            events.recv_timeout(GUARD).unwrap(),
            StoreTestEvent::CaptureBlocked,
            "the actual capture attempted the held entries mutex"
        );
        assert!(matches!(
            receive_capture.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        after_resume.send(()).unwrap();
        producer_finished.recv_timeout(GUARD).unwrap();
        let (snapshot, captured_generation) = receive_capture.recv_timeout(GUARD).unwrap();
        producer.join().unwrap();
        reader.join().unwrap();
        assert_eq!(captured_generation, generation.wrapping_add(1));
        assert_eq!(snapshot, store.snapshot());
        assert_eq!(store.version(), captured_generation);
        if operation.changes_map() {
            assert_ne!(snapshot, before, "{operation:?}");
        } else {
            assert_eq!(snapshot, before, "{operation:?}");
        }
        assert!(!matches!(
            events.try_recv(),
            Ok(StoreTestEvent::ProbeTimedOut)
        ));
    }

    #[test]
    fn a_captured_generation_and_payload_remain_older_than_a_later_real_mutation() {
        let store = JudgeLearnedStore::new();
        store.record_success(ENDPOINT, "one", 4096, NOW);
        let (captured, generation) = store.snapshot_with_generation();
        store.record_error(ENDPOINT, "one", NOW + 1);
        let later_generation = store.version();
        let encoded = LearningFileEnvelope::encode(&captured);
        assert_eq!(LearningFileEnvelope::decode(&encoded).unwrap(), captured);
        assert_eq!(later_generation, generation.wrapping_add(1));
        assert_ne!(later_generation, generation);
        assert_eq!(
            captured[&(ENDPOINT.to_owned(), "one".to_owned())].error_count,
            0
        );
        assert_eq!(store.get(ENDPOINT, "one").unwrap().error_count, 1);
        assert_ne!(captured, store.snapshot());
    }

    #[test]
    fn mutation_unwind_publishes_dirty_state_before_poisoned_entries_unlock() {
        let store = JudgeLearnedStore::new();
        store.record_success(ENDPOINT, "one", 4096, NOW);
        let before = store.snapshot();
        let generation = store.version();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.mutate_entries::<()>(|entries| {
                let entry = entries
                    .get_mut(&(ENDPOINT.to_owned(), "one".to_owned()))
                    .unwrap();
                entry.error_count = entry.error_count.saturating_add(1);
                panic!("injected private mutation unwind");
            });
        }));
        assert!(outcome.is_err());
        assert!(store.entries.is_poisoned());
        assert_eq!(store.version(), generation.wrapping_add(1));
        let (snapshot, captured_generation) = store.snapshot_with_generation();
        assert_eq!(captured_generation, generation.wrapping_add(1));
        assert_ne!(snapshot, before);
        assert_eq!(
            snapshot[&(ENDPOINT.to_owned(), "one".to_owned())].error_count,
            1
        );
        assert_eq!(store.version(), captured_generation);
    }

    #[test]
    fn generation_keeps_the_existing_atomic_wrapping_policy() {
        let store = JudgeLearnedStore::new();
        store
            .version
            .store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
        store.record_success(ENDPOINT, "one", 4096, NOW);
        let (snapshot, generation) = store.snapshot_with_generation();
        assert_eq!(generation, 0);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(store.version(), 0);
        store.record_error(ENDPOINT, "one", NOW + 1);
        assert_eq!(store.snapshot_with_generation().1, 1);
    }
}
