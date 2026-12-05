//! Judge provider cooldown store.
//!
//! When a judge slot terminates in doom repeatedly (every budget rung and
//! transport fallback exhausted), it stops earning requests: consecutive doom
//! events place the `(endpoint, model)` slot on an exponentially growing
//! cooldown (15 min → ×2 per repeat, capped at 60 min). Chain iteration skips
//! cooled slots; if EVERY slot is cooled, every slot is attempted anyway, in
//! config order, so existing `on_error` semantics are preserved
//! (fail-open/closed unchanged) and a network outage ends with the first
//! answer.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// First cooldown duration once the doom threshold is reached.
pub const COOLDOWN_BASE_SECS: i64 = 15 * 60;
/// Upper bound for repeated-doom cooldowns.
pub const COOLDOWN_MAX_SECS: i64 = 60 * 60;
/// Consecutive terminal failures required before a slot cools down.
pub const DOOM_THRESHOLD: u32 = 2;
/// Failures this far apart are not a streak (owner, 2026-10-14: distinguish a
/// cold start from persistent failure). A local model loaded on demand and
/// unloaded when idle times out once on its first call after a pause; one
/// such failure per pause must not cool the slot. While a slot is below the
/// threshold, a failure more than this long after the previous one starts a
/// new count. A cooling slot keeps its count, so repeated failures still
/// double the cooldown.
pub const DOOM_STREAK_WINDOW_SECS: i64 = 5 * 60;

type LearnedKey = (String, String);

/// One planned chain position for the failover drivers ([`Self::index`] into
/// the caller's provider list) plus its forced-attempt flag.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChainSlot {
    /// Index into the caller's `(endpoint, model)` provider list.
    pub index: usize,
    /// Attempt this slot EVEN WHEN COOLING. Only ever set, on every slot,
    /// when the ENTIRE chain is cooled, preserving existing `on_error`
    /// semantics (an evaluation never silently becomes a no-op).
    pub ignore_cooling: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct CooldownEntry {
    consecutive_dooms: u32,
    /// Epoch seconds when the current cooldown expires.
    until: i64,
    /// Epoch seconds of the latest failure.
    last_doom: i64,
}

/// Thread-safe single-instance judge cooldown registry.
#[derive(Debug, Default)]
pub struct JudgeCooldownStore {
    entries: Mutex<BTreeMap<LearnedKey, CooldownEntry>>,
}

/// Process-wide single cooldown registry (mirrors [`crate::judge_learning::
/// global_learned_store`]).
pub fn global_cooldown_store() -> &'static JudgeCooldownStore {
    static STORE: std::sync::OnceLock<JudgeCooldownStore> = std::sync::OnceLock::new();
    STORE.get_or_init(JudgeCooldownStore::new)
}

impl JudgeCooldownStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(endpoint: &str, model: &str) -> LearnedKey {
        (endpoint.to_string(), model.to_string())
    }

    fn duration_for(consecutive_dooms: u32) -> i64 {
        // Shift bound keeps the multiplication well inside i64; the min()
        // cap does the real limiting.
        let doublings = consecutive_dooms.saturating_sub(DOOM_THRESHOLD).min(30);
        COOLDOWN_BASE_SECS
            .saturating_mul(1i64 << doublings)
            .min(COOLDOWN_MAX_SECS)
    }

    /// Record a terminal failure for a slot. Returns the new cooldown expiry
    /// when this event crosses the threshold or extends an existing cooldown;
    /// `None` while the slot is merely accumulating failures below the
    /// threshold.
    pub fn record_doom(&self, endpoint: &str, model: &str, now: i64) -> Option<i64> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = Self::key(endpoint, model);
        let entry = entries.entry(key).or_insert(CooldownEntry {
            consecutive_dooms: 0,
            until: 0,
            last_doom: now,
        });
        if entry.consecutive_dooms < DOOM_THRESHOLD
            && now.saturating_sub(entry.last_doom) > DOOM_STREAK_WINDOW_SECS
        {
            entry.consecutive_dooms = 0;
        }
        entry.last_doom = now;
        entry.consecutive_dooms = entry.consecutive_dooms.saturating_add(1);
        if entry.consecutive_dooms >= DOOM_THRESHOLD {
            // Repeat dooms double from the base, capped at the maximum. If the
            // slot is already cooling, extend from `now` rather than stacking.
            let duration = Self::duration_for(entry.consecutive_dooms);
            entry.until = now + duration;
            Some(entry.until)
        } else {
            None
        }
    }

    /// A successful verdict instantly clears doom history and any active
    /// cooldown (plan rule).
    pub fn record_success(&self, endpoint: &str, model: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&Self::key(endpoint, model));
    }

    pub fn is_cooled(&self, endpoint: &str, model: &str, now: i64) -> bool {
        self.active_cooldown_until(endpoint, model, now).is_some()
    }

    /// Remaining cooldown expiry for a slot, if still cooling (lazy expiry —
    /// elapsed windows simply stop reporting).
    pub fn active_cooldown_until(&self, endpoint: &str, model: &str, now: i64) -> Option<i64> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = entries.get(&Self::key(endpoint, model))?;
        if entry.consecutive_dooms < DOOM_THRESHOLD || entry.until <= now {
            return None;
        }
        Some(entry.until)
    }

    /// Single-home chain plan (T7/T8 failover sites consume this instead of
    /// each re-implementing the lock-skip-fallback block): preserve config
    /// order, drop cooled slots; when NO slot remains usable every
    /// configured slot is planned, in order, with `ignore_cooling = true` so
    /// `on_error` semantics are preserved.
    pub fn plan_chain_order(&self, providers: &[(String, String)], now: i64) -> Vec<ChainSlot> {
        let mut plan: Vec<ChainSlot> = providers
            .iter()
            .enumerate()
            .filter(|(_, (endpoint, model))| !self.is_cooled(endpoint, model, now))
            .map(|(index, _)| ChainSlot {
                index,
                ignore_cooling: false,
            })
            .collect();
        // Every slot cooling: try them all, in config order, rather than only
        // the first. A network outage cools every slot at once (2026-10-26:
        // a 4-minute DNS failure cooled all five for 15 minutes, and the
        // first, still timing out, failed every flagged call closed). The
        // first slot that answers clears its own cooldown; if none does,
        // `on_error` applies exactly as before.
        if plan.is_empty() {
            plan = (0..providers.len())
                .map(|index| ChainSlot {
                    index,
                    ignore_cooling: true,
                })
                .collect();
        }
        plan
    }

    /// [`Self::plan_chain_order`] for one Judge call under
    /// `judge.fallback_on_error`. With fallback on (the default) every
    /// configured provider is in play, so a provider's error moves on to the
    /// next judge in the chain. With fallback off only the first configured
    /// provider is in play: its error goes straight to `on_error`, and the
    /// later providers receive nothing.
    pub fn plan_judge_call(
        &self,
        providers: &[(String, String)],
        now: i64,
        fallback_on_error: bool,
    ) -> Vec<ChainSlot> {
        let in_play = if fallback_on_error {
            providers
        } else {
            &providers[..providers.len().min(1)]
        };
        self.plan_chain_order(in_play, now)
    }

    /// Clear every cooldown entry (dashboard reset-all action, plan T12).
    pub fn clear_all(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Snapshot of active `(endpoint, model, expiry)` triples for dashboards.
    pub fn active_snapshot(&self, now: i64) -> Vec<(String, String, i64)> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|(_, entry)| entry.consecutive_dooms >= DOOM_THRESHOLD && entry.until > now)
            .map(|((endpoint, model), entry)| (endpoint.clone(), model.clone(), entry.until))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT_A: &str = "https://a.example/v1";
    const MODEL_1: &str = "model-one";
    const MODEL_2: &str = "model-two";
    const MINUTE: i64 = 60;

    #[test]
    fn single_doom_does_not_cool_yet() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, now));
    }

    #[test]
    fn second_consecutive_doom_starts_base_cooldown() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let until = store
            .record_doom(ENDPOINT_A, MODEL_1, now)
            .expect("second doom must cross the threshold");
        assert_eq!(until - now, COOLDOWN_BASE_SECS);
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now + MINUTE));
        assert!(
            !store.is_cooled(ENDPOINT_A, MODEL_1, now + COOLDOWN_BASE_SECS),
            "window expires lazily"
        );
    }

    #[test]
    fn repeat_dooms_double_and_cap_at_sixty_minutes() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now); // 15m
        let third = store
            .record_doom(ENDPOINT_A, MODEL_1, now + MINUTE)
            .unwrap();
        assert_eq!(third - (now + MINUTE), 2 * COOLDOWN_BASE_SECS); // 30m
        let fourth = store
            .record_doom(ENDPOINT_A, MODEL_1, now + 2 * MINUTE)
            .unwrap();
        assert_eq!(fourth - (now + 2 * MINUTE), 4 * COOLDOWN_BASE_SECS); // 60m
        let fifth = store
            .record_doom(ENDPOINT_A, MODEL_1, now + 3 * MINUTE)
            .unwrap();
        assert_eq!(fifth - (now + 3 * MINUTE), COOLDOWN_MAX_SECS, "capped");
        let sixth = store
            .record_doom(ENDPOINT_A, MODEL_1, now + 4 * MINUTE)
            .unwrap();
        assert_eq!(sixth - (now + 4 * MINUTE), COOLDOWN_MAX_SECS);
    }

    #[test]
    fn success_clears_do_history_and_active_cooldown() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now));

        store.record_success(ENDPOINT_A, MODEL_1);
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_1, now));
        // History gone: two FRESH dooms are needed to re-cool.
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
    }

    #[test]
    fn models_on_the_same_endpoint_cool_independently() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);

        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, now));
        assert!(!store.is_cooled(ENDPOINT_A, MODEL_2, now));
    }

    #[test]
    fn plan_chain_order_preserves_drops_and_force_attempts_every_slot() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let providers = vec![
            (ENDPOINT_A.to_string(), MODEL_1.to_string()),
            ("https://b.example/v1".to_string(), MODEL_2.to_string()),
            ("https://c.example/v1".to_string(), "m3".to_string()),
        ];

        // Nothing cooled: config order preserved, no forced slots.
        assert_eq!(
            store.plan_chain_order(&providers, now),
            vec![
                ChainSlot {
                    index: 0,
                    ignore_cooling: false
                },
                ChainSlot {
                    index: 1,
                    ignore_cooling: false
                },
                ChainSlot {
                    index: 2,
                    ignore_cooling: false
                },
            ]
        );

        // Middle slot cooling: dropped in place, order otherwise intact.
        store.record_doom("https://b.example/v1", MODEL_2, now);
        store.record_doom("https://b.example/v1", MODEL_2, now);
        assert_eq!(
            store.plan_chain_order(&providers, now),
            vec![
                ChainSlot {
                    index: 0,
                    ignore_cooling: false
                },
                ChainSlot {
                    index: 2,
                    ignore_cooling: false
                },
            ]
        );

        // EVERY slot cooled (a network outage cools them all at once): every
        // slot is force-attempted in config order, so the first one that
        // answers again ends the outage (2026-10-26).
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom("https://c.example/v1", "m3", now);
        store.record_doom("https://c.example/v1", "m3", now);
        assert_eq!(
            store.plan_chain_order(&providers, now),
            (0..3)
                .map(|index| ChainSlot {
                    index,
                    ignore_cooling: true
                })
                .collect::<Vec<_>>()
        );
        // The slot that answered is planned normally again; the others stay
        // skipped while they cool.
        store.record_success("https://c.example/v1", "m3");
        assert_eq!(
            store.plan_chain_order(&providers, now),
            vec![ChainSlot {
                index: 2,
                ignore_cooling: false
            }]
        );

        // Empty chains plan nothing.
        assert!(store.plan_chain_order(&[], now).is_empty());
    }

    #[test]
    fn judge_fallback_off_plans_only_the_first_configured_provider() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        let providers = vec![
            (ENDPOINT_A.to_string(), MODEL_1.to_string()),
            ("https://b.example/v1".to_string(), MODEL_2.to_string()),
        ];
        let first = ChainSlot {
            index: 0,
            ignore_cooling: false,
        };
        let second = ChainSlot {
            index: 1,
            ignore_cooling: false,
        };

        // Fallback on: the whole chain, exactly as plan_chain_order.
        assert_eq!(
            store.plan_judge_call(&providers, now, true),
            vec![first, second]
        );
        // Fallback off: only the first provider; the second is never planned.
        assert_eq!(store.plan_judge_call(&providers, now, false), vec![first]);

        // A cooling first provider does not hand the call to the second one:
        // it is attempted anyway, as a one-provider chain would be.
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        assert_eq!(
            store.plan_judge_call(&providers, now, false),
            vec![ChainSlot {
                index: 0,
                ignore_cooling: true
            }]
        );
        assert_eq!(store.plan_judge_call(&providers, now, true), vec![second]);
        assert!(store.plan_judge_call(&[], now, false).is_empty());
    }

    #[test]
    fn active_snapshot_reports_only_current_windows() {
        let store = JudgeCooldownStore::new();
        let now = 1_800_000_000;
        assert!(store.active_snapshot(now).is_empty());

        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        let snapshot = store.active_snapshot(now);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].0, ENDPOINT_A);
        assert_eq!(snapshot[0].1, MODEL_1);
        assert!(snapshot[0].2 > now);

        // Expired windows disappear without explicit eviction.
        let later = now + COOLDOWN_BASE_SECS + 1;
        assert!(store.active_snapshot(later).is_empty());
    }

    /// Owner 2026-10-14: a cold start is not persistent failure. A local
    /// model loaded on demand times out once after each idle pause; failures
    /// that far apart never cool the slot.
    #[test]
    fn isolated_cold_start_failures_never_cool_the_slot() {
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
    fn failures_inside_the_streak_window_still_cool_the_slot() {
        let store = JudgeCooldownStore::new();
        let now = 1_000_000;
        assert_eq!(store.record_doom(ENDPOINT_A, MODEL_1, now), None);
        let second = now + DOOM_STREAK_WINDOW_SECS;
        assert_eq!(
            store.record_doom(ENDPOINT_A, MODEL_1, second),
            Some(second + COOLDOWN_BASE_SECS),
            "exactly at the window edge is still a streak"
        );
        assert!(store.is_cooled(ENDPOINT_A, MODEL_1, second));
    }

    #[test]
    fn a_cooling_slot_keeps_its_count_after_the_window() {
        let store = JudgeCooldownStore::new();
        let now = 1_000_000;
        store.record_doom(ENDPOINT_A, MODEL_1, now);
        store.record_doom(ENDPOINT_A, MODEL_1, now); // cooled for 15 min
        // Retried after the cooldown ends, it fails again: the backoff doubles
        // instead of starting over.
        let retry = now + COOLDOWN_BASE_SECS + MINUTE;
        assert_eq!(
            store.record_doom(ENDPOINT_A, MODEL_1, retry),
            Some(retry + 2 * COOLDOWN_BASE_SECS)
        );
    }
}
