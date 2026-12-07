//! Which learned-transport and cooldown stores one judge evaluation reads and
//! writes (review #12906, invariant 1: a replay changes nothing live).
//!
//! Live evaluations use the process-wide stores, which persist and steer every
//! later live call. A forced evaluation (Audit Replay, through the runtime
//! pipeline or the dashboard's own judge call) gets stores of its own, so
//! nothing it learns or suffers reaches a live call. The choice is an explicit
//! argument, never task-local state, and this is its only home, so the proxy
//! engine and the dashboard detach the same way.

use crate::judge_cooldown::{JudgeCooldownStore, global_cooldown_store};
use crate::judge_learning::{JudgeLearnedStore, global_learned_store};

/// The stores one judge evaluation reads and writes.
#[derive(Clone, Copy)]
pub struct JudgeStores<'a> {
    pub learned: &'a JudgeLearnedStore,
    pub cooldown: &'a JudgeCooldownStore,
}

impl JudgeStores<'static> {
    /// The process-wide stores every live evaluation uses.
    pub fn live() -> Self {
        Self {
            learned: global_learned_store(),
            cooldown: global_cooldown_store(),
        }
    }
}

/// A forced evaluation's own stores: the learned facts start as a copy of the
/// live ones, so the slot is called the way live would call it; cooldowns
/// start empty, so a pinned slot is always tried. Dropped with the
/// evaluation.
pub struct DetachedJudgeStores {
    learned: JudgeLearnedStore,
    cooldown: JudgeCooldownStore,
}

impl DetachedJudgeStores {
    pub fn seeded_from_live() -> Self {
        let learned = JudgeLearnedStore::new();
        learned.replace_all(global_learned_store().snapshot());
        Self {
            learned,
            cooldown: JudgeCooldownStore::new(),
        }
    }

    pub fn stores(&self) -> JudgeStores<'_> {
        JudgeStores {
            learned: &self.learned,
            cooldown: &self.cooldown,
        }
    }
}
