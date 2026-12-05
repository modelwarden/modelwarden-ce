//! Learned-transport and cooldown store isolation for Free evaluations.
//!
//! Runtime evaluations use process-wide stores. Synthetic evaluations start
//! from a copy of current transport facts and use their own cooldowns, so no
//! synthetic success, failure or learned budget can steer a later live call.
//! The choice is explicit rather than task-local state.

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

/// A synthetic evaluation's own stores. Learned facts start as a copy of
/// live transport knowledge; cooldowns start empty. Mutations remain local
/// and the stores are dropped with the evaluation.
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

#[cfg(test)]
mod synthetic_isolation_tests {
    use super::*;

    #[test]
    fn synthetic_transport_and_cooldown_mutations_do_not_touch_live_entries() {
        let endpoint = "https://synthetic-isolation-store.example.test/v1";
        let model = "synthetic-isolation-store-model";
        let now = 1_800_000_000;
        let live = JudgeStores::live();
        assert!(live.learned.get(endpoint, model).is_none());
        assert!(!live.cooldown.is_cooled(endpoint, model, now));
        let detached = DetachedJudgeStores::seeded_from_live();
        let synthetic = detached.stores();
        assert!(!std::ptr::eq(live.learned, synthetic.learned));
        assert!(!std::ptr::eq(live.cooldown, synthetic.cooldown));
        synthetic.learned.record_success(endpoint, model, 1024, now);
        synthetic.cooldown.record_doom(endpoint, model, now);
        synthetic.cooldown.record_doom(endpoint, model, now + 1);
        assert!(synthetic.learned.get(endpoint, model).is_some());
        assert!(synthetic.cooldown.is_cooled(endpoint, model, now + 1));
        assert!(live.learned.get(endpoint, model).is_none());
        assert!(!live.cooldown.is_cooled(endpoint, model, now + 1));
    }
}
