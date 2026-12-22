//! Published behavioral history paired with the admitted request config.
//! Publication runs under AppState.config's write guard; snapshots are taken
//! under its read guard. Neither lock is held while forwarding or judging.
use crate::pipeline::SharedBehavioralDetector;
use mw_core::{
    behavioral::BehavioralDetector,
    config::{BehavioralConfig, ModelWardenConfig},
};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Default)]
pub(crate) struct BehavioralState(
    Arc<RwLock<Option<(BehavioralConfig, SharedBehavioralDetector)>>>,
);

impl BehavioralState {
    pub(crate) fn new(config: &ModelWardenConfig) -> Self {
        let state = Self::default();
        state.apply_config(config);
        state
    }

    pub(crate) fn snapshot(&self) -> Option<SharedBehavioralDetector> {
        self.0
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|(_, detector)| detector.clone())
    }

    pub(crate) fn apply_config(&self, config: &ModelWardenConfig) {
        let mut active = self.0.write().unwrap_or_else(|error| error.into_inner());
        if config.enabled
            && config.loop_prevention.enabled
            && config.loop_prevention.behavioral.enabled
        {
            let desired = &config.loop_prevention.behavioral;
            // Retain the existing detector Arc (and its in-memory history) across
            // unrelated saves, but rebuild immediately whenever behavioral
            // thresholds or window settings change.
            let unchanged = active
                .as_ref()
                .is_some_and(|(current, _)| current == desired);
            if !unchanged {
                *active = Some((
                    desired.clone(),
                    Arc::new(Mutex::new(BehavioralDetector::from_config(desired))),
                ));
            }
        } else {
            // Existing request snapshots retain their Arc. They cannot
            // recreate or populate a subsequently published generation.
            *active = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_config_retains_unchanged_detector_rebuilds_on_threshold_change_and_clears_on_disable()
    {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.enabled = true;
        cfg.loop_prevention.enabled = true;
        cfg.loop_prevention.behavioral.enabled = true;
        cfg.loop_prevention.behavioral.max_tool_calls = 5;
        cfg.loop_prevention.behavioral.max_category_calls = 5;
        cfg.loop_prevention.behavioral.window_secs = 60;

        let state = BehavioralState::new(&cfg);
        let first = state.snapshot().expect("enabled detector");

        // Unrelated setting change preserves the same detector Arc.
        let mut unrelated = cfg.clone();
        unrelated.audit_only = !unrelated.audit_only;
        state.apply_config(&unrelated);
        let after_unrelated = state.snapshot().expect("retained detector");
        assert!(Arc::ptr_eq(&first, &after_unrelated));

        // Tightening a behavioral threshold rebuilds live without disable->enable.
        let mut tightened = cfg.clone();
        tightened.loop_prevention.behavioral.max_tool_calls = 1;
        state.apply_config(&tightened);
        let after_tighten = state.snapshot().expect("rebuilt detector");
        assert!(!Arc::ptr_eq(&first, &after_tighten));
        {
            let mut det = after_tighten.lock().unwrap();
            let cat = mw_core::tool_chains::ToolCallCategory::ProcessExecution;
            assert!(det.check_or_record("s1", "Bash", cat).is_none());
            assert!(det.check_or_record("s1", "Bash", cat).is_some());
        }

        // Disabling clears the active generation.
        let mut disabled = tightened;
        disabled.loop_prevention.behavioral.enabled = false;
        state.apply_config(&disabled);
        assert!(state.snapshot().is_none());
    }
}
