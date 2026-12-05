//! Published behavioral history paired with the admitted request config.
//! Publication runs under AppState.config's write guard; snapshots are taken
//! under its read guard. Neither lock is held while forwarding or judging.
use crate::pipeline::SharedBehavioralDetector;
use mw_core::{behavioral::BehavioralDetector, config::ModelWardenConfig};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Default)]
pub(crate) struct BehavioralState(Arc<RwLock<Option<SharedBehavioralDetector>>>);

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
            .clone()
    }

    pub(crate) fn apply_config(&self, config: &ModelWardenConfig) {
        let mut active = self.0.write().unwrap_or_else(|error| error.into_inner());
        if config.enabled
            && config.loop_prevention.enabled
            && config.loop_prevention.behavioral.enabled
        {
            // Threshold profiles within the same enabled generation have
            // independent windows. Unrelated saves retain the existing Arc.
            active.get_or_insert_with(|| {
                Arc::new(Mutex::new(BehavioralDetector::from_config(
                    &config.loop_prevention.behavioral,
                )))
            });
        } else {
            // Existing request snapshots retain their Arc. They cannot
            // recreate or populate a subsequently published generation.
            *active = None;
        }
    }
}
