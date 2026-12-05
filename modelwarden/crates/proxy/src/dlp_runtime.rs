//! Compiled request DLP patterns paired to the request's effective configuration.
//!
//! Saved pattern changes take effect on the next request. Action-only changes
//! reuse the existing engine; scanning always uses the caller's complete config.

use std::sync::{Arc, RwLock};

use mw_core::{config::DlpConfig, dlp::DlpEngine};

struct CachedEngine {
    secret_patterns: Vec<String>,
    engine: Arc<DlpEngine>,
}

impl CachedEngine {
    fn new(config: &DlpConfig) -> Self {
        Self {
            secret_patterns: config.secret_patterns_extras.clone(),
            engine: Arc::new(DlpEngine::from_config(config)),
        }
    }

    fn matches(&self, config: &DlpConfig) -> bool {
        self.secret_patterns == config.secret_patterns_extras
    }
}

pub struct DlpRuntime {
    cached: RwLock<CachedEngine>,
}

impl DlpRuntime {
    pub fn new(config: &DlpConfig) -> Self {
        Self {
            cached: RwLock::new(CachedEngine::new(config)),
        }
    }

    /// Return an immutable engine for these exact ordered pattern vectors.
    /// Compilation is serialized on the first request after a pattern edit.
    /// In-flight callers keep their own Arc, so a concurrent config save cannot
    /// substitute another request's patterns. Poison recovery still checks the
    /// requested key and never silently falls back to stale/default patterns.
    pub fn for_config(&self, config: &DlpConfig) -> Arc<DlpEngine> {
        {
            let cached = self
                .cached
                .read()
                .unwrap_or_else(|error| error.into_inner());
            if cached.matches(config) {
                return cached.engine.clone();
            }
        }
        let mut cached = self
            .cached
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if !cached.matches(config) {
            *cached = CachedEngine::new(config);
        }
        cached.engine.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::DlpAction;

    fn config(pattern: &str) -> DlpConfig {
        DlpConfig {
            enabled: true,
            secret_patterns_extras: vec![pattern.into()],
            ..DlpConfig::default()
        }
    }

    #[test]
    fn action_only_edits_reuse_patterns_and_removal_keeps_old_snapshot_valid() {
        let initial = config("^A39_ALPHA$");
        let runtime = DlpRuntime::new(&initial);
        let before = runtime.for_config(&initial);
        let mut action_only = initial.clone();
        action_only.actions.secrets = DlpAction::Flag;
        action_only.max_scan_bytes = 32;
        assert!(Arc::ptr_eq(&before, &runtime.for_config(&action_only)));
        let removed = runtime.for_config(&DlpConfig::default());
        assert!(removed.scan("A39_ALPHA").is_empty());
        assert!(!before.scan("A39_ALPHA").is_empty());
        assert!(!removed.scan(concat!("AKIA", "1234567890ABCDEF")).is_empty());
    }

    #[test]
    fn concurrent_requests_keep_their_exact_config_patterns() {
        let runtime = Arc::new(DlpRuntime::new(&DlpConfig::default()));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            for index in 0..8 {
                let runtime = runtime.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    let (own, other) = if index % 2 == 0 {
                        ("A39_ALPHA", "A39_BETA")
                    } else {
                        ("A39_BETA", "A39_ALPHA")
                    };
                    barrier.wait();
                    let snapshot = runtime.for_config(&config(&format!("^{own}$")));
                    barrier.wait();
                    assert!(!snapshot.scan(own).is_empty());
                    assert!(snapshot.scan(other).is_empty());
                });
            }
        });
    }

    #[test]
    fn poisoned_cache_recovers_with_requested_patterns() {
        let runtime = Arc::new(DlpRuntime::new(&config("^A39_ALPHA$")));
        let poison = runtime.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = poison.cached.write().unwrap();
                panic!("synthetic cache poison");
            })
            .join()
            .is_err()
        );
        let recovered = runtime.for_config(&config("^A39_BETA$"));
        assert!(recovered.scan("A39_ALPHA").is_empty());
        assert!(!recovered.scan("A39_BETA").is_empty());
    }
}
