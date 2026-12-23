//! Reloadable sentinel-file watcher for the process kill switch.
//!
//! The core state owns the independent safety latches. This manager owns only
//! the reloadable config-file and sentinel sources, and serializes polling
//! with config application so a check of an old path cannot overwrite a newly
//! applied path's state.

use std::{path::Path, sync::Arc, time::Duration};

use mw_core::{config::KillSwitchConfig, kill_switch::KillSwitchState};
use tokio::sync::{Mutex, Notify};

const MIN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub struct KillSwitchRuntime {
    state: Arc<KillSwitchState>,
    config: Mutex<KillSwitchConfig>,
    wake: Notify,
}

impl KillSwitchRuntime {
    pub fn new(state: Arc<KillSwitchState>, config: KillSwitchConfig) -> Self {
        Self {
            state,
            config: Mutex::new(config),
            wake: Notify::new(),
        }
    }

    /// Apply both config-owned sources as one core-state update. `enabled`
    /// controls only sentinel-file watching; the explicit `active` latch is
    /// always authoritative. Dashboard and signal latches are left intact.
    pub async fn apply(&self, config: KillSwitchConfig) {
        let mut current = self.config.lock().await;
        let sentinel_active = sentinel_active(&config);
        self.state
            .set_config_sources(config.active, sentinel_active)
            .await;
        *current = config;
        drop(current);
        self.wake.notify_one();
    }

    /// Poll forever, waking immediately when a config apply changes the path,
    /// enabled state, or interval. The manager lock remains held through the
    /// core-state update so no stale-path check can land after a newer apply.
    pub async fn run(self: Arc<Self>) {
        loop {
            let interval = {
                let config = self.config.lock().await;
                let sentinel_active = sentinel_active(&config);
                self.state
                    .set_config_sources(config.active, sentinel_active)
                    .await;
                Duration::from_millis(config.poll_interval_ms).max(MIN_POLL_INTERVAL)
            };

            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = self.wake.notified() => {}
            }
        }
    }
}

fn sanitize_path_for_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(512));
    for ch in raw.chars().take(512) {
        if ch.is_control() {
            for escaped in ch.escape_debug() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn sentinel_active(config: &KillSwitchConfig) -> bool {
    if !config.enabled || config.sentinel_path.trim().is_empty() {
        return false;
    }
    match mw_core::sensitive_file::is_verified_sentinel_file(Path::new(&config.sentinel_path)) {
        Ok(active) => active,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            tracing::warn!(
                path = %sanitize_path_for_log(&config.sentinel_path),
                error = %error,
                "failing closed on untrusted or unreadable kill-switch sentinel path"
            );
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::kill_switch::KillSwitchSource;

    fn config(path: &Path) -> KillSwitchConfig {
        KillSwitchConfig {
            sentinel_path: path.to_string_lossy().into_owned(),
            ..KillSwitchConfig::default()
        }
    }

    #[tokio::test]
    async fn apply_rechecks_path_and_preserves_independent_latches() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let first = temp.path().join("first.kill");
        let second = temp.path().join("second.kill");
        std::fs::write(&first, "kill").unwrap();

        let initial = config(&first);
        let state = Arc::new(KillSwitchState::new(&initial));
        state.set_source(KillSwitchSource::Dashboard, true).await;
        #[cfg(unix)]
        state.set_source(KillSwitchSource::Signal, true).await;
        let runtime = KillSwitchRuntime::new(state.clone(), initial);

        runtime.apply(config(&first)).await;
        let sources = state.source_status().await;
        assert_eq!(sources.get(&KillSwitchSource::Sentinel), Some(&true));
        assert_eq!(sources.get(&KillSwitchSource::Config), Some(&false));
        assert_eq!(sources.get(&KillSwitchSource::Dashboard), Some(&true));
        #[cfg(unix)]
        assert_eq!(sources.get(&KillSwitchSource::Signal), Some(&true));

        let mut changed = config(&second);
        changed.active = true;
        runtime.apply(changed).await;
        let sources = state.source_status().await;
        assert_eq!(sources.get(&KillSwitchSource::Sentinel), Some(&false));
        assert_eq!(sources.get(&KillSwitchSource::Config), Some(&true));
        assert_eq!(sources.get(&KillSwitchSource::Dashboard), Some(&true));
        #[cfg(unix)]
        assert_eq!(sources.get(&KillSwitchSource::Signal), Some(&true));
    }

    #[tokio::test]
    async fn disabled_watcher_clears_only_sentinel_while_active_stays_authoritative() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = temp.path().join("disabled.kill");
        std::fs::write(&path, "kill").unwrap();

        let initial = config(&path);
        let state = Arc::new(KillSwitchState::new(&initial));
        let runtime = KillSwitchRuntime::new(state.clone(), initial.clone());
        runtime.apply(initial).await;
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Sentinel),
            Some(&true)
        );

        let mut disabled = config(&path);
        disabled.enabled = false;
        disabled.active = true;
        runtime.apply(disabled).await;
        let sources = state.source_status().await;
        assert_eq!(sources.get(&KillSwitchSource::Sentinel), Some(&false));
        assert_eq!(sources.get(&KillSwitchSource::Config), Some(&true));
        assert!(state.is_active().await);

        let mut inactive = config(&path);
        inactive.enabled = false;
        runtime.apply(inactive).await;
        assert!(!state.is_active().await);
    }

    #[tokio::test]
    async fn apply_wakes_polling_for_the_new_interval_and_path() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let old_path = temp.path().join("old.kill");
        let new_path = temp.path().join("new.kill");
        std::fs::write(&old_path, "kill").unwrap();
        std::fs::write(&new_path, "kill").unwrap();

        let mut initial = config(&old_path);
        initial.poll_interval_ms = 60_000;
        let state = Arc::new(KillSwitchState::new(&initial));
        let runtime = Arc::new(KillSwitchRuntime::new(state.clone(), initial));
        let task = tokio::spawn(runtime.clone().run());
        tokio::task::yield_now().await;

        let mut changed = config(&new_path);
        changed.poll_interval_ms = 1;
        runtime.apply(changed).await;
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Sentinel),
            Some(&true)
        );

        std::fs::remove_file(&new_path).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if state.source_status().await.get(&KillSwitchSource::Sentinel) == Some(&false) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the new 100ms-floor interval must replace the old 60s wait");

        assert!(
            old_path.exists(),
            "the old path remains present as a stale-poll canary"
        );
        task.abort();
    }

    #[tokio::test]
    async fn unreadable_or_unsafe_sentinel_path_fails_closed() {
        let traversal = KillSwitchConfig {
            enabled: true,
            sentinel_path: "/tmp/../etc/passwd".to_string(),
            ..Default::default()
        };
        assert!(
            sentinel_active(&traversal),
            "parent-traversal sentinel path error must fail closed"
        );

        let state = Arc::new(KillSwitchState::new(&KillSwitchConfig::default()));
        let runtime = KillSwitchRuntime::new(state.clone(), traversal.clone());
        runtime.apply(traversal).await;
        assert!(state.is_active().await);
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Sentinel),
            Some(&true)
        );
    }

    #[test]
    fn missing_sentinel_path_remains_inactive() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let missing = temp.path().join("does-not-exist.kill");
        assert!(!sentinel_active(&config(&missing)));
    }

    #[test]
    fn r36_b4_sanitize_path_for_log_escapes_control_and_crlf() {
        let dirty = "/tmp/kill\r\nFAKE_LOG\x1b[31m\0end";
        let sanitized = sanitize_path_for_log(dirty);
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\0'));
        assert!(sanitized.contains("\\r\\n"));
    }

    #[test]
    fn legacy_default_migrates_clean_while_other_unsafe_paths_fail_closed() {
        let mut legacy = KillSwitchConfig {
            enabled: true,
            sentinel_path: mw_core::config::LEGACY_DEFAULT_KILL_SWITCH_SENTINEL_PATH.to_string(),
            ..Default::default()
        };
        assert!(mw_core::config::migrate_legacy_kill_switch_sentinel_path(
            &mut legacy
        ));
        assert!(
            !legacy.sentinel_path.starts_with("/tmp/modelwarden.kill"),
            "legacy path must be replaced with owner-only runtime path"
        );
        if !Path::new(&legacy.sentinel_path).exists() {
            assert!(
                !sentinel_active(&legacy),
                "migrated absent owner-only sentinel must stay inactive"
            );
        }

        // Non-legacy /tmp sentinel path must still fail closed.
        let other_tmp = KillSwitchConfig {
            enabled: true,
            sentinel_path: "/tmp/mw-untrusted-canary.kill".to_string(),
            ..Default::default()
        };
        assert!(!mw_core::config::migrate_legacy_kill_switch_sentinel_path(
            &mut other_tmp.clone()
        ));
        assert!(
            sentinel_active(&other_tmp),
            "untrusted non-legacy /tmp path must fail closed"
        );

        #[cfg(unix)]
        {
            let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let real = temp.path().join("real.kill");
            let link = temp.path().join("link.kill");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let symlink_cfg = config(&link);
            assert!(
                sentinel_active(&symlink_cfg),
                "symlink sentinel path must fail closed"
            );
        }
    }
}
