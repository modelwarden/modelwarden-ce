//! Wake the process kill-switch poller when its configuration changes.
//!
//! Core owns the independent safety latches and the single current-config
//! watch. This manager only applies reloads and wakes polling; core serializes
//! those operations with request-boundary checks.

use std::{sync::Arc, time::Duration};

use mw_core::{config::KillSwitchConfig, kill_switch::KillSwitchState};
use tokio::sync::Notify;

const MIN_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub struct KillSwitchRuntime {
    state: Arc<KillSwitchState>,
    wake: Notify,
}

impl KillSwitchRuntime {
    pub fn new(state: Arc<KillSwitchState>) -> Self {
        Self {
            state,
            wake: Notify::new(),
        }
    }

    /// Apply both config-owned sources as one core-state update. `enabled`
    /// controls only sentinel-file watching; the explicit `active` latch is
    /// always authoritative. Dashboard and signal latches are left intact.
    pub async fn apply(&self, config: KillSwitchConfig) {
        self.state.apply_sentinel_config(config).await;
        self.wake.notify_one();
    }

    /// Poll forever, waking immediately when a config apply changes the path,
    /// enabled state, or interval. Core holds the shared watch through each
    /// check and publication so no stale-path check can land after an apply.
    pub async fn run(self: Arc<Self>) {
        loop {
            let (_, interval) = self.state.poll_sentinel().await;
            let interval = interval.max(MIN_POLL_INTERVAL);
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = self.wake.notified() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::kill_switch::{KillSwitchSource, sanitize_path_for_log, sentinel_active};
    use std::path::Path;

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
        let runtime = KillSwitchRuntime::new(state.clone());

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
    async fn request_checks_after_reload_use_current_path_in_both_directions() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let missing = temp.path().join("missing.kill");
        let present = temp.path().join("present.kill");
        std::fs::write(&present, "kill").unwrap();
        let mut failures = Vec::new();

        for (old, new, expected) in [(&missing, &present, true), (&present, &missing, false)] {
            let initial = config(old);
            let state = Arc::new(KillSwitchState::new(&initial));
            let runtime = KillSwitchRuntime::new(state.clone());
            runtime.apply(config(new)).await;
            assert_eq!(
                state.is_active().await,
                expected,
                "apply must use the new path {} -> {}",
                old.display(),
                new.display()
            );

            // MCP request boundaries recheck through the shared state. A stale
            // startup-path read must not undo the newly applied configuration.
            let request_active = state.check_sentinel().await;
            let effective_active = state.is_active().await;
            if request_active != expected || effective_active != expected {
                failures.push(format!(
                    "{} -> {}: expected {}, request check {}, effective {}",
                    old.display(),
                    new.display(),
                    expected,
                    request_active,
                    effective_active
                ));
            }
        }

        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[tokio::test]
    async fn disabled_watcher_clears_only_sentinel_while_active_stays_authoritative() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = temp.path().join("disabled.kill");
        std::fs::write(&path, "kill").unwrap();

        let initial = config(&path);
        let state = Arc::new(KillSwitchState::new(&initial));
        let runtime = KillSwitchRuntime::new(state.clone());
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
        let runtime = Arc::new(KillSwitchRuntime::new(state.clone()));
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
        let runtime = KillSwitchRuntime::new(state.clone());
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
