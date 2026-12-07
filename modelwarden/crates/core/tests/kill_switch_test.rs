use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use mw_core::config::KillSwitchConfig;
use mw_core::kill_switch::{KillSwitchSource, KillSwitchState};

fn config_with_sentinel(path: impl Into<String>) -> KillSwitchConfig {
    KillSwitchConfig {
        sentinel_path: path.into(),
        ..KillSwitchConfig::default()
    }
}

#[tokio::test]
async fn test_default_inactive() {
    let state = KillSwitchState::new(&KillSwitchConfig::default());

    assert!(!state.is_active().await);
}

#[tokio::test]
async fn test_dashboard_source() {
    let state = KillSwitchState::new(&KillSwitchConfig::default());

    state.set_source(KillSwitchSource::Dashboard, true).await;

    assert!(state.is_active().await);
}

#[tokio::test]
async fn test_sentinel_detection() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel_path = dir.path().join("modelwarden.kill");
    let state = KillSwitchState::new(&config_with_sentinel(
        sentinel_path.to_string_lossy().into_owned(),
    ));

    assert!(!state.check_sentinel().await);
    std::fs::write(&sentinel_path, "kill").unwrap();

    assert!(state.check_sentinel().await);
    assert!(state.is_active().await);
}

#[tokio::test]
async fn test_sentinel_deactivation() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel_path = dir.path().join("modelwarden.kill");
    let state = KillSwitchState::new(&config_with_sentinel(
        sentinel_path.to_string_lossy().into_owned(),
    ));

    std::fs::write(&sentinel_path, "kill").unwrap();
    assert!(state.check_sentinel().await);

    std::fs::remove_file(&sentinel_path).unwrap();
    assert!(!state.check_sentinel().await);
    assert!(!state.is_active().await);
}

#[cfg(unix)]
#[tokio::test]
async fn test_untrusted_sentinel_in_world_writable_or_symlink_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let outer = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let shared_dir = outer.path().join("shared-sticky");
    std::fs::create_dir(&shared_dir).unwrap();
    std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let shared_sentinel = shared_dir.join("modelwarden.kill");
    std::fs::write(&shared_sentinel, "kill").unwrap();

    let state = KillSwitchState::new(&config_with_sentinel(
        shared_sentinel.to_string_lossy().into_owned(),
    ));
    assert!(!state.check_sentinel().await);
    assert!(!state.is_active().await);

    let private_target = outer.path().join("real.kill");
    std::fs::write(&private_target, "kill").unwrap();
    let symlink_sentinel = outer.path().join("link.kill");
    std::os::unix::fs::symlink(&private_target, &symlink_sentinel).unwrap();
    let link_state = KillSwitchState::new(&config_with_sentinel(
        symlink_sentinel.to_string_lossy().into_owned(),
    ));
    assert!(!link_state.check_sentinel().await);
    assert!(!link_state.is_active().await);
}

#[tokio::test]
async fn test_source_status() {
    let state = KillSwitchState::new(&KillSwitchConfig::default());

    state.set_source(KillSwitchSource::Dashboard, true).await;
    state.set_source(KillSwitchSource::Sentinel, true).await;
    state.set_source(KillSwitchSource::Config, false).await;

    let expected = HashMap::from([
        (KillSwitchSource::Config, false),
        (KillSwitchSource::Sentinel, true),
        (KillSwitchSource::Dashboard, true),
    ]);
    let status = state.source_status().await;

    for (source, active) in expected {
        assert_eq!(status.get(&source), Some(&active));
    }
}

#[tokio::test]
async fn test_or_logic() {
    for source in [
        KillSwitchSource::Config,
        KillSwitchSource::Sentinel,
        KillSwitchSource::Dashboard,
    ] {
        let state = KillSwitchState::new(&KillSwitchConfig::default());

        state.set_source(source, true).await;

        assert!(state.is_active().await);
    }
}

#[tokio::test]
async fn test_config_activation() {
    let state = KillSwitchState::new(&KillSwitchConfig {
        active: true,
        ..KillSwitchConfig::default()
    });

    assert!(state.is_active().await);
    assert_eq!(
        state.source_status().await.get(&KillSwitchSource::Config),
        Some(&true)
    );
}

#[tokio::test]
async fn test_config_from_conversion() {
    let state = KillSwitchState::from(KillSwitchConfig {
        active: true,
        sentinel_path: "/tmp/from-modelwarden.kill".into(),
        poll_interval_ms: 750,
        ..KillSwitchConfig::default()
    });

    assert!(state.is_active().await);
    assert_eq!(
        state.sentinel_path,
        PathBuf::from("/tmp/from-modelwarden.kill")
    );
    assert_eq!(state.poll_interval, Duration::from_millis(750));
}

#[test]
fn stores_sentinel_path_and_poll_interval_from_config() {
    let state = KillSwitchState::new(&KillSwitchConfig {
        sentinel_path: "/tmp/custom-modelwarden.kill".into(),
        poll_interval_ms: 250,
        ..KillSwitchConfig::default()
    });

    assert_eq!(
        state.sentinel_path,
        PathBuf::from("/tmp/custom-modelwarden.kill")
    );
    assert_eq!(state.poll_interval, Duration::from_millis(250));
}

#[cfg(unix)]
#[tokio::test]
async fn test_signal_source_can_be_cleared_after_activation() {
    // Pre-T13 the (Signal, false) write was silently ignored. Now SIGUSR2 (or
    // any caller) can deactivate it after a SIGUSR1 misfire.
    let state = KillSwitchState::new(&KillSwitchConfig::default());

    state.set_source(KillSwitchSource::Signal, true).await;
    state.set_source(KillSwitchSource::Signal, false).await;

    assert_eq!(
        state.source_status().await.get(&KillSwitchSource::Signal),
        Some(&false)
    );
    assert!(!state.is_active().await);
}
