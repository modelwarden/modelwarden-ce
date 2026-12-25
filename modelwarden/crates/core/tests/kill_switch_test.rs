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

#[cfg(target_os = "linux")]
fn posix_acl_xattr_presence(path: &std::path::Path) -> std::io::Result<[bool; 2]> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(path.as_os_str().as_bytes()).expect("fixture path contains no NUL");
    let names = [
        b"system.posix_acl_access\0".as_slice(),
        b"system.posix_acl_default\0".as_slice(),
    ];
    let mut present = [false; 2];
    for (index, name) in names.into_iter().enumerate() {
        // SAFETY: path and name are NUL-terminated; a null value with zero
        // size is the documented xattr size query.
        let result =
            unsafe { libc::getxattr(path.as_ptr(), name.as_ptr().cast(), std::ptr::null_mut(), 0) };
        if result >= 0 {
            present[index] = true;
            continue;
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENODATA) {
            return Err(error);
        }
    }
    Ok(present)
}

#[tokio::test]
async fn directory_sentinel_cannot_replace_the_last_working_configuration() {
    use mw_core::config::{ConfigManager, ModelWardenConfig};
    use mw_core::sensitive_file::{private_test_tempdir, write_sensitive_file_sync};

    let temp = private_test_tempdir().unwrap();
    let file = temp.path().join("config.json");
    let stop = temp.path().join("modelwarden.kill");
    let mut candidate = ModelWardenConfig::default_valid();
    candidate.kill_switch = config_with_sentinel(stop.to_string_lossy());
    let save = |config: &ModelWardenConfig| {
        write_sensitive_file_sync(&file, &serde_json::to_vec(config).unwrap()).unwrap();
    };
    save(&candidate);
    let manager = ConfigManager::load(&file).await.expect("absent stop file");
    let state = KillSwitchState::new(&manager.get().await.kill_switch);
    assert!(!state.is_active().await);
    std::fs::write(&stop, "stop").unwrap();
    manager.reload().await.expect("regular stop file");
    assert!(state.check_sentinel().await);

    for suffix in ["/", ""] {
        candidate.kill_switch.sentinel_path = format!("{}{suffix}", temp.path().display());
        save(&candidate);
        let error = manager
            .reload()
            .await
            .expect_err("published a directory as a stop file");
        let message = error.to_string();
        assert!(message.contains("kill_switch.sentinel_path") && message.contains("file"));
        assert_eq!(
            manager.get().await.kill_switch.sentinel_path,
            stop.to_string_lossy()
        );
        assert!(ConfigManager::load(&file).await.is_err());
    }

    // The path can also change after the candidate passed validation.
    std::fs::remove_file(&stop).unwrap();
    assert!(!state.check_sentinel().await);
    std::fs::create_dir(&stop).unwrap();
    assert!(state.check_sentinel().await);
    assert!(state.is_active().await);
}

#[test]
fn seeded_directory_sentinel_validation_depends_on_type_and_enablement() {
    use mw_core::config::{ModelWardenConfig, validate_config};

    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    let mut seed = 0x2026_1224_u32;
    for _ in 0..12 {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let path = root.path().join(format!("stop {seed:08x}.kill"));
        for kind in ["absent", "file", "directory"] {
            if kind == "file" {
                std::fs::write(&path, "stop").unwrap();
            } else if kind == "directory" {
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
            for (enabled, active) in [(true, false), (false, true), (false, false)] {
                config.kill_switch.enabled = enabled;
                config.kill_switch.active = active;
                for suffix in ["", "/", "//"] {
                    config.kill_switch.sentinel_path = format!("{}{suffix}", path.display());
                    let reject = (enabled || active) && (kind == "directory" || !suffix.is_empty());
                    assert_eq!(
                        validate_config(&config).is_err(),
                        reject,
                        "seed={seed:#x} {kind} {suffix:?} enabled={enabled} active={active}"
                    );
                }
            }
        }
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
async fn test_untrusted_sentinel_in_world_writable_parent_fails_closed() {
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
    assert!(state.check_sentinel().await);
    assert!(state.is_active().await);
}

#[cfg(unix)]
#[tokio::test]
async fn test_symlink_sentinel_in_verified_parent_fails_closed() {
    let outer = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let private_target = outer.path().join("real.kill");
    std::fs::write(&private_target, "kill").unwrap();
    let symlink_sentinel = outer.path().join("link.kill");
    std::os::unix::fs::symlink(&private_target, &symlink_sentinel).unwrap();
    let state = KillSwitchState::new(&config_with_sentinel(
        symlink_sentinel.to_string_lossy().into_owned(),
    ));

    assert!(state.check_sentinel().await);
    assert!(state.is_active().await);
}

#[cfg(unix)]
#[tokio::test]
async fn test_enabled_blank_sentinel_path_fails_closed_at_runtime() {
    for path in ["", " \t\r\n"] {
        let state = KillSwitchState::new(&KillSwitchConfig {
            enabled: true,
            active: false,
            sentinel_path: path.into(),
            ..KillSwitchConfig::default()
        });

        assert!(
            state.check_sentinel().await,
            "enabled blank sentinel path {path:?} must fail closed at runtime"
        );
        assert!(state.is_active().await, "path={path:?}");
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Sentinel),
            Some(&true),
            "path={path:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_disabled_blank_sentinel_path_remains_inactive() {
    for path in ["", " \t\r\n"] {
        let state = KillSwitchState::new(&KillSwitchConfig {
            enabled: false,
            active: false,
            sentinel_path: path.into(),
            ..KillSwitchConfig::default()
        });

        assert!(!state.is_active().await, "path={path:?}");
        assert_eq!(
            state.source_status().await.get(&KillSwitchSource::Sentinel),
            Some(&false),
            "path={path:?}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn test_missing_ancestor_under_verified_parent_is_absent() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel_path = dir
        .path()
        .join("missing")
        .join("nested")
        .join("modelwarden.kill");
    let state = KillSwitchState::new(&config_with_sentinel(
        sentinel_path.to_string_lossy().into_owned(),
    ));

    assert!(!state.check_sentinel().await);
    assert!(!state.is_active().await);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn test_missing_ancestor_under_untrusted_tmp_parent_fails_closed_seeded() {
    use mw_core::sensitive_file::{SentinelEvaluation, SentinelUntrustedScope};
    use std::os::unix::fs::MetadataExt;

    assert_eq!(
        posix_acl_xattr_presence(std::path::Path::new("/tmp")).unwrap(),
        [false, false],
        "fixture precondition: /tmp must not have POSIX ACL xattrs"
    );

    let tmp_meta = std::fs::metadata("/tmp").unwrap();
    assert!(
        tmp_meta.is_dir(),
        "fixture precondition: /tmp is a directory"
    );
    assert_eq!(
        tmp_meta.uid(),
        0,
        "fixture precondition: /tmp must be root-owned"
    );
    assert_ne!(
        tmp_meta.mode() & 0o1000,
        0,
        "fixture precondition: /tmp must be sticky"
    );
    assert_ne!(
        tmp_meta.mode() & 0o022,
        0,
        "fixture precondition: /tmp must be group/world-writable"
    );

    let initial_seed = 0x4d59_5df4_d0f3_3173u64;
    let mut seed = initial_seed;
    for case_idx in 0..4 {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let missing = PathBuf::from("/tmp").join(format!(
            "modelwarden-reg-2026-003-{}-{seed:016x}",
            std::process::id()
        ));
        assert!(
            matches!(
                std::fs::symlink_metadata(&missing),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            ),
            "fixture precondition: initial_seed={initial_seed:#x} seed={seed:#x} case={case_idx} path={} already exists",
            missing.display()
        );
        let sentinel_path = missing.join("nested").join("modelwarden.kill");
        let evaluation = mw_core::sensitive_file::evaluate_sentinel_file(&sentinel_path);
        match &evaluation {
            SentinelEvaluation::UntrustedExisting {
                scope: SentinelUntrustedScope::Parent,
                ..
            }
            | SentinelEvaluation::UnknownOrUnreadable(_) => {}
            other => panic!(
                "untrusted missing ancestor produced the wrong class: initial_seed={initial_seed:#x} seed={seed:#x} case={case_idx} path={} class={other:?}",
                sentinel_path.display()
            ),
        }
        let state = KillSwitchState::new(&config_with_sentinel(
            sentinel_path.to_string_lossy().into_owned(),
        ));

        assert!(
            state.check_sentinel().await,
            "untrusted missing ancestor must not prove Absent: initial_seed={initial_seed:#x} seed={seed:#x} case={case_idx} path={}",
            sentinel_path.display()
        );
        assert!(
            state.is_active().await,
            "initial_seed={initial_seed:#x} seed={seed:#x} case={case_idx} path={}",
            sentinel_path.display()
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_structured_sentinel_error_classes() {
    use mw_core::sensitive_file::{
        SentinelEvaluation, SentinelRejectionReason, SentinelUntrustedScope, evaluate_sentinel_file,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let sentinel = dir.path().join("modelwarden.kill");
    assert!(matches!(
        evaluate_sentinel_file(&sentinel),
        SentinelEvaluation::Absent
    ));
    assert!(!mw_core::sensitive_file::is_verified_sentinel_file(&sentinel).unwrap());

    std::fs::write(&sentinel, "kill").unwrap();
    assert!(matches!(
        evaluate_sentinel_file(&sentinel),
        SentinelEvaluation::VerifiedActive
    ));
    assert!(mw_core::sensitive_file::is_verified_sentinel_file(&sentinel).unwrap());

    let symlink = dir.path().join("link.kill");
    std::os::unix::fs::symlink(&sentinel, &symlink).unwrap();
    match evaluate_sentinel_file(&symlink) {
        SentinelEvaluation::UntrustedExisting {
            scope: SentinelUntrustedScope::Leaf,
            reason: SentinelRejectionReason::SymlinkOrReparsePoint,
            ..
        } => {}
        other => panic!("unexpected symlink sentinel class: {other:?}"),
    }
    let symlink_error = mw_core::sensitive_file::is_verified_sentinel_file(&symlink)
        .expect_err("a symlink sentinel must not verify through the compatibility API");
    assert_ne!(symlink_error.kind(), std::io::ErrorKind::NotFound);

    let hardlink = dir.path().join("hardlink.kill");
    std::fs::hard_link(&sentinel, &hardlink).unwrap();
    match evaluate_sentinel_file(&hardlink) {
        SentinelEvaluation::UntrustedExisting {
            scope: SentinelUntrustedScope::Leaf,
            reason: SentinelRejectionReason::MultipleHardLinks,
            ..
        } => {}
        other => panic!("unexpected hardlink sentinel class: {other:?}"),
    }

    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    match evaluate_sentinel_file(&shared.join("missing.kill")) {
        SentinelEvaluation::UntrustedExisting {
            scope: SentinelUntrustedScope::Parent,
            ..
        }
        | SentinelEvaluation::UnknownOrUnreadable(_) => {}
        other => panic!("unexpected unsafe-parent sentinel class: {other:?}"),
    }
    let shared_error =
        mw_core::sensitive_file::is_verified_sentinel_file(&shared.join("missing.kill"))
            .expect_err("an unsafe parent must not become absent through the compatibility API");
    assert_ne!(shared_error.kind(), std::io::ErrorKind::NotFound);

    assert!(matches!(
        evaluate_sentinel_file(std::path::Path::new("")),
        SentinelEvaluation::InvalidConfiguration(_)
    ));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_sentinel_leaf_permission_matrix() {
    use mw_core::sensitive_file::{
        SentinelEvaluation, SentinelRejectionReason, SentinelUntrustedScope, evaluate_sentinel_file,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let private = dir.path().join("private");
    let accessible = dir.path().join("accessible");
    std::fs::create_dir(&private).unwrap();
    std::fs::create_dir(&accessible).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&accessible, std::fs::Permissions::from_mode(0o755)).unwrap();

    for (name, mode) in [
        ("world-write", 0o602),
        ("setuid", 0o4600),
        ("setgid", 0o2600),
    ] {
        for (parent_name, parent) in [("private", &private), ("accessible", &accessible)] {
            let sentinel = parent.join(format!("{name}.kill"));
            std::fs::write(&sentinel, "kill").unwrap();
            std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(mode)).unwrap();
            match evaluate_sentinel_file(&sentinel) {
                SentinelEvaluation::UntrustedExisting {
                    scope: SentinelUntrustedScope::Leaf,
                    reason: SentinelRejectionReason::UnsafePermissions,
                    ..
                } => {}
                other => panic!(
                    "unexpected {name} sentinel class in {parent_name} parent (mode {mode:o}): {other:?}"
                ),
            }
        }
    }

    let private_group_write = private.join("group-write.kill");
    std::fs::write(&private_group_write, "kill").unwrap();
    std::fs::set_permissions(&private_group_write, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert!(
        matches!(
            evaluate_sentinel_file(&private_group_write),
            SentinelEvaluation::VerifiedActive
        ),
        "group write is acceptable only inside a strict private parent"
    );

    let accessible_group_write = accessible.join("group-write.kill");
    std::fs::write(&accessible_group_write, "kill").unwrap();
    std::fs::set_permissions(
        &accessible_group_write,
        std::fs::Permissions::from_mode(0o620),
    )
    .unwrap();
    assert!(
        matches!(
            evaluate_sentinel_file(&accessible_group_write),
            SentinelEvaluation::UntrustedExisting {
                scope: SentinelUntrustedScope::Leaf,
                reason: SentinelRejectionReason::UnsafePermissions,
                ..
            }
        ),
        "group write must fail closed outside a strict private parent"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_sentinel_extended_acl_parent_fails_closed() {
    use mw_core::sensitive_file::{
        SentinelEvaluation, SentinelRejectionReason, SentinelUntrustedScope, evaluate_sentinel_file,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let parent = dir.path().join("acl-parent");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = parent.join("missing.kill");
    assert_eq!(
        posix_acl_xattr_presence(&parent).unwrap(),
        [false, false],
        "the clean fixture must not start with POSIX ACL xattrs"
    );
    assert!(
        matches!(
            evaluate_sentinel_file(&sentinel),
            SentinelEvaluation::Absent
        ),
        "the clean fixture must prove absence before an ACL is added"
    );

    let setfacl = std::process::Command::new("setfacl")
        .arg("-m")
        .arg("u:65534:r--")
        .arg(&parent)
        .output()
        .expect("fixture precondition: setfacl must be available");
    assert!(
        setfacl.status.success(),
        "setfacl fixture failed: {}",
        String::from_utf8_lossy(&setfacl.stderr)
    );
    let acl_presence = posix_acl_xattr_presence(&parent).unwrap();
    assert!(
        acl_presence[0],
        "setfacl must create the access ACL xattr in the previously clean fixture"
    );

    match evaluate_sentinel_file(&sentinel) {
        SentinelEvaluation::UntrustedExisting {
            scope: SentinelUntrustedScope::Parent,
            reason: SentinelRejectionReason::ExtendedAcl,
            ..
        } => {}
        other => panic!("unexpected extended-ACL sentinel class: {other:?}"),
    }
    let error = mw_core::sensitive_file::is_verified_sentinel_file(&sentinel)
        .expect_err("an extended-ACL parent must not verify through the compatibility API");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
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
