use super::*;

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::wrapper_client::LoopbackWrapper;

#[test]
fn sensitive_components_follow_the_host_deny_fold() {
    for lower in [".ssh", ".gnupg"] {
        assert_eq!(
            sensitive_path(&Path::new("root").join(lower).join("notes.txt")),
            Some("key directory")
        );
    }
    let folded = cfg!(any(windows, target_os = "macos"));
    for upper in [".SSH", ".GNUPG"] {
        assert_eq!(
            sensitive_path(&Path::new("root").join(upper).join("notes.txt")).is_some(),
            folded
        );
    }
}

#[test]
fn same_path_preserves_component_count_and_host_case_rules() {
    let exact = Path::new("root/Config");
    assert!(same_path(exact, exact));
    assert_eq!(
        same_path(exact, Path::new("ROOT/config")),
        cfg!(any(windows, target_os = "macos"))
    );
    assert!(!same_path(exact, Path::new("root/Config/child")));
    assert!(!same_path(Path::new("root/Config/child"), exact));
    assert!(!same_path(exact, Path::new("root/Configuration")));
    assert_eq!(
        same_path(
            Path::new("root/J\u{00fc}rgen"),
            Path::new("root/Ju\u{0308}rgen")
        ),
        cfg!(target_os = "macos")
    );
}

#[test]
fn shared_config_names_and_parents_use_the_same_host_fold() {
    let files = SharedConfigFiles {
        dirs: vec![PathBuf::from("root/Config")],
        name: deny_fold_name("J\u{00fc}rgen.Config.json"),
        stem_prefix: format!("{}.", deny_fold_name("J\u{00fc}rgen.Config")),
        exact_names: Vec::new(),
    };
    for name in [
        "J\u{00fc}rgen.Config.json",
        "J\u{00fc}rgen.Config.backup",
        "license-state.json",
    ] {
        assert!(
            files.contains(&Path::new("root/Config").join(name)),
            "{name}"
        );
    }
    for name in [
        "J\u{00fc}RGEN.CONFIG.JSON",
        "J\u{00fc}RGEN.CONFIG.BACKUP",
        "LICENSE-STATE.JSON",
    ] {
        assert_eq!(
            files.contains(&Path::new("ROOT/config").join(name)),
            cfg!(any(windows, target_os = "macos")),
            "{name}"
        );
    }
    assert_eq!(
        files.contains(Path::new("root/Config/Ju\u{0308}rgen.Config.json")),
        cfg!(target_os = "macos")
    );
    assert!(!files.contains(Path::new("root/Config/unrelated.txt")));
    assert!(!files.contains(Path::new("root/Config/child/J\u{00fc}rgen.Config.json")));
}

#[test]
fn private_path_uses_the_host_deny_prefix_comparison() {
    let private = [PathBuf::from("root/Private")];
    assert!(private_path(Path::new("root/Private/file.txt"), &private));
    assert!(!private_path(
        Path::new("root/PrivateSibling/file.txt"),
        &private
    ));
    assert_eq!(
        private_path(Path::new("ROOT/private/file.txt"), &private),
        cfg!(any(windows, target_os = "macos"))
    );
    let unicode = [PathBuf::from("root/J\u{00fc}rgen")];
    assert_eq!(
        private_path(Path::new("ROOT/Ju\u{0308}rgen/file.txt"), &unicode),
        cfg!(target_os = "macos")
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn config_with(root: &str) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
        "version": "judge-files",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback", "workspace_root": root},
        "redact_keys": ["internal_codename"],
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap();
    config.judge.share_file_contents = true;
    config
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn mixed_case_ssh_request_keeps_the_sensitive_refusal_class() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("sub/.ssh")).unwrap();
    std::fs::write(root.join("sub/.ssh/notes.txt"), "deny-case fixture\n").unwrap();
    let config = config_with(".");
    let inner = LoopbackWrapper::default();
    let guard = JudgeFileGuard::new(&inner, Ok(root), &config);

    for requested in ["sub/.ssh/notes.txt", "sub/.SSH/notes.txt"] {
        let error = guard
            .read_file_as(JudgeUnavailableKind::File, requested)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(POLICY_PREFIX), "{error}");
    }
    assert_eq!(
        guard.unavailable_by_cause(),
        BTreeMap::from([("file/workspace/sensitive".to_string(), 2)])
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn uppercase_ssh_is_an_ordinary_distinct_directory_on_linux() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("sub/.ssh")).unwrap();
    std::fs::write(root.join("sub/.ssh/notes.txt"), "lower-case fixture\n").unwrap();
    // Linux has distinct entries: the upper-case spelling is an ordinary file,
    // while the real lower-case credential directory remains protected.
    std::fs::create_dir_all(root.join("sub/.SSH")).unwrap();
    std::fs::write(root.join("sub/.SSH/notes.txt"), "ordinary fixture\n").unwrap();
    let config = config_with(".");
    let inner = LoopbackWrapper::default();
    let guard = JudgeFileGuard::new(&inner, Ok(root), &config);

    let lower = guard
        .read_file_as(JudgeUnavailableKind::File, "sub/.ssh/notes.txt")
        .await
        .unwrap_err();
    assert!(lower.to_string().contains(POLICY_PREFIX), "{lower}");
    // The wrapper projects file text line by line (`cap_file_content`), so the
    // trailing newline of the fixture is not part of the shared content.
    assert_eq!(
        guard
            .read_file_as(JudgeUnavailableKind::File, "sub/.SSH/notes.txt")
            .await
            .unwrap()
            .content,
        "ordinary fixture"
    );
    assert_eq!(
        guard.unavailable_by_cause(),
        BTreeMap::from([("file/workspace/sensitive".to_string(), 1)])
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn missing_mixed_case_private_descendant_is_modelwarden_state() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let private = root.join("sub/ModelWarden");
    std::fs::create_dir_all(&private).unwrap();
    let config = config_with(".");
    let inner = LoopbackWrapper::default();
    let mut guard = JudgeFileGuard::new(&inner, Ok(root), &config);
    guard.private_dirs = vec![private];
    // The missing leaf prevents canonicalization from masking private_path's
    // lexical case comparison.
    let error = guard
        .read_file_as(JudgeUnavailableKind::File, "sub/mOdElWaRdEn/missing.txt")
        .await
        .unwrap_err();
    assert!(error.to_string().contains(POLICY_PREFIX), "{error}");
    assert_eq!(
        guard.unavailable_by_cause(),
        BTreeMap::from([("file/workspace/modelwarden_state".to_string(), 1)])
    );
}
