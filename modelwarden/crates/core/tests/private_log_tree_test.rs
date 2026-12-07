//! Cold-start regressions for independently configured protected log sinks.
use chrono::Local;
use ed25519_dalek::SigningKey;
use mw_core::audit::{AuditError, AuditLogger, ComponentLogger};
use mw_core::audit_chain::{ChainVerifier, ChainedAuditEntry};
use mw_core::config::{
    AuditChainConfig, AuditConfig, LogDrainConfig, LogDrainKind, ModelWardenConfig,
};
use mw_core::config_paths::{RuntimePathInputs, RuntimePlatform, resolve_runtime_paths};
use mw_core::observability::diagnostic_journal::DiagnosticJournal;
use mw_core::observability::{ReplayEntry, SessionReplayStore, current_unix_ms};
use mw_core::sensitive_file::{
    create_private_directory, create_private_directory_tree, private_test_tempdir,
    write_protected_file_sync,
};
use mw_core::types::AuditEvent;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

fn cold_root() -> (tempfile::TempDir, PathBuf) {
    let fixture = private_test_tempdir().unwrap();
    let root = fixture.path().join("absent-parent/absent-child/logs");
    assert!(!root.parent().unwrap().exists());
    (fixture, root)
}

fn config(root: &Path, persist_enabled: bool) -> AuditConfig {
    AuditConfig {
        enabled: true,
        retention_days: 7,
        compress_after_days: 7,
        log_dir: root.to_string_lossy().into_owned(),
        log_allowed: true,
        log_denied: true,
        persist_enabled,
        fail_closed: false,
    }
}

fn event(name: &str) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: uuid::Uuid::new_v4(),
        session_id: "cold-storage-fixture".into(),
        tool_name: name.into(),
        final_action: "Deny".into(),
        tool_args_redacted: json!({"fixture": name}),
        ..Default::default()
    }
}

fn daily_path(root: &Path) -> PathBuf {
    root.join(format!("audit-{}.jsonl", Local::now().date_naive()))
}

fn rows(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn chain_config(fixture: &Path) -> AuditChainConfig {
    let key = fixture.join("synthetic-audit.key");
    write_protected_file_sync(&key, &[29; 32]).unwrap();
    AuditChainConfig {
        enabled: true,
        checkpoint_every: 1,
        signing_key_path: key.to_string_lossy().into_owned(),
    }
}

fn assert_chain_continued(path: &Path) {
    let entries: Vec<ChainedAuditEntry> = rows(path)
        .into_iter()
        .map(|entry| serde_json::from_value(entry).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 1);
    assert_eq!(entries[1].seq, 2);
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
    assert_eq!(entries[1].chain_id, entries[0].chain_id);
    let key = SigningKey::from_bytes(&[29; 32]).verifying_key().to_bytes();
    let report = ChainVerifier::verify(path, &key);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 2);
    assert_eq!(report.checkpoints_verified, 2);
}

#[tokio::test]
async fn fresh_missing_log_tree_daily_history_survives_restart() {
    // Daily-only is independent of chain constructors, which otherwise mask
    // a missing directory-tree call in the actual daily append path.
    let (_fixture, root) = cold_root();
    let logger = AuditLogger::new(config(&root, true), vec![]);
    logger.log(&event("first")).await.unwrap();
    drop(logger);
    let logger = AuditLogger::new(config(&root, true), vec![]);
    logger.log(&event("second")).await.unwrap();
    drop(logger);
    assert_eq!(rows(&daily_path(&root)).len(), 2);
    assert!(!root.join("audit_chain.jsonl").exists());
}

#[tokio::test]
async fn fresh_missing_log_tree_full_chain_reloads_from_disk() {
    let (fixture, root) = cold_root();
    let chain = chain_config(fixture.path());
    let logger = AuditLogger::try_new_with_chain(config(&root, true), chain.clone(), vec![])
        .expect("full chain must provision its cold root");
    logger.log(&event("first")).await.unwrap();
    // No writer Arc escapes the logger. Dropping it releases the registry's
    // final strong handle before reconstructing state from disk.
    drop(logger);
    let logger = AuditLogger::try_new_with_chain(config(&root, true), chain, vec![]).unwrap();
    logger.log(&event("second")).await.unwrap();
    drop(logger);
    assert_chain_continued(&root.join("audit_chain.jsonl"));
    assert_eq!(rows(&daily_path(&root)).len(), 2);
}

#[tokio::test]
async fn fresh_missing_log_tree_baseline_without_paid_history_reloads_from_disk() {
    let (fixture, root) = cold_root();
    let chain = chain_config(fixture.path());
    let logger =
        AuditLogger::try_new_with_baseline_chain(config(&root, false), chain.clone(), vec![])
            .expect("baseline chain must provision its own cold root");
    logger.log(&event("first")).await.unwrap();
    drop(logger);
    let logger =
        AuditLogger::try_new_with_baseline_chain(config(&root, false), chain, vec![]).unwrap();
    logger.log(&event("second")).await.unwrap();
    drop(logger);
    let evidence = root.join("audit_chain_evidence.jsonl");
    assert_chain_continued(&evidence);
    assert!(rows(&evidence).iter().all(|row| row["event"].is_null()));
    assert!(!daily_path(&root).exists());
    assert!(!root.join("audit_chain.jsonl").exists());
}

#[test]
fn fresh_missing_log_tree_component_uses_independent_logging_folder() {
    let (_fixture, root) = cold_root();
    let audit_root = root.with_file_name("unused-audit");
    let mut settings = ModelWardenConfig::default_valid();
    settings.logging.folder = root.to_string_lossy().into_owned();
    settings.audit.log_dir = audit_root.to_string_lossy().into_owned();
    let logger = ComponentLogger::from_config(&settings);
    assert!(
        root.is_dir(),
        "component initialization provisions its root"
    );
    logger.log_event("fixture.first", &json!({"value": 1}));
    drop(logger);
    let logger = ComponentLogger::from_config(&settings);
    logger.log_event("fixture.second", &json!({"value": 2}));
    drop(logger);
    let persisted = rows(&root.join(format!("mw-{}.jsonl", Local::now().date_naive())));
    assert_eq!(persisted.len(), 2);
    assert_eq!(persisted[0]["event"], "fixture.first");
    assert_eq!(persisted[1]["event"], "fixture.second");
    assert!(!audit_root.exists());
}

#[test]
fn fresh_missing_log_tree_component_append_after_configuration_change() {
    let (_fixture, root) = cold_root();
    let mut settings = ModelWardenConfig::default_valid();
    settings.logging.folder = root.to_string_lossy().into_owned();
    let logger = ComponentLogger::unavailable();
    logger.publish_config(&settings);
    assert!(
        !root.exists(),
        "publishing settings has no filesystem side effects"
    );
    logger.log_event("fixture.reconfigured", &json!({"value": 3}));
    drop(logger);
    let persisted = rows(&root.join(format!("mw-{}.jsonl", Local::now().date_naive())));
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0]["event"], "fixture.reconfigured");
}

#[test]
fn fresh_missing_log_tree_diagnostics_errors_and_traces_close_and_reload() {
    // Each journal begins cold; opening errors must not provision traces' root.
    for name in ["errors", "traces"] {
        let (_fixture, root) = cold_root();
        let path = root.join("diagnostics").join(format!("{name}.jsonl"));
        let (journal, hydrated) = DiagnosticJournal::open(path.clone(), 10, 7).unwrap();
        assert!(hydrated.is_empty());
        let value = json!({"fixture": name, "id": 17});
        journal.record(current_unix_ms(), &value);
        journal.flush().unwrap();
        journal.close().unwrap();
        assert!(!journal.write_failed());
        drop(journal);
        let (journal, hydrated) = DiagnosticJournal::open(path, 10, 7).unwrap();
        assert_eq!(hydrated, vec![value]);
        journal.close().unwrap();
    }
}

#[test]
fn fresh_missing_log_tree_replay_appends_and_reloads() {
    let (_fixture, root) = cold_root();
    let entry = ReplayEntry {
        id: uuid::Uuid::new_v4(),
        session_id: "cold-replay".into(),
        trace_id: None,
        timestamp_ms: current_unix_ms(),
        endpoint: "/v1/chat/completions".into(),
        provider: "fixture".into(),
        model: "fixture".into(),
        request_body_redacted: json!({"fixture": "request"}),
        response_body_redacted: json!({"fixture": "response"}),
        tool_calls: vec![],
        status: "success".into(),
        latency_ms: 1,
        wire_format: "openai".into(),
        client_capture: None,
        upstream_provider_name: "fixture".into(),
        upstream_model: "fixture".into(),
        route_model: "fixture".into(),
        reasoning_effort: None,
    };
    let mut store = SessionReplayStore::persistent(&root, 7);
    store.append(entry.clone());
    drop(store);
    let store = SessionReplayStore::persistent(&root, 7);
    assert_eq!(store.get_session_owned(entry.id), Some(entry));
}

#[test]
fn native_platform_defaults_create_missing_ancestors() {
    for platform in [
        RuntimePlatform::Linux,
        RuntimePlatform::Windows,
        RuntimePlatform::MacOs,
    ] {
        let fixture = private_test_tempdir().unwrap();
        let inputs = RuntimePathInputs {
            home_dir: Some(fixture.path().join("home")),
            appdata: Some(fixture.path().join("appdata")),
            local_appdata: Some(fixture.path().join("local-appdata")),
            // Pure resolver input only; no filesystem access uses this path.
            // macOS deliberately rejects shared /tmp and /var/tmp descendants.
            tmpdir: Some(PathBuf::from(if cfg!(windows) {
                "C:/var/folders/zz/fixture/T"
            } else {
                "/var/folders/zz/fixture/T"
            })),
            ..Default::default()
        };
        let paths = resolve_runtime_paths(platform, &inputs).unwrap();
        let root = paths.log_dir;
        assert!(!root.parent().unwrap().exists());
        create_private_directory_tree(&root).unwrap();
        write_protected_file_sync(&root.join("default-path-evidence"), b"persisted").unwrap();
    }
    // These are pure platform path policies exercised with the current host's
    // protected storage backend, not native Windows/macOS execution evidence.
}

#[test]
fn relative_default_log_tree_uses_child_process_working_directory() {
    const CHILD: &str = "MW_PRIVATE_LOG_TREE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let root = Path::new(".modelwarden/logs");
        assert!(!root.parent().unwrap().exists());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            AuditLogger::new(config(root, true), vec![])
                .log(&event("relative"))
                .await
                .unwrap();
        });
        assert_eq!(rows(&daily_path(root)).len(), 1);
        return;
    }
    let fixture = private_test_tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "relative_default_log_tree_uses_child_process_working_directory",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .current_dir(fixture.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fixture.path().join(".modelwarden/logs").is_dir());
}

fn file_drain(path: &Path) -> LogDrainConfig {
    LogDrainConfig {
        credential_refs: Default::default(),
        enabled: true,
        name: "isolated-fixture".into(),
        kind: LogDrainKind::File,
        path: path.to_string_lossy().into_owned(),
        endpoint: String::new(),
        headers: Default::default(),
        timeout_ms: 2_000,
        max_payload_bytes: 262_144,
        include_terminal_identity: false,
    }
}

#[tokio::test]
async fn chain_failure_does_not_publish_a_phantom_success() {
    let fixture = private_test_tempdir().unwrap();
    let root = fixture.path().join("logs");
    create_private_directory(&root).unwrap();
    let chain_path = root.join("audit_chain.jsonl");
    let drain = fixture.path().join("drain.jsonl");
    let logger = AuditLogger::try_new_with_chain_and_drains(
        config(&root, true),
        chain_config(fixture.path()),
        vec![],
        vec![file_drain(&drain)],
    )
    .unwrap();
    // A deterministic directory at the chain filename rejects the first
    // append without altering/resetting any existing signed evidence.
    create_private_directory(&chain_path).unwrap();
    assert!(matches!(
        logger.log_with_drain_errors(&event("failed-chain")).await,
        Err(AuditError::ChainAppend(_))
    ));
    assert!(matches!(
        logger.log_with_drain_errors(&event("still-failed")).await,
        Err(AuditError::ChainAppend(_))
    ));
    assert!(!daily_path(&root).exists());
    assert!(!drain.exists());
    assert_eq!(fs::read_dir(&chain_path).unwrap().count(), 0);
}

#[tokio::test]
async fn jsonl_failure_keeps_chain_and_daily_consistent_and_recovers() {
    let fixture = private_test_tempdir().unwrap();
    let root = fixture.path().join("logs");
    create_private_directory(&root).unwrap();
    let drain = fixture.path().join("drain.jsonl");
    let chain = chain_config(fixture.path());
    let logger = AuditLogger::try_new_with_chain_and_drains(
        config(&root, true),
        chain.clone(),
        vec![],
        vec![file_drain(&drain)],
    )
    .unwrap();
    create_private_directory(&daily_path(&root)).unwrap();
    let first = event("chain-only");
    assert!(matches!(
        logger.log_with_drain_errors(&first).await,
        Err(AuditError::Io(_))
    ));
    assert!(!drain.exists());
    assert_eq!(fs::read_dir(daily_path(&root)).unwrap().count(), 0);
    drop(logger);
    let chain_path = root.join("audit_chain.jsonl");
    // Antinomy #012 Bug 4: a failed daily JSONL write must not commit an
    // orphan entry into the chain; chain and daily log remain consistent.
    assert!(
        !chain_path.exists() || rows(&chain_path).is_empty(),
        "failed daily write must not leave an orphan chain entry"
    );
    // Once the obstruction is cleared, a fresh writer starts cleanly and verifies.
    fs::remove_dir(daily_path(&root)).unwrap();
    let logger = AuditLogger::try_new_with_chain(config(&root, true), chain, vec![]).unwrap();
    let recovered = event("recovered-after-fix");
    logger.log(&recovered).await.unwrap();
    drop(logger);
    let entries = rows(&chain_path);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["event"]["event_id"], json!(recovered.event_id));
    let key = SigningKey::from_bytes(&[29; 32]).verifying_key().to_bytes();
    assert!(ChainVerifier::verify(&chain_path, &key).valid);
}

#[test]
fn private_tree_is_idempotent_and_preserves_leaf_only_api() {
    let (fixture, root) = cold_root();
    assert!(create_private_directory(&root).is_err());
    assert!(!fixture.path().join("absent-parent").exists());
    create_private_directory_tree(&root).unwrap();
    create_private_directory_tree(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [
            fixture.path().join("absent-parent"),
            root.parent().unwrap().to_path_buf(),
            root,
        ] {
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }
}

#[test]
fn private_tree_rejects_empty_and_parent_traversal_before_mutation() {
    assert_eq!(
        create_private_directory_tree(Path::new(""))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    let fixture = private_test_tempdir().unwrap();
    let root = fixture.path().join("must-not-create/../logs");
    assert_eq!(
        create_private_directory_tree(&root).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 0);
}

#[test]
fn private_tree_rejects_file_ancestor_without_mutation() {
    let fixture = private_test_tempdir().unwrap();
    let file = fixture.path().join("file");
    write_protected_file_sync(&file, b"unchanged").unwrap();
    assert!(create_private_directory_tree(&file.join("child/logs")).is_err());
    assert_eq!(fs::read(file).unwrap(), b"unchanged");
}

#[cfg(unix)]
#[test]
fn private_tree_rejects_unsafe_modes_and_symlinks_without_chmod() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let fixture = private_test_tempdir().unwrap();
    for (name, mode) in [("broad-leaf", 0o755), ("writable-ancestor", 0o777)] {
        let path = fixture.path().join(name);
        create_private_directory(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let target = if mode == 0o755 {
            path.clone()
        } else {
            path.join("missing/logs")
        };
        assert!(create_private_directory_tree(&target).is_err());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            mode
        );
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    }
    let target = fixture.path().join("symlink-target");
    create_private_directory(&target).unwrap();
    let alias = fixture.path().join("alias");
    symlink(&target, &alias).unwrap();
    assert!(create_private_directory_tree(&alias).is_err());
    assert!(create_private_directory_tree(&alias.join("missing/logs")).is_err());
    assert_eq!(fs::read_dir(target).unwrap().count(), 0);
    let safe = fixture.path().join("safe-readable-ancestor");
    create_private_directory(&safe).unwrap();
    fs::set_permissions(&safe, fs::Permissions::from_mode(0o755)).unwrap();
    create_private_directory_tree(&safe.join("missing/logs")).unwrap();
    assert_eq!(
        fs::metadata(safe).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn concurrent_private_tree_creators_revalidate_the_final_leaf() {
    let (_fixture, root) = cold_root();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let barrier = barrier.clone();
            let root = root.clone();
            std::thread::spawn(move || {
                barrier.wait();
                create_private_directory_tree(&root)
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap().unwrap();
    }
    create_private_directory(&root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(create_private_directory_tree(&root).is_err());
        assert_eq!(
            fs::metadata(root).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
