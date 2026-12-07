use mw_core::audit::{
    AuditLogger, InMemoryAuditStore, hydrate_audit_store, load_audit_events_from_disk,
    load_audit_events_from_disk_with_redact_keys,
};
use mw_core::audit_chain::{ChainVerifier, ChainedAuditEntry};
use mw_core::config::{AuditChainConfig, LogDrainConfig, LogDrainKind, ModelWardenConfig};
use mw_core::sensitive_file::{create_private_directory, write_protected_file_sync};
use mw_core::types::AuditEvent;
use serde_json::json;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn protected_temp_dir() -> (tempfile::TempDir, PathBuf) {
    let owner = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(owner.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = owner.path().join("protected");
    create_private_directory(&directory).unwrap();
    (owner, directory)
}

#[tokio::test]
async fn secrets_are_absent_from_daily_chain_memory_sse_and_drain_projections() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.log_allowed = true;
    let drain = dir.join("drain.jsonl");
    let logger = AuditLogger::try_new_with_baseline_chain_and_drains(
        config.audit.clone(),
        AuditChainConfig {
            enabled: true,
            ..Default::default()
        },
        vec![],
        vec![LogDrainConfig {
            credential_refs: Default::default(),
            enabled: true,
            name: "synthetic".into(),
            kind: LogDrainKind::File,
            path: drain.to_string_lossy().into_owned(),
            endpoint: String::new(),
            headers: Default::default(),
            timeout_ms: 2000,
            max_payload_bytes: 262144,
            include_terminal_identity: false,
        }],
    )
    .unwrap();
    let event = AuditEvent {
        tool_name: "bash".into(),
        call_id: Some("call_C1_redaction_identity".into()),
        final_action: "Allow".into(),
        tool_args_redacted: json!({"command":"TOKEN=synthetic-secret-arg curl https://user:synthetic-secret-url@example.test"}),
        judge_reasoning: Some("Authorization: Bearer synthetic-secret-reason".into()),
        judge_concerns: Some(vec!["api_key=synthetic-secret-concern".into()]),
        judge_suggestions: Some(vec!["--password synthetic-secret-suggest".into()]),
        approval_token: Some("synthetic-approval-bearer".into()),
        ..Default::default()
    };
    logger.log(&event).await.unwrap();
    logger.flush_drains().await;
    let memory = InMemoryAuditStore::new(8);
    let mut sse = memory.subscribe();
    memory.record_event(event.clone());
    let projected = memory.events().remove(0);
    assert_eq!(
        projected.call_id.as_deref(),
        Some("call_C1_redaction_identity")
    );
    assert_eq!(
        serde_json::to_value(sse.recv().await.unwrap()).unwrap(),
        serde_json::to_value(&projected).unwrap()
    );
    let full: ChainedAuditEntry = serde_json::from_str(
        std::fs::read_to_string(dir.join("audit_chain.jsonl"))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(full.event, serde_json::to_value(&projected).unwrap());
    assert_eq!(full.event["call_id"], "call_C1_redaction_identity");
    for path in std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "jsonl")
        })
    {
        let content = std::fs::read_to_string(path).unwrap();
        assert!(!content.contains("synthetic-secret"));
    }
    assert!(
        !serde_json::to_string(&projected)
            .unwrap()
            .contains("synthetic-secret")
    );
    assert!(
        !serde_json::to_string(&projected)
            .unwrap()
            .contains("synthetic-approval-bearer")
    );
    assert!(
        event
            .tool_args_redacted
            .to_string()
            .contains("synthetic-secret-arg"),
        "raw executable arguments must not change"
    );
}

#[tokio::test]
async fn default_free_baseline_has_signed_evidence_without_paid_history() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.persist_enabled = false;
    let logger =
        AuditLogger::try_new_with_baseline_chain(config.audit, AuditChainConfig::default(), vec![])
            .unwrap();
    logger
        .log(&AuditEvent {
            final_action: "Deny".into(),
            tool_name: "synthetic".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let bytes: [u8; 32] = std::fs::read(dir.join(".audit-chain-signing-key"))
        .unwrap()
        .try_into()
        .unwrap();
    let report = ChainVerifier::verify(
        &dir.join("audit_chain_evidence.jsonl"),
        &ed25519_dalek::SigningKey::from_bytes(&bytes)
            .verifying_key()
            .to_bytes(),
    );
    assert!(report.valid);
    assert_eq!(report.checkpoints_verified, 1);
    assert!(!dir.join("audit_chain.jsonl").exists());
    assert!(
        !std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with("audit-"))
    );
}

#[tokio::test]
async fn disk_hydration_and_load_more_project_legacy_rows() {
    let (_owner, dir) = protected_temp_dir();
    let date = chrono::Local::now().date_naive();
    let path = dir.join(format!("audit-{date}.jsonl"));
    let event = AuditEvent {
        tool_name: "legacy-row".into(),
        tool_args_redacted: json!({"password": "synthetic-disk-secret"}),
        judge_reasoning: Some("Authorization: Bearer synthetic-disk-token".into()),
        approval_token: Some("synthetic-disk-approval".into()),
        ..Default::default()
    };
    write_protected_file_sync(
        &path,
        (serde_json::to_string(&event).unwrap() + "\n").as_bytes(),
    )
    .unwrap();

    let (loaded, _) = load_audit_events_from_disk(&dir, 7, None, &[], 10)
        .await
        .unwrap();
    let store = InMemoryAuditStore::new(10);
    hydrate_audit_store(&store, &dir, 7, 10).await.unwrap();
    let serialized = serde_json::to_string(&(loaded, store.events())).unwrap();
    for secret in [
        "synthetic-disk-secret",
        "synthetic-disk-token",
        "synthetic-disk-approval",
    ] {
        assert!(
            !serialized.contains(secret),
            "leaked {secret}: {serialized}"
        );
    }
}

#[tokio::test]
async fn configured_keys_apply_to_memory_reload_hydration_and_disk_load_more() {
    let (_owner, dir) = protected_temp_dir();
    let date = chrono::Local::now().date_naive();
    let event = AuditEvent {
        tool_name: "custom-key-event".into(),
        tool_args_redacted: json!({"tenant_marker": "synthetic-custom-value"}),
        ..Default::default()
    };
    write_protected_file_sync(
        &dir.join(format!("audit-{date}.jsonl")),
        (serde_json::to_string(&event).unwrap() + "\n").as_bytes(),
    )
    .unwrap();
    let keys = vec!["tenant".to_string()];

    // A config reload can add a custom key after an event was accepted. The
    // store must re-project its current read views with that key.
    let store = InMemoryAuditStore::new(10);
    store.record_event(event.clone());
    assert!(
        store.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );
    store.set_redact_keys(&keys);
    assert!(
        !store.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );

    let hydrated = InMemoryAuditStore::new(10);
    hydrated.set_redact_keys(&keys);
    hydrate_audit_store(&hydrated, &dir, 7, 10).await.unwrap();
    assert!(
        !hydrated.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );

    let (loaded, _) = load_audit_events_from_disk_with_redact_keys(&dir, 7, None, &[], 10, &keys)
        .await
        .unwrap();
    assert!(
        !loaded[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );

    // Executable arguments are independent from the audit projection.
    assert_eq!(
        event.tool_args_redacted["tenant_marker"],
        "synthetic-custom-value"
    );
}

#[tokio::test]
async fn all_configured_keys_are_honored_beyond_previous_boundary() {
    let (_owner, dir) = protected_temp_dir();
    let date = chrono::Local::now().date_naive();
    let event = AuditEvent {
        tool_name: "tail-key-event".into(),
        tool_args_redacted: json!({
            "final_operator_key_marker": "synthetic-tail-value"
        }),
        ..Default::default()
    };
    write_protected_file_sync(
        &dir.join(format!("audit-{date}.jsonl")),
        (serde_json::to_string(&event).unwrap() + "\n").as_bytes(),
    )
    .unwrap();

    // Keep the matching key after 130 unrelated entries. This catches any
    // bounded projection that silently drops the tail of the configured list.
    let mut keys: Vec<String> = (0..130).map(|i| format!("custom_key_{i}")).collect();
    keys.push("final_operator_key".into());

    let stored = InMemoryAuditStore::new(10);
    stored.record_event(event.clone());
    assert!(
        stored.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-tail-value")
    );
    stored.set_redact_keys(&keys);
    assert_eq!(
        stored.events()[0].tool_args_redacted["final_operator_key_marker"],
        "<redacted>"
    );

    // Hydration also re-reads the keys when configuration is refreshed after
    // the event was loaded into memory.
    let hydrated = InMemoryAuditStore::new(10);
    hydrated.set_redact_keys(&[]);
    hydrate_audit_store(&hydrated, &dir, 7, 10).await.unwrap();
    assert!(
        hydrated.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-tail-value")
    );
    hydrated.set_redact_keys(&keys);
    assert_eq!(
        hydrated.events()[0].tool_args_redacted["final_operator_key_marker"],
        "<redacted>"
    );
}

#[tokio::test]
async fn independent_loggers_serialize_daily_projection() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.enabled = true;
    config.audit.persist_enabled = true;
    config.audit.log_allowed = true;

    let mut tasks = Vec::new();
    for index in 0..24 {
        let logger = AuditLogger::new(config.audit.clone(), Vec::new());
        let event = AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            event_id: uuid::Uuid::new_v4(),
            tool_name: format!("daily-{index}"),
            final_action: "Allow".into(),
            ..Default::default()
        };
        tasks.push(tokio::spawn(async move { logger.log(&event).await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    let date = chrono::Local::now().date_naive();
    let path = dir.join(format!("audit-{date}.jsonl"));
    let lines = std::fs::read_to_string(path).unwrap();
    let rows: Vec<AuditEvent> = lines
        .lines()
        .map(|line| serde_json::from_str(line).expect("each append is a complete JSON row"))
        .collect();
    assert_eq!(rows.len(), 24);
    assert!(rows.iter().all(|row| row.tool_name.starts_with("daily-")));
}

/// A file drain, optionally opted in to terminal identity (user04).
fn file_drain(
    name: &str,
    path: &std::path::Path,
    include_terminal_identity: bool,
) -> LogDrainConfig {
    serde_json::from_value(json!({
        "name": name,
        "kind": "file",
        "path": path.to_string_lossy(),
        "include_terminal_identity": include_terminal_identity,
    }))
    .unwrap()
}

/// An audit row as the pipeline records it, with a terminal identity added
/// through the wire shape.
fn with_identity(event: AuditEvent, identity: serde_json::Value) -> AuditEvent {
    let mut value = serde_json::to_value(event).unwrap();
    value["client_identity"] = identity;
    serde_json::from_value(value).unwrap()
}

fn single_line(path: &std::path::Path) -> serde_json::Value {
    let content = std::fs::read_to_string(path).unwrap();
    let lines: Vec<_> = content.lines().collect();
    assert_eq!(lines.len(), 1, "{content}");
    serde_json::from_str(lines[0]).unwrap()
}

#[tokio::test]
async fn redaction_scrubs_secret_patterns_in_identity_text() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.log_allowed = true;
    let drain = dir.join("identity-drain.jsonl");
    let logger = AuditLogger::try_new_with_baseline_chain_and_drains(
        config.audit.clone(),
        AuditChainConfig {
            enabled: true,
            ..Default::default()
        },
        vec![],
        vec![file_drain("identity", &drain, true)],
    )
    .unwrap();
    let event = with_identity(
        AuditEvent {
            session_id: "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b".into(),
            tool_name: "Bash".into(),
            final_action: "Allow".into(),
            ..Default::default()
        },
        json!({
            "client": concat!("claude-code glpa", "t-SyntheticClientSecret01"),
            "cwd": concat!("/var/tmp/mw-u04/gh", "p_SyntheticCwdSecret0001/alpha"),
            "cwd_source": "reported",
            "agent_id": concat!("xoxb", "-synthetic-agent-id-0001"),
            "agent_type": "plugin:Explore token=synthetic-agent-secret",
            "host": "sk-SyntheticHostSecret0001",
            "project_dir": concat!("/var/tmp/mw-u04/gh", "p_SyntheticProjectSecret01/alpha"),
            "source": "hook"
        }),
    );
    logger.log(&event).await.unwrap();
    logger.flush_drains().await;
    let memory = InMemoryAuditStore::new(8);
    let mut sse = memory.subscribe();
    memory.record_event(event.clone());

    let date = chrono::Local::now().date_naive();
    let chain: ChainedAuditEntry =
        serde_json::from_value(single_line(&dir.join("audit_chain.jsonl"))).unwrap();
    let projections = [
        (
            "daily",
            single_line(&dir.join(format!("audit-{date}.jsonl"))),
        ),
        ("chain", chain.event),
        ("drain", single_line(&drain)),
        (
            "memory",
            serde_json::to_value(memory.events().remove(0)).unwrap(),
        ),
        (
            "sse",
            serde_json::to_value(sse.recv().await.unwrap()).unwrap(),
        ),
    ];
    for (name, row) in projections {
        let identity = &row["client_identity"];
        assert!(identity.is_object(), "{name}: identity missing: {row}");
        assert_eq!(identity["client"], "claude-code <redacted>", "{name}");
        assert_eq!(
            identity["cwd"], "/var/tmp/mw-u04/<redacted>/alpha",
            "{name}"
        );
        assert_eq!(identity["agent_id"], "<redacted>", "{name}");
        assert_eq!(
            identity["agent_type"], "plugin:Explore token=<redacted>",
            "{name}"
        );
        assert_eq!(identity["host"], "<redacted>", "{name}");
        assert_eq!(
            identity["project_dir"], "/var/tmp/mw-u04/<redacted>/alpha",
            "{name}"
        );
        let text = row.to_string();
        for secret in [
            concat!("gl", "pat-Synthetic"),
            concat!("gh", "p_Synthetic"),
            concat!("xo", "xb-synthetic"),
            "synthetic-agent-secret",
            "sk-Synthetic",
        ] {
            assert!(!text.contains(secret), "{name} kept {secret}");
        }
    }
    assert!(
        serde_json::to_string(&event)
            .unwrap()
            .contains("sk-SyntheticHostSecret0001"),
        "the caller's event is not changed in place"
    );
}

#[tokio::test]
async fn audit_rows_reach_drains_without_identity_by_default_and_with_it_when_opted_in() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    let default_drain = dir.join("default-drain.jsonl");
    let opted_in_drain = dir.join("opted-in-drain.jsonl");
    let logger = AuditLogger::try_new_with_baseline_chain_and_drains(
        config.audit.clone(),
        AuditChainConfig {
            enabled: true,
            ..Default::default()
        },
        vec![],
        vec![
            file_drain("default", &default_drain, false),
            file_drain("opted-in", &opted_in_drain, true),
        ],
    )
    .unwrap();
    let event = with_identity(
        AuditEvent {
            session_id: "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b".into(),
            provider: "hook:claude-code".into(),
            tool_name: "Bash".into(),
            tool_args_redacted: json!({"command": "echo mw-u04-drain"}),
            final_action: "Deny".into(),
            wire_format: "hook".into(),
            call_id: Some("toolu_u04_drains".into()),
            ..Default::default()
        },
        json!({
            "client": "claude-code",
            "cwd": "/var/tmp/mw-u04/alpha",
            "cwd_source": "reported",
            "agent_type": "plugin:Explore",
            "host": "laptop-b",
            "project_dir": "/var/tmp/mw-u04/project-root",
            "source": "hook"
        }),
    );
    logger.log(&event).await.unwrap();
    logger.flush_drains().await;

    let date = chrono::Local::now().date_naive();
    let local = single_line(&dir.join(format!("audit-{date}.jsonl")));
    assert_eq!(
        local["client_identity"]["host"], "laptop-b",
        "local rows keep it"
    );
    // S8b: the project root travels inside the identity, so the opted-in
    // drain has it and the default drain never does.
    assert_eq!(
        local["client_identity"]["project_dir"],
        "/var/tmp/mw-u04/project-root"
    );
    assert_eq!(single_line(&opted_in_drain), local);
    let mut expected_default = local.clone();
    expected_default
        .as_object_mut()
        .unwrap()
        .shift_remove("client_identity");
    let default_row = single_line(&default_drain);
    assert_eq!(default_row, expected_default);
    let text = default_row.to_string();
    for marker in [
        "client_identity",
        "laptop-b",
        "mw-u04/alpha",
        "plugin:Explore",
        "project_dir",
        "project-root",
    ] {
        assert!(!text.contains(marker), "default drain received {marker}");
    }
}
