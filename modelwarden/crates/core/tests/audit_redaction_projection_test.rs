use mw_core::audit::{AuditLogger, InMemoryAuditStore};
use mw_core::audit_chain::{ChainVerifier, ChainedAuditEntry};
use mw_core::config::{AuditChainConfig, ModelWardenConfig};
use mw_core::sensitive_file::create_private_directory;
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
async fn secrets_are_absent_from_digest_memory_and_sse_projections() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.log_allowed = true;
    let logger = AuditLogger::try_new_with_baseline_chain(
        config.audit.clone(),
        AuditChainConfig::default(),
        vec![],
    )
    .unwrap();
    let event = AuditEvent {
        tool_name: "bash".into(),
        call_id: Some("call_C1_redaction_identity".into()),
        final_action: "Allow".into(),
        tool_args_redacted: json!({"command":"TOKEN=synthetic-secret-arg curl https://user:synthetic-secret-url@example.test", "approval_token":"synthetic-approval-bearer"}),
        judge_reasoning: Some("Authorization: Bearer synthetic-secret-reason".into()),
        judge_concerns: Some(vec!["api_key=synthetic-secret-concern".into()]),
        judge_suggestions: Some(vec!["--password synthetic-secret-suggest".into()]),
        ..Default::default()
    };
    logger.log(&event).await.unwrap();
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
    let evidence: ChainedAuditEntry =
        serde_json::from_value(single_line(&dir.join("audit_chain_evidence.jsonl"))).unwrap();
    assert!(evidence.event.is_null());
    assert!(evidence.matches_event(&projected));
    assert!(!dir.join("audit_chain.jsonl").exists());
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
async fn configured_keys_apply_to_existing_memory_rows_and_new_sse_events() {
    let event = AuditEvent {
        tool_name: "custom-key-event".into(),
        tool_args_redacted: json!({"tenant_marker":"synthetic-custom-value"}),
        ..Default::default()
    };
    let keys = vec!["tenant".to_string()];
    let store = InMemoryAuditStore::new(10);
    store.record_event(event.clone());
    assert!(
        store.events()[0]
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );
    store.set_redact_keys(&keys);
    for row in [store.events().remove(0), store.get_events(0, 10).remove(0)] {
        assert!(
            !row.tool_args_redacted
                .to_string()
                .contains("synthetic-custom-value")
        );
    }
    let mut sse = store.subscribe();
    store.record_event(event.clone());
    assert!(
        !sse.recv()
            .await
            .unwrap()
            .tool_args_redacted
            .to_string()
            .contains("synthetic-custom-value")
    );
    assert_eq!(
        event.tool_args_redacted["tenant_marker"],
        "synthetic-custom-value"
    );
}

#[tokio::test]
async fn all_configured_keys_are_honored_beyond_previous_boundary() {
    let event = AuditEvent {
        tool_name: "tail-key-event".into(),
        tool_args_redacted: json!({
            "final_operator_key_marker": "synthetic-tail-value"
        }),
        ..Default::default()
    };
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

    let mut sse = stored.subscribe();
    stored.record_event(event);
    assert_eq!(
        sse.recv().await.unwrap().tool_args_redacted["final_operator_key_marker"],
        "<redacted>"
    );
}

#[tokio::test]
async fn independent_loggers_serialize_signed_digest_evidence() {
    let (_owner, dir) = protected_temp_dir();
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = dir.to_string_lossy().into_owned();
    config.audit.enabled = true;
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

    let path = dir.join("audit_chain_evidence.jsonl");
    let lines = std::fs::read_to_string(&path).unwrap();
    let rows: Vec<ChainedAuditEntry> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 24);
    assert!(
        rows.iter()
            .all(|row| row.event.is_null() && row.event_id.is_some())
    );
    let bytes: [u8; 32] = std::fs::read(dir.join(".audit-chain-signing-key"))
        .unwrap()
        .try_into()
        .unwrap();
    assert!(
        ChainVerifier::verify(
            &path,
            &ed25519_dalek::SigningKey::from_bytes(&bytes)
                .verifying_key()
                .to_bytes()
        )
        .valid
    );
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
    let logger = AuditLogger::try_new_with_baseline_chain(
        config.audit.clone(),
        AuditChainConfig::default(),
        vec![],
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
            "client": "claude-code glpat-SyntheticClientSecret01",
            "cwd": "/var/tmp/mw-u04/ghp_SyntheticCwdSecret0001/alpha",
            "cwd_source": "reported",
            "agent_id": "xoxb-synthetic-agent-id-0001",
            "agent_type": "plugin:Explore token=synthetic-agent-secret",
            "host": "sk-SyntheticHostSecret0001",
            "project_dir": "/var/tmp/mw-u04/ghp_SyntheticProjectSecret01/alpha",
            "source": "hook"
        }),
    );
    logger.log(&event).await.unwrap();
    let memory = InMemoryAuditStore::new(8);
    let mut sse = memory.subscribe();
    memory.record_event(event.clone());

    let evidence: ChainedAuditEntry =
        serde_json::from_value(single_line(&dir.join("audit_chain_evidence.jsonl"))).unwrap();
    assert!(evidence.event.is_null());
    assert!(evidence.matches_event(&memory.events()[0]));
    let projections = [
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
            "glpat-Synthetic",
            "ghp_Synthetic",
            "xoxb-synthetic",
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
