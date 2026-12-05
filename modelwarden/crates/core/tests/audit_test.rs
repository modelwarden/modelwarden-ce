use mw_core::audit::{AuditLogger, ComponentLogger, InMemoryAuditStore};
use mw_core::audit_chain::{ChainVerifier, ChainedAuditEntry};
use mw_core::config::{AuditChainConfig, AuditConfig, ModelWardenConfig};
use mw_core::sensitive_file::{create_private_directory, write_protected_file_sync};
use mw_core::types::AuditEvent;
use serde_json::json;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tokio::sync::RwLock;

fn make_event(action: &str, tool_name: &str, args: serde_json::Value) -> AuditEvent {
    AuditEvent {
        allocation_id: None,
        allocation_displaced_flag_reason: None,
        allocation_observation_status: None,
        timestamp: "2026-05-04T12:00:00Z".into(),
        session_id: "sess-test-001".into(),
        trace_id: None,
        event_id: uuid::Uuid::new_v4(),
        provider: "test-provider".into(),
        model: "test-model".into(),
        tool_name: tool_name.into(),
        tool_args_redacted: args,
        heuristic_result: "allow".into(),
        judge_result: None,
        judge_reasoning: None,
        judge_concerns: None,
        judge_suggestions: None,
        chain_result: None,
        final_action: action.into(),
        risk_level: "low".into(),
        latency_ms: 42,
        wire_format: String::new(),
        upstream_provider_name: String::new(),
        upstream_provider_endpoint: String::new(),
        upstream_model: String::new(),
        route_model: String::new(),
        judge_provider_name: None,
        judge_model: None,
        judge_endpoint: None,
        judge_attempt_count: 0,
        judge_latency_ms: None,
        judge_timeout_ms: None,
        judge_provider_count: None,
        decision_source: String::new(),
        judge_routing_reason: None,
        judge_skip_reason: None,
        ..Default::default()
    }
}

fn make_flagged_allowed_event(tool_name: &str, args: serde_json::Value) -> AuditEvent {
    let mut event = make_event("Allow", tool_name, args);
    event.heuristic_result = "flag:write_system_path".into();
    event.judge_result = Some("Allow:Low".into());
    event
}

#[test]
fn allocation_observation_status_distinguishes_applied_retired_and_legacy_audits() {
    use mw_core::allocations::AllocationObservationStatus;

    let mut event = make_event("Allow", "bash", json!({"cmd": "echo observed"}));
    let legacy = serde_json::to_value(&event).unwrap();
    assert!(legacy.get("allocation_observation_status").is_none());
    assert_eq!(
        serde_json::from_value::<AuditEvent>(legacy)
            .unwrap()
            .allocation_observation_status,
        None
    );

    for (status, wire_value) in [
        (AllocationObservationStatus::Applied, "applied"),
        (AllocationObservationStatus::Retired, "retired"),
    ] {
        event.allocation_observation_status = Some(status);
        let wire = serde_json::to_value(&event).unwrap();
        assert_eq!(wire["allocation_observation_status"], wire_value);
        assert_eq!(
            serde_json::from_value::<AuditEvent>(wire)
                .unwrap()
                .allocation_observation_status,
            Some(status)
        );
    }
}

fn private_tempdir() -> TempDir {
    let directory = TempDir::new().unwrap();
    fs::remove_dir(directory.path()).unwrap();
    create_private_directory(directory.path()).unwrap();
    directory
}

fn make_config(dir: &TempDir, enabled: bool) -> AuditConfig {
    AuditConfig {
        enabled,
        log_dir: dir.path().to_string_lossy().into(),
        log_allowed: true,
        log_denied: true,
    }
}

fn write_raw_signing_key(dir: &TempDir) -> String {
    let path = dir.path().join("audit-chain.key");
    write_protected_file_sync(&path, &[7_u8; 32]).unwrap();
    path.to_string_lossy().into()
}

#[tokio::test]
async fn log_writes_signed_digest_without_event_body() {
    let dir = private_tempdir();
    let logger = AuditLogger::new(make_config(&dir, true), vec![]);
    let event = make_event("Deny (rm -rf /)", "bash", json!({"command":"rm -rf /"}));
    logger.log(&event).await.unwrap();
    let entries = evidence(&dir);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].event.is_null());
    assert_eq!(entries[0].event_id, Some(event.event_id));
    assert!(entries[0].matches_event(&event));
    assert!(entries[0].checkpoint_sig.is_some());
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn test_chain_file_created() {
    let dir = private_tempdir();
    let chain = AuditChainConfig {
        checkpoint_every: 1,
        signing_key_path: write_raw_signing_key(&dir),
    };
    let logger = AuditLogger::new_with_baseline_chain(make_config(&dir, true), chain, vec![]);
    let event = make_event("Deny (rm -rf /)", "bash", json!({"command":"rm -rf /"}));
    logger.log(&event).await.unwrap();
    let entries = evidence(&dir);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].seq, 1);
    assert_eq!(entries[0].prev_hash, "genesis");
    assert!(entries[0].event.is_null());
    assert!(entries[0].matches_event(&event));
    assert!(entries[0].checkpoint_sig.is_some());
}

#[tokio::test]
async fn baseline_chain_always_signs_without_full_event_history() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let chain_config = AuditChainConfig {
        checkpoint_every: 100,
        signing_key_path: write_raw_signing_key(&dir),
    };
    let logger = AuditLogger::try_new_with_baseline_chain(config, chain_config, vec![]).unwrap();
    logger
        .log(&make_event(
            "Deny (danger)",
            "bash",
            json!({"command": "rm -rf /"}),
        ))
        .await
        .unwrap();

    assert!(!dir.path().join("audit-2026-05-04.jsonl").exists());
    let evidence_path = dir.path().join("audit_chain_evidence.jsonl");
    assert!(evidence_path.exists());
    let line = fs::read_to_string(&evidence_path).unwrap();
    let entry: ChainedAuditEntry = serde_json::from_str(line.trim()).unwrap();
    assert!(entry.event.is_null());
    assert!(entry.checkpoint_sig.is_some());
    let key = ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]);
    assert!(ChainVerifier::verify(&evidence_path, &key.verifying_key().to_bytes()).valid);
}

#[tokio::test]
async fn chain_append_failure_is_returned_without_success() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let chain_config = AuditChainConfig {
        checkpoint_every: 1,
        signing_key_path: write_raw_signing_key(&dir),
    };
    let chain_path = dir.path().join("audit_chain_evidence.jsonl");
    write_protected_file_sync(&chain_path, b"").unwrap();
    let logger = AuditLogger::try_new_with_baseline_chain(config, chain_config, vec![]).unwrap();
    fs::remove_file(&chain_path).unwrap();
    fs::create_dir(&chain_path).unwrap();

    let error = logger
        .log(&make_event("Deny", "bash", json!({"command": "bad"})))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("Audit chain append error"),
        "append failure must be returned: {error}"
    );
    assert_eq!(
        fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                name.starts_with("audit-") && name.ends_with(".jsonl")
            })
            .count(),
        0,
        "a failed chain append must not leave an unchained daily row"
    );
}

#[tokio::test]
async fn default_logger_always_keeps_signed_digest_evidence() {
    let dir = private_tempdir();
    let logger = AuditLogger::new(make_config(&dir, true), vec![]);
    logger
        .log(&make_event("Allow", "read_file", json!({"path":"/tmp/a"})))
        .await
        .unwrap();
    assert_eq!(evidence(&dir).len(), 1);
    assert!(!dir.path().join("audit_chain.jsonl").exists());
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn test_chain_init_failure_is_explicit() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let chain_config = AuditChainConfig {
        checkpoint_every: 1,
        signing_key_path: dir
            .path()
            .join("missing-audit-chain.key")
            .to_string_lossy()
            .into(),
    };
    let logger = AuditLogger::new_with_baseline_chain(config, chain_config, vec![]);
    let event = make_event("Deny", "bash", json!({"command": "rm -rf /"}));

    let error = logger.log(&event).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Audit chain initialization error"),
        "chain initialization must be surfaced to the caller: {error}"
    );

    assert!(!dir.path().join("audit_chain_evidence.jsonl").exists());
    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("audit-"))
        .collect();
    assert_eq!(
        entries.len(),
        0,
        "an initialization failure must not write an unchained event"
    );
}

#[tokio::test]
async fn log_appends_multiple_digest_entries() {
    let dir = private_tempdir();
    let logger = AuditLogger::new(make_config(&dir, true), vec![]);
    let first = make_event("Allow", "read_file", json!({"path":"/tmp/a"}));
    let second = make_event("Deny (danger)", "shell", json!({"cmd":"bad"}));
    logger.log(&first).await.unwrap();
    logger.log(&second).await.unwrap();
    let entries = evidence(&dir);
    assert_eq!(entries.len(), 2);
    assert!(entries[0].matches_event(&first));
    assert!(entries[1].matches_event(&second));
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
    assert!(entries.iter().all(|entry| entry.event.is_null()));
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn redaction_replaces_matching_keys() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let redact_keys = vec![
        "api_key".into(),
        "TOKEN".into(),
        "password".into(),
        "authorization".into(),
    ];
    let logger = AuditLogger::new(config, redact_keys.clone());
    let event = make_event(
        "Allow",
        "api_call",
        json!({
            "api_key": "sk-secret-123",
            "x-api-key": "sk-secret-456",
            "x-auth-token": "bearer-abc",
            "Authorization": "bearer-def",
            "password": "hunter2",
            "safe_field": "visible",
            "nested": {
                "secret_token": "should-be-redacted",
                "data": "ok"
            }
        }),
    );

    logger.log(&event).await.unwrap();

    let memory = InMemoryAuditStore::new(4);
    memory.set_redact_keys(&redact_keys);
    memory.record_event(event.clone());
    let projected = memory.events().remove(0);
    assert!(evidence(&dir)[0].matches_event(&projected));
    let parsed = serde_json::to_value(projected).unwrap();
    let args = &parsed["tool_args_redacted"];

    assert_eq!(args["api_key"], "<redacted>");
    assert_eq!(args["x-api-key"], "<redacted>");
    assert_eq!(args["x-auth-token"], "<redacted>");
    assert_eq!(args["Authorization"], "<redacted>");
    assert_eq!(args["password"], "<redacted>");
    assert_eq!(args["safe_field"], "visible");
    assert_eq!(args["nested"]["secret_token"], "<redacted>");
    assert_eq!(args["nested"]["data"], "ok");
}

#[test]
fn redaction_descends_into_json_encoded_strings_without_reformatting_unchanged_values() {
    let json_arguments =
        r#"{ "safe": "visible", "secret": "hidden", "nested": {"api_key": "sk-private"} }"#;
    let unmatched_json = r#"{ "safe": "keep spacing" }"#;
    let malformed_json = r#"{"safe":"missing brace""#;
    let redacted = AuditLogger::redact_value(
        json!({
            "arguments": json_arguments,
            "ordinary": "not json",
            "unmatched_json": unmatched_json,
            "malformed_json": malformed_json,
        }),
        &["secret".into(), "api_key".into()],
    );

    let encoded_arguments = redacted["arguments"]
        .as_str()
        .expect("JSON-encoded arguments must remain a string");
    let arguments: serde_json::Value = serde_json::from_str(encoded_arguments).unwrap();
    assert_eq!(arguments["safe"], "visible");
    assert_eq!(arguments["secret"], "<redacted>");
    assert_eq!(arguments["nested"]["api_key"], "<redacted>");
    assert!(!encoded_arguments.contains("hidden"));
    assert!(!encoded_arguments.contains("sk-private"));
    assert_eq!(redacted["ordinary"], "not json");
    assert_eq!(redacted["unmatched_json"], unmatched_json);
    assert_eq!(redacted["malformed_json"], malformed_json);
}

#[tokio::test]
async fn component_logger_uses_reloaded_folder_and_redaction() {
    let dir = private_tempdir();
    let startup_dir = dir.path().join("startup");
    let reloaded_dir = dir.path().join("reloaded");

    let mut config = ModelWardenConfig::default_valid();
    config.logging.folder = startup_dir.to_string_lossy().into_owned();
    let shared = Arc::new(RwLock::new(config));
    let logger = ComponentLogger::from_config(&*shared.read().await);
    logger.log_event("startup", &json!({"authorization": "startup-secret"}));

    {
        let mut config = shared.write().await;
        config.logging.folder = reloaded_dir.to_string_lossy().into_owned();
        config.redact_keys = vec!["authorization".into()];
        logger.publish_config(&config);
    }

    logger.log_event("reloaded", &json!({"Authorization": "reload-secret"}));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let startup_files: Vec<_> = fs::read_dir(&startup_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    let reloaded_files: Vec<_> = fs::read_dir(&reloaded_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(startup_files.len(), 1);
    assert_eq!(reloaded_files.len(), 1);

    let reloaded_content = fs::read_to_string(reloaded_files[0].path()).unwrap();
    assert!(reloaded_content.contains("reloaded"));
    assert!(!reloaded_content.contains("reload-secret"));
    assert!(reloaded_content.contains("<redacted>"));
}

#[tokio::test]
async fn redaction_handles_arrays() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let logger = AuditLogger::new(config, vec!["secret".into()]);
    let event = make_event(
        "Allow",
        "batch",
        json!([
            {"name": "ok", "secret_val": "hide-me"},
            {"name": "also-ok", "secret_val": "hide-too"}
        ]),
    );

    logger.log(&event).await.unwrap();

    let memory = InMemoryAuditStore::new(4);
    memory.set_redact_keys(&["secret".into()]);
    memory.record_event(event.clone());
    let projected = memory.events().remove(0);
    assert!(evidence(&dir)[0].matches_event(&projected));
    let parsed = serde_json::to_value(projected).unwrap();
    let args = &parsed["tool_args_redacted"];

    assert_eq!(args[0]["secret_val"], "<redacted>");
    assert_eq!(args[1]["secret_val"], "<redacted>");
    assert_eq!(args[0]["name"], "ok");
}

#[tokio::test]
async fn disabled_logger_does_nothing() {
    let dir = private_tempdir();
    let config = make_config(&dir, false);
    let logger = AuditLogger::new(config, vec![]);
    let event = make_event("Allow", "bash", json!({"cmd": "ls"}));

    logger.log(&event).await.unwrap();

    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(entries.is_empty());
}

#[tokio::test]
async fn log_allowed_false_skips_allowed_events() {
    let dir = private_tempdir();
    let mut config = make_config(&dir, true);
    config.log_allowed = false;
    let logger = AuditLogger::new(config, vec![]);
    let allow_event = make_event("Allow", "ls", json!({"cmd": "ls"}));
    let deny_event = make_event("Deny", "rm", json!({"cmd": "rm -rf /"}));

    logger.log(&allow_event).await.unwrap();
    logger.log(&deny_event).await.unwrap();

    let entries = evidence(&dir);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].matches_event(&deny_event));
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn log_allowed_false_keeps_flagged_allowed_events() {
    let dir = private_tempdir();
    let mut config = make_config(&dir, true);
    config.log_allowed = false;
    config.log_denied = true;
    let logger = AuditLogger::new(config, vec![]);
    let allow_event = make_event("Allow", "ls", json!({"cmd": "ls"}));
    let flagged_event = make_flagged_allowed_event("edit", json!({"path": "/etc/hosts"}));

    logger.log(&allow_event).await.unwrap();
    logger.log(&flagged_event).await.unwrap();

    let entries = evidence(&dir);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].matches_event(&flagged_event));
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn log_denied_false_skips_denied_events() {
    let dir = private_tempdir();
    let mut config = make_config(&dir, true);
    config.log_denied = false;
    let logger = AuditLogger::new(config, vec![]);
    let allow_event = make_event("Allow", "ls", json!({"cmd": "ls"}));
    let deny_event = make_event("Deny", "rm", json!({"cmd": "rm -rf /"}));

    logger.log(&allow_event).await.unwrap();
    logger.log(&deny_event).await.unwrap();

    let entries = evidence(&dir);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].matches_event(&allow_event));
    assert_no_daily_rows(&dir);
}

#[tokio::test]
async fn audit_store_records_pages_and_broadcasts_events() {
    let store = InMemoryAuditStore::new(10);
    let mut rx = store.subscribe();
    let first = make_event("Allow", "bash", json!({"provider": "openai"}));
    let second = make_event("Deny", "shell", json!({"provider": "anthropic"}));

    store.record_event(first.clone());
    store.record_event(second.clone());

    let page = store.get_events(0, 10);
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].final_action, "Deny");
    assert_eq!(page[1].final_action, "Allow");

    assert_eq!(rx.recv().await.unwrap().final_action, first.final_action);
    assert_eq!(rx.recv().await.unwrap().final_action, second.final_action);
}

#[tokio::test]
async fn audit_store_bounds_history_without_panicking_lagged_senders() {
    let store = InMemoryAuditStore::new(2);
    let _slow_receiver = store.subscribe();

    store.record_event(make_event("Allow", "one", json!({})));
    store.record_event(make_event("Deny", "two", json!({})));
    store.record_event(make_event("Ask", "three", json!({})));

    let page = store.get_events(0, 10);
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].tool_name, "three");
    assert_eq!(page[1].tool_name, "two");
}

#[cfg(unix)]
#[tokio::test]
async fn baseline_evidence_rejects_symlinked_chain_without_touching_target() {
    use std::os::unix::fs::symlink;
    let dir = private_tempdir();
    let outside = private_tempdir();
    let target = outside.path().join("unchanged");
    write_protected_file_sync(&target, b"private-fixture-body").unwrap();
    let alias = dir.path().join("audit_chain_evidence.jsonl");
    symlink(&target, &alias).unwrap();
    let result = AuditLogger::try_new_with_baseline_chain(
        make_config(&dir, true),
        AuditChainConfig::default(),
        vec![],
    );
    assert!(result.is_err());
    assert!(alias.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(fs::read(target).unwrap(), b"private-fixture-body");
}

/// The Judge's confidence is recorded only with a verdict: an event without
/// one serializes exactly as before, so older hash-chained rows still verify.
#[test]
fn judge_confidence_is_omitted_without_a_verdict_and_kept_with_one() {
    let event = make_event("allow", "Bash", json!({"command": "echo ok"}));
    let value = serde_json::to_value(&event).expect("serialize event");
    assert!(value.get("judge_confidence").is_none(), "{value}");

    let event = AuditEvent {
        judge_confidence: Some(0.82),
        ..event
    };
    let value = serde_json::to_value(&event).expect("serialize event");
    assert_eq!(value["judge_confidence"], json!(0.82));
    let back: AuditEvent = serde_json::from_value(value).expect("deserialize event");
    assert_eq!(back.judge_confidence, Some(0.82));
}

fn evidence(dir: &TempDir) -> Vec<ChainedAuditEntry> {
    fs::read_to_string(dir.path().join("audit_chain_evidence.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}
fn assert_no_daily_rows(dir: &TempDir) {
    assert!(
        !fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with("audit-"))
    );
}
