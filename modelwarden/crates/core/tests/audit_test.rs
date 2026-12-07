use chrono::{Duration as ChronoDuration, Local, NaiveDate};
use mw_core::audit::{AuditLogger, ComponentLogger, InMemoryAuditStore};
use mw_core::audit_chain::{ChainVerifier, ChainedAuditEntry};
use mw_core::config::{
    AuditChainConfig, AuditConfig, LogDrainConfig, LogDrainKind, ModelWardenConfig,
};
use mw_core::sensitive_file::{create_private_directory, write_protected_file_sync};
use mw_core::types::AuditEvent;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
        event_id: uuid::Uuid::nil(),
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
        self_consistency_attempt_count: 0,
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
        retention_days: 2,
        compress_after_days: 7,
        log_dir: dir.path().to_string_lossy().into(),
        log_allowed: true,
        log_denied: true,
        persist_enabled: true,
        fail_closed: false,
    }
}

fn retained_audit_date() -> NaiveDate {
    Local::now().date_naive() - ChronoDuration::days(1)
}

fn write_raw_signing_key(dir: &TempDir) -> String {
    let path = dir.path().join("audit-chain.key");
    write_protected_file_sync(&path, &[7_u8; 32]).unwrap();
    path.to_string_lossy().into()
}

fn file_drain(path: &Path) -> LogDrainConfig {
    LogDrainConfig {
        credential_refs: Default::default(),
        enabled: true,
        name: "file-test".into(),
        kind: LogDrainKind::File,
        path: path.to_string_lossy().into(),
        endpoint: String::new(),
        headers: Default::default(),
        timeout_ms: 2_000,
        max_payload_bytes: 262_144,
        include_terminal_identity: false,
    }
}

async fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if fs::metadata(path).is_ok_and(|meta| meta.len() > 0) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {}", path.display());
}

fn daily_audit_files(dir: &Path) -> Vec<fs::DirEntry> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with("audit-") && name.ends_with(".jsonl")
        })
        .collect()
}

#[tokio::test]
async fn log_writes_jsonl_line() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let logger = AuditLogger::new(config, vec![]);
    let event = make_event("Deny (rm -rf /)", "bash", json!({"command": "rm -rf /"}));

    logger.log(&event).await.unwrap();

    let entries = daily_audit_files(dir.path());
    assert_eq!(entries.len(), 1);
    let file_name = entries[0].file_name();
    assert!(file_name.to_string_lossy().starts_with("audit-"));
    assert!(file_name.to_string_lossy().ends_with(".jsonl"));

    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);

    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["final_action"], "Deny (rm -rf /)");
    assert_eq!(parsed["tool_name"], "bash");
    assert_eq!(parsed["latency_ms"], 42);
}

#[tokio::test]
async fn test_chain_file_created() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let chain_config = AuditChainConfig {
        enabled: true,
        checkpoint_every: 1,
        signing_key_path: write_raw_signing_key(&dir),
    };
    let logger = AuditLogger::new_with_chain(config, chain_config, vec![]);
    let event = make_event("Deny (rm -rf /)", "bash", json!({"command": "rm -rf /"}));

    logger.log(&event).await.unwrap();

    let chain_path = dir.path().join("audit_chain.jsonl");
    wait_for_file(&chain_path).await;
    assert!(chain_path.exists(), "audit chain file should be created");

    let content = fs::read_to_string(chain_path).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);

    let entry: ChainedAuditEntry = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(entry.seq, 1);
    assert_eq!(entry.prev_hash, "genesis");
    assert_eq!(entry.event["final_action"], "Deny (rm -rf /)");
    assert!(entry.checkpoint_sig.is_some());
}

#[tokio::test]
async fn baseline_chain_is_independent_of_paid_jsonl_persistence() {
    let dir = private_tempdir();
    let mut config = make_config(&dir, true);
    config.persist_enabled = false;
    let chain_config = AuditChainConfig {
        enabled: true,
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
        enabled: true,
        checkpoint_every: 1,
        signing_key_path: write_raw_signing_key(&dir),
    };
    let chain_path = dir.path().join("audit_chain.jsonl");
    write_protected_file_sync(&chain_path, b"").unwrap();
    let logger = AuditLogger::try_new_with_chain(config, chain_config, vec![]).unwrap();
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
async fn test_chain_disabled_preserves_behavior() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let logger = AuditLogger::new(config, vec![]);
    let event = make_event("Allow", "read_file", json!({"path": "/tmp/a"}));

    logger.log(&event).await.unwrap();

    let chain_path = dir.path().join("audit_chain.jsonl");
    assert!(
        !chain_path.exists(),
        "audit chain file should not be created"
    );

    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("audit-"))
        .collect();
    assert_eq!(entries.len(), 1);

    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["final_action"], "Allow");
    assert_eq!(parsed["tool_name"], "read_file");
}

#[tokio::test]
async fn test_chain_init_failure_is_explicit() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let chain_config = AuditChainConfig {
        enabled: true,
        checkpoint_every: 1,
        signing_key_path: dir
            .path()
            .join("missing-audit-chain.key")
            .to_string_lossy()
            .into(),
    };
    let logger = AuditLogger::new_with_chain(config, chain_config, vec![]);
    let event = make_event("Deny", "bash", json!({"command": "rm -rf /"}));

    let error = logger.log(&event).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Audit chain initialization error"),
        "chain initialization must be surfaced to the caller: {error}"
    );

    assert!(!dir.path().join("audit_chain.jsonl").exists());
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
async fn log_appends_multiple_lines() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let logger = AuditLogger::new(config, vec![]);
    let e1 = make_event("Allow", "read_file", json!({"path": "/tmp/a"}));
    let e2 = make_event("Deny (danger)", "shell", json!({"cmd": "bad"}));

    logger.log(&e1).await.unwrap();
    logger.log(&e2).await.unwrap();

    let entries = daily_audit_files(dir.path());
    assert_eq!(entries.len(), 1);

    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 2);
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
    let logger = AuditLogger::new(config, redact_keys);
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

    let entries = daily_audit_files(dir.path());
    let content = fs::read_to_string(entries[0].path()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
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
async fn audit_logger_forwards_redacted_events_to_file_drain() {
    let dir = private_tempdir();
    let drain_path = dir.path().join("drain").join("audit-forwarded.jsonl");
    let config = make_config(&dir, true);
    let logger = AuditLogger::new_with_chain_and_drains(
        config,
        AuditChainConfig::default(),
        vec!["api_key".into()],
        vec![file_drain(&drain_path)],
    );
    let event = make_event("Deny", "api_call", json!({"api_key": "sk-secret"}));

    logger.log(&event).await.unwrap();
    logger.flush_drains().await;

    let content = fs::read_to_string(drain_path).unwrap();
    assert!(content.contains("<redacted>"));
    assert!(!content.contains("sk-secret"));
    assert!(content.contains("api_call"));
}

#[tokio::test]
async fn audit_logger_fails_open_when_drain_fails() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let mut drain = file_drain(dir.path());
    drain.name = "bad-file-target".into();
    let logger = AuditLogger::new_with_chain_and_drains(
        config,
        AuditChainConfig::default(),
        vec![],
        vec![drain],
    );
    let event = make_event("Deny", "bash", json!({"command": "rm -rf /"}));

    logger.log(&event).await.unwrap();

    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("audit-"))
        .collect();
    assert_eq!(entries.len(), 1, "local audit write should still succeed");
}

#[tokio::test]
async fn component_logger_forwards_redacted_events_to_file_drain() {
    let dir = private_tempdir();
    let component_dir = dir.path().join("component");
    let drain_path = dir.path().join("component-drain.jsonl");
    let logger = ComponentLogger::new_with_drains(
        component_dir,
        vec![file_drain(&drain_path)],
        vec!["password".into()],
    );

    logger.log_event("component.test", &json!({"password": "hidden", "ok": true}));

    logger.flush_drains().await;
    wait_for_file(&drain_path).await;
    let content = fs::read_to_string(drain_path).unwrap();
    assert!(content.contains("component.test"));
    assert!(content.contains("<redacted>"));
    assert!(!content.contains("hidden"));
}

#[tokio::test]
async fn component_logger_uses_reloaded_folder_drains_and_redaction() {
    let dir = private_tempdir();
    let startup_dir = dir.path().join("startup");
    let reloaded_dir = dir.path().join("reloaded");
    let drain_path = dir.path().join("drain").join("component.jsonl");

    let mut config = ModelWardenConfig::default_valid();
    config.logging.folder = startup_dir.to_string_lossy().into_owned();
    let shared = Arc::new(RwLock::new(config));
    let logger = ComponentLogger::from_config(&*shared.read().await);
    logger.log_event("startup", &json!({"authorization": "startup-secret"}));

    {
        let mut config = shared.write().await;
        config.logging.folder = reloaded_dir.to_string_lossy().into_owned();
        config.logging.drains = vec![file_drain(&drain_path)];
        config.redact_keys = vec!["authorization".into()];
        logger.publish_config(&config);
    }

    logger.log_event("reloaded", &json!({"Authorization": "reload-secret"}));
    logger.flush_drains().await;
    wait_for_file(&drain_path).await;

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

    let drain_content = fs::read_to_string(drain_path).unwrap();
    assert!(drain_content.contains("reloaded"));
    assert!(!drain_content.contains("reload-secret"));
    assert!(drain_content.contains("<redacted>"));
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

    let entries = daily_audit_files(dir.path());
    let content = fs::read_to_string(entries[0].path()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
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

    let entries = daily_audit_files(dir.path());
    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["final_action"], "Deny");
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

    let entries = daily_audit_files(dir.path());
    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["final_action"], "Allow");
    assert_eq!(parsed["heuristic_result"], "flag:write_system_path");
    assert_eq!(parsed["judge_result"], "Allow:Low");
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

    let entries = daily_audit_files(dir.path());
    let content = fs::read_to_string(entries[0].path()).unwrap();
    let lines: Vec<&str> = content.trim().lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(parsed["final_action"], "Allow");
}

#[tokio::test]
async fn retention_cleanup_deletes_old_files() {
    let dir = private_tempdir();
    let log_dir = dir.path();

    fs::create_dir_all(log_dir).unwrap();
    write_protected_file_sync(
        &log_dir.join("audit-2026-01-01.jsonl"),
        br#"{"action":"old1"}"#,
    )
    .unwrap();
    write_protected_file_sync(
        &log_dir.join("audit-2026-04-30.jsonl"),
        br#"{"action":"old2"}"#,
    )
    .unwrap();
    write_protected_file_sync(
        &log_dir.join("audit-2026-05-03.jsonl"),
        br#"{"action":"recent"}"#,
    )
    .unwrap();
    fs::write(log_dir.join("other.log"), "some log").unwrap();

    let mut config = make_config(&dir, true);
    config.retention_days = 1;
    let logger = AuditLogger::new(config, vec![]);

    logger.cleanup_for_date("2026-05-04").await.unwrap();

    let mut remaining: Vec<String> = fs::read_dir(log_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into())
        .collect();
    remaining.sort();

    assert!(
        remaining.contains(&"audit-2026-05-03.jsonl".to_string()),
        "should keep May 3"
    );
    assert!(
        !remaining.contains(&"audit-2026-01-01.jsonl".to_string()),
        "should delete Jan 1"
    );
    assert!(
        !remaining.contains(&"audit-2026-04-30.jsonl".to_string()),
        "should delete Apr 30"
    );
    assert!(
        remaining.contains(&"other.log".to_string()),
        "non-audit file preserved"
    );
}

#[tokio::test]
async fn retention_cleanup_deletes_files_created_by_the_logger() {
    let dir = private_tempdir();
    let mut config = make_config(&dir, true);
    config.retention_days = 1;
    let logger = AuditLogger::new(config, vec![]);
    logger
        .log(&make_event("Allow", "ls", json!({"cmd": "ls"})))
        .await
        .unwrap();

    let current = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("audit-"))
        })
        .expect("daily audit file written through AuditLogger::log");
    let retained = dir.path().join("audit-2026-01-01.jsonl");
    fs::rename(current, &retained).unwrap();

    logger.cleanup_for_date("2026-05-04").await.unwrap();

    assert!(
        !retained.exists(),
        "retention must accept and delete the logger's protected output"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn retention_cleanup_reports_replacement_and_continues_with_valid_files() {
    use std::os::unix::fs::symlink;

    let dir = private_tempdir();
    let target = dir.path().join("outside-audit.jsonl");
    write_protected_file_sync(&target, b"preserve this target").unwrap();
    let candidate = dir.path().join("audit-2026-01-01.jsonl");
    symlink(&target, &candidate).unwrap();
    let valid = dir.path().join("audit-2026-01-02.jsonl");
    write_protected_file_sync(&valid, b"delete this valid candidate").unwrap();

    let mut config = make_config(&dir, true);
    config.retention_days = 1;
    let logger = AuditLogger::new(config, vec![]);

    let error = logger
        .cleanup_for_date("2026-05-04")
        .await
        .expect_err("a replaced audit path must fail closed");
    assert!(error.to_string().contains("was not removed"));
    assert!(candidate.exists(), "the replacement path must remain");
    assert_eq!(fs::read(&target).unwrap(), b"preserve this target");
    assert!(
        !valid.exists(),
        "one rejected candidate must not block later valid cleanup"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn automatic_cleanup_retries_after_a_failed_pass() {
    use std::os::unix::fs::symlink;

    let dir = private_tempdir();
    let target = dir.path().join("outside-audit.jsonl");
    write_protected_file_sync(&target, b"preserve this target").unwrap();
    let candidate = dir.path().join("audit-2000-01-01.jsonl");
    symlink(&target, &candidate).unwrap();

    let mut config = make_config(&dir, true);
    config.retention_days = 1;
    let logger = AuditLogger::new(config, vec![]);
    let event = make_event("Allow", "ls", json!({"cmd": "ls"}));

    logger.log(&event).await.unwrap();
    assert!(candidate.exists(), "the rejected candidate must remain");

    // That log() also started a background compression pass, which sweeps
    // leftover `.audit-<day>.jsonl.<hex>.tmp` files: the very name
    // write_protected_file_sync gives its temporary. Rewriting the day's file
    // while the pass ran let it remove the temporary mid-write (NotFound, in
    // reviewer's gate on 2026-10-18). Production writers of a day's temporary
    // hold that day's lock; this test does not, so it waits for the pass.
    let deadline = Instant::now() + Duration::from_secs(30);
    while mw_core::audit_day_file::CompressionFlight::begin(dir.path()).is_none() {
        assert!(
            Instant::now() < deadline,
            "the compression pass must finish"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    fs::remove_file(&candidate).unwrap();
    write_protected_file_sync(&candidate, b"now safe to delete").unwrap();
    logger.log(&event).await.unwrap();

    assert!(
        !candidate.exists(),
        "a failed cleanup pass must leave the same-day retry guard open"
    );
}

#[tokio::test]
async fn retention_never_deletes_today_file() {
    let dir = private_tempdir();
    let log_dir = dir.path();

    fs::create_dir_all(log_dir).unwrap();
    write_protected_file_sync(
        &log_dir.join("audit-2026-05-04.jsonl"),
        br#"{"action":"today"}"#,
    )
    .unwrap();
    write_protected_file_sync(
        &log_dir.join("audit-2026-01-01.jsonl"),
        br#"{"action":"old"}"#,
    )
    .unwrap();

    let mut config = make_config(&dir, true);
    config.retention_days = 0;
    let logger = AuditLogger::new(config, vec![]);

    logger.cleanup_for_date("2026-05-04").await.unwrap();

    let remaining: Vec<String> = fs::read_dir(log_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into())
        .collect();

    assert!(
        remaining.contains(&"audit-2026-05-04.jsonl".to_string()),
        "today's file must survive"
    );
    assert!(
        !remaining.contains(&"audit-2026-01-01.jsonl".to_string()),
        "old file deleted"
    );
}

#[tokio::test]
async fn cleanup_runs_at_most_once_per_day() {
    let dir = private_tempdir();
    let config = make_config(&dir, true);
    let logger = AuditLogger::new(config.clone(), vec![]);

    let event = make_event("Allow", "ls", json!({"cmd": "ls"}));

    // First log: cleanup should run
    logger.log(&event).await.unwrap();

    // Second log on the same "day": cleanup should be skipped by AtomicI64 guard
    logger.log(&event).await.unwrap();

    // Reset the guard and write again — cleanup should run again
    logger.reset_cleanup_guard();
    logger.log(&event).await.unwrap();

    // All calls should succeed (the test verifies the guard logic doesn't deadlock)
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

#[tokio::test]
async fn hydrate_audit_store_replays_existing_jsonl() {
    let dir = private_tempdir();
    let path = dir
        .path()
        .join(format!("audit-{}.jsonl", retained_audit_date()));
    let event = make_event("Allow", "read_file", json!({"path": "/tmp/a"}));
    write_protected_file_sync(
        &path,
        format!("{}\n", serde_json::to_string(&event).unwrap()).as_bytes(),
    )
    .unwrap();

    let store = InMemoryAuditStore::new(100);
    let loaded = mw_core::audit::hydrate_audit_store(&store, dir.path(), 7, 1000)
        .await
        .unwrap();

    assert_eq!(loaded, 1);
    assert_eq!(store.len(), 1);
}

#[tokio::test]
async fn hydrate_audit_store_skips_outside_retention() {
    let dir = private_tempdir();
    let old_path = dir.path().join("audit-2026-01-01.jsonl");
    let event = make_event("Allow", "read_file", json!({"path": "/tmp/a"}));
    write_protected_file_sync(
        &old_path,
        format!("{}\n", serde_json::to_string(&event).unwrap()).as_bytes(),
    )
    .unwrap();

    let store = InMemoryAuditStore::new(100);
    let loaded = mw_core::audit::hydrate_audit_store(&store, dir.path(), 7, 1000)
        .await
        .unwrap();

    assert_eq!(loaded, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn retained_audit_history_rejects_symlinked_files() {
    use std::os::unix::fs::symlink;

    let dir = private_tempdir();
    let day = retained_audit_date();
    let event = make_event("Allow", "read_file", json!({"path": "/tmp/a"}));
    let outside = dir.path().join("outside-audit.jsonl");
    write_protected_file_sync(
        &outside,
        format!("{}\n", serde_json::to_string(&event).unwrap()).as_bytes(),
    )
    .unwrap();
    let candidate = dir.path().join(format!("audit-{day}.jsonl"));
    symlink(&outside, &candidate).unwrap();

    let store = InMemoryAuditStore::new(100);
    let hydrated = mw_core::audit::hydrate_audit_store(&store, dir.path(), 7, 1000)
        .await
        .unwrap();
    assert_eq!(hydrated, 0, "symlinked audit files must not hydrate");
    assert!(store.events().is_empty());

    let history = mw_core::audit::load_audit_history(dir.path(), 7, None, &[], 100, &[])
        .await
        .unwrap();
    assert!(history.events.is_empty());
    assert_eq!(history.read_failures, 1);
    assert!(
        history.exhausted,
        "the directory scan completed even though the rejected file is counted separately"
    );
    assert!(
        candidate.exists(),
        "the rejected symlink must remain intact"
    );
}

#[tokio::test]
async fn insert_historical_prepends_older_events() {
    let store = InMemoryAuditStore::new(5);
    let mut new = make_event("Allow", "read_file", json!({"path": "/tmp/new"}));
    new.event_id = uuid::Uuid::new_v4();
    store.record_event(new);

    let mut old = make_event("Allow", "read_file", json!({"path": "/tmp/old"}));
    old.event_id = uuid::Uuid::new_v4();
    store.insert_historical(vec![old.clone()]);

    let events = store.events();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].tool_args_redacted, json!({"path": "/tmp/old"}));
    assert_eq!(events[1].tool_args_redacted, json!({"path": "/tmp/new"}));
}

#[tokio::test]
async fn load_audit_events_from_disk_filters_by_date() {
    let dir = private_tempdir();
    let day = retained_audit_date();
    let other_day = day - ChronoDuration::days(1);

    let event_today = make_event("Allow", "read_file", json!({"path": "/tmp/today"}));
    let event_other = make_event("Allow", "read_file", json!({"path": "/tmp/other"}));
    write_protected_file_sync(
        &dir.path().join(format!("audit-{day}.jsonl")),
        format!("{}\n", serde_json::to_string(&event_today).unwrap()).as_bytes(),
    )
    .unwrap();
    write_protected_file_sync(
        &dir.path().join(format!("audit-{other_day}.jsonl")),
        format!("{}\n", serde_json::to_string(&event_other).unwrap()).as_bytes(),
    )
    .unwrap();

    let (loaded, exhausted) =
        mw_core::audit::load_audit_events_from_disk(dir.path(), 7, Some(day), &[], 100)
            .await
            .unwrap();

    assert_eq!(loaded.len(), 1);
    assert!(exhausted);
    assert_eq!(loaded[0].tool_args_redacted, json!({"path": "/tmp/today"}));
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

#[tokio::test]
async fn audit_logger_log_does_not_block_on_slow_http_drain_and_delivers_when_persist_disabled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (got_req_tx, got_req_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = socket.read(&mut buf).await;
        let _ = got_req_tx.send(());
        tokio::time::sleep(Duration::from_millis(800)).await;
        let _ = socket
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await;
    });

    let dir = private_tempdir();
    let mut audit_cfg = make_config(&dir, true);
    audit_cfg.persist_enabled = false;
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.audit = audit_cfg.clone();
    cfg.egress.allow_loopback = true;
    cfg.logging.drains = vec![LogDrainConfig {
        name: "slow-http".into(),
        kind: LogDrainKind::Http,
        path: String::new(),
        endpoint: format!("http://{addr}/drain"),
        headers: Default::default(),
        credential_refs: Default::default(),
        enabled: true,
        timeout_ms: 2000,
        max_payload_bytes: 65536,
        include_terminal_identity: false,
    }];
    let prepared = mw_core::logging_runtime::PreparedLogging::from_config(&cfg);
    let logger = AuditLogger::new(audit_cfg, vec![]);
    let event = make_event("Allow", "bash", json!({"cmd": "echo fast"}));

    let started = Instant::now();
    logger
        .log_with_prepared_logging(&event, &prepared, &cfg.logging.drains)
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "log hot path stalled for {:?} on slow HTTP drain",
        started.elapsed()
    );
    tokio::time::timeout(Duration::from_secs(2), got_req_rx)
        .await
        .unwrap()
        .unwrap();
    logger.flush_drains().await;
    server.abort();
}
