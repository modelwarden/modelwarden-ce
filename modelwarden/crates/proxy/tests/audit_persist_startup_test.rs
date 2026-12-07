use std::path::PathBuf;
use std::sync::Arc;

use mw_core::config::ModelWardenConfig;
use serde_json::json;
use tokio::sync::RwLock;

fn unique_log_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "modelwarden-startup-{name}-{}-{nanos}",
        std::process::id()
    ))
}

/// Removes a test directory under the system temp dir when the test ends,
/// also when it panics, so test runs leave nothing behind in /tmp.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn startup_hydrates_persisted_audit_events() {
    let log_dir = unique_log_dir("hydrate");
    mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
    let _cleanup = RemoveOnDrop(log_dir.clone());
    let recorded_at = chrono::Utc::now();

    let event = mw_core::types::AuditEvent {
        allocation_id: None,
        allocation_displaced_flag_reason: None,
        allocation_observation_status: None,
        timestamp: recorded_at.to_rfc3339(),
        session_id: "sess-1".into(),
        trace_id: None,
        event_id: uuid::Uuid::new_v4(),
        provider: "openai".into(),
        model: "gpt-4".into(),
        tool_name: "bash".into(),
        tool_args_redacted: json!({"command": "echo hi"}),
        heuristic_result: "allow".into(),
        judge_result: None,
        judge_reasoning: None,
        judge_concerns: None,
        judge_suggestions: None,
        chain_result: None,
        final_action: "Allow".into(),
        risk_level: "low".into(),
        latency_ms: 10,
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
    };
    let path = log_dir.join(format!("audit-{}.jsonl", recorded_at.format("%Y-%m-%d")));
    let persisted = format!("{}\n", serde_json::to_string(&event).unwrap());
    mw_core::sensitive_file::write_protected_file_async(&path, persisted.as_bytes())
        .await
        .unwrap();

    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_dir = log_dir.to_string_lossy().into();
    config.audit.persist_enabled = true;
    config.audit.enabled = true;

    let config = Arc::new(RwLock::new(config));
    let result = mw_proxy::server::build_router_with_config_path_and_kill_switch(
        config.clone(),
        PathBuf::from("/tmp/modelwarden-startup-config.json"),
    );

    let cfg = config.read().await;
    mw_core::audit::hydrate_audit_store(
        &result.audit_store,
        std::path::Path::new(&cfg.audit.log_dir),
        cfg.audit.retention_days,
        result.audit_store.capacity(),
    )
    .await
    .unwrap();

    assert_eq!(result.audit_store.event_count(), 1);
}
