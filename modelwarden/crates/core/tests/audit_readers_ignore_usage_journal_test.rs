//! Every core audit reader that lists the audit directory must ignore the usage journal's
//! `usage-YYYY-MM-DD.jsonl` files, which share `audit.log_dir` with `audit-YYYY-MM-DD.jsonl`.
//! Each pin writes a valid audit day the reader does read and a `usage-journal-canary` day beside it.
use chrono::{Duration, Local, NaiveDate};
use mw_core::audit::{
    AuditLogger, InMemoryAuditStore, hydrate_audit_store, load_audit_events_since_with_redact_keys,
};
use mw_core::audit_day_file::{compress_days, compressed_name};
use mw_core::config::AuditConfig;
use mw_core::observability::ObservabilityStore;
use mw_core::observability::audit_jsonl_ingest::{capture_replay_snapshot, ingest_audit_jsonl};
use mw_core::sensitive_file::{private_test_tempdir, write_protected_file_sync};
use mw_core::types::AuditEvent;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::RwLock;

const CANARY: &str = "usage-journal-canary";

fn event(tool_name: &str) -> AuditEvent {
    AuditEvent {
        timestamp: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        session_id: "synthetic-session".into(),
        event_id: uuid::Uuid::new_v4(),
        provider: "synthetic-provider".into(),
        model: "synthetic-model".into(),
        tool_name: tool_name.into(),
        tool_args_redacted: serde_json::json!({}),
        heuristic_result: "allow".into(),
        final_action: "allow".into(),
        risk_level: "low".into(),
        latency_ms: 0,
        ..AuditEvent::default()
    }
}

fn canary_event() -> AuditEvent {
    event(CANARY)
}

fn day_name(prefix: &str, day: NaiveDate) -> String {
    format!("{prefix}-{}.jsonl", day.format("%Y-%m-%d"))
}

fn write_day(dir: &Path, name: &str, events: &[AuditEvent]) {
    let text: String = events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap() + "\n")
        .collect();
    write_protected_file_sync(&dir.join(name), text.as_bytes()).unwrap();
}

fn audit_config(dir: &Path, retention_days: u32) -> AuditConfig {
    AuditConfig {
        enabled: true,
        retention_days,
        compress_after_days: 7,
        log_dir: dir.to_string_lossy().into_owned(),
        log_allowed: true,
        log_denied: true,
        persist_enabled: true,
        fail_closed: false,
    }
}

fn no_canary(events: &[AuditEvent]) {
    assert!(
        events.iter().all(|event| event.tool_name != CANARY),
        "a usage journal file was read as audit history"
    );
}

#[tokio::test]
async fn hydrate_audit_store_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    write_day(
        dir.path(),
        &day_name("audit", today),
        &[event("synthetic-audit-tool")],
    );
    write_day(dir.path(), &day_name("usage", today), &[canary_event()]);

    let store = InMemoryAuditStore::new(100);
    let loaded = hydrate_audit_store(&store, dir.path(), 3_650, 100)
        .await
        .unwrap();

    assert_eq!(loaded, 1, "only the audit day is replayed");
    let events = store.events();
    assert_eq!(events.len(), 1);
    no_canary(&events);
    assert_eq!(events[0].tool_name, "synthetic-audit-tool");
}

#[tokio::test]
async fn audit_history_scan_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    write_day(
        dir.path(),
        &day_name("audit", today),
        &[event("synthetic-audit-tool")],
    );
    write_day(dir.path(), &day_name("usage", today), &[canary_event()]);

    let events = load_audit_events_since_with_redact_keys(dir.path(), 3_650, None, 100, &[])
        .await
        .unwrap();

    assert_eq!(events.len(), 1, "only the audit day is scanned");
    no_canary(&events);
    assert_eq!(events[0].tool_name, "synthetic-audit-tool");
}

#[tokio::test]
async fn audit_retention_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    write_day(
        dir.path(),
        "audit-2020-01-01.jsonl",
        &[event("synthetic-audit-tool")],
    );
    write_day(dir.path(), "usage-2020-01-01.jsonl", &[canary_event()]);

    let logger = AuditLogger::new(audit_config(dir.path(), 1), vec![]);
    logger.cleanup_for_date("2026-05-04").await.unwrap();

    assert!(
        !dir.path().join("audit-2020-01-01.jsonl").exists(),
        "the old audit day is pruned"
    );
    assert!(
        dir.path().join("usage-2020-01-01.jsonl").exists(),
        "the usage journal is left to its own retention"
    );
}

#[tokio::test]
async fn audit_compression_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    let old = today - Duration::days(10);
    let audit = day_name("audit", old);
    let usage = day_name("usage", old);
    write_day(dir.path(), &audit, &[event("synthetic-audit-tool")]);
    write_day(dir.path(), &usage, &[canary_event()]);

    let pass = compress_days(dir.path(), today, 7);

    assert_eq!(pass.compressed.len(), 1);
    assert_eq!(pass.compressed[0], audit);
    assert!(!dir.path().join(&audit).exists());
    assert!(dir.path().join(compressed_name(&audit)).exists());
    let usage_path = dir.path().join(&usage);
    assert!(usage_path.exists(), "the usage journal is not compressed");
    let text = std::fs::read_to_string(&usage_path).unwrap();
    assert!(text.contains(CANARY));
}

#[tokio::test]
async fn audit_replay_snapshot_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    let audit = day_name("audit", today);
    let usage = day_name("usage", today);
    write_day(dir.path(), &audit, &[event("synthetic-audit-tool")]);
    write_day(dir.path(), &usage, &[canary_event()]);

    let snapshot = capture_replay_snapshot(dir.path());

    assert_eq!(snapshot.files(), 1, "only the audit day is snapshotted");
    assert!(snapshot.get(&audit).is_some());
    assert!(snapshot.get(&usage).is_none());
}

#[tokio::test]
async fn audit_replay_ingest_ignores_usage_journal_files() {
    let dir = private_test_tempdir().unwrap();
    let today = Local::now().date_naive();
    write_day(
        dir.path(),
        &day_name("audit", today),
        &[event("synthetic-audit-tool")],
    );
    write_day(dir.path(), &day_name("usage", today), &[canary_event()]);

    let store = Arc::new(RwLock::new(ObservabilityStore::new()));
    let snapshot = capture_replay_snapshot(dir.path());
    ingest_audit_jsonl(&store, snapshot, StdDuration::from_secs(86_400)).await;

    let overview = store.read().await.get_overview(1_440);
    assert_eq!(overview.total_calls, 1, "only the audit day is replayed");
}
