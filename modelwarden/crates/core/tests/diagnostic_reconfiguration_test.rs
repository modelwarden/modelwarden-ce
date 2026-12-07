use mw_core::observability::trace::current_unix_ms;
use mw_core::observability::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore, Trace, TraceStore,
};
use mw_core::sensitive_file::create_private_directory;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::remove_dir(directory.path()).unwrap();
    create_private_directory(directory.path()).unwrap();
    directory
}

fn error() -> ErrorReport {
    ErrorReport::new(
        ErrorCategory::InternalError,
        ErrorSeverity::Error,
        "tenant=private-canary id=private-id timestamp=private-time".into(),
        String::new(),
    )
    .with_metadata(serde_json::json!({"id":"private-id","tenant":"private-canary"}))
}
fn trace() -> Trace {
    Trace {
        reasoning_effort: None,
        context_fit: None,
        trace_id: Uuid::new_v4(),
        spans: vec![],
        started_at: current_unix_ms(),
        completed_at: Some(current_unix_ms()),
        tool_call_count: 1,
        wire_format: "openai".into(),
        upstream_provider_name: "tenant=private-canary".into(),
        upstream_model: "model".into(),
        route_model: "route".into(),
    }
}

#[test]
fn structural_keys_survive_restart_and_history_gate_keeps_current_memory() {
    let dir = private_tempdir();
    let keys = vec!["id".into(), "timestamp".into(), "tenant".into()];
    let mut errors = ErrorStore::persistent(dir.path(), 7, keys.clone());
    let report = error();
    let report_id = report.id;
    errors.push(report);
    errors
        .reconfigure_persistence(None, 7, keys.clone())
        .unwrap();
    let mut traces = TraceStore::persistent_with_redact_keys(dir.path(), 7, keys.clone());
    let mut item = trace();
    item.spans = (0..65)
        .map(|_| {
            mw_core::observability::trace::make_span(
                item.trace_id,
                None,
                mw_core::observability::trace::TraceStage::AuditRecord,
                item.started_at,
                1,
                mw_core::observability::trace::SpanStatus::Success,
            )
        })
        .collect();
    let trace_id = item.trace_id;
    traces.push(item);
    traces
        .reconfigure_persistence(None, 7, keys.clone())
        .unwrap();
    let errors = ErrorStore::persistent(dir.path(), 7, keys.clone());
    assert!(errors.projected(&keys, true).get(report_id).is_some());
    let mut traces = TraceStore::persistent_with_redact_keys(dir.path(), 7, keys.clone());
    assert!(traces.get(trace_id).is_some());
    assert!(traces.is_spans_truncated(trace_id));
    assert_eq!(traces.get(trace_id).unwrap().spans.len(), 64);
    for file in ["errors.jsonl", "traces.jsonl"] {
        let text = std::fs::read_to_string(dir.path().join("diagnostics").join(file)).unwrap();
        assert!(!text.contains("private-canary"));
        assert!(!text.contains("private-id"));
    }
    let allowed = Arc::new(AtomicBool::new(true));
    let policy = allowed.clone();
    traces.set_history_allowed(Arc::new(move || policy.load(Ordering::Relaxed)));
    let current = trace();
    let current_id = current.trace_id;
    traces.push(current);
    allowed.store(false, Ordering::Relaxed);
    assert_eq!(traces.len(), 1);
    assert!(traces.get(trace_id).is_none());
    assert!(traces.get(current_id).is_some());
    assert_eq!(traces.list(0, 10).len(), 1);
    allowed.store(true, Ordering::Relaxed);
    assert_eq!(traces.len(), 2);
}

#[test]
fn reconfigure_enable_switch_disable_and_failure_preserve_memory_without_backfill() {
    let a = private_tempdir();
    let b = private_tempdir();
    let mut errors = ErrorStore::new();
    let mut traces = TraceStore::new();
    let memory_error = error();
    let error_id = memory_error.id;
    let memory_trace = trace();
    let trace_id = memory_trace.trace_id;
    errors.push(memory_error);
    traces.push(memory_trace);
    errors
        .reconfigure_persistence(Some(a.path()), 7, vec![])
        .unwrap();
    traces
        .reconfigure_persistence(Some(a.path()), 7, vec![])
        .unwrap();
    assert!(errors.is_persistent());
    assert!(traces.is_persistent());
    assert!(
        !std::fs::read_to_string(a.path().join("diagnostics/errors.jsonl"))
            .unwrap()
            .contains(&error_id.to_string())
    );
    assert!(
        !std::fs::read_to_string(a.path().join("diagnostics/traces.jsonl"))
            .unwrap()
            .contains(&trace_id.to_string())
    );
    errors.push(error());
    traces.push(trace());
    errors
        .reconfigure_persistence(Some(b.path()), 7, vec![])
        .unwrap();
    traces
        .reconfigure_persistence(Some(b.path()), 7, vec![])
        .unwrap();
    let a_errors = std::fs::read(a.path().join("diagnostics/errors.jsonl")).unwrap();
    let a_traces = std::fs::read(a.path().join("diagnostics/traces.jsonl")).unwrap();
    let next = error();
    let next_id = next.id;
    errors.push(next);
    let next = trace();
    let next_trace_id = next.trace_id;
    traces.push(next);
    errors.reconfigure_persistence(None, 7, vec![]).unwrap();
    traces.reconfigure_persistence(None, 7, vec![]).unwrap();
    assert!(!errors.is_persistent());
    assert!(!traces.is_persistent());
    assert_eq!(
        a_errors,
        std::fs::read(a.path().join("diagnostics/errors.jsonl")).unwrap()
    );
    assert_eq!(
        a_traces,
        std::fs::read(a.path().join("diagnostics/traces.jsonl")).unwrap()
    );
    assert!(errors.get(error_id).is_some());
    assert!(traces.get(trace_id).is_some());
    assert!(
        std::fs::read_to_string(b.path().join("diagnostics/errors.jsonl"))
            .unwrap()
            .contains(&next_id.to_string())
    );
    assert!(
        std::fs::read_to_string(b.path().join("diagnostics/traces.jsonl"))
            .unwrap()
            .contains(&next_trace_id.to_string())
    );
    let invalid = b.path().join("ordinary-file");
    std::fs::write(&invalid, "fixture").unwrap();
    assert!(
        errors
            .reconfigure_persistence(Some(&invalid), 7, vec![])
            .is_err()
    );
    assert!(
        traces
            .reconfigure_persistence(Some(&invalid), 7, vec![])
            .is_err()
    );
    assert!(
        errors.persistence_status()["initialization_failed"]
            .as_bool()
            .unwrap()
    );
    assert!(traces.persistence_failed());
    assert!(errors.get(error_id).is_some());
    assert!(traces.get(trace_id).is_some());
    errors
        .reconfigure_persistence(Some(b.path()), 7, vec![])
        .unwrap();
    traces
        .reconfigure_persistence(Some(b.path()), 7, vec![])
        .unwrap();
    assert_eq!(errors.len(), 3);
    assert_eq!(traces.len(), 3);
}

#[test]
fn live_retention_expires_memory_and_idle_disk_without_new_capture() {
    let dir = private_tempdir();
    let mut errors = ErrorStore::persistent(dir.path(), 7, vec![]);
    let mut traces = TraceStore::persistent(dir.path(), 7);
    let mut old = error();
    old.timestamp_ms -= 2 * 86_400_000;
    let old_id = old.id;
    errors.push(old);
    let mut old = trace();
    old.started_at -= 2 * 86_400_000;
    old.completed_at = Some(old.started_at);
    let old_trace_id = old.trace_id;
    traces.push(old);
    errors.flush_persistence().unwrap();
    traces.flush_persistence().unwrap();
    errors.set_retention_days(1);
    traces.set_retention_days(1);
    assert_eq!(errors.projected(&[], true).len(), 0);
    assert_eq!(traces.len(), 0);
    assert!(traces.get(old_trace_id).is_none());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let e = std::fs::read_to_string(dir.path().join("diagnostics/errors.jsonl")).unwrap();
        let t = std::fs::read_to_string(dir.path().join("diagnostics/traces.jsonl")).unwrap();
        if !e.contains(&old_id.to_string()) && !t.contains(&old_trace_id.to_string()) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "idle snapshots should expire"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn journal_expires_records_while_idle_without_policy_change() {
    use mw_core::observability::diagnostic_journal::DiagnosticJournal;
    let dir = private_tempdir();
    let path = dir.path().join("idle.jsonl");
    let (journal, _) = DiagnosticJournal::open(path.clone(), 10, 1).unwrap();
    // The record expires 2 s from now: longer than a record plus an fsync'd flush
    // on a slow disk (200 ms expired before the flush on native Windows W3 v60),
    // and the idle expiry below is still what removes it.
    let lifetime = std::time::Duration::from_secs(2);
    journal.record(
        current_unix_ms() - 86_400_000 + lifetime.as_millis() as i64,
        &serde_json::json!({"fixture":"expires"}),
    );
    let expires_at = std::time::Instant::now() + lifetime;
    journal.flush().unwrap();
    assert!(!std::fs::read(&path).unwrap().is_empty());
    // Expiry, then the idle prune period (1 s) and slack for one slow write.
    let deadline = expires_at + std::time::Duration::from_secs(5);
    while !std::fs::read(&path).unwrap().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "idle retention must expire without new records"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    journal.close().unwrap();
}
