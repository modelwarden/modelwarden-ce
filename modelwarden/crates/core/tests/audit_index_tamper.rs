// API contract draft. Uses synthetic signing material only.
#[path = "support/audit_index.rs"]
mod support;
use support::*;

fn report(dir: &Path) -> (bool, Option<u64>, u64, u64, u64, u64) {
    let bytes = fs::read(dir.join("audit_chain_evidence.jsonl")).unwrap();
    let key = AuditLogger::baseline_verification_key(
        &config(dir, true),
        &mw_core::config::ModelWardenConfig::default_valid().audit_chain,
    )
    .unwrap();
    let r = mw_core::audit_chain::ChainVerifier::verify_snapshot(&bytes, &key).0;
    (
        r.valid,
        r.first_invalid_seq,
        r.records_checked,
        r.checkpoints_verified,
        r.trailing_corrupt_lines,
        r.legacy_records,
    )
}
fn evaluated_verdicts() -> serde_json::Value {
    let engine = mw_core::heuristic::HeuristicEngine::new();
    let call = |id: &str, command: &str| mw_core::types::ToolCall {
        provider: "synthetic-provider".into(),
        call_id: id.into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command":command}),
        index: Some(0),
    };
    // Analyze fixed strings only. No process or shell executes either command.
    let allowed = engine.evaluate(&call("synthetic-allow", "echo synthetic-audit-index"));
    let blocked = engine.evaluate(&call("synthetic-block", "rm -rf /"));
    assert!(matches!(allowed, mw_core::types::HeuristicVerdict::Allow));
    assert!(matches!(
        blocked,
        mw_core::types::HeuristicVerdict::Block(_)
    ));
    serde_json::to_value((allowed, blocked)).unwrap()
}
#[test]
fn database_edit_or_delete_preserves_daily_evidence_and_chain_report() {
    let dir = scratch();
    let logger = AuditLogger::try_new_with_baseline_chain(
        config(dir.path(), true),
        mw_core::config::ModelWardenConfig::default_valid().audit_chain,
        Vec::new(),
    )
    .unwrap();
    let input = event(3);
    fixture_runtime().block_on(logger.log(&input)).unwrap();
    wait_count(dir.path(), 1);
    drop(logger);
    let worker = AuditIndexWorker::start(dir.path(), 90, true)
        .unwrap()
        .unwrap();
    worker.shutdown().unwrap();
    drop(worker);
    let integrity = report(dir.path());
    let verdicts = evaluated_verdicts();
    let day = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("audit-")
                && p.extension().is_some_and(|e| e == "jsonl")
        })
        .unwrap();
    let evidence = fs::read(&day).unwrap();
    let db = Connection::open(dir.path().join("audit-index.sqlite3")).unwrap();
    db.execute(
        "UPDATE events SET final_action_short='Allow', action_bucket='allow'",
        [],
    )
    .unwrap();
    drop(db);
    assert_eq!(evaluated_verdicts(), verdicts);
    assert_eq!(report(dir.path()), integrity);
    assert_eq!(fs::read(&day).unwrap(), evidence);
    assert_eq!(input.final_action, "Block");
    fs::remove_file(dir.path().join("audit-index.sqlite3")).unwrap();
    assert_eq!(evaluated_verdicts(), verdicts);
    assert_eq!(report(dir.path()), integrity);
    assert_eq!(fs::read(&day).unwrap(), evidence);
}
#[test]
fn editing_actual_chain_jsonl_is_detected() {
    let dir = scratch();
    let logger = AuditLogger::try_new_with_baseline_chain(
        config(dir.path(), true),
        mw_core::config::ModelWardenConfig::default_valid().audit_chain,
        Vec::new(),
    )
    .unwrap();
    fixture_runtime().block_on(logger.log(&event(1))).unwrap();
    drop(logger);
    let path = dir.path().join("audit_chain_evidence.jsonl");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["event_hash"] = serde_json::Value::String("0".repeat(64));
    mw_core::sensitive_file::write_protected_file_sync(&path, format!("{value}\n").as_bytes())
        .unwrap();
    let key = AuditLogger::baseline_verification_key(
        &config(dir.path(), true),
        &mw_core::config::ModelWardenConfig::default_valid().audit_chain,
    )
    .unwrap();
    assert!(!mw_core::audit_chain::ChainVerifier::verify(&path, &key).valid);
}
