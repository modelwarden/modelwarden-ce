// Common fixture helpers are intentionally a subset in each integration target.
#![allow(dead_code, unused_imports)]
// P1 red-first integration contract. No application/network/live fixture access.
pub(crate) use mw_core::{audit::AuditLogger, config::AuditConfig, types::AuditEvent};
pub(crate) use rusqlite::Connection;
pub(crate) use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) fn fixture_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
pub(crate) fn scratch() -> tempfile::TempDir {
    let Some(root) = std::env::var_os("MW_AUDIT_INDEX_TEST_ROOT") else {
        return mw_core::sensitive_file::private_test_tempdir().unwrap();
    };
    let root = PathBuf::from(root);
    assert!(
        root.is_absolute(),
        "test fixture root override must be absolute"
    );
    mw_core::sensitive_file::create_private_directory(&root).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("p1-")
        .tempdir_in(&root)
        .unwrap();
    // Recreate an empty leaf through the production owner-only directory backend.
    fs::remove_dir(dir.path()).unwrap();
    mw_core::sensitive_file::create_private_directory(dir.path()).unwrap();
    dir
}
pub(crate) fn config(dir: &Path, persist: bool) -> AuditConfig {
    AuditConfig {
        enabled: true,
        persist_enabled: persist,
        log_allowed: true,
        log_denied: true,
        log_dir: dir.to_string_lossy().into_owned(),
        ..mw_core::config::ModelWardenConfig::default_valid().audit
    }
}
pub(crate) fn event(n: u128) -> AuditEvent {
    AuditEvent {
        event_id: uuid::Uuid::from_u128(n),
        timestamp: "2026-10-13T10:00:00Z".into(),
        session_id: format!("synthetic-session-{}", n % 3),
        tool_name: "read_file".into(),
        final_action: if n.is_multiple_of(3) {
            "Block"
        } else {
            "Allow"
        }
        .into(),
        risk_level: "low".into(),
        provider: "synthetic-provider".into(),
        model: "synthetic-model".into(),
        route_model: "synthetic-route".into(),
        decision_source: "heuristic".into(),
        tool_args_redacted: serde_json::json!({"token":"must-redact"}),
        ..Default::default()
    }
}
pub(crate) fn open(dir: &Path) -> Connection {
    Connection::open_with_flags(
        dir.join("audit-index.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}
pub(crate) fn count(dir: &Path) -> i64 {
    open(dir)
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap()
}
/// Wait until the production reader answers with exactly `expected` rows. It
/// pins the database and both WAL sidecars under the reader lease and refuses
/// while one is absent, so waiting never creates a sidecar. A plain SQLite
/// connection would: in rebuild's replacement window the renamed database
/// already holds the rows while its sidecars are absent, and SQLite creates
/// them itself, with the folder's inherited DACL on Windows (W3 v47).
pub(crate) fn wait_count(dir: &Path, expected: i64) {
    use mw_core::audit_index::{AuditIndexFilter, AuditIndexRequest, read_audit_page};
    let filter = AuditIndexFilter {
        action_buckets: None,
        terminal_key: None,
        provider: None,
        model: None,
        route: None,
        source_bucket: None,
        event_date: None,
    };
    let skip = std::collections::HashSet::new();
    let wanted = usize::try_from(expected).unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let request = AuditIndexRequest {
            log_dir: dir,
            retention_days: 36_500,
            before: None,
            floor: None,
            limit: wanted,
            filter: &filter,
            redact_keys: &[],
            skip_ids: &skip,
        };
        let mut budget = mw_core::audit::DailyObservationBudget::new(1 << 20, 64 << 20);
        if let Ok(page) = read_audit_page(true, &request, &mut budget, &|_: &AuditEvent| true)
            && page.complete
            && page.rows.len() == wanted
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "index failed bounded eventual visibility: expected {expected}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}
pub(crate) fn cursors(dir: &Path) -> Vec<(String, i64, String)> {
    let db = open(dir);
    let mut stmt = db
        .prepare("SELECT file, byte_offset, source_identity FROM cursor ORDER BY file")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
