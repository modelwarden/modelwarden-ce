// Derived-index helpers; shared fixture helpers use only existing public core APIs.
#![allow(dead_code, unused_imports)]
#[path = "audit_fixture.rs"]
mod fixture;
pub(crate) use fixture::*;
pub(crate) use mw_core::audit_index::AuditIndexWorker;
pub(crate) fn snapshot(dir: &Path) -> Vec<Vec<String>> {
    let db = open(dir);
    // Every contract column, not just IDs or totals; casts normalize nullable SQLite types.
    let mut stmt=db.prepare("SELECT event_id, CAST(ts_ms AS TEXT), day, file, CAST(byte_offset AS TEXT), CAST(byte_len AS TEXT), session_id, terminal_key, client, route, provider, model, tool_name, action_bucket, final_action_short, decision_source, risk_level FROM events ORDER BY event_id").unwrap();
    stmt.query_map([], |r| {
        (0..17)
            .map(|i| r.get::<_, Option<String>>(i).map(|v| v.unwrap_or_default()))
            .collect::<Result<Vec<_>, _>>()
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}
