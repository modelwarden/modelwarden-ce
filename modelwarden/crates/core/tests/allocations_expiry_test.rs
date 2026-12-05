use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use mw_core::{
    allocations::{
        ALLOCATION_SCHEMA_VERSION, AllocationCounts, AllocationDocument, AllocationDualGate,
        AllocationEntry, AllocationError, AllocationKind, AllocationMutation,
        AllocationObservationResult, AllocationProvenance, AllocationQuery, AllocationSource,
        AllocationStatus, AllocationStore, AllocationVerdict,
    },
    config::AllocationsConfig,
};

fn at(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn config(enabled: bool) -> AllocationsConfig {
    AllocationsConfig {
        enabled,
        ttl_days: 30,
        ..AllocationsConfig::default()
    }
}

fn session_ids() -> Vec<String> {
    (0..5).map(|value| format!("{value:064x}")).collect()
}

fn live_entry(
    pattern: &str,
    verdict: AllocationVerdict,
    last_seen_at: DateTime<Utc>,
    pinned: bool,
) -> AllocationEntry {
    let sessions = session_ids();
    AllocationEntry {
        id: String::new(),
        tool_name: "bash".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict,
        status: AllocationStatus::Approved,
        confidence: 99,
        risk_tier: 1,
        source: AllocationSource::Judge,
        provenance: AllocationProvenance::LiveJudge,
        pinned,
        expires_at: None,
        dual_gate: Some(AllocationDualGate {
            distinct_sessions: sessions.len(),
            session_ids: sessions,
            first_seen: last_seen_at,
        }),
        counts: AllocationCounts::default(),
        first_seen_at: last_seen_at,
        last_seen_at,
        lineage: Vec::new(),
        route_scope: None,
        hard_safety_floor: false,
        flag_hits: 0,
    }
}

fn load(store: &AllocationStore, entries: Vec<AllocationEntry>, now: DateTime<Utc>) {
    let document = AllocationDocument {
        schema_version: ALLOCATION_SCHEMA_VERSION,
        entries,
        ..AllocationDocument::default()
    };
    let report = store
        .load(0, &serde_json::to_vec(&document).unwrap(), now)
        .unwrap();
    assert_eq!(report.loaded, document.entries.len());
    assert_eq!(report.quarantined, 0);
}

fn observation(
    snapshot: &mw_core::allocations::AllocationLookupSnapshot,
    command: &str,
    now: DateTime<Utc>,
) -> mw_core::allocations::AllocationObservation {
    snapshot
        .lookup_for_observation(AllocationQuery {
            command,
            tool_name: "bash",
            route_scope: None,
            workspace_root: Path::new("/workspace"),
            now,
        })
        .unwrap()
        .unwrap()
}

fn matches(
    snapshot: &mw_core::allocations::AllocationLookupSnapshot,
    command: &str,
    now: DateTime<Utc>,
) -> bool {
    snapshot
        .lookup(AllocationQuery {
            command,
            tool_name: "bash",
            route_scope: None,
            workspace_root: Path::new("/workspace"),
            now,
        })
        .unwrap()
        .is_some()
}

#[test]
fn sweep_clears_only_expired_unpinned_streaks_and_retires_old_tickets() {
    let started = at("2026-01-01T00:00:00Z");
    let loaded_at = started + TimeDelta::days(20);
    let swept_at = started + TimeDelta::days(31);
    let store = AllocationStore::new(config(true)).unwrap();
    load(
        &store,
        vec![
            live_entry("echo expired", AllocationVerdict::Ask, started, false),
            live_entry("echo current", AllocationVerdict::Ask, loaded_at, false),
            live_entry("echo pinned", AllocationVerdict::Allow, started, true),
        ],
        loaded_at,
    );

    let old_view = store.lookup_snapshot();
    let old_ticket = observation(&old_view, "echo expired", loaded_at);
    let before = store.snapshot();
    let semantic_before = old_view.semantic_version();

    let sweep = store
        .apply(before.version, AllocationMutation::Expire, swept_at)
        .unwrap();
    assert!(sweep.changed);
    let after = store.snapshot();
    assert_eq!(after.version, before.version + 1);
    assert_eq!(sweep.version, after.version);
    assert_eq!(
        store.lookup_snapshot().semantic_version(),
        semantic_before + 1
    );
    assert_eq!(after.document.entries.len(), 3);

    let expired = after
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo expired")
        .unwrap();
    let current = after
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo current")
        .unwrap();
    let pinned = after
        .document
        .entries
        .iter()
        .find(|entry| entry.pattern == "echo pinned")
        .unwrap();
    assert!(expired.dual_gate.is_none());
    assert!(current.dual_gate.is_some());
    assert!(pinned.dual_gate.is_some());
    assert!(pinned.expires_at.is_none());
    let swept_view = store.lookup_snapshot();
    assert!(!matches(&swept_view, "echo expired", swept_at));
    assert!(matches(&swept_view, "echo current", swept_at));
    assert!(matches(&swept_view, "echo pinned", swept_at));

    assert_eq!(
        store.observe_effective(old_ticket, None).unwrap(),
        AllocationObservationResult::Retired {
            version: after.version
        }
    );
    let repeat = store
        .apply(after.version, AllocationMutation::Expire, swept_at)
        .unwrap();
    assert!(!repeat.changed);
    assert_eq!(repeat.version, after.version);
    assert_eq!(store.snapshot().version, after.version);
}

#[test]
fn disabled_expiry_is_refused_without_changing_the_revision() {
    let store = AllocationStore::new(config(false)).unwrap();
    let before = store.snapshot();
    assert_eq!(
        store.apply(
            before.version,
            AllocationMutation::Expire,
            at("2099-01-01T00:00:00Z"),
        ),
        Err(AllocationError::Disabled)
    );
    assert_eq!(store.snapshot(), before);
}
