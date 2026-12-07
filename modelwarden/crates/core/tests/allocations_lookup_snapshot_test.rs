use std::path::Path;

use chrono::{DateTime, TimeDelta, Utc};
use mw_core::{
    allocations::{
        AllocationDecision, AllocationDraft, AllocationError, AllocationKind,
        AllocationLookupSnapshot, AllocationMatch, AllocationMutation, AllocationProvenance,
        AllocationQuery, AllocationStore, AllocationVerdict,
    },
    config::AllocationsConfig,
};

const WORKSPACE: &str = "/srv/modelwarden/workspace";

fn now() -> DateTime<Utc> {
    "2026-09-13T12:00:00Z".parse().unwrap()
}

fn enabled_config() -> AllocationsConfig {
    AllocationsConfig {
        enabled: true,
        ..AllocationsConfig::default()
    }
}

fn draft(pattern: &str, verdict: AllocationVerdict, risk_tier: u8) -> AllocationDraft {
    AllocationDraft {
        tool_name: "bash".into(),
        kind: AllocationKind::Exact,
        pattern: pattern.into(),
        verdict,
        confidence: 99,
        risk_tier,
        pinned: false,
        route_scope: None,
    }
}

fn add(store: &AllocationStore, draft: AllocationDraft) -> String {
    store
        .apply(
            store.snapshot().version,
            AllocationMutation::AddManual(draft),
            now(),
        )
        .unwrap()
        .ids[0]
        .clone()
}

fn store_lookup(
    store: &AllocationStore,
    command: &str,
    at: DateTime<Utc>,
) -> Result<Option<AllocationMatch>, AllocationError> {
    store.lookup(AllocationQuery {
        command,
        tool_name: "bash",
        route_scope: None,
        context_scope: None,
        workspace_root: Path::new(WORKSPACE),
        now: at,
        allow_live_judge: false,
    })
}

fn snapshot_lookup(
    snapshot: &AllocationLookupSnapshot,
    command: &str,
    at: DateTime<Utc>,
) -> Result<Option<AllocationMatch>, AllocationError> {
    snapshot.lookup(AllocationQuery {
        command,
        tool_name: "bash",
        route_scope: None,
        context_scope: None,
        workspace_root: Path::new(WORKSPACE),
        now: at,
        allow_live_judge: false,
    })
}

#[test]
fn captured_lookup_view_is_unchanged_by_later_mutation_and_disable() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    let original_id = add(&store, draft("git status", AllocationVerdict::Ask, 2));
    let captured = store.lookup_snapshot();
    assert_eq!(captured.version(), 1);
    assert!(captured.enabled());

    let replacement_id = add(&store, draft("cargo check", AllocationVerdict::Deny, 3));
    let changed = store.lookup_snapshot();
    assert_eq!(changed.version(), 2);
    assert!(changed.enabled());
    assert_eq!(
        snapshot_lookup(&changed, "cargo check", now())
            .unwrap()
            .unwrap()
            .id,
        replacement_id
    );
    assert_eq!(
        snapshot_lookup(&captured, "cargo check", now()).unwrap(),
        None
    );

    let mut disabled = enabled_config();
    disabled.enabled = false;
    assert_eq!(store.configure(2, disabled, now()).unwrap(), 3);
    let disabled_view = store.lookup_snapshot();
    assert_eq!(disabled_view.version(), 3);
    assert!(!disabled_view.enabled());
    assert_eq!(
        snapshot_lookup(&disabled_view, "git status", now()),
        Err(AllocationError::Disabled)
    );
    assert_eq!(
        store_lookup(&store, "git status", now()),
        Err(AllocationError::Disabled)
    );

    let original = snapshot_lookup(&captured, "git status", now())
        .unwrap()
        .unwrap();
    assert_eq!(original.id, original_id);
    assert_eq!(original.verdict, AllocationVerdict::Ask);
    assert_eq!(
        format!("{captured:?}"),
        "AllocationLookupSnapshot { version: 1, enabled: true, entries: 1 }"
    );
    assert_eq!(
        format!("{changed:?}"),
        "AllocationLookupSnapshot { version: 2, enabled: true, entries: 2 }"
    );
    assert_eq!(
        format!("{disabled_view:?}"),
        "AllocationLookupSnapshot { version: 3, enabled: false, entries: 2 }"
    );
}

#[test]
fn store_and_snapshot_lookup_preserve_metadata_floor_and_expiry() {
    let store = AllocationStore::new(enabled_config()).unwrap();
    let expected_id = add(&store, draft("git status", AllocationVerdict::Ask, 2));
    add(&store, draft("echo safe", AllocationVerdict::Allow, 0));
    add(&store, draft("printf ok", AllocationVerdict::Allow, 1));
    let snapshot = store.lookup_snapshot();

    let direct = store_lookup(&store, "git status", now()).unwrap().unwrap();
    let captured = snapshot_lookup(&snapshot, "git status", now())
        .unwrap()
        .unwrap();
    assert_eq!(captured, direct);
    assert_eq!(captured.id, expected_id);
    assert_eq!(captured.verdict, AllocationVerdict::Ask);
    assert_eq!(captured.provenance, AllocationProvenance::User);
    assert_eq!(captured.risk_tier, 2);

    let floor_query = "PAYLOAD=$(python3 -c 'print(1)') echo safe";
    assert_eq!(store_lookup(&store, floor_query, now()).unwrap(), None);
    assert_eq!(
        snapshot_lookup(&snapshot, floor_query, now()).unwrap(),
        None
    );

    let expired_at = now() + TimeDelta::days(31);
    assert_eq!(store_lookup(&store, "printf ok", expired_at).unwrap(), None);
    assert_eq!(
        snapshot_lookup(&snapshot, "printf ok", expired_at).unwrap(),
        None
    );
}

#[test]
fn snapshot_and_decision_debug_output_hide_patterns_and_flag_reasons() {
    const PATTERN_CANARY: &str = "echo private-pattern-canary";
    const FLAG_CANARY: &str = "private-displaced-flag-canary";

    let store = AllocationStore::new(enabled_config()).unwrap();
    add(&store, draft(PATTERN_CANARY, AllocationVerdict::Deny, 3));
    let snapshot = store.lookup_snapshot();
    let snapshot_debug = format!("{snapshot:?}");
    assert!(!snapshot_debug.contains(PATTERN_CANARY));
    assert!(snapshot_debug.contains("entries: 1"));

    let decision = AllocationDecision {
        observation_status: None,
        matched: snapshot_lookup(&snapshot, PATTERN_CANARY, now())
            .unwrap()
            .unwrap(),
        displaced_flag_reason: Some(FLAG_CANARY.into()),
    };
    let decision_debug = format!("{decision:?}");
    assert!(!decision_debug.contains(PATTERN_CANARY));
    assert!(!decision_debug.contains(FLAG_CANARY));
    assert!(decision_debug.contains("[redacted]"));
}
