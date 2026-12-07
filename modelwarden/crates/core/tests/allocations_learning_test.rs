use chrono::{DateTime, TimeDelta, Utc};
use mw_core::{
    allocations::{
        ALLOCATION_SCHEMA_VERSION, AllocationDraft, AllocationKind, AllocationLearningInput,
        AllocationLearningOutcome, AllocationMutation, AllocationProvenance, AllocationQuery,
        AllocationStore, AllocationVerdict,
    },
    config::AllocationsConfig,
};
use serde_json::json;
use std::path::Path;

fn at(day: u32) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&format!("2026-09-{day:02}T12:00:00Z"))
        .unwrap()
        .with_timezone(&Utc)
}

fn config() -> AllocationsConfig {
    AllocationsConfig {
        enabled: true,
        ..AllocationsConfig::default()
    }
}

fn input<'a>(
    command: &'a str,
    verdict: AllocationVerdict,
    confidence: u8,
    session: Option<&'a str>,
) -> AllocationLearningInput<'a> {
    AllocationLearningInput {
        command,
        tool_name: "shell",
        route_scope: Some("canonical-route"),
        context_scope: None,
        verdict,
        confidence,
        risk_tier: 1,
        header_session_id: session,
        rejudge: None,
    }
}

fn query<'a>(command: &'a str, now: DateTime<Utc>) -> AllocationQuery<'a> {
    AllocationQuery {
        command,
        tool_name: "shell",
        route_scope: Some("canonical-route"),
        context_scope: None,
        workspace_root: Path::new("/workspace"),
        now,
        allow_live_judge: true,
    }
}

#[test]
fn distinct_explicit_sessions_promote_only_at_five_and_survive_reload() {
    let store = AllocationStore::new(config()).unwrap();
    let view = store.lookup_snapshot();
    for index in 1..=4 {
        let result = store
            .learn_from_judge(
                &view,
                input(
                    "git status",
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("private-session-{index}")),
                ),
                at(13),
            )
            .unwrap();
        assert_eq!(result.outcome, AllocationLearningOutcome::CandidateUpdated);
    }
    let before = store.snapshot();
    assert!(before.document.entries.is_empty());
    assert_eq!(before.document.learning_candidates.len(), 1);
    assert_eq!(
        before.document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        4
    );
    let bytes = serde_json::to_vec(&before.document).unwrap();
    let serialized = String::from_utf8(bytes.clone()).unwrap();
    assert!(!serialized.contains("private-session"));
    assert_eq!(before.document.schema_version, ALLOCATION_SCHEMA_VERSION);

    let reloaded = AllocationStore::new(config()).unwrap();
    reloaded.load(0, &bytes, at(13)).unwrap();
    let view = reloaded.lookup_snapshot();
    reloaded
        .learn_from_judge(
            &view,
            input(
                "git status",
                AllocationVerdict::Allow,
                100,
                Some("private-session-1"),
            ),
            at(13),
        )
        .unwrap();
    reloaded
        .learn_from_judge(
            &view,
            input("git status", AllocationVerdict::Allow, 100, None),
            at(13),
        )
        .unwrap();
    assert!(reloaded.snapshot().document.entries.is_empty());
    let promoted = reloaded
        .learn_from_judge(
            &view,
            input(
                "git status",
                AllocationVerdict::Allow,
                95,
                Some("private-session-5"),
            ),
            at(13),
        )
        .unwrap();
    assert_eq!(promoted.outcome, AllocationLearningOutcome::Promoted);
    let snapshot = reloaded.snapshot();
    assert!(snapshot.document.learning_candidates.is_empty());
    assert_eq!(snapshot.document.entries.len(), 1);
    assert_eq!(
        snapshot.document.entries[0].route_scope.as_deref(),
        Some("canonical-route")
    );
    assert_eq!(
        snapshot.document.entries[0].provenance,
        AllocationProvenance::LiveJudge
    );
    assert_eq!(snapshot.document.entries[0].counts.seen, 7);
    assert!(view.lookup(query("git status", at(13))).unwrap().is_none());
    assert!(
        reloaded
            .lookup_snapshot()
            .lookup(query("git status", at(13)))
            .unwrap()
            .is_some()
    );
}

#[test]
fn headerless_threshold_and_deny_results_do_not_create_grants() {
    let store = AllocationStore::new(config()).unwrap();
    let view = store.lookup_snapshot();
    for candidate in [
        input("git diff", AllocationVerdict::Allow, 100, None),
        input("git diff", AllocationVerdict::Allow, 94, Some("s1")),
        input("git diff", AllocationVerdict::Ask, 100, None),
        input("git diff", AllocationVerdict::Ask, 84, Some("s1")),
        input("git diff", AllocationVerdict::Deny, 100, Some("s1")),
    ] {
        let result = store.learn_from_judge(&view, candidate, at(13)).unwrap();
        assert_eq!(result.outcome, AllocationLearningOutcome::Ignored);
        assert!(!result.changed);
    }
    let snapshot = store.snapshot();
    assert!(snapshot.document.entries.is_empty());
    assert!(snapshot.document.learning_candidates.is_empty());

    let ask = store
        .learn_from_judge(
            &view,
            input("git diff", AllocationVerdict::Ask, 85, Some("s1")),
            at(13),
        )
        .unwrap();
    assert_eq!(ask.outcome, AllocationLearningOutcome::AskStored);
    let entry = &store.snapshot().document.entries[0];
    assert_eq!(entry.verdict, AllocationVerdict::Ask);
    assert_eq!(entry.kind, AllocationKind::Exact);
    assert_eq!(entry.counts.seen, 1);
    assert_eq!(entry.counts.asked, 0);
}

#[test]
fn candidate_ttl_resets_gate_before_counting_new_session() {
    let store = AllocationStore::new(config()).unwrap();
    let initial = store.lookup_snapshot();
    for index in 0..4 {
        store
            .learn_from_judge(
                &initial,
                input(
                    "cargo check",
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("old-{index}")),
                ),
                at(13),
            )
            .unwrap();
    }
    let expired_at = at(13) + TimeDelta::days(31);
    assert_eq!(store.expire_learning_streaks(expired_at).unwrap(), 1);
    assert_eq!(
        store.snapshot().document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        0
    );
    let view = store.lookup_snapshot();
    for index in 0..4 {
        store
            .learn_from_judge(
                &view,
                input(
                    "cargo check",
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("new-{index}")),
                ),
                expired_at,
            )
            .unwrap();
    }
    assert!(store.snapshot().document.entries.is_empty());
    assert_eq!(
        store.snapshot().document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        4
    );
}

fn relearn_retained_entry(store: &AllocationStore, command: &str, now: DateTime<Utc>) {
    let id = store.snapshot().document.entries[0].id.clone();
    for index in 1..=5 {
        let result = store
            .learn_from_judge(
                &store.lookup_snapshot(),
                input(
                    command,
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("relearn-{index}")),
                ),
                now,
            )
            .unwrap();
        let snapshot = store.snapshot();
        assert_eq!(snapshot.document.entries.len(), 1);
        assert_eq!(snapshot.document.entries[0].id, id);
        assert_eq!(
            snapshot.document.entries[0]
                .dual_gate
                .as_ref()
                .unwrap()
                .distinct_sessions,
            index
        );
        assert_eq!(
            snapshot
                .document
                .learning_candidates
                .iter()
                .filter(|candidate| candidate.id == id)
                .count(),
            0
        );
        assert_eq!(
            result.outcome,
            if index == 5 {
                AllocationLearningOutcome::Promoted
            } else {
                AllocationLearningOutcome::CandidateUpdated
            }
        );
        assert_eq!(
            store
                .lookup_snapshot()
                .lookup(query(command, now))
                .unwrap()
                .is_some(),
            index == 5
        );
    }
}

#[test]
fn retained_expired_live_allow_relearns_after_sweep_or_between_ticks() {
    for sweep_first in [false, true] {
        let store = AllocationStore::new(config()).unwrap();
        promote(&store, "git status");
        let expired = at(13) + TimeDelta::days(30);
        assert!(
            store
                .lookup_snapshot()
                .lookup(query("git status", expired))
                .unwrap()
                .is_none()
        );
        if sweep_first {
            assert_eq!(store.expire_learning_streaks(expired).unwrap(), 1);
            assert!(store.snapshot().document.entries[0].dual_gate.is_none());
        }
        relearn_retained_entry(&store, "git status", expired);
    }
}

#[test]
fn inactive_low_confidence_live_allow_requires_a_fresh_gate() {
    let store = AllocationStore::new(config()).unwrap();
    promote(&store, "git status");
    let view = store.lookup_snapshot();
    let target = view
        .lookup_rejudge_target(query("git status", at(13)))
        .unwrap()
        .unwrap();
    let mut low_confidence = input("git status", AllocationVerdict::Allow, 70, None);
    low_confidence.rejudge = Some(target);
    store
        .learn_from_judge(&view, low_confidence, at(13))
        .unwrap();
    assert!(
        store
            .lookup_snapshot()
            .lookup(query("git status", at(13)))
            .unwrap()
            .is_none()
    );
    relearn_retained_entry(&store, "git status", at(13));
}

#[test]
fn headerless_verdicts_only_refresh_existing_candidate_occurrences() {
    for verdict in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ] {
        let store = AllocationStore::new(config()).unwrap();
        store
            .learn_from_judge(
                &store.lookup_snapshot(),
                input("git status", AllocationVerdict::Allow, 95, Some("explicit")),
                at(13),
            )
            .unwrap();
        let before = store.snapshot().document.learning_candidates[0].clone();
        let result = store
            .learn_from_judge(
                &store.lookup_snapshot(),
                input("git status", verdict, 100, None),
                at(14),
            )
            .unwrap();
        assert_eq!(result.outcome, AllocationLearningOutcome::ExistingSeen);
        let after = &store.snapshot().document.learning_candidates[0];
        assert_eq!(after.id, before.id);
        assert_eq!(after.seen, before.seen + 1);
        assert_eq!(after.dual_gate, before.dual_gate);
        assert_eq!(after.confidence, before.confidence);
        assert_eq!(after.risk_tier, before.risk_tier);
    }
}

#[test]
fn headerless_fallback_cannot_rearm_an_expired_retained_allow() {
    let store = AllocationStore::new(config()).unwrap();
    promote(&store, "git status");
    let expired = at(13) + TimeDelta::days(30);
    let before_seen = store.snapshot().document.entries[0].counts.seen;
    let result = store
        .learn_from_judge(
            &store.lookup_snapshot(),
            input("git status", AllocationVerdict::Deny, 100, None),
            expired,
        )
        .unwrap();
    assert_eq!(result.outcome, AllocationLearningOutcome::ExistingSeen);
    let snapshot = store.snapshot();
    assert_eq!(snapshot.document.entries[0].counts.seen, before_seen + 1);
    assert!(snapshot.document.entries[0].dual_gate.is_none());
    assert!(
        store
            .lookup_snapshot()
            .lookup(query("git status", expired))
            .unwrap()
            .is_none()
    );

    let reloaded = AllocationStore::new(config()).unwrap();
    reloaded
        .load(0, &serde_json::to_vec(&snapshot.document).unwrap(), expired)
        .unwrap();
    assert!(
        reloaded
            .lookup_snapshot()
            .lookup(query("git status", expired))
            .unwrap()
            .is_none()
    );
}

fn promote(store: &AllocationStore, command: &str) {
    let view = store.lookup_snapshot();
    for index in 0..5 {
        store
            .learn_from_judge(
                &view,
                input(
                    command,
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("session-{index}")),
                ),
                at(13),
            )
            .unwrap();
    }
}

#[test]
fn opaque_rejudge_target_can_only_change_current_live_allow() {
    let store = AllocationStore::new(config()).unwrap();
    promote(&store, "git status");
    let view = store.lookup_snapshot();
    let target = view
        .lookup_rejudge_target(query("git status", at(13)))
        .unwrap()
        .unwrap();
    let mut rejudge = input("git status", AllocationVerdict::Ask, 70, None);
    rejudge.rejudge = Some(target);
    let result = store.learn_from_judge(&view, rejudge, at(14)).unwrap();
    assert_eq!(result.outcome, AllocationLearningOutcome::RejudgedAsk);
    let entry = &store.snapshot().document.entries[0];
    assert_eq!(entry.verdict, AllocationVerdict::Ask);
    assert!(entry.dual_gate.is_none());
    assert!(
        store
            .lookup_snapshot()
            .lookup_rejudge_target(query("git status", at(14)))
            .unwrap()
            .is_none()
    );

    promote(&store, "git log");
    let view = store.lookup_snapshot();
    let target = view
        .lookup_rejudge_target(query("git log", at(14)))
        .unwrap()
        .unwrap();
    let mut rejudge = input("git log", AllocationVerdict::Deny, 99, None);
    rejudge.rejudge = Some(target);
    let result = store.learn_from_judge(&view, rejudge, at(14)).unwrap();
    assert_eq!(result.outcome, AllocationLearningOutcome::RejudgedDeleted);
    assert!(
        store
            .snapshot()
            .document
            .entries
            .iter()
            .all(|entry| entry.pattern != "git log")
    );
}

#[test]
fn protected_rows_and_stale_or_foreign_authority_are_inert() {
    let store = AllocationStore::new(config()).unwrap();
    let manual = store
        .apply(
            0,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "shell".into(),
                kind: AllocationKind::Exact,
                pattern: "git status".into(),
                verdict: AllocationVerdict::Allow,
                confidence: 100,
                risk_tier: 0,
                pinned: true,
                route_scope: Some("canonical-route".into()),
            }),
            at(13),
        )
        .unwrap();
    let view = store.lookup_snapshot();
    let ignored = store
        .learn_from_judge(
            &view,
            input("git status", AllocationVerdict::Deny, 100, Some("s")),
            at(13),
        )
        .unwrap();
    assert_eq!(ignored.outcome, AllocationLearningOutcome::Ignored);
    assert_eq!(store.snapshot().document.entries[0].id, manual.ids[0]);

    let old_view = store.lookup_snapshot();
    store
        .apply(
            store.snapshot().version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "shell".into(),
                kind: AllocationKind::Exact,
                pattern: "git diff".into(),
                verdict: AllocationVerdict::Ask,
                confidence: 100,
                risk_tier: 1,
                pinned: false,
                route_scope: Some("canonical-route".into()),
            }),
            at(13),
        )
        .unwrap();
    let retired = store
        .learn_from_judge(
            &old_view,
            input("cargo test", AllocationVerdict::Allow, 95, Some("s")),
            at(13),
        )
        .unwrap();
    assert_eq!(retired.outcome, AllocationLearningOutcome::Retired);
    assert!(!retired.changed);

    let foreign = AllocationStore::new(config()).unwrap();
    assert_eq!(
        store
            .learn_from_judge(
                &foreign.lookup_snapshot(),
                input("cargo test", AllocationVerdict::Allow, 95, Some("s")),
                at(13),
            )
            .unwrap_err(),
        mw_core::allocations::AllocationError::InvalidEntry
    );
}

#[test]
fn floor_capacity_and_schema_failures_are_atomic() {
    let mut bounded = config();
    bounded.max_entries = 1;
    let store = AllocationStore::new(bounded).unwrap();
    let view = store.lookup_snapshot();
    store
        .learn_from_judge(
            &view,
            input("git status", AllocationVerdict::Allow, 95, Some("s1")),
            at(13),
        )
        .unwrap();
    let before = store.snapshot();
    assert_eq!(
        store
            .learn_from_judge(
                &view,
                input("git diff", AllocationVerdict::Allow, 95, Some("s2")),
                at(13),
            )
            .unwrap_err(),
        mw_core::allocations::AllocationError::Capacity
    );
    assert_eq!(store.snapshot(), before);

    let floor_store = AllocationStore::new(config()).unwrap();
    let floor = floor_store
        .learn_from_judge(
            &floor_store.lookup_snapshot(),
            input(
                "printf payload | bash",
                AllocationVerdict::Allow,
                100,
                Some("s"),
            ),
            at(13),
        )
        .unwrap();
    assert_eq!(floor.outcome, AllocationLearningOutcome::FloorBlocked);
    assert!(!floor.changed);
    assert!(
        floor_store
            .snapshot()
            .document
            .learning_candidates
            .is_empty()
    );

    let legacy = serde_json::to_vec(&json!({
        "schema_version": 1,
        "normalizer_version": 1,
        "entries": [],
        "quarantine": []
    }))
    .unwrap();
    let legacy_store = AllocationStore::new(config()).unwrap();
    let report = legacy_store.load(0, &legacy, at(13)).unwrap();
    assert!(report.needs_rewrite);
    assert_eq!(
        legacy_store.snapshot().document.schema_version,
        ALLOCATION_SCHEMA_VERSION
    );

    let injected = json!({
        "schema_version": ALLOCATION_SCHEMA_VERSION,
        "normalizer_version": 1,
        "entries": [],
        "learning_candidates": [{"private":"not accepted"}]
    });
    let import_store = AllocationStore::new(config()).unwrap();
    assert!(
        import_store
            .apply(0, AllocationMutation::Import { document: injected }, at(13),)
            .is_err()
    );
    assert_eq!(import_store.snapshot().version, 0);

    let future = serde_json::to_vec(&json!({
        "schema_version": ALLOCATION_SCHEMA_VERSION + 1,
        "normalizer_version": 1,
        "entries": []
    }))
    .unwrap();
    let before = legacy_store.snapshot();
    assert_eq!(
        legacy_store.load(before.version, &future, at(13)),
        Err(mw_core::allocations::AllocationError::UnsupportedSchema)
    );
    assert_eq!(legacy_store.snapshot(), before);
}

#[test]
fn load_retires_entry_candidate_collisions_and_migration_drops_candidates() {
    let candidate_store = AllocationStore::new(config()).unwrap();
    candidate_store
        .learn_from_judge(
            &candidate_store.lookup_snapshot(),
            input("git status", AllocationVerdict::Allow, 95, Some("session")),
            at(13),
        )
        .unwrap();
    let candidate = candidate_store.snapshot().document.learning_candidates[0].clone();

    let mut one = config();
    one.max_entries = 1;
    let manual_store = AllocationStore::new(one.clone()).unwrap();
    manual_store
        .apply(
            0,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "shell".into(),
                kind: AllocationKind::Exact,
                pattern: "git status".into(),
                verdict: AllocationVerdict::Ask,
                confidence: 100,
                risk_tier: 1,
                pinned: false,
                route_scope: Some("canonical-route".into()),
            }),
            at(13),
        )
        .unwrap();
    let mut document = manual_store.snapshot().document;
    assert_eq!(document.entries[0].id, candidate.id);
    document.learning_candidates.push(candidate.clone());

    let loaded = AllocationStore::new(one.clone()).unwrap();
    let report = loaded
        .load(0, &serde_json::to_vec(&document).unwrap(), at(13))
        .unwrap();
    assert!(report.needs_rewrite);
    let snapshot = loaded.snapshot();
    assert_eq!(snapshot.document.entries.len(), 1);
    assert!(snapshot.document.learning_candidates.is_empty());

    document.entries.clear();
    document.learning_candidates = vec![candidate];
    document.normalizer_version += 1;
    let migrated = AllocationStore::new(one).unwrap();
    let report = migrated
        .load(0, &serde_json::to_vec(&document).unwrap(), at(13))
        .unwrap();
    assert!(report.normalizer_migrated);
    assert_eq!(report.dropped_relearnable, 1);
    assert!(migrated.snapshot().document.learning_candidates.is_empty());
}

#[test]
fn manual_override_retires_candidate_and_delete_does_not_restore_streak() {
    let mut bounded = config();
    bounded.max_entries = 1;
    let store = AllocationStore::new(bounded).unwrap();
    let view = store.lookup_snapshot();
    for index in 0..4 {
        store
            .learn_from_judge(
                &view,
                input(
                    "git status",
                    AllocationVerdict::Allow,
                    95,
                    Some(&format!("learn-{index}")),
                ),
                at(13),
            )
            .unwrap();
    }
    assert_eq!(store.snapshot().document.learning_candidates.len(), 1);
    let added = store
        .apply(
            store.snapshot().version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "shell".into(),
                kind: AllocationKind::Exact,
                pattern: "git status".into(),
                verdict: AllocationVerdict::Ask,
                confidence: 100,
                risk_tier: 1,
                pinned: false,
                route_scope: Some("canonical-route".into()),
            }),
            at(13),
        )
        .unwrap();
    assert!(store.snapshot().document.learning_candidates.is_empty());
    store
        .apply(
            store.snapshot().version,
            AllocationMutation::Delete {
                id: added.ids[0].clone(),
            },
            at(13),
        )
        .unwrap();
    let view = store.lookup_snapshot();
    store
        .learn_from_judge(
            &view,
            input(
                "git status",
                AllocationVerdict::Allow,
                95,
                Some("fresh-session"),
            ),
            at(13),
        )
        .unwrap();
    let snapshot = store.snapshot();
    assert!(snapshot.document.entries.is_empty());
    assert_eq!(
        snapshot.document.learning_candidates[0]
            .dual_gate
            .distinct_sessions,
        1
    );
}
