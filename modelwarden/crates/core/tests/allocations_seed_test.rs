use chrono::{DateTime, TimeDelta, Utc};
use mw_core::{
    allocations::{seed::*, *},
    config::AllocationsConfig,
};
use serde_json::{Value, json};

fn at() -> DateTime<Utc> {
    "2026-09-12T12:00:00Z".parse().unwrap()
}

fn candidate(id: u64, command: &str, verdict: &str) -> Value {
    json!({
        "source_id":id,"tool_name":"bash","raw_pattern":command,"suggested_pattern":null,
        "verdict":verdict,"confidence":95,"risk_tier":1,"claimed_execution_engine":false,
        "claimed_hard_safety_floor":false,"occurrence_count":123456,"canonical_sha256":"0".repeat(64)
    })
}

fn build(rows: Vec<Value>) -> BuiltAllocationSeed {
    build_allocation_seed(
        &serde_json::to_vec(
            &json!({"candidate_schema_version":1,"generated_at":at(),"entries":rows}),
        )
        .unwrap(),
    )
    .unwrap()
}

fn new_store() -> AllocationStore {
    AllocationStore::new(AllocationsConfig {
        enabled: true,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn all_verdicts_remain_pending_with_fresh_import_expiry_and_zero_runtime_counts() {
    let built = build(vec![
        candidate(1, "git status", "allow"),
        candidate(2, "git diff", "ask"),
        candidate(3, "rm -rf /", "deny"),
    ]);
    assert_eq!(built.report.selected_entries, 3);
    assert_eq!(
        built
            .document
            .entries
            .iter()
            .map(|entry| entry.verdict)
            .collect::<Vec<_>>(),
        vec![
            AllocationVerdict::Deny,
            AllocationVerdict::Ask,
            AllocationVerdict::Allow
        ]
    );
    let store = new_store();
    let import_time = at() + TimeDelta::days(100);
    let result = store
        .apply(
            0,
            AllocationMutation::Import {
                document: serde_json::to_value(&built.document).unwrap(),
            },
            import_time,
        )
        .unwrap();
    assert_eq!(result.import.unwrap().admitted, 3);
    for entry in &store.snapshot().document.entries {
        assert_eq!(entry.status, AllocationStatus::Pending);
        assert!(!entry.pinned);
        assert_eq!(entry.counts, AllocationCounts::default());
        assert_eq!(entry.first_seen_at, import_time);
        assert_eq!(entry.last_seen_at, import_time);
        assert_eq!(entry.expires_at, Some(import_time + TimeDelta::days(30)));
        assert!(entry.dual_gate.is_none());
        assert!(entry.lineage.is_empty());
        assert_eq!(entry.provenance, AllocationProvenance::HarvestConsensus);
    }
    let ask = store
        .snapshot()
        .document
        .entries
        .iter()
        .find(|entry| entry.verdict == AllocationVerdict::Ask)
        .unwrap()
        .id
        .clone();
    store
        .apply(
            result.version,
            AllocationMutation::Approve {
                ids: vec![ask.clone()],
                pin: false,
            },
            import_time,
        )
        .unwrap();
    let snapshot = store.snapshot();
    let approved = snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == ask)
        .unwrap();
    assert_eq!(approved.verdict, AllocationVerdict::Ask);
    assert_eq!(approved.status, AllocationStatus::Approved);
}

#[test]
fn engine_and_floor_are_recomputed_and_never_authorized_by_claims() {
    let built = build(vec![
        candidate(1, "python3 --version", "ask"),
        candidate(2, "sh -c echo", "allow"),
    ]);
    assert_eq!(built.report.selected_entries, 1);
    assert!(built.document.entries[0].execution_engine);
    assert_eq!(built.report.claim_mismatches.execution_engine, 2);
    assert_eq!(built.report.claim_mismatches.hard_safety_floor, 1);
    assert_eq!(
        built.report.rejection_reasons[&SeedRejectionReason::HardSafetyFloor],
        1
    );
    let mut forged = serde_json::to_value(&built.document).unwrap();
    forged["entries"][0]["execution_engine"] = json!(false);
    let store = new_store();
    let result = store
        .apply(0, AllocationMutation::Import { document: forged }, at())
        .unwrap();
    assert_eq!(result.import.unwrap().rejected, 1);
    assert_eq!(store.snapshot().version, 0);
    assert!(store.snapshot().document.entries.is_empty());
}

#[test]
fn private_data_is_rejected_or_stays_only_in_an_already_proposed_matching_template() {
    let mut template = candidate(1, "git checkout synthetic_private_branch", "ask");
    template["suggested_pattern"] = json!("git checkout {ident}");
    let mut secret = candidate(2, "echo token=synthetic-credential-canary", "ask");
    secret["suggested_pattern"] = json!("echo {ident}");
    let note = candidate(3, "git status # synthetic-private-note", "allow");
    let private = candidate(4, "cat /home/synthetic-person/private-file", "ask");
    let built = build(vec![template, secret, note, private]);
    assert_eq!(built.report.selected_entries, 1, "{:?}", built.report);
    assert_eq!(built.document.entries[0].pattern, "git checkout {ident}");
    let exported = String::from_utf8(built.bytes).unwrap();
    for canary in [
        "synthetic_private_branch",
        "synthetic-credential-canary",
        "synthetic-private-note",
        "synthetic-person",
    ] {
        assert!(!exported.contains(canary));
        assert!(
            !serde_json::to_string(&built.report)
                .unwrap()
                .contains(canary)
        );
    }
    assert_eq!(
        built.report.rejection_reasons[&SeedRejectionReason::SensitiveContent],
        1
    );
}

#[test]
fn unsupported_placeholders_mismatched_patterns_and_engine_templates_are_rejected() {
    let mut invalid = candidate(1, "git checkout main", "ask");
    invalid["suggested_pattern"] = json!("git checkout {branch}");
    let mut mismatch = candidate(2, "git diff", "allow");
    mismatch["suggested_pattern"] = json!("git status");
    let mut engine = candidate(3, "python3 --version", "ask");
    engine["suggested_pattern"] = json!("python3 {ident}");
    let built = build(vec![invalid, mismatch, engine]);
    assert_eq!(built.report.selected_entries, 0);
    assert_eq!(built.report.rejected_candidates, 3);
    assert_eq!(
        built.report.rejection_reasons[&SeedRejectionReason::PatternMismatch],
        1
    );
    assert_eq!(
        built.report.rejection_reasons[&SeedRejectionReason::NonParameterizableEngine],
        1
    );
}

#[test]
fn canonical_collisions_keep_strictest_verdict_and_preserve_tool_identity() {
    let allow = candidate(1, "git status", "allow");
    let deny = candidate(2, "git   status", "deny");
    let mut second_tool = candidate(3, "git status", "ask");
    second_tool["tool_name"] = json!("shell");
    let built = build(vec![allow.clone(), deny.clone(), second_tool.clone()]);
    let reordered = build(vec![second_tool, deny, allow]);
    assert_eq!(built.document, reordered.document);
    assert_eq!(built.bytes, reordered.bytes);
    assert_eq!(built.report.collisions, 1);
    assert_eq!(built.report.selected_entries, 2);
    assert_eq!(built.document.entries[0].verdict, AllocationVerdict::Deny);
    assert_ne!(built.document.entries[0].id, built.document.entries[1].id);
}

#[test]
fn seed_envelope_and_rows_are_strict_and_cas_precedes_mutation() {
    let built = build(vec![candidate(1, "git status", "ask")]);
    let valid = serde_json::to_value(&built.document).unwrap();
    let store = new_store();
    let mut unknown = valid.clone();
    unknown["private_notes"] = json!("never-accepted");
    assert_eq!(
        store.apply(0, AllocationMutation::Import { document: unknown }, at()),
        Err(AllocationError::InvalidDocument)
    );
    let mut version = valid.clone();
    version["normalizer_version"] = json!(999);
    assert_eq!(
        store.apply(0, AllocationMutation::Import { document: version }, at()),
        Err(AllocationError::UnsupportedSchema)
    );
    let mut forged = valid.clone();
    forged["entries"][0]["pinned"] = json!(true);
    let result = store
        .apply(0, AllocationMutation::Import { document: forged }, at())
        .unwrap();
    assert_eq!(result.import.unwrap().rejected, 1);
    assert_eq!(store.snapshot().version, 0);
    let result = store
        .apply(
            0,
            AllocationMutation::Import {
                document: valid.clone(),
            },
            at(),
        )
        .unwrap();
    assert!(result.changed);
    let before = store.snapshot();
    assert_eq!(
        store.apply(
            0,
            AllocationMutation::Import {
                document: valid.clone()
            },
            at()
        ),
        Err(AllocationError::Conflict {
            actual: before.version
        })
    );
    assert_eq!(store.snapshot(), before);
    // Sidecar hydration must not mistake a seed for a persisted approved store.
    let other = new_store();
    assert_eq!(
        other.load(0, &serde_json::to_vec(&valid).unwrap(), at()),
        Err(AllocationError::InvalidDocument)
    );
}

#[test]
fn malformed_or_future_candidate_documents_are_safe_errors() {
    let bytes = serde_json::to_vec(
        &json!({"candidate_schema_version":99,"generated_at":at(),"entries":[]}),
    )
    .unwrap();
    assert!(matches!(
        build_allocation_seed(&bytes),
        Err(SeedBuildError::UnsupportedCandidateSchema)
    ));
    let mut invalid = candidate(1, "git status", "allow");
    invalid["unexpected_private_note"] = json!("candidate-canary");
    let bytes = serde_json::to_vec(
        &json!({"candidate_schema_version":1,"generated_at":at(),"entries":[invalid]}),
    )
    .unwrap();
    assert!(matches!(
        build_allocation_seed(&bytes),
        Err(SeedBuildError::InvalidCandidateDocument)
    ));
}

#[test]
fn oversized_seed_import_is_rejected_before_admission_without_changing_the_store() {
    let built = build(vec![candidate(1, "git status", "ask")]);
    let mut document = serde_json::to_value(built.document).unwrap();
    document["entries"][0]["pattern"] = json!("x".repeat(MAX_ALLOCATION_DOCUMENT_BYTES + 1));
    let store = new_store();
    let before = store.snapshot();
    assert_eq!(
        store.apply(0, AllocationMutation::Import { document }, at()),
        Err(AllocationError::BoundExceeded)
    );
    assert_eq!(store.snapshot(), before);
}
