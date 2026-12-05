use std::sync::Mutex;

use chrono::{DateTime, Utc};
use mw_core::allocations::{
    ALLOCATION_NORMALIZER_VERSION, AllocationMutation, AllocationSource, AllocationStatus,
    AllocationStore, AllocationVerdict, MAX_ALLOCATION_DOCUMENT_BYTES, MAX_ALLOCATION_ENTRIES,
    seed::{
        ALLOCATION_CANDIDATE_SCHEMA_VERSION, ALLOCATION_SEED_SCHEMA_VERSION, BuiltAllocationSeed,
        MAX_ALLOCATION_CANDIDATE_BYTES, MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES,
        MAX_ALLOCATION_CANDIDATES, SeedBuildError, SeedRejectionReason, build_allocation_seed,
        verify_candidate_receipt,
    },
};
use mw_core::config::AllocationsConfig;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static HEAVY_LIMIT_TEST: Mutex<()> = Mutex::new(());

fn at() -> DateTime<Utc> {
    "2026-09-12T12:00:00Z".parse().unwrap()
}

fn candidate(source_id: u64, pattern: String, verdict: AllocationVerdict) -> Value {
    json!({
        "source_id": source_id,
        "tool_name": "bash",
        "raw_pattern": pattern,
        "suggested_pattern": null,
        "verdict": verdict,
        "confidence": 95,
        "risk_tier": 1,
        "claimed_execution_engine": false,
        "claimed_hard_safety_floor": false,
        "occurrence_count": 7,
        "canonical_sha256": "0".repeat(64),
    })
}

fn candidate_document(rows: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "candidate_schema_version": ALLOCATION_CANDIDATE_SCHEMA_VERSION,
        "generated_at": at(),
        "entries": rows,
    }))
    .unwrap()
}

fn unique_public_pattern(index: usize, padding: usize) -> String {
    let mut pattern = String::from("git status");
    for bit in 0..14 {
        pattern.push(' ');
        pattern.push_str(if index & (1 << bit) == 0 { "-q" } else { "-v" });
    }
    pattern.extend(std::iter::repeat_n(' ', padding));
    pattern
}

fn receipt(seed: &BuiltAllocationSeed) -> Value {
    json!({
        "receipt_schema_version": 1,
        "generated_at": at(),
        "private_candidate": true,
        "importable": false,
        "validated_by_rust": false,
        "candidate_sha256": seed.report.candidate_sha256,
        "totals": {
            "source_rows": seed.report.input_entries + 1,
            "candidate_entries": seed.report.input_entries,
            "rejected_rows": 1,
            "serialized_candidate_bytes": seed.report.candidate_bytes,
        },
        "rejection_reasons": {"invalid_metadata": 1},
    })
}

#[test]
fn candidate_receipt_binds_exact_bytes_counts_time_and_private_flags() {
    let candidates = candidate_document(vec![
        candidate(1, "git status".into(), AllocationVerdict::Allow),
        candidate(2, "git diff".into(), AllocationVerdict::Ask),
    ]);
    let built = build_allocation_seed(&candidates).unwrap();
    assert_eq!(built.report.input_entries, 2);
    assert_eq!(built.report.candidate_bytes, candidates.len());
    assert_eq!(
        built.report.candidate_sha256,
        format!("{:x}", Sha256::digest(&candidates))
    );
    assert_eq!(built.document.generated_at, at());
    assert_eq!(
        built.document.seed_schema_version,
        ALLOCATION_SEED_SCHEMA_VERSION
    );
    assert_eq!(
        built.document.normalizer_version,
        ALLOCATION_NORMALIZER_VERSION
    );

    let valid = receipt(&built);
    verify_candidate_receipt(&serde_json::to_vec(&valid).unwrap(), &built).unwrap();

    let mut invalid_receipts = vec![Vec::new(), b"{}".to_vec(), b"not-json".to_vec()];
    for (pointer, replacement) in [
        ("/receipt_schema_version", json!(2)),
        ("/generated_at", json!("2026-09-12T12:00:01Z")),
        ("/private_candidate", json!(false)),
        ("/importable", json!(true)),
        ("/validated_by_rust", json!(true)),
        ("/candidate_sha256", json!("f".repeat(64))),
        ("/totals/source_rows", json!(99)),
        ("/totals/candidate_entries", json!(1)),
        ("/totals/rejected_rows", json!(2)),
        ("/totals/serialized_candidate_bytes", json!(1)),
    ] {
        let mut value = valid.clone();
        *value.pointer_mut(pointer).unwrap() = replacement;
        invalid_receipts.push(serde_json::to_vec(&value).unwrap());
    }
    let mut unknown = valid;
    unknown["private_note"] = json!("must-not-be-accepted");
    invalid_receipts.push(serde_json::to_vec(&unknown).unwrap());

    for bytes in invalid_receipts {
        assert_eq!(
            verify_candidate_receipt(&bytes, &built),
            Err(SeedBuildError::InvalidCandidateReceipt)
        );
    }
    assert_eq!(
        verify_candidate_receipt(
            &vec![b' '; MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES + 1],
            &built
        ),
        Err(SeedBuildError::BoundExceeded)
    );
}

#[test]
fn every_row_with_a_duplicate_source_id_is_rejected_independent_of_order() {
    let duplicate_allow = candidate(7, "git status".into(), AllocationVerdict::Allow);
    let duplicate_deny = candidate(7, "git diff".into(), AllocationVerdict::Deny);
    let unique = candidate(8, "cargo check".into(), AllocationVerdict::Ask);

    let first = build_allocation_seed(&candidate_document(vec![
        duplicate_allow.clone(),
        unique.clone(),
        duplicate_deny.clone(),
    ]))
    .unwrap();
    let second = build_allocation_seed(&candidate_document(vec![
        duplicate_deny,
        duplicate_allow,
        unique,
    ]))
    .unwrap();

    for built in [&first, &second] {
        assert_eq!(built.report.input_entries, 3);
        assert_eq!(built.report.accepted_candidates, 1);
        assert_eq!(built.report.rejected_candidates, 2);
        assert_eq!(
            built.report.rejection_reasons[&SeedRejectionReason::DuplicateSource],
            2
        );
        assert_eq!(built.document.entries.len(), 1);
        assert_eq!(built.document.entries[0].pattern, "cargo check");
    }
    assert_eq!(first.document, second.document);
    assert_eq!(first.bytes, second.bytes);
}

#[test]
fn actual_entry_cap_retains_all_verdict_classes_and_imports_exactly_ten_thousand() {
    let _serial = HEAVY_LIMIT_TEST.lock().unwrap();
    let count = MAX_ALLOCATION_ENTRIES + 3;
    let rows = (0..count)
        .map(|index| {
            let verdict = match index % 3 {
                0 => AllocationVerdict::Allow,
                1 => AllocationVerdict::Ask,
                _ => AllocationVerdict::Deny,
            };
            candidate(
                u64::try_from(index + 1).unwrap(),
                unique_public_pattern(index, 0),
                verdict,
            )
        })
        .collect();
    let built = build_allocation_seed(&candidate_document(rows)).unwrap();

    assert_eq!(built.report.accepted_candidates, count);
    assert_eq!(built.report.rejected_candidates, 0);
    assert_eq!(built.report.collisions, 0);
    assert_eq!(built.report.selected_entries, MAX_ALLOCATION_ENTRIES);
    assert_eq!(built.report.omitted_entry_limit, 3);
    assert_eq!(built.report.omitted_byte_limit, 0);
    for verdict in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ] {
        assert!(
            built
                .document
                .entries
                .iter()
                .any(|entry| entry.verdict == verdict)
        );
    }

    let store = AllocationStore::new(AllocationsConfig {
        enabled: true,
        max_entries: MAX_ALLOCATION_ENTRIES,
        ..AllocationsConfig::default()
    })
    .unwrap();
    let imported = store
        .apply(
            0,
            AllocationMutation::Import {
                document: serde_json::to_value(&built.document).unwrap(),
            },
            at(),
        )
        .unwrap();
    let report = imported.import.unwrap();
    assert_eq!(
        (report.admitted, report.rejected),
        (MAX_ALLOCATION_ENTRIES, 0)
    );
    let snapshot = store.snapshot();
    assert_eq!(snapshot.document.entries.len(), MAX_ALLOCATION_ENTRIES);
    assert!(snapshot.document.entries.iter().all(|entry| {
        entry.status == AllocationStatus::Pending && entry.source == AllocationSource::Harvest
    }));
}

#[test]
fn actual_document_candidate_count_and_candidate_byte_limits_are_enforced() {
    let _serial = HEAVY_LIMIT_TEST.lock().unwrap();

    let rows = (0..300)
        .map(|index| {
            let verdict = match index % 3 {
                0 => AllocationVerdict::Allow,
                1 => AllocationVerdict::Ask,
                _ => AllocationVerdict::Deny,
            };
            candidate(
                u64::try_from(index + 1).unwrap(),
                unique_public_pattern(index, 60 * 1024),
                verdict,
            )
        })
        .collect();
    let candidates = candidate_document(rows);
    assert!(candidates.len() < MAX_ALLOCATION_CANDIDATE_BYTES);
    let built = build_allocation_seed(&candidates).unwrap();
    assert_eq!(built.report.accepted_candidates, 300);
    assert_eq!(built.report.omitted_entry_limit, 0);
    assert!(built.report.omitted_byte_limit > 0);
    assert_eq!(
        built.report.selected_entries + built.report.omitted_byte_limit,
        300
    );
    assert!(built.bytes.len() <= MAX_ALLOCATION_DOCUMENT_BYTES);
    assert_eq!(
        serde_json::from_slice::<Value>(&built.bytes).unwrap(),
        serde_json::to_value(&built.document).unwrap()
    );
    for verdict in [
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
        AllocationVerdict::Deny,
    ] {
        assert!(
            built
                .document
                .entries
                .iter()
                .any(|entry| entry.verdict == verdict)
        );
    }
    drop(built);
    drop(candidates);

    let entry = serde_json::to_string(&candidate(1, "git status".into(), AllocationVerdict::Allow))
        .unwrap();
    let mut over_count = Vec::with_capacity(entry.len() * (MAX_ALLOCATION_CANDIDATES + 1));
    over_count.extend_from_slice(
        br#"{"candidate_schema_version":1,"generated_at":"2026-09-12T12:00:00Z","entries":["#,
    );
    for index in 0..=MAX_ALLOCATION_CANDIDATES {
        if index > 0 {
            over_count.push(b',');
        }
        over_count.extend_from_slice(entry.as_bytes());
    }
    over_count.extend_from_slice(b"]}");
    assert!(over_count.len() < MAX_ALLOCATION_CANDIDATE_BYTES);
    assert!(matches!(
        build_allocation_seed(&over_count),
        Err(SeedBuildError::BoundExceeded)
    ));
    drop(over_count);

    let over_bytes = vec![b' '; MAX_ALLOCATION_CANDIDATE_BYTES + 1];
    assert!(matches!(
        build_allocation_seed(&over_bytes),
        Err(SeedBuildError::BoundExceeded)
    ));
}
