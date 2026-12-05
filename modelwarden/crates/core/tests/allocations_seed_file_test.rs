//! Explicit acceptance of an actual generated artifact through store admission.
//! This does not read live configuration or write an allocation sidecar.
use std::{fs::File, io::Read, path::PathBuf};

use chrono::Utc;
use mw_core::{
    allocations::{
        AllocationCounts, AllocationMutation, AllocationProvenance, AllocationStatus,
        AllocationStore, MAX_ALLOCATION_DOCUMENT_BYTES, MAX_ALLOCATION_ENTRIES,
    },
    config::AllocationsConfig,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[test]
#[ignore = "requires an explicit generated seed path and expected SHA-256"]
fn generated_seed_passes_actual_store_admission_without_granting_approval() {
    let path =
        PathBuf::from(std::env::var_os("MODELWARDEN_TEST_SEED_PATH").expect("seed path required"));
    assert!(path.is_absolute());
    let expected = std::env::var("MODELWARDEN_TEST_SEED_SHA256").expect("seed SHA-256 required");
    assert_eq!(expected.len(), 64);
    let mut bytes = Vec::new();
    File::open(path)
        .unwrap()
        .take((MAX_ALLOCATION_DOCUMENT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= MAX_ALLOCATION_DOCUMENT_BYTES);
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(sha256, expected);
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(document["seed_schema_version"], 1);
    let count = document["entries"].as_array().unwrap().len();
    assert!((1..=MAX_ALLOCATION_ENTRIES).contains(&count));
    let store = AllocationStore::new(AllocationsConfig {
        enabled: true,
        max_entries: MAX_ALLOCATION_ENTRIES,
        ..Default::default()
    })
    .unwrap();
    let now = Utc::now();
    let mutation = store
        .apply(0, AllocationMutation::Import { document }, now)
        .unwrap();
    let report = mutation.import.unwrap();
    assert_eq!((report.admitted, report.rejected), (count, 0));
    let snapshot = store.snapshot();
    assert_eq!(snapshot.document.entries.len(), count);
    for entry in &snapshot.document.entries {
        assert_eq!(entry.status, AllocationStatus::Pending);
        assert_eq!(entry.provenance, AllocationProvenance::HarvestConsensus);
        assert!(!entry.pinned);
        assert_eq!(entry.counts, AllocationCounts::default());
        assert!(entry.dual_gate.is_none());
        assert!(entry.lineage.is_empty());
        assert_eq!(entry.first_seen_at, now);
        assert_eq!(entry.last_seen_at, now);
        assert_eq!(entry.expires_at, Some(now + chrono::TimeDelta::days(30)));
    }
    let verdict_counts: std::collections::BTreeMap<_, usize> = snapshot
        .document
        .entries
        .iter()
        .fold(std::collections::BTreeMap::new(), |mut counts, entry| {
            *counts.entry(entry.verdict).or_default() += 1;
            counts
        });
    println!(
        "{}",
        json!({"seed_sha256":sha256,"admitted":count,"rejected":0,"all_pending":true,"verdict_counts":verdict_counts})
    );
}
