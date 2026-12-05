//! Legacy raw event fields remain digest evidence data, never typed lifecycle state.
use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{
    AuditChainWriter, ChainVerifier, canonical_event_digest, parse_raw_event_row,
};
use serde_json::json;
use uuid::Uuid;

#[test]
fn legacy_pending_raw_row_keeps_its_digest_and_signed_evidence_without_typed_deserialization() {
    let id = Uuid::from_u128(0xabc1);
    let bearer = "legacy-evidence-synthetic-bearer";
    let raw = json!({
        "event_id": id.to_string(), "timestamp": "2026-01-01T00:00:00Z",
        "session_id": "legacy-raw", "tool_name": "legacy-tool", "final_action": "Allow",
        "heuristic_result": "allow", "decision_source": "pipeline",
        "enforced_outcome": "pending_item_approval", "approval_token": bearer,
    });
    let bytes = serde_json::to_vec(&raw).unwrap();
    let (parsed, facts) = parse_raw_event_row(&bytes, 4096).unwrap();
    assert_eq!(parsed, raw);
    assert_eq!(facts.event_id, Some(id));
    assert_eq!(facts.digest, canonical_event_digest(&raw));
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = directory.path().join("audit_chain_evidence.jsonl");
    let key = SigningKey::from_bytes(&[19; 32]);
    let public_key = key.verifying_key().to_bytes();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();
    let stored = writer.append(&parsed).unwrap();
    assert!(stored.event.is_null());
    assert_eq!(stored.event_id, Some(id));
    assert_eq!(stored.event_hash, facts.digest);
    assert!(stored.matches_event(&raw));
    let evidence = std::fs::read(&path).unwrap();
    let text = std::str::from_utf8(&evidence).unwrap();
    assert!(!text.contains(bearer));
    assert!(!text.contains("pending_item_approval"));
    let (report, entries) = ChainVerifier::verify_snapshot_entries(&evidence, &public_key);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 1);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].event.is_null());
    assert!(entries[0].matches_event(&raw));
    let mut changed = raw.clone();
    changed["enforced_outcome"] = json!("future_unknown_outcome");
    assert!(!stored.matches_event(&changed));
    let mut forged = entries[0].clone();
    forged.event_hash = "00".repeat(32);
    let forged_bytes = serde_json::to_vec(&forged).unwrap();
    assert!(
        !ChainVerifier::verify_snapshot_entries(&forged_bytes, &public_key)
            .0
            .valid
    );
}
