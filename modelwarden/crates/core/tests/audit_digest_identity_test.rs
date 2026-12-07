//! Signed digest identity for baseline evidence (audit daily-row cross-check).
//!
//! New digest-only envelopes bind the event's UUID into the signed entry hash,
//! so a stored daily row can be associated with its signed digest. Entries
//! written before that change keep their exact bytes, hashes and signatures.
//! These tests use only public APIs that exist before the change (the new
//! field is read as JSON), so they compile on both sides of it.
use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier, ChainedAuditEntry};
use mw_core::types::AuditEvent;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// A pre-change baseline captured as permanent bytes: two digest-only records
/// for the two daily rows below, signed with the inert seed `[37; 32]`.
/// Derived independently from the base-5ff064a4 envelope rules (see the cross-
/// check REPORT); `captured_legacy_baseline_still_verifies_byte_for_byte` must
/// pass on the pre-change tree. If it does not, the constants are wrong, not
/// the code: regenerate them with `capture_legacy_fixture_on_the_pre_change_tree`.
const LEGACY_ROWS: [&str; 2] = [
    r#"{"timestamp":"2026-10-01T12:00:01.000000+00:00","event_id":"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e1","session_id":"legacy-fixture-session","provider":"hook:claude-code","model":"hook:claude-code","tool_name":"Bash","tool_args_redacted":{"command":"echo legacy-fixture-1"},"heuristic_result":"none","final_action":"Allow","risk_level":"low","latency_ms":3,"wire_format":"hook","judge_attempt_count":0,"self_consistency_attempt_count":0}"#,
    r#"{"timestamp":"2026-10-01T12:00:02.000000+00:00","event_id":"6f1d2c3b-4a5e-4f60-8172-93a4b5c6d7e2","session_id":"legacy-fixture-session","provider":"hook:claude-code","model":"hook:claude-code","tool_name":"Bash","tool_args_redacted":{"command":"echo legacy-fixture-2"},"heuristic_result":"none","final_action":"Allow","risk_level":"low","latency_ms":3,"wire_format":"hook","judge_attempt_count":0,"self_consistency_attempt_count":0}"#,
];
const LEGACY_EVIDENCE: [&str; 2] = [
    r#"{"seq":1,"chain_id":"chain-1760000000","prev_hash":"genesis","timestamp":"1760000000","event":null,"event_hash":"6caee2fbf41414da4902fa880f7c0feaa16f500a93fe26d05e6cb60db4b84281","entry_hash":"414e2c3ff2631e89de51d2467c95578e25d470a1534634cc556ffadece306330","checkpoint_sig":"ebe48b8434c41507866627470c10bc699cc9a5ec6bde0d867bf9151517ccc13fae5dcea85fb9224bd41e802ddc073d8a5fc05bf7bd50ab814b4d93dfa5e74e07"}"#,
    r#"{"seq":2,"chain_id":"chain-1760000000","prev_hash":"414e2c3ff2631e89de51d2467c95578e25d470a1534634cc556ffadece306330","timestamp":"1760000001","event":null,"event_hash":"ea0d5492304b658d49782eaa13129de642af66f1ed4b1ae58cbe2b2e64bee350","entry_hash":"56c78151b8ab6dca2eb57762d77d38973e1d28df193571e578854e548d31335a","checkpoint_sig":"c423241258cecd5fc5b4f7ae12e987ede22f944dde269a499aef5cee1fd9da63ab2b1c233bca085416aab8024ea06672f0af1458effd18db57d73411ba3ef502"}"#,
];
const LEGACY_CANONICAL: [&str; 2] = [
    r#"{"chain_id":"chain-1760000000","event":null,"event_hash":"6caee2fbf41414da4902fa880f7c0feaa16f500a93fe26d05e6cb60db4b84281","prev_hash":"genesis","seq":1,"timestamp":"1760000000"}"#,
    r#"{"chain_id":"chain-1760000000","event":null,"event_hash":"ea0d5492304b658d49782eaa13129de642af66f1ed4b1ae58cbe2b2e64bee350","prev_hash":"414e2c3ff2631e89de51d2467c95578e25d470a1534634cc556ffadece306330","seq":2,"timestamp":"1760000001"}"#,
];
const LEGACY_VERIFYING_KEY_HEX: &str =
    "bed7d2ab668da3efad613998f06f7abf7875f3a6b7677a9f3ce947d77d7760a6";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[37; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn legacy_bytes() -> Vec<u8> {
    (LEGACY_EVIDENCE.join("\n") + "\n").into_bytes()
}

fn event() -> AuditEvent {
    AuditEvent {
        event_id: Uuid::parse_str("01234567-89ab-4cde-8f01-23456789abcd").unwrap(),
        timestamp: "2026-10-13T12:00:00Z".into(),
        session_id: "synthetic-digest-identity".into(),
        tool_name: "fixture-read".into(),
        tool_args_redacted: json!({"fixture_secret": "synthetic-private-marker"}),
        final_action: "Allow".into(),
        heuristic_result: "allow".into(),
        ..AuditEvent::default()
    }
}

fn snapshot(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    bytes
}

fn signed_digest(event: &impl serde::Serialize) -> ChainedAuditEntry {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let writer =
        AuditChainWriter::new_digest_only(&dir.path().join("evidence.jsonl"), key()).unwrap();
    let entry = writer.append(event).unwrap();
    let bytes = std::fs::read(dir.path().join("evidence.jsonl")).unwrap();
    assert!(
        ChainVerifier::verify_snapshot(&bytes, &key().verifying_key().to_bytes())
            .0
            .valid
    );
    entry
}

#[test]
fn digest_envelope_exposes_the_existing_audit_event_uuid_without_its_body() {
    let event = event();
    let entry = signed_digest(&event);
    let envelope = serde_json::to_value(&entry).unwrap();
    assert_eq!(envelope.get("event_id"), Some(&json!(event.event_id)));
    assert!(entry.event.is_null());
    assert!(entry.checkpoint_sig.is_some());
    assert!(entry.matches_event(&event));
    let text = serde_json::to_string(&envelope).unwrap();
    assert!(!text.contains("synthetic-private-marker"));
    assert!(!text.contains("fixture-read"));
}

#[test]
fn changed_digest_envelope_uuid_invalidates_the_signed_proof() {
    let entry = signed_digest(&event());
    let mut envelope = serde_json::to_value(&entry).unwrap();
    // Insert on today's legacy envelope too: old parsing silently ignores this
    // field and stays valid, which is the intended RED security assertion.
    envelope["event_id"] = json!("ffffffff-ffff-4fff-8fff-ffffffffffff");
    let original_signature = entry.checkpoint_sig.clone();
    let mut forged: ChainedAuditEntry = serde_json::from_value(envelope).unwrap();
    // Recompute only the publicly documented ENTRY hash. Do not copy the
    // event canonicalizer or re-sign.
    forged.entry_hash = hex(&Sha256::digest(forged.canonical_entry_string().as_bytes()));
    assert_eq!(forged.checkpoint_sig, original_signature);
    let (report, tip) = ChainVerifier::verify_snapshot(
        &snapshot(&serde_json::to_value(&forged).unwrap()),
        &key().verifying_key().to_bytes(),
    );
    assert!(
        !report.valid,
        "a recomputed entry hash cannot authenticate a changed lookup UUID"
    );
    assert!(tip.is_none());
}

#[test]
fn removing_digest_envelope_uuid_invalidates_the_signed_proof() {
    let entry = signed_digest(&event());
    let mut envelope = serde_json::to_value(&entry).unwrap();
    assert!(
        envelope
            .as_object_mut()
            .unwrap()
            .remove("event_id")
            .is_some(),
        "new digest envelope must contain its authenticated lookup UUID"
    );
    let (report, tip) =
        ChainVerifier::verify_snapshot(&snapshot(&envelope), &key().verifying_key().to_bytes());
    assert!(
        !report.valid,
        "removing the UUID cannot downgrade new proof to legacy"
    );
    assert!(tip.is_none());
}

#[test]
fn digest_commits_to_redacted_event_and_keeps_secret_out_of_envelope() {
    let event = event();
    let redacted = mw_core::redaction::redact_audit_event(&event, &["fixture_secret".into()]);
    assert_ne!(event.tool_args_redacted, redacted.tool_args_redacted);
    let entry = signed_digest(&redacted);
    assert!(entry.matches_event(&redacted));
    assert!(!entry.matches_event(&event));
    let envelope = serde_json::to_value(&entry).unwrap();
    assert_eq!(envelope.get("event_id"), Some(&json!(event.event_id)));
    assert!(envelope["event"].is_null());
    assert!(
        !serde_json::to_string(&envelope)
            .unwrap()
            .contains("synthetic-private-marker")
    );
}

#[test]
fn generic_no_id_digest_stays_legacy_readable_with_unchanged_canonical_fields() {
    // A generic event deliberately lacks event_id; no copied hash algorithm.
    let generic = json!({"fixture": "legacy-no-id", "value": 7});
    let entry = signed_digest(&generic);
    let envelope = serde_json::to_value(&entry).unwrap();
    assert!(
        envelope.get("event_id").is_none(),
        "omit None rather than write null"
    );
    let canonical: Value = serde_json::from_str(&entry.canonical_entry_string()).unwrap();
    assert!(canonical.get("event_id").is_none());
    assert_eq!(
        canonical,
        json!({
            "seq": entry.seq,
            "chain_id": entry.chain_id,
            "prev_hash": entry.prev_hash,
            "timestamp": entry.timestamp,
            "event_hash": entry.event_hash,
            "event": null
        })
    );
    let decoded: ChainedAuditEntry = serde_json::from_value(envelope.clone()).unwrap();
    assert_eq!(
        decoded.canonical_entry_string(),
        entry.canonical_entry_string()
    );
    assert!(decoded.matches_event(&generic));
    let (report, tip) =
        ChainVerifier::verify_snapshot(&snapshot(&envelope), &key().verifying_key().to_bytes());
    assert!(
        report.valid,
        "new reader must continue accepting old signed bytes"
    );
    assert_eq!(report.checkpoints_verified, 1);
    assert_eq!(tip, Some(entry));
}

#[test]
fn bounded_digest_rotation_reopen_retains_authenticated_uuid_and_event_digest() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("evidence.jsonl");
    let mut events = Vec::new();
    for index in 0..4 {
        let mut row = event();
        row.event_id = Uuid::from_u128(0x0123456789ab4cde8f0123456789abcd + index);
        row.tool_name = format!("fixture-tool-{index}");
        events.push(row);
    }
    for row in &events {
        // Reopen each time to exercise persisted mode/key/sequence recovery.
        // 2-segment compaction fires at 2 * 2 = 4 entries, compacting down to [3, 4].
        let writer = AuditChainWriter::new_bounded_digest_only(&path, key(), 2).unwrap();
        writer.append(row).unwrap();
        drop(writer);
    }
    let bytes = std::fs::read(&path).unwrap();
    let entries: Vec<ChainedAuditEntry> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
        vec![3, 4]
    );
    for (entry, row) in entries.iter().zip(&events[2..]) {
        let envelope = serde_json::to_value(entry).unwrap();
        assert_eq!(envelope.get("event_id"), Some(&json!(row.event_id)));
        assert!(entry.event.is_null());
        assert!(entry.checkpoint_sig.is_some());
        assert!(entry.matches_event(row));
        assert!(!entry.matches_event(&events[0]));
    }
    let (report, tip) = ChainVerifier::verify_snapshot(&bytes, &key().verifying_key().to_bytes());
    assert!(report.valid);
    assert_eq!(report.records_checked, 2);
    assert_eq!(report.checkpoints_verified, 2);
    assert_eq!(tip.unwrap().seq, 4);
}

/// GREEN guard on both sides of the change: the captured pre-change bytes
/// verify, re-serialize identically, keep the exact six-field canonical
/// envelope and match their stored rows, raw and typed.
#[test]
fn captured_legacy_baseline_still_verifies_byte_for_byte() {
    assert_eq!(
        hex(&key().verifying_key().to_bytes()),
        LEGACY_VERIFYING_KEY_HEX
    );
    let (report, tip) =
        ChainVerifier::verify_snapshot(&legacy_bytes(), &key().verifying_key().to_bytes());
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 2);
    assert_eq!(report.checkpoints_verified, 2);
    assert_eq!(tip.unwrap().seq, 2);
    for ((line, canonical), row) in LEGACY_EVIDENCE
        .iter()
        .zip(LEGACY_CANONICAL)
        .zip(LEGACY_ROWS)
    {
        let entry: ChainedAuditEntry = serde_json::from_str(line).unwrap();
        assert_eq!(
            serde_json::to_string(&entry).unwrap(),
            *line,
            "a reader must not add or drop envelope fields"
        );
        assert!(
            serde_json::to_value(&entry)
                .unwrap()
                .get("event_id")
                .is_none()
        );
        assert_eq!(entry.canonical_entry_string(), canonical);
        let raw: Value = serde_json::from_str(row).unwrap();
        assert!(entry.matches_event(&raw), "raw stored row digest");
        let typed: AuditEvent = serde_json::from_str(row).unwrap();
        assert!(entry.matches_event(&typed), "typed projection of the row");
    }
}

/// Mixed legacy/new chain with reopen and rotation: retained legacy records
/// keep their bytes, appended records bind their event IDs, and the whole
/// window still verifies.
#[test]
fn appending_to_the_captured_legacy_baseline_keeps_its_bytes_and_binds_new_ids() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let path = dir.path().join("evidence.jsonl");
    mw_core::sensitive_file::write_protected_file_sync(&path, &legacy_bytes()).unwrap();
    let mut appended = Vec::new();
    for index in 0..4u128 {
        // Reopen for each append: the legacy history is validated, then extended.
        // With 2 legacy records + 4 appended = 6 = 2 * 3, 2-segment compaction trims
        // down to the newest 3 entries (seq 4, 5, 6), while before compaction legacy
        // records retained their exact bytes.
        let writer = AuditChainWriter::new_bounded_digest_only(&path, key(), 3).unwrap();
        let mut row = event();
        row.event_id = Uuid::from_u128(0x0123456789ab4cde8f0123456789ab00 + index);
        let entry = writer.append(&row).unwrap();
        appended.push((entry, row));
        if index == 2 {
            // At 5 total entries (< 2 * 3), both legacy entries are still intact verbatim.
            let pre_text = std::fs::read_to_string(&path).unwrap();
            let pre_lines: Vec<&str> = pre_text.lines().collect();
            assert_eq!(pre_lines.len(), 5);
            assert_eq!(pre_lines[0], LEGACY_EVIDENCE[0]);
            assert_eq!(pre_lines[1], LEGACY_EVIDENCE[1]);
        }
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    // Bound 3: after reaching 2*3 = 6 entries, compacted down to 3 newest entries.
    assert_eq!(lines.len(), 3);
    for (line, (entry, row)) in lines.iter().zip(&appended[1..]) {
        let envelope: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            envelope.get("event_id"),
            Some(&json!(row.event_id)),
            "new records bind their event ID"
        );
        assert!(envelope["event"].is_null());
        assert_eq!(envelope["chain_id"], "chain-1760000000");
        assert!(entry.matches_event(row));
    }
    let (report, tip) =
        ChainVerifier::verify_snapshot(text.as_bytes(), &key().verifying_key().to_bytes());
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, 3);
    assert_eq!(report.checkpoints_verified, 3);
    assert_eq!(tip.unwrap().seq, 6);
}

/// Regenerates the legacy constants. Run only on a tree WITHOUT the signed
/// event_id change: `cargo test -p mw-core --test audit_digest_identity_test
/// -- --ignored --nocapture capture_legacy_fixture`. Timestamps and the chain
/// ID come from the writer's clock, so pasted output replaces all constants.
#[test]
#[ignore = "fixture capture helper; run only on the pre-change tree"]
fn capture_legacy_fixture_on_the_pre_change_tree() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let writer =
        AuditChainWriter::new_digest_only(&dir.path().join("evidence.jsonl"), key()).unwrap();
    for row in LEGACY_ROWS {
        let event: AuditEvent = serde_json::from_str(row).unwrap();
        let entry = writer.append(&event).unwrap();
        assert!(
            serde_json::to_value(&entry)
                .unwrap()
                .get("event_id")
                .is_none(),
            "this tree already writes event_id; capture on the pre-change tree"
        );
        println!("ROW {}", serde_json::to_string(&event).unwrap());
        println!("EVIDENCE {}", serde_json::to_string(&entry).unwrap());
        println!("CANONICAL {}", entry.canonical_entry_string());
    }
    println!("VERIFYING_KEY {}", hex(&key().verifying_key().to_bytes()));
}
