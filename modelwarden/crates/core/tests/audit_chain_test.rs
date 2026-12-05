use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier, ChainedAuditEntry};
use mw_core::types::AuditEvent;
use serde_json::{Value, json};
use std::fs;
use uuid::Uuid;

/// Audit-chain persistence requires the same private-directory contract as
/// production. Ordinary `tempfile` directories inherit the test process umask
/// and can therefore be too broad for the protected backend.
struct TempDir(tempfile::TempDir);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        mw_core::sensitive_file::private_test_tempdir().map(Self)
    }

    fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}

fn make_event(tool_name: &str, args: Value) -> AuditEvent {
    AuditEvent {
        allocation_id: None,
        allocation_displaced_flag_reason: None,
        allocation_observation_status: None,
        timestamp: "2026-05-04T12:00:00Z".into(),
        session_id: "sess-chain-001".into(),
        trace_id: None,
        event_id: Uuid::nil(),
        provider: "test-provider".into(),
        model: "test-model".into(),
        tool_name: tool_name.into(),
        tool_args_redacted: args,
        heuristic_result: "allow".into(),
        judge_result: Some("allow".into()),
        judge_reasoning: None,
        judge_concerns: None,
        judge_suggestions: None,
        chain_result: None,
        final_action: "Allow".into(),
        risk_level: "low".into(),
        latency_ms: 42,
        wire_format: String::new(),
        upstream_provider_name: String::new(),
        upstream_provider_endpoint: String::new(),
        upstream_model: String::new(),
        route_model: String::new(),
        judge_provider_name: None,
        judge_model: None,
        judge_endpoint: None,
        judge_attempt_count: 0,
        judge_latency_ms: None,
        judge_timeout_ms: None,
        judge_provider_count: None,
        decision_source: String::new(),
        judge_routing_reason: None,
        judge_skip_reason: None,
        ..Default::default()
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7_u8; 32])
}

fn read_entries(path: &std::path::Path) -> Vec<ChainedAuditEntry> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn test_basic_chain() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();

    let first = writer
        .append(&make_event("bash", json!({"command": "ls"})))
        .unwrap();
    let second = writer
        .append(&make_event("read_file", json!({"path": "Cargo.toml"})))
        .unwrap();

    assert_eq!(first.seq, 1);
    assert_eq!(first.prev_hash, "genesis");
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev_hash, first.entry_hash);
    assert_eq!(second.chain_id, first.chain_id);

    let entries = read_entries(&path);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
}

#[test]
fn test_tamper_detection() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let key = signing_key();
    let public_key = key.verifying_key().to_bytes();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();

    writer
        .append(&make_event("bash", json!({"command": "ls"})))
        .unwrap();
    writer
        .append(&make_event("read_file", json!({"path": "Cargo.toml"})))
        .unwrap();

    let mut lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    let original_hash = second["event_hash"].as_str().unwrap().to_owned();
    let flipped = if let Some(rest) = original_hash.strip_prefix('0') {
        format!("1{rest}")
    } else {
        format!("0{}", &original_hash[1..])
    };
    second["event_hash"] = serde_json::Value::String(flipped);
    lines[1] = serde_json::to_string(&second).unwrap();
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let report = ChainVerifier::verify(&path, &public_key);
    assert!(!report.valid);
    assert_eq!(report.first_invalid_seq, Some(2));
    assert_eq!(report.records_checked, 2);
}

#[test]
fn test_signed_checkpoint() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let key = signing_key();
    let public_key = key.verifying_key().to_bytes();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();

    writer.append(&make_event("one", json!({"n": 1}))).unwrap();
    let checkpoint = writer.append(&make_event("two", json!({"n": 2}))).unwrap();

    assert!(checkpoint.checkpoint_sig.is_some());
    let report = ChainVerifier::verify(&path, &public_key);
    assert!(report.valid);
    assert_eq!(report.records_checked, 2);
    assert_eq!(report.checkpoints_verified, 2);
}

#[test]
fn test_corrupt_trailing_line() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let key = signing_key();
    let public_key = key.verifying_key().to_bytes();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();

    writer
        .append(&make_event("bash", json!({"command": "ls"})))
        .unwrap();
    let mut content = fs::read_to_string(&path).unwrap();
    content.push_str("{incomplete trailing json");
    fs::write(&path, content).unwrap();

    let report = ChainVerifier::verify(&path, &public_key);
    assert_eq!(report.records_checked, 1);
    assert!(
        !report.valid,
        "a corrupt suffix must not be reported as a valid chain"
    );
    assert_eq!(report.trailing_corrupt_lines, 1);
}

#[test]
fn test_legacy_records_tolerated() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    mw_core::sensitive_file::write_sensitive_file_sync(
        &path,
        (serde_json::to_string(&json!({"timestamp": "legacy", "tool_name": "bash"})).unwrap()
            + "\n")
            .as_bytes(),
    )
    .unwrap();

    let key = signing_key();
    let public_key = key.verifying_key().to_bytes();
    let writer = AuditChainWriter::new_digest_only(&path, key).unwrap();
    writer
        .append(&make_event("read_file", json!({"path": "Cargo.toml"})))
        .unwrap();

    let report = ChainVerifier::verify(&path, &public_key);
    assert!(report.valid);
    assert_eq!(report.legacy_records, 1);
    assert_eq!(report.records_checked, 1);
}

#[test]
fn test_deterministic_serialization() {
    let event_a = make_event("bash", json!({"b": 2, "a": 1}));
    let event_b = make_event("bash", json!({"a": 1, "b": 2}));

    let first = ChainedAuditEntry::from_parts_for_test(
        7,
        "chain-1".into(),
        "previous".into(),
        "2026-05-04T12:00:00Z".into(),
        serde_json::to_value(event_a).unwrap(),
        None,
    );
    let second = ChainedAuditEntry::from_parts_for_test(
        7,
        "chain-1".into(),
        "previous".into(),
        "2026-05-04T12:00:00Z".into(),
        serde_json::to_value(event_b).unwrap(),
        None,
    );

    assert_eq!(first.event_hash, second.event_hash);
    assert_eq!(first.entry_hash, second.entry_hash);
    assert_eq!(
        first.canonical_entry_string(),
        second.canonical_entry_string()
    );
}

#[test]
fn independent_writers_serialize_one_chain() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let writers: Vec<_> = (0..8)
        .map(|_| AuditChainWriter::new_digest_only(&path, signing_key()).unwrap())
        .collect();

    std::thread::scope(|scope| {
        for (index, writer) in writers.into_iter().enumerate() {
            scope.spawn(move || {
                writer
                    .append(&make_event("tool", json!({"index": index})))
                    .unwrap();
            });
        }
    });

    let entries = read_entries(&path);
    assert_eq!(entries.len(), 8);
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry.seq, (index + 1) as u64);
        if index > 0 {
            assert_eq!(entry.prev_hash, entries[index - 1].entry_hash);
        }
    }
    let public_key = signing_key().verifying_key().to_bytes();
    assert!(ChainVerifier::verify(&path, &public_key).valid);
}

#[cfg(unix)]
#[test]
fn symlinked_parent_alias_is_rejected() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_dir = dir.path().join("real");
    let alias_dir = dir.path().join("alias");
    mw_core::sensitive_file::create_private_directory(&real_dir).unwrap();
    symlink(&real_dir, &alias_dir).unwrap();
    let real_path = real_dir.join("audit-chain.jsonl");
    let alias_path = alias_dir.join("audit-chain.jsonl");

    let first = AuditChainWriter::new_digest_only(&real_path, signing_key()).unwrap();
    assert_eq!(
        first.record_mode(),
        mw_core::audit_chain::AuditChainRecordMode::DigestOnly
    );
    assert_eq!(first.append(&make_event("one", json!({}))).unwrap().seq, 1);

    let error = match AuditChainWriter::new_digest_only(&alias_path, signing_key()) {
        Ok(_) => panic!("symlinked parent alias must be rejected"),
        Err(error) => error,
    };
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotADirectory
    ));
    assert_eq!(read_entries(&real_path).len(), 1);
}

#[test]
fn bounded_digest_chain_keeps_signed_evidence_without_event_history() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain-evidence.jsonl");
    let key = signing_key();
    for index in 0..5 {
        let writer = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 3).unwrap();
        writer
            .append(&make_event("tool", json!({"secret": index})))
            .unwrap();
    }

    let entries = read_entries(&path);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].seq, 3);
    assert_eq!(entries[2].seq, 5);
    assert!(entries.iter().all(|entry| entry.event.is_null()));
    assert!(entries.iter().all(|entry| entry.checkpoint_sig.is_some()));
    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(report.valid);
    assert_eq!(report.checkpoints_verified, 3);
}

#[test]
fn tampering_with_a_trimmed_digest_record_is_detected() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain-evidence.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 2).unwrap();
    writer.append(&make_event("one", json!({}))).unwrap();
    writer.append(&make_event("two", json!({}))).unwrap();
    writer.append(&make_event("three", json!({}))).unwrap();

    let mut lines: Vec<_> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut tampered: Value = serde_json::from_str(&lines[0]).unwrap();
    tampered["event_hash"] = Value::String("00".repeat(32));
    lines[0] = serde_json::to_string(&tampered).unwrap();
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(!report.valid);
    assert_eq!(report.first_invalid_seq, Some(2));
}

#[test]
fn malformed_existing_chain_fails_initialization() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    mw_core::sensitive_file::write_sensitive_file_sync(&path, b"{incomplete\n").unwrap();

    let error = match AuditChainWriter::new_digest_only(&path, signing_key()) {
        Ok(_) => panic!("malformed chain must fail initialization"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[cfg(unix)]
#[test]
fn unsafe_chain_permissions_are_rejected_for_loading_and_verification() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    fs::write(&path, b"{}\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let error = match AuditChainWriter::new_digest_only(&path, signing_key()) {
        Ok(_) => panic!("permissive audit chain must be rejected"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!ChainVerifier::verify(&path, &signing_key().verifying_key().to_bytes()).valid);
    assert_eq!(fs::read(&path).unwrap(), b"{}\n");
}

#[test]
fn append_io_failure_is_returned() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("audit-chain.jsonl");
    let writer = AuditChainWriter::new_digest_only(&path, signing_key()).unwrap();
    fs::remove_file(&path).unwrap_or_default();
    fs::create_dir(&path).unwrap();

    let error = writer.append(&make_event("tool", json!({}))).unwrap_err();
    // Each append first reads the chain's tail under the cross-process lock,
    // so the protected open refuses the directory before any write is tried.
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(path.is_dir());
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
}

#[test]
fn digest_only_evidence_commits_to_original_event_and_detects_substitution() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("evidence.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_digest_only(&path, key.clone()).unwrap();
    let original = make_event("bash", json!({"command":"echo original"}));
    let different = make_event("bash", json!({"command":"echo substituted"}));
    let first = writer.append(&original).unwrap();
    let second = writer.append(&different).unwrap();
    assert!(first.event.is_null());
    assert!(first.matches_event(&original));
    assert!(!first.matches_event(&different));
    assert_ne!(first.event_hash, second.event_hash);
    assert!(ChainVerifier::verify(&path, &key.verifying_key().to_bytes()).valid);
}

#[test]
fn failed_bounded_rewrite_keeps_previous_memory_state_for_retry() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("chain.jsonl");
    let saved_path = dir.path().join("saved.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 2).unwrap();
    writer.append(&json!({"n":1})).unwrap();
    writer.append(&json!({"n":2})).unwrap();
    fs::rename(&path, &saved_path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(writer.append(&json!({"n":3})).is_err());
    fs::remove_dir(&path).unwrap();
    fs::rename(&saved_path, &path).unwrap();
    let appended = writer.append(&json!({"n":4})).unwrap();
    assert_eq!(appended.seq, 3);
    assert!(appended.matches_event(&json!({"n":4})));
    assert!(ChainVerifier::verify(&path, &key.verifying_key().to_bytes()).valid);
}

#[test]
fn externally_pinned_checkpoint_detects_suffix_deletion() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("evidence.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_digest_only(&path, key.clone()).unwrap();
    writer.append(&json!({"n":1})).unwrap();
    let checkpoint = writer.append(&json!({"n":2})).unwrap();
    let public = key.verifying_key().to_bytes();
    assert!(ChainVerifier::verify_against_checkpoint(&path, &public, &checkpoint).valid);
    let content = fs::read_to_string(&path).unwrap();
    fs::write(&path, content.lines().next().unwrap().to_string() + "\n").unwrap();
    assert!(
        ChainVerifier::verify(&path, &public).valid,
        "an unpinned valid prefix is indistinguishable from the earlier complete log"
    );
    assert!(!ChainVerifier::verify_against_checkpoint(&path, &public, &checkpoint).valid);
}

#[test]
fn unsigned_genesis_cannot_anchor_a_forged_chain() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("chain.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_digest_only(&path, key.clone()).unwrap();
    writer.append(&json!({"n": 1})).unwrap();
    writer.append(&json!({"n": 2})).unwrap();

    let lines = read_entries(&path)
        .into_iter()
        .map(|entry| {
            let mut value = serde_json::to_value(entry).unwrap();
            value.as_object_mut().unwrap().remove("checkpoint_sig");
            serde_json::to_string(&value).unwrap()
        })
        .collect::<Vec<_>>();
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(!report.valid);
    assert_eq!(report.first_invalid_seq, Some(1));
}

#[test]
fn a_stripped_digest_checkpoint_fails_both_chain_and_external_pin() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("chain.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_digest_only(&path, key.clone()).unwrap();
    writer.append(&json!({"n": 1})).unwrap();
    let checkpoint = writer.append(&json!({"n": 2})).unwrap();
    let mut entries = read_entries(&path);
    entries[1].checkpoint_sig = None;
    fs::write(
        &path,
        entries
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    let public = key.verifying_key().to_bytes();
    assert!(!ChainVerifier::verify(&path, &public).valid);
    assert!(!ChainVerifier::verify_against_checkpoint(&path, &public, &checkpoint).valid);
}

#[test]
fn digest_only_records_require_signatures_after_rotation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("evidence.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 3).unwrap();
    writer.append(&json!({"n": 1})).unwrap();
    writer.append(&json!({"n": 2})).unwrap();
    let mut entries = read_entries(&path);
    entries[1].checkpoint_sig = None;
    fs::write(
        &path,
        entries
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n",
    )
    .unwrap();

    let report = ChainVerifier::verify(&path, &key.verifying_key().to_bytes());
    assert!(!report.valid);
    assert_eq!(report.first_invalid_seq, Some(2));
}

#[test]
fn missing_pinned_checkpoint_rejects_a_valid_rotated_suffix() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("evidence.jsonl");
    let key = signing_key();
    let writer = AuditChainWriter::new_bounded_digest_only(&path, key.clone(), 2).unwrap();
    let checkpoint = writer.append(&json!({"n": 1})).unwrap();
    writer.append(&json!({"n": 2})).unwrap();
    writer.append(&json!({"n": 3})).unwrap();

    let public = key.verifying_key().to_bytes();
    assert!(ChainVerifier::verify(&path, &public).valid);
    assert!(!ChainVerifier::verify_against_checkpoint(&path, &public, &checkpoint).valid);
}
