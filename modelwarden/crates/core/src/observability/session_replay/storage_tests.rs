use super::{DiskOperation, SessionReplayStore, disk, tests::sample_entry};
use crate::sensitive_file::{create_private_directory, write_protected_file_sync};
use chrono::Local;
use std::{fs, io::Write};

fn write_sidecar(path: &std::path::Path, bytes: &[u8]) {
    write_protected_file_sync(path, bytes).expect("protected sidecar fixture");
}

fn contents(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn disk_budget_rotates_busy_day_prunes_oldest_and_keeps_newest_after_restart() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    let mut store = SessionReplayStore::persistent_with_budget(temp.path(), 7, 5000);
    for id in 0..200 {
        store.append(sample_entry(id));
        let bytes: u64 = contents(&dir)
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum();
        assert!(bytes <= 5000, "{id}: {bytes}");
    }
    assert!(
        store.storage_failures().is_empty(),
        "{:?}",
        store.storage_failures()
    );
    let inventory = disk::inventory(&dir).unwrap();
    assert!(inventory.files.len() > 1);
    assert!(inventory.files.iter().all(|file| file.sequence > 0));
    let restarted = SessionReplayStore::persistent_with_budget(temp.path(), 7, 5000);
    assert!(
        restarted.storage_failures().is_empty(),
        "{:?}",
        restarted.storage_failures()
    );
    assert_eq!(restarted.malformed_skipped(), 0);
    assert!(restarted.len() < 200);
    assert_eq!(restarted.list_sessions_owned(0, 1), vec![sample_entry(199)]);
    assert!(restarted.get_session_owned(sample_entry(0).id).is_none());
}

#[test]
fn disabling_byte_budget_keeps_new_captures_newer_than_existing_segments() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut capped = SessionReplayStore::persistent_with_budget(temp.path(), 7, 5000);
    for id in 0..6 {
        capped.append(sample_entry(id));
    }
    assert!(
        capped.storage_failures().is_empty(),
        "{:?}",
        capped.storage_failures()
    );
    assert!(
        disk::inventory(&temp.path().join("session-replay"))
            .unwrap()
            .files
            .iter()
            .any(|file| file.sequence > 0)
    );
    let mut unlimited = SessionReplayStore::persistent(temp.path(), 7);
    for id in 6..606 {
        unlimited.append(sample_entry(id));
    }
    assert!(
        unlimited.storage_failures().is_empty(),
        "{:?}",
        unlimited.storage_failures()
    );
    let restarted = SessionReplayStore::persistent(temp.path(), 7);
    assert!(
        restarted.storage_failures().is_empty(),
        "{:?}",
        restarted.storage_failures()
    );
    assert_eq!(restarted.malformed_skipped(), 0);
    assert_eq!(
        restarted.list_sessions_owned(0, 500),
        (106..606).rev().map(sample_entry).collect::<Vec<_>>()
    );
}

/// A write failure is recorded with its operation and error text even though
/// the once-a-day log latch suppresses the second one, and the capture stays
/// in memory.
#[test]
fn a_failed_append_is_recorded_with_its_operation_and_error() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    let mut store = SessionReplayStore::persistent(temp.path(), 7);
    store.append(sample_entry(0));
    let append_path = disk::inventory(&dir)
        .unwrap()
        .files
        .last()
        .expect("the first append wrote a sidecar")
        .path
        .clone();
    // A directory at the append target makes the next open fail without
    // touching any permission bits.
    fs::remove_file(&append_path).unwrap();
    fs::create_dir(&append_path).unwrap();

    store.append(sample_entry(1));

    assert_eq!(
        store.list_sessions_owned(0, 2),
        vec![sample_entry(1), sample_entry(0)],
        "a failed write must not lose the in-memory capture"
    );
    let failures = store.storage_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0].0, DiskOperation::Write);
    assert!(
        !failures[0].2.trim().is_empty(),
        "the recorded error names the failure: {failures:?}"
    );

    store.append(sample_entry(2));

    assert_eq!(
        store.storage_failures().len(),
        2,
        "the once-a-day latch must not hide a failure from the record: {:?}",
        store.storage_failures()
    );
    assert_eq!(
        store.list_sessions_owned(0, 3),
        vec![sample_entry(2), sample_entry(1), sample_entry(0)]
    );
}

#[test]
fn segmented_and_legacy_files_hydrate_only_newest_500_in_correct_order() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut legacy = SessionReplayStore::persistent(temp.path(), 7);
    for id in 0..800 {
        legacy.append(sample_entry(id));
    }
    let mut segmented = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1024 * 1024);
    for id in 800..1300 {
        segmented.append(sample_entry(id));
    }
    let inventory = disk::inventory(&temp.path().join("session-replay")).unwrap();
    assert!(inventory.files.iter().any(|file| file.sequence == 0));
    assert!(inventory.files.iter().any(|file| file.sequence > 0));
    let restarted = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1024 * 1024);
    assert_eq!(restarted.len(), 500);
    assert_eq!(
        restarted.list_sessions_owned(0, 500),
        (800..1300).rev().map(sample_entry).collect::<Vec<_>>()
    );
}

#[test]
fn future_history_blocks_budget_pruning_and_append_without_losing_memory_capture() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    create_private_directory(&dir).unwrap();
    let today = Local::now().date_naive();
    for day in [today.pred_opt().unwrap(), today.succ_opt().unwrap()] {
        write_sidecar(
            &dir.join(format!("session-replay-{day}.jsonl")),
            format!("{}\n", serde_json::to_string(&sample_entry(1)).unwrap()).as_bytes(),
        );
    }
    let before = contents(&dir);
    let mut store = SessionReplayStore::persistent_with_budget(temp.path(), 7, 100);
    store.append(sample_entry(99));
    assert_eq!(contents(&dir), before);
    assert_eq!(store.list_sessions_owned(0, 1), vec![sample_entry(99)]);
}

#[test]
fn unrelated_bytes_do_not_trigger_destructive_futile_cleanup() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut initial = SessionReplayStore::persistent(temp.path(), 7);
    initial.append(sample_entry(1));
    let dir = temp.path().join("session-replay");
    fs::write(dir.join("keep.backup"), vec![b'x'; 5000]).unwrap();
    let before = contents(&dir);
    let mut capped = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1000);
    capped.append(sample_entry(2));
    assert_eq!(contents(&dir), before);
    assert_eq!(capped.list_sessions_owned(0, 1), vec![sample_entry(2)]);
}

#[test]
fn a_budget_refusal_is_reported_until_a_write_fits_again() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut unlimited = SessionReplayStore::persistent(temp.path(), 7);
    unlimited.append(sample_entry(1));
    assert!(!unlimited.disk_budget_refused());
    let unrelated = temp.path().join("session-replay").join("keep.backup");
    fs::write(&unrelated, vec![b'x'; 5000]).unwrap();
    let mut capped = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1000);
    assert!(capped.disk_budget_refused(), "the startup prune is refused");
    capped.append(sample_entry(2));
    assert!(capped.disk_budget_refused(), "the write is refused");
    fs::remove_file(&unrelated).unwrap();
    capped.append(sample_entry(3));
    assert!(!capped.disk_budget_refused(), "the next write fits");
    let restarted = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1000);
    assert!(!restarted.disk_budget_refused());
    assert_eq!(restarted.list_sessions_owned(0, 1), vec![sample_entry(3)]);
}

#[test]
fn startup_budget_and_zero_day_retention_prune_legacy_and_numbered_files() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    create_private_directory(&dir).unwrap();
    let today = Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let record = format!("{}\n", serde_json::to_string(&sample_entry(1)).unwrap());
    for name in [
        format!("session-replay-{yesterday}.jsonl"),
        format!("session-replay-{yesterday}-000001.jsonl"),
        format!("session-replay-{today}.jsonl"),
    ] {
        write_sidecar(&dir.join(name), record.as_bytes());
    }
    let capped = SessionReplayStore::persistent_with_budget(temp.path(), 7, record.len() as u64);
    assert_eq!(contents(&dir).len(), 1);
    assert_eq!(capped.len(), 1);
    let old_segment = dir.join(format!("session-replay-{yesterday}-000002.jsonl"));
    write_sidecar(&old_segment, record.as_bytes());
    let today_only = SessionReplayStore::persistent(temp.path(), 0);
    assert!(!old_segment.exists());
    assert_eq!(today_only.len(), 1);
}

#[test]
fn legacy_large_records_remain_readable_and_corrupt_lines_do_not_hide_following_records() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let path = temp.path().join("records.jsonl");
    let mut large = sample_entry(2);
    large.model = "x".repeat(4 * 1024 * 1024 + 10);
    let mut bytes = Vec::new();
    writeln!(bytes, "{}", serde_json::to_string(&large).unwrap()).unwrap();
    bytes.extend_from_slice(b"{not-json}\n");
    writeln!(
        bytes,
        "{}",
        serde_json::to_string(&sample_entry(3)).unwrap()
    )
    .unwrap();
    write_sidecar(&path, &bytes);
    let mut entries = Vec::new();
    let summary = disk::read_entries(&path, |entry| entries.push(entry)).unwrap();
    assert_eq!(summary.malformed, 1);
    assert_eq!(entries, vec![large, sample_entry(3)]);
}

#[cfg(unix)]
#[test]
fn replay_never_follows_a_sidecar_symlink_for_read_append_or_prune() {
    use std::os::unix::fs::symlink;
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let outside = temp.path().join("outside.jsonl");
    fs::write(&outside, b"preserve this unrelated data").unwrap();
    let dir = temp.path().join("session-replay");
    create_private_directory(&dir).unwrap();
    let path = dir.join(format!(
        "session-replay-{}.jsonl",
        Local::now().date_naive()
    ));
    symlink(&outside, &path).unwrap();
    let mut store = SessionReplayStore::persistent_with_budget(temp.path(), 7, 1024);
    store.append(sample_entry(1));
    assert_eq!(fs::read(&outside).unwrap(), b"preserve this unrelated data");
    assert!(fs::symlink_metadata(path).unwrap().file_type().is_symlink());
    assert_eq!(store.list_sessions_owned(0, 1), vec![sample_entry(1)]);
}

#[cfg(unix)]
#[test]
fn replay_rejects_sidecar_with_unsafe_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    create_private_directory(&dir).unwrap();
    let path = dir.join(format!(
        "session-replay-{}.jsonl",
        Local::now().date_naive()
    ));
    write_sidecar(
        &path,
        format!("{}\n", serde_json::to_string(&sample_entry(1)).unwrap()).as_bytes(),
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let error = disk::read_entries(&path, |_| {}).expect_err("unsafe sidecar rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

fn large_entry(id: u64, reply_bytes: usize) -> super::ReplayEntry {
    let mut entry = sample_entry(id);
    entry.response_body_redacted = serde_json::Value::String("r".repeat(reply_bytes));
    entry
}

fn stored(temp: &std::path::Path) -> Vec<super::ReplayEntry> {
    let restarted = SessionReplayStore::persistent(temp, 7);
    restarted.list_sessions_owned(0, 500)
}

#[test]
fn the_record_limit_decides_which_bodies_reach_disk_and_zero_keeps_them_all() {
    let cut = serde_json::json!({"replay_truncated": true});
    // The default keeps the historical 256 KiB.
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7);
    assert_eq!(store.max_record_bytes(), 256 * 1024);
    store.append(large_entry(1, 200 * 1024));
    store.append(large_entry(2, 300 * 1024));
    let kept = stored(temp.path());
    assert_eq!(
        kept[1].response_body_redacted.as_str().map(str::len),
        Some(200 * 1024)
    );
    assert_eq!(kept[0].response_body_redacted, cut);
    // A smaller limit cuts what the default kept; memory still holds the whole record.
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7).with_record_limit(64 * 1024);
    store.append(large_entry(3, 100 * 1024));
    assert_eq!(
        store
            .get_session_owned(large_entry(3, 0).id)
            .unwrap()
            .response_body_redacted,
        large_entry(3, 100 * 1024).response_body_redacted
    );
    assert_eq!(stored(temp.path())[0].response_body_redacted, cut);
    // No limit keeps a record of several megabytes whole, and it reads back.
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7).with_record_limit(0);
    store.append(large_entry(4, 3 * 1024 * 1024));
    assert!(
        store.storage_failures().is_empty(),
        "{:?}",
        store.storage_failures()
    );
    assert_eq!(
        stored(temp.path())[0]
            .response_body_redacted
            .as_str()
            .map(str::len),
        Some(3 * 1024 * 1024)
    );
    assert_eq!(store.persistence_settings().max_record_bytes, 0);
}

#[test]
fn no_limit_with_a_disk_budget_refuses_one_oversized_record_without_pruning_history() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store =
        SessionReplayStore::persistent_with_budget(temp.path(), 7, 20_000).with_record_limit(0);
    for id in 1..=3 {
        store.append(sample_entry(id));
    }
    assert!(!store.disk_budget_refused());
    // One record larger than the whole budget is refused; nothing older is pruned to make room.
    store.append(large_entry(4, 50_000));
    assert!(store.disk_budget_refused());
    assert!(
        store.storage_failures().is_empty(),
        "{:?}",
        store.storage_failures()
    );
    assert_eq!(
        stored(temp.path())
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        [3, 2, 1].map(|id| sample_entry(id).id)
    );
    assert!(
        store.get_session_owned(large_entry(4, 0).id).is_some(),
        "kept in memory"
    );
    // The refusal does not latch: the next record that fits is written and clears it.
    store.append(sample_entry(5));
    assert!(!store.disk_budget_refused());
    assert_eq!(stored(temp.path())[0].id, sample_entry(5).id);
}

/// A streamed reply of many small deltas: large as stored, small once assembled.
fn streamed_reply(deltas: usize) -> serde_json::Value {
    let mut text = String::new();
    for _ in 0..deltas {
        let event = serde_json::json!({"choices": [{"index": 0, "delta": {"content": "ab"}}]});
        text.push_str(&format!("data: {event}\n\n"));
    }
    let last = serde_json::json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]});
    text.push_str(&format!("data: {last}\n\ndata: [DONE]\n\n"));
    serde_json::Value::String(text)
}

fn with_capture(mut entry: super::ReplayEntry) -> super::ReplayEntry {
    entry.client_capture = Some(super::ClientReplayCapture {
        wire_format: "openai".into(),
        completion: "complete".into(),
        response_bytes: 1,
        response_body_omitted: false,
        safety_bypass_reason: None,
    });
    entry
}

#[test]
fn an_oversized_request_no_longer_drops_a_small_reply_from_disk() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7);
    let mut entry = with_capture(sample_entry(1));
    entry.request_body_redacted =
        serde_json::json!({"messages": [{"role": "user", "content": "q".repeat(300 * 1024)}]});
    store.append(entry.clone());
    let kept = &stored(temp.path())[0];
    assert_eq!(
        kept.request_body_redacted,
        serde_json::json!({"replay_truncated": true})
    );
    assert_eq!(kept.response_body_redacted, entry.response_body_redacted);
    assert!(!kept.client_capture.as_ref().unwrap().response_body_omitted);
}

#[test]
fn an_oversized_stream_keeps_the_request_and_a_derived_reply_on_disk_and_the_receipt_in_memory() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7);
    let mut entry = with_capture(sample_entry(1));
    entry.response_body_redacted = streamed_reply(8000);
    assert!(entry.response_body_redacted.as_str().unwrap().len() > 256 * 1024);
    store.append(entry.clone());
    // Memory keeps the reply exactly as captured.
    assert_eq!(store.get_session_owned(entry.id), Some(entry.clone()));
    let kept = &stored(temp.path())[0];
    assert_eq!(kept.request_body_redacted, entry.request_body_redacted);
    let body = &kept.response_body_redacted;
    assert_eq!(body["replay_truncated"], true);
    let assembled = &body["replay_assembled"];
    assert_eq!(assembled["text"], "ab".repeat(8000));
    assert_eq!(assembled["finish_reason"], "stop");
    assert!(
        assembled["derived"]
            .as_str()
            .unwrap()
            .starts_with("Derived")
    );
    assert!(kept.client_capture.as_ref().unwrap().response_body_omitted);
}

#[test]
fn when_both_bodies_are_large_the_disk_keeps_the_derived_reply_alone_within_the_limit() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let mut store = SessionReplayStore::persistent(temp.path(), 7)
        .with_redact_keys(vec!["deploy_phrase".into()]);
    let mut entry = sample_entry(1);
    entry.request_body_redacted =
        serde_json::json!({"messages": [{"role": "user", "content": "q".repeat(300 * 1024)}]});
    let mut text = streamed_reply(8000).as_str().unwrap().to_owned();
    // A tool call whose arguments only become an object (with a configured secret key) once joined.
    // Streams send the name once, then argument pieces.
    let first = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [
        {"index": 0, "id": "call-1", "function": {"name": "deploy", "arguments": r#"{"deploy_phr"#}}]}}]});
    let second = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [
        {"index": 0, "function": {"arguments": r#"ase":"open sesame"}"#}}]}}]});
    text = format!("data: {first}\n\ndata: {second}\n\n{text}");
    entry.response_body_redacted = serde_json::Value::String(text);
    store.append(entry);
    let dir = temp.path().join("session-replay");
    let line_bytes: usize = contents(&dir).iter().map(|(_, bytes)| bytes.len()).sum();
    assert!(line_bytes <= 256 * 1024 + 1, "{line_bytes}");
    let kept = &stored(temp.path())[0];
    assert_eq!(
        kept.request_body_redacted,
        serde_json::json!({"replay_truncated": true})
    );
    let assembled = &kept.response_body_redacted["replay_assembled"];
    assert_eq!(assembled["tool_calls"][0]["name"], "deploy");
    assert_ne!(
        assembled["tool_calls"][0]["arguments"]["deploy_phrase"],
        "open sesame"
    );
    assert!(!serde_json::to_string(kept).unwrap().contains("open sesame"));
}
