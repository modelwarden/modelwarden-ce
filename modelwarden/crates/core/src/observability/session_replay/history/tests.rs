use super::*;
use crate::observability::session_replay::{SessionReplayStore, tests::sample_entry};
use std::fs::{self, File, OpenOptions};
use std::io::Write;

fn write_entries(path: &std::path::Path, entries: impl IntoIterator<Item = ReplayEntry>) {
    let mut bytes = Vec::new();
    for entry in entries {
        serde_json::to_writer(&mut bytes, &entry).unwrap();
        bytes.push(b'\n');
    }
    crate::sensitive_file::write_protected_file_sync(path, &bytes).unwrap();
}

fn fixture(count: u64) -> (tempfile::TempDir, SessionReplayStore, PathBuf, PathBuf) {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    crate::sensitive_file::create_private_directory(&dir).unwrap();
    let today = chrono::Local::now().date_naive();
    let legacy = dir.join(format!("session-replay-{today}.jsonl"));
    let segment = dir.join(format!("session-replay-{today}-000001.jsonl"));
    write_entries(&legacy, (0..count / 2).map(sample_entry));
    write_entries(&segment, (count / 2..count).map(sample_entry));
    let store = SessionReplayStore::persistent(temp.path(), 7);
    (temp, store, legacy, segment)
}

fn page(start: usize, limit: usize, oldest_first: bool) -> ReplayHistoryPageRequest {
    ReplayHistoryPageRequest {
        start,
        limit,
        oldest_first,
    }
}

#[test]
fn retained_history_spills_and_pages_beyond_memory_in_both_orders() {
    let (_temp, store, _, _) = fixture(1300);
    assert_eq!(store.len(), 500);
    assert!(store.get_session_owned(sample_entry(17).id).is_none());
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    for (oldest, start, expected) in [
        (true, 0, (0..50).collect::<Vec<u64>>()),
        (true, 700, (700..750).collect()),
        (false, 800, (450..500).rev().collect()),
        (false, 1290, (0..10).rev().collect()),
        (true, 1300, vec![]),
        (false, usize::MAX, vec![]),
    ] {
        let result = snapshot
            .page_with_run_size(page(start, 50, oldest), |_| true, &cancel, 17)
            .unwrap();
        assert_eq!(result.total, 1300);
        assert_eq!(result.filtered_total, 1300);
        assert_eq!(result.malformed, 0);
        assert_eq!(result.scanned_files, 2);
        assert!(
            result.sort_spills > 100,
            "exercise multiple merge levels in both sorts"
        );
        assert_eq!(
            result.sessions,
            expected.into_iter().map(sample_entry).collect::<Vec<_>>()
        );
    }
    let (entry, malformed) = snapshot.find(sample_entry(17).id, &cancel).unwrap();
    assert_eq!(entry, Some(sample_entry(17)));
    assert_eq!(malformed, 0);
    assert_eq!(
        snapshot.find(sample_entry(2000).id, &cancel).unwrap(),
        (None, 0)
    );
}

#[test]
fn disk_only_filters_and_payloads_are_independent_of_recent_autocomplete() {
    let (_temp, store, legacy, _) = fixture(1300);
    let mut canary = sample_entry(17);
    canary.provider = "old-provider-only".into();
    canary.request_body_redacted = serde_json::json!({"text": "old payload only"});
    canary
        .tool_calls
        .push(crate::observability::ReplayToolCall {
            name: "old-tool".into(),
            arguments_redacted: serde_json::json!({"file":"old-file"}),
            decision: crate::observability::ReplayDecision::Deny,
            reason: Some("historical reason".into()),
            latency_ms: 2,
        });
    write_entries(
        &legacy,
        (0..650).map(|id| {
            if id == 17 {
                canary.clone()
            } else {
                sample_entry(id)
            }
        }),
    );
    let snapshot = store.history_snapshot();
    assert!(
        snapshot
            .recent_entries()
            .iter()
            .all(|entry| entry.provider != canary.provider)
    );
    let result = snapshot
        .page_with_run_size(
            page(0, 50, false),
            |entry| {
                entry.timestamp_ms == 1017
                    && entry.provider == "old-provider-only"
                    && entry.tool_calls.iter().any(|tool| tool.name == "old-tool")
                    && entry.request_body_redacted["text"] == "old payload only"
            },
            &ReplayQueryCancellation::default(),
            13,
        )
        .unwrap();
    assert_eq!(result.total, 1300);
    assert_eq!(result.filtered_total, 1);
    assert_eq!(result.sessions, vec![canary]);
}

#[test]
fn deduplication_precedes_filtering_and_memory_overrides_latest_disk_copy() {
    let (_temp, mut store, legacy, segment) = fixture(1300);
    // Duplicate the same disk ID in a newer file and again in a newer line.
    let mut old = sample_entry(10);
    old.provider = "obsolete".into();
    let mut latest = old.clone();
    latest.provider = "latest".into();
    let mut file = OpenOptions::new().append(true).open(segment).unwrap();
    writeln!(file, "{}", serde_json::to_string(&old).unwrap()).unwrap();
    writeln!(file, "{}", serde_json::to_string(&latest).unwrap()).unwrap();
    // Another duplicate remains superseded by a recent memory entry.
    let mut memory = sample_entry(1299);
    memory.provider = "memory".into();
    store.inner.push_back(memory.clone());
    let mut file = OpenOptions::new().append(true).open(legacy).unwrap();
    writeln!(
        file,
        "{}",
        serde_json::to_string(&sample_entry(1299)).unwrap()
    )
    .unwrap();
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    let obsolete = snapshot
        .page_with_run_size(
            page(0, 50, true),
            |entry| entry.provider == "obsolete",
            &cancel,
            11,
        )
        .unwrap();
    assert_eq!((obsolete.total, obsolete.filtered_total), (1300, 0));
    let matches = snapshot
        .page_with_run_size(
            page(0, 50, true),
            |entry| entry.provider == "memory" || entry.provider == "latest",
            &cancel,
            11,
        )
        .unwrap();
    assert_eq!(matches.sessions, vec![latest.clone(), memory.clone()]);
    assert_eq!(snapshot.find(latest.id, &cancel).unwrap().0, Some(latest));
    assert_eq!(snapshot.find(memory.id, &cancel).unwrap().0, Some(memory));
}

#[test]
fn timestamp_ties_are_stable_across_spill_threshold_and_sort_order() {
    let (_temp, store, legacy, segment) = fixture(20);
    let entries: Vec<_> = (0..100)
        .rev()
        .map(|id| ReplayEntry {
            timestamp_ms: 42,
            ..sample_entry(id)
        })
        .collect();
    write_entries(&legacy, entries[..50].iter().cloned());
    write_entries(&segment, entries[50..].iter().cloned());
    let snapshot = ReplayHistorySnapshot::new(vec![], store.persist_dir.clone());
    let cancel = ReplayQueryCancellation::default();
    for oldest in [false, true] {
        let spilled = snapshot
            .page_with_run_size(page(25, 30, oldest), |_| true, &cancel, 3)
            .unwrap();
        let memory = snapshot
            .page_with_run_size(page(25, 30, oldest), |_| true, &cancel, 1000)
            .unwrap();
        assert!(spilled.sort_spills > 0);
        assert_eq!(memory.sort_spills, 0);
        assert_eq!(spilled.sessions, memory.sessions);
        assert_eq!(
            spilled
                .sessions
                .iter()
                .map(|entry| entry.id)
                .collect::<Vec<_>>(),
            (25..55).map(|id| sample_entry(id).id).collect::<Vec<_>>()
        );
    }
}

#[test]
fn malformed_and_large_legacy_records_are_reported_without_hiding_valid_history() {
    let (_temp, store, legacy, _) = fixture(1300);
    let mut large = sample_entry(5);
    large.request_body_redacted = serde_json::json!({"legacy": "x".repeat(5 * 1024 * 1024)});
    write_entries(&legacy, [large.clone()]);
    let mut file = OpenOptions::new().append(true).open(legacy).unwrap();
    file.write_all(b" \n{broken\n").unwrap();
    write!(file, "{}", serde_json::to_string(&sample_entry(7)).unwrap()).unwrap();
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    let result = snapshot.page(page(0, 1, true), |_| true, &cancel).unwrap();
    assert_eq!(
        (result.total, result.filtered_total, result.malformed),
        (652, 652, 1)
    );
    assert_eq!(result.sessions, vec![large.clone()]);
    assert_eq!(snapshot.find(large.id, &cancel).unwrap(), (Some(large), 1));
    assert_eq!(
        snapshot.find(sample_entry(7).id, &cancel).unwrap(),
        (Some(sample_entry(7)), 1)
    );
}

#[test]
fn append_after_file_snapshot_is_excluded_until_next_query() {
    let (_temp, store, _, segment) = fixture(1300);
    let snapshot = store.history_snapshot();
    let mut appended = false;
    let cancel = ReplayQueryCancellation::default();
    let result = snapshot
        .page_with_run_size(
            page(0, 1, false),
            |_| {
                if !appended {
                    let mut file = OpenOptions::new().append(true).open(&segment).unwrap();
                    writeln!(
                        file,
                        "{}",
                        serde_json::to_string(&sample_entry(2000)).unwrap()
                    )
                    .unwrap();
                    appended = true;
                }
                true
            },
            &cancel,
            17,
        )
        .unwrap();
    assert_eq!(result.total, 1300);
    assert_eq!(result.sessions, vec![sample_entry(1299)]);
    let next = snapshot.page(page(0, 1, false), |_| true, &cancel).unwrap();
    assert_eq!(next.total, 1301);
    assert_eq!(next.sessions, vec![sample_entry(2000)]);
}

#[test]
fn concurrent_retention_replacement_or_truncation_never_returns_partial_success() {
    for mode in ["remove", "replace", "truncate"] {
        let (_temp, store, legacy, _) = fixture(1300);
        let mut changed = false;
        let result = store.history_snapshot().page_with_run_size(
            page(0, 2, false),
            |_| {
                if !changed {
                    match mode {
                        "remove" => fs::remove_file(&legacy).unwrap(),
                        "replace" => {
                            let replacement = legacy.with_extension("replacement");
                            let bytes = fs::read(&legacy).unwrap();
                            crate::sensitive_file::write_protected_file_sync(&replacement, &bytes)
                                .unwrap();
                            fs::rename(replacement, &legacy).unwrap();
                        }
                        _ => File::create(&legacy).unwrap().set_len(0).unwrap(),
                    }
                    changed = true;
                }
                true
            },
            &ReplayQueryCancellation::default(),
            17,
        );
        assert!(
            matches!(result, Err(ReplayHistoryError::Changed)),
            "{mode}: {result:?}"
        );
    }
}

#[test]
fn selected_record_digest_detects_prefix_rewrite_disguised_by_append() {
    let (_temp, store, legacy, _) = fixture(1300);
    let mut rewritten = false;
    let result = store.history_snapshot().page_with_run_size(
        page(0, 1, true),
        |_| {
            if !rewritten {
                let original = fs::read_to_string(&legacy).unwrap();
                let mut changed = original.replacen("hello", "hallo", 1);
                assert_eq!(changed.len(), original.len());
                changed.push('\n'); // Growing length alone cannot establish prefix identity.
                fs::write(&legacy, changed).unwrap();
                rewritten = true;
            }
            true
        },
        &ReplayQueryCancellation::default(),
        17,
    );
    assert!(
        matches!(result, Err(ReplayHistoryError::Changed)),
        "{result:?}"
    );
}

#[test]
fn cancelled_queries_stop_before_sources_and_during_scanning_or_merge() {
    let (_temp, store, _, _) = fixture(1300);
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    cancel.cancel();
    assert!(matches!(
        snapshot.page(page(0, 1, false), |_| panic!("must not evaluate"), &cancel),
        Err(ReplayHistoryError::Cancelled)
    ));
    assert!(matches!(
        snapshot.find(sample_entry(2).id, &cancel),
        Err(ReplayHistoryError::Cancelled)
    ));
    let cancel = ReplayQueryCancellation::default();
    let mut visited = 0;
    let result = snapshot.page_with_run_size(
        page(0, 1, false),
        |_| {
            visited += 1;
            if visited == 30 {
                cancel.cancel();
            }
            true
        },
        &cancel,
        3,
    );
    assert_eq!(visited, 30);
    assert!(matches!(result, Err(ReplayHistoryError::Cancelled)));
    // Cancel a sorter with live anonymous run handles; finish must fail and drop
    // the runs, rather than returning previously accumulated partial records.
    let cancel = ReplayQueryCancellation::default();
    let mut sorter = Sorter::new(SortOrder::Identity, 2);
    for id in 0..10 {
        sorter
            .push(
                Record {
                    id: *sample_entry(id).id.as_bytes(),
                    timestamp: 0,
                    source: 0,
                    offset: id,
                    bytes: 1,
                    digest: [0; 32],
                    matches: true,
                },
                &cancel,
            )
            .unwrap();
    }
    cancel.cancel();
    assert!(matches!(
        sorter.finish(&cancel),
        Err(ReplayHistoryError::Cancelled)
    ));
}

#[test]
fn memory_only_queries_have_no_disk_requirement_and_enforce_page_size() {
    let mut store = SessionReplayStore::new();
    for id in 0..300 {
        store.append(sample_entry(id));
    }
    let snapshot = store.history_snapshot();
    assert!(!snapshot.is_persistent());
    let cancel = ReplayQueryCancellation::default();
    let result = snapshot
        .page(page(0, usize::MAX, false), |_| true, &cancel)
        .unwrap();
    assert_eq!(result.scanned_files, 0);
    assert_eq!(result.sessions.len(), 200);
    let result = snapshot.page(page(0, 0, true), |_| true, &cancel).unwrap();
    assert_eq!(
        (result.total, result.filtered_total, result.sessions.len()),
        (300, 300, 0)
    );
}

#[test]
fn directory_io_failure_is_distinct_from_empty_missing_directory() {
    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let bad = temp.path().join("not-a-directory");
    fs::write(&bad, b"not a directory").unwrap();
    let cancel = ReplayQueryCancellation::default();
    let snapshot = ReplayHistorySnapshot::new(vec![], Some(bad));
    assert!(matches!(
        snapshot.page(page(0, 1, false), |_| true, &cancel),
        Err(ReplayHistoryError::Io(_))
    ));
    let snapshot = ReplayHistorySnapshot::new(vec![], Some(temp.path().join("not-created-yet")));
    assert_eq!(
        snapshot
            .page(page(0, 1, false), |_| true, &cancel)
            .unwrap()
            .total,
        0
    );
}

#[test]
fn scratch_failure_is_an_explicit_error_with_no_partial_page() {
    const CHILD: &str = "MW_REPLAY_HISTORY_SCRATCH_FIXTURE";
    if let Some(path) = std::env::var_os(CHILD) {
        let store = SessionReplayStore::persistent(std::path::Path::new(&path), 7);
        let result = store.history_snapshot().page_with_run_size(
            page(0, 1, false),
            |_| true,
            &ReplayQueryCancellation::default(),
            2,
        );
        assert!(
            matches!(result, Err(ReplayHistoryError::Io(_))),
            "{result:?}"
        );
        return;
    }
    let (temp, _store, _, _) = fixture(1300);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "observability::session_replay::history::tests::scratch_failure_is_an_explicit_error_with_no_partial_page", "--nocapture"])
        .env(CHILD, temp.path())
        .env("TMPDIR", temp.path().join("missing-scratch-directory"))
        .env("TMP", temp.path().join("missing-scratch-directory"))
        .env("TEMP", temp.path().join("missing-scratch-directory"))
        .output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}

#[cfg(unix)]
#[test]
fn history_ignores_symlinks_and_rejects_replacement_during_scan() {
    use std::os::unix::fs::symlink;
    let (_temp, store, legacy, _) = fixture(1300);
    let external = store.persist_dir.as_ref().unwrap().join("outside.jsonl");
    write_entries(&external, [sample_entry(9999)]);
    let dir = store.persist_dir.as_ref().unwrap();
    let today = chrono::Local::now().date_naive();
    symlink(
        &external,
        dir.join(format!("session-replay-{today}-000002.jsonl")),
    )
    .unwrap();
    let cancel = ReplayQueryCancellation::default();
    assert_eq!(
        store
            .history_snapshot()
            .page(page(0, 1, false), |_| true, &cancel)
            .unwrap()
            .total,
        1300
    );
    let mut changed = false;
    let result = store.history_snapshot().page(
        page(0, 1, true),
        |_| {
            if !changed {
                fs::remove_file(&legacy).unwrap();
                symlink(&external, &legacy).unwrap();
                changed = true;
            }
            true
        },
        &cancel,
    );
    assert!(
        matches!(result, Err(ReplayHistoryError::Changed)),
        "replacement during scan must fail as Changed, got {result:?}"
    );
    assert_eq!(
        fs::read_to_string(external).unwrap(),
        format!("{}\n", serde_json::to_string(&sample_entry(9999)).unwrap())
    );
}

#[cfg(unix)]
#[test]
fn history_rejects_sidecars_with_unsafe_security_metadata() {
    use std::os::unix::fs::PermissionsExt;
    let (_temp, store, legacy, _) = fixture(20);
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o644)).unwrap();
    let error = store
        .history_snapshot()
        .page(
            page(0, 1, false),
            |_| true,
            &ReplayQueryCancellation::default(),
        )
        .expect_err("unsafe sidecar must fail closed");
    assert!(matches!(
        error,
        ReplayHistoryError::Io(ref error)
            if error.kind() == std::io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn indexed_replay_perf_hydration_incremental_sync_and_tamper_rejection() {
    use std::time::Instant;

    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    crate::sensitive_file::create_private_directory(&dir).unwrap();
    let today = chrono::Local::now().date_naive();
    let yesterday = today.pred_opt().unwrap();
    let older_path = dir.join(format!("session-replay-{yesterday}.jsonl"));
    let today_path = dir.join(format!("session-replay-{today}.jsonl"));

    let payload_pad = "p".repeat(3 * 1024);
    let make_big = |id: u64| {
        let mut entry = sample_entry(id);
        entry.provider = if id.is_multiple_of(5) {
            "anthropic".into()
        } else {
            "openai".into()
        };
        entry.model = format!("model-{}", id % 7);
        entry.request_body_redacted = serde_json::json!({
            "messages": [{"role": "user", "content": format!("msg-{id}-{payload_pad}")}]
        });
        entry.response_body_redacted = serde_json::json!({
            "choices": [{"message": {"content": format!("reply-{id}")}}]
        });
        entry.tool_calls = vec![crate::observability::ReplayToolCall {
            name: if id.is_multiple_of(3) {
                "bash"
            } else {
                "read_file"
            }
            .into(),
            arguments_redacted: serde_json::json!({"id": id}),
            decision: if id.is_multiple_of(11) {
                crate::observability::ReplayDecision::Deny
            } else {
                crate::observability::ReplayDecision::Allow
            },
            reason: None,
            latency_ms: 2,
        }];
        entry
    };

    const TOTAL: u64 = 2_400;
    write_entries(&older_path, (0..TOTAL / 2).map(&make_big));
    write_entries(&today_path, (TOTAL / 2..TOTAL).map(&make_big));

    // Boot hydration via reverse-chunk tail reading must stay well under 1s.
    let boot_start = Instant::now();
    let store = SessionReplayStore::persistent(temp.path(), 7);
    let boot_elapsed = boot_start.elapsed();
    eprintln!(
        "perf[session_replay_boot_hydrate]: {} records (~8 MiB) hydrated top 500 in {:?}",
        TOTAL, boot_elapsed
    );
    assert_eq!(store.len(), 500);
    assert_eq!(
        store.list_sessions_owned(0, 1)[0].id,
        make_big(TOTAL - 1).id
    );
    assert_eq!(
        store.list_sessions_owned(499, 1)[0].id,
        make_big(TOTAL - 500).id
    );
    assert!(
        boot_elapsed < std::time::Duration::from_secs(1),
        "boot hydration too slow: {boot_elapsed:?}"
    );

    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    let empty_filter = ReplayHistoryFilter::default();

    // First query builds the SQLite metadata index.
    let build_start = Instant::now();
    let first = snapshot
        .page_filtered(page(0, 50, false), &empty_filter, |_| true, &cancel)
        .unwrap();
    let build_elapsed = build_start.elapsed();
    assert_eq!(first.total, TOTAL as usize);
    assert_eq!(first.filtered_total, TOTAL as usize);
    assert_eq!(first.sessions.len(), 50);
    assert_eq!(first.sessions[0].id, make_big(TOTAL - 1).id);
    assert_eq!(first.sessions[49].id, make_big(TOTAL - 50).id);

    // Warm page-1, deep disk page, filtered page, and exact find must be fast.
    let warm_start = Instant::now();
    let warm = snapshot
        .page_filtered(page(0, 50, false), &empty_filter, |_| true, &cancel)
        .unwrap();
    let warm_elapsed = warm_start.elapsed();
    assert_eq!(warm.sessions.len(), 50);
    assert_eq!(warm.sessions[0].id, make_big(TOTAL - 1).id);

    let deep_start = Instant::now();
    let deep = snapshot
        .page_filtered(page(1500, 50, false), &empty_filter, |_| true, &cancel)
        .unwrap();
    let deep_elapsed = deep_start.elapsed();
    assert_eq!(deep.sessions.len(), 50);
    assert_eq!(deep.sessions[0].id, make_big(TOTAL - 1 - 1500).id);

    let filter = ReplayHistoryFilter {
        provider_contains: Some("anthropic".into()),
        decision_exact: Some("deny".into()),
        tool_contains: Some("bash".into()),
        ..ReplayHistoryFilter::default()
    };
    let filtered = snapshot
        .page_filtered(page(0, 50, true), &filter, |_| true, &cancel)
        .unwrap();
    let expected_filtered: Vec<u64> = (0..TOTAL)
        .filter(|id| id % 5 == 0 && id % 11 == 0 && id % 3 == 0)
        .collect();
    assert_eq!(filtered.filtered_total, expected_filtered.len());
    assert_eq!(
        filtered.sessions.iter().map(|e| e.id).collect::<Vec<_>>(),
        expected_filtered
            .iter()
            .take(50)
            .map(|id| make_big(*id).id)
            .collect::<Vec<_>>()
    );

    let find_start = Instant::now();
    let (found, malformed) = snapshot.find(make_big(17).id, &cancel).unwrap();
    let find_elapsed = find_start.elapsed();
    assert_eq!(malformed, 0);
    assert_eq!(found.unwrap().id, make_big(17).id);

    eprintln!(
        "perf[session_replay_index]: build={build_elapsed:?} warm_page1={warm_elapsed:?} deep_page={deep_elapsed:?} find={find_elapsed:?}"
    );
    assert!(
        warm_elapsed < std::time::Duration::from_secs(1),
        "warm page 1 too slow: {warm_elapsed:?}"
    );
    assert!(
        deep_elapsed < std::time::Duration::from_secs(1),
        "deep page too slow: {deep_elapsed:?}"
    );
    assert!(
        find_elapsed < std::time::Duration::from_secs(1),
        "indexed find too slow: {find_elapsed:?}"
    );

    // Incremental append sync reads only newly appended bytes.
    let mut append_file = OpenOptions::new().append(true).open(&today_path).unwrap();
    for id in TOTAL..TOTAL + 5 {
        writeln!(
            append_file,
            "{}",
            serde_json::to_string(&make_big(id)).unwrap()
        )
        .unwrap();
    }
    drop(append_file);
    let inc_start = Instant::now();
    let after_inc = snapshot
        .page_filtered(page(0, 50, false), &empty_filter, |_| true, &cancel)
        .unwrap();
    let inc_elapsed = inc_start.elapsed();
    eprintln!("perf[session_replay_incremental_sync]: +5 rows in {inc_elapsed:?}");
    assert_eq!(after_inc.total, (TOTAL + 5) as usize);
    assert_eq!(after_inc.sessions[0].id, make_big(TOTAL + 4).id);

    // Tamper mid-file record in `older_path` keeping exact length and tail 4 KiB
    // unchanged; displaying that row must fail closed via `line_sha256`.
    let orig_bytes = fs::read(&older_path).unwrap();
    let orig_meta = fs::metadata(&older_path).unwrap();
    let needle = b"msg-0-";
    let pos = orig_bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle in first record");
    assert!(
        pos + 4096 < orig_bytes.len(),
        "tamper sits before tail checkpoint"
    );
    let mut tampered = orig_bytes;
    tampered[pos + 4] = b'X'; // same byte length!
    {
        let mut f = OpenOptions::new().write(true).open(&older_path).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&tampered).unwrap();
        let _ = f.set_times(fs::FileTimes::new().set_modified(orig_meta.modified().unwrap()));
    }
    let tampered_err = snapshot.page_filtered(page(0, 1, true), &empty_filter, |_| true, &cancel);
    assert!(
        matches!(tampered_err, Err(ReplayHistoryError::Changed)),
        "tampered displayed record must fail closed via line_sha256, got {tampered_err:?}"
    );
}

#[test]
fn indexed_replay_matches_full_scan_across_seeded_property_cases() {
    let mut seed: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u64 = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        seed
    };

    let temp = crate::sensitive_file::private_test_tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    crate::sensitive_file::create_private_directory(&dir).unwrap();
    let today = chrono::Local::now().date_naive();
    let file_a = dir.join(format!("session-replay-{today}.jsonl"));
    let file_b = dir.join(format!("session-replay-{today}-000001.jsonl"));

    let providers = ["openai", "anthropic", "OpenAI", "gemini"];
    let tools = ["bash", "read_file", "write_file"];
    let decisions = [
        crate::observability::ReplayDecision::Allow,
        crate::observability::ReplayDecision::Deny,
        crate::observability::ReplayDecision::Modified,
    ];

    let mut make_rec = |id: u64, ver: u64| {
        let mut e = sample_entry(id);
        e.timestamp_ms = 1_700_000_000_000 + ((next_u64() % 40) as i64) * 1000;
        e.provider = providers[(next_u64() as usize) % providers.len()].into();
        e.model = format!("m-{}", next_u64() % 5);
        e.session_id = format!("sess-{}", next_u64() % 8);
        e.status = if ver.is_multiple_of(2) { "200" } else { "500" }.into();
        e.tool_calls = vec![crate::observability::ReplayToolCall {
            name: tools[(next_u64() as usize) % tools.len()].into(),
            arguments_redacted: serde_json::json!({"v": ver}),
            decision: decisions[(next_u64() as usize) % decisions.len()].clone(),
            reason: None,
            latency_ms: 1,
        }];
        e
    };

    let mut disk_a: Vec<ReplayEntry> = (0..120).map(|id| make_rec(id, 0)).collect();
    // Duplicate some IDs inside file_a and across file_b.
    for id in [5u64, 17, 42, 99] {
        disk_a.push(make_rec(id, 1));
    }
    let mut disk_b: Vec<ReplayEntry> = (100..220).map(|id| make_rec(id, 2)).collect();
    for id in [17u64, 42, 105] {
        disk_b.push(make_rec(id, 3));
    }
    write_entries(&file_a, disk_a);
    write_entries(&file_b, disk_b);

    // Recent overrides (both overlapping disk IDs and memory-only IDs).
    let mut recent = Vec::new();
    for id in [3u64, 42, 150, 219, 300, 301, 302] {
        recent.push(make_rec(id, 9));
    }
    let snapshot = ReplayHistorySnapshot::new(recent, Some(dir));
    let cancel = ReplayQueryCancellation::default();

    for case in 0..40 {
        let oldest_first = (next_u64() & 1) == 1;
        let start = (next_u64() % 260) as usize;
        let limit = ((next_u64() % 35) + 1) as usize;
        let filter = ReplayHistoryFilter {
            provider_contains: ((next_u64() % 3) == 0).then(|| "open".into()),
            decision_exact: ((next_u64() % 3) == 0).then(|| "deny".into()),
            tool_contains: ((next_u64() % 3) == 0).then(|| "bash".into()),
            session_id_exact: ((next_u64() % 5) == 0).then(|| format!("sess-{}", next_u64() % 8)),
            from_ms: ((next_u64() % 4) == 0).then_some(1_700_000_010_000),
            to_ms: ((next_u64() % 4) == 0).then_some(1_700_000_030_000),
            ..ReplayHistoryFilter::default()
        };
        let req = page(start, limit, oldest_first);
        let indexed = snapshot
            .page_filtered(req, &filter, |_| true, &cancel)
            .unwrap();
        let full = snapshot
            .page(req, |entry| filter.matches_structured(entry), &cancel)
            .unwrap();
        assert_eq!(
            (
                indexed.total,
                indexed.filtered_total,
                indexed.malformed,
                indexed.sessions
            ),
            (
                full.total,
                full.filtered_total,
                full.malformed,
                full.sessions
            ),
            "parity mismatch at case={case} start={start} limit={limit} oldest={oldest_first} filter={filter:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn replay_index_refuses_symlink_and_rebuilds_corrupt_sqlite() {
    use std::os::unix::fs::symlink;
    let (_temp, store, _, _) = fixture(40);
    let dir = store.persist_dir.as_ref().unwrap();
    let idx_path = dir.join("session-replay-index.sqlite3");

    // Corrupt SQLite file recovers transparently by rebuilding.
    crate::sensitive_file::write_protected_file_sync(&idx_path, b"not a sqlite database").unwrap();
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();
    let rebuilt = snapshot
        .page_filtered(
            page(0, 10, false),
            &ReplayHistoryFilter::default(),
            |_| true,
            &cancel,
        )
        .unwrap();
    assert_eq!(rebuilt.total, 40);
    assert_eq!(rebuilt.sessions.len(), 10);

    // Replacing index file with a symlink must fail closed with PermissionDenied.
    let target = dir.join("symlink-target.bin");
    fs::write(&target, b"outside").unwrap();
    let _ = fs::remove_file(&idx_path);
    symlink(&target, &idx_path).unwrap();
    let err = snapshot
        .page_filtered(
            page(0, 10, false),
            &ReplayHistoryFilter::default(),
            |_| true,
            &cancel,
        )
        .expect_err("symlinked index must fail closed");
    assert!(matches!(
        err,
        ReplayHistoryError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied
    ));
}

#[cfg(unix)]
#[test]
fn replay_index_repairs_permissive_wal_shm_and_refuses_symlink_sidecars() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let (_temp, store, _, _) = fixture(25);
    let dir = store.persist_dir.as_ref().unwrap();
    let idx_path = dir.join("session-replay-index.sqlite3");
    let wal_path = dir.join("session-replay-index.sqlite3-wal");
    let shm_path = dir.join("session-replay-index.sqlite3-shm");
    let snapshot = store.history_snapshot();
    let cancel = ReplayQueryCancellation::default();

    let first = snapshot
        .page_filtered(
            page(0, 10, false),
            &ReplayHistoryFilter::default(),
            |_| true,
            &cancel,
        )
        .unwrap();
    assert_eq!(first.total, 25);

    // SQLITE_FCNTL_PERSIST_WAL keeps all three files present and private (0o600).
    for path in [&idx_path, &wal_path, &shm_path] {
        let meta = fs::symlink_metadata(path).expect("persisted sqlite file must exist");
        assert!(meta.file_type().is_file());
        assert_eq!(meta.mode() & 0o777, 0o600, "path={path:?}");
    }

    // Simulate permissive 0o644 -wal/-shm owned by the current user (e.g. crash/umask):
    // must repair cleanly to 0o600 without locking out Session Replay.
    fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&shm_path, fs::Permissions::from_mode(0o644)).unwrap();
    let repaired = snapshot
        .page_filtered(
            page(0, 10, false),
            &ReplayHistoryFilter::default(),
            |_| true,
            &cancel,
        )
        .unwrap();
    assert_eq!(repaired.total, 25);
    for path in [&wal_path, &shm_path] {
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!(
            meta.mode() & 0o777,
            0o600,
            "permissive sidecar must be tightened to 0o600: {path:?}"
        );
    }

    // Symlinked -wal or -shm sidecars must be strictly refused with PermissionDenied.
    let target = dir.join("sidecar-symlink-target.bin");
    fs::write(&target, b"outside").unwrap();
    for sidecar in [&wal_path, &shm_path] {
        let _ = fs::remove_file(sidecar);
        symlink(&target, sidecar).unwrap();
        let err = snapshot
            .page_filtered(
                page(0, 10, false),
                &ReplayHistoryFilter::default(),
                |_| true,
                &cancel,
            )
            .expect_err("symlinked sidecar must fail closed");
        assert!(
            matches!(
                err,
                ReplayHistoryError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "expected PermissionDenied for symlinked {sidecar:?}, got {err:?}"
        );
        let _ = fs::remove_file(sidecar);
    }
}

#[test]
fn replay_index_stores_zero_body_bytes_and_matches_escaped_and_joined_free_text() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("session-replay");
    crate::sensitive_file::create_private_directory(&dir).unwrap();
    let today = chrono::Local::now().date_naive();
    let path = dir.join(format!("session-replay-{today}.jsonl"));

    let req_canary = "REQ_BODY_CANARY_9f82a1";
    let resp_escaped_canary = "RESP_ESCAPED_\"QUOTED\"\nLINE_7c14b2";
    let arg_canary = "TOOL_ARG_CANARY_4d90e3";
    let reason_canary = "TOOL_REASON_CANARY_5e11c4";

    let mut entry1 = sample_entry(1);
    entry1.request_body_redacted = serde_json::json!({
        "messages": [{"role": "user", "content": req_canary}]
    });
    entry1.response_body_redacted = serde_json::json!({
        "choices": [{"message": {"content": resp_escaped_canary}}]
    });
    entry1.tool_calls = vec![crate::observability::ReplayToolCall {
        name: "read_file".into(),
        arguments_redacted: serde_json::json!({"path": arg_canary}),
        decision: crate::observability::ReplayDecision::Deny,
        reason: Some(reason_canary.into()),
        latency_ms: 3,
    }];

    let mut entry2 = sample_entry(2);
    entry2.response_body_redacted = serde_json::json!({
        "content": [
            {"type": "text", "text": "BLOCK_JOIN_LEFT_"},
            {"type": "text", "text": "RIGHT_CANARY_8a33f5"}
        ]
    });

    write_entries(&path, [entry1.clone(), entry2.clone()]);
    let store = SessionReplayStore::persistent(temp.path(), 30);
    // Clear in-memory recent cache so page_filtered reads strictly via the derived SQLite index.
    let mut snapshot = store.history_snapshot();
    snapshot.recent.clear();
    let cancel = ReplayQueryCancellation::default();

    // Materialize the derived index.
    let all = snapshot
        .page_filtered(
            page(0, 10, false),
            &ReplayHistoryFilter::default(),
            |_| true,
            &cancel,
        )
        .unwrap();
    assert_eq!(all.total, 2);

    // Inspect raw SQLite DB and WAL bytes: ZERO body/argument/reason bytes may exist in SQLite!
    let mut raw_sqlite_bytes = fs::read(dir.join("session-replay-index.sqlite3")).unwrap();
    if let Ok(wal) = fs::read(dir.join("session-replay-index.sqlite3-wal")) {
        raw_sqlite_bytes.extend_from_slice(&wal);
    }
    let raw_lower = String::from_utf8_lossy(&raw_sqlite_bytes).to_lowercase();
    for forbidden in [
        "req_body_canary_9f82a1",
        "resp_escaped_",
        "line_7c14b2",
        "tool_arg_canary_4d90e3",
        "tool_reason_canary_5e11c4",
        "block_join_left_",
        "right_canary_8a33f5",
    ] {
        assert!(
            !raw_lower.contains(forbidden),
            "SQLite index leaked body/argument/reason token `{forbidden}`"
        );
    }

    // Free-text query matching JSON-escaped quote+newline in response_body_redacted
    // must NOT false-negative when using the derived index.
    let escaped_needle = "resp_escaped_\"quoted\"\nline_7c14b2";
    let escaped_filter = ReplayHistoryFilter {
        query: Some(escaped_needle.into()),
        ..Default::default()
    };
    let escaped_res = snapshot
        .page_filtered(
            page(0, 10, false),
            &escaped_filter,
            |e| {
                e.response_body_redacted["choices"][0]["message"]["content"]
                    .as_str()
                    .is_some_and(|s| s.to_lowercase().contains(escaped_needle))
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(escaped_res.filtered_total, 1);
    assert_eq!(escaped_res.sessions[0].id, entry1.id);

    // Free-text query matching joined content blocks in response_body_redacted
    // must NOT false-negative either.
    let joined_needle = "block_join_left_right_canary_8a33f5";
    let joined_filter = ReplayHistoryFilter {
        query: Some(joined_needle.into()),
        ..Default::default()
    };
    let joined_res = snapshot
        .page_filtered(
            page(0, 10, false),
            &joined_filter,
            |e| {
                let joined = e.response_body_redacted["content"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|b| b["text"].as_str())
                            .collect::<String>()
                    })
                    .unwrap_or_default();
                joined.to_lowercase().contains(joined_needle)
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(joined_res.filtered_total, 1);
    assert_eq!(joined_res.sessions[0].id, entry2.id);
}
