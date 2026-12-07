#[path = "support/audit_index.rs"]
mod support;
use support::*;
#[test]
fn persistence_disabled_creates_no_index_even_with_preexisting_paid_jsonl() {
    let dir = scratch();
    // Simulates a downgrade: historical day files remain, but Free must not build an index.
    mw_core::sensitive_file::write_protected_file_sync(
        &dir.path().join("audit-2026-10-13.jsonl"),
        format!("{}\n", serde_json::to_string(&event(1)).unwrap()).as_bytes(),
    )
    .unwrap();
    let logger = AuditLogger::new(config(dir.path(), false), Vec::new());
    fixture_runtime().block_on(logger.log(&event(2))).unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    for suffix in ["", "-wal", "-shm"] {
        assert!(
            !dir.path()
                .join(format!("audit-index.sqlite3{suffix}"))
                .exists()
        );
    }
    assert!(
        AuditIndexWorker::start(dir.path(), 90, false)
            .unwrap()
            .is_none()
    );
}
#[test]
fn incremental_rebuild_and_restart_equal_all_columns_cursors_and_counts() {
    let dir = scratch();
    let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
    for n in 1..=12 {
        fixture_runtime().block_on(logger.log(&event(n))).unwrap();
    }
    wait_count(dir.path(), 12);
    drop(logger);
    let worker = AuditIndexWorker::start(dir.path(), 90, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
    drop(worker);
    let rows = snapshot(dir.path());
    let saved_cursors = cursors(dir.path());
    mw_core::audit_index::rebuild(dir.path(), 90).unwrap();
    assert_eq!(snapshot(dir.path()), rows);
    assert_eq!(cursors(dir.path()), saved_cursors);
    assert_eq!(count(dir.path()), 12);
    for _ in 0..2 {
        let worker = AuditIndexWorker::start(dir.path(), 90, true)
            .unwrap()
            .unwrap();
        worker.flush().unwrap();
        worker.shutdown().unwrap();
    }
    assert_eq!(snapshot(dir.path()), rows);
    assert_eq!(cursors(dir.path()), saved_cursors);
}
#[test]
fn missing_corrupt_and_wrong_schema_recover_from_jsonl() {
    for mode in ["missing", "corrupt", "schema"] {
        let dir = scratch();
        let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
        for n in 1..=4 {
            fixture_runtime().block_on(logger.log(&event(n))).unwrap();
        }
        wait_count(dir.path(), 4);
        drop(logger);
        let worker = AuditIndexWorker::start(dir.path(), 90, true)
            .unwrap()
            .unwrap();
        worker.shutdown().unwrap();
        drop(worker);
        let expected = snapshot(dir.path());
        let path = dir.path().join("audit-index.sqlite3");
        match mode {
            "missing" => fs::remove_file(&path).unwrap(),
            "corrupt" => fs::write(&path, b"not a sqlite database").unwrap(),
            _ => {
                Connection::open(&path)
                    .unwrap()
                    .execute("UPDATE meta SET schema_version=-31337", [])
                    .unwrap();
            }
        }
        let worker = AuditIndexWorker::start(dir.path(), 90, true)
            .unwrap()
            .unwrap();
        worker.flush().unwrap();
        assert_eq!(snapshot(dir.path()), expected, "recovery mode {mode}");
        worker.shutdown().unwrap();
    }
}
#[cfg(unix)]
#[test]
fn database_and_active_wal_shm_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch();
    let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
    fixture_runtime().block_on(logger.log(&event(1))).unwrap();
    wait_count(dir.path(), 1);
    let reader = open(dir.path());
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM events;")
        .unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let path = dir.path().join(format!("audit-index.sqlite3{suffix}"));
        assert!(path.exists(), "active sidecar absent: {suffix}");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
#[cfg(windows)]
#[test]
fn database_and_active_sidecars_pass_existing_owner_acl_validator() {
    let dir = scratch();
    let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
    fixture_runtime().block_on(logger.log(&event(1))).unwrap();
    wait_count(dir.path(), 1);
    let reader = open(dir.path());
    reader
        .execute_batch("BEGIN; SELECT COUNT(*) FROM events;")
        .unwrap();
    for suffix in ["", "-wal", "-shm"] {
        mw_core::sensitive_file::open_protected_file(
            &dir.path().join(format!("audit-index.sqlite3{suffix}")),
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        )
        .unwrap();
    }
}
#[test]
fn catchup_multiday_matches_independent_file_pointer_and_filter_oracle() {
    let dir = scratch();
    let mut expected = Vec::new();
    // Dates near fixture clock; retention=36500 avoids host-date fixture drift.
    for (day, start) in [("2026-10-11", 1), ("2026-10-12", 4), ("2026-10-13", 7)] {
        let file = format!("audit-{day}.jsonl");
        let mut bytes = Vec::new();
        for n in start..start + 3 {
            let mut row = event(n);
            row.timestamp = format!("{day}T10:00:00Z");
            row.tool_name = "synthetic_读取".into();
            let mut line = serde_json::to_vec(&row).unwrap();
            line.push(b'\n');
            expected.push((
                row.event_id.to_string(),
                file.clone(),
                bytes.len() as i64,
                line.len() as i64,
                row.session_id.clone(),
                row.final_action.clone(),
            ));
            bytes.extend(line);
        }
        mw_core::sensitive_file::write_protected_file_sync(&dir.path().join(&file), &bytes)
            .unwrap();
    }
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    let db = open(dir.path());
    assert_eq!(count(dir.path()), 9);
    for (id, file, offset, len, session, action) in expected {
        let found=db.query_row("SELECT file,byte_offset,byte_len,session_id,tool_name,provider,model,route,decision_source,risk_level FROM events WHERE event_id=?1",[id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,String>(7)?,r.get::<_,String>(8)?,r.get::<_,String>(9)?))).unwrap();
        assert_eq!(Path::new(&found.0).file_name().unwrap(), file.as_str());
        assert_eq!((found.1, found.2, found.3), (offset, len, session));
        assert_eq!(
            (found.4, found.5, found.6, found.7, found.8, found.9),
            (
                "synthetic_读取".into(),
                "synthetic-provider".into(),
                "synthetic-model".into(),
                "synthetic-route".into(),
                "heuristic".into(),
                "low".into()
            )
        );
        assert!(matches!(action.as_str(), "Allow" | "Block"));
    }
    assert_eq!(
        db.query_row("SELECT COUNT(DISTINCT day) FROM events", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
    let mut stmt = db
        .prepare("SELECT session_id,COUNT(*) FROM events GROUP BY session_id ORDER BY session_id")
        .unwrap();
    let groups: Vec<(String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        groups,
        vec![
            ("synthetic-session-0".into(), 3),
            ("synthetic-session-1".into(), 3),
            ("synthetic-session-2".into(), 3)
        ]
    );
    let before = snapshot(dir.path());
    let before_cursors = cursors(dir.path());
    drop(stmt);
    drop(db);
    worker.shutdown().unwrap();
    drop(worker);
    mw_core::audit_index::rebuild(dir.path(), 36500).unwrap();
    assert_eq!(snapshot(dir.path()), before);
    assert_eq!(cursors(dir.path()), before_cursors);
}
#[test]
fn same_inode_equal_length_rewrite_catches_up_to_new_content() {
    let dir = scratch();
    let path = dir.path().join("audit-2026-10-13.jsonl");
    let first = event(1);
    let mut second = first.clone();
    second.event_id = uuid::Uuid::from_u128(2);
    let a = format!("{}\n", serde_json::to_string(&first).unwrap());
    let b = format!("{}\n", serde_json::to_string(&second).unwrap());
    assert_eq!(a.len(), b.len());
    mw_core::sensitive_file::write_protected_file_sync(&path, a.as_bytes()).unwrap();
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
    drop(worker);
    #[cfg(unix)]
    let before_inode = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&path).unwrap().ino()
    };
    // Existing handle truncate/write retains inode. Force distinct mtime without timing assumptions.
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.write_all(b.as_bytes()).unwrap();
    file.sync_data().unwrap();
    file.set_times(
        std::fs::FileTimes::new()
            .set_modified(std::time::SystemTime::now() + Duration::from_secs(3)),
    )
    .unwrap();
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(before_inode, fs::metadata(&path).unwrap().ino());
    }
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    assert_eq!(count(dir.path()), 1);
    let db = open(dir.path());
    assert_eq!(
        db.query_row("SELECT event_id FROM events", [], |r| r.get::<_, String>(0))
            .unwrap(),
        second.event_id.to_string()
    );
    drop(db);
    let rows = snapshot(dir.path());
    let saved_cursors = cursors(dir.path());
    worker.shutdown().unwrap();
    drop(worker);
    mw_core::audit_index::rebuild(dir.path(), 36500).unwrap();
    assert_eq!(snapshot(dir.path()), rows);
    assert_eq!(cursors(dir.path()), saved_cursors);
}
#[test]
fn same_inode_shrink_regrow_with_growth_replays_changed_cursor_suffix() {
    let dir = scratch();
    let path = dir.path().join("audit-2026-10-13.jsonl");
    let a = format!("{}\n", serde_json::to_string(&event(1)).unwrap());
    mw_core::sensitive_file::write_protected_file_sync(&path, a.as_bytes()).unwrap();
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    worker.shutdown().unwrap();
    drop(worker);
    let before = fs::metadata(&path).unwrap();
    let bytes = format!(
        "{}\n{}\n",
        serde_json::to_string(&event(2)).unwrap(),
        serde_json::to_string(&event(3)).unwrap()
    );
    assert!(bytes.len() > a.len());
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.write_all(bytes.as_bytes()).unwrap();
    file.sync_data().unwrap();
    // Preserve old mtime: growth plus changed checkpoint suffix must suffice.
    file.set_times(std::fs::FileTimes::new().set_modified(before.modified().unwrap()))
        .unwrap();
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(before.ino(), fs::metadata(&path).unwrap().ino());
    }
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    let db = open(dir.path());
    let mut stmt = db
        .prepare("SELECT event_id FROM events ORDER BY event_id")
        .unwrap();
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        ids,
        vec![
            uuid::Uuid::from_u128(2).to_string(),
            uuid::Uuid::from_u128(3).to_string()
        ]
    );
    drop(stmt);
    drop(db);
    let rows = snapshot(dir.path());
    let saved_cursors = cursors(dir.path());
    worker.shutdown().unwrap();
    drop(worker);
    mw_core::audit_index::rebuild(dir.path(), 36500).unwrap();
    assert_eq!(snapshot(dir.path()), rows);
    assert_eq!(cursors(dir.path()), saved_cursors);
}
#[test]
fn independent_projection_oracle_covers_every_event_column_and_identity_absence() {
    let dir = scratch();
    let file = "audit-2026-10-13.jsonl";
    let mut bytes = Vec::new();
    let mut expected = Vec::new();
    for n in [1u128, 3] {
        let mut row = event(n);
        if n == 3 {
            row.client_identity=Some(Box::new(serde_json::from_value(serde_json::json!({"client":"synthetic-client","source":"session_header","cwd":"/var/tmp/mw-audit-index/project"})).unwrap()));
        }
        let mut line = serde_json::to_vec(&row).unwrap();
        line.push(b'\n');
        expected.push(vec![
            row.event_id.to_string(),
            "1791885600000".into(),
            "2026-10-13".into(),
            file.into(),
            bytes.len().to_string(),
            line.len().to_string(),
            row.session_id.clone(),
            if n == 3 {
                format!("s:{}", row.session_id)
            } else {
                "unknown".into()
            },
            if n == 3 {
                "synthetic-client".into()
            } else {
                "unknown".into()
            },
            "synthetic-route".into(),
            "synthetic-provider".into(),
            "synthetic-model".into(),
            "read_file".into(),
            if n == 3 {
                "blocked".into()
            } else {
                "allowed".into()
            },
            row.final_action.clone(),
            "heuristic".into(),
            "low".into(),
        ]);
        bytes.extend(line);
    }
    mw_core::sensitive_file::write_protected_file_sync(&dir.path().join(file), &bytes).unwrap();
    let worker = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    assert_eq!(snapshot(dir.path()), expected);
    worker.shutdown().unwrap();
}
fn retained_fixture(dir: &Path) {
    mw_core::sensitive_file::write_protected_file_sync(
        &dir.join("audit-2026-10-13.jsonl"),
        format!("{}\n", serde_json::to_string(&event(1)).unwrap()).as_bytes(),
    )
    .unwrap();
}
#[test]
fn paused_worker_creates_no_database_until_explicit_activation() {
    let dir = scratch();
    retained_fixture(dir.path());
    let worker = AuditIndexWorker::start_paused(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    assert!(!dir.path().join("audit-index.sqlite3").exists());
    worker.activate().unwrap();
    worker.flush().unwrap();
    assert_eq!(count(dir.path()), 1);
    worker.shutdown().unwrap();
}
#[test]
fn normal_start_shares_paused_generation_without_implicitly_arming_it() {
    let dir = scratch();
    retained_fixture(dir.path());
    let paused = AuditIndexWorker::start_paused(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    let ordinary = AuditIndexWorker::start(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&paused, &ordinary));
    std::thread::sleep(Duration::from_millis(1200));
    assert!(!dir.path().join("audit-index.sqlite3").exists());
    paused.activate().unwrap();
    ordinary.flush().unwrap();
    assert_eq!(count(dir.path()), 1);
    ordinary.shutdown().unwrap();
}
#[test]
fn canceled_paused_generation_cannot_be_activated() {
    let dir = scratch();
    retained_fixture(dir.path());
    let worker = AuditIndexWorker::start_paused(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    worker.request_stop();
    assert!(worker.activate().is_err());
    worker.stop_cancel_join().unwrap();
    assert!(!dir.path().join("audit-index.sqlite3").exists());
}
#[test]
fn unarmed_shutdown_terminates_without_opening_database() {
    let dir = scratch();
    retained_fixture(dir.path());
    let worker = AuditIndexWorker::start_paused(dir.path(), 36500, true)
        .unwrap()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let owned = worker.clone();
    let thread = std::thread::spawn(move || {
        let _ = tx.send(owned.shutdown());
    });
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(result) => {
            result.unwrap();
            thread.join().unwrap();
        }
        Err(error) => {
            worker.request_stop();
            if rx.recv_timeout(Duration::from_secs(3)).is_ok() {
                thread.join().unwrap();
            }
            panic!("unarmed shutdown exceeded bounded wait: {error}");
        }
    }
    assert!(!dir.path().join("audit-index.sqlite3").exists());
}

/// A worker stop must complete while an appender still owns the daily lock.
/// The fixture always releases its gate; joins are attempted only once ready.
#[cfg(feature = "test-helpers")]
#[test]
fn worker_stop_joins_before_held_append_lock_is_released() {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    struct ReleaseOnDrop(Option<mpsc::Sender<()>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }
    fn join_ready<T>(thread: std::thread::JoinHandle<T>, deadline: Instant) -> Option<T> {
        while !thread.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if thread.is_finished() {
            thread.join().ok()
        } else {
            None
        }
    }

    let dir = scratch();
    let logger = Arc::new(AuditLogger::new(config(dir.path(), true), Vec::new()));
    fixture_runtime()
        .block_on(logger.log(&event(7001)))
        .unwrap();
    let worker = AuditIndexWorker::start(dir.path(), 90, true)
        .unwrap()
        .unwrap();
    worker.flush().unwrap();
    assert_eq!(count(dir.path()), 1);

    let (entered, arrival) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let mut release_guard = ReleaseOnDrop(Some(release));
    let gate = Mutex::new(gate);
    let gate_expired = Arc::new(AtomicBool::new(false));
    let hook_expired = gate_expired.clone();
    logger.set_post_write_hook(Arc::new(move |_, _, _| {
        let _ = entered.send(());
        if gate
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .is_err()
        {
            hook_expired.store(true, Ordering::Release);
        }
    }));
    let append_finished = Arc::new(AtomicBool::new(false));
    let append_flag = append_finished.clone();
    let appender = logger.clone();
    let append_thread = std::thread::spawn(move || {
        let result = fixture_runtime().block_on(appender.log(&event(7002)));
        append_flag.store(true, Ordering::Release);
        result
    });
    let gate_entered = arrival.recv_timeout(Duration::from_secs(2)).is_ok();

    let (flush_started, flush_arrival) = mpsc::channel();
    let (flush_done, flush_receipt) = mpsc::channel();
    let flushing = worker.clone();
    let flush_thread = std::thread::spawn(move || {
        let _ = flush_started.send(());
        let result = flushing.flush();
        let _ = flush_done.send(result.is_ok());
        result
    });
    let flush_started = flush_arrival.recv_timeout(Duration::from_secs(2)).is_ok();
    let flush_pending = matches!(
        flush_receipt.recv_timeout(Duration::from_millis(150)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );

    let (stop_done, stop_receipt) = mpsc::channel();
    let stopping = worker.clone();
    let started = Instant::now();
    let stop_thread = std::thread::spawn(move || {
        let result = stopping.stop_cancel_join();
        let _ = stop_done.send(result.is_ok());
        result
    });
    let stop_before_release = stop_receipt.recv_timeout(Duration::from_millis(500));
    let elapsed = started.elapsed();
    let append_lock_still_held =
        !append_finished.load(Ordering::Acquire) && !gate_expired.load(Ordering::Acquire);

    // Release before asserting any measured outcome, including the expected RED.
    if let Some(sender) = release_guard.0.take() {
        let _ = sender.send(());
    }
    let cleanup_deadline = Instant::now() + Duration::from_secs(5);
    let append_result = join_ready(append_thread, cleanup_deadline);
    let flush_result = join_ready(flush_thread, cleanup_deadline);
    let stop_result = join_ready(stop_thread, cleanup_deadline);
    let cleanup_complete =
        append_result.is_some() && flush_result.is_some() && stop_result.is_some();
    if !cleanup_complete {
        // Preserve the owned fixture if a native operation unexpectedly outlives cleanup.
        let _ = dir.keep();
    }
    logger.set_post_write_hook(Arc::new(|_, _, _| {}));
    eprintln!(
        "stop_before_release={:?} elapsed={:?} append_lock_still_held={} cleanup_complete={}",
        stop_before_release, elapsed, append_lock_still_held, cleanup_complete
    );
    assert!(
        cleanup_complete,
        "owned fixture threads must finish within cleanup budget"
    );
    assert!(
        append_result.unwrap().is_ok(),
        "the real append must succeed"
    );
    assert!(
        stop_result.unwrap().is_ok(),
        "worker stop must finish after fixture cleanup"
    );
    assert!(
        gate_entered && flush_started && flush_pending,
        "fixture must establish a pending worker scan while the append lock is held"
    );
    assert!(
        append_lock_still_held,
        "the fixture must still own the lock at the measured stop deadline"
    );
    assert!(
        matches!(stop_before_release, Ok(true)),
        "worker stop waited for the appender beyond 500 ms: {elapsed:?}"
    );
}
