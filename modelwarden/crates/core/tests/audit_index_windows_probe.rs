//! Windows diagnostic probe (Worker, 2026-10-18; Reviewer W3 v42/v45): the audit
//! index's protected DACL across SQLite's WAL sidecars. Ignored: it prints
//! every file's protected-open result after each phase, never panics on the
//! first refusal and never relaxes a check. Native run:
//! cargo test -p mw-core --test audit_index_windows_probe -- --ignored --nocapture
//!
//! A: the index fills with no plain SQLite connection opened.
//! B: the sidecars are removed and a plain read-only connection opens the
//!    database; SQLite creates -wal and -shm itself (inherited DACL on Windows).
//! C: the worker reopens; its repair gives the sidecars the private DACL.
//! D: every connection is closed and the worker reopens again; the repaired
//!    sidecars keep their protected DACL.
#[path = "support/audit_index.rs"]
mod support;
use support::*;

fn report(step: &str, dir: &Path) {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    if names.is_empty() {
        println!("PROBE {step}: (no files)");
    }
    for name in names {
        let path = dir.join(&name);
        let state = match mw_core::sensitive_file::open_protected_file(
            &path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            Ok(_) => "protected".to_string(),
            Err(error) => format!("REFUSED {:?}: {error}", error.kind()),
        };
        println!("PROBE {step} {name}: {state}");
    }
}

fn worker_round(step: &str, dir: &Path) {
    match AuditIndexWorker::start(dir, 90, true) {
        Ok(Some(worker)) => {
            println!(
                "PROBE {step}-flush: {:?}",
                worker.flush().map_err(|e| e.to_string())
            );
            report(&format!("{step}-open"), dir);
            println!(
                "PROBE {step}-shutdown: {:?}",
                worker.shutdown().map_err(|e| e.to_string())
            );
        }
        Ok(None) => println!("PROBE {step}: no worker (persistence off)"),
        Err(error) => println!("PROBE {step}: start ERR {:?}: {error}", error.kind()),
    }
    report(&format!("{step}-closed"), dir);
}

#[test]
#[ignore = "diagnostic probe for native Windows runs"]
fn audit_index_windows_dacl_probe() {
    let dir = scratch();
    report("0-empty", dir.path());
    let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
    for n in 1..=3 {
        fixture_runtime().block_on(logger.log(&event(n))).unwrap();
    }
    // Closing the logger runs its worker's final pass; nothing else opened the index.
    drop(logger);
    report("A-logger-closed", dir.path());
    worker_round("A", dir.path());

    let database = dir.path().join("audit-index.sqlite3");
    for suffix in ["-wal", "-shm"] {
        let path = PathBuf::from(format!("{}{suffix}", database.display()));
        let removed = mw_core::sensitive_file::remove_protected_file(&path);
        println!(
            "PROBE B-remove{suffix}: {:?}",
            removed.map_err(|e| e.to_string())
        );
    }
    let rows = Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .and_then(|db| {
            db.query_row("SELECT COUNT(*) FROM events", [], |row| {
                row.get::<_, i64>(0)
            })
        });
    println!(
        "PROBE B-plain-reader rows: {:?}",
        rows.map_err(|e| e.to_string())
    );
    report("B-after-plain-reader", dir.path());

    worker_round("C", dir.path());
    worker_round("D", dir.path());
}

fn assert_index_files_protected(step: &str, dir: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let path = dir.join(format!("audit-index.sqlite3{suffix}"));
        if let Err(error) = mw_core::sensitive_file::open_protected_file(
            &path,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            panic!("{step}: audit-index.sqlite3{suffix} is not protected: {error}");
        }
    }
}

fn flush_and_close(step: &str, dir: &Path) {
    let worker = AuditIndexWorker::start(dir, 90, true).unwrap().unwrap();
    worker
        .flush()
        .unwrap_or_else(|error| panic!("{step}: flush failed: {error}"));
    assert_index_files_protected(step, dir);
    worker.shutdown().unwrap();
}

/// W3 v45: any plain SQLite connection that opens the index while its WAL
/// sidecars are absent creates them itself (on Windows with the folder's
/// inherited DACL). The worker's next open gives them the private DACL, and
/// the repaired files stay protected across a full close and reopen.
#[test]
fn sqlite_created_sidecars_are_protected_by_the_next_worker_open() {
    let dir = scratch();
    let logger = AuditLogger::new(config(dir.path(), true), Vec::new());
    for n in 1..=3 {
        fixture_runtime().block_on(logger.log(&event(n))).unwrap();
    }
    drop(logger);
    flush_and_close("A", dir.path());

    let database = dir.path().join("audit-index.sqlite3");
    for suffix in ["-wal", "-shm"] {
        let path = dir.path().join(format!("audit-index.sqlite3{suffix}"));
        mw_core::sensitive_file::remove_protected_file(&path).unwrap();
        assert!(!path.exists());
    }
    let reader =
        Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let rows: i64 = reader
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .unwrap();
    drop(reader);
    assert_eq!(rows, 3);
    for suffix in ["-wal", "-shm"] {
        assert!(
            dir.path()
                .join(format!("audit-index.sqlite3{suffix}"))
                .exists(),
            "a plain read-only connection creates audit-index.sqlite3{suffix}"
        );
    }

    flush_and_close("C", dir.path());
    flush_and_close("D", dir.path());
}
