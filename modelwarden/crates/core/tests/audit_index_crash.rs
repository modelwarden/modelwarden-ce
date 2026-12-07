#![cfg(feature = "test-helpers")]
// API-contract draft: add as an integration target only after writer supplies the hook.
#[path = "support/audit_index.rs"]
mod support;
use support::*;

#[test]
fn child_append_fixture() {
    let Some(root) = std::env::var_os("MW_AUDIT_INDEX_CRASH_FIXTURE") else {
        return;
    };
    let path = PathBuf::from(root);
    let token = std::env::var("MW_AUDIT_INDEX_CRASH_TOKEN").unwrap();
    assert_eq!(
        mw_core::sensitive_file::read_sensitive_file_sync(&path.join("crash-fixture-owner"), 128)
            .unwrap()
            .as_slice(),
        token.as_bytes()
    );
    let logger = AuditLogger::new(config(&path, true), Vec::new());
    let marker = path.join("durable-before-feed");
    logger.set_post_write_hook(std::sync::Arc::new(move |_file, _offset, _len| {
        mw_core::sensitive_file::write_protected_file_sync(&marker, b"durable").unwrap();
        loop {
            std::thread::park();
        }
    }));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(logger.log(&event(99)))
        .unwrap();
    panic!("child must park before notifying index");
}
#[test]
fn kill_between_durable_append_and_feed_then_restart_exactly_once() {
    let dir = scratch();
    let token = uuid::Uuid::new_v4().to_string();
    mw_core::sensitive_file::write_protected_file_sync(
        &dir.path().join("crash-fixture-owner"),
        token.as_bytes(),
    )
    .unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_append_fixture", "--nocapture"])
        .env("MW_AUDIT_INDEX_CRASH_FIXTURE", dir.path())
        .env("MW_AUDIT_INDEX_CRASH_TOKEN", token)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.path().join("durable-before-feed").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("child exited before barrier: {status}");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not reach durable pre-feed barrier");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // A kill, not drop or graceful shutdown. Marker cannot be emitted before sync_data.
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    for _ in 0..2 {
        let worker = AuditIndexWorker::start(dir.path(), 90, true)
            .unwrap()
            .unwrap();
        worker.flush().unwrap();
        assert_eq!(count(dir.path()), 1);
        worker.shutdown().unwrap();
    }
    let db = open(dir.path());
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM events WHERE event_id=?1",
            [uuid::Uuid::from_u128(99).to_string()],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    for (file, offset, _) in cursors(dir.path()) {
        let p = PathBuf::from(file);
        assert_eq!(
            offset as u64,
            fs::metadata(if p.is_absolute() {
                p
            } else {
                dir.path().join(p)
            })
            .unwrap()
            .len()
        );
    }
}
