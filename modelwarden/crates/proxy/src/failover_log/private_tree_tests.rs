use super::*;

fn cold_root() -> (tempfile::TempDir, PathBuf) {
    let fixture = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = fixture.path().join("missing-parent/missing-child/logs");
    assert!(!root.parent().unwrap().exists());
    (fixture, root)
}

fn record_fixture(log: &FailoverLog, detail: &str) {
    log.record(
        "fixture-route",
        "fixture-binding",
        1,
        "fixture-model",
        FailoverOutcome::Transport,
        detail,
        1,
        FollowedBy::NoAttempt,
        None,
        1,
    );
}

#[test]
fn fresh_missing_log_tree_failover_initializes_appends_and_hydrates_after_restart() {
    let (_fixture, root) = cold_root();
    let log = FailoverLog::new(root.clone());
    assert!(root.is_dir(), "initialization must create the private tree");
    record_fixture(&log, "first");
    assert_eq!(log.recent(10).len(), 1);
    let path = log.day_file(Local::now());
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
    drop(log);

    let log = FailoverLog::new(root.clone());
    let hydrated = log.recent(10);
    assert_eq!(hydrated.len(), 1);
    assert_eq!(hydrated[0].detail, "first");
    assert_eq!(hydrated[0].id, 1);
    record_fixture(&log, "second");
    drop(log);
    let hydrated = FailoverLog::new(root).recent(10);
    assert_eq!(hydrated.len(), 2);
    assert_eq!(hydrated[0].detail, "second");
    assert_eq!(hydrated[0].id, 2);
    assert_eq!(std::fs::read_to_string(path).unwrap().lines().count(), 2);
}

#[test]
fn fresh_missing_log_tree_failover_append_retries_provisioning() {
    let (_fixture, root) = cold_root();
    // Construct the same in-memory fallback state as failed startup without
    // deleting directories or racing a permission change. This independently
    // exercises the append call site's ability to provision a cold tree.
    let log = FailoverLog {
        state: Mutex::new(LogState {
            ring: VecDeque::new(),
            next_id: 1,
            last_pruned_date: None,
        }),
        log_dir: root.clone(),
    };
    record_fixture(&log, "recovered");
    drop(log);
    let hydrated = FailoverLog::new(root).recent(10);
    assert_eq!(hydrated.len(), 1);
    assert_eq!(hydrated[0].detail, "recovered");
}
