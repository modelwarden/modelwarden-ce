use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[tokio::test]
async fn pipeline_observer_delivers_safe_events_and_shutdown_closes_live_sender() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let _router = world.receiver(store.clone());
    let reporter = crate::mcp_diagnostics::Reporter::new(world.path.clone(), false);
    let mut pipeline = ErrorStore::with_capacity(2).with_observer(reporter.observer());
    let mut report = ErrorReport::new(
        ErrorCategory::JudgeFailure,
        ErrorSeverity::Fatal,
        "private-judge-message".into(),
        "private-judge-stack".into(),
    )
    .with_fingerprint("private-judge-fingerprint")
    .with_metadata(serde_json::json!({"trace_id":"private-trace","tool":"private-tool"}));
    report.timestamp_ms -= 2000;
    pipeline.push(report.clone());
    let mut warning = report.clone();
    warning.id = Uuid::new_v4();
    warning.severity = ErrorSeverity::Warning;
    pipeline.push(warning);
    // The callback's sender remains alive. Shutdown must close and drain the
    // receiver explicitly, instead of waiting for that callback to be dropped.
    tokio::time::timeout(Duration::from_secs(3), reporter.finish())
        .await
        .unwrap();
    let store = store.lock().unwrap();
    let reports = store.all(0, 10);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].id, report.id);
    assert_eq!(reports[0].timestamp_ms, report.timestamp_ms);
    assert_eq!(reports[0].category, ErrorCategory::JudgeFailure);
    assert_eq!(reports[0].severity, ErrorSeverity::Fatal);
    assert_eq!(
        reports[0].fingerprint.as_deref(),
        Some("mcp.pipeline.judge_unavailable")
    );
    assert!(
        !serde_json::to_string(&reports)
            .unwrap()
            .contains("private-")
    );
    drop(store);
    // Closed observers cannot resurrect a worker or make a late report look
    // delivered. Their nonblocking submission is rejected.
    report.id = Uuid::new_v4();
    pipeline.push(report);
}

#[tokio::test]
async fn allocation_failure_reaches_owner_once_without_private_payload() {
    for fingerprint in [
        "allocations.evaluation_unavailable",
        "allocations.observe_failed",
    ] {
        let world = World::new();
        let store = Arc::new(Mutex::new(ErrorStore::new()));
        let _router = world.receiver(store.clone());
        let reporter = crate::mcp_diagnostics::Reporter::new(world.path.clone(), false);
        let mut local = ErrorStore::with_capacity(2).with_observer(reporter.observer());
        let mut report = ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            "private-allocation-message".into(),
            "private-allocation-stack".into(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({"command":"private-allocation-command"}));
        report.timestamp_ms -= 2000;
        local.push(report.clone());
        // Re-delivery of the same occurrence must not create another Error.
        local.push(report.clone());
        tokio::time::timeout(Duration::from_secs(3), reporter.finish())
            .await
            .unwrap();
        let store = store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        let received = &reports[0];
        assert_eq!(received.id, report.id);
        assert_eq!(received.timestamp_ms, report.timestamp_ms);
        assert_eq!(received.category, ErrorCategory::InternalError);
        assert_eq!(received.severity, ErrorSeverity::Error);
        assert_eq!(
            received.fingerprint.as_deref(),
            Some("mcp.runtime.allocation_enforcement")
        );
        assert!(received.message.contains("tool call was not forwarded"));
        assert_eq!(received.metadata.as_ref().unwrap()["phase"], "runtime");
        assert!(
            !serde_json::to_string(&reports)
                .unwrap()
                .contains("private-allocation")
        );
    }
}

#[tokio::test]
async fn delayed_runtime_delivery_preserves_occurrence_identity_time_and_error_class() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let _router = world.receiver(store.clone());
    let event = Event {
        kind: FailureKind::ChildTimeout,
        id: Uuid::new_v4(),
        timestamp_ms: now() - 2_000,
        fatal: false,
    };
    assert!(matches!(
        report_event(&world.path, event, false).await,
        Delivery::Received
    ));
    let store = store.lock().unwrap();
    let report = store.get(event.id).unwrap();
    assert_eq!(report.timestamp_ms, event.timestamp_ms);
    assert_eq!(report.severity, ErrorSeverity::Error);
    assert_eq!(report.category, ErrorCategory::UpstreamError);
    assert_eq!(
        report.fingerprint.as_deref(),
        Some("mcp.runtime.child_timeout")
    );
    assert_eq!(report.metadata.as_ref().unwrap()["phase"], "runtime");
}

struct World {
    dir: tempfile::TempDir,
    path: PathBuf,
    context: Context,
}

impl World {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        mw_core::sensitive_file::write_sensitive_file_sync(&path, b"{}").unwrap();
        let context = Context::new(&path).unwrap();
        Self { dir, path, context }
    }
    fn receiver(&self, store: Arc<Mutex<ErrorStore>>) -> axum::Router {
        let config = Arc::new(RwLock::new(ModelWardenConfig::default_valid()));
        let router = axum::Router::new().route("/probe", axum::routing::get(|| async { "ok" }));
        attach(router, Some(&self.path), store, config)
    }
    fn persistent(&self) -> ErrorStore {
        let owner = self.dir.path().join("diagnostics-owner");
        mw_core::sensitive_file::create_private_directory(&owner).unwrap();
        mw_core::sensitive_file::create_private_directory(&owner.join("diagnostics")).unwrap();
        ErrorStore::persistent(&owner, 7, Vec::new())
    }
    fn queued(&self) -> usize {
        fs::read_dir(&self.context.queue).map_or(0, |entries| {
            entries
                .filter(|entry| {
                    entry.as_ref().is_ok_and(|entry| {
                        entry.path().extension().is_some_and(|ext| ext == "json")
                    })
                })
                .count()
        })
    }
}

async fn closed(context: &Context) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while context.socket.try_exists().unwrap() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn receiver_accepts_only_matching_bounded_messages_and_deduplicates_ids() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let router = world.receiver(store.clone());
    let notice = Notice::new(&world.context, FailureKind::LaunchCredentials);
    send(&world.context, &notice).await.unwrap();
    send(&world.context, &notice).await.unwrap();
    assert_eq!(store.lock().unwrap().len(), 1);
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get(notice.id)
            .unwrap()
            .fingerprint
            .as_deref(),
        Some("mcp.startup.credentials")
    );
    assert!(!world.context.queue.exists());
    for bytes in [
        b"not-json".to_vec(),
        vec![b'x'; MAX_MESSAGE + 1],
        serde_json::to_vec(&Notice {
            config: "different-config".into(),
            ..Notice::new(&world.context, FailureKind::ChildSpawn)
        })
        .unwrap(),
        serde_json::to_vec(&Notice {
            version: 2,
            ..Notice::new(&world.context, FailureKind::ChildSpawn)
        })
        .unwrap(),
        serde_json::to_vec(&Notice {
            id: Uuid::nil(),
            ..Notice::new(&world.context, FailureKind::ChildSpawn)
        })
        .unwrap(),
        serde_json::to_vec(&Notice {
            timestamp_ms: now() - 2 * CLOCK_SLOP_MS,
            ..Notice::new(&world.context, FailureKind::ChildSpawn)
        })
        .unwrap(),
        serde_json::to_vec(&Notice {
            timestamp_ms: now() + 2 * CLOCK_SLOP_MS,
            ..Notice::new(&world.context, FailureKind::ChildSpawn)
        })
        .unwrap(),
        {
            let mut value = serde_json::to_value(&notice).unwrap();
            value["message"] = serde_json::json!("credential-source-canary");
            serde_json::to_vec(&value).unwrap()
        },
    ] {
        let mut stream = UnixStream::connect(&world.context.socket).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
            .await
            .unwrap();
        assert!(
            response.is_empty(),
            "invalid input must never be acknowledged"
        );
    }
    assert_eq!(store.lock().unwrap().len(), 1);
    let mut stalled = UnixStream::connect(&world.context.socket).await.unwrap();
    stalled.write_all(b"{").await.unwrap();
    let mut response = [0; 1];
    let result = tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut response))
        .await
        .unwrap();
    assert!(result.is_err() || result.unwrap() == 0);
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn receiver_lease_never_replaces_an_active_listener_and_cleans_up_on_drop() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let router = world.receiver(store.clone());
    let inode = fs::metadata(&world.context.socket).unwrap().ino();
    assert_eq!(
        fs::metadata(&world.context.socket).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&world.context.runtime).unwrap().mode() & 0o777,
        0o700
    );
    assert!(matches!(bind(&world.context), Err(error) if error.kind()==io::ErrorKind::WouldBlock));
    assert_eq!(fs::metadata(&world.context.socket).unwrap().ino(), inode);
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn, false).await,
        Delivery::Received
    ));
    drop(router);
    closed(&world.context).await;
    let stale = std::os::unix::net::UnixListener::bind(&world.context.socket).unwrap();
    fs::set_permissions(&world.context.socket, fs::Permissions::from_mode(0o600)).unwrap();
    drop(stale);
    let router = world.receiver(store.clone());
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn, false).await,
        Delivery::Received
    ));
    assert_eq!(store.lock().unwrap().len(), 2);
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn concurrent_senders_reach_the_store_without_wire_or_queue_credentials() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let router = world.receiver(store.clone());
    let mut sends = JoinSet::new();
    for _ in 0..MAX_CLIENTS {
        let path = world.path.clone();
        sends.spawn(async move { report(&path, FailureKind::LaunchCredentials, false).await });
    }
    while let Some(result) = sends.join_next().await {
        assert!(matches!(result.unwrap(), Delivery::Received));
    }
    assert_eq!(store.lock().unwrap().len(), MAX_CLIENTS);
    assert!(!world.context.queue.exists());
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn absent_receiver_queues_only_when_allowed_and_reopens_through_one_journal() {
    let world = World::new();
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn, false).await,
        Delivery::Unavailable
    ));
    assert!(!world.context.queue.exists());
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn, true).await,
        Delivery::Queued
    ));
    assert_eq!(world.queued(), 1);
    assert_eq!(
        fs::metadata(&world.context.queue).unwrap().mode() & 0o777,
        0o700
    );
    let store = Arc::new(Mutex::new(world.persistent()));
    let router = world.receiver(store.clone());
    tokio::time::timeout(Duration::from_secs(5), async {
        while world.queued() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(store.lock().unwrap().len(), 1);
    let disk = fs::read_to_string(
        world
            .dir
            .path()
            .join("diagnostics-owner/diagnostics/errors.jsonl"),
    )
    .unwrap();
    assert!(disk.contains("mcp.startup.spawn"));
    assert!(!disk.contains(world.path.to_str().unwrap()));
    drop(router);
    closed(&world.context).await;
    drop(store);
    assert_eq!(world.persistent().len(), 1);
}

#[tokio::test]
async fn in_memory_reporting_does_not_require_a_writable_config_directory() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    fs::set_permissions(world.dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let router = world.receiver(store.clone());
    let result = report(&world.path, FailureKind::ChildSpawn, false).await;
    fs::set_permissions(world.dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(result, Delivery::Received));
    assert_eq!(store.lock().unwrap().len(), 1);
    assert_eq!(
        fs::read_dir(world.dir.path()).unwrap().count(),
        1,
        "only the original config may exist"
    );
    drop(router);
    closed(&world.context).await;
}

#[test]
fn queue_replay_respects_current_persistence_and_deduplicates_lost_acknowledgements() {
    let world = World::new();
    let notice = Notice::new(&world.context, FailureKind::LaunchCredentials);
    let id = notice.id;
    enqueue(&world.context, &notice).unwrap();
    let allowed = Arc::new(AtomicBool::new(false));
    let mut store = world.persistent();
    let policy = allowed.clone();
    store.set_persistence_allowed(Arc::new(move || policy.load(Ordering::SeqCst)));
    let store = Mutex::new(store);
    drain(&world.context, &store, 7).unwrap();
    assert_eq!(world.queued(), 1);
    assert!(store.lock().unwrap().is_empty());
    allowed.store(true, Ordering::SeqCst);
    record(&mut store.lock().unwrap(), notice);
    drain(&world.context, &store, 7).unwrap();
    assert_eq!(world.queued(), 0);
    assert_eq!(store.lock().unwrap().len(), 1);
    assert!(store.lock().unwrap().get(id).is_some());
}

#[test]
fn queue_is_bounded_and_never_follows_unsafe_files_or_sidecars() {
    let world = World::new();
    for _ in 0..MAX_QUEUED {
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn),
        )
        .unwrap();
    }
    assert!(
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn)
        )
        .is_err()
    );
    assert_eq!(world.queued(), MAX_QUEUED);
    for entry in fs::read_dir(&world.context.queue).unwrap() {
        assert_eq!(entry.unwrap().metadata().unwrap().mode() & 0o777, 0o600);
    }
    let unsafe_world = World::new();
    let target = unsafe_world.dir.path().join("unrelated");
    mw_core::sensitive_file::create_private_directory(&target).unwrap();
    std::os::unix::fs::symlink(&target, &unsafe_world.context.queue).unwrap();
    assert!(
        enqueue(
            &unsafe_world.context,
            &Notice::new(&unsafe_world.context, FailureKind::ChildSpawn)
        )
        .is_err()
    );
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    let lock_target = unsafe_world.dir.path().join("lock-target");
    mw_core::sensitive_file::write_sensitive_file_sync(&lock_target, b"untouched").unwrap();
    std::os::unix::fs::symlink(&lock_target, &unsafe_world.context.receiver_lock).unwrap();
    assert!(lock(&unsafe_world.context.receiver_lock).is_err());
    assert_eq!(fs::read_to_string(lock_target).unwrap(), "untouched");
    fs::remove_file(&unsafe_world.context.receiver_lock).unwrap();
}

#[test]
fn queue_sets_aside_unsafe_payloads_and_expires_only_valid_owned_records() {
    let world = World::new();
    let expired = Notice {
        timestamp_ms: now() - 10 * 86_400_000,
        ..Notice::new(&world.context, FailureKind::ChildSpawn)
    };
    enqueue(&world.context, &expired).unwrap();
    let garbage = format!("{}.json", Uuid::new_v4());
    mw_core::sensitive_file::write_sensitive_file_sync(
        &world.context.queue.join(&garbage),
        b"credential-canary",
    )
    .unwrap();
    let notice = Notice::new(&world.context, FailureKind::ChildSpawn);
    let unsafe_name = format!("{}.json", notice.id);
    let unsafe_path = world.context.queue.join(&unsafe_name);
    mw_core::sensitive_file::write_sensitive_file_sync(
        &unsafe_path,
        &serde_json::to_vec(&notice).unwrap(),
    )
    .unwrap();
    fs::set_permissions(unsafe_path, fs::Permissions::from_mode(0o644)).unwrap();
    // The link target sits outside the queue and must never be read or moved.
    let canary = world.dir.path().join("link-target");
    mw_core::sensitive_file::write_sensitive_file_sync(&canary, b"credential-canary-target")
        .unwrap();
    let link = format!("{}.json", Uuid::new_v4());
    std::os::unix::fs::symlink(&canary, world.context.queue.join(&link)).unwrap();
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 3);
    assert!(store.lock().unwrap().is_empty());
    assert!(
        !world
            .context
            .queue
            .join(format!("{}.json", expired.id))
            .exists()
    );
    assert_eq!(world.queued(), 0);
    let invalid = world.context.queue.join(INVALID_DIRECTORY);
    assert_eq!(fs::metadata(&invalid).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::read_dir(&invalid).unwrap().count(), 3);
    assert_eq!(
        fs::read_to_string(invalid.join(garbage)).unwrap(),
        "credential-canary"
    );
    assert_eq!(
        fs::metadata(invalid.join(unsafe_name)).unwrap().mode() & 0o777,
        0o644
    );
    let moved_link = invalid.join(link);
    assert!(
        fs::symlink_metadata(&moved_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_link(moved_link).unwrap(), canary);
    assert_eq!(
        fs::read_to_string(canary).unwrap(),
        "credential-canary-target"
    );
    // Set-aside records no longer fail later imports.
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 0);
    assert_eq!(fs::read_dir(invalid).unwrap().count(), 3);
    let store = store.lock().unwrap();
    assert!(store.is_empty());
    assert!(
        !serde_json::to_string(&store.all(0, 100))
            .unwrap()
            .contains("credential-canary")
    );
}

#[test]
fn set_aside_records_never_replace_earlier_ones_with_the_same_name() {
    let world = World::new();
    let name = format!("{}.json", Uuid::new_v4());
    let invalid = world.context.queue.join(INVALID_DIRECTORY);
    ensure_directory(&world.context.queue).unwrap();
    ensure_directory(&invalid).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&invalid.join(&name), b"first").unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&world.context.queue.join(&name), b"second")
        .unwrap();
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 1);
    assert_eq!(world.queued(), 0);
    assert_eq!(fs::read_to_string(invalid.join(&name)).unwrap(), "first");
    let entries: Vec<_> = fs::read_dir(&invalid)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    let renamed = entries.iter().find(|entry| **entry != name).unwrap();
    assert!(renamed.starts_with(&format!("{name}.")));
    assert_eq!(fs::read_to_string(invalid.join(renamed)).unwrap(), "second");
}

#[test]
fn set_aside_records_do_not_consume_queue_capacity() {
    let world = World::new();
    ensure_directory(&world.context.queue).unwrap();
    for _ in 0..3 {
        mw_core::sensitive_file::write_sensitive_file_sync(
            &world.context.queue.join(format!("{}.json", Uuid::new_v4())),
            b"invalid",
        )
        .unwrap();
    }
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 3);
    for _ in 0..MAX_QUEUED {
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn),
        )
        .unwrap();
    }
    assert!(
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn)
        )
        .is_err()
    );
    assert_eq!(world.queued(), MAX_QUEUED);
}

#[test]
fn full_invalid_folder_removes_newly_rejected_records_instead_of_growing() {
    let world = World::new();
    let invalid = world.context.queue.join(INVALID_DIRECTORY);
    ensure_directory(&world.context.queue).unwrap();
    ensure_directory(&invalid).unwrap();
    for index in 0..MAX_QUEUED {
        mw_core::sensitive_file::write_sensitive_file_sync(
            &invalid.join(format!("held-{index}")),
            b"held",
        )
        .unwrap();
    }
    let rejected = world.context.queue.join(format!("{}.json", Uuid::new_v4()));
    mw_core::sensitive_file::write_sensitive_file_sync(&rejected, b"invalid").unwrap();
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 1);
    assert!(!rejected.exists());
    assert_eq!(world.queued(), 0);
    assert_eq!(fs::read_dir(&invalid).unwrap().count(), MAX_QUEUED);
    assert!(!invalid.join(rejected.file_name().unwrap()).exists());
}

#[test]
fn set_aside_records_are_pruned_after_the_retention_window() {
    let world = World::new();
    ensure_directory(&world.context.queue).unwrap();
    let old = format!("{}.json", Uuid::new_v4());
    let fresh = format!("{}.json", Uuid::new_v4());
    for name in [&old, &fresh] {
        mw_core::sensitive_file::write_sensitive_file_sync(
            &world.context.queue.join(name),
            b"invalid",
        )
        .unwrap();
    }
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 2);
    let invalid = world.context.queue.join(INVALID_DIRECTORY);
    let aged = std::time::SystemTime::now() - Duration::from_secs(8 * 86_400);
    OpenOptions::new()
        .write(true)
        .open(invalid.join(&old))
        .unwrap()
        .set_modified(aged)
        .unwrap();
    // Directories are never pruned, however old.
    let directory = invalid.join("kept-directory");
    mw_core::sensitive_file::create_private_directory(&directory).unwrap();
    File::open(&directory).unwrap().set_modified(aged).unwrap();
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 0);
    assert!(!invalid.join(old).exists());
    assert!(invalid.join(fresh).exists());
    assert!(directory.is_dir());
}

#[test]
fn non_record_entries_do_not_hide_valid_records() {
    let world = World::new();
    let notice = Notice::new(&world.context, FailureKind::ChildSpawn);
    enqueue(&world.context, &notice).unwrap();
    // Junk is written directly: enqueue would refuse once it fills capacity.
    for _ in 0..MAX_QUEUED + 5 {
        mw_core::sensitive_file::write_sensitive_file_sync(
            &world.context.queue.join(format!("{}.tmp", Uuid::new_v4())),
            b"interrupted",
        )
        .unwrap();
    }
    let store = Mutex::new(world.persistent());
    assert_eq!(drain(&world.context, &store, 7).unwrap(), 0);
    assert_eq!(world.queued(), 0);
    assert!(store.lock().unwrap().get(notice.id).is_some());
    assert!(!world.context.queue.join(INVALID_DIRECTORY).exists());
}

#[test]
fn journal_write_failure_retains_queue_and_recovers_without_duplicate_reports() {
    let world = World::new();
    let store = Mutex::new(world.persistent());
    let journal = world
        .dir
        .path()
        .join("diagnostics-owner/diagnostics/errors.jsonl");
    fs::remove_file(&journal).unwrap();
    mw_core::sensitive_file::create_private_directory(&journal).unwrap();
    enqueue(
        &world.context,
        &Notice::new(&world.context, FailureKind::ChildSpawn),
    )
    .unwrap();
    assert!(drain(&world.context, &store, 7).is_err());
    assert_eq!(world.queued(), 1);
    assert_eq!(store.lock().unwrap().len(), 1);
    fs::remove_dir(&journal).unwrap();
    drain(&world.context, &store, 7).unwrap();
    assert_eq!(world.queued(), 0);
    assert_eq!(store.lock().unwrap().len(), 1);
    assert!(
        fs::read_to_string(journal)
            .unwrap()
            .contains("mcp.startup.spawn")
    );
}

fn reports_with(store: &Mutex<ErrorStore>, fingerprint: &str) -> Vec<ErrorReport> {
    store
        .lock()
        .unwrap()
        .all(0, 100)
        .into_iter()
        .filter(|r| r.fingerprint.as_deref() == Some(fingerprint))
        .cloned()
        .collect()
}

async fn reported(store: &Mutex<ErrorStore>, fingerprint: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while reports_with(store, fingerprint).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsafe_socket_is_preserved_and_invalid_queue_records_are_set_aside_once() {
    let world = World::new();
    ensure_directory(&world.context.runtime).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&world.context.socket, b"untouched")
        .unwrap();
    let store = Arc::new(Mutex::new(world.persistent()));
    let unavailable = world.receiver(store.clone());
    assert_eq!(
        fs::read_to_string(&world.context.socket).unwrap(),
        "untouched"
    );
    assert!(
        store
            .lock()
            .unwrap()
            .all(0, 100)
            .iter()
            .any(|r| r.fingerprint.as_deref() == Some("mcp.diagnostics.receiver"))
    );
    drop(unavailable);
    fs::remove_file(&world.context.socket).unwrap();
    ensure_directory(&world.context.queue).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(
        &world.context.queue.join(format!("{}.json", Uuid::new_v4())),
        b"invalid-canary",
    )
    .unwrap();
    let router = world.receiver(store.clone());
    reported(&store, "mcp.diagnostics.queue.invalid").await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let reports = reports_with(&store, "mcp.diagnostics.queue.invalid");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].category, ErrorCategory::InternalError);
    assert_eq!(reports[0].severity, ErrorSeverity::Warning);
    assert!(
        reports[0]
            .message
            .starts_with("1 queued MCP diagnostic record was invalid and was set aside")
    );
    assert!(
        !reports[0]
            .message
            .contains(world.dir.path().to_str().unwrap())
    );
    assert!(reports_with(&store, "mcp.diagnostics.queue").is_empty());
    assert!(
        !serde_json::to_string(&store.lock().unwrap().all(0, 100))
            .unwrap()
            .contains("invalid-canary")
    );
    assert_eq!(world.queued(), 0);
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn queue_import_failures_are_visible_once() {
    let world = World::new();
    let store = Arc::new(Mutex::new(world.persistent()));
    let journal = world
        .dir
        .path()
        .join("diagnostics-owner/diagnostics/errors.jsonl");
    fs::remove_file(&journal).unwrap();
    mw_core::sensitive_file::create_private_directory(&journal).unwrap();
    enqueue(
        &world.context,
        &Notice::new(&world.context, FailureKind::ChildSpawn),
    )
    .unwrap();
    let router = world.receiver(store.clone());
    reported(&store, "mcp.diagnostics.queue").await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let reports = reports_with(&store, "mcp.diagnostics.queue");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].severity, ErrorSeverity::Error);
    assert!(reports_with(&store, "mcp.diagnostics.queue.invalid").is_empty());
    assert_eq!(world.queued(), 1);
    drop(router);
    closed(&world.context).await;
}

#[test]
fn concurrent_queue_producers_preserve_admission_and_keep_the_capacity_bound() {
    let world = World::new();
    let barrier = std::sync::Barrier::new(4);
    let admitted = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let mut admitted = Vec::new();
                    for _ in 0..16 {
                        let notice = Notice::new(&world.context, FailureKind::ChildSpawn);
                        match enqueue(&world.context, &notice) {
                            Ok(()) => admitted.push(notice.id),
                            // Admission has a deliberate 500ms contention
                            // budget. A loaded host may exhaust it; that is a
                            // rejected write, not permission to lose/duplicate
                            // a write reported as successful.
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                assert!(
                                    !world
                                        .context
                                        .queue
                                        .join(format!("{}.json", notice.id))
                                        .exists()
                                );
                            }
                            Err(error) => panic!("unexpected enqueue failure: {error}"),
                        }
                    }
                    admitted
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(!admitted.is_empty());
    assert_eq!(world.queued(), admitted.len());
    assert_eq!(
        admitted
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        admitted.len()
    );
    for id in &admitted {
        let notice = read_notice(&world.context.queue.join(format!("{id}.json"))).unwrap();
        assert_eq!(&notice.id, id);
    }
    for _ in admitted.len()..MAX_QUEUED {
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn),
        )
        .unwrap();
    }
    assert_eq!(world.queued(), MAX_QUEUED);
    assert!(
        enqueue(
            &world.context,
            &Notice::new(&world.context, FailureKind::ChildSpawn)
        )
        .is_err()
    );
}

#[test]
fn queue_contention_waits_until_its_deadline_and_recovers_after_release() {
    let world = World::new();
    ensure_directory(&world.context.queue).unwrap();
    let path = world.context.queue.join(".lock");
    let held = lock(&path).unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(queue_lock(&path), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert_eq!(world.queued(), 0);
    drop(held);
    enqueue(
        &world.context,
        &Notice::new(&world.context, FailureKind::ChildSpawn),
    )
    .unwrap();
    assert_eq!(world.queued(), 1);
}

#[tokio::test]
async fn blocked_disk_work_returns_unconfirmed_at_a_deadline() {
    let (release, waiting) = std::sync::mpsc::channel::<()>();
    let before = std::time::Instant::now();
    let result = bounded_disk(move || {
        // A finite fail-safe also releases this owned worker if the test fails.
        let _ = waiting.recv_timeout(Duration::from_secs(5));
        Ok(())
    })
    .await;
    let _ = release.send(());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(before.elapsed() < Duration::from_secs(4));
}

#[test]
fn lease_release_does_not_depend_on_inherited_descriptors_closing() {
    let world = World::new();
    let path = world.dir.path().join("owned-lease");
    let lease = lock(&path).unwrap();
    let inherited = lease.0.try_clone().unwrap();
    assert!(matches!(lock(&path), Err(error) if error.kind()==io::ErrorKind::WouldBlock));
    drop(lease);
    let replacement = lock(&path).expect("scope exit must release ownership despite the duplicate");
    assert!(inherited.metadata().unwrap().is_file());
    drop(replacement);
    drop(inherited);
}
