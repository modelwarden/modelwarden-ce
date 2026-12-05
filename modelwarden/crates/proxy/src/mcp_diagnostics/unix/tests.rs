use super::*;

#[tokio::test]
async fn pipeline_observer_delivers_safe_events_and_shutdown_closes_live_sender() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let _router = world.receiver(store.clone());
    let reporter = crate::mcp_diagnostics::Reporter::new(world.path.clone());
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
        let reporter = crate::mcp_diagnostics::Reporter::new(world.path.clone());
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
        report_event(&world.path, event).await,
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
        let router = axum::Router::new().route("/probe", axum::routing::get(|| async { "ok" }));
        attach(router, Some(&self.path), store)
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
    assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
    let retired = [
        "audit_persistence",
        "log_drain_configuration",
        "log_drain_delivery",
        "wrapper_credentials",
    ]
    .map(|kind| {
        let mut value = serde_json::to_value(&notice).unwrap();
        value["kind"] = serde_json::json!(kind);
        serde_json::to_vec(&value).unwrap()
    });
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
    ]
    .into_iter()
    .chain(retired)
    {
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
        report(&world.path, FailureKind::ChildSpawn).await,
        Delivery::Received
    ));
    drop(router);
    closed(&world.context).await;
    let stale = std::os::unix::net::UnixListener::bind(&world.context.socket).unwrap();
    fs::set_permissions(&world.context.socket, fs::Permissions::from_mode(0o600)).unwrap();
    drop(stale);
    let router = world.receiver(store.clone());
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn).await,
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
        sends.spawn(async move { report(&path, FailureKind::LaunchCredentials).await });
    }
    while let Some(result) = sends.join_next().await {
        assert!(matches!(result.unwrap(), Delivery::Received));
    }
    assert_eq!(store.lock().unwrap().len(), MAX_CLIENTS);
    assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn absent_receiver_is_unconfirmed_without_spooling_and_new_live_delivery_recovers() {
    let world = World::new();
    let saved = fs::read(&world.path).unwrap();
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn).await,
        Delivery::Unavailable
    ));
    assert!(!world.path.with_file_name("config.json.mcp-errors").exists());
    assert_eq!(fs::read(&world.path).unwrap(), saved);
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    let router = world.receiver(store.clone());
    assert!(
        store.lock().unwrap().is_empty(),
        "past failures are not replayed"
    );
    assert!(matches!(
        report(&world.path, FailureKind::ChildSpawn).await,
        Delivery::Received
    ));
    assert_eq!(store.lock().unwrap().len(), 1);
    drop(router);
    closed(&world.context).await;
}

#[tokio::test]
async fn in_memory_reporting_does_not_require_a_writable_config_directory() {
    let world = World::new();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
    fs::set_permissions(world.dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let router = world.receiver(store.clone());
    let result = report(&world.path, FailureKind::ChildSpawn).await;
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
fn receiver_lock_symlink_is_rejected_without_touching_its_target() {
    let unsafe_world = World::new();
    let lock_target = unsafe_world.dir.path().join("lock-target");
    mw_core::sensitive_file::write_sensitive_file_sync(&lock_target, b"untouched").unwrap();
    std::os::unix::fs::symlink(&lock_target, &unsafe_world.context.receiver_lock).unwrap();
    assert!(lock(&unsafe_world.context.receiver_lock).is_err());
    assert_eq!(fs::read_to_string(lock_target).unwrap(), "untouched");
    fs::remove_file(&unsafe_world.context.receiver_lock).unwrap();
}

#[tokio::test]
async fn unsafe_socket_is_preserved_and_receiver_unavailability_is_reported() {
    let world = World::new();
    ensure_directory(&world.context.runtime).unwrap();
    mw_core::sensitive_file::write_sensitive_file_sync(&world.context.socket, b"untouched")
        .unwrap();
    let store = Arc::new(Mutex::new(ErrorStore::new()));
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
}

#[tokio::test]
async fn blocked_context_setup_returns_unconfirmed_at_a_deadline() {
    let (release, waiting) = std::sync::mpsc::channel::<()>();
    let before = std::time::Instant::now();
    let result = bounded_context_setup(move || {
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
