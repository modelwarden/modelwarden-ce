use mw_core::{
    ComponentLogger,
    config::{LogDrainConfig, ModelWardenConfig, validate_config},
    log_drains::{LogDrainDispatcher, LogDrainError, drain_failure_event, report_drain_failures},
    observability::ErrorStore,
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const KEY: &str = "Bearer drain-header-canary";
const PRIVATE_PATH: &str = "/drain-url-canary?token=drain-query-canary";
const BODY_SECRET: &str = "drain-payload-canary";

fn config(name: &str, endpoint: &str) -> LogDrainConfig {
    serde_json::from_value(json!({"name":name,"kind":"http","endpoint":endpoint,"headers":{"Authorization":KEY,"X-Drain-Token":"custom-header-canary"},"timeout_ms":1500})).unwrap()
}

async fn read_request(stream: &mut BufReader<TcpStream>) -> (String, String, Value) {
    let mut line = String::new();
    stream.read_line(&mut line).await.unwrap();
    let mut headers = String::new();
    let mut length = 0;
    loop {
        let mut header = String::new();
        assert!(stream.read_line(&mut header).await.unwrap() > 0);
        if header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse::<usize>().unwrap();
        }
        headers.push_str(&header);
    }
    assert!(length > 0 && length < 1 << 20);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    (line, headers, serde_json::from_slice(&body).unwrap())
}

fn no_secrets(value: impl std::fmt::Display) {
    let text = value.to_string();
    for secret in [
        KEY,
        "drain-url-canary",
        "drain-query-canary",
        "custom-header-canary",
        BODY_SECRET,
    ] {
        assert!(
            !text.contains(secret),
            "credential/payload leaked in diagnostic"
        );
    }
}

#[tokio::test]
async fn redirects_cannot_forward_drain_credentials_or_audit_payloads() {
    let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = format!("http://{}/unapproved", destination.local_addr().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{}", listener.local_addr().unwrap(), PRIVATE_PATH);
    let peer = tokio::spawn(async move {
        let mut receipts = Vec::new();
        for status in [301, 302, 303, 307, 308] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            receipts.push(read_request(&mut stream).await);
            stream.get_mut().write_all(format!("HTTP/1.1 {status} Redirect\r\nLocation: {redirect}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        }
        receipts
    });
    let sink = Mutex::new(ErrorStore::new());
    for status in [301, 302, 303, 307, 308] {
        let drain = config("redirect-fixture", &endpoint);
        no_secrets(format!("{drain:?}"));
        let errors = LogDrainDispatcher::new(vec![drain])
            .with_egress_policy(mw_core::egress_policy::EgressPolicy::loopback_for_test())
            .dispatch(json!({"payload":BODY_SECRET}))
            .await;
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].classification(), "http_status");
        assert!(errors[0].to_string().contains(&status.to_string()));
        no_secrets(format!("{errors:?}"));
        no_secrets(drain_failure_event(&errors).unwrap());
        report_drain_failures(&sink, &errors, "fixture");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), destination.accept())
            .await
            .is_err(),
        "redirected destination received a connection"
    );
    let receipts = peer.await.unwrap();
    assert_eq!(receipts.len(), 5);
    for (line, headers, body) in receipts {
        assert!(line.contains(PRIVATE_PATH));
        assert!(headers.contains(KEY));
        assert!(headers.contains("custom-header-canary"));
        assert_eq!(body["payload"], BODY_SECRET);
    }
    let errors = sink.lock().unwrap();
    assert_eq!(errors.len(), 5);
    no_secrets(serde_json::to_value(errors.all(0, 10)).unwrap());
}

#[tokio::test]
async fn invalid_headers_and_disabled_drains_do_not_open_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{}", listener.local_addr().unwrap(), PRIVATE_PATH);
    for (name, value) in [
        ("Authorization", "bad\nheader"),
        ("authorization", KEY),
        ("invalid header", KEY),
    ] {
        let mut drain = config("invalid-fixture", &endpoint);
        drain.headers.insert(name.into(), value.into());
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.logging.drains = vec![drain.clone()];
        let error = validate_config(&cfg).unwrap_err();
        no_secrets(error);
        let errors = LogDrainDispatcher::new(vec![drain])
            .with_egress_policy(mw_core::egress_policy::EgressPolicy::loopback_for_test())
            .dispatch(json!({"payload":BODY_SECRET}))
            .await;
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].classification(), "configuration");
        no_secrets(format!("{errors:?}"));
    }
    let mut disabled = config("disabled-fixture", &endpoint);
    disabled.enabled = false;
    assert!(
        LogDrainDispatcher::new(vec![disabled])
            .dispatch(json!({"payload":BODY_SECRET}))
            .await
            .is_empty()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn disconnected_receiver_and_legacy_errors_never_expose_transport_details() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{}", listener.local_addr().unwrap(), PRIVATE_PATH);
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        read_request(&mut stream).await;
    });
    let mut errors = LogDrainDispatcher::new(vec![config("connection-fixture", &endpoint)])
        .with_egress_policy(mw_core::egress_policy::EgressPolicy::loopback_for_test())
        .dispatch(json!({"payload":BODY_SECRET}))
        .await;
    peer.await.unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].classification(), "http_transport");
    errors.extend([
        LogDrainError::Http(endpoint.clone()),
        LogDrainError::Io(KEY.into()),
        LogDrainError::Serialize(BODY_SECRET.into()),
    ]);
    no_secrets(format!("{errors:?}"));
    for error in &errors {
        no_secrets(error);
    }
    no_secrets(drain_failure_event(&errors).unwrap());
}

#[tokio::test]
async fn cancelling_dispatch_closes_unfinished_http_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{}", listener.local_addr().unwrap(), PRIVATE_PATH);
    let (entered, ready) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        read_request(&mut stream).await;
        entered.send(()).unwrap();
        let mut byte = [0; 1];
        tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap()
    });
    let mut drain = config("cancel-fixture", &endpoint);
    drain.timeout_ms = 20_000;
    let pending = tokio::spawn(async move {
        LogDrainDispatcher::new(vec![drain])
            .with_egress_policy(mw_core::egress_policy::EgressPolicy::loopback_for_test())
            .dispatch(json!({"payload":BODY_SECRET}))
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), ready)
        .await
        .unwrap()
        .unwrap();
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(
        peer.await.unwrap(),
        0,
        "cancelled dispatch left the HTTP request open"
    );
}

#[tokio::test]
async fn component_drain_failures_reach_error_store_once_without_recursive_delivery() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}{}", listener.local_addr().unwrap(), PRIVATE_PATH);
    let peer = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let receipt = read_request(&mut stream).await;
        stream
            .get_mut()
            .write_all(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), listener.accept())
                .await
                .is_err(),
            "failure was recursively drained"
        );
        receipt
    });
    let sink = Arc::new(Mutex::new(ErrorStore::new()));
    let logger = ComponentLogger::new_with_drains_and_policy(
        temp.path().into(),
        vec![config("component-fixture", &endpoint)],
        Vec::new(),
        mw_core::egress_policy::EgressPolicy::loopback_for_test(),
    );
    logger.attach_error_store(&sink);
    logger.log_event("fixture.observation", &json!({"healthy":true}));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !sink.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (_, headers, payload) = peer.await.unwrap();
    assert!(headers.contains(KEY));
    assert_eq!(payload["event"], "fixture.observation");
    let errors = sink.lock().unwrap();
    assert_eq!(errors.len(), 1);
    let entries = errors.all(0, 10);
    assert!(entries[0].severity.is_error());
    assert_eq!(entries[0].metadata.as_ref().unwrap()["source"], "component");
    assert_eq!(
        entries[0].metadata.as_ref().unwrap()["drain"],
        "component-fixture"
    );
    no_secrets(serde_json::to_value(entries).unwrap());
}

#[tokio::test]
async fn component_publication_keeps_local_and_outbound_settings_current_during_config_writes() {
    for initially_enabled in [false, true] {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let current = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let current_endpoint = format!("http://{}/current", current.local_addr().unwrap());
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.egress.allow_loopback = true;
        cfg.logging.folder = temp.path().display().to_string();
        cfg.redact_keys.clear();
        if initially_enabled {
            cfg.logging.drains = vec![config(
                "old-fixture",
                &format!("http://{}/old", old.local_addr().unwrap()),
            )];
        }
        let shared = Arc::new(tokio::sync::RwLock::new(cfg));
        let logger = ComponentLogger::from_config(&*shared.read().await);
        {
            let mut cfg = shared.write().await;
            cfg.logging.drains = vec![config("current-fixture", &current_endpoint)];
            cfg.logging.drains[0]
                .headers
                .insert("Authorization".into(), "Bearer current-only".into());
            cfg.redact_keys = vec!["private_memo".into()];
            cfg.logging.folder = temp.path().join("current").display().to_string();
            logger.publish_config(&cfg);
        }
        let writer = shared.write().await;
        logger.log_event(
            "fixture.current_config",
            &json!({"private_memo":"memo-hidden-at-dispatch"}),
        );
        logger.flush();
        assert!(
            tokio::time::timeout(Duration::from_millis(75), old.accept())
                .await
                .is_err(),
            "startup destination received a request during a config write"
        );
        logger.flush_async().await;
        // Persistence runs off-executor using the committed current settings even
        // while the async config writer is held, and redacts before writing.
        let local = std::fs::read_to_string(
            temp.path()
                .join("current")
                .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive())),
        )
        .unwrap();
        assert!(!local.contains("memo-hidden-at-dispatch"));
        let local: Value = serde_json::from_str(local.trim()).unwrap();
        assert!(
            !temp
                .path()
                .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive()))
                .exists()
        );
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), current.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = BufReader::new(stream);
        let (line, headers, body) = read_request(&mut stream).await;
        assert!(line.contains("/current"));
        assert!(headers.contains("Bearer current-only"));
        assert!(!headers.contains(KEY));
        assert_ne!(body["data"]["private_memo"], "memo-hidden-at-dispatch");
        assert_eq!(local, body);
        drop(writer);
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut writer = shared.write().await;
        writer.logging.drains.clear();
        logger.publish_config(&writer);
        logger.log_event("fixture.disabled", &json!({"status":"disabled"}));
        drop(writer);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), current.accept())
                .await
                .is_err(),
            "disabled drain was revived"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(25), old.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn component_queued_deliveries_retain_the_local_event_snapshot_across_publication() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.egress.allow_loopback = true;
    cfg.logging.folder = temp.path().join("first").display().to_string();
    cfg.logging.drains = vec![config(
        "first",
        &format!("http://{}/first", first.local_addr().unwrap()),
    )];
    cfg.logging.drains[0]
        .headers
        .insert("Authorization".into(), "Bearer first-admitted".into());
    cfg.redact_keys = vec!["first_private".into()];
    let logger = ComponentLogger::from_config(&cfg);
    let state = logger.logging_state();
    let first_snapshot = state.snapshot();
    let data = json!({"first_private":"FIRST_DATA", "second_private":"SECOND_DATA"});
    logger.log_event("fixture.first", &data);

    cfg.logging.folder = temp.path().join("second").display().to_string();
    cfg.logging.drains = vec![config(
        "second",
        &format!("http://{}/second", second.local_addr().unwrap()),
    )];
    cfg.logging.drains[0]
        .headers
        .insert("Authorization".into(), "Bearer second-admitted".into());
    cfg.redact_keys = vec!["second_private".into()];
    logger.publish_config(&cfg);
    assert!(!Arc::ptr_eq(&first_snapshot, &state.snapshot()));
    logger.log_event("fixture.second", &data);

    // No await yet: neither spawned send has polled. A third publication must
    // disable new sends without changing either already-recorded event.
    cfg.logging.drains.clear();
    logger.publish_config(&cfg);
    logger.log_event(
        "fixture.disabled",
        &json!({"second_private":"DISABLED_DATA"}),
    );

    for (name, listener, auth, private, visible) in [
        (
            "first",
            &first,
            "Bearer first-admitted",
            "FIRST_DATA",
            "SECOND_DATA",
        ),
        (
            "second",
            &second,
            "Bearer second-admitted",
            "SECOND_DATA",
            "FIRST_DATA",
        ),
    ] {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = BufReader::new(stream);
        let (line, headers, body) = read_request(&mut stream).await;
        logger.flush();
        assert!(line.contains(&format!("/{name}")));
        assert!(headers.contains(auth));
        logger.flush_async().await;
        let local = std::fs::read_to_string(
            temp.path()
                .join(name)
                .join(format!("mw-{}.jsonl", chrono::Local::now().date_naive())),
        )
        .unwrap();
        let local: Value = serde_json::from_str(local.lines().next().unwrap()).unwrap();
        assert_eq!(local, body, "local and remote generations differ");
        assert!(!body.to_string().contains(private));
        assert!(body.to_string().contains(visible));
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}

#[test]
fn component_unadmitted_settings_never_record_the_raw_event() {
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let logger = ComponentLogger::unavailable();
    logger.attach_error_store(&errors);
    logger.log_event("fixture.raw", &json!({"private":"UNADMITTED_SECRET"}));
    assert!(logger.log_dir().is_none());
    let guard = errors.lock().unwrap();
    let events = guard.all(0, 10);
    assert_eq!(events.len(), 1);
    let text = serde_json::to_string(&events).unwrap();
    assert!(text.contains("component.configuration.unavailable"));
    assert!(!text.contains("UNADMITTED_SECRET"));
    assert!(!text.contains("fixture.raw"));
}
