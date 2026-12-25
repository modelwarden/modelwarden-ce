use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use mw_core::config::NotificationChannelConfig;
use mw_core::egress_policy::EgressPolicy;
use mw_proxy::notifications::{
    NotificationTestSendError, send_test_notification, send_test_notification_with_policy,
};

async fn send_test_loopback(
    channel: NotificationChannelConfig,
) -> Result<(), NotificationTestSendError> {
    send_test_notification_with_policy(channel, &EgressPolicy::loopback_for_test(), &[]).await
}

fn captured(store: &mw_core::observability::ErrorStore) -> usize {
    store
        .all(0, usize::MAX)
        .iter()
        .map(|report| usize::try_from(report.occurrence_count()).unwrap_or(usize::MAX))
        .sum()
}
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[path = "support/notification_smtp.rs"]
mod notification_smtp;

fn config(kind: &str, endpoint: &str) -> NotificationChannelConfig {
    serde_json::from_value(json!({
        "name":"synthetic-delivery-test", "kind":kind, "enabled":true,
        "endpoint":endpoint, "timeout_ms":1000,
        "headers":{"X-Fixture-Authorization":"synthetic-webhook-key"},
        "smtp_port":25, "smtp_from":"sender@example.invalid",
        "smtp_to":["one@example.invalid","two@example.invalid"],
    }))
    .unwrap()
}

fn builtin_webhook_alerts() -> mw_core::observability::AlertStore {
    let mut store = mw_core::observability::AlertStore::new();
    let mut rule = mw_core::observability::default_alert_rules()
        .into_iter()
        .find(|rule| rule.metric_type == mw_core::observability::AlertMetricType::BlockRate)
        .unwrap();
    rule.channels
        .push(mw_core::observability::AlertChannel::Webhook);
    let id = rule.id.clone();
    store.update_rule(&id, rule).unwrap();
    store
}

type Received = Arc<Mutex<Vec<(HeaderMap, Value)>>>;

fn credential_directory() -> tempfile::TempDir {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

#[tokio::test]
async fn prepared_notification_sources_reach_all_http_senders_after_source_deletion() {
    use mw_core::{
        config::ModelWardenConfig, credentials::SecretReference,
        notification_credentials::PreparedNotificationCredentials,
        sensitive_file::write_sensitive_file_async,
    };
    let temp = credential_directory();
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/referenced-private-path",
        listener.local_addr().unwrap()
    );
    let task = tokio::spawn({
        let received = received.clone();
        async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/referenced-private-path", post(receiver))
                    .with_state(received),
            )
            .await
            .unwrap();
        }
    });
    let endpoint_file = temp.path().join("endpoint");
    let key_file = temp.path().join("header");
    write_sensitive_file_async(&endpoint_file, endpoint.as_bytes())
        .await
        .unwrap();
    write_sensitive_file_async(&key_file, b"Bearer prepared-notification")
        .await
        .unwrap();
    let mut cfg = ModelWardenConfig::default_valid();
    {
        let kind = "Webhook";
        let mut ch = config(kind, "");
        ch.name = kind.into();
        ch.headers.clear();
        ch.credential_refs.endpoint = Some(SecretReference::File {
            path: endpoint_file.clone(),
        });
        ch.credential_refs.headers.insert(
            "Authorization".into(),
            SecretReference::File {
                path: key_file.clone(),
            },
        );

        cfg.alerting.notification_channels.push(ch);
    }
    let prepared = PreparedNotificationCredentials::prepare_sync(&cfg);
    prepared.ensure_ready().unwrap();
    for path in [endpoint_file, key_file] {
        std::fs::remove_file(path).unwrap();
    }
    for ch in &cfg.alerting.notification_channels {
        send_test_loopback(prepared.resolve(ch).unwrap())
            .await
            .unwrap();
    }
    let values = received.lock().unwrap();
    assert_eq!(values.len(), 1);
    for (headers, _) in &*values {
        assert_eq!(headers["Authorization"], "Bearer prepared-notification");
    }
    assert!(
        !serde_json::to_string(&cfg)
            .unwrap()
            .contains("Bearer prepared-notification")
    );
    task.abort();
}

#[tokio::test]
async fn unprepared_references_and_invalid_auth_headers_never_reach_http_or_smtp_peers() {
    use mw_core::credentials::SecretReference;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = format!("http://{address}/must-not-send");
    for kind in ["Webhook", "Email"] {
        let mut ch = config(
            kind,
            if kind == "Email" {
                "127.0.0.1"
            } else {
                &endpoint
            },
        );
        ch.smtp_port = Some(address.port());
        if kind == "Email" {
            ch.smtp_password = None;
            ch.credential_refs.smtp_password = Some(SecretReference::Environment {
                name: "MISSING_NOTIFICATION_FIXTURE".into(),
            });
        } else {
            ch.credential_refs.headers.insert(
                "Authorization".into(),
                SecretReference::Environment {
                    name: "MISSING_NOTIFICATION_FIXTURE".into(),
                },
            );
        }
        assert_eq!(
            send_test_notification(ch).await.unwrap_err(),
            NotificationTestSendError::Configuration
        );
    }
    let mut invalid = config("Webhook", &endpoint);
    invalid.headers.insert(
        "Authorization".into(),
        "private-canary\r\nInjected: true".into(),
    );
    assert_eq!(
        send_test_notification(invalid).await.unwrap_err(),
        NotificationTestSendError::Configuration
    );
    let mut duplicate = config("Webhook", &endpoint);
    duplicate
        .headers
        .insert("Authorization".into(), "first".into());
    duplicate
        .headers
        .insert("authorization".into(), "second".into());
    assert_eq!(
        send_test_notification(duplicate).await.unwrap_err(),
        NotificationTestSendError::Configuration
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
}

async fn receiver(
    State(received): State<Received>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    received.lock().unwrap().push((headers, body));
    StatusCode::NO_CONTENT
}

#[tokio::test]
async fn notification_redirects_never_forward_headers_or_payload_credentials() {
    // Bind both destinations first. The second listener deliberately accepts
    // nothing until after all requests, so even a connection is a test failure.
    let destination = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirected = format!("http://{}/unapproved", destination.local_addr().unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/configured", listener.local_addr().unwrap());
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(AtomicU16::new(307));
    let app = Router::new().route(
        "/configured",
        post({
            let received = received.clone();
            let status = status.clone();
            move |headers: HeaderMap, Json(body): Json<Value>| {
                received.lock().unwrap().push((headers, body));
                let location = redirected.clone();
                let code = StatusCode::from_u16(status.load(Ordering::SeqCst)).unwrap();
                async move { (code, [(axum::http::header::LOCATION, location)]) }
            }
        }),
    );
    let peer = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for code in [301, 302, 303, 307, 308] {
        status.store(code, Ordering::SeqCst);
        for kind in ["Webhook"] {
            assert_eq!(
                send_test_loopback(config(kind, &endpoint))
                    .await
                    .unwrap_err(),
                NotificationTestSendError::Http,
                "{kind} must report redirect {code} as failed delivery"
            );
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), destination.accept())
            .await
            .is_err(),
        "notification connected to an unapproved redirected destination"
    );
    let receipts = received.lock().unwrap();
    assert_eq!(receipts.len(), 5);
    for (headers, _) in receipts.iter() {
        assert_eq!(headers["X-Fixture-Authorization"], "synthetic-webhook-key");
    }
    peer.abort();
}

#[tokio::test]
async fn prepared_notification_publication_retains_loaded_sources_and_rejects_failed_enable() {
    use mw_core::{
        config::ModelWardenConfig,
        credentials::{CredentialError, SecretReference},
        notification_credentials::PreparedNotificationCredentials,
        sensitive_file::write_sensitive_file_async,
    };
    use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
    use tokio::sync::RwLock;

    async fn publish_channels(
        built: &RouterBuildResult,
        candidate: &ModelWardenConfig,
    ) -> Result<(), CredentialError> {
        let _writer = built.state.config_write_lock.lock_owned().await;
        let credentials = &built.notification_credentials;
        let prepared =
            PreparedNotificationCredentials::prepare_update(candidate, credentials.snapshot())
                .await?;
        let mut running = built.config.write().await;
        running
            .alerting
            .notification_channels
            .clone_from(&candidate.alerting.notification_channels);
        credentials.apply_snapshot(prepared);
        Ok(())
    }

    async fn send_from_running(built: &RouterBuildResult) {
        let resolved = {
            let running = built.config.read().await;
            built
                .notification_credentials
                .snapshot()
                .resolve(&running.alerting.notification_channels[0])
                .unwrap()
        };
        send_test_loopback(resolved).await.unwrap();
    }

    let temp = credential_directory();
    let source = temp.path().join("mounted-notification-key");
    let saved = temp.path().join("config.json");
    write_sensitive_file_async(&source, b"Bearer mounted-A")
        .await
        .unwrap();
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/receiver", post(receiver))
        .with_state(received.clone());
    let peer = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.enabled = false;
    cfg.audit.enabled = false;
    cfg.audit.log_dir = temp.path().join("audit").display().to_string();
    cfg.logging.folder = temp.path().join("logs").display().to_string();
    cfg.dashboard.password = "mounted-notification-fixture".into();
    cfg.dashboard.config_file_path = Some(saved.clone());
    cfg.route.clear();
    cfg.provider_accounts.clear();
    cfg.provider_models.clear();
    cfg.judge.provider_chain.clear();
    let mut ch = config("Webhook", &format!("{endpoint}/receiver"));
    ch.headers.clear();
    ch.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::File {
            path: source.clone(),
        },
    );
    cfg.alerting.enabled = true;
    cfg.alerting.notification_channels = vec![ch];
    write_sensitive_file_async(&saved, &serde_json::to_vec_pretty(&cfg).unwrap())
        .await
        .unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(cfg.clone())),
        saved.clone(),
    );
    assert!(built.operator_auth_ready && built.client_key_ready);
    assert_eq!(
        built
            .config
            .read()
            .await
            .alerting
            .notification_channels
            .len(),
        1
    );
    assert!(
        built
            .notification_credentials
            .snapshot()
            .ensure_ready()
            .is_ok()
    );
    let original = built.notification_credentials.snapshot();
    let saved_bytes = std::fs::read(&saved).unwrap();
    std::fs::remove_file(&source).unwrap();
    cfg.alerting.notification_channels[0].timeout_ms = 2100;
    publish_channels(&built, &cfg).await.unwrap();
    assert!(Arc::ptr_eq(
        &original,
        &built.notification_credentials.snapshot()
    ));
    assert_eq!(
        built.config.read().await.alerting.notification_channels[0].timeout_ms,
        2100
    );
    send_from_running(&built).await;
    assert_eq!(
        received.lock().unwrap()[0].0["Authorization"],
        "Bearer mounted-A"
    );

    cfg.alerting.notification_channels[0].enabled = false;
    publish_channels(&built, &cfg).await.unwrap();
    let dormant = built.notification_credentials.snapshot();
    cfg.alerting.notification_channels[0].enabled = true;
    let error = publish_channels(&built, &cfg)
        .await
        .expect_err("a newly enabled channel needs a ready credential");
    assert_eq!(error, CredentialError::Unavailable);
    let safe = error.to_string();
    assert!(!safe.contains("mounted-notification-key") && !safe.contains("Bearer mounted"));
    assert_eq!(std::fs::read(&saved).unwrap(), saved_bytes);
    assert!(Arc::ptr_eq(
        &dormant,
        &built.notification_credentials.snapshot()
    ));
    assert!(!built.config.read().await.alerting.notification_channels[0].enabled);

    write_sensitive_file_async(&source, b"Bearer mounted-B")
        .await
        .unwrap();
    publish_channels(&built, &cfg).await.unwrap();
    let restored = built.notification_credentials.snapshot();
    assert_ne!(restored.revision(), dormant.revision());
    std::fs::remove_file(&source).unwrap();
    send_from_running(&built).await;

    let replacement = temp.path().join("mounted-notification-replacement");
    write_sensitive_file_async(&replacement, b"Bearer mounted-C")
        .await
        .unwrap();
    cfg.alerting.notification_channels[0]
        .credential_refs
        .headers
        .insert(
            "Authorization".into(),
            SecretReference::File { path: replacement },
        );
    publish_channels(&built, &cfg).await.unwrap();
    assert_ne!(
        built.notification_credentials.snapshot().revision(),
        restored.revision()
    );
    send_from_running(&built).await;
    let running = built.config.read().await;
    assert!(
        !serde_json::to_string(&running.alerting.notification_channels)
            .unwrap()
            .contains("Bearer mounted")
    );
    assert_eq!(std::fs::read(&saved).unwrap(), saved_bytes);
    let values = received.lock().unwrap();
    assert_eq!(values.len(), 3);
    assert_eq!(values[1].0["Authorization"], "Bearer mounted-B");
    assert_eq!(values[2].0["Authorization"], "Bearer mounted-C");
    peer.abort();
}

#[tokio::test]
async fn dashboard_test_sender_delivers_actual_provider_payloads_to_local_receivers() {
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/fixture-secret-path",
        listener.local_addr().unwrap()
    );
    let app = Router::new()
        .route("/fixture-secret-path", post(receiver))
        .with_state(received.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    for kind in ["Webhook"] {
        send_test_loopback(config(kind, &endpoint)).await.unwrap();
    }
    task.abort();
    let values = received.lock().unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(
        values[0].0["X-Fixture-Authorization"],
        "synthetic-webhook-key"
    );
    assert_eq!(values[0].1["rule_name"], "Dashboard delivery test");
    for (_, value) in values.iter() {
        assert!(!value.to_string().contains("tool_args"));
        assert!(!value.to_string().contains("request_body"));
    }
}

#[tokio::test]
async fn smtp_test_uses_actual_sender_and_reports_tls_rejection_without_downgrading() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut read = BufReader::new(read);
        write
            .write_all(b"220 localhost ESMTP fixture\r\n")
            .await
            .unwrap();
        let mut line = String::new();
        read.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("EHLO"), "{line}");
        write
            .write_all(b"250-localhost\r\n250 STARTTLS\r\n")
            .await
            .unwrap();
        line.clear();
        read.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim(), "STARTTLS");
        write
            .write_all(b"454 TLS unavailable in synthetic receiver\r\n")
            .await
            .unwrap();
    });
    let mut channel = config("Email", "127.0.0.1");
    channel.smtp_port = Some(address.port());
    let result = tokio::time::timeout(Duration::from_secs(4), send_test_loopback(channel))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err(), NotificationTestSendError::Smtp);
    tokio::time::timeout(Duration::from_secs(4), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn failed_and_disabled_sends_do_not_report_success_or_leak_destination() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}/private-webhook-canary");
    let retryable_endpoint = format!("http://{addr}/bad-gateway-canary");
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route(
                    "/bad-gateway-canary",
                    axum::routing::any(|| async { StatusCode::BAD_GATEWAY }),
                )
                .fallback(|| async { StatusCode::BAD_REQUEST }),
        )
        .await
        .unwrap();
    });
    // Wave 5 (R16-B-1) classifies non-retryable 4xx webhook responses as
    // `Configuration`, while 5xx responses stay retryable `Http`.
    let bad_request = send_test_loopback(config("Webhook", &endpoint))
        .await
        .unwrap_err();
    assert_eq!(bad_request, NotificationTestSendError::Configuration);
    let bad_gateway = send_test_loopback(config("Webhook", &retryable_endpoint))
        .await
        .unwrap_err();
    assert_eq!(bad_gateway, NotificationTestSendError::Http);
    let mut disabled = config("Webhook", &endpoint);
    disabled.enabled = false;
    assert_eq!(
        send_test_notification(disabled).await.unwrap_err(),
        NotificationTestSendError::Configuration
    );
    task.abort();
}

#[tokio::test]
async fn malformed_http_notification_settings_fail_as_configuration_before_transport() {
    for kind in ["Webhook"] {
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            send_test_notification(config(kind, "http://[::1")),
        )
        .await
        .expect("malformed request settings must fail without transport")
        .unwrap_err();
        assert_eq!(error, NotificationTestSendError::Configuration, "{kind}");
        assert_eq!(
            error.as_str(),
            "notification configuration is invalid",
            "{kind}"
        );
    }
}

#[tokio::test]
async fn invalid_email_configuration_fails_before_opening_a_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut invalid_sender = config("Email", "127.0.0.1");
    invalid_sender.smtp_port = Some(address.port());
    invalid_sender.smtp_from = Some("invalid sender".into());
    let mut invalid_recipient = config("Email", "127.0.0.1");
    invalid_recipient.smtp_port = Some(address.port());
    invalid_recipient.smtp_to = Some(vec!["invalid recipient".into()]);
    let mut empty_recipients = config("Email", "127.0.0.1");
    empty_recipients.smtp_port = Some(address.port());
    empty_recipients.smtp_to = Some(Vec::new());
    let invalid_relay = config("Email", "invalid relay host");

    for (case, channel) in [
        ("sender", invalid_sender),
        ("recipient", invalid_recipient),
        ("empty recipients", empty_recipients),
        ("relay", invalid_relay),
    ] {
        let error = send_test_notification(channel).await.unwrap_err();
        assert_eq!(error, NotificationTestSendError::Configuration, "{case}");
        assert_eq!(
            error.as_str(),
            "notification configuration is invalid",
            "{case}"
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "invalid SMTP configuration unexpectedly reached the receiver"
    );
}

#[tokio::test]
async fn automatic_delivery_uses_reloaded_credentials_and_global_enable_flag() {
    use mw_core::{
        config::ModelWardenConfig,
        health_history::HealthHistory,
        kill_switch::KillSwitchState,
        notifications::NotificationDispatcher,
        observability::{
            AlertChannel, ErrorCategory, ErrorSeverity, ErrorStore, ObservabilityStore,
        },
    };
    use mw_proxy::alert_evaluator::{AlertEvaluator, AlertMetricSources};
    use std::sync::atomic::AtomicU64;
    use tokio::sync::RwLock;
    let (sent, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let response_status = Arc::new(AtomicU16::new(StatusCode::NO_CONTENT.as_u16()));
    let response_status_for_server = response_status.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/receiver", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().route(
                "/receiver",
                post(move |headers: HeaderMap| {
                    let sent = sent.clone();
                    let response_status = response_status_for_server.clone();
                    async move {
                        sent.send(
                            headers["X-Fixture-Authorization"]
                                .to_str()
                                .unwrap()
                                .to_owned(),
                        )
                        .unwrap();
                        StatusCode::from_u16(response_status.load(Ordering::Relaxed)).unwrap()
                    }
                }),
            ),
        )
        .await
        .unwrap();
    });
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.egress.allow_loopback = true;
    cfg.alerting.notification_channels = vec![config("Webhook", &endpoint)];
    let config_source = Arc::new(RwLock::new(cfg));
    let alerts = Arc::new(std::sync::RwLock::new(builtin_webhook_alerts()));
    let observations = Arc::new(RwLock::new(ObservabilityStore::new()));
    let error_store = Arc::new(Mutex::new(ErrorStore::new()));
    observations
        .write()
        .await
        .ingest_audit_event(&mw_core::types::AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            final_action: "deny".into(),
            ..Default::default()
        });
    let evaluator = AlertEvaluator::new(
        alerts.clone(),
        observations,
        AlertMetricSources {
            kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
            health_history: Arc::new(RwLock::new(HealthHistory::new())),
            config_version: Arc::new(AtomicU64::new(0)),
            circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
        },
        Arc::new(NotificationDispatcher::empty()),
        Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
    )
    .with_notification_config(config_source.clone())
    .with_error_store(error_store.clone());
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), seen.recv())
            .await
            .unwrap()
            .as_deref(),
        Some("synthetic-webhook-key")
    );
    assert!(error_store.lock().unwrap().is_empty());
    config_source.write().await.alerting.notification_channels[0]
        .headers
        .insert(
            "X-Fixture-Authorization".into(),
            "reloaded-synthetic-key".into(),
        );
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), seen.recv())
            .await
            .unwrap()
            .as_deref(),
        Some("reloaded-synthetic-key")
    );
    assert!(error_store.lock().unwrap().is_empty());

    response_status.store(StatusCode::SERVICE_UNAVAILABLE.as_u16(), Ordering::Relaxed);
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), seen.recv())
            .await
            .unwrap()
            .as_deref(),
        Some("reloaded-synthetic-key")
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if error_store.lock().unwrap().len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut attempts_503 = 0usize;
    while seen.try_recv().is_ok() {
        attempts_503 += 1;
    }
    assert!(
        attempts_503 >= 1,
        "transient 503 retries should also deliver"
    );
    {
        let store = error_store.lock().unwrap();
        let report = store.all(0, 1)[0];
        assert_eq!(report.category, ErrorCategory::UpstreamError);
        assert_eq!(report.severity, ErrorSeverity::Error);
        assert_eq!(
            report.fingerprint.as_deref(),
            Some("automatic.notification_delivery:delivery:Webhook")
        );
        assert_eq!(
            report.metadata,
            Some(json!({
                "operation": "notification_delivery",
                "phase": "delivery",
                "channel_kind": "Webhook",
            }))
        );
        let projection = serde_json::to_string(report).unwrap();
        assert!(!projection.contains("reloaded-synthetic-key"));
        assert!(!projection.contains(&endpoint));
    }

    response_status.store(StatusCode::NO_CONTENT.as_u16(), Ordering::Relaxed);
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), seen.recv())
            .await
            .unwrap()
            .as_deref(),
        Some("reloaded-synthetic-key")
    );
    config_source.write().await.alerting.enabled = false;
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), seen.recv())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(error_store.lock().unwrap().len(), 1);
    task.abort();
}

#[tokio::test]
async fn automatic_notification_sources_keep_loaded_values_and_isolate_unavailable_channels() {
    use mw_core::{
        config::ModelWardenConfig,
        credentials::SecretReference,
        health_history::HealthHistory,
        kill_switch::KillSwitchState,
        notification_credentials::{NotificationCredentialState, PreparedNotificationCredentials},
        notifications::NotificationDispatcher,
        observability::{AlertChannel, ErrorCategory, ErrorStore, ObservabilityStore},
        sensitive_file::write_sensitive_file_async,
    };
    use mw_proxy::alert_evaluator::{AlertEvaluator, AlertMetricSources};
    use std::sync::atomic::AtomicU64;
    use tokio::sync::RwLock;
    let temp = credential_directory();
    let source = temp.path().join("automatic-key");
    write_sensitive_file_async(&source, b"Bearer automatic-A")
        .await
        .unwrap();
    let (sent, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/receiver", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/receiver",
        post(move |headers: HeaderMap| {
            sent.send(headers["Authorization"].to_str().unwrap().to_owned())
                .unwrap();
            async { StatusCode::NO_CONTENT }
        }),
    );
    let peer = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.egress.allow_loopback = true;
    let mut good = config("Webhook", &endpoint);
    good.headers.clear();
    good.name = "ready".into();
    good.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::File {
            path: source.clone(),
        },
    );
    let mut bad = good.clone();
    bad.name = "unavailable".into();
    bad.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::File {
            path: temp.path().join("missing"),
        },
    );
    cfg.alerting.notification_channels = vec![good, bad];
    let credentials =
        NotificationCredentialState::new(PreparedNotificationCredentials::prepare_sync(&cfg));
    let config_source = Arc::new(RwLock::new(cfg.clone()));
    let alerts = Arc::new(std::sync::RwLock::new(builtin_webhook_alerts()));
    let observations = Arc::new(RwLock::new(ObservabilityStore::new()));
    observations
        .write()
        .await
        .ingest_audit_event(&mw_core::types::AuditEvent {
            allocation_id: None,
            allocation_displaced_flag_reason: None,
            allocation_observation_status: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            final_action: "deny".into(),
            ..Default::default()
        });
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let evaluator = AlertEvaluator::new(
        alerts.clone(),
        observations,
        AlertMetricSources {
            kill_switch: Arc::new(KillSwitchState::new(&Default::default())),
            health_history: Arc::new(RwLock::new(HealthHistory::new())),
            config_version: Arc::new(AtomicU64::new(0)),
            circuit_breaker_trip_count: Arc::new(AtomicU64::new(0)),
        },
        Arc::new(NotificationDispatcher::empty()),
        Arc::new(std::sync::RwLock::new(vec![AlertChannel::Webhook])),
    )
    .with_notification_config(config_source.clone())
    .with_notification_credentials(credentials.clone())
    .with_error_store(errors.clone());
    for (cycle, expected) in [
        "Bearer automatic-A",
        "Bearer automatic-A",
        "Bearer automatic-B",
    ]
    .into_iter()
    .enumerate()
    {
        if cycle == 1 {
            write_sensitive_file_async(&source, b"Bearer automatic-B")
                .await
                .unwrap();
            cfg.alerting.notification_channels[0].timeout_ms = 2100;
            let old = credentials.snapshot();
            let retained = PreparedNotificationCredentials::prepare_update(&cfg, old.clone())
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&retained, &old));
            let mut guard = config_source.write().await;
            credentials.apply_snapshot(retained);
            *guard = cfg.clone();
        } else if cycle == 2 {
            let reloaded = PreparedNotificationCredentials::prepare_channel_reload(
                &cfg,
                credentials.snapshot(),
                "ready",
            )
            .await
            .unwrap();
            let _guard = config_source.write().await;
            credentials.apply_snapshot(reloaded);
            std::fs::remove_file(&source).unwrap();
        }
        *alerts.write().unwrap() = builtin_webhook_alerts();
        evaluator.run_cycle().await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), seen.recv())
                .await
                .unwrap()
                .as_deref(),
            Some(expected)
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while captured(&errors.lock().unwrap()) < cycle + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    {
        let store = errors.lock().unwrap();
        assert_eq!(captured(&store), 3);
        for report in store.all(0, 10) {
            assert_eq!(report.category, ErrorCategory::ConfigError);
            let text = serde_json::to_string(report).unwrap();
            assert!(!text.contains("automatic-key") && !text.contains("Bearer automatic"));
        }
    }
    cfg.alerting.enabled = false;
    let dormant = PreparedNotificationCredentials::prepare_update(&cfg, credentials.snapshot())
        .await
        .unwrap();
    {
        let mut guard = config_source.write().await;
        credentials.apply_snapshot(dormant);
        *guard = cfg;
    }
    *alerts.write().unwrap() = builtin_webhook_alerts();
    evaluator.run_cycle().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), seen.recv())
            .await
            .is_err()
    );
    assert_eq!(captured(&errors.lock().unwrap()), 3);
    peer.abort();
}
