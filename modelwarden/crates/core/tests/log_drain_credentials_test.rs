use mw_core::{
    config::{LogDrainConfig, ModelWardenConfig, validate_config},
    credentials::SecretReference,
    log_drain_credentials::PreparedLogDrainCredentials,
    log_drains::LogDrainDispatcher,
    logging_runtime::PreparedLogging,
    sensitive_file::{create_private_directory, write_sensitive_file_async},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::remove_dir(directory.path()).unwrap();
    create_private_directory(directory.path()).unwrap();
    directory
}

async fn source(directory: &std::path::Path, name: &str, value: &str) -> SecretReference {
    let path = directory.join(name);
    write_sensitive_file_async(&path, value.as_bytes())
        .await
        .unwrap();
    SecretReference::File { path }
}

fn drain(name: &str, endpoint: SecretReference, header: SecretReference) -> LogDrainConfig {
    serde_json::from_value(json!({"name":name,"kind":"http","credential_refs":{"endpoint":endpoint,"headers":{"Authorization":header,"X-Same-Source":header}},"timeout_ms":2000})).unwrap()
}

async fn receipt(
    listener: &TcpListener,
    config: &ModelWardenConfig,
    prepared: Arc<PreparedLogDrainCredentials>,
) -> Vec<(String, String, Value)> {
    let dispatcher = LogDrainDispatcher::with_credentials(config.logging.drains.clone(), prepared)
        .with_egress_policy(mw_core::egress_policy::EgressPolicy::loopback_for_test());
    let request =
        tokio::spawn(async move { dispatcher.dispatch(json!({"event":"source-fixture"})).await });
    let mut rows = Vec::new();
    for _ in config.logging.drains.iter().filter(|d| d.enabled) {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        let mut headers = String::new();
        let mut size = 0;
        loop {
            let mut header = String::new();
            assert!(stream.read_line(&mut header).await.unwrap() > 0);
            if header == "\r\n" {
                break;
            }
            if let Some((name, value)) = header.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                size = value.trim().parse::<usize>().unwrap();
            }
            headers.push_str(&header);
        }
        assert!(size > 0 && size < 65536);
        let mut body = vec![0; size];
        stream.read_exact(&mut body).await.unwrap();
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        rows.push((line, headers, serde_json::from_slice(&body).unwrap()));
    }
    assert!(request.await.unwrap().is_empty());
    rows
}

#[tokio::test]
async fn named_reload_keeps_siblings_and_partial_reload_keeps_missing_unselected_sources() {
    let dir = private_tempdir();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = format!(
        "http://{}/endpoint-canary?key=query-canary",
        listener.local_addr().unwrap()
    );
    let endpoint = source(dir.path(), "endpoint-source", &a).await;
    let header = source(dir.path(), "header-source", "Bearer header-canary-A").await;
    let mut config = ModelWardenConfig::default_valid();
    config.logging.drains = vec![
        drain("first", endpoint.clone(), header.clone()),
        drain("sibling", endpoint.clone(), header.clone()),
    ];
    validate_config(&config).unwrap();
    let initial = Arc::new(PreparedLogDrainCredentials::prepare_sync(&config));
    initial.ensure_ready().unwrap();
    source(dir.path(), "header-source", "Bearer header-canary-B").await;
    config.logging.drains[0].timeout_ms = 3000;
    let retained = PreparedLogDrainCredentials::prepare_update(&config, initial.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&initial, &retained));
    for (path, headers, body) in receipt(&listener, &config, retained.clone()).await {
        assert!(path.contains("endpoint-canary?key=query-canary"));
        assert_eq!(headers.matches("Bearer header-canary-A").count(), 2);
        assert_eq!(body["event"], "source-fixture");
    }
    std::fs::remove_file(dir.path().join("endpoint-source")).unwrap();
    let updated = PreparedLogDrainCredentials::prepare_drain_source_reload(
        &config,
        retained.clone(),
        "first",
        header.clone(),
    )
    .await
    .unwrap();
    assert_ne!(updated.revision(), initial.revision());
    let rows = receipt(&listener, &config, updated.clone()).await;
    assert_eq!(
        rows.iter()
            .filter(|(_, h, _)| h.matches("Bearer header-canary-B").count() == 2)
            .count(),
        1
    );
    assert_eq!(
        rows.iter()
            .filter(|(_, h, _)| h.matches("Bearer header-canary-A").count() == 2)
            .count(),
        1
    );
    assert_eq!(
        updated
            .source_for_drain(&config.logging.drains[0], &endpoint)
            .unwrap()
            .expose(),
        a
    );
    source(dir.path(), "header-source", "invalid\r\nheader").await;
    assert!(
        PreparedLogDrainCredentials::prepare_drain_source_reload(
            &config,
            updated.clone(),
            "first",
            header
        )
        .await
        .is_err()
    );
    assert!(
        PreparedLogDrainCredentials::prepare_drain_reload(&config, updated.clone(), "first")
            .await
            .is_err()
    );
    let rows = receipt(&listener, &config, updated.clone()).await;
    assert!(
        rows.iter()
            .any(|(_, h, _)| h.contains("Bearer header-canary-B"))
    );
    let diagnostics = format!(
        "{:?} {:?} {}",
        updated,
        config.logging.drains,
        serde_json::to_string(&config).unwrap()
    );
    for canary in [
        "endpoint-canary",
        "query-canary",
        "header-canary-A",
        "header-canary-B",
        "invalid\r\nheader",
    ] {
        assert!(!diagnostics.contains(canary));
    }
}

#[tokio::test]
async fn dormant_and_failed_startup_sources_are_isolated_and_never_fall_back_to_anonymous_delivery()
{
    let dir = private_tempdir();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = source(
        dir.path(),
        "endpoint",
        &format!("http://{}/fixture", listener.local_addr().unwrap()),
    )
    .await;
    let missing = SecretReference::File {
        path: dir.path().join("missing"),
    };
    let mut config = ModelWardenConfig::default_valid();
    config.logging.drains = vec![drain("missing", endpoint.clone(), missing.clone())];
    config.logging.drains[0].enabled = false;
    let inactive = Arc::new(PreparedLogDrainCredentials::prepare_sync(&config));
    inactive.ensure_ready().unwrap();
    assert!(
        LogDrainDispatcher::with_credentials(config.logging.drains.clone(), inactive.clone())
            .dispatch(json!({"never":"send"}))
            .await
            .is_empty()
    );
    config.logging.drains[0].enabled = true;
    assert!(
        PreparedLogDrainCredentials::prepare_update(&config, inactive)
            .await
            .is_err()
    );
    let failed = Arc::new(PreparedLogDrainCredentials::prepare_sync(&config));
    assert!(failed.ensure_ready().is_err());
    let unchanged = PreparedLogDrainCredentials::prepare_update(&config, failed.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&failed, &unchanged));
    for credentials in [failed, Arc::new(PreparedLogDrainCredentials::locked())] {
        let errors =
            LogDrainDispatcher::with_credentials(config.logging.drains.clone(), credentials)
                .dispatch(json!({"never":"send"}))
                .await;
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].classification(), "configuration");
        assert!(!format!("{errors:?}").contains("/fixture"));
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err()
    );
    let value = source(dir.path(), "good", "Bearer good").await;
    config.logging.drains.push(drain("good", endpoint, value));
    let prepared = Arc::new(PreparedLogDrainCredentials::prepare_sync(&config));
    assert!(prepared.ensure_ready().is_err());
    config.logging.drains.remove(0);
    assert_eq!(receipt(&listener, &config, prepared).await.len(), 1);
    assert!(
        LogDrainDispatcher::new(config.logging.drains.clone())
            .dispatch(json!({}))
            .await[0]
            .classification()
            == "configuration"
    );
}

#[test]
fn references_reject_hybrids_case_aliases_wrong_kinds_and_unknown_fields_without_reading_sources() {
    let reference = json!({"kind":"file","path":"/missing/drain-source"});
    let base = json!({"name":"test","kind":"http","credential_refs":{"endpoint":reference,"headers":{"Authorization":reference}}});
    for mutation in 0..6 {
        let mut value = base.clone();
        match mutation {
            0 => value["endpoint"] = json!("https://example.invalid/secret"),
            1 => value["headers"] = json!({"authorization":"literal"}),
            2 => value["credential_refs"]["headers"]["authorization"] = reference.clone(),
            3 => value["kind"] = json!("file"),
            4 => value["credential_refs"]["headers"]["invalid header"] = reference.clone(),
            _ => {
                value["credential_refs"]["unknown"] = json!(true);
                assert!(serde_json::from_value::<LogDrainConfig>(value).is_err());
                continue;
            }
        }
        let mut config = ModelWardenConfig::default_valid();
        config.logging.drains = vec![serde_json::from_value(value).unwrap()];
        assert!(validate_config(&config).is_err());
        config.logging.drains[0].enabled = false;
        assert!(validate_config(&config).is_err());
    }
}

#[tokio::test]
async fn policy_projection_does_not_reopen_sources_and_retains_an_admitted_generation() {
    let dir = private_tempdir();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = source(
        dir.path(),
        "endpoint",
        &format!("http://{}/policy", listener.local_addr().unwrap()),
    )
    .await;
    let header = source(dir.path(), "header", "Bearer retained").await;
    let mut config = ModelWardenConfig::default_valid();
    config.logging.drains = vec![drain("one", endpoint, header)];
    let initial = PreparedLogging::prepare_sync(&config);
    initial.credentials().ensure_ready().unwrap();
    std::fs::remove_file(dir.path().join("endpoint")).unwrap();
    std::fs::remove_file(dir.path().join("header")).unwrap();
    let mut restricted = config.clone();
    restricted.logging.drains.clear();
    let inactive = initial.project_config(&restricted);
    let restored = inactive.project_config(&config);
    assert!(Arc::ptr_eq(&initial.credentials(), &restored.credentials()));
    assert_eq!(
        receipt(&listener, &config, restored.credentials())
            .await
            .len(),
        1
    );
    let legacy = PreparedLogging::from_config(&config);
    let errors = LogDrainDispatcher::with_credentials(config.logging.drains, legacy.credentials())
        .dispatch(json!({}))
        .await;
    assert_eq!(errors[0].classification(), "configuration");
}

#[test]
fn references_do_not_reinterpret_ignored_http_metadata_on_file_or_syslog_drains() {
    let mut config = ModelWardenConfig::default_valid();
    config.logging.drains=serde_json::from_value(json!([
        {"name":"file","kind":"file","path":"unused-fixture.jsonl","headers":{"old ignored header":"unchanged"}},
        {"name":"syslog","kind":"syslog","endpoint":"127.0.0.1:514","headers":{"old ignored header":"unchanged"}}
    ])).unwrap();
    validate_config(&config).unwrap();
    PreparedLogDrainCredentials::prepare_sync(&config)
        .ensure_ready()
        .unwrap();
}
