use mw_core::{
    config::{ModelWardenConfig, NotificationChannelConfig, validate_config},
    credentials::SecretReference,
    notification_credentials::PreparedNotificationCredentials,
    sensitive_file::write_sensitive_file_async,
};
use serde_json::json;
use std::sync::Arc;

fn channel(name: &str) -> NotificationChannelConfig {
    serde_json::from_value(json!({"name":name,"kind":"Webhook","endpoint":"http://127.0.0.1:1/unused","headers":{},"timeout_ms":1000})).unwrap()
}

fn directory() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    {
        std::fs::remove_dir(temp.path()).unwrap();
        mw_core::sensitive_file::create_private_directory(temp.path()).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    temp
}

#[tokio::test]
async fn notification_sources_keep_admitted_values_and_reload_only_the_selected_channel() {
    let temp = directory();
    let source = temp.path().join("notification-canary-source");
    write_sensitive_file_async(&source, b"Bearer exact-A")
        .await
        .unwrap();
    let reference = SecretReference::File {
        path: source.clone(),
    };
    let mut config = ModelWardenConfig::default_valid();
    let mut first = channel("first");
    first
        .credential_refs
        .headers
        .insert("Authorization".into(), reference.clone());
    let mut sibling = first.clone();
    sibling.name = "sibling".into();
    config.alerting.notification_channels = vec![first, sibling];
    validate_config(&config).unwrap();
    let original = serde_json::to_value(&config).unwrap();
    let prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&config));
    prepared.ensure_ready().unwrap();
    write_sensitive_file_async(&source, b"Bearer exact-B")
        .await
        .unwrap();
    config.alerting.notification_channels[0].timeout_ms = 2000;
    let retained = PreparedNotificationCredentials::prepare_update(&config, prepared.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&prepared, &retained));
    assert_eq!(
        retained
            .resolve(&config.alerting.notification_channels[0])
            .unwrap()
            .headers["Authorization"],
        "Bearer exact-A"
    );
    let reloaded =
        PreparedNotificationCredentials::prepare_channel_reload(&config, retained, "first")
            .await
            .unwrap();
    assert_ne!(reloaded.revision(), prepared.revision());
    std::fs::remove_file(&source).unwrap();
    assert_eq!(
        reloaded
            .resolve(&config.alerting.notification_channels[0])
            .unwrap()
            .headers["Authorization"],
        "Bearer exact-B"
    );
    assert_eq!(
        reloaded
            .resolve(&config.alerting.notification_channels[1])
            .unwrap()
            .headers["Authorization"],
        "Bearer exact-A"
    );
    assert!(
        PreparedNotificationCredentials::prepare_channel_reload(&config, reloaded.clone(), "first")
            .await
            .is_err()
    );
    assert_eq!(
        reloaded
            .resolve(&config.alerting.notification_channels[0])
            .unwrap()
            .headers["Authorization"],
        "Bearer exact-B"
    );
    assert!(
        !serde_json::to_string(&config)
            .unwrap()
            .contains("Bearer exact")
    );
    assert_eq!(
        original["alerting"]["notification_channels"][0]["credential_refs"],
        serde_json::to_value(&config.alerting.notification_channels[0].credential_refs).unwrap()
    );
    for text in [
        format!("{prepared:?}"),
        format!("{:?}", config.alerting.notification_channels[0]),
    ] {
        assert!(!text.contains("notification-canary-source") && !text.contains("Bearer exact"));
    }
}

#[tokio::test]
async fn notification_missing_startup_source_is_isolated_and_bad_replacement_never_replaces_snapshot()
 {
    let temp = directory();
    let source = temp.path().join("good");
    write_sensitive_file_async(&source, b"good-value")
        .await
        .unwrap();
    let mut config = ModelWardenConfig::default_valid();
    let mut good = channel("good");
    good.credential_refs
        .headers
        .insert("X-Key".into(), SecretReference::File { path: source });
    let mut bad = channel("bad");
    bad.credential_refs.headers.insert(
        "X-Key".into(),
        SecretReference::File {
            path: temp.path().join("missing"),
        },
    );
    config.alerting.notification_channels = vec![good, bad];
    let admitted = Arc::new(PreparedNotificationCredentials::prepare_sync(&config));
    assert!(admitted.ensure_ready().is_err());
    assert_eq!(
        admitted
            .resolve(&config.alerting.notification_channels[0])
            .unwrap()
            .headers["X-Key"],
        "good-value"
    );
    assert!(
        admitted
            .resolve(&config.alerting.notification_channels[1])
            .is_err()
    );
    let unchanged = PreparedNotificationCredentials::prepare_update(&config, admitted.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&admitted, &unchanged));
    config.alerting.notification_channels[0]
        .credential_refs
        .headers
        .insert(
            "X-Key".into(),
            SecretReference::File {
                path: temp.path().join("also-missing"),
            },
        );
    assert!(
        PreparedNotificationCredentials::prepare_update(&config, admitted)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn notification_disabled_sources_are_dormant_and_enable_requires_ready_values() {
    let temp = directory();
    let mut config = ModelWardenConfig::default_valid();
    let mut dormant = channel("dormant");
    dormant.enabled = false;
    dormant.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::File {
            path: temp.path().join("missing"),
        },
    );
    config.alerting.notification_channels = vec![dormant];
    let prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&config));
    prepared.ensure_ready().unwrap();
    assert!(
        PreparedNotificationCredentials::prepare_channel_reload(
            &config,
            prepared.clone(),
            "dormant"
        )
        .await
        .is_err()
    );
    config.alerting.notification_channels[0].enabled = true;
    assert!(
        PreparedNotificationCredentials::prepare_update(&config, prepared)
            .await
            .is_err()
    );
    config.alerting.enabled = false;
    let prepared = Arc::new(PreparedNotificationCredentials::prepare_sync(&config));
    prepared.ensure_ready().unwrap();
    config.alerting.enabled = true;
    assert!(
        PreparedNotificationCredentials::prepare_update(&config, prepared)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn notification_resolved_values_are_validated_before_admission() {
    let temp = directory();
    let source = temp.path().join("invalid-header");
    write_sensitive_file_async(&source, b"value\r\nInjected: credential-canary")
        .await
        .unwrap();
    let mut config = ModelWardenConfig::default_valid();
    let mut entry = channel("invalid");
    entry.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::File {
            path: source.clone(),
        },
    );
    config.alerting.notification_channels = vec![entry];
    let prepared = PreparedNotificationCredentials::prepare_sync(&config);
    let error = prepared.ensure_ready().unwrap_err().to_string();
    assert!(!error.contains("credential-canary") && !error.contains("invalid-header"));
    assert!(
        prepared
            .resolve(&config.alerting.notification_channels[0])
            .is_err()
    );
    write_sensitive_file_async(&source, b"not a destination URL")
        .await
        .unwrap();
    let entry = &mut config.alerting.notification_channels[0];
    entry.credential_refs.headers.clear();
    entry.endpoint.clear();
    entry.credential_refs.endpoint = Some(SecretReference::File { path: source });
    validate_config(&config).unwrap();
    assert!(
        PreparedNotificationCredentials::prepare_sync(&config)
            .ensure_ready()
            .is_err()
    );
}

#[test]
fn notification_reference_hybrids_case_collisions_and_wrong_channel_slots_are_rejected() {
    let reference = SecretReference::Environment {
        name: "NOTIFICATION_FIXTURE".into(),
    };
    let mut entry = channel("channel");
    entry.credential_refs.endpoint = Some(reference.clone());
    assert!(entry.validate_credential_references().is_err());
    entry.endpoint.clear();
    assert!(entry.validate_credential_references().is_ok());
    entry
        .credential_refs
        .headers
        .insert("Authorization".into(), reference.clone());
    entry
        .headers
        .insert("authorization".into(), "literal".into());
    assert!(entry.validate_credential_references().is_err());
    entry.headers.clear();
    entry
        .credential_refs
        .headers
        .insert("authorization".into(), reference.clone());
    assert!(entry.validate_credential_references().is_err());
    entry.credential_refs.headers.clear();
    entry.credential_refs.smtp_password = Some(reference);
    assert!(entry.validate_credential_references().is_err());
    let legacy = channel("legacy");
    assert!(
        !serde_json::to_value(&legacy)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("credential_refs")
    );
    assert_eq!(
        PreparedNotificationCredentials::locked()
            .resolve(&legacy)
            .unwrap()
            .endpoint,
        legacy.endpoint
    );
}

#[test]
fn notification_environment_sources_preserve_exact_smtp_password_bytes() {
    const CHILD: &str = "MW_NOTIFICATION_ENV_CHILD";
    const PASSWORD: &str = "MW_NOTIFICATION_ENV_PASSWORD";
    const HEADER: &str = "MW_NOTIFICATION_ENV_HEADER";
    const EXACT: &str = " \tSMTP-pässword-canary\n ";
    if std::env::var_os(CHILD).is_none() {
        // Never change process-global environment while Rust tests run in parallel.
        let before = std::env::var_os(PASSWORD);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "notification_environment_sources_preserve_exact_smtp_password_bytes",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(PASSWORD, EXACT)
            .env(HEADER, "Bearer environment-canary")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "isolated notification environment test failed: {}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert_eq!(std::env::var_os(PASSWORD), before);
        assert!(
            String::from_utf8_lossy(&child.stdout).contains("test result: ok. 1 passed; 0 failed"),
            "the isolated environment test must actually run"
        );
        return;
    }
    let mut cfg = ModelWardenConfig::default_valid();
    let mut email: NotificationChannelConfig = serde_json::from_value(json!({
        "name":"smtp-env", "kind":"Email", "endpoint":"localhost", "smtp_username":"fixture-user",
        "smtp_from":"sender@example.invalid", "smtp_to":["recipient@example.invalid"]
    }))
    .unwrap();
    email.credential_refs.smtp_password = Some(SecretReference::Environment {
        name: PASSWORD.into(),
    });
    let mut http = channel("http-env");
    http.credential_refs.headers.insert(
        "Authorization".into(),
        SecretReference::Environment {
            name: HEADER.into(),
        },
    );
    cfg.alerting.notification_channels = vec![email, http];
    validate_config(&cfg).unwrap();
    let prepared = PreparedNotificationCredentials::prepare_sync(&cfg);
    prepared.ensure_ready().unwrap();
    let resolved = prepared
        .resolve(&cfg.alerting.notification_channels[0])
        .unwrap();
    assert_eq!(resolved.smtp_password.as_deref(), Some(EXACT));
    assert!(resolved.credential_refs.is_empty());
    assert_eq!(
        prepared
            .resolve(&cfg.alerting.notification_channels[1])
            .unwrap()
            .headers["Authorization"],
        "Bearer environment-canary"
    );
    let saved = serde_json::to_string(&cfg).unwrap();
    assert!(!saved.contains(EXACT) && !saved.contains("Bearer environment-canary"));
}

#[tokio::test]
async fn notification_single_source_changes_retain_other_loaded_fields_and_channels() {
    let temp = directory();
    let endpoint = temp.path().join("endpoint");
    let header = temp.path().join("header");
    write_sensitive_file_async(&endpoint, b"http://127.0.0.1:1/loaded-destination")
        .await
        .unwrap();
    write_sensitive_file_async(&header, b"Bearer loaded-A")
        .await
        .unwrap();
    let reference = SecretReference::File {
        path: header.clone(),
    };
    let mut cfg = ModelWardenConfig::default_valid();
    let mut first = channel("first");
    first.endpoint.clear();
    first.credential_refs.endpoint = Some(SecretReference::File {
        path: endpoint.clone(),
    });
    first
        .credential_refs
        .headers
        .insert("Authorization".into(), reference.clone());
    first
        .credential_refs
        .headers
        .insert("X-Same-Source".into(), reference.clone());
    let mut sibling = first.clone();
    sibling.name = "sibling".into();
    cfg.alerting.notification_channels = vec![first, sibling];
    let admitted = Arc::new(PreparedNotificationCredentials::prepare_sync(&cfg));
    admitted.ensure_ready().unwrap();
    std::fs::remove_file(endpoint).unwrap();
    write_sensitive_file_async(&header, b"Bearer loaded-B")
        .await
        .unwrap();
    let refreshed = PreparedNotificationCredentials::prepare_channel_source_reload(
        &cfg,
        admitted.clone(),
        "first",
        reference,
    )
    .await
    .unwrap();
    std::fs::remove_file(header).unwrap();
    let current = refreshed
        .resolve(&cfg.alerting.notification_channels[0])
        .unwrap();
    assert_eq!(current.endpoint, "http://127.0.0.1:1/loaded-destination");
    assert_eq!(current.headers["Authorization"], "Bearer loaded-B");
    assert_eq!(current.headers["X-Same-Source"], "Bearer loaded-B");
    assert_eq!(
        refreshed
            .resolve(&cfg.alerting.notification_channels[1])
            .unwrap()
            .headers["Authorization"],
        "Bearer loaded-A"
    );
    let other = temp.path().join("new-field");
    write_sensitive_file_async(&other, b"new-field-value")
        .await
        .unwrap();
    cfg.alerting.notification_channels[0]
        .credential_refs
        .headers
        .insert("X-Other".into(), SecretReference::File { path: other });
    let changed = PreparedNotificationCredentials::prepare_update(&cfg, refreshed)
        .await
        .unwrap();
    let current = changed
        .resolve(&cfg.alerting.notification_channels[0])
        .unwrap();
    assert_eq!(current.headers["Authorization"], "Bearer loaded-B");
    assert_eq!(current.headers["X-Other"], "new-field-value");
    assert!(
        PreparedNotificationCredentials::prepare_channel_reload(&cfg, changed.clone(), "first")
            .await
            .is_err()
    );
    assert_eq!(
        changed
            .resolve(&cfg.alerting.notification_channels[0])
            .unwrap()
            .headers["Authorization"],
        "Bearer loaded-B"
    );
    assert!(
        PreparedNotificationCredentials::prepare_channel_source_reload(
            &cfg,
            changed,
            "first",
            SecretReference::Environment {
                name: "UNRELATED_SOURCE".into()
            }
        )
        .await
        .is_err()
    );
}

#[test]
fn disabled_notification_credentials_can_be_removed_but_required_fields_prevent_enable() {
    for kind in ["Email", "Webhook", "Slack", "Discord", "PagerDuty"] {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.alerting.notification_channels = vec![
            serde_json::from_value(json!({"name":"incomplete", "kind":kind, "enabled":false,"endpoint":"","smtp_from":"fixture@example.invalid","smtp_to":["receiver@example.invalid"]}))
                .unwrap(),
        ];
        validate_config(&cfg).unwrap();
        cfg.alerting.notification_channels[0].enabled = true;
        assert!(
            validate_config(&cfg).is_err(),
            "{kind} enabled without its required credential field"
        );
        if matches!(kind, "Webhook" | "Slack" | "Discord") {
            cfg.alerting.notification_channels[0].enabled = false;
            cfg.alerting.notification_channels[0].endpoint = "invalid nonempty destination".into();
            assert!(
                validate_config(&cfg).is_err(),
                "disabled does not admit malformed nonempty URLs"
            );
        }
    }
}
