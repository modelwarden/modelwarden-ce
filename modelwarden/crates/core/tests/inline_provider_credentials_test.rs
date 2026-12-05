#![cfg(unix)]

use mw_core::{
    config::{
        JudgeProvider, ModelWardenConfig, ProviderAuthStyle, ProviderConfig, validate_config,
    },
    credentials::SecretReference,
    provider_credentials::PreparedProviderCredentials,
};
use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn source(path: &Path, value: &str) -> SecretReference {
    std::fs::write(path, value).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    SecretReference::File { path: path.into() }
}

fn config(reference: SecretReference) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.route.clear();
    config.route.insert(
        "client-route".into(),
        vec![ProviderConfig {
            name: "original-provider-name".into(),
            endpoint: "http://127.0.0.1:1/v1".into(),
            model: "original-model".into(),
            priority: 7,
            api_key_ref: Some(reference.clone()),
            models_dev_provider: Some("original-metadata-provider".into()),
            ..Default::default()
        }],
    );
    config.judge.provider_chain = vec![JudgeProvider {
        model: "original-judge-model".into(),
        endpoint: "http://127.0.0.1:2/v1/chat/completions".into(),
        api_key_ref: Some(reference),
        ..Default::default()
    }];
    config
}

fn key(config: &ModelWardenConfig) -> &SecretReference {
    config.route["client-route"][0]
        .api_key_ref
        .as_ref()
        .unwrap()
}

#[test]
fn route_and_manual_judge_retain_identity_exact_bytes_and_admitted_values() {
    let dir = private_tempdir();
    let path = dir.path().join("source-coordinate-canary");
    let bytes = " exact-inline-secret-canary \n";
    let config = config(source(&path, bytes));
    validate_config(&config).unwrap();
    let prepared = PreparedProviderCredentials::prepare_sync(&config).unwrap();
    prepared.ensure_ready(&config).unwrap();
    let mut migrated = config.clone();
    let report = migrated.migrate_legacy_provider_config();
    assert_eq!(report.route_entries_migrated, 0);
    assert_eq!(
        serde_json::to_value(&migrated.route).unwrap(),
        serde_json::to_value(&config.route).unwrap()
    );
    std::fs::remove_file(path).unwrap();
    let binding = &config.route["client-route"][0];
    let actual = prepared.resolve_provider(&config, binding).unwrap();
    let mut expected = binding.clone();
    expected.api_key_ref = None;
    expected.api_key = bytes.into();
    assert_eq!(
        serde_json::to_value(&actual).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
    assert!(actual.api_keys.is_empty());
    let judge = prepared.resolve_judge_chain(&config).remove(0).unwrap();
    assert_eq!(judge.api_key, bytes);
    assert_eq!(judge.api_keys, vec![bytes]);
    assert!(judge.api_key_ref.is_none());
    assert_eq!(judge.name, "original-judge-model");
    assert_eq!(judge.endpoint, "http://127.0.0.1:2/v1/chat/completions");
    let debug = format!("{prepared:?} {binding:?} {:?}", config.judge.provider_chain);
    assert!(!debug.contains("secret-canary") && !debug.contains("source-coordinate-canary"));
    assert!(config.resolve_provider_config(binding).is_err());
    assert!(config.resolve_judge_chain()[0].is_err());
}

#[tokio::test]
async fn ordinary_updates_retain_admission_and_selected_reload_updates_shared_inline_source() {
    let dir = private_tempdir();
    let path = dir.path().join("primary");
    let other = dir.path().join("other");
    let mut config = config(source(&path, "A"));
    let mut sibling = config.route["client-route"][0].clone();
    sibling.name = "sibling".into();
    sibling.api_key_ref = Some(source(&other, "B"));
    config.route.insert("sibling-route".into(), vec![sibling]);
    let before = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    source(&path, "A2");
    source(&other, "B2");
    config.route.get_mut("client-route").unwrap()[0].priority = 3;
    let unchanged = PreparedProviderCredentials::prepare_update(&config, before.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&before, &unchanged));
    let after =
        PreparedProviderCredentials::prepare_inline_reload(&config, before.clone(), key(&config))
            .await
            .unwrap();
    assert_ne!(before.revision(), after.revision());
    assert_eq!(
        after
            .resolve_provider(&config, &config.route["client-route"][0])
            .unwrap()
            .api_key,
        "A2"
    );
    assert_eq!(
        after.resolve_judge_chain(&config)[0]
            .as_ref()
            .unwrap()
            .api_key,
        "A2"
    );
    assert_eq!(
        after
            .resolve_provider(&config, &config.route["sibling-route"][0])
            .unwrap()
            .api_key,
        "B"
    );
    assert_eq!(
        before.resolve_judge_chain(&config)[0]
            .as_ref()
            .unwrap()
            .api_key,
        "A"
    );
    std::fs::remove_file(path).unwrap();
    assert!(
        PreparedProviderCredentials::prepare_inline_reload(&config, after.clone(), key(&config))
            .await
            .is_err()
    );
    assert_eq!(
        after.resolve_judge_chain(&config)[0]
            .as_ref()
            .unwrap()
            .api_key,
        "A2"
    );
    assert!(
        PreparedProviderCredentials::prepare_inline_reload(
            &config,
            after,
            &SecretReference::File {
                path: dir.path().join("not-configured")
            }
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn missing_startup_source_isolated_and_changed_source_fails_before_publication() {
    let dir = private_tempdir();
    let mut config = config(SecretReference::File {
        path: dir.path().join("missing"),
    });
    let before = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    assert!(before.resolve_judge_chain(&config)[0].is_err());
    let mut sibling = config.route["client-route"][0].clone();
    sibling.api_key_ref = Some(source(&dir.path().join("good"), "good-value"));
    config.route.insert("sibling".into(), vec![sibling]);
    let repaired = PreparedProviderCredentials::prepare_update(&config, before)
        .await
        .unwrap();
    assert_eq!(
        repaired
            .resolve_provider(&config, &config.route["sibling"][0])
            .unwrap()
            .api_key,
        "good-value"
    );
    assert!(repaired.resolve_judge_chain(&config)[0].is_err());
    assert!(repaired.ensure_ready(&config).is_err());
    config.route.get_mut("sibling").unwrap()[0].api_key_ref = Some(SecretReference::File {
        path: dir.path().join("new-missing"),
    });
    assert!(
        PreparedProviderCredentials::prepare_update(&config, repaired.clone())
            .await
            .is_err()
    );
    assert!(
        repaired
            .resolve_provider(&config, &config.route["sibling"][0])
            .is_err()
    );
}

#[tokio::test]
async fn hybrids_are_rejected_without_exposing_sources_and_keyless_sources_are_dormant() {
    let dir = private_tempdir();
    let mut config = config(SecretReference::File {
        path: dir.path().join("missing-source-canary"),
    });
    config.judge.provider_chain.clear();
    config.heuristics_only = true;
    config.route.get_mut("client-route").unwrap()[0].auth_style = Some(ProviderAuthStyle::None);
    validate_config(&config).unwrap();
    let prepared = Arc::new(PreparedProviderCredentials::prepare(&config).await.unwrap());
    prepared.ensure_ready(&config).unwrap();
    assert!(
        prepared
            .resolve_provider(&config, &config.route["client-route"][0])
            .unwrap()
            .api_key
            .is_empty()
    );
    config.route.get_mut("client-route").unwrap()[0].api_key = "literal".into();
    let errors = format!("{:?}", validate_config(&config).unwrap_err());
    assert!(!errors.contains("missing-source-canary"));
    assert!(
        PreparedProviderCredentials::prepare_update(&config, prepared.clone())
            .await
            .is_err()
    );
    assert!(
        prepared
            .resolve_provider(&config, &config.route["client-route"][0])
            .is_err()
    );
    config.route.get_mut("client-route").unwrap()[0]
        .api_key
        .clear();
    config.route.get_mut("client-route").unwrap()[0].provider_ref =
        Some("not-a-catalog-binding".into());
    assert!(
        prepared
            .resolve_provider(&config, &config.route["client-route"][0])
            .is_err()
    );
    let judge: JudgeProvider = serde_json::from_value(serde_json::json!({"model":"m","endpoint":"http://127.0.0.1:1","api_key":"literal","api_key_ref":{"kind":"file","path":dir.path().join("missing")}})).unwrap();
    assert!(judge.manual_provider().is_err());
}

#[test]
fn legacy_documents_do_not_gain_reference_fields() {
    let provider: ProviderConfig = serde_json::from_value(
        serde_json::json!({"name":"legacy","endpoint":"http://127.0.0.1:1","api_key":"original"}),
    )
    .unwrap();
    let judge: JudgeProvider = serde_json::from_value(
        serde_json::json!({"model":"legacy","endpoint":"http://127.0.0.1:1","api_key":"original"}),
    )
    .unwrap();
    assert!(
        serde_json::to_value(provider)
            .unwrap()
            .get("api_key_ref")
            .is_none()
    );
    assert!(
        serde_json::to_value(judge)
            .unwrap()
            .get("api_key_ref")
            .is_none()
    );
}

#[test]
fn ordinary_config_guard_preserves_reference_families_across_reorder_but_rejects_loss_or_replacement()
 {
    use mw_core::credentials::dashboard_authentication_change_requires_dedicated_operation as guarded;
    let mut saved = config(SecretReference::Environment {
        name: "INLINE_TEST_SOURCE_A".into(),
    });
    let mut second = saved.route["client-route"][0].clone();
    second.name = "second".into();
    second.api_key_ref = Some(SecretReference::Environment {
        name: "INLINE_TEST_SOURCE_B".into(),
    });
    saved.route.get_mut("client-route").unwrap().push(second);
    let mut changed = saved.clone();
    changed.route.get_mut("client-route").unwrap().reverse();
    assert!(!guarded(&saved, &changed));
    changed.route.get_mut("client-route").unwrap()[0].api_key_ref = None;
    assert!(guarded(&saved, &changed));
    let mut changed = saved.clone();
    changed.judge.provider_chain[0].api_key_ref = None;
    assert!(guarded(&saved, &changed));
    let mut changed = saved.clone();
    changed.judge.provider_chain[0].api_key_ref = Some(SecretReference::Environment {
        name: "NEW_SOURCE".into(),
    });
    assert!(guarded(&saved, &changed));
}
