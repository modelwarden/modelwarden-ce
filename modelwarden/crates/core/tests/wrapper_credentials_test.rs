use mw_core::{
    config::{ModelWardenConfig, WrapperMode, WrapperRuntimeConfig, validate_config},
    credentials::SecretReference,
    wrapper_credentials::{PreparedWrapperCredentials, WrapperCredentialState},
};
use std::sync::Arc;

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::remove_dir(directory.path()).unwrap();
    mw_core::sensitive_file::create_private_directory(directory.path()).unwrap();
    directory
}

fn remote(path: &std::path::Path) -> WrapperRuntimeConfig {
    WrapperRuntimeConfig {
        mode: WrapperMode::Remote,
        auth_token_ref: Some(SecretReference::File {
            path: path.to_owned(),
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn wrapper_reference_admission_preserves_exact_bytes_and_survives_deleted_source() {
    let temp = private_tempdir();
    let path = temp.path().join("key");
    let first = " exact Unicode wrapper key é\n";
    mw_core::sensitive_file::write_sensitive_file_sync(&path, first.as_bytes()).unwrap();
    let config = remote(&path);
    let state =
        WrapperCredentialState::new(PreparedWrapperCredentials::prepare(&config).await.unwrap());
    let old = state.snapshot();
    std::fs::remove_file(&path).unwrap();
    let unchanged = PreparedWrapperCredentials::prepare_update(&config, old.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&old, &unchanged));
    assert_eq!(unchanged.token_for_config(&config).unwrap(), first);
    assert!(PreparedWrapperCredentials::prepare(&config).await.is_err());
    assert!(
        PreparedWrapperCredentials::locked()
            .token_for_config(&config)
            .is_err()
    );
    let replacement = temp.path().join("replacement");
    let next = remote(&replacement);
    assert!(
        PreparedWrapperCredentials::prepare_update(&next, old.clone())
            .await
            .is_err()
    );
    assert!(Arc::ptr_eq(&state.snapshot(), &old));
    mw_core::sensitive_file::write_sensitive_file_sync(&replacement, b"second wrapper key")
        .unwrap();
    state.apply_snapshot(
        PreparedWrapperCredentials::prepare_update(&next, old.clone())
            .await
            .unwrap(),
    );
    assert_eq!(
        state.snapshot().token_for_config(&next).unwrap(),
        "second wrapper key"
    );
    assert_eq!(old.token_for_config(&config).unwrap(), first);
    assert!(state.snapshot().token_for_config(&config).is_err());
    let projections = format!(
        "{state:?} {old:?} {config:?} {}",
        serde_json::to_string(&config).unwrap()
    );
    assert!(!projections.contains(first));
    assert!(!projections.contains("second wrapper key"));
}

#[tokio::test]
async fn wrapper_hybrids_blank_sources_and_dormant_remote_sources_are_distinct() {
    let temp = private_tempdir();
    let path = temp.path().join("missing");
    let mut config = remote(&path);
    config.auth_token = "legacy-token".into();
    let mut full = ModelWardenConfig::default_valid();
    full.wrapper_runtime = config.clone();
    assert!(validate_config(&full).is_err());
    assert!(PreparedWrapperCredentials::prepare(&config).await.is_err());
    assert!(!format!("{config:?}").contains("legacy-token"));
    config.auth_token.clear();
    config.mode = WrapperMode::Loopback;
    let dormant = Arc::new(PreparedWrapperCredentials::prepare(&config).await.unwrap());
    config.mode = WrapperMode::Remote;
    assert!(
        PreparedWrapperCredentials::prepare_update(&config, dormant)
            .await
            .is_err()
    );
    for value in ["", "  ", "\0"] {
        mw_core::sensitive_file::write_sensitive_file_sync(&path, value.as_bytes()).unwrap();
        assert!(PreparedWrapperCredentials::prepare(&config).await.is_err());
    }
}

#[test]
fn legacy_wrapper_tokens_remain_byte_exact_and_reference_is_omitted_by_default() {
    let config = WrapperRuntimeConfig {
        mode: WrapperMode::Remote,
        auth_token: " old token \n".into(),
        ..Default::default()
    };
    let prepared = PreparedWrapperCredentials::prepare_sync(&config).unwrap();
    assert_eq!(prepared.token_for_config(&config).unwrap(), " old token \n");
    assert!(
        serde_json::to_value(&config)
            .unwrap()
            .get("auth_token_ref")
            .is_none()
    );
}

#[tokio::test]
async fn wrapper_explicit_reload_changes_generation_but_ordinary_saves_do_not() {
    let temp = private_tempdir();
    let path = temp.path().join("reload-source");
    mw_core::sensitive_file::write_sensitive_file_sync(&path, b"first token").unwrap();
    let config = remote(&path);
    let first = Arc::new(PreparedWrapperCredentials::prepare(&config).await.unwrap());
    mw_core::sensitive_file::write_sensitive_file_sync(&path, b"second token").unwrap();
    let same = PreparedWrapperCredentials::prepare_update(&config, first.clone())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&same, &first));
    let second = PreparedWrapperCredentials::prepare_reload(&config)
        .await
        .unwrap();
    assert_ne!(first.revision(), second.revision());
    assert_eq!(first.token_for_config(&config).unwrap(), "first token");
    assert_eq!(second.token_for_config(&config).unwrap(), "second token");
    std::fs::remove_file(path).unwrap();
    assert!(
        PreparedWrapperCredentials::prepare_reload(&config)
            .await
            .is_err()
    );
    let mut local = config;
    local.mode = WrapperMode::Loopback;
    assert!(
        PreparedWrapperCredentials::prepare_reload(&local)
            .await
            .is_err()
    );
}

#[test]
fn wrapper_reference_changes_require_dedicated_operations_without_blocking_metadata() {
    use mw_core::credentials::dashboard_authentication_change_requires_dedicated_operation as guarded;
    let mut legacy = ModelWardenConfig::default_valid();
    legacy.wrapper_runtime.auth_token = "legacy wrapper token".into();
    let mut replacement = legacy.clone();
    replacement.wrapper_runtime.auth_token = "other legacy token".into();
    assert!(!guarded(&legacy, &replacement));
    replacement.wrapper_runtime.auth_token.clear();
    replacement.wrapper_runtime.auth_token_ref = Some(SecretReference::Environment {
        name: "WRAPPER_TEST_SOURCE".into(),
    });
    assert!(guarded(&legacy, &replacement));
    assert!(guarded(&replacement, &legacy));
    let mut metadata = replacement.clone();
    metadata.wrapper_runtime.wrapper_id = "renamed-wrapper".into();
    metadata.wrapper_runtime.mode = WrapperMode::Remote;
    assert!(!guarded(&replacement, &metadata));
}

#[test]
fn wrapper_environment_source_is_admitted_in_an_isolated_child() {
    const NAME: &str = "MW_WRAPPER_REFERENCE_TEST_VALUE";
    const MARKER: &str = "MW_WRAPPER_REFERENCE_TEST_CHILD";
    if std::env::var_os(MARKER).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wrapper_environment_source_is_admitted_in_an_isolated_child",
                "--nocapture",
            ])
            .env(MARKER, "1")
            .env(NAME, "environment wrapper token")
            .output()
            .unwrap();
        assert!(result.status.success());
        return;
    }
    let config = WrapperRuntimeConfig {
        mode: WrapperMode::Remote,
        auth_token_ref: Some(SecretReference::Environment { name: NAME.into() }),
        ..Default::default()
    };
    let prepared = PreparedWrapperCredentials::prepare_sync(&config).unwrap();
    assert_eq!(
        prepared.token_for_config(&config).unwrap(),
        "environment wrapper token"
    );
}
