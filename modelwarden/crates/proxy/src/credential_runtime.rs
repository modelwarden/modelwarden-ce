//! Startup authentication is prepared before a router can serve requests.

use mw_core::{
    client_credentials::{ClientKeyState, PreparedClientKey},
    config::ModelWardenConfig,
    credentials::CredentialError,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
    provider_credentials::{PreparedProviderCredentials, ProviderCredentialState},
};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;

use crate::{operator_auth::OperatorAuthState, operator_session::create_hmac_key};

pub(crate) struct InitializedCredentials {
    pub authentication: OperatorAuthState,
    pub client_key: ClientKeyState,
    pub provider_credentials: ProviderCredentialState,
    pub dashboard_ready: bool,
    pub client_key_ready: bool,
    pub notification_credentials: mw_core::notification_credentials::NotificationCredentialState,
}

pub(crate) fn initialize_credentials(
    config: &Arc<RwLock<ModelWardenConfig>>,
    errors: &Arc<Mutex<ErrorStore>>,
) -> InitializedCredentials {
    let key = create_hmac_key();
    let config = config.try_read().map_err(|_| CredentialError::Unavailable);
    let providers = config
        .as_ref()
        .map_err(|error| *error)
        .and_then(|config| PreparedProviderCredentials::prepare_sync(config));
    let provider_ready = providers.as_ref().is_ok_and(|prepared| {
        config
            .as_ref()
            .is_ok_and(|config| prepared.ensure_ready(config).is_ok())
    });
    let provider_credentials = ProviderCredentialState::new(
        providers.unwrap_or_else(|_| PreparedProviderCredentials::locked()),
    );
    if !provider_ready {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error,
                "Some provider credentials could not be initialized. Check the configured credential sources; affected local accounts are unavailable.".into(), String::new())
                .with_fingerprint("provider_credentials.startup")
                .with_metadata(serde_json::json!({"component":"provider_credentials", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let notifications = config
        .as_ref()
        .map(|config| {
            mw_core::notification_credentials::PreparedNotificationCredentials::prepare_sync(config)
        })
        .unwrap_or_else(|_| {
            mw_core::notification_credentials::PreparedNotificationCredentials::locked()
        });
    if notifications.ensure_ready().is_err() {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error, "Some notification credential sources could not be initialized; affected channels cannot deliver.".into(), String::new())
                .with_fingerprint("notification_credentials.startup")
                .with_metadata(serde_json::json!({"component":"notification_credentials", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let notification_credentials =
        mw_core::notification_credentials::NotificationCredentialState::new(notifications);
    let client = config
        .as_ref()
        .map_err(|error| *error)
        .and_then(|config| PreparedClientKey::prepare_sync(config));
    let client_key_ready = client.is_ok();
    let client_key = ClientKeyState::new(client.unwrap_or_else(|_| PreparedClientKey::locked()));
    if !client_key_ready {
        errors.lock().unwrap_or_else(|error| error.into_inner()).push(
            ErrorReport::new(ErrorCategory::ConfigError, ErrorSeverity::Error,
                "Proxy client authentication could not be initialized. Check the configured credential source.".into(), String::new())
                .with_fingerprint("client_key:startup")
                .with_metadata(serde_json::json!({"component":"client_key", "classification":"credential_source_unavailable", "terminal":true})),
        );
    }
    let prepared = config.as_ref().map_err(|error| *error).and_then(|config| {
        OperatorAuthState::from_config_with_client_key(config, key, &client_key.snapshot())
    });
    let dashboard_ready = prepared.is_ok();
    let authentication = match prepared {
        Ok(authentication) => authentication,
        Err(_) => {
            // A missing client key may also prevent legacy operator fallback.
            // Its root failure was already recorded above.
            if client_key_ready {
                crate::error_capture::push_with_request_stack(
                &mut errors.lock().unwrap_or_else(|error| error.into_inner()),
                ErrorReport::new(
                    ErrorCategory::ConfigError,
                    ErrorSeverity::Error,
                    "Dashboard authentication could not be initialized. Check the configured credential source.".into(),
                    String::new(),
                )
                .with_fingerprint("dashboard_auth:startup")
                .with_metadata(serde_json::json!({
                    "component": "dashboard_auth", "classification": "credential_source_unavailable",
                    "terminal": true,
                })),
            );
            }
            OperatorAuthState::locked(key)
        }
    };
    InitializedCredentials {
        authentication,
        client_key,
        provider_credentials,
        dashboard_ready,
        client_key_ready,
        notification_credentials,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, header};
    use mw_core::{credentials::SecretReference, sensitive_file};
    use sha2::{Digest, Sha256};

    const ORIGINAL_KEY: &str = "fixture-client-original";
    const REPLACEMENT_KEY: &str = "fixture-client-replacement";

    fn configured_client(path: std::path::PathBuf) -> Arc<RwLock<ModelWardenConfig>> {
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(SecretReference::File { path });
        Arc::new(RwLock::new(config))
    }

    fn legacy_bearer(client_key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let digest = Sha256::digest(client_key.as_bytes());
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {digest:x}").parse().unwrap(),
        );
        headers
    }

    #[test]
    fn startup_operator_fallback_pairs_with_the_admitted_client_key() {
        let directory = sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("client.fixture");
        sensitive_file::write_sensitive_file_sync(&path, ORIGINAL_KEY.as_bytes()).unwrap();
        let config = configured_client(path.clone());
        let errors = Arc::new(Mutex::new(ErrorStore::new()));

        let admitted = initialize_credentials(&config, &errors);
        assert!(admitted.client_key_ready);
        assert!(admitted.dashboard_ready);
        sensitive_file::write_sensitive_file_sync(&path, REPLACEMENT_KEY.as_bytes()).unwrap();

        let refreshed = initialize_credentials(&config, &errors);
        assert!(refreshed.client_key_ready);
        assert!(refreshed.dashboard_ready);
        let admitted_snapshot = admitted.client_key.snapshot();
        let refreshed_snapshot = refreshed.client_key.snapshot();
        let config = config.try_read().unwrap();
        assert_eq!(
            admitted_snapshot.key_for_config(&config).unwrap(),
            Some(ORIGINAL_KEY)
        );
        assert_eq!(
            refreshed_snapshot.key_for_config(&config).unwrap(),
            Some(REPLACEMENT_KEY)
        );
        let original = legacy_bearer(ORIGINAL_KEY);
        let replacement = legacy_bearer(REPLACEMENT_KEY);
        assert!(admitted.authentication.accepts_bearer(&original));
        assert!(!admitted.authentication.accepts_bearer(&replacement));
        assert!(refreshed.authentication.accepts_bearer(&replacement));
        assert!(!refreshed.authentication.accepts_bearer(&original));
        assert!(errors.lock().unwrap().is_empty());
    }

    #[test]
    fn unavailable_client_reference_keeps_legacy_operator_authentication_locked() {
        let directory = sensitive_file::private_test_tempdir().unwrap();
        let config = configured_client(directory.path().join("unavailable-client.fixture"));
        let errors = Arc::new(Mutex::new(ErrorStore::new()));

        let initialized = initialize_credentials(&config, &errors);
        assert!(!initialized.client_key_ready);
        assert!(!initialized.dashboard_ready);
        assert!(initialized.authentication.is_enabled());
        assert!(!initialized.authentication.authenticated(&HeaderMap::new()));
        assert!(
            !initialized
                .authentication
                .accepts_bearer(&legacy_bearer(ORIGINAL_KEY))
        );

        let errors = errors.lock().unwrap();
        let reports = errors.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("client_key:startup")
        );
        let report = serde_json::to_string(&reports[0]).unwrap();
        assert!(!report.contains("unavailable-client.fixture"));
    }
}
