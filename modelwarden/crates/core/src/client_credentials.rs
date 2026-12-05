//! Prepared client authentication kept outside serializable configuration.
//!
//! Readers capture the immutable snapshot while holding the configuration
//! read lock. Publishers replace it under that same configuration write lock.
//! Reference files are resolved at startup or prepared publication, never on
//! a proxy request or a client-configuration read.

use crate::{
    config::ModelWardenConfig,
    credentials::{
        CredentialError, SecretReference, SecretValue, resolve_secret_reference,
        resolve_secret_reference_sync,
    },
};
use std::{
    fmt,
    sync::{Arc, RwLock},
};

pub struct PreparedClientKey {
    reference: Option<SecretReference>,
    secret: Option<SecretValue>,
}

impl fmt::Debug for PreparedClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedClientKey([REDACTED])")
    }
}

impl PreparedClientKey {
    pub fn locked() -> Self {
        Self {
            reference: None,
            secret: None,
        }
    }

    pub async fn prepare(config: &ModelWardenConfig) -> Result<Self, CredentialError> {
        let Some(reference) = &config.api_key_ref else {
            return Ok(Self::locked());
        };
        if !config.api_key.is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        Self::resolved(
            reference.clone(),
            resolve_secret_reference(reference).await?,
        )
    }

    /// Startup-only synchronous counterpart. A failed reference is never an
    /// empty key and cannot silently disable authentication.
    pub fn prepare_sync(config: &ModelWardenConfig) -> Result<Self, CredentialError> {
        let Some(reference) = &config.api_key_ref else {
            return Ok(Self::locked());
        };
        if !config.api_key.is_empty() {
            return Err(CredentialError::InvalidReference);
        }
        Self::resolved(reference.clone(), resolve_secret_reference_sync(reference)?)
    }

    fn resolved(reference: SecretReference, secret: SecretValue) -> Result<Self, CredentialError> {
        if secret.expose().trim().is_empty()
            || secret.expose().chars().any(char::is_control)
            || !reqwest::header::HeaderValue::from_bytes(secret.expose().as_bytes())
                .is_ok_and(|value| value.to_str().is_ok())
        {
            return Err(CredentialError::InvalidSecret);
        }
        Ok(Self {
            reference: Some(reference),
            secret: Some(secret),
        })
    }

    /// The only recoverable projection: authentication and authenticated client
    /// setup need the exact key. Never copy this result into saved configuration.
    /// Legacy literals retain their existing exact-byte/disabled behavior.
    pub fn key_for_config<'a>(
        &'a self,
        config: &'a ModelWardenConfig,
    ) -> Result<Option<&'a str>, CredentialError> {
        let Some(reference) = &config.api_key_ref else {
            return Ok((!config.api_key.is_empty()).then_some(config.api_key.as_str()));
        };
        if !config.api_key.is_empty() || self.reference.as_ref() != Some(reference) {
            return Err(CredentialError::Unavailable);
        }
        self.secret
            .as_ref()
            .map(|secret| Some(secret.expose()))
            .ok_or(CredentialError::Unavailable)
    }
}

#[derive(Clone)]
pub struct ClientKeyState(Arc<RwLock<Arc<PreparedClientKey>>>);

impl fmt::Debug for ClientKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientKeyState([REDACTED])")
    }
}

impl ClientKeyState {
    pub fn new(prepared: PreparedClientKey) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }

    pub fn locked() -> Self {
        Self::new(PreparedClientKey::locked())
    }

    pub fn snapshot(&self) -> Arc<PreparedClientKey> {
        self.0
            .read()
            .map(|key| key.clone())
            .unwrap_or_else(|_| Arc::new(PreparedClientKey::locked()))
    }

    /// Caller holds the paired configuration write lock throughout publication.
    pub fn apply(&self, prepared: PreparedClientKey) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = Arc::new(prepared);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_config(path: &std::path::Path) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(SecretReference::File {
            path: path.to_owned(),
        });
        config
    }

    #[tokio::test]
    async fn client_credentials_preserve_exact_legacy_bytes_and_explicit_disabled_state() {
        let mut config = ModelWardenConfig::default_valid();
        let prepared = PreparedClientKey::prepare(&config).await.unwrap();
        assert_eq!(prepared.key_for_config(&config).unwrap(), None);
        config.api_key = "  legacy-key-with-spaces  ".into();
        assert_eq!(
            prepared.key_for_config(&config).unwrap(),
            Some(config.api_key.as_str())
        );
        assert!(
            !serde_json::to_value(&config)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("api_key_ref")
        );
    }

    #[tokio::test]
    async fn client_credentials_keep_admitted_snapshots_and_reject_unprepared_source_changes() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("client.secret");
        crate::sensitive_file::write_sensitive_file_async(&path, b"CLIENT_A_CANARY")
            .await
            .unwrap();
        let config = file_config(&path);
        let state = ClientKeyState::new(PreparedClientKey::prepare(&config).await.unwrap());
        let admitted = state.snapshot();
        crate::sensitive_file::write_sensitive_file_async(&path, b"CLIENT_B_CANARY")
            .await
            .unwrap();
        assert_eq!(
            state.snapshot().key_for_config(&config).unwrap(),
            Some("CLIENT_A_CANARY")
        );
        state.apply(PreparedClientKey::prepare(&config).await.unwrap());
        assert_eq!(
            state.snapshot().key_for_config(&config).unwrap(),
            Some("CLIENT_B_CANARY")
        );
        assert_eq!(
            admitted.key_for_config(&config).unwrap(),
            Some("CLIENT_A_CANARY")
        );
        let other = file_config(&directory.path().join("other.secret"));
        assert!(state.snapshot().key_for_config(&other).is_err());
        let mut hybrid = config.clone();
        hybrid.api_key = "literal-must-not-override-reference".into();
        assert!(PreparedClientKey::prepare(&hybrid).await.is_err());
        assert!(state.snapshot().key_for_config(&hybrid).is_err());
        tokio::fs::remove_file(path).await.unwrap();
        assert!(PreparedClientKey::prepare(&config).await.is_err());
        assert!(PreparedClientKey::locked().key_for_config(&config).is_err());
        assert_eq!(
            state.snapshot().key_for_config(&config).unwrap(),
            Some("CLIENT_B_CANARY")
        );
        let diagnostics = format!(
            "{state:?} {admitted:?} {}",
            serde_json::to_string(&config).unwrap()
        );
        assert!(!diagnostics.contains("CLIENT_A_CANARY"));
        assert!(!diagnostics.contains("CLIENT_B_CANARY"));
    }

    #[tokio::test]
    async fn client_credentials_reject_blank_control_and_non_header_source_bytes() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("client.secret");
        let config = file_config(&path);
        for value in ["", "  ", "key\n", "key\r", "key\t", "key\0", "clé"] {
            crate::sensitive_file::write_sensitive_file_async(&path, value.as_bytes())
                .await
                .unwrap();
            assert!(
                PreparedClientKey::prepare(&config).await.is_err(),
                "unsafe header source accepted"
            );
            assert!(PreparedClientKey::prepare_sync(&config).is_err());
        }
        crate::sensitive_file::write_sensitive_file_async(&path, b" exact key ")
            .await
            .unwrap();
        assert_eq!(
            PreparedClientKey::prepare(&config)
                .await
                .unwrap()
                .key_for_config(&config)
                .unwrap(),
            Some(" exact key ")
        );
    }

    #[test]
    fn client_credentials_environment_is_resolved_without_runtime_environment_mutation() {
        const VARIABLE: &str = "MW_I08_B1_ISOLATED_CLIENT_KEY";
        const MARKER: &str = "MW_I08_B1_ISOLATED_CHILD";
        if std::env::var_os(MARKER).is_none() {
            let output=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","client_credentials::tests::client_credentials_environment_is_resolved_without_runtime_environment_mutation","--nocapture"])
                .env(MARKER,"1").env(VARIABLE,"ENV_CLIENT_CANARY").output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let mut config = ModelWardenConfig::default_valid();
        config.api_key_ref = Some(SecretReference::Environment {
            name: VARIABLE.into(),
        });
        let prepared = PreparedClientKey::prepare_sync(&config).unwrap();
        assert_eq!(
            prepared.key_for_config(&config).unwrap(),
            Some("ENV_CLIENT_CANARY")
        );
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("ENV_CLIENT_CANARY")
        );
        assert!(!format!("{prepared:?}").contains("ENV_CLIENT_CANARY"));
        config.api_key_ref = Some(SecretReference::Environment {
            name: format!("MW_MISSING_{}", uuid::Uuid::new_v4().simple()),
        });
        assert!(PreparedClientKey::prepare_sync(&config).is_err());
    }
}
