//! Immutable, non-serialized logging settings published with effective config.
//!
//! A component event captures one snapshot before redaction. Local persistence
//! and asynchronous delivery retain that snapshot even if publication follows.

use crate::{
    config::ModelWardenConfig,
    credentials::{CredentialError, SecretReference},
    log_drain_credentials::PreparedLogDrainCredentials,
    log_drains::LogDrainDispatcher,
};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};

pub struct PreparedLogging {
    pub(crate) log_dir: Option<PathBuf>,
    /// Days of component logs to keep (`logging.retention_days`); None never prunes.
    pub(crate) retention_days: Option<u32>,
    pub(crate) redact_keys: Vec<String>,
    pub(crate) drains: LogDrainDispatcher,
    pub(crate) credentials: Arc<PreparedLogDrainCredentials>,
}

impl PreparedLogging {
    /// Legacy inline constructor: references are unavailable until explicitly admitted.
    pub fn from_config(config: &ModelWardenConfig) -> Self {
        Self::with_credentials(config, Arc::new(PreparedLogDrainCredentials::locked()))
    }

    /// Startup admission. Call before sharing configuration or outside its locks.
    pub fn prepare_sync(config: &ModelWardenConfig) -> Self {
        Self::with_credentials(
            config,
            Arc::new(PreparedLogDrainCredentials::prepare_sync(config)),
        )
    }

    pub fn credentials(&self) -> Arc<PreparedLogDrainCredentials> {
        self.credentials.clone()
    }

    pub async fn prepare_update(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        let credentials =
            PreparedLogDrainCredentials::prepare_update(config, previous.credentials()).await?;
        Ok(Arc::new(Self::with_credentials(config, credentials)))
    }

    /// Saved preferences retain already admitted sources during policy restriction.
    /// New dormant sources are never read, and deleted/changed manifests lose admission.
    pub async fn prepare_update_with_permission(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        permitted: bool,
    ) -> Result<Arc<Self>, CredentialError> {
        if permitted {
            return Self::prepare_update(config, previous).await;
        }
        let credentials = PreparedLogDrainCredentials::retain_for(config, previous.credentials());
        let mut effective = config.clone();
        effective.logging.drains.clear();
        Ok(Arc::new(Self::with_credentials(&effective, credentials)))
    }

    pub async fn prepare_reload(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        name: &str,
        reference: Option<SecretReference>,
    ) -> Result<Arc<Self>, CredentialError> {
        let credentials = if let Some(reference) = reference {
            PreparedLogDrainCredentials::prepare_drain_source_reload(
                config,
                previous.credentials(),
                name,
                reference,
            )
            .await?
        } else {
            PreparedLogDrainCredentials::prepare_drain_reload(config, previous.credentials(), name)
                .await?
        };
        Ok(Arc::new(Self::with_credentials(config, credentials)))
    }

    /// Policy-only publication and final admission projection never reopen sources.
    /// Retain admitted values while a feature is restricted, without permitting delivery.
    pub fn project_config(&self, config: &ModelWardenConfig) -> Self {
        Self {
            log_dir: Some(PathBuf::from(&config.logging.folder)),
            retention_days: Some(config.logging.retention_days),
            redact_keys: config.redact_keys.clone(),
            drains: self.drains.reconfigured_with_policy(
                config.logging.drains.clone(),
                crate::egress_policy::EgressPolicy::from_config(config),
                Some(crate::log_drains::FileDrainRoot::RelativeBase(
                    PathBuf::from(&config.logging.folder),
                )),
            ),
            credentials: self.credentials(),
        }
    }

    fn with_credentials(
        config: &ModelWardenConfig,
        credentials: Arc<PreparedLogDrainCredentials>,
    ) -> Self {
        Self {
            log_dir: Some(PathBuf::from(&config.logging.folder)),
            retention_days: Some(config.logging.retention_days),
            redact_keys: config.redact_keys.clone(),
            drains: LogDrainDispatcher::with_credentials_and_policy(
                config.logging.drains.clone(),
                credentials.clone(),
                crate::egress_policy::EgressPolicy::from_config(config),
            )
            .with_relative_drain_base(&config.logging.folder),
            credentials,
        }
    }

    /// No fallback destination or unredacted emission before admission.
    pub fn unavailable() -> Self {
        Self {
            log_dir: None,
            retention_days: None,
            redact_keys: Vec::new(),
            drains: LogDrainDispatcher::empty(),
            credentials: Arc::new(PreparedLogDrainCredentials::locked()),
        }
    }
}

impl std::fmt::Debug for PreparedLogging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedLogging")
            .field("ready", &self.log_dir.is_some())
            .field("has_enabled_drains", &self.drains.has_enabled_drains())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct LoggingState(Arc<RwLock<Arc<PreparedLogging>>>);

impl LoggingState {
    pub fn new(prepared: PreparedLogging) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }

    pub fn snapshot(&self) -> Arc<PreparedLogging> {
        self.0
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Call while holding the effective config writer. This is the component
    /// logging publication point; neither IO nor async work occurs under this lock.
    pub fn publish(&self, prepared: Arc<PreparedLogging>) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = prepared;
    }
}
