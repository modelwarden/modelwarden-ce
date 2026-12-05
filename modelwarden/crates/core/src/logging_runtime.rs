//! Published baseline local logging settings. No external drain transport exists.
use crate::{config::ModelWardenConfig, credentials::CredentialError};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};

#[derive(Debug)]
pub struct PreparedLogging {
    pub(crate) log_dir: Option<PathBuf>,
    pub(crate) retention_days: Option<u32>,
    pub(crate) redact_keys: Vec<String>,
}
impl PreparedLogging {
    pub fn from_config(config: &ModelWardenConfig) -> Self {
        Self::prepare_sync(config)
    }
    pub fn prepare_sync(config: &ModelWardenConfig) -> Self {
        Self {
            log_dir: Some(PathBuf::from(&config.logging.folder)),
            retention_days: Some(config.logging.retention_days),
            redact_keys: config.redact_keys.clone(),
        }
    }
    pub fn project_config(&self, config: &ModelWardenConfig) -> Self {
        Self::prepare_sync(config)
    }
    pub async fn prepare_update(
        config: &ModelWardenConfig,
        _previous: Arc<Self>,
    ) -> Result<Arc<Self>, CredentialError> {
        Ok(Arc::new(Self::prepare_sync(config)))
    }
    pub async fn prepare_update_with_permission(
        config: &ModelWardenConfig,
        previous: Arc<Self>,
        _permitted: bool,
    ) -> Result<Arc<Self>, CredentialError> {
        Self::prepare_update(config, previous).await
    }
    pub fn unavailable() -> Self {
        Self {
            log_dir: None,
            retention_days: None,
            redact_keys: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct LoggingState(Arc<RwLock<Arc<PreparedLogging>>>);
impl LoggingState {
    pub fn new(prepared: PreparedLogging) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(prepared))))
    }
    pub fn snapshot(&self) -> Arc<PreparedLogging> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    pub fn publish(&self, prepared: Arc<PreparedLogging>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = prepared;
    }
}
