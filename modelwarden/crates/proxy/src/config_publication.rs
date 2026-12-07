#![cfg_attr(not(test), allow(dead_code))]
//! Prepared runtime publication and cancellation-safe configuration commits.
//!
//! Persisted preferences can include settings excluded by current policy. Only
//! the prepared effective result may enter runtime handles and proxy caches.

use std::{future::Future, panic::AssertUnwindSafe, path::PathBuf, pin::Pin, sync::Arc};

use futures::FutureExt;
use mw_core::config::ModelWardenConfig;
use serde_json::Value;
use tokio::task::JoinHandle;

use crate::{
    config_persistence::{
        ConfigPersistError, config_document_revision, persist_config_atomic_with_rollback,
    },
    config_write_lock::OwnedConfigWriteGuard,
    owner_only::AdmittedCandidate,
    server::AppState,
};

/// Safe preparation or application failure. The transaction reports its phase;
/// internal causes never enter the HTTP response.
#[derive(Debug)]
pub enum ConfigApplyError {
    Validation(Vec<String>),
    Credential(&'static str),
    Allocation(mw_core::allocations::AllocationRuntimeError),
    Publication,
}

/// A commit is constructed without polling it. Dropping a prepared plan before
/// persistence therefore performs no runtime work. Plans cannot be cloned.
pub struct PreparedConfigApply {
    commit:
        Pin<Box<dyn Future<Output = Result<ModelWardenConfig, ConfigApplyError>> + Send + 'static>>,
}

impl PreparedConfigApply {
    pub fn new(commit: impl Future<Output = ModelWardenConfig> + Send + 'static) -> Self {
        Self::try_new(async move { Ok(commit.await) })
    }

    /// Fallible dependent state must commit before effective configuration is
    /// published. A saved transaction reports failure instead of false success.
    pub fn try_new(
        commit: impl Future<Output = Result<ModelWardenConfig, ConfigApplyError>> + Send + 'static,
    ) -> Self {
        Self {
            commit: Box::pin(commit),
        }
    }

    pub async fn commit(self) -> Result<ModelWardenConfig, ConfigApplyError> {
        self.commit.await
    }

    /// Attach an endpoint's store update to the owned commit. It receives only
    /// the effective snapshot and survives cancellation with the transaction.
    pub fn observe<F, Fut>(self, observer: F) -> Self
    where
        F: FnOnce(ModelWardenConfig) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.try_observe(move |effective| async move {
            observer(effective).await;
            Ok(())
        })
    }

    /// A dependent store may fail after persistence. Propagate that failure to
    /// the transaction's single safe reporter and never acknowledge success.
    pub fn try_observe<F, Fut>(self, observer: F) -> Self
    where
        F: FnOnce(ModelWardenConfig) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), ConfigApplyError>> + Send + 'static,
    {
        Self {
            commit: Box::pin(async move {
                let effective = self.commit().await?;
                observer(effective.clone()).await?;
                Ok(effective)
            }),
        }
    }
}

/// Immutable sources admitted before the persistence transaction. No serialized
/// configuration contains the recovered values held by these runtime resources.
pub struct PreparedConfigSources {
    pub client_key: mw_core::client_credentials::PreparedClientKey,
    pub provider_credentials: Arc<mw_core::provider_credentials::PreparedProviderCredentials>,
    pub wrapper_credentials: Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>,
    pub notification_credentials:
        Arc<mw_core::notification_credentials::PreparedNotificationCredentials>,
    pub logging: Arc<mw_core::logging_runtime::PreparedLogging>,
}

/// Operation intent, never serialized into saved or effective configuration.
#[derive(Default)]
pub struct ConfigPrepareOptions {
    pub reload_provider_account: Option<String>,
    pub reload_inline_provider: Option<mw_core::credentials::SecretReference>,
    pub reload_wrapper: bool,
    pub reload_notification_channel: Option<String>,
    pub notification_reload_reference: Option<mw_core::credentials::SecretReference>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTransactionPhase {
    Persist,
    Apply,
}

/// Capture only a stable operation identity and its ErrorStore. Do not capture
/// request contents or raw filesystem/transport causes in the reporter.
pub type ConfigTransactionFailureReporter = Arc<dyn Fn(ConfigTransactionPhase) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTransactionError {
    /// The saved document changed after admission. No backup or publication.
    Conflict,
    Persist,
    /// Application failed or panicked. Persistence may have succeeded; callers must ask
    /// the operator to reload, rather than claim the saved state is unchanged.
    Apply,
}

pub struct CommittedConfig {
    /// Accepted saved preferences, for revision pairing and redacted responses.
    pub raw: ModelWardenConfig,
    pub effective: ModelWardenConfig,
    pub revision: String,
}

/// Start the owned transaction before the first persistence await. Dropping the
/// returned join handle leaves the transaction and its writer guard running.
///
/// The caller must recheck its original grant and admit the candidate while
/// holding this AppState's writer. Its prepared commit owns runtime publication.
pub fn spawn_config_transaction(
    state: AppState,
    guard: OwnedConfigWriteGuard,
    path: Option<PathBuf>,
    expected_revision: String,
    raw: AdmittedCandidate,
    prepared: PreparedConfigApply,
    report: ConfigTransactionFailureReporter,
) -> JoinHandle<Result<CommittedConfig, ConfigTransactionError>> {
    spawn_config_transaction_with_persistence(
        state,
        guard,
        ConfigPersistence {
            path,
            previous_revision: expected_revision,
            document: None,
            rollback_document: None,
            check_saved_revision: false,
        },
        raw,
        prepared,
        report,
    )
}

/// Selected-setting edits persist the original JSON document with one authored
/// overlay. Other callers serialize the complete typed candidate.
pub(crate) struct ConfigPersistence {
    pub path: Option<PathBuf>,
    pub previous_revision: String,
    pub document: Option<Value>,
    /// Dedicated credential migration may supply a protected rollback document
    /// instead of backing up the exact prior bytes.
    pub rollback_document: Option<Value>,
    pub check_saved_revision: bool,
}

pub(crate) fn spawn_config_transaction_with_persistence(
    _state: AppState,
    guard: OwnedConfigWriteGuard,
    persistence: ConfigPersistence,
    raw: AdmittedCandidate,
    prepared: PreparedConfigApply,
    report: ConfigTransactionFailureReporter,
) -> JoinHandle<Result<CommittedConfig, ConfigTransactionError>> {
    #[cfg(test)]
    let fail_destination = crate::config_persistence::testing::destination_failpoint_is_armed();
    tokio::spawn(async move {
        let _guard = guard;
        let transaction = async {
            let raw = raw.into_config();
            let ConfigPersistence {
                path,
                previous_revision,
                document,
                rollback_document,
                check_saved_revision,
            } = persistence;
            let revision = persisted_revision(&raw, document.as_ref())?;
            if let Some(path) = path {
                let result = if let Some(document) = &document {
                    persist_config_atomic_with_rollback(
                        &path,
                        document,
                        &previous_revision,
                        rollback_document.as_ref(),
                        check_saved_revision,
                    )
                    .await
                } else {
                    persist_config_atomic_with_rollback(
                        &path,
                        &raw,
                        &previous_revision,
                        rollback_document.as_ref(),
                        check_saved_revision,
                    )
                    .await
                };
                result.map_err(|error| match error {
                    ConfigPersistError::Conflict => ConfigTransactionError::Conflict,
                    ConfigPersistError::Write(_) => ConfigTransactionError::Persist,
                })?;
            }
            let effective = prepared
                .commit()
                .await
                .map_err(|_| ConfigTransactionError::Apply)?;
            Ok(CommittedConfig {
                revision,
                raw,
                effective,
            })
        };
        #[cfg(test)]
        let transaction = async {
            if fail_destination {
                crate::config_persistence::testing::arm_destination_fail(transaction).await
            } else {
                transaction.await
            }
        };
        let result = AssertUnwindSafe(transaction)
            .catch_unwind()
            .await
            .unwrap_or(Err(ConfigTransactionError::Apply));
        match &result {
            Err(ConfigTransactionError::Persist) => report(ConfigTransactionPhase::Persist),
            Err(ConfigTransactionError::Apply) => report(ConfigTransactionPhase::Apply),
            Ok(_) | Err(ConfigTransactionError::Conflict) => {}
        }
        result
    })
}

/// Require the persisted document to represent the admitted raw preferences.
/// An overlay may preserve omitted defaults and extension fields that the
/// typed config deliberately ignores. Hash the document that will be written.
fn persisted_revision(
    raw: &ModelWardenConfig,
    document: Option<&Value>,
) -> Result<String, ConfigTransactionError> {
    let serialized = serde_json::to_value(raw).map_err(|_| ConfigTransactionError::Apply)?;
    let document = document.unwrap_or(&serialized);
    let parsed: ModelWardenConfig =
        serde_json::from_value(document.clone()).map_err(|_| ConfigTransactionError::Apply)?;
    let normalized = serde_json::to_value(parsed).map_err(|_| ConfigTransactionError::Apply)?;
    if normalized != serialized {
        return Err(ConfigTransactionError::Apply);
    }
    Ok(config_document_revision(document))
}

#[cfg(test)]
#[path = "config_publication_transaction_tests.rs"]
mod transaction_tests;
