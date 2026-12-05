//! Completion-aware replacement and adoption of the active config document.
//!
//! The caller holds the shared writer while it authenticates, checks the
//! saved revision and prepares the candidate. The owned transaction keeps
//! that writer through the durable pending operation, runtime publication
//! and exact completion. The watcher still reconciles the completed registry
//! entry against its next protected observation.

use std::{
    io::{self, Write},
    panic::AssertUnwindSafe,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use futures::FutureExt;
use mw_core::{
    config::{ModelWardenConfig, retired_judge::normalized_pending_document},
    sensitive_file::{
        MAX_TRACKED_CONFIG_BYTES, SensitiveFileSnapshot, SensitiveFileWriteReceipt,
        complete_current_sensitive_file_write, pending_sensitive_file_write_is_current,
        pending_sensitive_file_write_matches_snapshot, write_sensitive_file_async_pending,
    },
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{
    config_application::prepare,
    config_persistence::{ConfigPersistError, config_document_revision, persist_config_pending},
    config_publication::{ConfigApplyError, PreparedConfigApply},
    config_write_lock::OwnedConfigWriteGuard,
    owner_only::AdmittedCandidate,
    server::AppState,
};

/// A candidate parsed from one protected observation. This preserves typed
/// duplicate-key checks before any generic JSON-value comparison.
pub(crate) struct ConfigSnapshot<'a> {
    snapshot: &'a SensitiveFileSnapshot,
    raw: ModelWardenConfig,
}

impl<'a> ConfigSnapshot<'a> {
    /// Preserve the typed parse error for the watcher's existing redaction
    /// and invalid-file episode reporting.
    pub(crate) fn parse(snapshot: &'a SensitiveFileSnapshot) -> Result<Self, serde_json::Error> {
        Ok(Self {
            snapshot,
            raw: serde_json::from_slice(snapshot.bytes.as_slice())?,
        })
    }

    pub(crate) fn raw(&self) -> &ModelWardenConfig {
        &self.raw
    }
}

/// A saved raw document whose runtime application and receipt completed.
#[allow(dead_code)]
pub(crate) struct CompletedPendingConfig {
    pub raw: ModelWardenConfig,
    pub byte_hash: String,
    pub revision: String,
}

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) enum PendingConfigError {
    StaleRevision,
    TooLarge,
    Preparation(ConfigApplyError),
    Failed(PendingConfigFailure),
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingConfigFailure {
    ContentChanged,
    Serialization,
    Persist,
    BeforePublication,
    Apply,
    Completion,
}

impl PendingConfigFailure {
    pub(crate) const fn classification(self) -> &'static str {
        match self {
            Self::ContentChanged => "pending_content_changed",
            Self::Serialization => "serialization_failed",
            Self::Persist => "write_failed",
            Self::BeforePublication | Self::Completion => "pending_write_changed",
            Self::Apply => "apply_failed",
        }
    }
}

/// Receives only a fixed failure phase. The endpoint or watcher supplies
/// operation context and safe messages without capturing document bytes.
pub(crate) type PendingConfigFailureReporter = Arc<dyn Fn(PendingConfigFailure) + Send + Sync>;

/// Replace the raw document using the prepared commit for that same admitted
/// candidate. After a typed If-Match has been admitted, the revision of the
/// exact prior document selects the checked backup and replacement. The
/// existing raw writer without If-Match uses its direct pending rename.
#[allow(dead_code)]
pub(crate) async fn replace_pending_config(
    path: PathBuf,
    expected_saved_document_revision: Option<String>,
    guard: OwnedConfigWriteGuard,
    candidate: AdmittedCandidate,
    prepared: PreparedConfigApply,
    report: PendingConfigFailureReporter,
) -> Result<CompletedPendingConfig, PendingConfigError> {
    let raw = candidate.into_config();
    let (bytes, revision) = serialize_replacement(&raw, expected_saved_document_revision.is_some())
        .map_err(|error| report_failure(error, &report))?;

    run_pending_config(
        guard,
        PendingConfigOperation::Replace {
            path,
            bytes,
            expected_saved_document_revision,
        },
        raw,
        revision,
        prepared,
        report,
    )
    .await
}

/// Adopt the exact protected snapshot the watcher has already admitted and
/// registered. The caller retains the prior admitted raw preferences and
/// owns receipt observation, retry, tamper and post-apply reconciliation.
pub(crate) async fn adopt_pending_config(
    state: &AppState,
    baseline: &ModelWardenConfig,
    path: PathBuf,
    candidate: ConfigSnapshot<'_>,
    receipt: SensitiveFileWriteReceipt,
    guard: OwnedConfigWriteGuard,
    report: PendingConfigFailureReporter,
) -> Result<CompletedPendingConfig, PendingConfigError> {
    let ConfigSnapshot { snapshot, raw } = candidate;
    if !pending_sensitive_file_write_matches_snapshot(&receipt, &path, snapshot) {
        return Err(report_failure(
            PendingConfigError::Failed(PendingConfigFailure::BeforePublication),
            &report,
        ));
    }
    // Validate the parsed candidate before canonical-shape checks so malformed
    // hand-edits report their specific validation error rather than a generic
    // pending_content_changed failure.
    if let Err(error) = mw_core::config::validate_config(&raw) {
        let errors = match error {
            mw_core::config::ConfigError::Validation(errors) => errors,
            other => vec![other.to_string()],
        };
        return Err(PendingConfigError::Preparation(
            ConfigApplyError::Validation(errors),
        ));
    }
    let revision =
        observed_document_revision(snapshot.bytes.as_slice(), &raw).ok_or_else(|| {
            report_failure(
                PendingConfigError::Failed(PendingConfigFailure::ContentChanged),
                &report,
            )
        })?;
    // Pending bytes cannot authorize changes to their own retired settings.
    // The caller continues to hold the shared writer around this read.
    let retired_errors = state
        .config
        .read()
        .await
        .judge
        .compatibility_metadata()
        .mutation_errors(raw.judge.compatibility_metadata());
    if !retired_errors.is_empty() {
        return Err(PendingConfigError::Preparation(
            ConfigApplyError::Validation(retired_errors),
        ));
    }
    let prepared = prepare(state, baseline, raw.clone(), Default::default())
        .await
        .map_err(PendingConfigError::Preparation)?;

    run_pending_config(
        guard,
        PendingConfigOperation::Adopt {
            #[cfg(test)]
            path,
            receipt,
            warning_logger: Arc::clone(&state.component_logger),
            warning_alerts: Arc::clone(&state.alert_store),
        },
        raw,
        revision,
        prepared,
        report,
    )
    .await
}

#[allow(dead_code)]
enum PendingConfigOperation {
    Replace {
        path: PathBuf,
        bytes: Zeroizing<Vec<u8>>,
        expected_saved_document_revision: Option<String>,
    },
    Adopt {
        #[cfg(test)]
        path: PathBuf,
        receipt: SensitiveFileWriteReceipt,
        warning_logger: Arc<mw_core::ComponentLogger>,
        warning_alerts: Arc<std::sync::RwLock<mw_core::observability::AlertStore>>,
    },
}

/// Start the owned task before the first persistence await. The outer future
/// may go away while the task keeps the writer, prepared state, and observers.
async fn run_pending_config(
    guard: OwnedConfigWriteGuard,
    operation: PendingConfigOperation,
    raw: ModelWardenConfig,
    revision: String,
    prepared: PreparedConfigApply,
    report: PendingConfigFailureReporter,
) -> Result<CompletedPendingConfig, PendingConfigError> {
    #[cfg(test)]
    let fail_destination = crate::config_persistence::testing::destination_failpoint_is_armed();
    let report_attempted = Arc::new(AtomicBool::new(false));
    let owned_report = Arc::clone(&report);
    let owned_report_attempted = Arc::clone(&report_attempted);
    let task = tokio::spawn(async move {
        let _guard = guard;
        let transaction = async move {
            #[cfg(test)]
            let adoption_path = match &operation {
                PendingConfigOperation::Adopt { path, .. } => Some(path.clone()),
                PendingConfigOperation::Replace { .. } => None,
            };
            let (receipt, warning_state) = match operation {
                PendingConfigOperation::Replace {
                    path,
                    bytes,
                    expected_saved_document_revision,
                } => {
                    let receipt = if let Some(expected) = expected_saved_document_revision {
                        persist_config_pending(&path, &bytes, &expected)
                            .await
                            .map_err(|error| match error {
                                ConfigPersistError::Conflict => PendingConfigError::StaleRevision,
                                ConfigPersistError::Write(_) => {
                                    PendingConfigError::Failed(PendingConfigFailure::Persist)
                                }
                            })?
                    } else {
                        write_sensitive_file_async_pending(&path, &bytes)
                            .await
                            .map_err(|_| {
                                PendingConfigError::Failed(PendingConfigFailure::Persist)
                            })?
                    };
                    (receipt, None)
                }
                PendingConfigOperation::Adopt {
                    receipt,
                    warning_logger,
                    warning_alerts,
                    ..
                } => (receipt, Some((warning_logger, warning_alerts))),
            };
            #[cfg(test)]
            if let Some(path) = &adoption_path {
                run_pending_prepublication_test_hook(path);
            }
            if !matches!(pending_sensitive_file_write_is_current(&receipt), Ok(true)) {
                return Err(PendingConfigError::Failed(
                    PendingConfigFailure::BeforePublication,
                ));
            }
            prepared
                .commit()
                .await
                .map_err(|_| PendingConfigError::Failed(PendingConfigFailure::Apply))?;
            #[cfg(test)]
            if let Some(path) = &adoption_path {
                run_pending_post_publication_test_hook(path);
            }
            let byte_hash = complete_current_sensitive_file_write(&receipt)
                .ok()
                .flatten()
                .ok_or(PendingConfigError::Failed(PendingConfigFailure::Completion))?;
            if let Some((logger, alerts)) = warning_state {
                logger.publish_retired_judge_warnings(
                    raw.judge.compatibility_metadata(),
                    Some(alerts.as_ref()),
                );
            }
            Ok(CompletedPendingConfig {
                raw,
                byte_hash,
                revision,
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
        AssertUnwindSafe(transaction)
            .catch_unwind()
            .await
            .unwrap_or(Err(PendingConfigError::Failed(PendingConfigFailure::Apply)))
            .map_err(|error| {
                if matches!(&error, PendingConfigError::Failed(_)) {
                    owned_report_attempted.store(true, Ordering::Release);
                }
                report_failure(error, &owned_report)
            })
    });
    match task.await {
        Ok(result) => result,
        Err(_) => {
            let error = PendingConfigError::Failed(PendingConfigFailure::Apply);
            // A join failure can be a panic after the task invoked the
            // reporter. Record the fallback only when it never tried.
            if report_attempted.load(Ordering::Acquire) {
                Err(error)
            } else {
                Err(report_failure(error, &report))
            }
        }
    }
}

fn report_failure(
    error: PendingConfigError,
    report: &PendingConfigFailureReporter,
) -> PendingConfigError {
    if let PendingConfigError::Failed(phase) = &error {
        report(*phase);
    }
    error
}

/// Normalize only the retired compatibility fields admitted separately above.
/// The revision still covers the observed saved document. Pending receipt
/// checks continue to compare exact bytes and native file identity.
fn observed_document_revision(bytes: &[u8], config: &ModelWardenConfig) -> Option<String> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    let typed = serde_json::to_value(config).ok()?;
    (normalized_pending_document(&document) == normalized_pending_document(&typed))
        .then(|| config_document_revision(&document))
}

/// A freshly serialized replacement must round-trip without any discarded
/// fields. The watcher's compatibility normalization does not apply here.
#[allow(dead_code)]
fn typed_document_revision(bytes: &[u8], config: &ModelWardenConfig) -> Option<String> {
    let document: Value = serde_json::from_slice(bytes).ok()?;
    let typed = serde_json::to_value(config).ok()?;
    (document == typed).then(|| config_document_revision(&document))
}

#[allow(dead_code)]
fn serialize_replacement(
    raw: &ModelWardenConfig,
    terminate_line: bool,
) -> Result<(Zeroizing<Vec<u8>>, String), PendingConfigError> {
    let mut buffer = BoundedConfigBytes(Zeroizing::new(Vec::new()));
    serde_json::to_writer_pretty(&mut buffer, raw).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            PendingConfigError::TooLarge
        } else {
            PendingConfigError::Failed(PendingConfigFailure::Serialization)
        }
    })?;
    // The incumbent raw replace has no final newline. Revision-checked
    // backup writes preserve the ordinary persistence document ending.
    if terminate_line {
        buffer
            .write_all(b"\n")
            .map_err(|_| PendingConfigError::TooLarge)?;
    }
    let parsed: ModelWardenConfig = serde_json::from_slice(&buffer.0)
        .map_err(|_| PendingConfigError::Failed(PendingConfigFailure::Serialization))?;
    let revision = typed_document_revision(&buffer.0, &parsed).ok_or(
        PendingConfigError::Failed(PendingConfigFailure::Serialization),
    )?;
    Ok((buffer.0, revision))
}

#[allow(dead_code)]
struct BoundedConfigBytes(Zeroizing<Vec<u8>>);

impl Write for BoundedConfigBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_TRACKED_CONFIG_BYTES - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
fn pending_post_publication_test_replacements() -> &'static std::sync::Mutex<
    std::collections::HashMap<std::path::PathBuf, zeroize::Zeroizing<Vec<u8>>>,
> {
    static REPLACEMENTS: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<std::path::PathBuf, zeroize::Zeroizing<Vec<u8>>>,
        >,
    > = std::sync::OnceLock::new();
    REPLACEMENTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
type PendingPrepublicationMutation = Box<dyn FnOnce(&std::path::Path) + Send>;

#[cfg(test)]
fn pending_prepublication_test_mutations() -> &'static std::sync::Mutex<
    std::collections::HashMap<std::path::PathBuf, PendingPrepublicationMutation>,
> {
    static MUTATIONS: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<std::path::PathBuf, PendingPrepublicationMutation>,
        >,
    > = std::sync::OnceLock::new();
    MUTATIONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Register a one-shot, destination-specific mutation after config validation
/// and async preparation but before the exact pending receipt is revalidated.
/// This test-only seam exercises the direct-edit snapshot commit boundary.
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))] // its callers are Unix permission tests
pub(crate) fn mutate_pending_config_before_publication_once(
    path: &std::path::Path,
    mutation: impl FnOnce(&std::path::Path) + Send + 'static,
) -> Result<(), &'static str> {
    let mut mutations = pending_prepublication_test_mutations()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if mutations.contains_key(path) {
        return Err("a pre-publication test mutation is already registered for this path");
    }
    mutations.insert(path.to_path_buf(), Box::new(mutation));
    Ok(())
}

#[cfg(test)]
fn run_pending_prepublication_test_hook(path: &std::path::Path) {
    let mutation = pending_prepublication_test_mutations()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(path);
    if let Some(mutation) = mutation {
        mutation(path);
    }
}

/// Register a one-shot, destination-specific file mutation after a pending
/// config has reached runtime but before its final receipt check. This exists
/// only to exercise the watcher's publication-race recovery in tests.
#[cfg(test)]
pub(crate) fn replace_pending_config_after_publication_once(
    path: &std::path::Path,
    bytes: Vec<u8>,
) -> Result<(), &'static str> {
    let mut replacements = pending_post_publication_test_replacements()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if replacements.contains_key(path) {
        return Err("a post-publication test replacement is already registered for this path");
    }
    replacements.insert(path.to_path_buf(), zeroize::Zeroizing::new(bytes));
    Ok(())
}

#[cfg(test)]
fn run_pending_post_publication_test_hook(path: &std::path::Path) {
    let replacement = pending_post_publication_test_replacements()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(path);
    if let Some(bytes) = replacement {
        std::fs::write(path, bytes.as_slice())
            .expect("test pending config replacement should be writable");
    }
}
