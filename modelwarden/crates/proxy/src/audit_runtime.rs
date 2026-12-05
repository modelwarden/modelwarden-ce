//! Shared audit logger lifetime across request pipelines, bounded repair
//! retries, and recording health independent of historical chain validity.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use mw_core::audit::{AuditError, AuditLogger};
use mw_core::config::ModelWardenConfig;
use mw_core::logging_runtime::PreparedLogging;
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};
use mw_core::types::AuditEvent;
use sha2::{Digest, Sha256};

type LoggerInitialization = OnceLock<Result<Arc<AuditLogger>, AuditError>>;

enum CachedLogger {
    Initializing(Arc<LoggerInitialization>),
    Ready(Arc<AuditLogger>),
    Failed {
        error: AuditError,
        retry_after: Instant,
    },
}

type LoggerCache = VecDeque<([u8; 32], CachedLogger)>;
static LOGGERS: OnceLock<Mutex<LoggerCache>> = OnceLock::new();

fn fingerprint(config: &ModelWardenConfig) -> Result<[u8; 32], AuditError> {
    Ok(Sha256::digest(
        serde_json::to_vec(&(&config.audit, &config.audit_chain, &config.redact_keys))
            .map_err(|error| AuditError::Io(error.to_string()))?,
    )
    .into())
}

fn shared_logger(config: &ModelWardenConfig) -> Result<Arc<AuditLogger>, AuditError> {
    shared_logger_with_initializer(
        LOGGERS.get_or_init(|| Mutex::new(VecDeque::new())),
        config,
        || {
            AuditLogger::try_new_with_baseline_chain(
                config.audit.clone(),
                config.audit_chain.clone(),
                config.redact_keys.clone(),
            )
            .map(Arc::new)
        },
    )
}

fn shared_logger_with_initializer(
    cache: &Mutex<LoggerCache>,
    config: &ModelWardenConfig,
    initialize: impl FnOnce() -> Result<Arc<AuditLogger>, AuditError>,
) -> Result<Arc<AuditLogger>, AuditError> {
    let key = fingerprint(config)?;
    let initialization = {
        let mut cache = cache
            .lock()
            .map_err(|_| AuditError::Io("audit logger cache lock poisoned".into()))?;
        let existing = cache
            .iter()
            .position(|(fingerprint, _)| *fingerprint == key);
        if let Some(index) = existing {
            match &cache[index].1 {
                CachedLogger::Ready(logger) => return Ok(logger.clone()),
                CachedLogger::Failed { error, retry_after } if Instant::now() < *retry_after => {
                    return Err(error.clone());
                }
                CachedLogger::Initializing(initialization) => Some(initialization.clone()),
                _ => {
                    cache.remove(index);
                    None
                }
            }
        } else {
            None
        }
        .unwrap_or_else(|| {
            let initialization = Arc::new(OnceLock::new());
            if cache.len() >= 16 {
                cache.pop_front();
            }
            cache.push_back((key, CachedLogger::Initializing(initialization.clone())));
            initialization
        })
    };
    // Cold key/file/chain work and same-key waits must not hold the global
    // cache mutex: an unrelated audit destination can be slow or unavailable.
    let logger = initialization.get_or_init(initialize).clone();
    let mut cache = cache
        .lock()
        .map_err(|_| AuditError::Io("audit logger cache lock poisoned".into()))?;
    if let Some((_, slot)) = cache
        .iter_mut()
        .find(|(fingerprint, _)| *fingerprint == key)
        && matches!(slot, CachedLogger::Initializing(current) if Arc::ptr_eq(current, &initialization))
    {
        *slot = match &logger {
            Ok(logger) => CachedLogger::Ready(logger.clone()),
            Err(error) => CachedLogger::Failed {
                error: error.clone(),
                retry_after: Instant::now() + Duration::from_secs(1),
            },
        };
    }
    logger
}

pub(crate) fn record_chain_key_conflict(
    store: &mut ErrorStore,
    conflict: mw_core::audit_chain::ChainKeyConflict,
) {
    let chain = conflict.chain();
    let (fingerprint, classification) = match conflict {
        // A proved and an unproved key change share the fingerprint: they are
        // the same failure for the chain, one of them only less certain.
        mw_core::audit_chain::ChainKeyConflict::KeyMismatch { .. } => {
            (chain.mismatch_fingerprint(), "audit_chain_key_mismatch")
        }
        mw_core::audit_chain::ChainKeyConflict::KeyUnreadable { .. } => {
            (chain.unreadable_fingerprint(), "audit_chain_key_unreadable")
        }
    };
    crate::error_capture::push_with_request_stack(
        store,
        ErrorReport::new(
            ErrorCategory::ConfigError,
            ErrorSeverity::Error,
            mw_core::audit_chain::chain_key_conflict_message(conflict).to_string(),
            String::new(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({
            "component": "audit",
            "classification": classification,
            "terminal": true,
        })),
    );
}

pub(crate) fn record_startup_audit_chain_key_conflicts(
    config: &ModelWardenConfig,
    store: &mut ErrorStore,
) {
    for conflict in mw_core::audit_chain::conflicting_audit_chains(config) {
        record_chain_key_conflict(store, conflict);
    }
}

fn invalidate(config: &ModelWardenConfig, failed_logger: &Arc<AuditLogger>, error: &AuditError) {
    let Ok(key) = fingerprint(config) else {
        return;
    };
    let Ok(mut cache) = LOGGERS.get_or_init(|| Mutex::new(VecDeque::new())).lock() else {
        return;
    };
    if let Some((_, entry)) = cache
        .iter_mut()
        .find(|(fingerprint, _)| *fingerprint == key)
        && matches!(entry, CachedLogger::Ready(current) if Arc::ptr_eq(current, failed_logger))
    {
        *entry = CachedLogger::Failed {
            error: error.clone(),
            retry_after: Instant::now() + Duration::from_secs(1),
        };
    }
}

/// Record only the baseline digest chain. Full event bodies stay in the live
/// in-memory audit store owned by the request path.
pub(crate) async fn record_with_error_sink(
    config: &ModelWardenConfig,
    event: &AuditEvent,
    error_sink: Option<&Mutex<ErrorStore>>,
    source: &'static str,
    _logging: &PreparedLogging,
) -> Result<(), AuditError> {
    if !config.audit.enabled {
        return Ok(());
    }
    let snapshot = config.clone();
    let initialized = tokio::task::spawn_blocking(move || shared_logger(&snapshot))
        .await
        .map_err(|_| AuditError::Io("audit logger initialization task failed".into()));
    let (logger, result) = match initialized {
        Ok(Ok(logger)) => {
            let result = logger.log(event).await;
            (Some(logger), result)
        }
        Ok(Err(error)) | Err(error) => (None, Err(error)),
    };
    if let Err(error) = &result {
        if let Some(logger) = &logger {
            invalidate(config, logger, error);
        }
        if let Some(sink) = error_sink {
            let mut store = sink.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(conflict) = mw_core::audit::chain_key_mismatch_conflict(error) {
                record_chain_key_conflict(&mut store, conflict);
            } else {
                crate::error_capture::push_with_request_stack(
                    &mut store,
                    ErrorReport::new(
                        ErrorCategory::InternalError,
                        ErrorSeverity::Error,
                        format!("Failed to record {source} audit evidence: {error}"),
                        String::new(),
                    )
                    .with_fingerprint(format!("audit_evidence:{source}")),
                );
            }
        }
    }
    result
}

#[cfg(test)]
mod evidence_failure_tests {
    use super::*;

    #[tokio::test]
    async fn initialization_failure_keeps_the_error_visible_and_owned_file_unchanged() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let blocked = root.path().join("owned-blocked-audit");
        mw_core::sensitive_file::write_sensitive_file_sync(&blocked, b"owned fixture").unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_dir = blocked.to_string_lossy().into_owned();
        let event = AuditEvent {
            final_action: "Allow".into(),
            ..Default::default()
        };
        let errors = Mutex::new(ErrorStore::new());
        let logging = PreparedLogging::from_config(&config);
        let result =
            record_with_error_sink(&config, &event, Some(&errors), "fixture", &logging).await;
        assert!(result.is_err(), "return the actual initialization error");
        assert_eq!(std::fs::read(&blocked).unwrap(), b"owned fixture");
        let errors = errors.lock().unwrap();
        let reports = errors.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("audit_evidence:fixture")
        );
        assert_eq!(reports[0].category, ErrorCategory::InternalError);
        assert_eq!(reports[0].severity, ErrorSeverity::Error);
    }

    #[tokio::test]
    async fn disabled_audit_does_not_initialize_or_emit_a_failure() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let blocked = root.path().join("owned-blocked-disabled-audit");
        mw_core::sensitive_file::write_sensitive_file_sync(&blocked, b"owned fixture").unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = false;
        config.audit.log_dir = blocked.to_string_lossy().into_owned();
        let errors = Mutex::new(ErrorStore::new());
        let logging = PreparedLogging::from_config(&config);
        record_with_error_sink(
            &config,
            &AuditEvent::default(),
            Some(&errors),
            "fixture",
            &logging,
        )
        .await
        .unwrap();
        assert!(errors.lock().unwrap().is_empty());
        assert_eq!(std::fs::read(&blocked).unwrap(), b"owned fixture");
    }
}
