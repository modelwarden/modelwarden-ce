//! Judge-learning sidecar persistence runtime (plan
//! `judge-chain-self-healing` T10).
//!
//! Only the proxy process ever writes the sidecar (`config.judge-learning.json`
//! next to the active config, matching the timeguard `with_extension`
//! precedent). The writer loop coalesces mutations on a 5 s tick: if the
//! store's version advanced since the last write, the envelope is atomically
//! rewritten via [`mw_core::sensitive_file::write_sensitive_file_async`].
//! Persist failures are reported as internal errors — in-memory learning
//! continues uninterrupted. Startup load applies idle decay + trust filtering
//! (with pre-prune warnings) and orphan-prunes against the effective chain,
//! INCLUDING the managed-judge slot so slot-0 learning survives restarts.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mw_core::judge_learning::{
    JudgeLearnedStore, LearnedKey, LearningFileEnvelope, apply_startup_policy,
};
use mw_core::observability::error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
};

/// Load interval between persistence checks. Mutations are coalesced into the
/// next tick; worst-case lost window is one tick.
const PERSISTENCE_TICK_SECS: u64 = 5;

/// Judge-learning state is bounded on read so a damaged or replaced sidecar
/// cannot consume unbounded memory during startup. The current envelope is
/// compact; this ceiling leaves ample room for large configured judge sets.
const MAX_LEARNING_SIDECAR_BYTES: usize = 16 * 1024 * 1024;

/// Sidecar path for a given config file path.
pub fn sidecar_path(config_file_path: &Path) -> PathBuf {
    config_file_path.with_extension("judge-learning.json")
}

/// Sidecar path for persisted request-field rejections (`BUG-019-12`).
pub fn field_facts_sidecar_path(config_file_path: &Path) -> PathBuf {
    config_file_path.with_extension("judge-field-facts.json")
}

pub async fn load_field_facts_from_sidecar(
    facts: &'static mw_core::request_fields::FieldFacts,
    sidecar: Option<&Path>,
    error_sink: Option<&std::sync::Mutex<ErrorStore>>,
) {
    let Some(path) = sidecar else {
        return;
    };
    sweep_orphan_temp_files(path).await;
    let bytes =
        match mw_core::sensitive_file::read_sensitive_file_async(path, MAX_LEARNING_SIDECAR_BYTES)
            .await
        {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!(
                    %error,
                    path = %path.display(),
                    "failed to read judge field-facts sidecar; starting empty"
                );
                return;
            }
        };
    match facts.replace_from_sidecar(bytes.as_slice()) {
        Ok(loaded) => tracing::info!(
            loaded,
            path = %path.display(),
            "judge field-facts sidecar load complete"
        ),
        Err(error) => {
            let message = format!(
                "discarding unreadable judge field-facts sidecar at {}: {error}",
                path.display()
            );
            tracing::warn!("{message}");
            push_config_warning(error_sink, message);
        }
    }
}

pub fn flush_field_facts_sidecar(
    facts: &'static mw_core::request_fields::FieldFacts,
    sidecar: Option<&Path>,
    error_sink: Option<&std::sync::Mutex<ErrorStore>>,
) {
    let Some(path) = sidecar else {
        return;
    };
    let bytes = facts.encode_sidecar();
    match mw_core::sensitive_file::write_sensitive_file_sync(path, &bytes) {
        Ok(()) => tracing::debug!(
            path = %path.display(),
            entries = facts.snapshot().len(),
            "judge field-facts sidecar flushed at shutdown"
        ),
        Err(error) => {
            let message = format!("judge field-facts sidecar flush failed at shutdown: {error}");
            tracing::warn!(%error, path = %path.display(), "{message}");
            if let Some(error_sink) = error_sink {
                push_persistence_error(error_sink, message);
            }
        }
    }
}

/// Compute orphan-keep keys from the EFFECTIVE judge chain.
pub fn effective_chain_keys(config: &mw_core::config::ModelWardenConfig) -> BTreeSet<LearnedKey> {
    let credentials =
        mw_core::provider_credentials::PreparedProviderCredentials::prepare_sync(config)
            .unwrap_or_else(|_| {
                mw_core::provider_credentials::PreparedProviderCredentials::locked()
            });
    effective_chain_keys_with_credentials(config, &credentials)
}

/// Runtime callers supply the generation admitted with their configuration;
/// learning must not disappear merely because its source was rotated afterward.
pub fn effective_chain_keys_with_credentials(
    config: &mw_core::config::ModelWardenConfig,
    credentials: &mw_core::provider_credentials::PreparedProviderCredentials,
) -> BTreeSet<LearnedKey> {
    let effective = crate::free_config::effective_config(config);
    crate::judge_provider::resolve_runtime_judge_chain_with_credentials(
        &effective,
        Some(credentials),
    )
    .into_iter()
    .filter_map(|slot| slot.ok())
    .map(|resolved| (resolved.endpoint, resolved.model))
    .collect()
}

/// Startup load (non-fatal by design): decode → decay+trust filter with
/// pre-prune warnings → replace store contents → orphan prune. Any failure
/// logs a warning and leaves an empty store; the proxy keeps serving.
///
/// `error_sink` receives a ConfigError/Warning report for every
/// operator-visible load problem: the corrupt-sidecar discard and each
/// decayed-below-trust startup-policy warning (`None` keeps tracing-only).
pub async fn load_learning_from_sidecar(
    store: &'static JudgeLearnedStore,
    sidecar: Option<&Path>,
    keep_keys: &BTreeSet<LearnedKey>,
    now: i64,
    error_sink: Option<&std::sync::Mutex<ErrorStore>>,
) {
    let Some(path) = sidecar else {
        return;
    };
    sweep_orphan_temp_files(path).await;
    let bytes =
        match mw_core::sensitive_file::read_sensitive_file_async(path, MAX_LEARNING_SIDECAR_BYTES)
            .await
        {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!(
                    %error,
                    path = %path.display(),
                    "failed to read judge-learning sidecar; starting with empty learning"
                );
                return;
            }
        };

    let decoded = match LearningFileEnvelope::decode(bytes.as_slice()) {
        Ok(entries) => entries,
        Err(error) => {
            let message = format!(
                "discarding unreadable judge-learning sidecar at {}: {error} \
                 (learning restarts from scratch)",
                path.display()
            );
            tracing::warn!("{message}");
            push_config_warning(error_sink, message);
            return;
        }
    };

    let (kept, warnings) = apply_startup_policy(decoded, now);
    for warning in &warnings {
        // Surfaced BEFORE pruning so the warned state is visible to operators.
        tracing::warn!("{warning}");
        push_config_warning(error_sink, warning.clone());
    }
    let replaced = kept.len();
    store.replace_all(kept);
    let pruned = store.prune_orphans(keep_keys);
    tracing::info!(
        loaded = replaced,
        pruned = pruned,
        warned = warnings.len(),
        "judge-learning sidecar load complete"
    );
}

/// Best-effort removal of orphaned temp files left beside the sidecar: a
/// persistence writer or abnormal process drop between temp-write and rename
/// can leak `<sidecar>.<uuid>.tmp` siblings (the sensitive-file writer names
/// them `.<basename>.<uuid>.tmp`). Swept at startup load before the sidecar
/// is read; removal errors are ignored (traced only) — hygiene, not gating.
async fn sweep_orphan_temp_files(sidecar: &Path) {
    let Some(file_name) = sidecar.file_name().and_then(|name| name.to_str()) else {
        return;
    };
    let Some(parent) = sidecar.parent() else {
        return;
    };
    let Ok(mut entries) = tokio::fs::read_dir(parent).await else {
        return;
    };
    let hidden_prefix = format!(".{file_name}.");
    let plain_prefix = format!("{file_name}.");
    while let Ok(Some(entry)) = entries.next_entry().await {
        let entry_name = entry.file_name();
        let Some(name) = entry_name.to_str() else {
            continue;
        };
        if !(name.ends_with(".tmp")
            && (name.starts_with(&hidden_prefix) || name.starts_with(&plain_prefix)))
        {
            continue;
        }
        match mw_core::sensitive_file::remove_protected_file_async(&entry.path()).await {
            Ok(true) => tracing::debug!(
                file = %name,
                "removed orphaned judge-learning sidecar temp file"
            ),
            Ok(false) => tracing::trace!(
                file = %name,
                "judge-learning sidecar temp file disappeared before removal"
            ),
            Err(error) => tracing::trace!(
                %error,
                file = %name,
                "could not remove judge-learning sidecar temp file"
            ),
        }
    }
}

/// Push one ConfigError/Warning report into the sink when present (I2:
/// startup learning problems must surface on the Error monitoring page).
fn push_config_warning(error_sink: Option<&std::sync::Mutex<ErrorStore>>, message: String) {
    if let Some(sink) = error_sink {
        let mut store = sink.lock().unwrap_or_else(|p| p.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                message,
                String::new(),
            ),
        );
    }
}

fn push_persistence_error(error_sink: &std::sync::Mutex<ErrorStore>, message: String) {
    let mut store = error_sink
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::InternalError,
            ErrorSeverity::Error,
            message,
            String::new(),
        )
        .with_fingerprint("judge_learning:persistence_failure")
        .with_metadata(serde_json::json!({
            "component": "judge_learning",
            "operation": "persist",
            "terminal": true,
        })),
    );
}

/// Best-effort SYNCHRONOUS flush of the learning sidecar (plan T10 graceful
/// shutdown): reuses the writer's encode+write block so the final in-memory
/// facts survive process exit. Called after the server future resolves;
/// failures are reported to the structured error sink and remain non-fatal —
/// shutdown must always succeed.
pub fn flush_learning_sidecar(
    store: &'static JudgeLearnedStore,
    sidecar: Option<&Path>,
    _keep_keys: &BTreeSet<LearnedKey>,
    error_sink: Option<&std::sync::Mutex<ErrorStore>>,
) {
    let Some(path) = sidecar else {
        return;
    };
    let bytes = LearningFileEnvelope::encode(&store.snapshot());
    match mw_core::sensitive_file::write_sensitive_file_sync(path, &bytes) {
        Ok(()) => {
            tracing::debug!(
                path = %path.display(),
                entries = store.snapshot().len(),
                "judge-learning sidecar flushed at shutdown"
            );
        }
        Err(error) => {
            let message =
                format!("judge-learning sidecar flush failed at shutdown: {error} (facts lost)");
            tracing::warn!(
                %error,
                path = %path.display(),
                "{message}"
            );
            if let Some(error_sink) = error_sink {
                push_persistence_error(error_sink, message);
            }
        }
    }
}

/// Background writer: persists the learning and field-facts sidecars
/// whenever either store version advances, coalescing on a fixed tick.
/// Failures push an error into the provided error sink without stopping.
pub async fn run_persistence_writer(
    store: &'static JudgeLearnedStore,
    sidecar: Option<PathBuf>,
    error_store: Arc<std::sync::Mutex<ErrorStore>>,
) {
    let Some(path) = sidecar else {
        tracing::debug!("no config file path set; judge-learning stays in-memory");
        return;
    };
    let field_facts_path = path.with_extension("judge-field-facts.json");
    let field_facts = mw_core::request_fields::FieldFacts::global();
    let mut last_persisted = 0u64;
    let mut last_facts_persisted = field_facts.version();
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(PERSISTENCE_TICK_SECS));
    loop {
        tick.tick().await;
        let current = store.version();
        if current != last_persisted {
            let bytes = LearningFileEnvelope::encode(&store.snapshot());
            match mw_core::sensitive_file::write_sensitive_file_async(&path, &bytes).await {
                Ok(()) => {
                    last_persisted = current;
                    tracing::debug!(path = %path.display(), entries = store.snapshot().len(), "judge-learning sidecar written");
                }
                Err(error) => {
                    let message = format!(
                        "judge-learning sidecar write failed: {error} (learning continues in-memory)"
                    );
                    tracing::warn!(%error, path = %path.display(), "{message}");
                    push_persistence_error(error_store.as_ref(), message);
                }
            }
        }
        let facts_version = field_facts.version();
        if facts_version != last_facts_persisted {
            let bytes = field_facts.encode_sidecar();
            match mw_core::sensitive_file::write_sensitive_file_async(&field_facts_path, &bytes)
                .await
            {
                Ok(()) => {
                    last_facts_persisted = facts_version;
                    tracing::debug!(path = %field_facts_path.display(), entries = field_facts.snapshot().len(), "judge field-facts sidecar written");
                }
                Err(error) => {
                    let message = format!(
                        "judge field-facts sidecar write failed: {error} (learning continues in-memory)"
                    );
                    tracing::warn!(%error, path = %field_facts_path.display(), "{message}");
                    push_persistence_error(error_store.as_ref(), message);
                }
            }
        }
    }
}
