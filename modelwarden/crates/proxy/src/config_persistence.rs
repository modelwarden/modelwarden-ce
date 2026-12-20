//! Generic configuration persistence and raw/document revision helpers.
//!
//! This module owns no application state. Callers pass the saved path and the
//! existing running-config lock so fallback bytes describe one snapshot.

use std::path::{Path as FilePath, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mw_core::{
    config::ModelWardenConfig,
    sensitive_file::{MAX_TRACKED_CONFIG_BYTES, SensitiveFileWriteReceipt},
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn config_revision(config: &ModelWardenConfig) -> String {
    let value = serde_json::to_value(config).unwrap_or(Value::Null);
    config_document_revision(&value)
}

pub(crate) fn config_document_revision(document: &Value) -> String {
    let canonical = canonical_json(document.clone());
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical_json(value: Value) -> Value {
    match value {
        Value::Object(object) => {
            let mut fields = object.into_iter().collect::<Vec<_>>();
            fields.sort_by(|left, right| left.0.cmp(&right.0));
            Value::Object(
                fields
                    .into_iter()
                    .map(|(key, value)| (key, canonical_json(value)))
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(values.into_iter().map(canonical_json).collect()),
        other => other,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn persist_config_atomic<T: Serialize + Sync>(
    config_path: &FilePath,
    config: &T,
    previous_revision: &str,
) -> Result<(), String> {
    persist_config_atomic_with_rollback(config_path, config, previous_revision, None, false)
        .await
        .map_err(|error| match error {
            ConfigPersistError::Conflict => "saved configuration changed".to_owned(),
            ConfigPersistError::Write(message) => message,
        })
}

pub(crate) enum ConfigPersistError {
    Conflict,
    Write(#[cfg_attr(not(test), allow(dead_code))] String),
}

impl From<String> for ConfigPersistError {
    fn from(message: String) -> Self {
        Self::Write(message)
    }
}

/// Credential migration supplies an equivalent protected rollback document so
/// the transaction cannot create another plaintext-password backup. Other
/// writers retain the exact prior-byte backup contract.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn persist_config_atomic_with_rollback<T: Serialize + Sync>(
    config_path: &FilePath,
    config: &T,
    previous_revision: &str,
    rollback_document: Option<&Value>,
    check_saved_revision: bool,
) -> Result<(), ConfigPersistError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    // ── Backup: read exact prior bytes, write through sensitive writer ──
    // If the config file doesn't exist (first write), skip backup. Otherwise,
    // read the exact prior bytes and atomically write them to the backup path
    // at 0600 — never tokio::fs::copy, which preserves the source mode.
    let backup_path = backup_path(config_path, timestamp, previous_revision);
    let mut kept_backup: Option<PathBuf> = None;
    match tokio::fs::read(config_path).await {
        Ok(prior_bytes) => {
            // The credential path uses the original raw-document revision, so
            // detect edits made outside the config writer during Argon2/source
            // preparation before creating a stale rollback or replacing them.
            if check_saved_revision
                && serde_json::from_slice::<Value>(&prior_bytes)
                    .map(|document| config_document_revision(&document) != previous_revision)
                    .unwrap_or(true)
            {
                return Err(ConfigPersistError::Conflict);
            }
            let backup_bytes = if let Some(rollback) = rollback_document {
                let mut bytes = serde_json::to_vec_pretty(rollback).map_err(|_| {
                    "failed to serialize protected rollback configuration".to_owned()
                })?;
                bytes.push(b'\n');
                bytes
            } else {
                prior_bytes
            };
            // Check the backup content BEFORE writing it: a snapshot that
            // does not even parse as a config is useless as a restore point
            // and must never occupy a retention slot.
            serde_json::from_slice::<ModelWardenConfig>(&backup_bytes).map_err(|error| {
                ConfigPersistError::Write(format!(
                    "refusing to save: prior configuration snapshot for {} does not parse \
                     ({error}); the live file was NOT replaced",
                    config_path.display()
                ))
            })?;
            mw_core::sensitive_file::write_sensitive_file_async(&backup_path, &backup_bytes)
                .await
                .map_err(|error| format!("failed to back up {}: {error}", config_path.display()))?;
            // Test seam: simulate a torn/corrupt disk write by garbage-ing
            // the file between the write and the re-read verification below.
            #[cfg(test)]
            if testing::backup_corrupt_is_armed() {
                tokio::fs::write(&backup_path, b"{ torn write garbage")
                    .await
                    .unwrap();
            }
            // Re-read what the disk actually holds: a torn or corrupt write
            // must be caught now, not at restore time. A backup that cannot be
            // restored is worse than none, so delete it (freeing its retention
            // slot) and refuse the save — the live config is never replaced on
            // top of an unverified safety net.
            let verified = match tokio::fs::read(&backup_path).await {
                Ok(written) => serde_json::from_slice::<ModelWardenConfig>(&written)
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            if let Err(error) = verified {
                match tokio::fs::remove_file(&backup_path).await {
                    Ok(()) => tracing::error!(
                        "deleted unreadable backup {} (re-read verification failed: {error})",
                        backup_path.display()
                    ),
                    Err(remove_error) => tracing::error!(
                        "FAILED to delete unusable backup {} (re-read verification failed: \
                         {error}; deletion error: {remove_error}) — it may occupy a retention slot",
                        backup_path.display()
                    ),
                }
                return Err(ConfigPersistError::Write(format!(
                    "refusing to save: backup {} did not survive on disk in a usable state",
                    backup_path.display()
                )));
            }
            kept_backup = Some(backup_path);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if check_saved_revision {
                return Err(ConfigPersistError::Conflict);
            }
        }
        Err(error) => {
            return Err(format!("failed to back up {}: {error}", config_path.display()).into());
        }
    }

    // ── Destination: serialize, write through sensitive writer ──
    // The sensitive writer creates a unique temp at 0600, writes content,
    // fsyncs, enforces 0600, then atomically renames over the destination.
    // No manual permission copying or direct temp management needed.
    #[cfg(test)]
    if testing::destination_failpoint_is_armed() {
        return Err(format!(
            "failed to replace {}: injected test failure",
            config_path.display()
        )
        .into());
    }
    let mut content = serde_json::to_vec_pretty(config)
        .map_err(|error| format!("failed to serialize provider configuration: {error}"))?;
    content.push(b'\n');
    mw_core::sensitive_file::write_sensitive_file_async(config_path, &content)
        .await
        .map_err(|error| format!("failed to replace {}: {error}", config_path.display()))?;
    // Persist-level success only: transaction Apply/publish failures happen
    // after this point and leave the prune in effect (the on-disk config has
    // already changed, and the just-written backup survives via `kept_backup`).
    prune_provider_backups(config_path, kept_backup.as_deref()).await;
    Ok(())
}

/// Save a revision-checked configuration document as a pending sensitive write,
/// creating and verifying a backup of the exact prior file first.
#[allow(dead_code)]
pub(crate) async fn persist_config_pending(
    config_path: &FilePath,
    content: &[u8],
    previous_revision: &str,
) -> Result<SensitiveFileWriteReceipt, ConfigPersistError> {
    if content.len() > MAX_TRACKED_CONFIG_BYTES {
        return Err("configuration exceeds the tracked write size limit"
            .to_owned()
            .into());
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let backup = backup_path(config_path, timestamp, previous_revision);
    let kept_backup = match mw_core::sensitive_file::read_sensitive_file_async(
        config_path,
        MAX_TRACKED_CONFIG_BYTES,
    )
    .await
    {
        Ok(prior_bytes) => {
            if serde_json::from_slice::<Value>(prior_bytes.as_slice())
                .map(|document| config_document_revision(&document) != previous_revision)
                .unwrap_or(true)
            {
                return Err(ConfigPersistError::Conflict);
            }
            serde_json::from_slice::<ModelWardenConfig>(prior_bytes.as_slice()).map_err(
                |error| {
                    ConfigPersistError::Write(format!(
                        "refusing to save: prior configuration snapshot for {} does not parse \
                         ({error}); the live file was NOT replaced",
                        config_path.display()
                    ))
                },
            )?;
            mw_core::sensitive_file::write_sensitive_file_async(&backup, prior_bytes.as_slice())
                .await
                .map_err(|error| format!("failed to back up {}: {error}", config_path.display()))?;
            let verified = match mw_core::sensitive_file::read_sensitive_file_async(
                &backup,
                MAX_TRACKED_CONFIG_BYTES,
            )
            .await
            {
                Ok(written) => serde_json::from_slice::<ModelWardenConfig>(written.as_slice())
                    .map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            if let Err(error) = verified {
                let _ = tokio::fs::remove_file(&backup).await;
                return Err(ConfigPersistError::Write(format!(
                    "refusing to save: backup {} did not survive on disk in a usable state ({error})",
                    backup.display()
                )));
            }
            Some(backup)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigPersistError::Conflict);
        }
        Err(error) => {
            return Err(format!("failed to back up {}: {error}", config_path.display()).into());
        }
    };

    #[cfg(test)]
    if testing::destination_failpoint_is_armed() {
        return Err(format!(
            "failed to replace {}: injected test failure",
            config_path.display()
        )
        .into());
    }
    let receipt = mw_core::sensitive_file::write_sensitive_file_async_pending(config_path, content)
        .await
        .map_err(|error| format!("failed to replace {}: {error}", config_path.display()))?;
    prune_provider_backups(config_path, kept_backup.as_deref()).await;
    Ok(receipt)
}

/// Private test-only failpoint infrastructure for `persist_config_atomic`.
///
/// Uses a task-local boolean so only the test that arms it is affected — no
/// cross-test races, no global state, no release/public API. The failpoint
/// is checked after the backup stage and before the destination write, so
/// tests can deterministically exercise the "backup succeeded, destination
/// failed" sequencing.
#[cfg(test)]
pub(crate) mod testing {
    use tokio::task_local;

    task_local! {
        static DESTINATION_FAIL: bool;
        static BACKUP_CORRUPT: bool;
    }

    /// Run an async future inside a scope where the destination-stage failpoint
    /// is armed. Only the calling task is affected.
    pub async fn arm_destination_fail<F, R>(f: F) -> R
    where
        F: std::future::Future<Output = R>,
    {
        DESTINATION_FAIL.scope(true, f).await
    }

    /// Returns `true` only inside an `arm_destination_fail` scope on the same task.
    pub fn destination_failpoint_is_armed() -> bool {
        DESTINATION_FAIL.try_get().is_ok()
    }

    /// Run an async future inside a scope where, between the backup write and
    /// its re-read check, the backup file's content is replaced with garbage.
    /// Simulates a torn or corrupt disk write deterministically.
    pub async fn arm_backup_corrupt<F, R>(f: F) -> R
    where
        F: std::future::Future<Output = R>,
    {
        BACKUP_CORRUPT.scope(true, f).await
    }

    /// Whether the current task should corrupt the just-written backup file
    /// (path supplied by the persist function) before the re-read check.
    pub fn backup_corrupt_is_armed() -> bool {
        BACKUP_CORRUPT.try_get().is_ok()
    }
}

fn backup_path(path: &FilePath, timestamp: u128, revision: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(format!(
        ".provider-backup-{timestamp}-{}",
        &revision[..revision.len().min(12)]
    ));
    PathBuf::from(value)
}

/// Snapshots retained per config file after a successful save. The
/// just-written backup is always kept on top of this limit, so a backward
/// wall-clock step can leave one extra file (newest 10 plus the kept one).
const PROVIDER_BACKUP_RETENTION_LIMIT: usize = 10;

/// Prunes `{config-name}.provider-backup-<nanos>-<revision>` snapshots beyond
/// [`PROVIDER_BACKUP_RETENTION_LIMIT`], oldest first, keeping the just-written
/// backup (`kept`) even when a backward clock step sorts it below the limit.
/// Every retained snapshot must parse back as a usable config — a backup that
/// a hand-edit or a flipped bit made unrestorable is removed and replaced by
/// the next-oldest USABLE one, so the retention slots always hold real restore
/// points. Best-effort: failures are logged and never fail the save. Only
/// regular files whose name parses as a generated backup of THIS config are
/// eligible — `.pre-` snapshots, unrelated backup formats, unparseable names and
/// directories are never touched.
async fn prune_provider_backups(config_path: &FilePath, kept: Option<&FilePath>) {
    let Some(name) = config_path.file_name() else {
        return;
    };
    let parent = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| FilePath::new("."));
    // Match on raw filename bytes: to_string_lossy() would collapse distinct
    // non-UTF-8 names onto the same replacement string and could make a
    // non-matching neighbor look eligible.
    let mut prefix = name.to_os_string();
    prefix.push(".provider-backup-");
    // Compare by file name, not whole paths: a bare relative config path
    // scans the "." parent (entries gain a ./ prefix) while `kept` is built
    // from the bare name, so whole-path equality would miss the kept file.
    let kept_name = kept.and_then(|path| path.file_name());
    let Ok(mut entries) = tokio::fs::read_dir(parent).await else {
        tracing::warn!("failed to list {} for backup pruning", parent.display());
        return;
    };
    let mut candidates: Vec<(u128, String, PathBuf)> = Vec::new();
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            // A mid-iteration failure means the listing is incomplete: stop
            // with a warning rather than pruning on a partial picture.
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(
                    "failed to finish listing {} for backup pruning: {error}",
                    parent.display()
                );
                return;
            }
        };
        let file_name = entry.file_name();
        // Byte-exact prefix match on the raw filename: to_string_lossy()
        // would collapse distinct non-UTF-8 names onto the same replacement
        // string and could make a non-matching neighbor look eligible.
        let raw_name = file_name.as_encoded_bytes();
        let Some(tail_bytes) = raw_name.strip_prefix(prefix.as_encoded_bytes()) else {
            continue;
        };
        // The timestamp segment is generated ASCII, so a non-UTF-8 tail is
        // not a backup we wrote.
        let Some(tail) = std::str::from_utf8(tail_bytes).ok() else {
            continue;
        };
        // Generated names are `<nanos>-<revision-slice>`; the revision slice
        // may be empty, but a non-numeric timestamp segment is not ours.
        // Plain digits only: `u128::from_str` also accepts a leading `+`,
        // which generated names never contain.
        let Some((timestamp, _)) = tail.split_once('-') else {
            continue;
        };
        if timestamp.is_empty() || !timestamp.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(timestamp) = timestamp.parse::<u128>() else {
            continue;
        };
        // DirEntry::metadata does not traverse symlinks, so symlink entries
        // are skipped along with directories.
        match entry.metadata().await {
            Ok(metadata) if metadata.is_file() => {}
            _ => continue,
        }
        candidates.push((
            timestamp,
            file_name.to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    // Walk newest-first, verifying each candidate until the retention limit is
    // filled with USABLE snapshots. An unrestorable snapshot (hand-edited,
    // bit-flipped, unreadable) loses its slot to the next-oldest usable one
    // instead of masquerading as a restore point; anything past the filled
    // limit is surplus and goes without parsing. The just-written backup is
    // byte-exact on its file name (immune to lossy-UTF-8 conflation and to the
    // bare-relative-path `./` prefix), already verified at write time, counts
    // toward the limit, and is never deleted — a backward clock step can
    // therefore leave one file beyond the limit.
    let mut usable_count = 0usize;
    let mut to_delete: Vec<&(u128, String, PathBuf)> = Vec::new();
    for candidate in &candidates {
        let is_kept = kept_name.is_some_and(|kept| candidate.2.file_name() == Some(kept));
        if is_kept {
            usable_count += 1;
            continue;
        }
        if usable_count >= PROVIDER_BACKUP_RETENTION_LIMIT {
            to_delete.push(candidate);
            continue;
        }
        let usable = match tokio::fs::read(&candidate.2).await {
            Ok(bytes) => serde_json::from_slice::<ModelWardenConfig>(&bytes).is_ok(),
            Err(_) => false,
        };
        if usable {
            usable_count += 1;
        } else {
            tracing::warn!(
                "removing unrestorable backup {} (content does not parse as a config)",
                candidate.2.display()
            );
            to_delete.push(candidate);
        }
    }
    for candidate in &to_delete {
        if let Err(error) = tokio::fs::remove_file(&candidate.2).await {
            tracing::warn!(
                "failed to prune stale backup {}: {error}",
                candidate.2.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::{
        PROVIDER_CONFIG_VERSION, ProviderAccountConfig, ProviderConfig, ProviderModelConfig,
        ProviderTransportConfig,
    };
    use mw_core::types::ProviderFormat;
    use std::collections::{BTreeMap, BTreeSet};

    fn normalized_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.provider_config_version = PROVIDER_CONFIG_VERSION;
        config.provider_accounts.insert(
            "shared".into(),
            ProviderAccountConfig {
                api_keys: Vec::new(),
                api_key_ref: None,
                api_key_refs: Vec::new(),
                display_name: "Shared".into(),
                api_key: "secret".into(),
                auth: None,
                transports: BTreeMap::from([
                    (
                        "chat".into(),
                        ProviderTransportConfig {
                            endpoint: "https://example.test/v1".into(),
                            format: ProviderFormat::OpenAI,
                            auth_style: Default::default(),
                            post_quantum_key_exchange: None,
                            session_header: None,
                        },
                    ),
                    (
                        "messages".into(),
                        ProviderTransportConfig {
                            endpoint: "https://example.test/v1".into(),
                            format: ProviderFormat::Anthropic,
                            auth_style: Default::default(),
                            post_quantum_key_exchange: None,
                            session_header: None,
                        },
                    ),
                ]),
            },
        );
        for (provider_id, transport_ref) in [("first", "chat"), ("second", "messages")] {
            config.provider_models.insert(
                provider_id.into(),
                ProviderModelConfig {
                    transport_inferred: false,
                    account_ref: "shared".into(),
                    transport_ref: transport_ref.into(),
                    model: provider_id.into(),
                    capabilities: None,
                    context_window: None,
                    catalog_filled: false,
                    default_parameters: None,
                },
            );
        }
        config.route.insert(
            "shared-route".into(),
            vec![
                ProviderConfig::reference("first", 1),
                ProviderConfig::reference("second", 2),
            ],
        );
        config
    }

    #[test]
    fn revision_is_stable_across_map_insertion_order() {
        let mut first = normalized_config();
        first.route.insert(
            "other-route".into(),
            vec![ProviderConfig::reference("first", 1)],
        );
        let mut second = first.clone();
        let mut entries = first.route.clone().into_iter().collect::<Vec<_>>();
        entries.reverse();
        second.route = entries.into_iter().collect();
        assert_eq!(config_revision(&second), config_revision(&first));
    }

    async fn write_baseline_config(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        tokio::fs::write(path, bytes).await
    }

    #[tokio::test]
    async fn atomic_write_creates_a_backup_and_secures_permissions() {
        let directory = secure_test_dir();
        let path = directory.join("config.json");
        let config = normalized_config();
        let initial_bytes = serde_json::to_vec_pretty(&config).unwrap();
        write_baseline_config(&path, &initial_bytes).await.unwrap();
        let revision = config_revision(&config);
        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();
        let backups = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains("provider-backup")
            })
            .count();
        assert_eq!(backups, 1);
        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn atomic_write_preserves_prior_bytes_then_stabilizes_live_layout() {
        let directory = secure_test_dir();
        let path = directory.join("stable-layout.json");
        let config = normalized_config();
        let revision = config_revision(&config);

        let mut prior_bytes = b"\n  ".to_vec();
        prior_bytes.extend(serde_json::to_vec_pretty(&config).unwrap());
        prior_bytes.extend_from_slice(b"  \n");
        write_baseline_config(&path, &prior_bytes).await.unwrap();

        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();

        let backup = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|candidate| {
                candidate
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().contains("provider-backup"))
            })
            .expect("first persist must create a backup");
        assert_eq!(std::fs::read(backup).unwrap(), prior_bytes);

        let first_live_bytes = std::fs::read(&path).unwrap();
        let mut expected = serde_json::to_vec_pretty(&config).unwrap();
        expected.push(b'\n');
        assert_eq!(first_live_bytes, expected);

        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            first_live_bytes,
            "equivalent repeated saves must be byte-identical"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    // ── Backup retention tests ───────────────────────────────────────────

    /// Plant a fake `provider-backup` snapshot with a controlled timestamp so
    /// retention arithmetic is deterministic. Planted files must parse as
    /// real configs: the retention check verifies every retained snapshot and
    /// would evict arbitrary bytes as unrestorable.
    fn plant_backup(dir: &std::path::Path, timestamp: u128, revision: &str) -> PathBuf {
        let path = dir.join(format!(
            "config.json.provider-backup-{timestamp}-{revision}"
        ));
        let mut bytes = serde_json::to_vec_pretty(&normalized_config()).unwrap();
        bytes.push(b'\n');
        std::fs::write(&path, &bytes).unwrap();
        path
    }

    /// Provider-backup file names currently in `dir` (files only — a
    /// directory sharing the prefix is not a backup).
    fn backup_names(dir: &std::path::Path) -> BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().map(|t| t.is_file()).unwrap_or(false))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config.json.provider-backup-"))
            .collect()
    }

    /// One real save; returns the backup name it created. Identified by a
    /// before/after diff — the embedded nanos cannot be predicted.
    async fn save_once_and_find_backup(path: &std::path::Path, revision: &str) -> String {
        let before = backup_names(path.parent().unwrap());
        let config = normalized_config();
        persist_config_atomic(path, &config, revision)
            .await
            .unwrap();
        let after = backup_names(path.parent().unwrap());
        let created: Vec<_> = after.difference(&before).collect();
        assert_eq!(created.len(), 1, "one save must create exactly one backup");
        created[0].clone()
    }

    fn planted_path(dir: &std::path::Path, timestamp: u128, revision: &str) -> PathBuf {
        dir.join(format!(
            "config.json.provider-backup-{timestamp}-{revision}"
        ))
    }

    #[tokio::test]
    async fn retention_prunes_oldest_provider_backups_beyond_cap() {
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        for timestamp in 1..=12u128 {
            plant_backup(&directory, timestamp, "aabbccddeeff");
        }
        let real = save_once_and_find_backup(&path, &revision).await;

        for timestamp in 1..=3u128 {
            assert!(
                !planted_path(&directory, timestamp, "aabbccddeeff").exists(),
                "planted ts {timestamp} must be pruned"
            );
        }
        for timestamp in 4..=12u128 {
            assert!(
                planted_path(&directory, timestamp, "aabbccddeeff").exists(),
                "planted ts {timestamp} must survive"
            );
        }
        assert!(backup_names(&directory).contains(&real));
        assert_eq!(backup_names(&directory).len(), 10);

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_keeps_just_written_backup_under_clock_regression() {
        // Future-dated plants deterministically simulate a backward wall-clock
        // step (SystemTime has no test seam): the just-written backup sorts
        // below every plant yet must survive via the explicit keep.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        let far_future: u128 = 4_102_444_800_000_000_000;
        for index in 0..12u128 {
            plant_backup(&directory, far_future + index, "futureeeee");
        }
        let real = save_once_and_find_backup(&path, &revision).await;

        assert!(
            backup_names(&directory).contains(&real),
            "just-written backup must survive the simulated clock regression"
        );
        // 12 usable future-dated plants + the kept real backup = 13 retained
        // candidates; the 10 newest plants plus the real backup survive, the
        // 2 oldest plants are evicted.
        assert!(
            !planted_path(&directory, far_future, "futureeeee").exists()
                && !planted_path(&directory, far_future + 1, "futureeeee").exists(),
            "the two oldest future-dated plants are pruned instead"
        );
        for index in 2..12u128 {
            assert!(planted_path(&directory, far_future + index, "futureeeee").exists());
        }
        assert_eq!(backup_names(&directory).len(), 11);

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_preserves_unrelated_and_unparseable_neighbors() {
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        for timestamp in 1..=12u128 {
            plant_backup(&directory, timestamp, "aabbccddeeff");
        }
        let agent_backup = directory.join("config.pre-historical.bak");
        std::fs::write(&agent_backup, b"agent backup\n").unwrap();
        let unrelated_backup = directory.join("config.json.other-backup-1789460058-face.json");
        std::fs::write(&unrelated_backup, b"other backup\n").unwrap();
        let garbage = directory.join("config.json.provider-backup-garbage");
        std::fs::write(&garbage, b"unparseable\n").unwrap();
        let backup_dir = directory.join("config.json.provider-backup-5-notadir");
        std::fs::create_dir(&backup_dir).unwrap();

        let real = save_once_and_find_backup(&path, &revision).await;

        for foreign in [&agent_backup, &unrelated_backup, &garbage, &backup_dir] {
            assert!(
                foreign.exists(),
                "non-provider-backup state must never be pruned"
            );
        }
        for timestamp in 1..=3u128 {
            assert!(!planted_path(&directory, timestamp, "aabbccddeeff").exists());
        }
        for timestamp in 4..=12u128 {
            assert!(planted_path(&directory, timestamp, "aabbccddeeff").exists());
        }
        assert!(backup_names(&directory).contains(&real));
        // backup_names counts prefix-matching FILES, so it includes the
        // unparseable garbage file: 9 surviving plants + garbage + the real
        // backup = 11. The garbage name never enters the prune candidate list
        // (timestamp segment does not parse) and the directory is not a file.
        assert_eq!(backup_names(&directory).len(), 11);

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_does_not_prune_on_failed_write() {
        let directory = secure_test_dir();
        let (path, prior_bytes, revision) = prep_config(&directory, "config.json").await;

        for timestamp in 1..=11u128 {
            plant_backup(&directory, timestamp, "aabbccddeeff");
        }
        let before = backup_names(&directory);

        let config = normalized_config();
        let failed =
            testing::arm_destination_fail(persist_config_atomic(&path, &config, &revision)).await;
        assert!(
            failed.is_err(),
            "armed destination failpoint must fail the save"
        );

        let after = backup_names(&directory);
        assert!(
            before.iter().all(|name| after.contains(name)),
            "a failed save must not prune anything"
        );
        assert_eq!(
            after.len(),
            12,
            "the failed attempt still writes its own backup before the failpoint"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            prior_bytes,
            "failed save must leave the live config untouched"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_keeps_all_when_under_cap() {
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        for timestamp in 1..=3u128 {
            plant_backup(&directory, timestamp, "aabbccddeeff");
        }
        let real = save_once_and_find_backup(&path, &revision).await;

        for timestamp in 1..=3u128 {
            assert!(planted_path(&directory, timestamp, "aabbccddeeff").exists());
        }
        assert!(backup_names(&directory).contains(&real));
        assert_eq!(backup_names(&directory).len(), 4);

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_tie_break_is_deterministic() {
        // 8 future-dated fillers + a past-dated same-timestamp pair + one real
        // save = 11 eligible; the pair straddles the 10-file cut, so exactly
        // one member is evicted — the lexicographically smaller name.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        let far_future: u128 = 4_102_444_800_000_000_000;
        for index in 0..8u128 {
            plant_backup(&directory, far_future + index, "filler000");
        }
        plant_backup(&directory, 1_000, "zzzzzzzz");
        plant_backup(&directory, 1_000, "aaaaaaaa");

        let real = save_once_and_find_backup(&path, &revision).await;

        assert!(
            planted_path(&directory, 1_000, "zzzzzzzz").exists(),
            "name-descending tie member survives"
        );
        assert!(
            !planted_path(&directory, 1_000, "aaaaaaaa").exists(),
            "lexicographically smaller tie member is evicted"
        );
        assert!(backup_names(&directory).contains(&real));
        assert_eq!(backup_names(&directory).len(), 10);

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_works_for_custom_config_name_and_empty_revision_tail() {
        // The prune prefix must derive from the live config's own file name,
        // not a hardcoded "config.json", and a backup with an empty revision
        // slice (backup_path of an empty previous_revision) stays eligible.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "custom.json").await;

        // Planted files must parse as real configs (the retention check
        // verifies retained snapshots); the decoy is a DIFFERENT config's
        // backup so its bytes never matter to this config's pruning.
        let mut planted_bytes = serde_json::to_vec_pretty(&normalized_config()).unwrap();
        planted_bytes.push(b'\n');
        for timestamp in 1..=11u128 {
            let planted = directory.join(format!("custom.json.provider-backup-{timestamp}-"));
            std::fs::write(planted, &planted_bytes).unwrap();
        }
        let decoy = directory.join("config.json.provider-backup-1-decoy0000");
        std::fs::write(&decoy, b"other config's backup\n").unwrap();

        let config = normalized_config();
        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();

        let remaining_custom: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("custom.json.provider-backup-"))
            .collect();
        assert_eq!(
            remaining_custom.len(),
            10,
            "11 planted empty-tail backups + the real save prune to 10 for this config"
        );
        let real = remaining_custom
            .iter()
            .find(|name| !name.ends_with('-'))
            .expect("the real save's backup (non-empty revision tail) survives");
        assert!(remaining_custom.contains(&"custom.json.provider-backup-11-".to_string()));
        assert!(
            !remaining_custom.contains(&"custom.json.provider-backup-1-".to_string()),
            "the oldest empty-tail plant is pruned"
        );
        assert!(
            decoy.exists(),
            "a DIFFERENT config's backups in the same directory are never pruned"
        );
        let _ = real; // presence asserted above via find + contains

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    // ── Backup integrity tests ───────────────────────────────────────────

    #[tokio::test]
    async fn persist_refuses_to_save_when_prior_config_does_not_parse() {
        // A live config that does not "compile" cannot produce a usable
        // restore point: the save must refuse BEFORE writing any backup or
        // replacing the live file.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;
        std::fs::write(&path, b"{ definitely not json").unwrap();

        let config = normalized_config();
        let failed = persist_config_atomic(&path, &config, &revision).await;

        assert!(
            failed.is_err(),
            "a save over an unparseable prior config must be refused"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{ definitely not json",
            "the live file must be untouched when the backup check fails"
        );
        let backups: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config.json.provider-backup-"))
            .collect();
        assert!(
            backups.is_empty(),
            "no backup may be written when the content check fails"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn persist_deletes_backup_that_fails_the_post_write_recheck() {
        // If the backup file on disk does not parse when read back (torn or
        // corrupt write), the bad snapshot is deleted so it never occupies a
        // retention slot, and the save is refused.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        // Corrupt the backup AFTER it is written but BEFORE the re-read:
        // the backup-write failpoint fires between the two stages.
        let config = normalized_config();
        let config_path = path.clone();
        let result = testing::arm_backup_corrupt(async move {
            persist_config_atomic(&config_path, &config, &revision).await
        })
        .await;

        assert!(
            result.is_err(),
            "save must refuse when the backup re-read fails"
        );
        let message = match result {
            Err(message) => message,
            other => panic!("expected error, got {other:?}"),
        };
        assert!(
            message.contains("did not survive on disk"),
            "the failure must come from the post-write verification, got: {message}"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            _prior_bytes,
            "live config must be untouched when the backup re-read fails"
        );
        let backups: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config.json.provider-backup-"))
            .collect();
        assert!(
            backups.is_empty(),
            "the bad backup must be deleted, not kept as a retention slot"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn persist_refuses_to_save_when_rollback_document_is_unusable() {
        // Credential migration's synthesized rollback document is the backup
        // content: a rollback that does not parse as a config must be refused
        // before anything is written.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        let rollback = serde_json::json!({"not": ["a", "valid", "config"]});
        let config = normalized_config();
        let result =
            persist_config_atomic_with_rollback(&path, &config, &revision, Some(&rollback), true)
                .await;

        assert!(
            result.is_err(),
            "a save whose rollback document does not parse must be refused"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            _prior_bytes,
            "live config must be untouched when the rollback check fails"
        );
        let backups: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config.json.provider-backup-"))
            .collect();
        assert!(
            backups.is_empty(),
            "no backup may be written when the rollback content check fails"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    #[tokio::test]
    async fn retention_evicts_unparseable_retained_backups_and_backfills() {
        // A snapshot that a hand-edit or flipped bit made unparseable is not a
        // restore point: it is removed and the next-oldest USABLE backup is
        // backfilled into the retained set.
        let directory = secure_test_dir();
        let (path, _prior_bytes, revision) = prep_config(&directory, "config.json").await;

        // 14 usable-looking past-dated plants, two of them (5 and 9) turned
        // unparseable, plus the real save = 12 usable candidates; the 10
        // newest usable are retained (real + plants 8,10-14 + backfill 6,7),
        // and the corrupt pair plus the surplus (plants 1-5) are evicted.
        for timestamp in 1..=14u128 {
            let planted = plant_backup(&directory, timestamp, "aabbccddeeff");
            if timestamp == 5 || timestamp == 9 {
                std::fs::write(planted, b"{ bit-flipped garbage").unwrap();
            }
        }
        let real = save_once_and_find_backup(&path, &revision).await;

        let remaining = backup_names(&directory);
        assert!(remaining.contains(&real), "the fresh backup is kept");
        let corrupt = [
            "config.json.provider-backup-5-aabbccddeeff",
            "config.json.provider-backup-9-aabbccddeeff",
        ];
        assert!(
            corrupt.iter().all(|name| !remaining.contains(*name)),
            "unparseable snapshots are evicted even though they sort within the newest 10"
        );
        let backfilled = [
            "config.json.provider-backup-6-aabbccddeeff",
            "config.json.provider-backup-7-aabbccddeeff",
        ];
        assert!(
            backfilled.iter().all(|name| remaining.contains(*name)),
            "older usable snapshots are backfilled into the freed slots"
        );
        assert!(
            !remaining.contains("config.json.provider-backup-3-aabbccddeeff"),
            "surplus usable plants beyond the cap are still pruned"
        );
        assert_eq!(
            remaining.len(),
            10,
            "10 usable restore points after eviction and backfill"
        );

        let _ = tokio::fs::remove_dir_all(directory).await;
    }

    // ── Secure persistence tests (Task 2.5) ─────────────────────────────

    /// A secure-persistence test directory under the system temp dir that is
    /// removed when it is dropped, also when the test panics, so test runs
    /// leave nothing behind in /tmp.
    struct SecureTestDir(PathBuf);

    impl std::ops::Deref for SecureTestDir {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for SecureTestDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for SecureTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Unique temp directory for secure-persistence tests.
    fn secure_test_dir() -> SecureTestDir {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mw-provider-secure-{}-{}-{sequence}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        mw_core::sensitive_file::create_private_directory(&dir).unwrap();
        SecureTestDir(dir)
    }

    #[cfg(unix)]
    fn file_mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("metadata for mode check")
            .permissions()
            .mode()
            & 0o777
    }

    /// Helper: write a config file and return (path, prior_bytes, revision).
    async fn prep_config(dir: &std::path::Path, filename: &str) -> (PathBuf, Vec<u8>, String) {
        let path = dir.join(filename);
        let config = normalized_config();
        let prior_bytes = serde_json::to_vec_pretty(&config).unwrap();
        write_baseline_config(&path, &prior_bytes).await.unwrap();
        let revision = config_revision(&config);
        (path, prior_bytes, revision)
    }

    /// Helper: write a config file at 0664, return (path, prior_bytes, revision).
    #[cfg(unix)]
    async fn prep_0664_config(dir: &std::path::Path, filename: &str) -> (PathBuf, Vec<u8>, String) {
        use std::os::unix::fs::PermissionsExt;
        let (path, prior_bytes, revision) = prep_config(dir, filename).await;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            file_mode(&path),
            0o664,
            "precondition: config starts at 0664"
        );
        (path, prior_bytes, revision)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_backup_is_0600_and_contains_exact_prior_bytes() {
        let dir = secure_test_dir();
        let (path, prior_bytes, revision) = prep_0664_config(&dir, "backup-mode.json").await;
        let new_config = normalized_config();
        persist_config_atomic(&path, &new_config, &revision)
            .await
            .unwrap();

        // Find the backup file
        let backup = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().contains("provider-backup"))
                    .unwrap_or(false)
            })
            .expect("backup file must exist");

        assert_eq!(
            file_mode(&backup),
            0o600,
            "backup must be 0600 regardless of source mode"
        );
        let backup_bytes = std::fs::read(&backup).unwrap();
        assert_eq!(
            backup_bytes, prior_bytes,
            "backup must contain exact prior content"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_destination_is_0600_from_0664() {
        let dir = secure_test_dir();
        let (path, _prior, revision) = prep_0664_config(&dir, "dest-mode.json").await;
        let new_config = normalized_config();
        persist_config_atomic(&path, &new_config, &revision)
            .await
            .unwrap();

        assert_eq!(
            file_mode(&path),
            0o600,
            "destination must be 0600, not preserved 0664"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_destination_is_0600_from_absent() {
        let dir = secure_test_dir();
        let path = dir.join("absent-mode.json");
        let config = normalized_config();
        let revision = config_revision(&config);
        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();

        assert_eq!(
            file_mode(&path),
            0o600,
            "new config must be 0600 even under permissive umask"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn secure_persist_serialized_bytes_match_new_config() {
        let dir = secure_test_dir();
        let (path, _prior, revision) = prep_config(&dir, "bytes-match.json").await;
        let mut new_config = normalized_config();
        new_config.provider_models.insert(
            "extra".into(),
            ProviderModelConfig {
                transport_inferred: false,
                account_ref: "shared".into(),
                transport_ref: "chat".into(),
                model: "extra-model".into(),
                capabilities: None,
                context_window: None,
                catalog_filled: false,
                default_parameters: None,
            },
        );
        persist_config_atomic(&path, &new_config, &revision)
            .await
            .unwrap();

        let mut expected = serde_json::to_vec_pretty(&new_config).unwrap();
        expected.push(b'\n');
        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(
            on_disk, expected,
            "destination must contain exact serialized new config with trailing newline"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_backup_failure_preserves_prior_config() {
        let dir = secure_test_dir();
        let (path, prior_bytes, _revision) = prep_0664_config(&dir, "backup-fail.json").await;

        // Make config_path a directory — tokio::fs::read will fail with EISDIR,
        // so the backup read will fail.
        let dir_path = path.clone();
        let _ = std::fs::remove_file(&dir_path);
        std::fs::create_dir(&dir_path).unwrap();
        // Put the original bytes inside the directory so we can verify preservation
        std::fs::write(dir_path.join("original.json"), &prior_bytes).unwrap();

        let new_config = normalized_config();
        let revision = config_revision(&new_config);
        let result = persist_config_atomic(&dir_path, &new_config, &revision).await;
        assert!(result.is_err(), "backup read failure must return error");

        // Prior content preserved inside the dir
        let preserved = std::fs::read(dir_path.join("original.json")).unwrap();
        assert_eq!(
            preserved, prior_bytes,
            "prior content must survive backup failure"
        );

        // No backup file was created
        let backups = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.contains("provider-backup") && !name.ends_with(".tmp")
            })
            .count();
        assert_eq!(backups, 0, "no backup should exist after backup failure");

        // No temp files survive
        let temps = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".backup-fail.") && name.ends_with(".tmp")
            })
            .count();
        assert_eq!(temps, 0, "no temp files should survive backup failure");

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_destination_failure_preserves_prior_config_and_no_temp() {
        let dir = secure_test_dir();
        let (path, prior_bytes, revision) = prep_0664_config(&dir, "dest-fail.json").await;

        // Arm a task-local failpoint that triggers after backup succeeds but
        // before the destination write. This deterministically simulates a
        // destination-stage failure without filesystem hacks or cross-test
        // races. The shared writer's own create/write/rename cleanup is
        // covered in Task 2.1; this test proves the combined sequencing: backup
        // succeeds, destination fails, prior config survives, backup remains.
        let new_config = normalized_config();
        let result = testing::arm_destination_fail(async {
            persist_config_atomic(&path, &new_config, &revision).await
        })
        .await;

        let err = result.expect_err("destination failpoint must return error");
        assert!(
            err.contains("failed to replace"),
            "error must have expected replace shape, got: {err}"
        );
        assert!(
            err.contains("injected test failure"),
            "error must identify the injected failure, got: {err}"
        );

        // Prior config content unchanged
        let preserved = std::fs::read(&path).unwrap();
        assert_eq!(
            preserved, prior_bytes,
            "prior content must survive destination failure"
        );
        // Prior config mode unchanged
        assert_eq!(
            file_mode(&path),
            0o664,
            "prior mode must survive destination failure"
        );

        // Backup was created before the destination failpoint triggered and
        // remains on disk at 0600 with exact prior bytes.
        let backup = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().contains("provider-backup"))
                    .unwrap_or(false)
            })
            .expect("backup must exist after destination-stage failure");
        assert_eq!(
            file_mode(&backup),
            0o600,
            "backup created before failure must be 0600"
        );
        let backup_bytes = std::fs::read(&backup).unwrap();
        assert_eq!(
            backup_bytes, prior_bytes,
            "backup created before failure must contain exact prior bytes"
        );
        // Backup name contains the expected revision prefix
        let backup_name = backup.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            backup_name.contains(&revision[..revision.len().min(12)]),
            "backup name must contain first 12 chars of revision: {backup_name}"
        );

        // No temp files survive — the failpoint returns before calling the
        // sensitive writer, so no temp is ever created for the destination.
        // The backup's own temp was already renamed by the successful backup
        // write. This test covers combined sequencing; the shared writer's
        // internal create/write/rename cleanup is covered in Task 2.1.
        let temps = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.ends_with(".tmp")
            })
            .count();
        assert_eq!(temps, 0, "no temp files should survive destination failure");

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn secure_persist_revision_naming_preserved() {
        let dir = secure_test_dir();
        let (path, _prior, revision) = prep_config(&dir, "revision-name.json").await;
        let new_config = normalized_config();
        persist_config_atomic(&path, &new_config, &revision)
            .await
            .unwrap();

        // Backup file name: config.json.provider-backup-{timestamp}-{rev[:12]}
        let backup = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .find(|n| n.contains("provider-backup"))
            .expect("backup must exist");
        assert!(
            backup.contains(&revision[..revision.len().min(12)]),
            "backup name must contain first 12 chars of revision: {backup}"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn secure_persist_creates_exactly_one_backup() {
        let dir = secure_test_dir();
        let (path, _prior, revision) = prep_config(&dir, "one-backup.json").await;
        let new_config = normalized_config();
        persist_config_atomic(&path, &new_config, &revision)
            .await
            .unwrap();

        let backups = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.contains("provider-backup") && !name.ends_with(".tmp")
            })
            .count();
        assert_eq!(backups, 1, "exactly one backup must be created");
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn secure_persist_no_config_file_creates_no_backup() {
        let dir = secure_test_dir();
        let path = dir.join("no-prior.json");
        let config = normalized_config();
        let revision = config_revision(&config);
        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();

        let backups = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.contains("provider-backup") && !name.ends_with(".tmp")
            })
            .count();
        assert_eq!(backups, 0, "no backup when prior config doesn't exist");

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secure_persist_backup_0600_when_prior_config_absent() {
        // No prior config → no backup created, so just verify destination is 0600.
        let dir = secure_test_dir();
        let path = dir.join("absent-no-backup.json");
        let config = normalized_config();
        let revision = config_revision(&config);
        persist_config_atomic(&path, &config, &revision)
            .await
            .unwrap();
        assert_eq!(file_mode(&path), 0o600);
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
