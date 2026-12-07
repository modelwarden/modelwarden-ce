//! The dashboard credential store (plan `dashboard-auth-store.md`; worker-1
//! #24021 option 1, review #24020 P1 and #24024).
//!
//! The protected dashboard sign-in (`DashboardAuthenticationConfig`: the
//! password verifier, the admin bearer's reference and the legacy-bearer flag)
//! lives in its own file beside the configuration file, never in
//! `config.json`. An agent can be allowed to write `config.json`; the store is
//! registered in the always-on owner-mode set as a secret
//! ([`crate::protected_files::ProtectedFiles::for_owner_modes`]), so a tool
//! call may neither read nor change it, in Audit mode too.
//!
//! Where it lives: the configuration file's folder with symlinks resolved and
//! the file's own name plus a suffix, the derivation the credentials folder
//! already uses. Never a path taken from the configuration's contents (a
//! configured discovery folder would let a config write choose the store).
//!
//! What `config.json` may still say: an `authentication` object under
//! `dashboard` is never applied. At startup only, an install whose store is
//! absent migrates it once ([`migrate_at_startup`]): the store, then a
//! create-only byte copy of the configuration, then the configuration without
//! the key. Afterwards a key back in `config.json` is ignored and reported
//! ([`MigrationOutcome::IgnoredInConfig`]), never migrated over the store.
//!
//! Fail closed: a store that can't be read, parsed or validated, or a store
//! that is missing while the migration copy exists, is [`StoredAuth::Locked`],
//! never the unprotected first run.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::credentials::{DashboardAuthenticationConfig, validate_dashboard_auth};

/// Appended to the configuration file's name for the store.
pub const STORE_SUFFIX: &str = ".dashboard-auth.json";
/// Appended to the configuration file's name for the migration's byte copy.
pub const MIGRATION_COPY_SUFFIX: &str = ".dashboard-auth.migrated-config.json";
/// Appended to the configuration file's name for a one-time headless setup token.
pub const SETUP_TOKEN_SUFFIX: &str = ".setup-token";
/// The store holds one small object; anything larger is not ours.
const MAX_STORE_BYTES: usize = 16 * 1024;
const STORE_VERSION: u32 = 1;

/// The two files of one configuration's store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePaths {
    /// The store itself.
    pub store: PathBuf,
    /// The configuration's bytes from just before the migration removed the
    /// key. It holds the verifier, so it is a secret too. Its presence also
    /// says that a store existed.
    pub migration_copy: PathBuf,
}

impl StorePaths {
    /// The store files of `config_path`: in its folder with symlinks resolved,
    /// named after the file. `None` when the folder can't be resolved or the
    /// path names no file.
    pub fn for_config(config_path: &Path) -> Option<Self> {
        let parent = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = std::fs::canonicalize(parent).ok()?;
        let name = config_path.file_name()?;
        let with_suffix = |suffix: &str| {
            let mut file = name.to_owned();
            file.push(suffix);
            parent.join(file)
        };
        Some(Self {
            store: with_suffix(STORE_SUFFIX),
            migration_copy: with_suffix(MIGRATION_COPY_SUFFIX),
        })
    }
}

/// Protected one-time setup token path beside `config_path` (in its folder with
/// symlinks resolved). `None` when the folder cannot be resolved or the path names no file.
pub fn setup_token_path(config_path: &Path) -> Option<PathBuf> {
    let parent = config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = std::fs::canonicalize(parent).ok()?;
    let name = config_path.file_name()?;
    let mut file = name.to_owned();
    file.push(SETUP_TOKEN_SUFFIX);
    Some(parent.join(file))
}

/// Whether a protected one-time setup token currently exists beside `config_path`.
pub fn setup_token_exists(config_path: &Path) -> bool {
    setup_token_path(config_path).is_some_and(|path| path.is_file())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreDocument {
    version: u32,
    migrated_from_config: bool,
    authentication: DashboardAuthenticationConfig,
}

/// Why a store reads as locked. Only the kind is ever reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    /// The file exists but could not be read (permissions, owner, size).
    Unreadable,
    /// Not a store document of a known version.
    Malformed,
    /// A store document whose credential fails validation.
    Invalid,
    /// The store is gone while the migration copy is still there.
    MissingAfterMigration,
    /// `config.json` held a credential that fails validation, and no store.
    InvalidInConfig,
    /// `config.json` held a credential, and the store could not be written.
    /// The credential stays in `config.json` for the next start.
    MigrationFailed,
}

impl LockReason {
    /// A stable code for logs and alerts.
    pub fn code(self) -> &'static str {
        match self {
            Self::Unreadable => "dashboard_auth_store_unreadable",
            Self::Malformed => "dashboard_auth_store_malformed",
            Self::Invalid => "dashboard_auth_store_invalid",
            Self::MissingAfterMigration => "dashboard_auth_store_missing",
            Self::InvalidInConfig => "dashboard_auth_in_config_invalid",
            Self::MigrationFailed => "dashboard_auth_migration_failed",
        }
    }
}

/// What the store says about the dashboard sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredAuth {
    /// No store and no migration copy: the dashboard has not been protected.
    Absent,
    /// The protected sign-in.
    Protected(DashboardAuthenticationConfig),
    /// Refuse every sign-in until the owner repairs the store.
    Locked(LockReason),
}

static REGISTERED_PROTECTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Record, for this process, that the proxy's attached store holds a
/// credential (protected, or locked by a damaged store). Declaration checks
/// that see only a configuration (the remote-bind rule) read it, since no
/// configuration carries the credential any more. Only the proxy's startup
/// and its dedicated credential actions call it.
pub fn register_protected(stored: &StoredAuth) {
    REGISTERED_PROTECTED.store(
        !matches!(stored, StoredAuth::Absent),
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// For a process that only reads (the licence preflight): register whether
/// the install beside `config_path` is protected, from its store or a
/// credential still in the file that its next start migrates. Writes nothing.
pub fn register_protected_on_disk(config_path: &Path) {
    let stored = StorePaths::for_config(config_path).map(|paths| load(&paths));
    let protected = stored.is_some_and(|stored| stored != StoredAuth::Absent)
        || config_holds_authentication(config_path);
    REGISTERED_PROTECTED.store(protected, std::sync::atomic::Ordering::SeqCst);
}

/// Whether [`register_protected`] last saw a credential.
pub fn registered_protected() -> bool {
    REGISTERED_PROTECTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Read the store. Never reads the configuration.
pub fn load(paths: &StorePaths) -> StoredAuth {
    // "No store" is decided by the file's own absence, before the protected
    // read: that read also refuses a folder it can't prove private, and an
    // unprotected install in such a folder must stay unprotected, not locked.
    let store_absent = matches!(
        std::fs::symlink_metadata(&paths.store),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let read = if store_absent {
        Err(std::io::ErrorKind::NotFound.into())
    } else {
        crate::sensitive_file::read_sensitive_file_sync(&paths.store, MAX_STORE_BYTES)
    };
    match read {
        Ok(bytes) => parse(bytes.as_slice()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata(&paths.migration_copy) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => StoredAuth::Absent,
                // Present, or not provably absent.
                _ => StoredAuth::Locked(LockReason::MissingAfterMigration),
            }
        }
        Err(_) => StoredAuth::Locked(LockReason::Unreadable),
    }
}

fn parse(bytes: &[u8]) -> StoredAuth {
    let Ok(document) = serde_json::from_slice::<StoreDocument>(bytes) else {
        return StoredAuth::Locked(LockReason::Malformed);
    };
    if document.version != STORE_VERSION {
        return StoredAuth::Locked(LockReason::Malformed);
    }
    if validate_dashboard_auth(&document.authentication).is_err() {
        return StoredAuth::Locked(LockReason::Invalid);
    }
    StoredAuth::Protected(document.authentication)
}

/// Why a store write failed. Only the kind is ever reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreWriteError {
    /// The credential fails validation; nothing was written.
    Invalid,
    /// The file could not be written, or did not read back exactly.
    Unavailable,
}

/// The exact bytes a store write publishes. Dedicated credential actions use
/// them to restore the previous store when a later step fails.
pub fn store_bytes(
    authentication: &DashboardAuthenticationConfig,
    migrated_from_config: bool,
) -> Result<Vec<u8>, StoreWriteError> {
    validate_dashboard_auth(authentication).map_err(|_| StoreWriteError::Invalid)?;
    let document = StoreDocument {
        version: STORE_VERSION,
        migrated_from_config,
        authentication: authentication.clone(),
    };
    let mut bytes =
        serde_json::to_vec_pretty(&document).map_err(|_| StoreWriteError::Unavailable)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Replace the store atomically (0600 on Unix) and read it back.
pub fn save(
    paths: &StorePaths,
    authentication: &DashboardAuthenticationConfig,
    migrated_from_config: bool,
) -> Result<(), StoreWriteError> {
    let bytes = store_bytes(authentication, migrated_from_config)?;
    write_exact(&paths.store, &bytes)
}

/// Replace the store with exact bytes (a rollback to what [`read_bytes`]
/// returned before a failed transaction) and read them back.
pub fn write_exact(path: &Path, bytes: &[u8]) -> Result<(), StoreWriteError> {
    crate::sensitive_file::write_protected_file_sync(path, bytes)
        .map_err(|_| StoreWriteError::Unavailable)?;
    match crate::sensitive_file::read_sensitive_file_sync(path, MAX_STORE_BYTES) {
        Ok(read) if read.as_slice() == bytes => Ok(()),
        _ => Err(StoreWriteError::Unavailable),
    }
}

/// The store's current bytes, `None` when it is absent. For a credential
/// action's rollback and its revision; never shown or logged.
pub fn read_bytes(paths: &StorePaths) -> std::io::Result<Option<Vec<u8>>> {
    // As in `load`: absence is the file's own, before the protected read.
    if matches!(
        std::fs::symlink_metadata(&paths.store),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(None);
    }
    match crate::sensitive_file::read_sensitive_file_sync(&paths.store, MAX_STORE_BYTES) {
        Ok(bytes) => Ok(Some(bytes.as_slice().to_vec())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// What the startup step did with an `authentication` key in `config.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// `config.json` holds no key.
    NoKey,
    /// The key moved into a new store and left `config.json`.
    Migrated,
    /// A store equal to the key was already there (an interrupted
    /// migration); the key left `config.json`.
    CompletedStrip,
    /// The store differs or is locked; the key was left as it is, unapplied.
    IgnoredInConfig,
}

/// The startup step's result: the store to apply and what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupAuth {
    pub stored: StoredAuth,
    pub outcome: MigrationOutcome,
}

/// Why the startup step could not finish. The store is never half written:
/// a failure before the store write leaves the install as it was, and a
/// failure after it is finished by the next start ([`MigrationOutcome::CompletedStrip`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationError {
    /// The migration copy could not be created.
    Copy,
    /// The store could not be written.
    Store,
    /// The configuration could not be rewritten without the key.
    Strip,
}

impl MigrationError {
    /// A stable code for logs.
    pub fn code(self) -> &'static str {
        match self {
            Self::Copy => "dashboard_auth_migration_copy_failed",
            Self::Store => "dashboard_auth_migration_store_failed",
            Self::Strip => "dashboard_auth_migration_strip_failed",
        }
    }
}

/// The proxy's own startup, before the configuration is applied: read the
/// store and move a `config.json` credential into it once. Never called from
/// the file watcher or a request. A configuration that can't be read or
/// parsed is left to the ordinary loader, which reports it.
pub fn migrate_at_startup(
    config_path: &Path,
    paths: &StorePaths,
) -> Result<StartupAuth, MigrationError> {
    let stored = load(paths);
    let Some((bytes, mut document)) = read_config_document(config_path) else {
        return Ok(StartupAuth {
            stored,
            outcome: MigrationOutcome::NoKey,
        });
    };
    let Some(key) = document
        .pointer("/dashboard/authentication")
        .filter(|value| !value.is_null())
        .cloned()
    else {
        return Ok(StartupAuth {
            stored,
            outcome: MigrationOutcome::NoKey,
        });
    };
    let parsed = serde_json::from_value::<DashboardAuthenticationConfig>(key)
        .ok()
        .filter(|auth| validate_dashboard_auth(auth).is_ok());
    match (&stored, parsed) {
        (StoredAuth::Absent, None) => Ok(StartupAuth {
            stored: StoredAuth::Locked(LockReason::InvalidInConfig),
            outcome: MigrationOutcome::IgnoredInConfig,
        }),
        (StoredAuth::Absent, Some(authentication)) => {
            // The store first: once it is written the credential is safe,
            // whatever fails next (the next start finishes the strip).
            save(paths, &authentication, true).map_err(|_| MigrationError::Store)?;
            match crate::sensitive_file::create_protected_file_if_absent_sync(
                &paths.migration_copy,
                &bytes,
            ) {
                Ok(crate::sensitive_file::ProtectedCreateOutcome::Created) => {}
                // A copy appeared since the store was read: someone else's
                // migration, or a planted file. Don't guess, and leave the
                // key in place for the next start.
                Ok(crate::sensitive_file::ProtectedCreateOutcome::AlreadyExists) | Err(_) => {
                    return Err(MigrationError::Copy);
                }
            }
            strip_key(config_path, &mut document)?;
            Ok(StartupAuth {
                stored: StoredAuth::Protected(authentication),
                outcome: MigrationOutcome::Migrated,
            })
        }
        (StoredAuth::Protected(current), Some(authentication)) if *current == authentication => {
            match crate::sensitive_file::create_protected_file_if_absent_sync(
                &paths.migration_copy,
                &bytes,
            ) {
                Ok(
                    crate::sensitive_file::ProtectedCreateOutcome::Created
                    | crate::sensitive_file::ProtectedCreateOutcome::AlreadyExists,
                ) => {}
                Err(_) => return Err(MigrationError::Copy),
            }
            strip_key(config_path, &mut document)?;
            Ok(StartupAuth {
                stored,
                outcome: MigrationOutcome::CompletedStrip,
            })
        }
        _ => Ok(StartupAuth {
            stored,
            outcome: MigrationOutcome::IgnoredInConfig,
        }),
    }
}

/// The raw configuration document, read as `ConfigManager::load` reads it
/// (the protected reader). A file it refuses is "no key" here, which can't
/// open a protected dashboard: the proxy can't load that file either, so it
/// doesn't start from it.
fn read_config_document(config_path: &Path) -> Option<(Vec<u8>, serde_json::Value)> {
    let bytes = crate::sensitive_file::read_sensitive_file_sync(
        config_path,
        crate::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
    )
    .ok()?
    .as_slice()
    .to_vec();
    let document = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    Some((bytes, document))
}

/// Rewrite the configuration without `dashboard.authentication`, keeping
/// every other key in its order.
fn strip_key(config_path: &Path, document: &mut serde_json::Value) -> Result<(), MigrationError> {
    if !remove_authentication_key(document) {
        return Ok(());
    }
    let mut bytes = serde_json::to_vec_pretty(document).map_err(|_| MigrationError::Strip)?;
    bytes.push(b'\n');
    crate::sensitive_file::write_sensitive_file_sync(config_path, &bytes)
        .map_err(|_| MigrationError::Strip)
}

/// Remove `dashboard.authentication` from a raw configuration document.
/// `true` when there was one. Every writer of `config.json` applies it, so a
/// key that reached a document (a planted one, or a raw overlay) is never
/// written back or copied into a backup.
pub fn remove_authentication_key(document: &mut serde_json::Value) -> bool {
    document
        .get_mut("dashboard")
        .and_then(serde_json::Value::as_object_mut)
        .is_some_and(|dashboard| dashboard.remove("authentication").is_some())
}

/// The configuration document an install from before the store would hold:
/// `config` serialized, with its in-memory `dashboard.authentication` written
/// into `dashboard` as the old file format did. For fixtures that start a
/// proxy from such a file, so its startup migration moves the credential.
#[doc(hidden)]
pub fn legacy_document(config: &crate::config::ModelWardenConfig) -> serde_json::Value {
    let mut document = serde_json::to_value(config).unwrap_or_default();
    if let (Some(authentication), Some(dashboard)) = (
        config.dashboard.authentication.as_ref(),
        document
            .get_mut("dashboard")
            .and_then(|value| value.as_object_mut()),
    ) && let Ok(value) = serde_json::to_value(authentication)
    {
        dashboard.insert("authentication".into(), value);
    }
    document
}

/// Whether the configuration file at `config_path` still holds a dashboard
/// sign-in (an install from before the store that hasn't started since), by
/// the same protected read as the migration. An unreadable file says no.
pub fn config_holds_authentication(config_path: &Path) -> bool {
    read_config_document(config_path).is_some_and(|(_, document)| has_authentication_key(&document))
}

/// Whether a raw document carries `dashboard.authentication` (any value but
/// `null`). A configuration editor refuses such a body.
pub fn has_authentication_key(document: &serde_json::Value) -> bool {
    document
        .pointer("/dashboard/authentication")
        .is_some_and(|value| !value.is_null())
}

#[cfg(test)]
#[path = "dashboard_auth_store_tests.rs"]
mod tests;
