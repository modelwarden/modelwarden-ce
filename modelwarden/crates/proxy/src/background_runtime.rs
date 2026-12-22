//! Protected, per-user runtime observations for `background run` and `status`.
//!
//! The record contains only bounded process metadata. It never stores config
//! contents, credentials, environment variables, or command arguments. The
//! operating-system manager remains the authority for liveness: a `running`
//! record alone does not prove that a process is alive or owns the listener.

use crate::background::{RuntimeObservation, Spec};
use mw_core::sensitive_file::{ProtectedFileAccess, open_protected_file};
use mw_core::sensitive_file::{
    create_private_directory, read_sensitive_file_sync, write_protected_file_sync,
};
use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::{
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA_VERSION: u8 = 1;
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 8 * 1024;
const MAX_VERSION_BYTES: usize = 64;
const MAX_INSTANCE_ID_BYTES: usize = 36;
const RECORD_FILENAME: &str = "background-runtime.json";
const LOCK_FILENAME: &str = "background-runtime.lock";

/// State published by the proxy as it moves from process startup to a bound
/// listener, then through shutdown.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RuntimeState {
    Starting,
    Running,
    Stopped,
}

/// Versioned and strictly validated on-disk representation. Fields are
/// intentionally limited to the metadata needed by background status.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeRecord {
    schema_version: u8,
    state: RuntimeState,
    pid: u32,
    executable: String,
    modelwarden_version: String,
    instance_id: String,
    config_path: String,
    created_at_unix_ms: u64,
    updated_at_unix_ms: u64,
}

/// Owns the current-user instance lock until the runtime exits. Kernel file
/// locks are released if the process crashes, so the persistent lock pathname
/// cannot strand future starts.
pub struct RuntimeInstance {
    record_dir: PathBuf,
    instance_id: String,
    _lifetime_lock: File,
}

impl RuntimeInstance {
    /// Publish `running` after the caller has successfully bound its listener.
    /// Calling this before bind would make the observation claim too much.
    pub fn mark_running(&mut self) -> io::Result<()> {
        self.update_state(RuntimeState::Running)
    }

    /// Mark this instance stopped if its identity still owns the current
    /// record. The record is retained for status diagnostics; it is never
    /// removed.
    pub fn mark_stopped(&mut self) -> io::Result<()> {
        self.update_state(RuntimeState::Stopped)
    }

    /// The random identity written with this instance's record.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn update_state(&mut self, state: RuntimeState) -> io::Result<()> {
        let path = self.record_dir.join(RECORD_FILENAME);
        let Some(mut record) = read_record(&path)? else {
            return Err(invalid_data("runtime observation record disappeared"));
        };
        if record.instance_id != self.instance_id {
            return Err(invalid_data(
                "runtime observation belongs to a different instance",
            ));
        }
        if record.state == RuntimeState::Stopped {
            if state == RuntimeState::Stopped {
                return Ok(());
            }
            return Err(invalid_data("stopped runtime cannot transition to running"));
        }
        if state == RuntimeState::Starting && record.state != RuntimeState::Starting {
            return Err(invalid_data("runtime state transition is invalid"));
        }
        record.state = state;
        record.updated_at_unix_ms = now_unix_ms()?;
        write_record(&path, &record)
    }
}

impl Drop for RuntimeInstance {
    fn drop(&mut self) {
        // Drop cannot surface a write failure. Explicit shutdown paths may call
        // mark_stopped first and handle its error; this is the crash-safe
        // best-effort fallback.
        let _ = self.mark_stopped();
    }
}

/// Create the protected `starting` record for a `background run` process.
///
/// The returned guard must be retained for the lifetime of the proxy. The
/// caller invokes [`RuntimeInstance::mark_running`] only after the listener
/// bind succeeds. A concurrent instance for this user receives
/// `AlreadyExists`; the OS manager and listener bind still govern service
/// state and host endpoint ownership.
/// Wait: per-user background runtime observations across Windows, macOS, and Linux.
pub fn publish_starting(spec: &Spec) -> io::Result<RuntimeInstance> {
    ensure_supported_platform()?;
    let record_dir = production_record_dir_for_config(&spec.config_path)?;
    publish_starting_at(spec, &record_dir)
}

/// Read the protected record for `background status`.
///
/// Call this after querying Task Scheduler, launchd, or systemd. This function
/// reports version/config metadata only and deliberately does not infer process
/// liveness from the PID or record state.
pub fn runtime_observation(spec: &Spec) -> io::Result<Option<RuntimeObservation>> {
    ensure_supported_platform()?;
    let record_dir = production_record_dir_for_config(&spec.config_path)?;
    runtime_observation_at(spec, &record_dir)
}

/// Probe whether a process currently holds the per-config background runtime
/// lifetime lock without creating or modifying runtime files.
pub fn is_instance_lock_held(spec: &Spec) -> io::Result<bool> {
    ensure_supported_platform()?;
    let record_dir = record_dir_path_for_config(&spec.config_path)?;
    is_instance_lock_held_at(&record_dir)
}

fn is_instance_lock_held_at(record_dir: &Path) -> io::Result<bool> {
    let lock_path = record_dir.join(LOCK_FILENAME);
    let file = match open_protected_file(&lock_path, ProtectedFileAccess::ReadWrite) {
        Ok(opened) => opened.into_file(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if file.metadata()?.len() != 0 {
        return Err(invalid_data("runtime lock file is not empty"));
    }
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

fn ensure_supported_platform() -> io::Result<()> {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    {
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "background runtime observations are supported only on Windows, macOS, and Linux",
        ))
    }
}

fn config_namespace_digest(config_path: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};

    validate_path(config_path, "config")?;
    let canonical = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
    let mut hasher = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        hasher.update(canonical.as_os_str().as_bytes());
    }
    #[cfg(not(unix))]
    {
        hasher.update(canonical.to_string_lossy().as_bytes());
    }
    Ok(format!("{:x}", hasher.finalize())
        .chars()
        .take(16)
        .collect())
}

fn record_dir_path_for_config(config_path: &Path) -> io::Result<PathBuf> {
    let paths = mw_core::config_paths::runtime_paths()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let digest = config_namespace_digest(config_path)?;
    Ok(paths.runtime_dir.join("background").join(digest))
}

fn production_record_dir_for_config(config_path: &Path) -> io::Result<PathBuf> {
    let paths = mw_core::config_paths::runtime_paths()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    #[cfg(windows)]
    create_private_directory(&paths.state_dir)?;
    create_private_directory(&paths.runtime_dir)?;
    let background_root = paths.runtime_dir.join("background");
    create_private_directory(&background_root)?;
    let digest = config_namespace_digest(config_path)?;
    let record_dir = background_root.join(digest);
    create_private_directory(&record_dir)?;
    Ok(record_dir)
}

fn publish_starting_at(spec: &Spec, record_dir: &Path) -> io::Result<RuntimeInstance> {
    create_private_directory(record_dir)?;
    let lock_path = record_dir.join(LOCK_FILENAME);
    let lifetime_lock = acquire_lifetime_lock(&lock_path)?;
    let config_path = canonical_config_path(&spec.config_path)?;
    let executable = canonical_executable_path()?;
    let record_path = record_dir.join(RECORD_FILENAME);
    if let Some(existing) = read_record(&record_path)?
        && existing.config_path != config_path
        && existing.state != RuntimeState::Stopped
    {
        return Err(invalid_data(
            "existing runtime observation config path differs from the requested config",
        ));
    }
    let now = now_unix_ms()?;
    let instance_id = uuid::Uuid::new_v4().to_string();
    let record = RuntimeRecord {
        schema_version: SCHEMA_VERSION,
        state: RuntimeState::Starting,
        pid: std::process::id(),
        executable,
        modelwarden_version: env!("CARGO_PKG_VERSION").to_owned(),
        instance_id: instance_id.clone(),
        config_path,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
    };
    validate_record(&record)?;

    let instance = RuntimeInstance {
        record_dir: record_dir.to_path_buf(),
        instance_id,
        _lifetime_lock: lifetime_lock,
    };
    write_record(&record_path, &record)?;
    Ok(instance)
}

fn runtime_observation_at(
    spec: &Spec,
    record_dir: &Path,
) -> io::Result<Option<RuntimeObservation>> {
    let config_path = canonical_config_path(&spec.config_path)?;
    let path = record_dir.join(RECORD_FILENAME);
    let Some(record) = read_record(&path)? else {
        return Ok(None);
    };
    if record.config_path != config_path {
        return Err(invalid_data(
            "runtime observation config path differs from the requested config",
        ));
    }
    if record.state != RuntimeState::Running {
        return Ok(None);
    }
    Ok(Some(RuntimeObservation {
        running_version: Some(record.modelwarden_version),
        config_path: Some(PathBuf::from(record.config_path)),
    }))
}

fn acquire_lifetime_lock(path: &Path) -> io::Result<File> {
    // Keep one stable lock object across starts; never replace or truncate it.
    // A crash leaves only the empty file, and the OS releases the handle lock.
    #[cfg(windows)]
    let file = {
        // This API creates with an explicit private DACL and CREATE_NEW, or
        // validates an existing winner. Its readable append handle supports
        // try_lock; retain that same handle through validation and locking.
        mw_core::sensitive_file::open_protected_file_for_append(path)?.into_file()
    };
    #[cfg(not(windows))]
    let file = {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        // Open/create directly in one syscall to avoid create -> drop -> reopen TOCTOU.
        let file = options.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(invalid_data("runtime lock path is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid reads the current process credentials.
            let effective_uid = unsafe { libc::geteuid() };
            if meta.uid() != effective_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "runtime lock file owner does not match current user",
                ));
            }
            if meta.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "runtime lock file permissions must be private (0600)",
                ));
            }
            if meta.nlink() != 1 {
                return Err(invalid_data("runtime lock file must have a single link"));
            }
        }
        file
    };
    if file.metadata()?.len() != 0 {
        return Err(invalid_data("runtime lock file is not empty"));
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a background runtime instance for this user is already active",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

fn read_record(path: &Path) -> io::Result<Option<RuntimeRecord>> {
    let bytes = match read_sensitive_file_sync(path, MAX_RECORD_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let record: RuntimeRecord = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| invalid_data("runtime observation record is malformed"))?;
    validate_record(&record)?;
    Ok(Some(record))
}

fn write_record(path: &Path, record: &RuntimeRecord) -> io::Result<()> {
    validate_record(record)?;
    let bytes = serde_json::to_vec(record)
        .map_err(|_| invalid_data("runtime observation record could not be serialized"))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(invalid_data("runtime observation record is too large"));
    }
    write_protected_file_sync(path, &bytes).map_err(|error| error.into_parts().1)
}

fn validate_record(record: &RuntimeRecord) -> io::Result<()> {
    if record.schema_version != SCHEMA_VERSION {
        return Err(invalid_data("runtime observation schema is unsupported"));
    }
    if record.pid == 0 {
        return Err(invalid_data("runtime observation PID is invalid"));
    }
    validate_path_string(&record.executable, "executable")?;
    validate_version(&record.modelwarden_version)?;
    validate_instance_id(&record.instance_id)?;
    validate_path_string(&record.config_path, "config")?;
    if record.created_at_unix_ms == 0 || record.updated_at_unix_ms < record.created_at_unix_ms {
        return Err(invalid_data("runtime observation timestamps are invalid"));
    }
    match canonical_config_path(Path::new(&record.config_path)) {
        Ok(canonical) if canonical == record.config_path => {}
        // A removed config must not prevent Drop from recording a clean stop.
        // Status still fails closed because it canonicalizes the requested
        // config before using this record.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(invalid_data(
                "runtime observation config path is not canonical",
            ));
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

fn canonical_config_path(path: &Path) -> io::Result<String> {
    validate_path(path, "config")?;
    // Opening through mw-core rejects symlinks, non-regular files, wrong
    // ownership, and unsafe effective access before the path is persisted.
    let opened = open_protected_file(path, ProtectedFileAccess::ReadOnly)?;
    if !opened.file().metadata()?.is_file() {
        return Err(invalid_data("runtime config path is not a regular file"));
    }
    let canonical = fs::canonicalize(opened.identity().final_path()).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            error
        } else {
            invalid_data("runtime config path cannot be canonicalized")
        }
    })?;
    let canonical = canonical
        .to_str()
        .ok_or_else(|| invalid_data("runtime config path is not Unicode"))?;
    if canonical.len() > MAX_PATH_BYTES || canonical.chars().any(char::is_control) {
        return Err(invalid_data(
            "runtime config path exceeds its safety bounds",
        ));
    }
    Ok(canonical.to_owned())
}

fn canonical_executable_path() -> io::Result<String> {
    let executable = std::env::current_exe()?;
    validate_path(&executable, "executable")?;
    let canonical = fs::canonicalize(executable)
        .map_err(|_| invalid_data("current executable path cannot be canonicalized"))?;
    let canonical = canonical
        .to_str()
        .ok_or_else(|| invalid_data("current executable path is not Unicode"))?;
    if canonical.len() > MAX_PATH_BYTES || canonical.chars().any(char::is_control) {
        return Err(invalid_data(
            "current executable path exceeds its safety bounds",
        ));
    }
    Ok(canonical.to_owned())
}

fn validate_path(path: &Path, label: &str) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        || path.to_str().is_none()
    {
        return Err(invalid_data_owned(format!(
            "runtime {label} path must be absolute, Unicode, and traversal-free"
        )));
    }
    let value = path
        .to_str()
        .ok_or_else(|| invalid_data_owned(format!("runtime {label} path is not Unicode")))?;
    if value.is_empty() || value.len() > MAX_PATH_BYTES || value.chars().any(char::is_control) {
        return Err(invalid_data_owned(format!(
            "runtime {label} path exceeds its safety bounds"
        )));
    }
    Ok(())
}

fn validate_path_string(value: &str, label: &str) -> io::Result<()> {
    validate_path(Path::new(value), label)
}

fn validate_version(version: &str) -> io::Result<()> {
    if version.is_empty()
        || version.len() > MAX_VERSION_BYTES
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'))
    {
        return Err(invalid_data("runtime ModelWarden version is invalid"));
    }
    Ok(())
}

fn validate_instance_id(instance_id: &str) -> io::Result<()> {
    if instance_id.len() != MAX_INSTANCE_ID_BYTES
        || uuid::Uuid::parse_str(instance_id)
            .map(|parsed| parsed.to_string() != instance_id)
            .unwrap_or(true)
    {
        return Err(invalid_data("runtime instance identity is invalid"));
    }
    Ok(())
}

fn now_unix_ms() -> io::Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_data("system clock predates the Unix epoch"))?;
    u64::try_from(duration.as_millis())
        .map_err(|_| invalid_data("runtime timestamp exceeds its safety bounds"))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_data_owned(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use mw_core::sensitive_file::{
        ProtectedFileAccess, open_protected_file, open_protected_file_for_append,
    };

    struct Fixture {
        _root: tempfile::TempDir,
        record_dir: PathBuf,
        spec: Spec,
    }

    impl Fixture {
        fn new() -> Self {
            #[cfg(unix)]
            let safe_parent = PathBuf::from(
                std::env::var_os("HOME").expect("HOME is available for protected-file tests"),
            );
            #[cfg(windows)]
            let safe_parent = std::env::temp_dir();
            let root = tempfile::tempdir_in(safe_parent).expect("temporary root");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
                    .expect("private temporary root");
            }
            #[cfg(windows)]
            let fixture_root = {
                // The raw temporary directory inherits its parent's DACL.
                // Protected writes require an explicitly private parent.
                let path = root.path().join("protected-fixture");
                create_private_directory(&path).expect("private fixture parent");
                path
            };
            #[cfg(not(windows))]
            let fixture_root = root.path().to_path_buf();
            let record_dir = fixture_root.join("runtime").join("background");
            create_private_directory(&fixture_root.join("runtime")).expect("private runtime");
            create_private_directory(&record_dir).expect("private record directory");
            let config_path = fixture_root.join("config.json");
            write_protected_file_sync(&config_path, b"fixture-secret-marker")
                .expect("protected config");
            let executable = std::env::current_exe().expect("test executable");
            Self {
                _root: root,
                record_dir,
                spec: Spec::new(executable, config_path),
            }
        }

        fn publish(&self) -> RuntimeInstance {
            publish_starting_at(&self.spec, &self.record_dir).expect("starting record")
        }

        fn record_path(&self) -> PathBuf {
            self.record_dir.join(RECORD_FILENAME)
        }
    }

    #[test]
    fn publishes_starting_running_and_stopped_without_claiming_liveness() {
        let fixture = Fixture::new();
        let mut instance = fixture.publish();
        assert_eq!(
            read_record(&fixture.record_path()).unwrap().unwrap().state,
            RuntimeState::Starting
        );
        let persisted = read_sensitive_file_sync(&fixture.record_path(), MAX_RECORD_BYTES).unwrap();
        assert!(
            !persisted
                .as_slice()
                .windows(b"fixture-secret-marker".len())
                .any(|window| window == b"fixture-secret-marker")
        );
        assert!(
            runtime_observation_at(&fixture.spec, &fixture.record_dir)
                .unwrap()
                .is_none()
        );

        instance.mark_running().unwrap();
        let observed = runtime_observation_at(&fixture.spec, &fixture.record_dir)
            .unwrap()
            .expect("running metadata");
        assert_eq!(
            observed.running_version.as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            observed.config_path.as_deref(),
            Some(
                fs::canonicalize(&fixture.spec.config_path)
                    .unwrap()
                    .as_path()
            )
        );

        instance.mark_stopped().unwrap();
        assert!(
            runtime_observation_at(&fixture.spec, &fixture.record_dir)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn second_instance_is_refused_and_kernel_lock_is_released_on_drop() {
        let fixture = Fixture::new();
        let first = fixture.publish();
        let error = match publish_starting_at(&fixture.spec, &fixture.record_dir) {
            Ok(_) => panic!("concurrent runtime publication unexpectedly succeeded"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        drop(first);
        let second = fixture.publish();
        assert_eq!(
            read_record(&fixture.record_path())
                .unwrap()
                .unwrap()
                .instance_id,
            second.instance_id()
        );
        // The new starting record belongs to the second guard; the old guard's
        // Drop completed before that publication and cannot alter it.
        assert_eq!(
            read_record(&fixture.record_path()).unwrap().unwrap().state,
            RuntimeState::Starting
        );
    }

    #[cfg(windows)]
    #[test]
    fn inherited_lock_is_rejected_without_repair_or_overwrite() {
        use std::io::Write as _;

        for content in [b"".as_slice(), b"INHERITED_LOCK_CANARY".as_slice()] {
            let fixture = Fixture::new();
            let lock_path = fixture.record_dir.join(LOCK_FILENAME);
            // Deliberately reproduce the old unprotected CREATE_NEW fixture.
            let mut raw = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&lock_path)
                .unwrap();
            raw.write_all(content).unwrap();
            raw.sync_all().unwrap();
            drop(raw);
            let invalid_acl =
                || match open_protected_file(&lock_path, ProtectedFileAccess::ReadOnly) {
                    Ok(_) => panic!("inherited lock unexpectedly passed protected validation"),
                    Err(error) => error,
                };
            let before = invalid_acl();
            assert_eq!(before.kind(), io::ErrorKind::PermissionDenied);
            assert!(before.to_string().contains("DACL"));

            let error = match publish_starting_at(&fixture.spec, &fixture.record_dir) {
                Ok(_) => panic!("publication repaired an inherited lock"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read(&lock_path).unwrap(), content);
            assert_eq!(invalid_acl().to_string(), before.to_string());
            assert!(!fixture.record_path().exists());
        }
    }

    #[cfg(windows)]
    #[test]
    fn nonempty_protected_lock_is_rejected_without_replacement() {
        use std::io::Write as _;

        let fixture = Fixture::new();
        let lock_path = fixture.record_dir.join(LOCK_FILENAME);
        let original = open_protected_file_for_append(&lock_path).unwrap();
        let mut writer = original.file();
        writer.write_all(b"PROTECTED_LOCK_CANARY").unwrap();
        writer.sync_all().unwrap();

        let error = match publish_starting_at(&fixture.spec, &fixture.record_dir) {
            Ok(_) => panic!("publication accepted a nonempty lock"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "runtime lock file is not empty");
        assert_eq!(fs::read(&lock_path).unwrap(), b"PROTECTED_LOCK_CANARY");
        assert_eq!(
            original.revalidate_current_path(&lock_path).unwrap(),
            original.fingerprint()
        );
        assert!(!fixture.record_path().exists());
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_lock_creation_and_reacquisition_keep_one_identity() {
        use std::sync::{Arc, Barrier};

        let fixture = Fixture::new();
        let lock_path = fixture.record_dir.join(LOCK_FILENAME);
        assert!(!lock_path.exists());
        let start = Arc::new(Barrier::new(4));
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let path = lock_path.clone();
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    acquire_lifetime_lock(&path)
                })
            })
            .collect();
        // Each successful result keeps its handle alive in the JoinHandle or
        // this vector, so no contender can win merely because a thread exits.
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().expect("lock contender"))
            .collect();
        let mut winners = Vec::new();
        for result in results {
            match result {
                Ok(file) => winners.push(file),
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::AlreadyExists),
            }
        }
        assert_eq!(winners.len(), 1, "exactly one lock owner must be admitted");
        let first = winners.pop().unwrap();
        assert_eq!(first.metadata().unwrap().len(), 0);
        let observed = open_protected_file(&lock_path, ProtectedFileAccess::ReadOnly).unwrap();
        assert_eq!(
            acquire_lifetime_lock(&lock_path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        observed.revalidate_current_path(&lock_path).unwrap();
        drop(first);

        let second = acquire_lifetime_lock(&lock_path).unwrap();
        assert_eq!(second.metadata().unwrap().len(), 0);
        let reopened = open_protected_file(&lock_path, ProtectedFileAccess::ReadOnly).unwrap();
        assert_eq!(reopened.identity(), observed.identity());
        assert_eq!(reopened.fingerprint(), observed.fingerprint());
        observed.revalidate_current_path(&lock_path).unwrap();
        drop(second);
    }

    #[test]
    fn drop_does_not_overwrite_a_record_with_a_newer_instance_id() {
        let fixture = Fixture::new();
        let old = fixture.publish();
        let mut newer = read_record(&fixture.record_path()).unwrap().unwrap();
        newer.instance_id = uuid::Uuid::new_v4().to_string();
        newer.state = RuntimeState::Running;
        newer.updated_at_unix_ms = now_unix_ms().unwrap();
        write_record(&fixture.record_path(), &newer).unwrap();

        drop(old);
        let current = read_record(&fixture.record_path()).unwrap().unwrap();
        assert_eq!(current.instance_id, newer.instance_id);
        assert_eq!(current.state, RuntimeState::Running);
    }

    #[test]
    fn drop_marks_stopped_if_the_config_file_was_removed() {
        let fixture = Fixture::new();
        let mut instance = fixture.publish();
        instance.mark_running().unwrap();
        fs::remove_file(&fixture.spec.config_path).unwrap();

        drop(instance);

        assert_eq!(
            read_record(&fixture.record_path()).unwrap().unwrap().state,
            RuntimeState::Stopped
        );
        assert!(runtime_observation_at(&fixture.spec, &fixture.record_dir).is_err());
    }

    #[test]
    fn malformed_oversized_and_config_mismatched_records_fail_closed() {
        let fixture = Fixture::new();
        let instance = fixture.publish();
        write_protected_file_sync(&fixture.record_path(), b"{\"schema_version\":1}")
            .expect("malformed fixture");
        assert_eq!(
            read_record(&fixture.record_path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(instance);

        let oversized = vec![b'x'; MAX_RECORD_BYTES + 1];
        write_protected_file_sync(&fixture.record_path(), &oversized).expect("oversized fixture");
        assert_eq!(
            read_record(&fixture.record_path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        #[cfg(not(windows))]
        let other_config = fixture._root.path().join("other-config.json");
        #[cfg(windows)]
        let other_config = fixture.spec.config_path.with_file_name("other-config.json");
        write_protected_file_sync(&other_config, b"{}").expect("other config");
        let mut record = make_test_record(&fixture.spec.config_path);
        record.state = RuntimeState::Running;
        write_record(&fixture.record_path(), &record).unwrap();
        let other_spec = Spec::new(fixture.spec.executable.clone(), other_config);
        assert_eq!(
            runtime_observation_at(&other_spec, &fixture.record_dir)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn unknown_fields_and_noncanonical_config_paths_are_rejected() {
        let fixture = Fixture::new();
        let mut record = make_test_record(&fixture.spec.config_path);
        let mut encoded = serde_json::to_value(&record).unwrap();
        encoded["unexpected"] = serde_json::json!("value");
        write_protected_file_sync(
            &fixture.record_path(),
            &serde_json::to_vec(&encoded).unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_record(&fixture.record_path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        record.config_path = format!("{}/../config.json", fixture._root.path().display());
        assert_eq!(
            validate_record(&record).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    #[test]
    fn production_api_is_unsupported_outside_windows_macos_and_linux() {
        assert_eq!(
            ensure_supported_platform().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn stopped_record_for_other_config_can_be_superseded_after_lock() {
        let fixture = Fixture::new();
        let mut first = fixture.publish();
        first.mark_running().unwrap();
        first.mark_stopped().unwrap();
        drop(first);

        #[cfg(not(windows))]
        let other_config = fixture._root.path().join("other-config.json");
        #[cfg(windows)]
        let other_config = fixture.spec.config_path.with_file_name("other-config.json");
        write_protected_file_sync(&other_config, b"{}").expect("other config");
        let other_spec = Spec::new(fixture.spec.executable.clone(), other_config.clone());

        let mut second = publish_starting_at(&other_spec, &fixture.record_dir)
            .expect("supersede stopped record");
        second.mark_running().unwrap();
        let observed = runtime_observation_at(&other_spec, &fixture.record_dir)
            .unwrap()
            .expect("new config observation");
        assert_eq!(
            observed.config_path.as_deref(),
            Some(fs::canonicalize(&other_config).unwrap().as_path())
        );
    }

    #[test]
    fn distinct_configs_receive_distinct_namespace_digests() {
        let fixture = Fixture::new();
        let other = fixture.spec.config_path.with_file_name("second.json");
        let d1 = config_namespace_digest(&fixture.spec.config_path).unwrap();
        let d2 = config_namespace_digest(&other).unwrap();
        assert_ne!(d1, d2);
        assert_eq!(d1.len(), 16);
    }

    #[test]
    fn instance_lock_probe_reflects_live_process_without_stale_record_false_positive() {
        let fixture = Fixture::new();
        assert!(!is_instance_lock_held_at(&fixture.record_dir).unwrap());

        let mut instance = fixture.publish();
        instance.mark_running().unwrap();
        assert!(is_instance_lock_held_at(&fixture.record_dir).unwrap());

        drop(instance);
        // Even if the record was left `Running` on crash, releasing the kernel lock
        // clears live-instance detection without modifying files.
        let mut stale = make_test_record(&fixture.spec.config_path);
        stale.state = RuntimeState::Running;
        write_record(&fixture.record_path(), &stale).unwrap();
        assert!(!is_instance_lock_held_at(&fixture.record_dir).unwrap());
    }

    fn make_test_record(config_path: &Path) -> RuntimeRecord {
        let config_path = canonical_config_path(config_path).unwrap();
        let executable = fs::canonicalize(std::env::current_exe().unwrap())
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let now = now_unix_ms().unwrap();
        RuntimeRecord {
            schema_version: SCHEMA_VERSION,
            state: RuntimeState::Starting,
            pid: std::process::id(),
            executable,
            modelwarden_version: env!("CARGO_PKG_VERSION").to_owned(),
            instance_id: uuid::Uuid::new_v4().to_string(),
            config_path,
            created_at_unix_ms: now,
            updated_at_unix_ms: now,
        }
    }
}
