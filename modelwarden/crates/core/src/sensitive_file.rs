//! Bounded readers and protected atomic writers for credential-bearing data.
//!
//! The shared protected-file backend applies native owner and access-control
//! checks, captures opened-handle identity, and writes through a unique
//! same-directory temporary. A failure before replacement leaves the previous
//! destination intact. A post-replacement parent-flush failure is reported
//! separately because the new bytes are already current and crash durability
//! is uncertain.

use std::io;
use std::io::Read;
#[cfg(all(unix, test))]
use std::io::Write;
use std::path::Path;

pub mod macos_acl;
mod protected;
#[cfg(unix)]
pub use protected::evaluate_sentinel_file;
pub(crate) use protected::validate_existing_private_directory;
pub use protected::{
    LegacyStorageHandle, LegacyStorageKind, LegacyStorageStatus, ProtectedCreateError,
    ProtectedCreateOutcome, ProtectedCreateState, ProtectedFile, ProtectedFileAccess,
    ProtectedFileIdentity, ProtectedRemoveError, ProtectedRemoveState, ProtectedReplaceError,
    SecurityMetadataFingerprint, SecurityPolicyFingerprint, SentinelEvaluation, SentinelIoFailure,
    SentinelOperation, SentinelRejectionReason, SentinelUntrustedScope,
    apply_legacy_storage_repair, create_private_directory, create_protected_file_for_append,
    create_protected_file_if_absent_async, create_protected_file_if_absent_sync,
    is_recognized_legacy_storage_ancestor, is_verified_sentinel_file,
    legacy_storage_directory_entries, open_legacy_storage_child, open_legacy_storage_path,
    open_protected_file, open_protected_file_for_append, protect_library_created_file,
    remove_protected_file, remove_protected_file_async, remove_protected_file_if_identity,
    security_metadata_fingerprint, sync_protected_parent_async, sync_protected_parent_sync,
    write_protected_file_async, write_protected_file_sync,
};

/// Descriptor-relative private-directory handle helpers. Unix-only, like the
/// type they take: every caller is `cfg(any(target_os = "linux",
/// target_os = "macos"))`, so other platforms must not re-export them.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use protected::{
    open_private_child_file, open_private_directory_handle, private_directory_names,
    remove_private_child,
};

/// Create missing log ancestors privately, preserving the leaf-only storage API.
///
/// Discovery only identifies candidates: the protected backend revalidates
/// every ancestor and leaf while creating each directory. Existing unsafe
/// paths are rejected without repairing their permissions or following links.
pub fn create_private_directory_tree(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid log directory",
        ));
    }

    let absolute = std::path::absolute(path)?;
    let mut missing = Vec::new();
    let mut cursor = absolute.as_path();
    loop {
        match std::fs::symlink_metadata(cursor) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                cursor = cursor
                    .parent()
                    .ok_or_else(|| io::Error::other("missing log root"))?;
            }
            Err(error) => return Err(error),
        }
    }
    for directory in missing.iter().rev() {
        create_private_directory(directory)?;
    }
    create_private_directory(&absolute)
}

/// A bounded credential document. Debug and dropped buffers never expose its
/// contents; consumers parse the borrowed bytes instead of cloning a raw buffer.
pub struct SensitiveFileBytes(zeroize::Zeroizing<Vec<u8>>);

impl SensitiveFileBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for SensitiveFileBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl std::fmt::Debug for SensitiveFileBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SensitiveFileBytes([REDACTED])")
    }
}

/// Create an owner-only temporary directory for protected-storage tests.
///
/// `tempfile` honors the process umask on Unix and inherits its parent DACL on
/// Windows. Recreate the leaf through the production protected-directory
/// backend so dependent-crate and integration-test fixtures exercise the same
/// cross-platform storage precondition as the runtime.
#[doc(hidden)]
pub fn private_test_tempdir() -> io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        // The OS-provided TMPDIR commonly begins with the /var -> /private/var
        // alias. Resolve this fixture parent before creating the leaf; the
        // production protected-directory walker must still reject symlinks.
        private_test_tempdir_in_canonical_parent(&std::env::temp_dir())
    }
    #[cfg(not(target_os = "macos"))]
    {
        recreate_private_test_tempdir(tempfile::tempdir()?)
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn private_test_tempdir_in_canonical_parent(parent: &Path) -> io::Result<tempfile::TempDir> {
    recreate_private_test_tempdir(tempfile::tempdir_in(parent.canonicalize()?)?)
}

fn recreate_private_test_tempdir(directory: tempfile::TempDir) -> io::Result<tempfile::TempDir> {
    std::fs::remove_dir(directory.path())?;
    create_private_directory(directory.path())?;
    Ok(directory)
}

/// One bounded protected-file observation. Bytes, identity, the exact
/// identity-bearing token, and the identity-independent access-policy
/// fingerprint come from the same live handle. The pathname is revalidated
/// after the read before this value is returned.
#[derive(Debug)]
pub struct SensitiveFileSnapshot {
    pub bytes: SensitiveFileBytes,
    pub identity: ProtectedFileIdentity,
    pub fingerprint: SecurityMetadataFingerprint,
    pub policy_fingerprint: SecurityPolicyFingerprint,
}

/// Read a bounded regular file through one protected handle and prove after
/// the read that its security metadata is unchanged and the current pathname
/// still names that object.
pub fn read_sensitive_file_snapshot_sync(
    path: &Path,
    max_bytes: usize,
) -> io::Result<SensitiveFileSnapshot> {
    read_sensitive_file_snapshot_sync_with_hook(path, max_bytes, || {})
}

fn read_sensitive_file_snapshot_sync_with_hook(
    path: &Path,
    max_bytes: usize,
    after_open: impl FnOnce(),
) -> io::Result<SensitiveFileSnapshot> {
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|size| size.checked_add(1))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid sensitive file limit")
        })?;
    let protected = open_protected_file(path, ProtectedFileAccess::ReadOnly)?;
    let identity = protected.identity().clone();
    let policy_fingerprint = protected.policy_fingerprint();
    let metadata = protected.file().metadata()?;
    if metadata.len() >= limit {
        return Err(sensitive_size_error());
    }
    after_open();
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    protected.file().take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(sensitive_size_error());
    }
    let fingerprint = protected.revalidate_current_path(path)?;
    Ok(SensitiveFileSnapshot {
        bytes: SensitiveFileBytes(bytes),
        identity,
        fingerprint,
        policy_fingerprint,
    })
}

/// Read a bounded regular file through the shared protected-file backend.
/// Backends reject final links/reparse points, non-regular files, mismatched
/// owners, and unsafe effective-access metadata before reading any bytes.
pub fn read_sensitive_file_sync(path: &Path, max_bytes: usize) -> io::Result<SensitiveFileBytes> {
    Ok(read_sensitive_file_snapshot_sync(path, max_bytes)?.bytes)
}

/// Read a bounded regular non-symlink file synchronously (using `O_NOFOLLOW`
/// where supported) without enforcing strict `0o600` private permissions.
/// Suitable for reading operator-managed configuration files while still
/// rejecting symlinks, Windows reparse points, FIFOs, and oversized inputs.
///
/// On platforms that are neither Unix nor Windows, symlink/reparse checks rely
/// on `symlink_metadata` alone (without an atomic no-follow open flag).
pub fn read_regular_non_symlink_bounded_sync(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|size| size.checked_add(1))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid bounded read limit"))?;
    let sym = std::fs::symlink_metadata(path)?;
    if sym.file_type().is_symlink() || !sym.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path must refer to a regular non-symlink file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path must not refer to a reparse point",
            ));
        }
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW_ANY;
        #[cfg(not(target_os = "macos"))]
        const NOFOLLOW: i32 = libc::O_NOFOLLOW;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    #[cfg(not(any(unix, windows)))]
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened path is a reparse point",
            ));
        }
    }
    if meta.len() >= limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds bounded size limit",
        ));
    }
    Ok(bytes)
}

fn sensitive_size_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "sensitive file exceeds the size limit",
    )
}

#[cfg(all(unix, test))]
fn validate_sensitive_owner(metadata: &std::fs::Metadata, effective_uid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != effective_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sensitive file ownership or permissions are unsafe",
        ));
    }
    Ok(())
}

/// Run a protected snapshot read off the async executor, retaining the
/// metadata observed through the same handle as the bounded bytes.
pub async fn read_sensitive_file_snapshot_async(
    path: &Path,
    max_bytes: usize,
) -> io::Result<SensitiveFileSnapshot> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_sensitive_file_snapshot_sync(&path, max_bytes))
        .await
        .map_err(|_| io::Error::other("sensitive file read could not complete"))?
}

/// Run descriptor checks and bounded file IO off the async executor.
pub async fn read_sensitive_file_async(
    path: &Path,
    max_bytes: usize,
) -> io::Result<SensitiveFileBytes> {
    Ok(read_sensitive_file_snapshot_async(path, max_bytes)
        .await?
        .bytes)
}

/// Read a bounded regular non-secret file (for example, a public TLS
/// certificate PEM) without following a final symbolic link or Windows
/// reparse point.
pub fn read_bounded_regular_file_sync(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|size| size.checked_add(1))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file size limit"))?;
    #[cfg(not(unix))]
    {
        let sym = std::fs::symlink_metadata(path)?;
        if sym.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "path must not be a symbolic link",
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "path must not be a reparse point",
                ));
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "path is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "opened path is a reparse point",
            ));
        }
    }
    if metadata.len() >= limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds the size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds the size limit",
        ));
    }
    Ok(bytes)
}

/// Async wrapper around [`read_bounded_regular_file_sync`].
pub async fn read_bounded_regular_file_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_bounded_regular_file_sync(&path, max_bytes))
        .await
        .map_err(|_| io::Error::other("bounded file read worker failed"))?
}

/// A protected file opened for a **streaming** read: the caller seeks and reads
/// in its own bounded chunks instead of receiving one buffer.
///
/// The protections are [`read_sensitive_file_snapshot_sync`]'s, applied by the
/// same backend open: no final symlink or reparse point, a regular single-link
/// file owned by the effective user in a directory that passes the strict
/// check, and the private access policy. The handle stays open for the whole
/// read, so a pathname replacement cannot redirect it, and
/// [`Self::revalidate`] proves afterwards that the bytes came from the object
/// the path still names.
pub struct SensitiveFileHandle {
    protected: ProtectedFile,
}

impl SensitiveFileHandle {
    /// The opened file, positioned at its start.
    pub fn file(&self) -> &std::fs::File {
        self.protected.file()
    }

    /// The object's length, from the same handle the bytes come from.
    pub fn len(&self) -> io::Result<u64> {
        Ok(self.protected.file().metadata()?.len())
    }

    /// Whether the object is empty, from the same handle.
    pub fn is_empty(&self) -> bool {
        self.len().map(|len| len == 0).unwrap_or(true)
    }

    /// Prove the security metadata is unchanged since the open and that
    /// `path` still names this object; called after reading.
    pub fn revalidate(&self, path: &Path) -> io::Result<()> {
        self.protected.revalidate_current_path(path).map(|_| ())
    }
}

/// Open a protected file for a streaming read, off the async executor.
pub async fn open_sensitive_file_async(path: &Path) -> io::Result<SensitiveFileHandle> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || open_sensitive_file_sync(&path))
        .await
        .map_err(|_| io::Error::other("sensitive file open did not complete"))?
}

/// [`open_sensitive_file_async`] for a caller that is already on a blocking
/// thread (a bounded streaming read runs there as a whole).
pub fn open_sensitive_file_sync(path: &Path) -> io::Result<SensitiveFileHandle> {
    Ok(SensitiveFileHandle {
        protected: open_protected_file(path, ProtectedFileAccess::ReadOnly)?,
    })
}

/// Open (or privately create) a cross-process OS lock file at `lock_path`.
/// Uses read-write access so both Unix `flock` and Windows byte-range locks work.
fn open_protected_lock_file(lock_path: &Path) -> io::Result<std::fs::File> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_directory_tree(parent)?;
    }
    let open = || open_protected_file(lock_path, ProtectedFileAccess::ReadWrite);
    let file = match open() {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_protected_file_for_append(lock_path) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            open()?
        }
        Err(error) => return Err(error),
    };
    Ok(file.into_file())
}

/// Acquire an exclusive cross-process OS lock on `lock_path` (blocking).
/// Dropping the returned `File` releases the lock.
pub fn lock_file_exclusive_sync(lock_path: &Path) -> io::Result<std::fs::File> {
    let file = open_protected_lock_file(lock_path)?;
    file.lock()?;
    Ok(file)
}

/// Attempt to acquire an exclusive cross-process OS lock on `lock_path` without blocking.
/// Returns `Ok(None)` when another handle holds the lock.
pub fn try_lock_file_exclusive_sync(lock_path: &Path) -> io::Result<Option<std::fs::File>> {
    let file = open_protected_lock_file(lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Acquire a shared cross-process OS lock on `lock_path` (blocking).
/// Dropping the returned `File` releases the lock.
pub fn lock_file_shared_sync(lock_path: &Path) -> io::Result<std::fs::File> {
    let file = open_protected_lock_file(lock_path)?;
    file.lock_shared()?;
    Ok(file)
}

/// Attempt to acquire a shared cross-process OS lock on `lock_path` without blocking.
/// Returns `Ok(None)` when another handle holds an exclusive lock.
pub fn try_lock_file_shared_sync(lock_path: &Path) -> io::Result<Option<std::fs::File>> {
    let file = open_protected_lock_file(lock_path)?;
    match file.try_lock_shared() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Read a bounded regular file owned by this user without following symlinks or
/// reparse points. Unlike [`read_sensitive_file_sync`], this tolerates wider
/// initial mode bits (such as an operator's initial `0644`/`0664` config file
/// before the first atomic `0600` rewrite) while still refusing symlinks,
/// non-regular files, and files owned by another user.
pub fn read_non_symlink_owned_file_sync(
    path: &Path,
    max_bytes: usize,
) -> io::Result<SensitiveFileBytes> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to follow symlink for configuration file",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration path is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to follow reparse point for configuration file",
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened configuration path is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if opened_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "opened configuration path is a reparse point",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let effective_uid = unsafe { libc::geteuid() };
        if opened_meta.uid() != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "configuration file is not owned by the current user",
            ));
        }
    }
    let mut bytes = Vec::new();
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let read_limit = limit.saturating_add(1);
    file.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sensitive file exceeds the size limit",
        ));
    }
    Ok(SensitiveFileBytes(zeroize::Zeroizing::new(bytes)))
}

/// Async off-executor wrapper around [`read_non_symlink_owned_file_sync`].
pub async fn read_non_symlink_owned_file_async(
    path: &Path,
    max_bytes: usize,
) -> io::Result<SensitiveFileBytes> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || read_non_symlink_owned_file_sync(&path, max_bytes))
        .await
        .map_err(|_| io::Error::other("non-symlink file read did not complete"))?
}

/// Remove a regular non-symlink file owned by the current user without following
/// symlinks. Returns `Ok(false)` if already absent.
///
/// Legacy pathname helper: checks metadata and then unlinks by pathname, so it
/// does not hold a pinned-parent handle or identity check across the gap. For
/// secret or security-critical files, prefer [`remove_protected_file_if_identity`].
pub fn remove_non_symlink_owned_file_sync(path: &Path) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to remove symlink as regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to remove reparse point as regular file",
            ));
        }
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to remove non-regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let effective_uid = unsafe { libc::geteuid() };
        if meta.uid() != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to remove file owned by another user",
            ));
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => {
            let _ = sync_protected_parent_sync(path);
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Async off-executor wrapper around [`remove_non_symlink_owned_file_sync`].
pub async fn remove_non_symlink_owned_file_async(path: &Path) -> io::Result<bool> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || remove_non_symlink_owned_file_sync(&path))
        .await
        .map_err(|_| io::Error::other("non-symlink file removal did not complete"))?
}

/// Quarantine a corrupt regular non-symlink file by renaming it to `quarantine_path`
/// and syncing the parent directory. Refuses symlinks and non-regular files.
///
/// Legacy pathname helper: checks metadata and then renames by pathname without
/// a pinned-parent handle or identity check across the gap. Use only for
/// operator-owned non-secret recovery workflows where the parent directory is
/// already trusted.
pub fn quarantine_non_symlink_file_sync(path: &Path, quarantine_path: &Path) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to quarantine symlink or non-regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to quarantine reparse point as regular file",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let effective_uid = unsafe { libc::geteuid() };
        if meta.uid() != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to quarantine file owned by another user",
            ));
        }
    }
    std::fs::rename(path, quarantine_path)?;
    let _ = sync_protected_parent_sync(quarantine_path);
    Ok(true)
}

/// Atomically write `content` to `dest` through the shared protected-file
/// backend, preserving whether a returned error happened before or after the
/// destination was replaced. A post-replacement parent-flush error still
/// registers the bytes that became current.
pub async fn write_sensitive_file_async_with_outcome(
    dest: &Path,
    content: &[u8],
) -> Result<(), ProtectedReplaceError> {
    write_sensitive_file_async_with_token(dest, content)
        .await
        .map(|_| ())
}

/// Return the exact metadata token from the protected replacement handle.
/// Callers can bind a subsequent snapshot to their own atomic write without
/// adopting a different same-content object. Expected-write registration and
/// post-replacement error semantics match the unit-returning wrapper.
pub async fn write_sensitive_file_async_with_token(
    dest: &Path,
    content: &[u8],
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    write_sensitive_file_with_kind(dest, content, WriteKind::Generic).await
}

/// Persist a configuration document when only part of its runtime state is
/// updated by the caller. The watcher may trust the replacement's metadata,
/// but must admit its contents against the last fully published configuration.
pub async fn write_config_file_only(
    dest: &Path,
    content: &[u8],
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    write_sensitive_file_with_kind(dest, content, WriteKind::FileOnly).await
}

async fn write_sensitive_file_with_kind(
    dest: &Path,
    content: &[u8],
    kind: WriteKind,
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    let result = protected::write_protected_file_async_with_token(dest, content).await;
    if let Some(fingerprint) = match &result {
        Ok(fingerprint) => Some(*fingerprint),
        Err(error) => error.security_fingerprint(),
    } {
        register_hash_only_write(dest, content, fingerprint, kind);
    }
    result
}

/// Atomically write `content` to `dest` through the shared protected-file
/// backend, returning filesystem errors without exposing the replacement
/// outcome. Use [`write_sensitive_file_async_with_outcome`] when the caller
/// must distinguish an error before replacement from uncertain durability
/// after replacement.
pub async fn write_sensitive_file_async(dest: &Path, content: &[u8]) -> io::Result<()> {
    write_sensitive_file_async_with_outcome(dest, content)
        .await
        .map_err(|error| error.into_parts().1)
}

/// Atomically create a protected sensitive file only when its destination is
/// absent. If another writer owns the destination, its object and bytes are
/// left untouched. Only an object installed by this call is registered as an
/// expected write.
pub async fn create_sensitive_file_if_absent_async(
    dest: &Path,
    content: &[u8],
) -> Result<ProtectedCreateOutcome, ProtectedCreateError> {
    let result = protected::create_protected_file_if_absent_async_with_completion(
        dest,
        content,
        |destination, completed_content, result| match result {
            Ok(protected::ProtectedCreateTokenOutcome::Created(fingerprint)) => {
                register_expected_write(destination, completed_content, *fingerprint);
            }
            Err(error) if error.state() == ProtectedCreateState::Created => {
                if let Some(fingerprint) = error.security_fingerprint() {
                    register_expected_write(destination, completed_content, fingerprint);
                }
            }
            Ok(protected::ProtectedCreateTokenOutcome::AlreadyExists) | Err(_) => {}
        },
    )
    .await;
    match result {
        Ok(protected::ProtectedCreateTokenOutcome::Created(_)) => {
            Ok(ProtectedCreateOutcome::Created)
        }
        Ok(protected::ProtectedCreateTokenOutcome::AlreadyExists) => {
            Ok(ProtectedCreateOutcome::AlreadyExists)
        }
        Err(error) => Err(error),
    }
}

/// A receipt for a config write that has reached durable storage but has not
/// yet been published to the running proxy state. The proxy must call
/// [`complete_sensitive_file_write`] only after publication succeeds. Keeping
/// this separate from the generic expected-write registry prevents a durable
/// rename followed by a failed publication from looking like a completed
/// runtime change to the file watcher.
#[derive(Debug)]
pub struct SensitiveFileWriteReceipt {
    dest: std::path::PathBuf,
    hash: String,
    generation: u64,
}

/// Maximum raw configuration document retained by the completion-aware
/// registry. This matches the proxy's bounded protected-file read ceiling.
pub const MAX_TRACKED_CONFIG_BYTES: usize = 1024 * 1024;

/// Atomically write a config document and return a pending publication
/// receipt. The raw bytes are retained in a bounded, zeroizing registry entry
/// so the watcher can recover a trusted baseline if an external writer
/// replaces this document before the watcher observes it. This API is for the
/// config publication path only; generic sensitive writes continue to retain
/// hashes and never raw content.
pub async fn write_sensitive_file_async_pending(
    dest: &Path,
    content: &[u8],
) -> io::Result<SensitiveFileWriteReceipt> {
    ensure_tracked_config_size(content)?;
    match protected::write_protected_file_async_with_token(dest, content).await {
        Ok(fingerprint) => Ok(register_pending_write(dest, content, fingerprint)),
        Err(error) => {
            if error.was_replaced()
                && let Some(fingerprint) = error.security_fingerprint()
            {
                // The durable namespace change is known even though parent
                // durability failed. Keep it pending so the watcher can retry
                // publication without treating this exact object as external.
                let _ = register_pending_write(dest, content, fingerprint);
            }
            Err(error.into_parts().1)
        }
    }
}

/// Register one already-observed config snapshot as pending runtime
/// publication without replacing its pathname. The watcher calls this only
/// after its policy gate accepts those exact bytes; the receipt binds the
/// bytes to the snapshot's identity-bearing security fingerprint. Publication must call
/// [`pending_sensitive_file_write_is_current`] immediately before and after
/// updating runtime state, then complete the receipt only after success.
pub fn register_pending_sensitive_file_snapshot(
    dest: &Path,
    snapshot: &SensitiveFileSnapshot,
) -> io::Result<SensitiveFileWriteReceipt> {
    ensure_tracked_config_size(snapshot.bytes.as_slice())?;
    Ok(register_pending_write(
        dest,
        snapshot.bytes.as_slice(),
        snapshot.fingerprint,
    ))
}

/// Synchronous variant of [`write_sensitive_file_async`].
pub fn write_sensitive_file_sync(dest: &Path, content: &[u8]) -> io::Result<()> {
    match protected::write_protected_file_sync_with_token(dest, content) {
        Ok(fingerprint) => {
            register_expected_write(dest, content, fingerprint);
            Ok(())
        }
        Err(error) => {
            if error.was_replaced()
                && let Some(fingerprint) = error.security_fingerprint()
            {
                register_expected_write(dest, content, fingerprint);
            }
            Err(error.into_parts().1)
        }
    }
}

/// Synchronous tracked writer used by deterministic proxy tests and other
/// in-process callers that can complete publication immediately.
pub fn write_sensitive_file_sync_tracked(dest: &Path, content: &[u8]) -> io::Result<()> {
    ensure_tracked_config_size(content)?;
    match protected::write_protected_file_sync_with_token(dest, content) {
        Ok(fingerprint) => {
            let receipt = register_pending_write(dest, content, fingerprint);
            complete_sensitive_file_write(&receipt);
            Ok(())
        }
        Err(error) => {
            if error.was_replaced()
                && let Some(fingerprint) = error.security_fingerprint()
            {
                let _ = register_pending_write(dest, content, fingerprint);
            }
            Err(error.into_parts().1)
        }
    }
}

/// Process-global registry of canonical writes, keyed by destination path.
/// Every entry binds content to the replacement handle's security fingerprint.
/// Generic hash-only writes expire after [`EXPECTED_WRITE_TTL`]; tracked config
/// writes retain their zeroizing raw document until observation, same-path
/// supersession, or bounded-capacity eviction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Generic,
    FileOnly,
    Removed,
    Pending,
    Completed,
}

struct WriteEntry {
    hash: String,
    security_fingerprint: SecurityMetadataFingerprint,
    at: std::time::Instant,
    generation: u64,
    kind: WriteKind,
    // At most one unobserved, fully published predecessor per destination.
    prior_applied: Option<SensitiveFileBytes>,
    tracked_content: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl Drop for WriteEntry {
    fn drop(&mut self) {
        if let Some(content) = self.tracked_content.as_mut() {
            // Zeroizing also performs this on drop; clear the initialized
            // bytes explicitly before releasing a superseded/consumed entry
            // so the lifetime contract is visible at this registry boundary.
            let bytes = content.as_mut_slice();
            zeroize::Zeroize::zeroize(bytes);
            #[cfg(test)]
            record_tracked_entry_zeroization(self.generation, bytes.iter().all(|byte| *byte == 0));
        }
    }
}

#[cfg(test)]
fn tracked_entry_zeroization_watch()
-> &'static std::sync::Mutex<std::collections::HashMap<u64, bool>> {
    static WATCH: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u64, bool>>> =
        std::sync::OnceLock::new();
    WATCH.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
fn watch_tracked_entry_zeroization(generation: u64) {
    tracked_entry_zeroization_watch()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .insert(generation, false);
}

#[cfg(test)]
fn record_tracked_entry_zeroization(generation: u64, zeroized: bool) {
    let mut watch = tracked_entry_zeroization_watch()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(result) = watch.get_mut(&generation) {
        *result = zeroized;
    }
}

#[cfg(test)]
fn take_tracked_entry_zeroization(generation: u64) -> Option<bool> {
    tracked_entry_zeroization_watch()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(&generation)
}

struct WriteRegistry {
    expected: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, WriteEntry>>,
    capacity: usize,
}

/// How long a generic hash-only canonical write suppresses a matching observation.
const EXPECTED_WRITE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

fn generic_entry_is_expired(entry: &WriteEntry) -> bool {
    entry.kind == WriteKind::Generic && entry.at.elapsed() > EXPECTED_WRITE_TTL
}

impl WriteRegistry {
    fn new(capacity: usize) -> Self {
        Self {
            expected: std::sync::Mutex::new(std::collections::HashMap::new()),
            capacity,
        }
    }

    fn register(&self, dest: &Path, mut entry: WriteEntry) {
        let mut map = self.expected.lock().unwrap_or_else(|e| e.into_inner());
        // Generic hash-only registrations are meaningful only inside the
        // watcher suppression window. Tracked config entries carry the
        // reconciliation document and must survive until observed or evicted
        // by the bounded registry policy.
        map.retain(|_, existing| !generic_entry_is_expired(existing));
        if let Some(existing) = map.get_mut(dest) {
            // A generic hash-only writer must not displace a tracked config
            // publication. The tracked entry is needed to recover its raw
            // baseline if another writer replaces the file before polling.
            if existing.kind != WriteKind::Generic && entry.kind == WriteKind::Generic {
                return;
            }
            if entry.kind != WriteKind::Generic {
                entry.prior_applied = if existing.kind == WriteKind::Completed {
                    existing.tracked_content.take().map(SensitiveFileBytes)
                } else {
                    existing.prior_applied.take()
                };
            }
        } else if map.len() >= self.capacity {
            // Prefer evicting a generic hash-only entry. If all entries are
            // tracked, a generic registration is dropped rather than
            // evicting a tracked publication; a tracked registration may
            // evict the oldest tracked entry only when the bounded capacity
            // itself is exhausted by tracked documents.
            let generic_victim = map
                .iter()
                .filter(|(_, existing)| existing.kind == WriteKind::Generic)
                .min_by_key(|(_, existing)| existing.at)
                .map(|(path, _)| path.clone());
            if let Some(victim) = generic_victim {
                map.remove(&victim);
            } else if entry.kind == WriteKind::Generic {
                return;
            } else if let Some(victim) = map
                .iter()
                .min_by_key(|(_, existing)| existing.at)
                .map(|(path, _)| path.clone())
            {
                map.remove(&victim);
            }
        }
        map.insert(dest.to_path_buf(), entry);
    }

    fn matches(
        &self,
        dest: &Path,
        hash: String,
        security_fingerprint: SecurityMetadataFingerprint,
    ) -> bool {
        let mut map = self.expected.lock().unwrap_or_else(|e| e.into_inner());
        // This generic suppression path has no authority over tracked config
        // content. Leave that entry for the watcher classification API.
        if map
            .get(dest)
            .is_some_and(|entry| entry.kind != WriteKind::Generic)
        {
            return false;
        }
        match map.get(dest) {
            Some(entry) if entry.hash == hash => {
                if entry.security_fingerprint != security_fingerprint {
                    map.remove(dest); // matching bytes on another object are not an own write
                    return false;
                }
                let fresh = entry.at.elapsed() <= EXPECTED_WRITE_TTL;
                map.remove(dest); // consume: one registration, one suppression
                fresh
            }
            Some(_) => {
                map.remove(dest); // different content: the entry is spent
                false
            }
            None => false,
        }
    }
}

fn write_registry() -> &'static WriteRegistry {
    static REGISTRY: std::sync::OnceLock<WriteRegistry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| WriteRegistry::new(64))
}

/// True when path, content and the opened-object/security fingerprint match a
/// completed generic hash-only write. The check consumes the registration, so
/// a later observation cannot reuse the same authorization. Tracked config
/// writes are reserved for `observe_tracked_write` and cannot be consumed here.
pub fn is_expected_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> bool {
    write_registry().matches(dest, content_hash(content), security_fingerprint)
}

/// Result of observing a config document against the completion-aware write
/// registry. Pending entries are retained for a current-content observation so
/// a watcher pass can retry publication; entries for content replaced by an
/// external writer are consumed exactly once, with the original pending
/// object's security fingerprint returned for drift classification.
#[derive(Debug)]
pub enum TrackedWriteObservation {
    /// Rollback restored an absent pathname after an earlier full publication.
    /// No identity from the removed object can describe a later recreation.
    AppliedBeforeRemoval(SensitiveFileBytes),
    /// The process installed this object without applying the full document.
    /// Only a completed predecessor can advance the watcher's raw baseline.
    FileOnly {
        content_matches: bool,
        prior_applied: Option<SensitiveFileBytes>,
        security_fingerprint: SecurityMetadataFingerprint,
    },
    CompletedCurrent,
    PendingCurrent(SensitiveFileWriteReceipt),
    CompletedPrevious {
        content: SensitiveFileBytes,
        security_fingerprint: SecurityMetadataFingerprint,
    },
    PendingPrevious {
        security_fingerprint: SecurityMetadataFingerprint,
    },
    /// The bytes still match a registered tracked write, but the current
    /// opened object or its security metadata does not.
    TokenMismatch,
    None,
}

/// Observe a tracked config write without treating a pending durable rename
/// as a completed runtime publication.
pub fn observe_tracked_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> TrackedWriteObservation {
    let hash = content_hash(content);
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get(dest) else {
        return TrackedWriteObservation::None;
    };
    if generic_entry_is_expired(entry) {
        map.remove(dest);
        return TrackedWriteObservation::None;
    }
    if entry.kind == WriteKind::Removed {
        return map
            .remove(dest)
            .and_then(|mut entry| entry.prior_applied.take())
            .map_or(
                TrackedWriteObservation::None,
                TrackedWriteObservation::AppliedBeforeRemoval,
            );
    }
    if entry.kind == WriteKind::FileOnly {
        let mut entry = map.remove(dest).expect("registry entry exists");
        return TrackedWriteObservation::FileOnly {
            content_matches: entry.hash == hash,
            prior_applied: entry.prior_applied.take(),
            security_fingerprint: entry.security_fingerprint,
        };
    }
    if entry.hash == hash {
        if entry.security_fingerprint != security_fingerprint {
            map.remove(dest);
            return TrackedWriteObservation::TokenMismatch;
        }
        if entry.kind != WriteKind::Pending {
            if entry.tracked_content.is_some() {
                map.remove(dest);
                TrackedWriteObservation::CompletedCurrent
            } else {
                // Generic sensitive writes retain only a hash and are
                // consumed by `is_expected_write` below the watcher path.
                TrackedWriteObservation::None
            }
        } else {
            TrackedWriteObservation::PendingCurrent(SensitiveFileWriteReceipt {
                dest: dest.to_owned(),
                hash: entry.hash.clone(),
                generation: entry.generation,
            })
        }
    } else {
        let mut entry = map.remove(dest).expect("registry entry exists");
        if entry.kind != WriteKind::Pending {
            match entry.tracked_content.take() {
                Some(content) => TrackedWriteObservation::CompletedPrevious {
                    content: SensitiveFileBytes(content),
                    security_fingerprint: entry.security_fingerprint,
                },
                None => TrackedWriteObservation::None,
            }
        } else {
            TrackedWriteObservation::PendingPrevious {
                security_fingerprint: entry.security_fingerprint,
            }
        }
    }
}

/// Re-open and revalidate the exact pending tracked write represented by this
/// receipt. This performs no completion or consumption. It is used before and
/// after runtime publication when the durable bytes already exist, so recovery
/// never needs to replace the pathname and erase intervening tamper evidence.
pub fn pending_sensitive_file_write_is_current(
    receipt: &SensitiveFileWriteReceipt,
) -> io::Result<bool> {
    let snapshot = read_sensitive_file_snapshot_sync(&receipt.dest, MAX_TRACKED_CONFIG_BYTES)?;
    let hash = content_hash(snapshot.bytes.as_slice());
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get(&receipt.dest) else {
        return Ok(false);
    };
    if generic_entry_is_expired(entry) {
        map.remove(&receipt.dest);
        return Ok(false);
    }
    Ok(entry.kind == WriteKind::Pending
        && entry.generation == receipt.generation
        && entry.hash == receipt.hash
        && entry.hash == hash
        && entry.security_fingerprint == snapshot.fingerprint
        && entry
            .tracked_content
            .as_ref()
            .is_some_and(|tracked| tracked.as_slice() == snapshot.bytes.as_slice()))
}

/// True when `snapshot` (observed at `dest`) matches the exact still-pending
/// tracked write entry referenced by `receipt`. Performs no I/O or mutation.
pub fn pending_sensitive_file_write_matches_snapshot(
    receipt: &SensitiveFileWriteReceipt,
    dest: &Path,
    snapshot: &SensitiveFileSnapshot,
) -> bool {
    if receipt.dest != dest {
        return false;
    }
    let hash = content_hash(snapshot.bytes.as_slice());
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get(&receipt.dest) else {
        return false;
    };
    if generic_entry_is_expired(entry) {
        map.remove(&receipt.dest);
        return false;
    }
    entry.kind == WriteKind::Pending
        && entry.generation == receipt.generation
        && entry.hash == receipt.hash
        && entry.hash == hash
        && entry.security_fingerprint == snapshot.fingerprint
        && entry
            .tracked_content
            .as_ref()
            .is_some_and(|tracked| tracked.as_slice() == snapshot.bytes.as_slice())
}

/// Mark the tracked entry completed and return its content SHA-256 hex digest.
/// Returns `Ok(None)` if the destination changed or was superseded before
/// completion.
pub fn complete_current_sensitive_file_write(
    receipt: &SensitiveFileWriteReceipt,
) -> io::Result<Option<String>> {
    let snapshot = read_sensitive_file_snapshot_sync(&receipt.dest, MAX_TRACKED_CONFIG_BYTES)?;
    let hash = content_hash(snapshot.bytes.as_slice());
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get_mut(&receipt.dest) else {
        return Ok(None);
    };
    if generic_entry_is_expired(entry) {
        map.remove(&receipt.dest);
        return Ok(None);
    }
    if entry.kind == WriteKind::Pending
        && entry.generation == receipt.generation
        && entry.hash == receipt.hash
        && entry.hash == hash
        && entry.security_fingerprint == snapshot.fingerprint
        && entry
            .tracked_content
            .as_ref()
            .is_some_and(|tracked| tracked.as_slice() == snapshot.bytes.as_slice())
    {
        entry.kind = WriteKind::Completed;
        entry.prior_applied = None;
        Ok(Some(hash))
    } else {
        Ok(None)
    }
}

/// Return whether the current bytes have an unobserved tracked write. The
/// watcher uses this alongside its content hash fast path so a failed
/// publication is retried even when the durable document is byte-for-byte
/// identical to the last document it observed, and a trusted write followed
/// immediately by an external restore cannot be missed.
pub fn tracked_write_needs_observation(dest: &Path) -> bool {
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get(dest) else {
        return false;
    };
    if generic_entry_is_expired(entry) {
        map.remove(dest);
        return false;
    }
    entry.kind != WriteKind::Generic
}

/// True when the current protected snapshot is the exact object and content
/// of a still-pending tracked write. This is a classification query only: it
/// neither completes nor consumes the entry, and therefore cannot advance a
/// watcher baseline after runtime publication failed.
pub fn is_pending_tracked_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> bool {
    tracked_write_kind(dest, content, security_fingerprint) == Some(WriteKind::Pending)
}

/// Whether the config content pass still owns the receipt for this exact
/// protected object. A tamper scan must leave that receipt for the content pass.
pub fn has_matching_tracked_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> bool {
    tracked_write_kind(dest, content, security_fingerprint).is_some()
}

fn tracked_write_kind(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> Option<WriteKind> {
    let hash = content_hash(content);
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let entry = map.get(dest)?;
    if generic_entry_is_expired(entry) {
        map.remove(dest);
        return None;
    }
    (entry.hash == hash
        && entry.security_fingerprint == security_fingerprint
        && !matches!(entry.kind, WriteKind::Generic | WriteKind::Removed)
        && entry
            .tracked_content
            .as_ref()
            .is_none_or(|tracked| tracked.as_slice() == content))
    .then_some(entry.kind)
}

/// SHA-256 digest: a canonical write registration must not be forgeable
/// by collision-crafted content (an attacker who can write the file could
/// otherwise suppress tamper detection with a colliding hash).
fn content_hash(content: &[u8]) -> String {
    // Sha256 hex via the same helper the proxy crate uses; core has no auth
    // module, so implement directly.
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(content);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn register_expected_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) {
    register_hash_only_write(dest, content, security_fingerprint, WriteKind::Generic)
}

fn register_hash_only_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
    kind: WriteKind,
) {
    write_registry().register(
        dest,
        WriteEntry {
            hash: content_hash(content),
            security_fingerprint,
            at: std::time::Instant::now(),
            generation: next_write_generation(),
            kind,
            prior_applied: None,
            tracked_content: None,
        },
    );
}

fn register_pending_write(
    dest: &Path,
    content: &[u8],
    security_fingerprint: SecurityMetadataFingerprint,
) -> SensitiveFileWriteReceipt {
    let hash = content_hash(content);
    let generation = next_write_generation();
    write_registry().register(
        dest,
        WriteEntry {
            hash: hash.clone(),
            security_fingerprint,
            at: std::time::Instant::now(),
            generation,
            kind: WriteKind::Pending,
            prior_applied: None,
            tracked_content: Some(zeroize::Zeroizing::new(content.to_vec())),
        },
    );
    SensitiveFileWriteReceipt {
        dest: dest.to_path_buf(),
        hash,
        generation,
    }
}

fn next_write_generation() -> u64 {
    static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Complete a pending config write after the running state has been fully
/// published. A stale or superseded receipt is intentionally a no-op: the
/// newer registry entry remains authoritative for the watcher.
pub fn complete_sensitive_file_write(receipt: &SensitiveFileWriteReceipt) {
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get_mut(&receipt.dest) else {
        return;
    };
    if entry.hash == receipt.hash
        && entry.generation == receipt.generation
        && entry.tracked_content.is_some()
    {
        entry.kind = WriteKind::Completed;
        entry.prior_applied = None;
    }
}

/// Roll back an unsuccessful publication under its config writer lock.
/// A protected snapshot and generation check preserve a superseding write
/// detected before native replacement. The restored document must pass ordinary
/// watcher admission, even when its bytes came from an existing backup.
pub fn rollback_pending_config_write(
    receipt: &SensitiveFileWriteReceipt,
    prior: Option<&[u8]>,
) -> io::Result<()> {
    let registry = &write_registry().expected;
    let fingerprint = {
        let mut map = registry.lock().unwrap_or_else(|error| error.into_inner());
        let Some(entry) = map.get_mut(&receipt.dest) else {
            return Ok(());
        };
        if entry.generation != receipt.generation || entry.kind != WriteKind::Pending {
            return Ok(());
        }
        // Withdraw this generation's authorization even if restoration fails.
        entry.kind = WriteKind::FileOnly;
        entry.tracked_content = None;
        entry.security_fingerprint
    };
    let current_candidate = || {
        let snapshot = read_sensitive_file_snapshot_sync(&receipt.dest, MAX_TRACKED_CONFIG_BYTES)?;
        if snapshot.fingerprint != fingerprint
            || content_hash(snapshot.bytes.as_slice()) != receipt.hash
        {
            return Err(io::Error::other("configuration changed before rollback"));
        }
        if registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&receipt.dest)
            .is_none_or(|entry| entry.generation != receipt.generation)
        {
            return Err(io::Error::other("configuration publication was superseded"));
        }
        Ok(snapshot.identity)
    };
    if let Some(prior) = prior {
        let result = protected::write_protected_file_sync_if_current(&receipt.dest, prior, || {
            current_candidate().map(|_| ())
        });
        let token = match &result {
            Ok(fingerprint) => Some(*fingerprint),
            Err(error) => error.security_fingerprint(),
        };
        if let Some(token) = token {
            let mut map = registry.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(entry) = map.get_mut(&receipt.dest)
                && entry.generation == receipt.generation
            {
                entry.security_fingerprint = token;
                entry.hash = content_hash(prior);
            }
        }
        result.map(|_| ()).map_err(|error| error.into_parts().1)
    } else {
        match current_candidate() {
            Ok(identity) => {
                remove_protected_file_if_identity(&receipt.dest, &identity)
                    .map_err(|error| error.into_parts().1)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut map = registry.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = map.get_mut(&receipt.dest)
            && entry.generation == receipt.generation
        {
            if entry.prior_applied.is_some() {
                entry.kind = WriteKind::Removed;
            } else {
                map.remove(&receipt.dest);
            }
        }
        Ok(())
    }
}

/// Deterministically age one registry entry beyond the generic suppression
/// TTL for cross-crate tests. This is compiled only with debug assertions and
/// never changes content, generation, completion, or security identity.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn age_sensitive_file_write_for_test(dest: &Path) -> bool {
    let mut map = write_registry()
        .expected
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(entry) = map.get_mut(dest) else {
        return false;
    };
    entry.at = std::time::Instant::now() - EXPECTED_WRITE_TTL - std::time::Duration::from_secs(1);
    true
}

fn ensure_tracked_config_size(content: &[u8]) -> io::Result<()> {
    if content.len() > MAX_TRACKED_CONFIG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tracked configuration exceeds the maximum size",
        ));
    }
    Ok(())
}

#[cfg(all(unix, test))]
fn create_write_sync_enforce_sync(temp_path: &Path, content: &[u8]) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::fs::PermissionsExt;

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(temp_path)?;
    file.write_all(content)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    // Enforce 0600 before rename. On failure, caller removes temp.
    std::fs::set_permissions(temp_path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(all(unix, test))]
async fn create_write_sync_enforce_async(temp_path: &Path, content: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncWriteExt;

    let mut file = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(temp_path)
        .await?;
    file.write_all(content).await?;
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    // Enforce 0600 before rename. On failure, caller removes temp.
    tokio::fs::set_permissions(temp_path, std::fs::Permissions::from_mode(0o600)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir as RawTempDir;

    struct TempDir {
        _owner: RawTempDir,
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> io::Result<Self> {
            #[cfg(target_os = "macos")]
            let owner = private_test_tempdir()?;
            #[cfg(not(target_os = "macos"))]
            let owner = RawTempDir::new()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(owner.path(), fs::Permissions::from_mode(0o700))?;
            }
            let path = owner.path().join("protected-test-data");
            create_private_directory(&path)?;
            Ok(Self {
                _owner: owner,
                path,
            })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_fixture_parent_alias_resolves_without_weakening_protected_paths() {
        use std::os::unix::fs::symlink;

        let parent = private_test_tempdir_in_canonical_parent(&std::env::temp_dir()).unwrap();
        let target = parent.path().join("private-parent");
        create_private_directory(&target).unwrap();
        let alias = parent.path().join("alias");
        symlink(&target, &alias).unwrap();

        assert!(create_private_directory(&alias.join("direct-child")).is_err());
        assert!(!target.join("direct-child").exists());
        let directory = private_test_tempdir_in_canonical_parent(&alias).unwrap();
        assert_eq!(directory.path().parent(), Some(target.as_path()));
        validate_existing_private_directory(directory.path()).unwrap();
        let file = directory.path().join("fixture.json");
        write_sensitive_file_sync(&file, b"synthetic fixture").unwrap();
        assert_eq!(
            read_sensitive_file_sync(&file, 32).unwrap().as_slice(),
            b"synthetic fixture"
        );
        assert!(validate_existing_private_directory(&alias).is_err());
        drop(directory);
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert!(
            fs::symlink_metadata(&alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_private_fixture_uses_canonical_os_temp_parent() {
        let directory = private_test_tempdir().unwrap();
        let expected_parent = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(directory.path().parent(), Some(expected_parent.as_path()));
        validate_existing_private_directory(directory.path()).unwrap();
    }

    #[tokio::test]
    async fn bounded_private_reads_preserve_bytes_and_redact_debug() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("credential-canary.json");
        let secret = b"\0secret canary\n\xff";
        write_sensitive_file_sync(&path, secret).unwrap();
        let bytes = read_sensitive_file_sync(&path, secret.len()).unwrap();
        assert_eq!(bytes.as_slice(), secret);
        assert_eq!(format!("{bytes:?}"), "SensitiveFileBytes([REDACTED])");
        assert_eq!(
            read_sensitive_file_async(&path, secret.len())
                .await
                .unwrap()
                .as_slice(),
            secret
        );
        let error = read_sensitive_file_sync(&path, secret.len() - 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("canary"));
        assert_eq!(
            read_sensitive_file_sync(&dir.path().join("missing"), 10)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn protected_snapshot_rejects_metadata_or_path_drift_after_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("snapshot-race.secret");
        write_sensitive_file_sync(&path, b"stable bytes").unwrap();

        let metadata_error = read_sensitive_file_snapshot_sync_with_hook(&path, 64, || {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        })
        .expect_err("metadata drift after open must invalidate the snapshot");
        assert_eq!(metadata_error.kind(), io::ErrorKind::PermissionDenied);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let displaced = dir.path().join("snapshot-race.displaced");
        let path_error = read_sensitive_file_snapshot_sync_with_hook(&path, 64, || {
            fs::rename(&path, &displaced).unwrap();
            fs::write(&path, b"stable bytes").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        })
        .expect_err("pathname replacement after open must invalidate the snapshot");
        assert_eq!(path_error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn private_reader_rejects_unsafe_permissions_wrong_owner_symlinks_and_special_files() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        #[cfg(target_os = "macos")]
        let dir = private_test_tempdir().unwrap();
        #[cfg(not(target_os = "macos"))]
        let dir = tempfile::TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("private");
        write_sensitive_file_sync(&path, b"canary").unwrap();
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(
            validate_sensitive_owner(&metadata, metadata.uid().wrapping_add(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        for mode in [0o640, 0o604, 0o660, 0o644] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                read_sensitive_file_sync(&path, 64).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let linked = dir.path().join("linked");
        symlink(&path, &linked).unwrap();
        assert!(read_sensitive_file_sync(&linked, 64).is_err());
        assert!(read_sensitive_file_sync(dir.path(), 64).is_err());
        let fifo = dir.path().join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the NUL-terminated path points to our owned temporary directory.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(read_sensitive_file_sync(&fifo, 64));
        });
        assert!(
            received
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("FIFO read must never block")
                .is_err()
        );
    }

    #[test]
    fn atomic_replacement_changes_exact_token_but_preserves_equivalent_access_policy() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy-token-replacement.json");
        write_sensitive_file_sync(&path, b"before").unwrap();
        let before = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();

        // The protected writer creates a unique same-directory temporary and
        // replaces the existing object. Its owner and access policy remain
        // equivalent, while the identity-bearing receipt token must change.
        write_sensitive_file_sync(&path, b"after").unwrap();
        let after = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
        assert_ne!(before.identity, after.identity);
        assert_ne!(before.fingerprint, after.fingerprint);
        assert_eq!(before.policy_fingerprint, after.policy_fingerprint);
    }

    #[cfg(unix)]
    #[test]
    fn accepted_unix_mode_drift_changes_policy_and_exact_fingerprints() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy-token-mode.json");
        write_sensitive_file_sync(&path, b"mode fixture").unwrap();
        let baseline = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let changed = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
        assert_eq!(baseline.identity, changed.identity);
        assert_ne!(baseline.fingerprint, changed.fingerprint);
        assert_ne!(baseline.policy_fingerprint, changed.policy_fingerprint);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let restored = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
        assert_eq!(baseline.policy_fingerprint, restored.policy_fingerprint);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn async_create_new_fails_on_exact_temp_collision() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let temp_path = dir.path().join(".exact_collision.json.canary.tmp");
        let canary = b"canary_content";
        fs::write(&temp_path, canary).unwrap();
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600)).unwrap();

        let result = create_write_sync_enforce_async(&temp_path, b"new_data").await;
        assert!(
            result.is_err(),
            "create_write_sync_enforce_async must fail on pre-existing temp"
        );
        if let Err(e) = &result {
            assert!(
                e.kind() == std::io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(17),
                "expected AlreadyExists error, got: {e}"
            );
        }

        let after = fs::read(&temp_path).unwrap();
        assert_eq!(
            after, canary,
            "canary content must be unchanged after collision"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sync_create_new_fails_on_exact_temp_collision() {
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let temp_path = dir.path().join(".exact_collision_sync.json.canary.tmp");
        let canary = b"canary_content_sync";
        fs::write(&temp_path, canary).unwrap();
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600)).unwrap();

        let result = create_write_sync_enforce_sync(&temp_path, b"new_data");
        assert!(
            result.is_err(),
            "create_write_sync_enforce_sync must fail on pre-existing temp"
        );
        if let Err(e) = &result {
            assert!(
                e.kind() == std::io::ErrorKind::AlreadyExists || e.raw_os_error() == Some(17),
                "expected AlreadyExists error, got: {e}"
            );
        }

        let after = fs::read(&temp_path).unwrap();
        assert_eq!(
            after, canary,
            "canary content must be unchanged after collision"
        );
    }

    #[tokio::test]
    async fn stale_same_hash_receipt_cannot_complete_newer_registration() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("same-hash-config.json");
        let content = br#"{"version":"same"}"#;

        let first = write_sensitive_file_async_pending(&path, content)
            .await
            .unwrap();
        let second = write_sensitive_file_async_pending(&path, content)
            .await
            .unwrap();
        let fingerprint = security_metadata_fingerprint(&path).unwrap();

        complete_sensitive_file_write(&first);
        assert!(matches!(
            observe_tracked_write(&path, content, fingerprint),
            TrackedWriteObservation::PendingCurrent(_)
        ));

        complete_sensitive_file_write(&second);
        assert!(matches!(
            observe_tracked_write(&path, content, fingerprint),
            TrackedWriteObservation::CompletedCurrent
        ));
    }

    #[tokio::test]
    async fn completed_previous_observation_retains_exact_object_token() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("completed-previous-same-token.json");
        let completed = br#"{"version":"completed"}"#;
        let restored = br#"{"version":"restored"}"#;
        let receipt = write_sensitive_file_async_pending(&path, completed)
            .await
            .unwrap();
        let completed_token = security_metadata_fingerprint(&path).unwrap();
        complete_sensitive_file_write(&receipt);

        fs::write(&path, restored).unwrap();
        let current_token = security_metadata_fingerprint(&path).unwrap();
        assert_eq!(current_token, completed_token);

        let observation = observe_tracked_write(&path, restored, current_token);
        match observation {
            TrackedWriteObservation::CompletedPrevious {
                content,
                security_fingerprint,
            } => {
                assert_eq!(content.as_slice(), completed);
                assert_eq!(security_fingerprint, completed_token);
                assert_eq!(security_fingerprint, current_token);
            }
            other => panic!("expected completed prior bytes with their token, got {other:?}"),
        }
        assert!(matches!(
            observe_tracked_write(&path, restored, current_token),
            TrackedWriteObservation::None
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn completed_previous_observation_retains_token_after_accepted_mode_drift() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("completed-previous-changed-token.json");
        let completed = br#"{"version":"completed"}"#;
        let restored = br#"{"version":"restored"}"#;
        let receipt = write_sensitive_file_async_pending(&path, completed)
            .await
            .unwrap();
        let completed_token = security_metadata_fingerprint(&path).unwrap();
        complete_sensitive_file_write(&receipt);

        fs::write(&path, restored).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let current_token = security_metadata_fingerprint(&path).unwrap();
        assert_ne!(current_token, completed_token);

        let observation = observe_tracked_write(&path, restored, current_token);
        match observation {
            TrackedWriteObservation::CompletedPrevious {
                content,
                security_fingerprint,
            } => {
                assert_eq!(content.as_slice(), completed);
                assert_eq!(security_fingerprint, completed_token);
                assert_ne!(security_fingerprint, current_token);
            }
            other => panic!("expected completed prior bytes with their token, got {other:?}"),
        }
        assert!(matches!(
            observe_tracked_write(&path, restored, current_token),
            TrackedWriteObservation::None
        ));
    }

    #[test]
    fn expected_write_suppresses_once_with_the_exact_security_fingerprint() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("expected-token.secret");
        write_sensitive_file_sync(&path, b"canonical bytes").unwrap();
        let expected = security_metadata_fingerprint(&path).unwrap();

        assert!(is_expected_write(&path, b"canonical bytes", expected));
        assert!(!is_expected_write(&path, b"canonical bytes", expected));
    }

    #[test]
    fn expected_write_consumes_a_matching_content_token_from_another_object() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("expected-token.secret");
        let other_path = dir.path().join("other-token.secret");
        write_sensitive_file_sync(&path, b"canonical bytes").unwrap();
        let expected = security_metadata_fingerprint(&path).unwrap();
        write_sensitive_file_sync(&other_path, b"canonical bytes").unwrap();
        let drifted = security_metadata_fingerprint(&other_path).unwrap();
        assert_ne!(drifted, expected);
        assert!(!is_expected_write(&path, b"canonical bytes", drifted));
        assert!(
            !is_expected_write(&path, b"canonical bytes", expected),
            "a token mismatch must consume the registration"
        );
    }

    #[tokio::test]
    async fn tracked_write_token_mismatch_is_consumed_without_completion() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("tracked-token-config.json");
        let other_path = dir.path().join("other-token-config.json");
        let content = br#"{"version":"pending"}"#;
        let _receipt = write_sensitive_file_async_pending(&path, content)
            .await
            .unwrap();
        let expected = security_metadata_fingerprint(&path).unwrap();
        write_sensitive_file_sync(&other_path, content).unwrap();
        let drifted = security_metadata_fingerprint(&other_path).unwrap();
        assert_ne!(drifted, expected);

        assert!(matches!(
            observe_tracked_write(&path, content, drifted),
            TrackedWriteObservation::TokenMismatch
        ));
        assert!(matches!(
            observe_tracked_write(&path, content, drifted),
            TrackedWriteObservation::None
        ));
    }

    #[tokio::test]
    async fn pending_tracked_query_is_exact_non_consuming_and_stops_after_completion() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending-query-config.json");
        let other_path = dir.path().join("pending-query-other.json");
        let content = br#"{"version":"pending-query"}"#;
        let receipt = write_sensitive_file_async_pending(&path, content)
            .await
            .unwrap();
        let fingerprint = security_metadata_fingerprint(&path).unwrap();

        assert!(is_pending_tracked_write(&path, content, fingerprint));
        assert!(!is_pending_tracked_write(
            &path,
            br#"{"version":"different"}"#,
            fingerprint,
        ));
        assert!(is_pending_tracked_write(&path, content, fingerprint));

        write_sensitive_file_sync(&other_path, content).unwrap();
        let other_fingerprint = security_metadata_fingerprint(&other_path).unwrap();
        assert_ne!(fingerprint, other_fingerprint);
        assert!(!is_pending_tracked_write(&path, content, other_fingerprint,));
        assert!(is_pending_tracked_write(&path, content, fingerprint));

        complete_sensitive_file_write(&receipt);
        assert!(!is_pending_tracked_write(&path, content, fingerprint));
        assert!(matches!(
            observe_tracked_write(&path, content, fingerprint),
            TrackedWriteObservation::CompletedCurrent
        ));
    }

    #[test]
    fn seeded_tamper_scans_leave_the_config_publication_receipt_for_the_content_scan() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.json");
        let other = dir.path().join("other.json");
        let bytes = b"fixture";
        write_sensitive_file_sync(&path, bytes).unwrap();
        write_sensitive_file_sync(&other, bytes).unwrap();
        let fingerprint = security_metadata_fingerprint(&path).unwrap();
        let other_fingerprint = security_metadata_fingerprint(&other).unwrap();
        assert_ne!(fingerprint, other_fingerprint);

        for seed in 1..=64u64 {
            let receipt = register_pending_write(&path, bytes, fingerprint);
            let mut rng = seed;
            let mut completed = false;
            let mut consumed = false;
            for step in 0..24 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                let op = rng >> 61;
                let case = || format!("seed={seed}, step={step}, op={op}");
                match op {
                    0 | 1 => {
                        complete_sensitive_file_write(&receipt);
                        completed = true;
                    }
                    2 if completed && !consumed => {
                        assert!(
                            matches!(
                                observe_tracked_write(&path, bytes, fingerprint),
                                TrackedWriteObservation::CompletedCurrent
                            ),
                            "{}",
                            case()
                        );
                        consumed = true;
                    }
                    3 => assert!(
                        !has_matching_tracked_write(&path, b"other", fingerprint),
                        "{}",
                        case()
                    ),
                    4 => assert!(
                        !has_matching_tracked_write(&path, bytes, other_fingerprint),
                        "{}",
                        case()
                    ),
                    _ => assert_eq!(
                        has_matching_tracked_write(&path, bytes, fingerprint),
                        !consumed,
                        "{}",
                        case()
                    ),
                }
                assert_eq!(
                    is_pending_tracked_write(&path, bytes, fingerprint),
                    !completed && !consumed,
                    "{}",
                    case()
                );
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_receipt_current_check_rejects_security_metadata_drift() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pending-current-check.json");
        let content = br#"{"version":"pending-current-check"}"#;
        let receipt = write_sensitive_file_async_pending(&path, content)
            .await
            .unwrap();

        assert!(pending_sensitive_file_write_is_current(&receipt).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(
            !pending_sensitive_file_write_is_current(&receipt).unwrap(),
            "an admissible same-object mode change must invalidate the pending receipt"
        );
        assert!(tracked_write_needs_observation(&path));
    }

    #[tokio::test]
    async fn existing_snapshot_receipt_binds_exact_bytes_and_token() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("existing-snapshot-config.json");
        let content = br#"{"version":"existing-snapshot"}"#;
        write_sensitive_file_sync(&path, content).unwrap();
        let snapshot = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();

        let receipt = register_pending_sensitive_file_snapshot(&path, &snapshot).unwrap();
        assert!(pending_sensitive_file_write_is_current(&receipt).unwrap());
        assert!(is_pending_tracked_write(
            &path,
            content,
            snapshot.fingerprint
        ));
        assert!(matches!(
            observe_tracked_write(&path, content, snapshot.fingerprint),
            TrackedWriteObservation::PendingCurrent(_)
        ));
        assert!(pending_sensitive_file_write_is_current(&receipt).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn pending_previous_observation_retains_original_object_token() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("existing-snapshot-replaced.json");
        let staged = dir.path().join("existing-snapshot-staged.json");
        let original = br#"{"version":"original"}"#;
        let replacement = br#"{"version":"replacement"}"#;
        write_sensitive_file_sync(&path, original).unwrap();
        let snapshot = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
        register_pending_sensitive_file_snapshot(&path, &snapshot).unwrap();

        std::fs::write(&staged, replacement).unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&staged, &path).unwrap();
        let current = read_sensitive_file_snapshot_sync(&path, MAX_TRACKED_CONFIG_BYTES).unwrap();
        assert_ne!(current.fingerprint, snapshot.fingerprint);

        assert!(matches!(
            observe_tracked_write(&path, &current.bytes, current.fingerprint),
            TrackedWriteObservation::PendingPrevious {
                security_fingerprint
            } if security_fingerprint == snapshot.fingerprint
        ));
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn aged_tracked_entry_survives_ttl_until_observed_and_completed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("aged-tracked-config.json");
        let completed = br#"{"version":"aged-completed"}"#;
        let restored = br#"{"version":"aged-restored"}"#;
        let receipt = write_sensitive_file_async_pending(&path, completed)
            .await
            .unwrap();
        let fingerprint = security_metadata_fingerprint(&path).unwrap();
        assert!(age_sensitive_file_write_for_test(&path));

        assert!(tracked_write_needs_observation(&path));
        assert!(
            !is_expected_write(&path, completed, fingerprint),
            "generic hash-only suppression must leave tracked config content intact"
        );
        assert!(
            pending_sensitive_file_write_is_current(&receipt).unwrap(),
            "age must not invalidate the exact still-pending publication"
        );
        assert!(is_pending_tracked_write(&path, completed, fingerprint));
        assert!(matches!(
            observe_tracked_write(&path, completed, fingerprint),
            TrackedWriteObservation::PendingCurrent(_)
        ));

        complete_sensitive_file_write(&receipt);
        assert!(!is_pending_tracked_write(&path, completed, fingerprint));
        assert!(tracked_write_needs_observation(&path));

        fs::write(&path, restored).unwrap();
        assert_eq!(security_metadata_fingerprint(&path).unwrap(), fingerprint);
        match observe_tracked_write(&path, restored, fingerprint) {
            TrackedWriteObservation::CompletedPrevious {
                content,
                security_fingerprint,
            } => {
                assert_eq!(content.as_slice(), completed);
                assert_eq!(security_fingerprint, fingerprint);
            }
            other => panic!("expected aged completed bytes to survive, got {other:?}"),
        }
        assert!(!tracked_write_needs_observation(&path));
        assert!(matches!(
            observe_tracked_write(&path, restored, fingerprint),
            TrackedWriteObservation::None
        ));
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn aged_generic_hash_entry_still_expires_and_is_consumed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("aged-generic-secret.json");
        let content = br#"{"version":"aged-generic"}"#;
        write_sensitive_file_sync(&path, content).unwrap();
        let fingerprint = security_metadata_fingerprint(&path).unwrap();
        assert!(age_sensitive_file_write_for_test(&path));

        assert!(!is_expected_write(&path, content, fingerprint));
        assert!(!is_expected_write(&path, content, fingerprint));
        let map = write_registry()
            .expected
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(
            !map.contains_key(&path),
            "expired generic hashes are consumed"
        );
    }

    #[tokio::test]
    async fn same_path_tracked_registration_supersedes_and_zeroizes_old_content() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("superseded-tracked-config.json");
        let older = br#"{"version":"older-tracked"}"#;
        let newer = br#"{"version":"newer-tracked"}"#;
        let old_receipt = write_sensitive_file_async_pending(&path, older)
            .await
            .unwrap();
        watch_tracked_entry_zeroization(old_receipt.generation);

        let new_receipt = write_sensitive_file_async_pending(&path, newer)
            .await
            .unwrap();
        assert_ne!(old_receipt.generation, new_receipt.generation);
        assert_eq!(
            take_tracked_entry_zeroization(old_receipt.generation),
            Some(true),
            "replacing the registry entry must zeroize its retained old document"
        );

        complete_sensitive_file_write(&old_receipt);
        let fingerprint = security_metadata_fingerprint(&path).unwrap();
        assert!(!is_pending_tracked_write(&path, older, fingerprint));
        assert!(is_pending_tracked_write(&path, newer, fingerprint));
        let map = write_registry()
            .expected
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let current = map
            .get(&path)
            .expect("new tracked entry remains registered");
        assert_eq!(current.generation, new_receipt.generation);
        assert_eq!(current.tracked_content.as_ref().unwrap().as_slice(), newer);
        drop(map);

        complete_sensitive_file_write(&new_receipt);
        assert!(matches!(
            observe_tracked_write(&path, newer, fingerprint),
            TrackedWriteObservation::CompletedCurrent
        ));
    }

    #[tokio::test]
    async fn rollback_preserves_current_winner_and_retires_failed_generation() {
        const SEED: u8 = 0x63;
        let dir = private_test_tempdir().unwrap();
        for n in 0..8 {
            let case = (n ^ SEED) & 7;
            let path = dir.path().join(format!("case-{case}"));
            let prior = (case & 4 != 0).then_some(b"before".as_slice());
            if let Some(prior) = prior {
                write_sensitive_file_sync(&path, prior).unwrap();
            }
            let receipt = write_sensitive_file_async_pending(&path, b"failed")
                .await
                .unwrap();
            match case & 3 {
                0 => {
                    rollback_pending_config_write(&receipt, prior).unwrap();
                    if let Some(prior) = prior {
                        assert_eq!(
                            std::fs::read(&path).unwrap(),
                            prior,
                            "seed={SEED} case={case}"
                        );
                        let fingerprint = security_metadata_fingerprint(&path).unwrap();
                        assert!(
                            matches!(observe_tracked_write(&path, prior, fingerprint),
                            TrackedWriteObservation::FileOnly {security_fingerprint, prior_applied: None, ..}
                            if security_fingerprint == fingerprint),
                            "seed={SEED} case={case}"
                        );
                    } else {
                        assert!(!path.exists(), "seed={SEED} case={case}");
                    }
                    assert!(
                        !tracked_write_needs_observation(&path),
                        "seed={SEED} case={case}"
                    );
                }
                1 | 2 => {
                    if case & 3 == 1 {
                        std::fs::write(&path, b"external").unwrap();
                    } else {
                        protected::write_protected_file_sync_with_token(&path, b"failed").unwrap();
                    }
                    let snapshot = read_sensitive_file_snapshot_sync(&path, 256).unwrap();
                    assert!(
                        rollback_pending_config_write(&receipt, prior).is_err(),
                        "seed={SEED} case={case}"
                    );
                    assert_eq!(
                        std::fs::read(&path).unwrap(),
                        snapshot.bytes.as_slice(),
                        "seed={SEED} case={case}"
                    );
                    assert_eq!(
                        security_metadata_fingerprint(&path).unwrap(),
                        snapshot.fingerprint,
                        "seed={SEED} case={case}"
                    );
                    assert!(
                        !is_pending_tracked_write(
                            &path,
                            snapshot.bytes.as_slice(),
                            snapshot.fingerprint
                        ),
                        "seed={SEED} case={case}"
                    );
                }
                _ => {
                    let newer = write_sensitive_file_async_pending(&path, b"failed")
                        .await
                        .unwrap();
                    rollback_pending_config_write(&receipt, prior).unwrap();
                    assert!(
                        pending_sensitive_file_write_is_current(&newer).unwrap(),
                        "seed={SEED} case={case}"
                    );
                }
            }
        }
    }

    #[test]
    fn rollback_to_absence_carries_only_the_last_completed_publication() {
        let dir = private_test_tempdir().unwrap();
        let path = dir.path().join("config.json");
        write_sensitive_file_sync_tracked(&path, b"admitted").unwrap();
        remove_protected_file(&path).unwrap();
        let token = protected::write_protected_file_sync_with_token(&path, b"failed").unwrap();
        let receipt = register_pending_write(&path, b"failed", token);
        rollback_pending_config_write(&receipt, None).unwrap();
        assert!(!path.exists());
        let new_token =
            protected::write_protected_file_sync_with_token(&path, b"external").unwrap();
        assert!(!has_matching_tracked_write(&path, b"failed", token));
        assert!(
            matches!(observe_tracked_write(&path, b"external", new_token),
            TrackedWriteObservation::AppliedBeforeRemoval(content) if content.as_slice() == b"admitted")
        );
        assert!(!tracked_write_needs_observation(&path));
    }

    #[test]
    fn tracked_registry_entries_survive_generic_registry_pressure() {
        let registry = WriteRegistry::new(2);
        let tracked_path = std::path::PathBuf::from("tracked-config.json");
        let generic_one = std::path::PathBuf::from("generic-one.secret");
        let generic_two = std::path::PathBuf::from("generic-two.secret");
        let generic_three = std::path::PathBuf::from("generic-three.secret");
        let token_dir = TempDir::new().unwrap();
        let token_path = token_dir.path().join("registry-token.secret");
        let token = protected::write_protected_file_sync_with_token(&token_path, b"token").unwrap();

        registry.register(
            &tracked_path,
            WriteEntry {
                hash: content_hash(b"tracked"),
                security_fingerprint: token,
                at: std::time::Instant::now(),
                generation: next_write_generation(),
                kind: WriteKind::Pending,
                prior_applied: None,
                tracked_content: Some(zeroize::Zeroizing::new(b"tracked".to_vec())),
            },
        );
        for (path, content) in [(&generic_one, b"one"), (&generic_two, b"two")] {
            registry.register(
                path,
                WriteEntry {
                    hash: content_hash(content),
                    security_fingerprint: token,
                    at: std::time::Instant::now(),
                    generation: next_write_generation(),
                    kind: WriteKind::Generic,
                    prior_applied: None,
                    tracked_content: None,
                },
            );
        }
        registry.register(
            &generic_three,
            WriteEntry {
                hash: content_hash(b"three"),
                security_fingerprint: token,
                at: std::time::Instant::now(),
                generation: next_write_generation(),
                kind: WriteKind::Generic,
                prior_applied: None,
                tracked_content: None,
            },
        );

        let entries = registry.expected.lock().unwrap();
        assert!(entries.contains_key(&tracked_path));
        assert!(entries.contains_key(&generic_three));
        assert!(!entries.contains_key(&generic_one));
        assert!(!entries.contains_key(&generic_two));
        assert_eq!(entries.len(), 2);
        drop(entries);

        let tracked_two = std::path::PathBuf::from("tracked-two-config.json");
        let tracked_three = std::path::PathBuf::from("tracked-three-config.json");
        let now = std::time::Instant::now();
        for (path, content, age) in [
            (&tracked_path, b"tracked-one".as_slice(), 2),
            (&tracked_two, b"tracked-two".as_slice(), 1),
            (&tracked_three, b"tracked-three".as_slice(), 0),
        ] {
            registry.register(
                path,
                WriteEntry {
                    hash: content_hash(content),
                    security_fingerprint: token,
                    at: now - std::time::Duration::from_secs(age),
                    generation: next_write_generation(),
                    kind: WriteKind::Pending,
                    prior_applied: None,
                    tracked_content: Some(zeroize::Zeroizing::new(content.to_vec())),
                },
            );
        }

        let entries = registry.expected.lock().unwrap();
        assert_eq!(
            entries.len(),
            2,
            "tracked documents remain capacity bounded"
        );
        assert!(
            !entries.contains_key(&tracked_path),
            "oldest tracked entry is evicted only at capacity"
        );
        assert!(entries.contains_key(&tracked_two));
        assert!(entries.contains_key(&tracked_three));
    }

    #[tokio::test]
    async fn tracked_config_writer_enforces_bounded_retention_before_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bounded-config.json");
        let boundary = vec![b'b'; MAX_TRACKED_CONFIG_BYTES];
        write_sensitive_file_sync_tracked(&path, &boundary).unwrap();

        let oversized = vec![b'x'; MAX_TRACKED_CONFIG_BYTES + 1];
        let Err(error) = write_sensitive_file_async_pending(&path, &oversized).await else {
            panic!("an oversized tracked config write must be rejected");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "tracked configuration exceeds the maximum size"
        );
        assert!(!error.to_string().contains("xxxxxxxxxxxxxxxx"));
        assert_eq!(fs::read(&path).unwrap(), boundary);
    }

    #[tokio::test]
    async fn async_snapshot_matches_own_write_token_and_rejects_same_content_replacement_token() {
        let directory = private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let content = b"synthetic protected snapshot";
        let first_token = write_sensitive_file_async_with_token(&path, content)
            .await
            .unwrap();
        let first = read_sensitive_file_snapshot_async(&path, content.len())
            .await
            .unwrap();
        assert_eq!(first.bytes.as_slice(), content);
        assert_eq!(first.fingerprint, first_token);
        let replacement_token = write_sensitive_file_async_with_token(&path, content)
            .await
            .unwrap();
        let replacement = read_sensitive_file_snapshot_async(&path, content.len())
            .await
            .unwrap();
        assert_eq!(replacement.bytes.as_slice(), content);
        assert_eq!(replacement.fingerprint, replacement_token);
        assert_ne!(replacement.fingerprint, first_token);
        assert_ne!(replacement.identity, first.identity);
        assert_eq!(replacement.policy_fingerprint, first.policy_fingerprint);
    }
}
