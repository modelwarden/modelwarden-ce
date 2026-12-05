//! Shared protected-file contract for persisted secrets and runtime state.
//!
//! This module is intentionally independent of the proxy and watcher. Callers
//! can retain the opened handle identity and compare the security fingerprint
//! on later observations without trusting a second pathname lookup.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "protected/unix.rs"]
mod backend;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "protected/unsupported.rs"]
mod backend;

/// The access requested from the opened protected file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedFileAccess {
    ReadOnly,
    ReadWrite,
}

/// Stable identity obtained from the opened handle, not a later path lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedFileIdentity {
    volume: u64,
    object: [u8; 16],
    final_path: PathBuf,
}

impl ProtectedFileIdentity {
    pub fn volume(&self) -> u64 {
        self.volume
    }

    pub fn object(&self) -> &[u8; 16] {
        &self.object
    }

    pub fn final_path(&self) -> &Path {
        &self.final_path
    }
}

/// Exact identity-bearing digest of owner, access-control, opened-object
/// identity and platform security metadata. Used by receipts and revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityMetadataFingerprint([u8; 32]);

impl SecurityMetadataFingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Digest of the effective owner and access-control policy, deliberately
/// excluding opened-object identity. This may be compared across atomic file
/// replacements while `SecurityMetadataFingerprint` remains the exact
/// identity-bearing token for receipts and read revalidation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityPolicyFingerprint([u8; 32]);

impl SecurityPolicyFingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A verified regular file whose identity, exact token and access-policy
/// fingerprint came from its live handle. The handle remains open for as long
/// as this value is retained.
pub struct ProtectedFile {
    file: File,
    identity: ProtectedFileIdentity,
    fingerprint: SecurityMetadataFingerprint,
    policy_fingerprint: SecurityPolicyFingerprint,
}

/// The expected type of an explicitly inspected legacy log-storage path.
/// These APIs are intentionally separate from the strict protected-file
/// readers and writers: they never read or write file payload bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyStorageKind {
    Directory,
    RegularFile,
}

/// Return whether `path` is one of the bounded ModelWarden directory shapes
/// whose historical permissions may be repaired as part of a complete legacy
/// storage plan. Callers must still verify ownership, type, links, and native
/// security metadata before allowing or applying any mutation.
pub fn is_recognized_legacy_storage_ancestor(path: &Path) -> bool {
    let names = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let Some(modelwarden) = names.iter().rposition(|name| name == ".modelwarden") else {
        return false;
    };
    let relative = &names[modelwarden + 1..];
    if relative.is_empty() {
        return true;
    }
    if relative.len() == 1 {
        return matches!(
            relative[0].as_str(),
            "logs" | "diagnostics" | "session-replay" | "replay"
        );
    }
    relative.len() == 2
        && relative[0] == "logs"
        && matches!(
            relative[1].as_str(),
            "diagnostics" | "session-replay" | "replay"
        )
}

/// A pinned, no-follow handle to a legacy storage path. Keep this value alive
/// from preflight through permission repair so operations remain bound to the
/// object that was inspected.
pub struct LegacyStorageHandle {
    inner: backend::LegacyStorageHandle,
}

/// Permission information for an inspected legacy path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyStorageStatus {
    pub path: PathBuf,
    pub kind: LegacyStorageKind,
    /// Unix mode bits. Windows reports `None` because its access contract is
    /// expressed through the verified DACL instead.
    pub mode: Option<u32>,
    pub target_mode: Option<u32>,
    pub needs_repair: bool,
    /// A bounded, platform-native description of the security metadata that
    /// was observed on the opened object. Unix backends do not expose a
    /// descriptor here; the Windows migration uses bounded SDDL so its
    /// report can retain evidence of what was repaired without reading file
    /// payload bytes.
    pub security_descriptor: Option<String>,
    /// The descriptor observed immediately before an apply attempt. This is
    /// populated only by the apply operation so a report never reuses stale
    /// plan-time evidence.
    pub pre_repair_descriptor: Option<String>,
    /// Whether this apply call actually submitted a DACL/mode mutation.
    pub mutation_occurred: bool,
    /// Platform durability boundary for ACL metadata. Windows has no general
    /// directory ACL fsync contract and this backend deliberately does not
    /// request payload writes merely to flush a security descriptor.
    pub acl_durability_note: Option<String>,
}

impl LegacyStorageHandle {
    pub fn status(&self) -> io::Result<LegacyStorageStatus> {
        backend::legacy_storage_status(&self.inner)
    }

    pub fn path(&self) -> &Path {
        backend::legacy_storage_path(&self.inner)
    }

    pub fn kind(&self) -> LegacyStorageKind {
        backend::legacy_storage_kind(&self.inner)
    }
}

/// Open and validate one legacy directory or regular file without following
/// links. Unsafe custom ancestors are rejected. Current-user recognized
/// `.modelwarden` ancestors may carry historical permissions so every such
/// ancestor can be included in the complete repair plan.
pub fn open_legacy_storage_path(
    path: &Path,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    Ok(LegacyStorageHandle {
        inner: backend::open_legacy_storage_path(path, kind)?,
    })
}

/// Open a direct child through a previously pinned legacy directory handle.
pub fn open_legacy_storage_child(
    parent: &LegacyStorageHandle,
    name: &std::ffi::OsStr,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    Ok(LegacyStorageHandle {
        inner: backend::open_legacy_storage_child(&parent.inner, name, kind)?,
    })
}

/// Enumerate only the direct names in a pinned legacy directory. No entry
/// contents are read.
pub fn legacy_storage_directory_entries(
    directory: &LegacyStorageHandle,
    max_entries: usize,
) -> io::Result<Vec<std::ffi::OsString>> {
    backend::legacy_storage_directory_entries(&directory.inner, max_entries)
}

/// A private directory pinned by a validated descriptor, plus the path it was
/// opened as. Crate-internal: callers enumerate and unlink relative to it.
pub(crate) struct PrivateDirectoryHandle {
    file: File,
    path: PathBuf,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn open_private_directory_handle(path: &Path) -> io::Result<PrivateDirectoryHandle> {
    let file = backend::open_private_directory_handle(path)?;
    Ok(PrivateDirectoryHandle {
        file,
        path: path.to_path_buf(),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn open_private_directory_handle(_path: &Path) -> io::Result<PrivateDirectoryHandle> {
    Err(unsupported_private_directory())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn private_directory_names(
    directory: &PrivateDirectoryHandle,
    max: usize,
) -> io::Result<Vec<OsString>> {
    backend::private_directory_names(&directory.file, max)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn private_directory_names(
    _directory: &PrivateDirectoryHandle,
    _max: usize,
) -> io::Result<Vec<OsString>> {
    Err(unsupported_private_directory())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn open_private_child_file(
    directory: &PrivateDirectoryHandle,
    name: &OsStr,
) -> io::Result<File> {
    backend::open_private_child_file(&directory.file, name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn open_private_child_file(
    _directory: &PrivateDirectoryHandle,
    _name: &OsStr,
) -> io::Result<File> {
    Err(unsupported_private_directory())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn remove_private_child(
    directory: &PrivateDirectoryHandle,
    name: &OsStr,
) -> io::Result<()> {
    backend::remove_private_child(&directory.file, &directory.path, name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn remove_private_child(
    _directory: &PrivateDirectoryHandle,
    _name: &OsStr,
) -> io::Result<()> {
    Err(unsupported_private_directory())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn unsupported_private_directory() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "private directory handles are unsupported on this platform",
    )
}

/// Tighten a planned legacy entry to the platform's protected policy and
/// revalidate the pinned identity and security metadata. Repeating this call
/// after a completed repair is safe.
pub fn apply_legacy_storage_repair(entry: &LegacyStorageHandle) -> io::Result<LegacyStorageStatus> {
    backend::apply_legacy_storage_repair(&entry.inner)
}

impl ProtectedFile {
    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn into_file(self) -> File {
        self.file
    }

    pub fn identity(&self) -> &ProtectedFileIdentity {
        &self.identity
    }

    pub fn fingerprint(&self) -> SecurityMetadataFingerprint {
        self.fingerprint
    }

    /// Identity-independent owner/access-control digest from this same
    /// validated handle. It does not authorize receipt completion or replace
    /// exact identity checks.
    pub fn policy_fingerprint(&self) -> SecurityPolicyFingerprint {
        self.policy_fingerprint
    }

    /// Re-read security metadata from this live handle and prove that the
    /// current pathname still names the same protected object. The cached
    /// open-time fingerprint is part of the comparison, so owner, mode, ACL,
    /// identity or pathname drift during a bounded read fails closed.
    pub fn revalidate_current_path(&self, path: &Path) -> io::Result<SecurityMetadataFingerprint> {
        let handle_fingerprint = backend::fingerprint_open_file(&self.file)?;
        if handle_fingerprint != self.fingerprint {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected file security metadata changed after open",
            ));
        }

        let names_this_file = self.path_names_this_file(path, &handle_fingerprint)?;
        let final_handle_fingerprint = backend::fingerprint_open_file(&self.file)?;
        if !names_this_file || final_handle_fingerprint != handle_fingerprint {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected file pathname or security metadata changed during read",
            ));
        }
        Ok(handle_fingerprint)
    }

    /// Whether `path` names this file now; a missing path is `NotFound`.
    /// Unix proves it without opening `path`: closing any descriptor of a
    /// file there drops every POSIX record lock this process holds on it,
    /// so a second open and close would release SQLite's WAL locks on a live
    /// database (3758 SIGBUS, 2026-10-19). Other platforms open the path and
    /// compare, since their byte-range locks belong to one handle.
    pub fn names_current_path(&self, path: &Path) -> io::Result<bool> {
        let handle_fingerprint = backend::fingerprint_open_file(&self.file)?;
        self.path_names_this_file(path, &handle_fingerprint)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn path_names_this_file(
        &self,
        path: &Path,
        _handle_fingerprint: &SecurityMetadataFingerprint,
    ) -> io::Result<bool> {
        backend::path_names_file(path, &self.identity)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn path_names_this_file(
        &self,
        path: &Path,
        handle_fingerprint: &SecurityMetadataFingerprint,
    ) -> io::Result<bool> {
        let current = backend::open(path, ProtectedFileAccess::ReadOnly)?;
        Ok(current.identity == self.identity && current.fingerprint == *handle_fingerprint)
    }
}

/// An atomic replacement failed before or after the namespace change.
/// `was_replaced` is false only when the old destination is still authoritative.
#[derive(Debug)]
pub struct ProtectedReplaceError {
    source: io::Error,
    was_replaced: bool,
    security_fingerprint: Option<SecurityMetadataFingerprint>,
}

/// Result of an atomic protected create-if-absent operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedCreateOutcome {
    /// This process installed the complete protected file.
    Created,
    /// Another object already occupied the destination and was left unchanged.
    AlreadyExists,
}

/// Known namespace effect when protected create-if-absent returns an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedCreateState {
    /// This operation did not install the destination.
    NotCreated,
    /// This operation installed the destination, but a later verification or
    /// durability step failed.
    Created,
    /// The worker ended without reporting whether it installed the destination.
    Unknown,
}

/// A protected create-if-absent operation failed before or after installation,
/// or its final namespace effect could not be determined.
#[derive(Debug)]
pub struct ProtectedCreateError {
    source: io::Error,
    state: ProtectedCreateState,
    security_fingerprint: Option<SecurityMetadataFingerprint>,
}

#[derive(Debug)]
pub(super) enum ProtectedCreateTokenOutcome {
    Created(SecurityMetadataFingerprint),
    AlreadyExists,
}

/// Whether a protected removal error's namespace effect is known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedRemoveState {
    /// The protected backend failed before removing the named file.
    NotRemoved,
    /// The file was removed, but confirming durability failed.
    Removed,
    /// The worker failed without a reliable report of whether removal occurred.
    Unknown,
}

/// A protected removal failed before or after the namespace mutation, or its
/// final state could not be determined.
#[derive(Debug)]
pub struct ProtectedRemoveError {
    source: io::Error,
    state: ProtectedRemoveState,
}

impl ProtectedRemoveError {
    fn before_remove(source: io::Error) -> Self {
        Self {
            source,
            state: ProtectedRemoveState::NotRemoved,
        }
    }

    fn after_remove(source: io::Error) -> Self {
        Self {
            source,
            state: ProtectedRemoveState::Removed,
        }
    }

    fn unknown_state(source: io::Error) -> Self {
        Self {
            source,
            state: ProtectedRemoveState::Unknown,
        }
    }

    /// Return whether the failed operation definitely removed the directory
    /// entry. Use [`Self::state`] when the distinction between not removed and
    /// unknown matters; `false` includes both states for compatibility.
    pub fn was_removed(&self) -> bool {
        self.state == ProtectedRemoveState::Removed
    }

    /// Return the known namespace outcome for this failed removal.
    pub fn state(&self) -> ProtectedRemoveState {
        self.state
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }

    /// Compatibility projection for callers that only distinguish confirmed
    /// removal from every other outcome. The boolean is false for both
    /// `NotRemoved` and `Unknown`; use [`Self::into_state_parts`] for the full
    /// outcome.
    pub fn into_parts(self) -> (bool, io::Error) {
        (self.was_removed(), self.source)
    }

    /// Consume this error and retain its full removal-state information.
    pub fn into_state_parts(self) -> (ProtectedRemoveState, io::Error) {
        (self.state, self.source)
    }
}

impl std::fmt::Display for ProtectedRemoveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.state {
            ProtectedRemoveState::Removed => write!(
                formatter,
                "protected file was removed, but durability confirmation failed: {}",
                self.source
            ),
            ProtectedRemoveState::Unknown => write!(
                formatter,
                "protected file removal state is unknown: {}",
                self.source
            ),
            ProtectedRemoveState::NotRemoved => {
                write!(formatter, "protected file removal failed: {}", self.source)
            }
        }
    }
}

impl std::error::Error for ProtectedRemoveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

// Only the Unix backend reports the error-carrying outcomes; the Windows
// backend returns an error instead, so they are unconstructed there.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) enum BackendRemoveOutcome {
    Absent,
    Removed,
    NotRemoved(io::Error),
    Unknown(io::Error),
    RemovedDurabilityUncertain(io::Error),
}

/// Backend-observed namespace effect of a no-replace installation attempt.
/// Backends must return `Unknown` whenever they cannot prove whether the held
/// source object became the destination. The shared layer deliberately avoids
/// temporary cleanup for that state because the held handle may already name
/// the installed destination.
pub(super) enum BackendCreateOutcome {
    Installed,
    AlreadyExists,
    NotInstalled(io::Error),
    Unknown(io::Error),
}

impl ProtectedReplaceError {
    fn before_replace(source: io::Error) -> Self {
        Self {
            source,
            was_replaced: false,
            security_fingerprint: None,
        }
    }

    fn after_replace(
        source: io::Error,
        security_fingerprint: Option<SecurityMetadataFingerprint>,
    ) -> Self {
        Self {
            source,
            was_replaced: true,
            security_fingerprint,
        }
    }

    /// True means the atomic namespace replacement succeeded, but a later
    /// token-verification or durability step failed. The new bytes are
    /// current; a token is available when verification completed before a
    /// durability error.
    pub fn was_replaced(&self) -> bool {
        self.was_replaced
    }

    /// The exact security fingerprint captured from the still-open
    /// replacement handle, when it was available. A post-replacement error
    /// keeps this token so callers can distinguish the proxy's own object
    /// from later metadata drift.
    pub fn security_fingerprint(&self) -> Option<SecurityMetadataFingerprint> {
        self.security_fingerprint
    }

    pub fn into_parts(self) -> (bool, io::Error) {
        (self.was_replaced, self.source)
    }
}

impl ProtectedCreateError {
    fn before_create(source: io::Error) -> Self {
        Self {
            source,
            state: ProtectedCreateState::NotCreated,
            security_fingerprint: None,
        }
    }

    fn after_create(
        source: io::Error,
        security_fingerprint: Option<SecurityMetadataFingerprint>,
    ) -> Self {
        Self {
            source,
            state: ProtectedCreateState::Created,
            security_fingerprint,
        }
    }

    fn unknown(source: io::Error) -> Self {
        Self {
            source,
            state: ProtectedCreateState::Unknown,
            security_fingerprint: None,
        }
    }

    pub fn state(&self) -> ProtectedCreateState {
        self.state
    }

    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }

    /// The exact token captured from the still-open installed file when the
    /// namespace change succeeded before a later durability failure.
    pub fn security_fingerprint(&self) -> Option<SecurityMetadataFingerprint> {
        self.security_fingerprint
    }

    pub fn into_state_parts(self) -> (ProtectedCreateState, io::Error) {
        (self.state, self.source)
    }
}

impl std::fmt::Display for ProtectedCreateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.state {
            ProtectedCreateState::Created => write!(
                formatter,
                "protected file was created, but final verification or durability failed: {}",
                self.source
            ),
            ProtectedCreateState::Unknown => write!(
                formatter,
                "protected file creation state is unknown: {}",
                self.source
            ),
            ProtectedCreateState::NotCreated => {
                write!(formatter, "protected file creation failed: {}", self.source)
            }
        }
    }
}

impl std::error::Error for ProtectedCreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl std::fmt::Display for ProtectedReplaceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "protected file replacement failed: {}",
            self.source
        )
    }
}

impl std::error::Error for ProtectedReplaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Open a regular file without following its final symlink or reparse point,
/// then enforce the current-user access policy on the opened object.
pub fn open_protected_file(path: &Path, access: ProtectedFileAccess) -> io::Result<ProtectedFile> {
    backend::open(path, access)
}

/// Give a file that a library created in a private folder (SQLite's WAL
/// sidecars) the private protected access policy before it is validated. On
/// Windows an inherited DACL is replaced by the private protected one when the
/// file is a regular single-link file owned by the effective user in a folder
/// that passes the strict check; other platforms change nothing. Callers
/// always validate the file with the strict check afterwards.
pub fn protect_library_created_file(path: &Path) -> io::Result<()> {
    backend::protect_library_created_file(path)
}

/// Create a new protected file with native append semantics and return its
/// still-open validated handle. An existing destination is never opened,
/// replaced, or removed. If creation succeeds but parent-directory durability
/// cannot be confirmed, an empty protected file may remain; no caller data has
/// been written yet.
pub fn create_protected_file_for_append(path: &Path) -> io::Result<ProtectedFile> {
    create_protected_file_for_append_with_sync(path, backend::sync_parent)
}

fn create_protected_file_for_append_with_sync(
    path: &Path,
    mut sync_parent: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<ProtectedFile> {
    sync_parent(path)?;
    // Keep the handle returned by the exclusive native create. In particular,
    // do not reopen the path after creation or fall back to a competing file.
    let file = backend::open_append(path, true)?;
    sync_parent(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "protected append file was created, but parent-directory durability could not be confirmed; an empty file may remain: {error}"
            ),
        )
    })?;
    Ok(file)
}

/// Open a protected file with native append semantics, creating it privately
/// when absent. Each write issued through the returned handle is positioned at
/// the then-current end of file by the operating system; callers do not race a
/// userspace seek against another writer. If creating the file succeeds but
/// parent-directory durability cannot be confirmed, this returns an error that
/// identifies the possible empty file; no caller data has been written yet.
pub fn open_protected_file_for_append(path: &Path) -> io::Result<ProtectedFile> {
    open_protected_file_for_append_with_sync(path, backend::sync_parent)
}

fn open_protected_file_for_append_with_sync(
    path: &Path,
    mut sync_parent: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<ProtectedFile> {
    match backend::open_append(path, false) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Validate the containing directory before creating a persistent
            // name. A competitor may win CREATE_NEW; in that case validate and
            // use the winner rather than replacing it.
            sync_parent(path)?;
            match backend::open_append(path, true) {
                Ok(file) => {
                    // Persist the newly created directory entry before the
                    // caller writes its first record. If this confirmation
                    // fails, the empty protected file may remain, but no
                    // caller payload has been acknowledged or duplicated.
                    sync_parent(path).map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!(
                                "protected append file was created, but parent-directory durability could not be confirmed; an empty file may remain: {error}"
                            ),
                        )
                    })?;
                    Ok(file)
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    backend::open_append(path, false)
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Remove the currently named protected regular file through the native
/// protected-file backend. The backend opens and validates the file before
/// removing it, so a missing path is an intentional idempotent success.
/// Unix cleanup relies on the protected directory's same-user trust boundary:
/// POSIX namespace deletion is name-based and cannot bind an unlink to the
/// already-open handle against a hostile same-UID replacement.
pub fn remove_protected_file(path: &Path) -> Result<bool, ProtectedRemoveError> {
    remove_with_identity(path, None)
}

/// Remove a protected file only when the currently opened object matches an
/// earlier protected handle. Windows performs the disposition through that
/// handle. Unix/macOS verify the current directory entry and opened identity,
/// then perform a descriptor-relative unlink inside the protected directory;
/// POSIX still cannot make the final leaf unlink conditional on an open file
/// descriptor, so the private-directory same-UID boundary remains explicit.
/// A mismatch fails closed and leaves the current object in place. The
/// returned boolean is false when the path is already absent.
pub fn remove_protected_file_if_identity(
    path: &Path,
    expected: &ProtectedFileIdentity,
) -> Result<bool, ProtectedRemoveError> {
    remove_with_identity(path, Some(expected))
}

/// Async wrapper that keeps native protected-file deletion off the Tokio
/// executor. Deletion remains idempotent when the destination disappeared
/// before the worker opened it.
pub async fn remove_protected_file_async(path: &Path) -> Result<bool, ProtectedRemoveError> {
    let path = path.to_owned();
    let result = tokio::task::spawn_blocking(move || remove_protected_file(&path)).await;
    finish_remove_task(result)
}

fn finish_remove_task(
    result: Result<Result<bool, ProtectedRemoveError>, tokio::task::JoinError>,
) -> Result<bool, ProtectedRemoveError> {
    result.map_err(|_| {
        ProtectedRemoveError::unknown_state(io::Error::other(
            "protected file removal worker ended without reporting its result",
        ))
    })?
}

fn remove_with_identity(
    path: &Path,
    expected: Option<&ProtectedFileIdentity>,
) -> Result<bool, ProtectedRemoveError> {
    let outcome = backend::remove(path, expected).map_err(ProtectedRemoveError::before_remove)?;
    finish_remove(outcome)
}

fn finish_remove(outcome: BackendRemoveOutcome) -> Result<bool, ProtectedRemoveError> {
    match outcome {
        BackendRemoveOutcome::Absent => Ok(false),
        BackendRemoveOutcome::Removed => Ok(true),
        BackendRemoveOutcome::NotRemoved(error) => Err(ProtectedRemoveError::before_remove(error)),
        BackendRemoveOutcome::Unknown(error) => Err(ProtectedRemoveError::unknown_state(error)),
        BackendRemoveOutcome::RemovedDurabilityUncertain(error) => {
            Err(ProtectedRemoveError::after_remove(error))
        }
    }
}

/// Create a private leaf directory, or validate an existing private leaf.
/// Parent directories must already exist and are checked without following
/// links by the native backend.
pub fn create_private_directory(path: &Path) -> io::Result<()> {
    backend::create_private_directory(path)
}

/// Validate an existing private Unix directory through the protected-storage
/// descriptor boundary. Non-Unix targets fail closed because this helper is
/// currently used only for the macOS runtime root.
pub(crate) fn validate_existing_private_directory(path: &Path) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        backend::validate_existing_private_directory(path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "existing private directory validation is unsupported on this target",
        ))
    }
}

/// Run the native protected-parent durability/preflight contract without
/// blocking the Tokio executor. Unsupported targets return the backend's
/// explicit `Unsupported` error instead of acknowledging durability.
pub async fn sync_protected_parent_async(path: &Path) -> io::Result<()> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || backend::sync_parent(&path))
        .await
        .map_err(|_| io::Error::other("protected parent sync could not complete"))?
}

/// Re-open and fingerprint the currently named protected regular file.
pub fn security_metadata_fingerprint(path: &Path) -> io::Result<SecurityMetadataFingerprint> {
    Ok(open_protected_file(path, ProtectedFileAccess::ReadOnly)?.fingerprint())
}

/// Write a protected file with a unique same-directory temporary and atomically
/// replace its destination. Errors before the replacement preserve old bytes;
/// an error after the replacement is marked with `was_replaced() == true`.
pub fn write_protected_file_sync(
    destination: &Path,
    content: &[u8],
) -> Result<(), ProtectedReplaceError> {
    write_protected_file_sync_with_token(destination, content).map(|_| ())
}

/// Atomically create a complete protected file only when its destination is
/// absent. A colliding destination is never replaced or removed; native
/// collision probes may inspect its metadata without following links.
pub fn create_protected_file_if_absent_sync(
    destination: &Path,
    content: &[u8],
) -> Result<ProtectedCreateOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_sync_with_token(destination, content).map(|outcome| {
        match outcome {
            ProtectedCreateTokenOutcome::Created(_) => ProtectedCreateOutcome::Created,
            ProtectedCreateTokenOutcome::AlreadyExists => ProtectedCreateOutcome::AlreadyExists,
        }
    })
}

pub(super) fn create_protected_file_if_absent_sync_with_token(
    destination: &Path,
    content: &[u8],
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_sync_with_post_create_sync(
        destination,
        content,
        backend::sync_parent_context,
    )
}

fn create_protected_file_if_absent_sync_with_post_create_sync<F>(
    destination: &Path,
    content: &[u8],
    sync_after_create: F,
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError>
where
    F: FnOnce(&backend::WriteContext) -> io::Result<()>,
{
    let context =
        backend::prepare_write(destination).map_err(ProtectedCreateError::before_create)?;
    let temporary = unique_temp_path(destination);
    let mut file =
        backend::create_temp(&context, &temporary).map_err(ProtectedCreateError::before_create)?;
    let prepared = (|| {
        file.write_all(content)?;
        file.flush()?;
        backend::finalize_temp(&file)?;
        file.sync_all()?;
        backend::sync_parent_context(&context)?;
        Ok::<_, io::Error>(())
    })();
    if let Err(error) = prepared {
        let cleanup = backend::discard_temp(&context, &temporary, &file);
        drop(file);
        return Err(ProtectedCreateError::before_create(
            combine_create_cleanup_error(error, cleanup),
        ));
    }

    match backend::install_if_absent(&context, &file, &temporary, destination) {
        BackendCreateOutcome::Installed => {}
        BackendCreateOutcome::AlreadyExists => {
            let cleanup = backend::discard_temp(&context, &temporary, &file);
            drop(file);
            if let Err(cleanup_error) = cleanup {
                return Err(ProtectedCreateError::before_create(io::Error::other(
                    format!(
                        "protected create collided with an existing destination, but temporary cleanup failed: {cleanup_error}"
                    ),
                )));
            }
            return Ok(ProtectedCreateTokenOutcome::AlreadyExists);
        }
        BackendCreateOutcome::NotInstalled(error) => {
            let cleanup = backend::discard_temp(&context, &temporary, &file);
            drop(file);
            return Err(ProtectedCreateError::before_create(
                combine_create_cleanup_error(error, cleanup),
            ));
        }
        BackendCreateOutcome::Unknown(error) => {
            // The held source may already be the destination. Deleting through
            // its old name or handle could remove the successfully installed
            // object, so retain the object and report the uncertainty.
            drop(file);
            return Err(ProtectedCreateError::unknown(error));
        }
    }

    let fingerprint = match backend::fingerprint_open_file(&file) {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            drop(file);
            return Err(ProtectedCreateError::after_create(error, None));
        }
    };
    drop(file);
    sync_after_create(&context)
        .map_err(|error| ProtectedCreateError::after_create(error, Some(fingerprint)))?;
    Ok(ProtectedCreateTokenOutcome::Created(fingerprint))
}

fn combine_create_cleanup_error(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup_error) => io::Error::other(format!(
            "protected create failed ({error}); temporary cleanup also failed: {cleanup_error}"
        )),
    }
}

/// Write a protected file and return the fingerprint captured through the
/// still-open temporary/replacement handle. This internal variant lets the
/// expected-write registry bind suppression to the exact object that became
/// current without reopening its pathname.
pub(super) fn write_protected_file_sync_with_token(
    destination: &Path,
    content: &[u8],
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    write_protected_file_sync_with_post_replace_sync(
        destination,
        content,
        backend::sync_parent_context,
    )
}

fn write_protected_file_sync_with_post_replace_sync<F>(
    destination: &Path,
    content: &[u8],
    sync_after_replace: F,
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError>
where
    F: FnOnce(&backend::WriteContext) -> io::Result<()>,
{
    // Pin and validate every parent component before creating any bytes on
    // disk. Unix/macOS retain this descriptor through openat/renameat; the
    // Windows backend revalidates its parent handle around the Win32
    // pathname operation and documents its remaining same-user boundary.
    let context =
        backend::prepare_write(destination).map_err(ProtectedReplaceError::before_replace)?;
    let temporary = unique_temp_path(destination);
    let mut file = backend::create_temp(&context, &temporary)
        .map_err(ProtectedReplaceError::before_replace)?;
    let result = (|| {
        file.write_all(content)?;
        file.flush()?;
        backend::finalize_temp(&file)?;
        file.sync_all()?;
        backend::sync_parent_context(&context)?;
        Ok::<_, io::Error>(())
    })();
    if let Err(error) = result {
        let _ = backend::discard_temp(&context, &temporary, &file);
        drop(file);
        return Err(ProtectedReplaceError::before_replace(error));
    }

    if let Err(error) = backend::replace(&context, &file, &temporary, destination) {
        let _ = backend::discard_temp(&context, &temporary, &file);
        drop(file);
        return Err(ProtectedReplaceError::before_replace(error));
    }
    let fingerprint = match backend::fingerprint_open_file(&file) {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            drop(file);
            return Err(ProtectedReplaceError::after_replace(error, None));
        }
    };
    drop(file);
    sync_after_replace(&context)
        .map_err(|error| ProtectedReplaceError::after_replace(error, Some(fingerprint)))?;
    Ok(fingerprint)
}

/// Async wrapper that keeps native filesystem calls off the Tokio executor.
pub async fn write_protected_file_async(
    destination: &Path,
    content: &[u8],
) -> Result<(), ProtectedReplaceError> {
    write_protected_file_async_with_token(destination, content)
        .await
        .map(|_| ())
}

/// Async wrapper for atomic protected create-if-absent.
pub async fn create_protected_file_if_absent_async(
    destination: &Path,
    content: &[u8],
) -> Result<ProtectedCreateOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_async_with_token(destination, content)
        .await
        .map(|outcome| match outcome {
            ProtectedCreateTokenOutcome::Created(_) => ProtectedCreateOutcome::Created,
            ProtectedCreateTokenOutcome::AlreadyExists => ProtectedCreateOutcome::AlreadyExists,
        })
}

pub(super) async fn create_protected_file_if_absent_async_with_token(
    destination: &Path,
    content: &[u8],
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_async_with_completion(destination, content, |_, _, _| {}).await
}

/// Run one protected create on a dedicated worker whose completion is joined
/// if the async caller is cancelled. `on_complete` runs in the worker before
/// its result becomes observable; sensitive-file callers use that boundary to
/// register an installed object even when their awaiting task is aborted.
pub(super) async fn create_protected_file_if_absent_async_with_completion<F>(
    destination: &Path,
    content: &[u8],
    on_complete: F,
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError>
where
    F: FnOnce(&Path, &[u8], &Result<ProtectedCreateTokenOutcome, ProtectedCreateError>)
        + Send
        + 'static,
{
    let destination = destination.to_owned();
    let content = zeroize::Zeroizing::new(content.to_vec());
    run_create_worker(move || {
        let result = create_protected_file_if_absent_sync_with_token(&destination, &content);
        on_complete(&destination, &content, &result);
        result
    })
    .await
}

async fn run_create_worker<F>(
    operation: F,
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError>
where
    F: FnOnce() -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> + Send + 'static,
{
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let worker = std::thread::Builder::new()
        .name("mw-protected-create".to_string())
        .spawn(move || {
            let _ = sender.send(operation());
        })
        .map_err(ProtectedCreateError::before_create)?;
    let mut guard = CreateWorkerGuard::new(worker);
    let received = receiver.await;
    guard.finish().map_err(|_| {
        ProtectedCreateError::unknown(io::Error::other(
            "protected file create worker panicked before completion",
        ))
    })?;
    received.map_err(|_| {
        ProtectedCreateError::unknown(io::Error::other(
            "protected file create worker ended without reporting its result",
        ))
    })?
}

struct CreateWorkerGuard {
    worker: Option<std::thread::JoinHandle<()>>,
}

impl CreateWorkerGuard {
    fn new(worker: std::thread::JoinHandle<()>) -> Self {
        Self {
            worker: Some(worker),
        }
    }

    fn finish(&mut self) -> std::thread::Result<()> {
        self.worker.take().map_or(Ok(()), |worker| worker.join())
    }
}

impl Drop for CreateWorkerGuard {
    fn drop(&mut self) {
        // Tokio cannot cancel an already-running blocking filesystem call.
        // Joining here makes task cancellation wait until the native mutation
        // and its completion callback have reached a final reported state.
        let _ = self.finish();
    }
}

/// Async internal variant returning the exact replacement-handle token.
pub(super) async fn write_protected_file_async_with_token(
    destination: &Path,
    content: &[u8],
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    let destination = destination.to_owned();
    let content = zeroize::Zeroizing::new(content.to_vec());
    tokio::task::spawn_blocking(move || {
        write_protected_file_sync_with_token(&destination, &content)
    })
    .await
    .map_err(|_| {
        ProtectedReplaceError::before_replace(io::Error::other(
            "protected file write could not complete",
        ))
    })?
}

fn unique_temp_path(destination: &Path) -> PathBuf {
    let directory = destination.parent().unwrap_or_else(|| Path::new("."));
    let name = destination
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("file"));
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(".");
    temporary_name.push(uuid::Uuid::new_v4().simple().to_string());
    temporary_name.push(".tmp");
    directory.join(temporary_name)
}

#[cfg(test)]
mod remove_tests {
    use super::*;

    #[test]
    fn post_remove_failure_preserves_removed_state() {
        let error = finish_remove(BackendRemoveOutcome::RemovedDurabilityUncertain(
            io::Error::other("directory sync failed"),
        ))
        .expect_err("post-remove durability failure must remain visible");

        assert!(error.was_removed());
        assert_eq!(error.state(), ProtectedRemoveState::Removed);
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let (was_removed, source) = error.into_parts();
        assert!(was_removed);
        assert_eq!(source.to_string(), "directory sync failed");
    }

    #[test]
    fn quarantine_restore_failure_preserves_unknown_removal_state() {
        let error = finish_remove(BackendRemoveOutcome::Unknown(io::Error::other(
            "quarantine restoration could not be confirmed",
        )))
        .expect_err("unconfirmed quarantine restoration must remain unknown");

        assert_eq!(error.state(), ProtectedRemoveState::Unknown);
        assert!(!error.was_removed());
        assert!(error.to_string().contains("state is unknown"));
    }

    #[tokio::test]
    async fn blocking_worker_join_failure_reports_unknown_removal_state() {
        let join_error = tokio::task::spawn_blocking(|| {
            panic!("simulate a removal worker panic");
        })
        .await
        .expect_err("simulated worker panic must become a join error");

        let error = finish_remove_task(Err(join_error))
            .expect_err("worker failure must remain visible to the caller");
        assert_eq!(error.state(), ProtectedRemoveState::Unknown);
        assert!(!error.was_removed());
        assert!(error.to_string().contains("state is unknown"));
        let (state, source) = error.into_state_parts();
        assert_eq!(state, ProtectedRemoveState::Unknown);
        assert!(source.to_string().contains("without reporting its result"));
    }
}

#[cfg(test)]
mod legacy_path_tests {
    use super::is_recognized_legacy_storage_ancestor;
    use std::path::Path;

    #[test]
    fn recognizes_only_bounded_modelwarden_ancestor_shapes() {
        assert!(is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/.modelwarden",
        )));
        assert!(is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/.modelwarden/logs",
        )));
        assert!(is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/.modelwarden/logs/diagnostics",
        )));
        assert!(!is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/custom/logs",
        )));
        assert!(!is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/.modelwarden/custom/logs",
        )));
        assert!(!is_recognized_legacy_storage_ancestor(Path::new(
            "/home/alice/.modelwarden/logs/diagnostics/extra",
        )));
    }
}

#[cfg(test)]
mod replace_tests {
    use super::*;

    #[test]
    fn post_replace_sync_failure_reports_replaced_bytes() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("protected-config.json");
        write_protected_file_sync(&path, b"old bytes").unwrap();

        let error = write_protected_file_sync_with_post_replace_sync(&path, b"new bytes", |_| {
            Err(io::Error::other("synthetic parent sync failure"))
        })
        .expect_err("post-replacement sync failure must be returned");

        assert!(error.was_replaced());
        assert_eq!(
            error.security_fingerprint(),
            Some(security_metadata_fingerprint(&path).unwrap()),
            "post-replacement durability errors must retain the open-handle token"
        );
        assert_eq!(std::fs::read(path).unwrap(), b"new bytes");
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod create_tests {
    use super::*;

    fn assert_no_temporary(directory: &Path, destination_name: &str) {
        let prefix = format!(".{destination_name}.");
        let leftovers = std::fs::read_dir(directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(&prefix) && name.ends_with(".tmp"))
            .collect::<Vec<_>>();
        assert!(
            leftovers.is_empty(),
            "temporary files leaked: {leftovers:?}"
        );
    }

    #[test]
    fn create_if_absent_never_replaces_existing_bytes() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");

        assert_eq!(
            create_protected_file_if_absent_sync(&path, b"first").unwrap(),
            ProtectedCreateOutcome::Created
        );
        assert_eq!(
            create_protected_file_if_absent_sync(&path, b"second").unwrap(),
            ProtectedCreateOutcome::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_no_temporary(directory.path(), "config.json");
    }

    #[test]
    fn post_create_sync_failure_reports_created_bytes_and_token() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");

        let error =
            create_protected_file_if_absent_sync_with_post_create_sync(&path, b"created", |_| {
                Err(io::Error::other("synthetic post-create sync failure"))
            })
            .expect_err("post-create durability failure must be visible");

        assert_eq!(error.state(), ProtectedCreateState::Created);
        assert_eq!(
            error.security_fingerprint(),
            Some(security_metadata_fingerprint(&path).unwrap())
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"created");
        assert_no_temporary(directory.path(), "config.json");
    }

    #[test]
    fn competing_creators_install_exactly_one_complete_document() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let mut workers = Vec::new();

        for candidate in [
            b"first candidate".as_slice(),
            b"second candidate".as_slice(),
        ] {
            let path = path.clone();
            let barrier = barrier.clone();
            let candidate = candidate.to_vec();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                create_protected_file_if_absent_sync(&path, &candidate)
                    .map(|outcome| (outcome, candidate))
            }));
        }

        barrier.wait();
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            results
                .iter()
                .filter(|(outcome, _)| *outcome == ProtectedCreateOutcome::Created)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|(outcome, _)| *outcome == ProtectedCreateOutcome::AlreadyExists)
                .count(),
            1
        );
        let winner = results
            .iter()
            .find(|(outcome, _)| *outcome == ProtectedCreateOutcome::Created)
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), winner.1);
        assert_no_temporary(directory.path(), "config.json");
    }

    #[cfg(unix)]
    #[test]
    fn existing_symlink_is_not_followed_or_replaced() {
        use std::os::unix::fs::symlink;

        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let target = directory.path().join("winner.json");
        std::fs::write(&target, b"winner").unwrap();
        let path = directory.path().join("config.json");
        symlink(&target, &path).unwrap();

        assert_eq!(
            create_protected_file_if_absent_sync(&path, b"attacker").unwrap(),
            ProtectedCreateOutcome::AlreadyExists
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"winner");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_no_temporary(directory.path(), "config.json");
    }

    #[tokio::test]
    async fn cancelled_async_create_waits_for_a_started_worker() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("cancel-before-create.json");
        let worker_path = path.clone();
        let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(1);

        let task = tokio::spawn(run_create_worker(move || {
            started_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
            create_protected_file_if_absent_sync_with_token(&worker_path, b"created")
        }));
        tokio::time::timeout(std::time::Duration::from_secs(5), started_receiver)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        release_sender.send(()).unwrap();
        let cancelled = task.await.expect_err("the awaiting task must be cancelled");

        assert!(cancelled.is_cancelled());
        assert_eq!(std::fs::read(&path).unwrap(), b"created");
        assert_no_temporary(directory.path(), "cancel-before-create.json");
    }

    #[tokio::test]
    async fn cancelled_async_create_runs_completion_after_install() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("cancel-after-install.json");
        let worker_path = path.clone();
        let completed = std::sync::Arc::new(AtomicBool::new(false));
        let worker_completed = completed.clone();
        let (installed_sender, installed_receiver) = tokio::sync::oneshot::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(1);

        let task = tokio::spawn(run_create_worker(move || {
            let result = create_protected_file_if_absent_sync_with_post_create_sync(
                &worker_path,
                b"created",
                |_| {
                    installed_sender.send(()).unwrap();
                    release_receiver.recv().unwrap();
                    Ok(())
                },
            );
            worker_completed.store(true, Ordering::SeqCst);
            result
        }));
        tokio::time::timeout(std::time::Duration::from_secs(5), installed_receiver)
            .await
            .unwrap()
            .unwrap();
        task.abort();
        release_sender.send(()).unwrap();
        let cancelled = task.await.expect_err("the awaiting task must be cancelled");

        assert!(cancelled.is_cancelled());
        assert!(completed.load(Ordering::SeqCst));
        assert_eq!(std::fs::read(&path).unwrap(), b"created");
        assert_no_temporary(directory.path(), "cancel-after-install.json");
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod append_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn strict_create_append_returns_private_handle_and_refuses_existing_file() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("exclusive.jsonl");
        let protected = create_protected_file_for_append(&path).unwrap();
        let identity = protected.identity().clone();
        let mut file = protected.file();
        file.write_all(b"first\n").unwrap();
        file.sync_data().unwrap();

        let collision = create_protected_file_for_append(&path).err().unwrap();
        assert_eq!(collision.kind(), io::ErrorKind::AlreadyExists);
        let observed = open_protected_file(&path, ProtectedFileAccess::ReadOnly).unwrap();
        assert_eq!(observed.identity(), &identity);
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");

        file.write_all(b"second\n").unwrap();
        file.sync_data().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first\nsecond\n");
    }

    #[test]
    fn strict_create_append_does_not_open_a_competing_creator() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("competing.jsonl");
        let sync_calls = Cell::new(0);
        let result = create_protected_file_for_append_with_sync(&path, |path| {
            sync_calls.set(sync_calls.get() + 1);
            backend::sync_parent(path)?;
            write_protected_file_sync(path, b"competitor\n").unwrap();
            Ok(())
        });

        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(sync_calls.get(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), b"competitor\n");
        open_protected_file(&path, ProtectedFileAccess::ReadOnly).unwrap();
    }

    #[test]
    fn strict_create_append_keeps_created_handle_after_path_replacement() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("created.jsonl");
        let moved = directory.path().join("moved.jsonl");
        let sync_calls = Cell::new(0);
        let protected = create_protected_file_for_append_with_sync(&path, |path| {
            backend::sync_parent(path)?;
            sync_calls.set(sync_calls.get() + 1);
            if sync_calls.get() == 2 {
                std::fs::rename(path, &moved)?;
                write_protected_file_sync(path, b"replacement\n").unwrap();
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(sync_calls.get(), 2);
        let moved_handle = open_protected_file(&moved, ProtectedFileAccess::ReadOnly).unwrap();
        assert_eq!(
            protected.identity().volume(),
            moved_handle.identity().volume()
        );
        assert_eq!(
            protected.identity().object(),
            moved_handle.identity().object()
        );
        let mut file = protected.file();
        file.write_all(b"held\n").unwrap();
        file.sync_data().unwrap();

        assert_eq!(std::fs::read(&moved).unwrap(), b"held\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement\n");
    }

    #[test]
    fn strict_create_append_pre_sync_failure_creates_nothing() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("pre-sync.jsonl");
        let result = create_protected_file_for_append_with_sync(&path, |_| {
            Err(io::Error::other("synthetic pre-create parent sync failure"))
        });

        assert!(result.err().unwrap().to_string().contains("pre-create"));
        assert!(!path.exists());
    }

    #[test]
    fn strict_create_append_post_sync_failure_retains_protected_empty_file() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("post-sync.jsonl");
        let sync_calls = Cell::new(0);
        let result = create_protected_file_for_append_with_sync(&path, |path| {
            sync_calls.set(sync_calls.get() + 1);
            if sync_calls.get() == 1 {
                backend::sync_parent(path)
            } else {
                Err(io::Error::other(
                    "synthetic post-create parent sync failure",
                ))
            }
        });

        let error = result.err().unwrap();
        assert_eq!(sync_calls.get(), 2);
        assert!(error.to_string().contains("append file was created"));
        assert!(error.to_string().contains("empty file may remain"));
        let file = open_protected_file(&path, ProtectedFileAccess::ReadOnly).unwrap();
        assert_eq!(file.file().metadata().unwrap().len(), 0);
        assert_eq!(
            create_protected_file_for_append(&path)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn post_create_parent_sync_failure_reports_empty_file_without_payload() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("append.jsonl");
        let sync_calls = Cell::new(0);

        let result = open_protected_file_for_append_with_sync(&path, |_| {
            let call = sync_calls.get();
            sync_calls.set(call + 1);
            if call == 0 {
                Ok(())
            } else {
                Err(io::Error::other(
                    "synthetic post-create parent sync failure",
                ))
            }
        });
        let error = match result {
            Ok(_) => panic!("post-create parent sync failure must be reported"),
            Err(error) => error,
        };

        assert_eq!(sync_calls.get(), 2);
        assert!(error.to_string().contains("append file was created"));
        assert!(error.to_string().contains("empty file may remain"));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }
}

/// Call-local namespace effect; this is never a preservation receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedQuarantineState {
    /// This call did not move anything; another actor may have changed a name.
    NotMoved,
    /// The expected object was observed moved, but final confirmation failed.
    MovedUnconfirmed,
    /// The attempted move's object or namespace effect could not be proven.
    Unknown,
}

/// Fixed diagnostics without payloads or raw native error text.
pub struct ProtectedQuarantineError {
    state: ProtectedQuarantineState,
    kind: io::ErrorKind,
    possible_path: Option<PathBuf>,
}

impl ProtectedQuarantineError {
    fn new(
        state: ProtectedQuarantineState,
        kind: io::ErrorKind,
        possible_path: Option<PathBuf>,
    ) -> Self {
        Self {
            state,
            kind,
            possible_path,
        }
    }
    pub fn state(&self) -> ProtectedQuarantineState {
        self.state
    }
    pub fn kind(&self) -> io::ErrorKind {
        self.kind
    }
    /// A selected destination with possible effects, not proof of its existence
    /// or current binding to the rejected object.
    pub fn possible_quarantine_path(&self) -> Option<&Path> {
        self.possible_path.as_deref()
    }
}

impl std::fmt::Display for ProtectedQuarantineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.state {
            ProtectedQuarantineState::NotMoved => "protected quarantine did not move the source",
            ProtectedQuarantineState::MovedUnconfirmed => {
                "protected quarantine move was not confirmed"
            }
            ProtectedQuarantineState::Unknown => "protected quarantine namespace state is unknown",
        })
    }
}
impl std::fmt::Debug for ProtectedQuarantineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtectedQuarantineError")
            .field("state", &self.state)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}
impl std::error::Error for ProtectedQuarantineError {}

/// Minted only after exact preservation and protected-parent confirmation.
pub struct ConfirmedSensitiveFileQuarantine {
    path: PathBuf,
}

impl ConfirmedSensitiveFileQuarantine {
    pub fn path(&self) -> &Path {
        &self.path
    }
}
impl std::fmt::Debug for ConfirmedSensitiveFileQuarantine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ConfirmedSensitiveFileQuarantine([CONFIRMED])")
    }
}

pub(super) fn quarantine_protected_snapshot_sync(
    source: &Path,
    observed: &super::SensitiveFileSnapshot,
) -> Result<ConfirmedSensitiveFileQuarantine, ProtectedQuarantineError> {
    quarantine_protected_snapshot_with_hooks(
        source,
        observed,
        uuid::Uuid::new_v4,
        |_, _| {},
        |_| {},
        backend::sync_parent_context,
    )
}

fn quarantine_protected_snapshot_with_hooks(
    source: &Path,
    observed: &super::SensitiveFileSnapshot,
    mut next_id: impl FnMut() -> uuid::Uuid,
    mut before_move: impl FnMut(&Path, &Path),
    mut after_move: impl FnMut(&Path),
    mut sync_parent: impl FnMut(&backend::WriteContext) -> io::Result<()>,
) -> Result<ConfirmedSensitiveFileQuarantine, ProtectedQuarantineError> {
    use ProtectedQuarantineState::{MovedUnconfirmed, NotMoved, Unknown};
    let before = |error: io::Error| ProtectedQuarantineError::new(NotMoved, error.kind(), None);
    let source = std::path::absolute(source).map_err(before)?;
    let (context, held) = backend::prepare_quarantine(&source).map_err(before)?;
    let basename = source.file_name().ok_or_else(|| {
        ProtectedQuarantineError::new(NotMoved, io::ErrorKind::InvalidInput, None)
    })?;
    let parent = source.parent().ok_or_else(|| {
        ProtectedQuarantineError::new(NotMoved, io::ErrorKind::InvalidInput, None)
    })?;
    let mut attempted = std::collections::HashSet::new();
    for _ in 0..8 {
        backend::quarantine_parent(&context).map_err(before)?;
        quarantine_snapshot_matches(&held, &source, observed, true).map_err(before)?;
        let id = next_id();
        if !attempted.insert(id) {
            return Err(ProtectedQuarantineError::new(
                NotMoved,
                io::ErrorKind::InvalidData,
                None,
            ));
        }
        let mut name = basename.to_os_string();
        name.push(format!(".rejected-{id}"));
        let destination = parent.join(name);
        before_move(&source, &destination);
        match backend::quarantine_move(&context, &held, &source, &destination) {
            BackendCreateOutcome::AlreadyExists => continue,
            BackendCreateOutcome::NotInstalled(error) => return Err(before(error)),
            BackendCreateOutcome::Unknown(error) => {
                return Err(ProtectedQuarantineError::new(
                    Unknown,
                    error.kind(),
                    Some(destination),
                ));
            }
            BackendCreateOutcome::Installed => {}
        }
        let unconfirmed = |error: io::Error| {
            ProtectedQuarantineError::new(MovedUnconfirmed, error.kind(), Some(destination.clone()))
        };
        after_move(&destination);
        backend::quarantine_parent(&context).map_err(unconfirmed)?;
        if !backend::quarantine_source_absent(&context, &source).map_err(unconfirmed)? {
            return Err(unconfirmed(io::Error::from(io::ErrorKind::AlreadyExists)));
        }
        sync_parent(&context).map_err(unconfirmed)?;
        let preserved =
            backend::open(&destination, ProtectedFileAccess::ReadOnly).map_err(unconfirmed)?;
        quarantine_snapshot_matches(&preserved, &destination, observed, false)
            .map_err(unconfirmed)?;
        backend::quarantine_parent(&context).map_err(unconfirmed)?;
        if !backend::quarantine_source_absent(&context, &source).map_err(unconfirmed)? {
            return Err(unconfirmed(io::Error::from(io::ErrorKind::AlreadyExists)));
        }
        // Point-in-time checks do not defeat a hostile same-UID/root actor
        // racing after the final check. Never restore, unlink or discard names.
        return Ok(ConfirmedSensitiveFileQuarantine { path: destination });
    }
    Err(ProtectedQuarantineError::new(
        NotMoved,
        io::ErrorKind::AlreadyExists,
        None,
    ))
}

fn quarantine_snapshot_matches(
    file: &ProtectedFile,
    path: &Path,
    observed: &super::SensitiveFileSnapshot,
    original_path: bool,
) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let same_object = file.identity().volume() == observed.identity.volume()
        && file.identity().object() == observed.identity.object();
    if !same_object
        || (original_path && file.identity() != &observed.identity)
        || file.fingerprint() != observed.fingerprint
        || file.policy_fingerprint() != observed.policy_fingerprint
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let limit = u64::try_from(observed.bytes.as_slice().len())
        .ok()
        .and_then(|length| length.checked_add(1))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut reader = file.file();
    reader.seek(SeekFrom::Start(0))?;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    reader.take(limit).read_to_end(&mut bytes)?;
    if bytes.as_slice() != observed.bytes.as_slice()
        || file.revalidate_current_path(path)? != observed.fingerprint
    {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn f5_test_replace_with_sync_error(
    path: &Path,
    bytes: &[u8],
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    write_protected_file_sync_with_post_replace_sync(path, bytes, |_| {
        Err(io::Error::from(io::ErrorKind::Other))
    })
}
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn f5_test_create_with_sync_error(
    path: &Path,
    bytes: &[u8],
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_sync_with_post_create_sync(path, bytes, |_| {
        Err(io::Error::from(io::ErrorKind::Other))
    })
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn f5_test_unknown_create_error() -> ProtectedCreateError {
    ProtectedCreateError::unknown(io::Error::from(io::ErrorKind::Interrupted))
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod f5_quarantine_tests {
    use super::*;
    use crate::sensitive_file::{
        private_test_tempdir, read_sensitive_file_snapshot_sync, write_sensitive_file_sync,
    };

    fn sample() -> (
        tempfile::TempDir,
        PathBuf,
        super::super::SensitiveFileSnapshot,
    ) {
        let directory = private_test_tempdir().unwrap();
        let source = directory.path().join("state.json");
        write_sensitive_file_sync(&source, b"endpoint-sentinel model-sentinel marker-sentinel")
            .unwrap();
        let observed = read_sensitive_file_snapshot_sync(&source, 128).unwrap();
        (directory, source, observed)
    }

    #[test]
    fn f5_quarantine_confirms_exact_bytes_identity_policy_and_private_name() {
        let (_directory, source, observed) = sample();
        let receipt = quarantine_protected_snapshot_sync(&source, &observed).unwrap();
        let preserved = read_sensitive_file_snapshot_sync(receipt.path(), 128).unwrap();
        assert!(!source.exists());
        assert_eq!(preserved.bytes.as_slice(), observed.bytes.as_slice());
        assert_eq!(preserved.identity.volume(), observed.identity.volume());
        assert_eq!(preserved.identity.object(), observed.identity.object());
        assert_eq!(preserved.fingerprint, observed.fingerprint);
        assert_eq!(preserved.policy_fingerprint, observed.policy_fingerprint);
        let name = receipt.path().file_name().unwrap().to_str().unwrap();
        assert!(uuid::Uuid::parse_str(name.strip_prefix("state.json.rejected-").unwrap()).is_ok());
        for sentinel in [
            "endpoint-sentinel",
            "model-sentinel",
            "marker-sentinel",
            ".tmp",
        ] {
            assert!(!name.contains(sentinel));
            assert!(!format!("{receipt:?}").contains(sentinel));
        }
    }

    #[test]
    fn f5_quarantine_eight_collisions_leave_every_object_untouched() {
        let (_directory, source, observed) = sample();
        let mut collisions = Vec::new();
        for index in 1..=8_u128 {
            let path = source.with_file_name(format!(
                "state.json.rejected-{}",
                uuid::Uuid::from_u128(index)
            ));
            write_sensitive_file_sync(&path, b"occupied").unwrap();
            let snapshot = read_sensitive_file_snapshot_sync(&path, 64).unwrap();
            collisions.push((path, snapshot));
        }
        let mut attempts = 0_u128;
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            || {
                attempts += 1;
                uuid::Uuid::from_u128(attempts)
            },
            |_, _| {},
            |_| {},
            backend::sync_parent_context,
        )
        .unwrap_err();
        assert_eq!(attempts, 8);
        assert_eq!(error.state(), ProtectedQuarantineState::NotMoved);
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(error.possible_quarantine_path().is_none());
        let unchanged = read_sensitive_file_snapshot_sync(&source, 128).unwrap();
        assert_eq!(unchanged.identity, observed.identity);
        assert_eq!(unchanged.fingerprint, observed.fingerprint);
        assert_eq!(unchanged.bytes.as_slice(), observed.bytes.as_slice());
        for (path, before) in collisions {
            let after = read_sensitive_file_snapshot_sync(&path, 64).unwrap();
            assert_eq!(after.identity, before.identity);
            assert_eq!(after.fingerprint, before.fingerprint);
            assert_eq!(after.bytes.as_slice(), b"occupied");
        }
    }

    #[test]
    fn f5_quarantine_wrong_object_or_pre_move_content_drift_never_moves() {
        let (directory, source, observed) = sample();
        let other = directory.path().join("other.json");
        write_sensitive_file_sync(&other, observed.bytes.as_slice()).unwrap();
        let error = quarantine_protected_snapshot_sync(&other, &observed).unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::NotMoved);
        assert!(other.exists());
        std::fs::write(&source, b"changed-in-place").unwrap();
        let error = quarantine_protected_snapshot_sync(&source, &observed).unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::NotMoved);
        assert_eq!(std::fs::read(&source).unwrap(), b"changed-in-place");
    }

    #[test]
    fn f5_quarantine_source_swap_before_native_check_preserves_both_names() {
        let (directory, source, observed) = sample();
        let saved = directory.path().join("saved-original.json");
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            uuid::Uuid::new_v4,
            |source, _| {
                std::fs::rename(source, &saved).unwrap();
                write_sensitive_file_sync(source, b"replacement").unwrap();
            },
            |_| {},
            backend::sync_parent_context,
        )
        .unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::NotMoved);
        assert_eq!(std::fs::read(&saved).unwrap(), observed.bytes.as_slice());
        assert_eq!(std::fs::read(&source).unwrap(), b"replacement");
        assert!(error.possible_quarantine_path().is_none());
    }

    #[test]
    fn f5_quarantine_post_move_sync_error_is_not_a_receipt_and_redacts_data() {
        let (_directory, source, observed) = sample();
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            uuid::Uuid::new_v4,
            |_, _| {},
            |_| {},
            |_| Err(io::Error::other("endpoint-sentinel")),
        )
        .unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::MovedUnconfirmed);
        assert!(!source.exists());
        assert_eq!(
            std::fs::read(error.possible_quarantine_path().unwrap()).unwrap(),
            observed.bytes.as_slice()
        );
        assert!(!format!("{error} {error:?}").contains("endpoint-sentinel"));
    }

    #[test]
    fn f5_quarantine_post_move_content_drift_never_confirms() {
        let (_directory, source, observed) = sample();
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            uuid::Uuid::new_v4,
            |_, _| {},
            |destination| {
                std::fs::write(destination, b"post-move-drift").unwrap();
            },
            backend::sync_parent_context,
        )
        .unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::MovedUnconfirmed);
        assert_eq!(
            std::fs::read(error.possible_quarantine_path().unwrap()).unwrap(),
            b"post-move-drift"
        );
    }

    #[test]
    fn f5_quarantine_post_move_same_bytes_new_object_never_confirms() {
        let (directory, source, observed) = sample();
        let saved = directory.path().join("saved-quarantine.json");
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            uuid::Uuid::new_v4,
            |_, _| {},
            |destination| {
                std::fs::rename(destination, &saved).unwrap();
                write_sensitive_file_sync(destination, observed.bytes.as_slice()).unwrap();
            },
            backend::sync_parent_context,
        )
        .unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::MovedUnconfirmed);
        assert_eq!(std::fs::read(&saved).unwrap(), observed.bytes.as_slice());
        assert_eq!(
            std::fs::read(error.possible_quarantine_path().unwrap()).unwrap(),
            observed.bytes.as_slice()
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn f5_quarantine_post_move_security_drift_never_confirms() {
        use std::os::unix::fs::PermissionsExt;
        let (_directory, source, observed) = sample();
        let error = quarantine_protected_snapshot_with_hooks(
            &source,
            &observed,
            uuid::Uuid::new_v4,
            |_, _| {},
            |destination| {
                std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o400))
                    .unwrap();
            },
            backend::sync_parent_context,
        )
        .unwrap_err();
        assert_eq!(error.state(), ProtectedQuarantineState::MovedUnconfirmed);
        assert_eq!(
            std::fs::metadata(error.possible_quarantine_path().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o400
        );
    }
}

pub(super) fn create_protected_file_if_absent_f5_strict_sync_with_token(
    destination: &Path,
    content: &[u8],
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_f5_strict_with_post_create_sync(
        destination,
        content,
        backend::sync_parent_context,
    )
}

fn create_protected_file_if_absent_f5_strict_with_post_create_sync(
    destination: &Path,
    content: &[u8],
    sync_after_create: impl FnOnce(&backend::WriteContext) -> io::Result<()>,
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    let context =
        backend::prepare_write(destination).map_err(ProtectedCreateError::before_create)?;
    backend::quarantine_parent(&context).map_err(ProtectedCreateError::before_create)?;
    let temporary = unique_temp_path(destination);
    // Only an explicit pre-creation control-flow refusal is retryable here.
    // Creator-attempt uncertainty is never inferred away from absence/kind;
    // ownership is bound from the actual returned handle before any write.
    let raw = match backend::create_temp_f5_strict(&context, &temporary) {
        Ok(file) => file,
        Err(F5TempCreateError::BeforeCreate(error)) => {
            return Err(ProtectedCreateError::before_create(error));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Err(F5TempCreateError::Uncertain(error)) => {
            return Err(ProtectedCreateError::unknown(error));
        }
    };
    let held =
        backend::bind_f5_created_temp(&temporary, raw).map_err(ProtectedCreateError::unknown)?;
    let prepared = (|| {
        backend::quarantine_parent(&context)?;
        held.revalidate_current_path(&temporary)?;
        let mut writer = held.file();
        writer.write_all(content)?;
        writer.flush()?;
        backend::finalize_temp(held.file())?;
        held.file().sync_all()?;
        backend::sync_parent_context(&context)?;
        f5_before_install_checkpoint(&context, &held, &temporary, destination)?;
        Ok::<_, io::Error>(())
    })();
    if let Err(error) = prepared {
        return Err(f5_finish_pre_install_error(
            &context,
            &temporary,
            destination,
            held,
            error,
        ));
    }
    match backend::install_if_absent_f5_strict(&context, held.file(), &temporary, destination) {
        BackendCreateOutcome::Installed => {}
        BackendCreateOutcome::AlreadyExists => {
            // Strict backends return this ONLY before a native install call.
            return match f5_cleanup_owned_before_install(&context, &temporary, destination, held) {
                Ok(()) => Ok(ProtectedCreateTokenOutcome::AlreadyExists),
                Err(cleanup) => Err(f5_cleanup_unknown(
                    io::Error::from(io::ErrorKind::AlreadyExists),
                    cleanup,
                )),
            };
        }
        BackendCreateOutcome::NotInstalled(error) => {
            // This is a pre-attempt refusal in the closed strict backend graph.
            return Err(f5_finish_pre_install_error(
                &context,
                &temporary,
                destination,
                held,
                error,
            ));
        }
        BackendCreateOutcome::Unknown(error) => {
            // Once installation was attempted, never remove/restore/discard
            // even if its old temporary name again appears to match.
            drop(held);
            return Err(ProtectedCreateError::unknown(error));
        }
    }
    let fingerprint = match backend::fingerprint_open_file(held.file()) {
        Ok(fingerprint) => fingerprint,
        Err(error) => {
            drop(held);
            return Err(ProtectedCreateError::after_create(error, None));
        }
    };
    drop(held);
    sync_after_create(&context)
        .map_err(|error| ProtectedCreateError::after_create(error, Some(fingerprint)))?;
    Ok(ProtectedCreateTokenOutcome::Created(fingerprint))
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn f5_test_strict_create_with_sync_error(
    path: &Path,
    bytes: &[u8],
) -> Result<ProtectedCreateTokenOutcome, ProtectedCreateError> {
    create_protected_file_if_absent_f5_strict_with_post_create_sync(path, bytes, |_| {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    })
}

pub(super) enum F5TempCreateError {
    BeforeCreate(io::Error),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Uncertain(io::Error),
}

#[derive(Debug)]
struct F5OwnedTempCleanupUnconfirmed {
    original_kind: io::ErrorKind,
    cleanup_kind: io::ErrorKind,
}

impl std::fmt::Display for F5OwnedTempCleanupUnconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "owned temporary cleanup was not confirmed (original kind: {:?}, cleanup kind: {:?})",
            self.original_kind, self.cleanup_kind,
        )
    }
}
impl std::error::Error for F5OwnedTempCleanupUnconfirmed {}

fn f5_cleanup_unknown(original: io::Error, cleanup: io::Error) -> ProtectedCreateError {
    let kind = original.kind();
    ProtectedCreateError::unknown(io::Error::new(
        kind,
        F5OwnedTempCleanupUnconfirmed {
            original_kind: kind,
            cleanup_kind: cleanup.kind(),
        },
    ))
}

fn f5_finish_pre_install_error(
    context: &backend::WriteContext,
    temporary: &Path,
    destination: &Path,
    held: ProtectedFile,
    original: io::Error,
) -> ProtectedCreateError {
    match f5_cleanup_owned_before_install(context, temporary, destination, held) {
        // Preserve the original error, including its transient kind, only
        // after actual protected removal and the closed-handle postchecks.
        Ok(()) => ProtectedCreateError::before_create(original),
        Err(cleanup) => f5_cleanup_unknown(original, cleanup),
    }
}

fn f5_cleanup_owned_before_install(
    context: &backend::WriteContext,
    temporary: &Path,
    _destination: &Path,
    held: ProtectedFile,
) -> io::Result<()> {
    let removed = (|| {
        backend::quarantine_parent(context)?;
        if held.revalidate_current_path(temporary)? != held.fingerprint() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        {
            let failure = F5_PRE_INSTALL_FAILURES.with(|slot| slot.borrow_mut().1.take());
            if let Some(failure) = failure {
                return Err(failure(context, &held, temporary, _destination));
            }
        }
        match remove_protected_file_if_identity(temporary, held.identity()) {
            Ok(true) => Ok(()),
            // Missing can mean moved elsewhere, not confirmed cleanup.
            Ok(false) => Err(io::Error::other("owned temporary removal was not observed")),
            Err(error) => Err(error.into_state_parts().1),
        }
    })();
    // Windows POSIX disposition may retain storage until all handles close.
    drop(held);
    removed?;
    backend::quarantine_parent(context)?;
    if !backend::quarantine_source_absent(context, temporary)? {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

fn f5_before_install_checkpoint(
    context: &backend::WriteContext,
    held: &ProtectedFile,
    temporary: &Path,
    _destination: &Path,
) -> io::Result<()> {
    backend::quarantine_parent(context)?;
    held.revalidate_current_path(temporary)?;
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    {
        let failure = F5_PRE_INSTALL_FAILURES.with(|slot| slot.borrow_mut().0.take());
        if let Some(failure) = failure {
            return Err(failure(context, held, temporary, _destination));
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
type F5PreInstallFailure =
    Box<dyn FnOnce(&backend::WriteContext, &ProtectedFile, &Path, &Path) -> io::Error>;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
std::thread_local! {
    static F5_PRE_INSTALL_FAILURES:
        std::cell::RefCell<(Option<F5PreInstallFailure>, Option<F5PreInstallFailure>)> =
        const { std::cell::RefCell::new((None, None)) };
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
struct F5PreInstallFailureGuard(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl Drop for F5PreInstallFailureGuard {
    fn drop(&mut self) {
        F5_PRE_INSTALL_FAILURES.with(|slot| {
            let mut slot = slot.borrow_mut();
            drop(slot.0.take());
            drop(slot.1.take());
        });
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn f5_set_pre_install_failures(
    before_install: Option<F5PreInstallFailure>,
    before_cleanup: Option<F5PreInstallFailure>,
) -> F5PreInstallFailureGuard {
    F5_PRE_INSTALL_FAILURES.with(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(
            slot.0.is_none() && slot.1.is_none(),
            "pre-install faults already installed"
        );
        *slot = (before_install, before_cleanup);
    });
    F5PreInstallFailureGuard(std::marker::PhantomData)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod f5_pre_install_cleanup_tests {
    use super::*;

    fn observe_owned(
        context: &backend::WriteContext,
        held: &ProtectedFile,
        temporary: &Path,
    ) -> crate::sensitive_file::SensitiveFileSnapshot {
        backend::quarantine_parent(context).unwrap();
        assert_eq!(
            held.revalidate_current_path(temporary).unwrap(),
            held.fingerprint()
        );
        let snapshot =
            crate::sensitive_file::read_sensitive_file_snapshot_sync(temporary, 64).unwrap();
        assert_eq!(&snapshot.identity, held.identity());
        assert_eq!(snapshot.fingerprint, held.fingerprint());
        assert_eq!(snapshot.policy_fingerprint, held.policy_fingerprint());
        assert_eq!(snapshot.bytes.as_slice(), b"candidate");
        snapshot
    }

    fn assert_saved(path: &Path, observed: &crate::sensitive_file::SensitiveFileSnapshot) {
        let current = crate::sensitive_file::read_sensitive_file_snapshot_sync(path, 64).unwrap();
        assert_eq!(current.identity.volume(), observed.identity.volume());
        assert_eq!(current.identity.object(), observed.identity.object());
        assert_eq!(current.fingerprint, observed.fingerprint);
        assert_eq!(current.policy_fingerprint, observed.policy_fingerprint);
        assert_eq!(current.bytes.as_slice(), observed.bytes.as_slice());
    }

    #[test]
    fn f5_pre_install_repeated_closed_transients_remove_real_owned_temps() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let destination = directory.path().join("state.json");
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
        ] {
            for _ in 0..8 {
                let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
                let observed_in_fault = observed.clone();
                let _fault = f5_set_pre_install_failures(
                    Some(Box::new(move |context, held, temporary, destination| {
                        assert!(!destination.exists());
                        let snapshot = observe_owned(context, held, temporary);
                        *observed_in_fault.borrow_mut() =
                            Some((temporary.to_path_buf(), snapshot.fingerprint));
                        io::Error::new(kind, "injected closed transient before installation")
                    })),
                    None,
                );
                let error = crate::sensitive_file::create_sensitive_file_if_absent_sync(
                    &destination,
                    b"candidate",
                )
                .unwrap_err();
                let (temporary, fingerprint) = observed.borrow_mut().take().unwrap();
                assert_eq!(error.state(), ProtectedCreateState::NotCreated);
                assert_eq!(error.kind(), kind);
                assert_eq!(error.security_fingerprint(), None);
                assert!(!temporary.exists());
                assert!(!destination.exists());
                assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
                assert!(!crate::sensitive_file::is_expected_write(
                    &destination,
                    b"candidate",
                    fingerprint,
                ));
            }
        }
    }

    #[test]
    fn f5_pre_install_rename_away_is_unknown_not_successful_cleanup() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let destination = directory.path().join("state.json");
        let saved = directory.path().join("saved-original");
        let saved_in_fault = saved.clone();
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let observed_in_fault = observed.clone();
        let _fault = f5_set_pre_install_failures(
            Some(Box::new(move |context, held, temporary, destination| {
                assert!(!destination.exists());
                let snapshot = observe_owned(context, held, temporary);
                std::fs::rename(temporary, &saved_in_fault).unwrap();
                *observed_in_fault.borrow_mut() = Some((temporary.to_path_buf(), snapshot));
                io::Error::new(io::ErrorKind::Interrupted, "rename-away-sentinel")
            })),
            None,
        );
        let error =
            crate::sensitive_file::create_sensitive_file_if_absent_sync(&destination, b"candidate")
                .unwrap_err();
        let (temporary, snapshot) = observed.borrow_mut().take().unwrap();
        assert_eq!(error.state(), ProtectedCreateState::Unknown);
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(error.security_fingerprint(), None);
        assert!(!temporary.exists());
        assert!(!destination.exists());
        assert_saved(&saved, &snapshot);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        assert!(!crate::sensitive_file::is_expected_write(
            &destination,
            b"candidate",
            snapshot.fingerprint,
        ));
        assert!(!format!("{error:?} {error}").contains("rename-away-sentinel"));
    }

    #[test]
    fn f5_pre_install_changed_binding_preserves_original_and_competitor() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let destination = directory.path().join("state.json");
        let saved = directory.path().join("saved-original");
        let saved_in_fault = saved.clone();
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let observed_in_fault = observed.clone();
        let _fault = f5_set_pre_install_failures(
            Some(Box::new(move |context, held, temporary, destination| {
                assert!(!destination.exists());
                let snapshot = observe_owned(context, held, temporary);
                std::fs::rename(temporary, &saved_in_fault).unwrap();
                crate::sensitive_file::write_sensitive_file_sync(temporary, b"replacement")
                    .unwrap();
                let replacement =
                    crate::sensitive_file::read_sensitive_file_snapshot_sync(temporary, 64)
                        .unwrap();
                *observed_in_fault.borrow_mut() =
                    Some((temporary.to_path_buf(), snapshot, replacement));
                io::Error::new(io::ErrorKind::TimedOut, "changed-binding-sentinel")
            })),
            None,
        );
        let error =
            crate::sensitive_file::create_sensitive_file_if_absent_sync(&destination, b"candidate")
                .unwrap_err();
        let (temporary, snapshot, replacement) = observed.borrow_mut().take().unwrap();
        assert_eq!(error.state(), ProtectedCreateState::Unknown);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.security_fingerprint(), None);
        assert_saved(&saved, &snapshot);
        assert_saved(&temporary, &replacement);
        assert!(!destination.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
        assert!(!crate::sensitive_file::is_expected_write(
            &destination,
            b"candidate",
            snapshot.fingerprint,
        ));
        assert!(crate::sensitive_file::is_expected_write(
            &temporary,
            b"replacement",
            replacement.fingerprint,
        ));
        assert!(!format!("{error:?} {error}").contains("changed-binding-sentinel"));
    }

    #[test]
    fn f5_pre_install_cleanup_refusal_preserves_owned_temp_and_fences() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let destination = directory.path().join("state.json");
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let observed_in_fault = observed.clone();
        let refused = std::rc::Rc::new(std::cell::Cell::new(false));
        let refused_in_fault = refused.clone();
        let _fault = f5_set_pre_install_failures(
            Some(Box::new(move |context, held, temporary, destination| {
                assert!(!destination.exists());
                *observed_in_fault.borrow_mut() = Some((
                    temporary.to_path_buf(),
                    observe_owned(context, held, temporary),
                ));
                io::Error::new(io::ErrorKind::WouldBlock, "original-transient-sentinel")
            })),
            Some(Box::new(move |context, held, temporary, destination| {
                assert!(!destination.exists());
                observe_owned(context, held, temporary);
                refused_in_fault.set(true);
                io::Error::new(io::ErrorKind::PermissionDenied, "cleanup-refusal-sentinel")
            })),
        );
        let error =
            crate::sensitive_file::create_sensitive_file_if_absent_sync(&destination, b"candidate")
                .unwrap_err();
        let (temporary, snapshot) = observed.borrow_mut().take().unwrap();
        assert!(refused.get());
        assert_eq!(error.state(), ProtectedCreateState::Unknown);
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(error.security_fingerprint(), None);
        assert_saved(&temporary, &snapshot);
        assert!(!destination.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        assert!(!crate::sensitive_file::is_expected_write(
            &destination,
            b"candidate",
            snapshot.fingerprint,
        ));
        let diagnostic = format!("{error:?} {error}");
        assert!(!diagnostic.contains("original-transient-sentinel"));
        assert!(!diagnostic.contains("cleanup-refusal-sentinel"));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedF5WriteDisposition {
    BeforeInstall,
    Installed,
    Unknown,
}

/// F5-only write failure. Native errors are retained; diagnostics omit payloads.
pub struct ProtectedF5WriteError {
    source: io::Error,
    disposition: ProtectedF5WriteDisposition,
    security_fingerprint: Option<SecurityMetadataFingerprint>,
    confirmation_kind: Option<io::ErrorKind>,
}

impl ProtectedF5WriteError {
    fn before_install(source: io::Error) -> Self {
        Self {
            source,
            disposition: ProtectedF5WriteDisposition::BeforeInstall,
            security_fingerprint: None,
            confirmation_kind: None,
        }
    }

    fn installed(source: io::Error, token: Option<SecurityMetadataFingerprint>) -> Self {
        Self {
            source,
            disposition: ProtectedF5WriteDisposition::Installed,
            security_fingerprint: token,
            confirmation_kind: None,
        }
    }

    fn unknown(source: io::Error) -> Self {
        Self {
            source,
            disposition: ProtectedF5WriteDisposition::Unknown,
            security_fingerprint: None,
            confirmation_kind: None,
        }
    }

    fn pre_install_unconfirmed(source: io::Error, cleanup: io::Error) -> Self {
        Self {
            source,
            disposition: ProtectedF5WriteDisposition::Unknown,
            security_fingerprint: None,
            confirmation_kind: Some(cleanup.kind()),
        }
    }

    pub fn disposition(&self) -> ProtectedF5WriteDisposition {
        self.disposition
    }
    pub fn kind(&self) -> io::ErrorKind {
        self.source.kind()
    }
    pub fn security_fingerprint(&self) -> Option<SecurityMetadataFingerprint> {
        self.security_fingerprint
    }
    pub fn into_disposition_parts(self) -> (ProtectedF5WriteDisposition, io::Error) {
        (self.disposition, self.source)
    }
}

impl std::fmt::Debug for ProtectedF5WriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProtectedF5WriteError")
            .field("disposition", &self.disposition)
            .field("kind", &self.source.kind())
            .field("confirmation_kind", &self.confirmation_kind)
            .field("has_token", &self.security_fingerprint.is_some())
            .finish_non_exhaustive()
    }
}
impl std::fmt::Display for ProtectedF5WriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self.disposition {
            ProtectedF5WriteDisposition::BeforeInstall => {
                "protected F5 write failed before installation"
            }
            ProtectedF5WriteDisposition::Installed => {
                "protected F5 write installed an object but final confirmation failed"
            }
            ProtectedF5WriteDisposition::Unknown => "protected F5 write effect is uncertain",
        })
    }
}
impl std::error::Error for ProtectedF5WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Strict replacement of the exact protected observation supplied by F5.
pub(super) fn write_protected_file_f5_strict_sync_with_token(
    destination: &Path,
    content: &[u8],
    expected: &super::SensitiveFileSnapshot,
) -> Result<SecurityMetadataFingerprint, ProtectedF5WriteError> {
    let destination =
        std::path::absolute(destination).map_err(ProtectedF5WriteError::before_install)?;
    let destination = destination.as_path();
    let (context, baseline) =
        backend::prepare_quarantine(destination).map_err(ProtectedF5WriteError::before_install)?;
    quarantine_snapshot_matches(&baseline, destination, expected, true)
        .map_err(ProtectedF5WriteError::before_install)?;
    let temporary = unique_temp_path(destination);
    let raw = match backend::create_temp_f5_strict(&context, &temporary) {
        Ok(file) => file,
        Err(F5TempCreateError::BeforeCreate(error)) => {
            return Err(ProtectedF5WriteError::before_install(error));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Err(F5TempCreateError::Uncertain(error)) => {
            return Err(ProtectedF5WriteError::unknown(error));
        }
    };
    let held =
        backend::bind_f5_created_temp(&temporary, raw).map_err(ProtectedF5WriteError::unknown)?;
    let prepared = (|| {
        backend::quarantine_parent(&context)?;
        held.revalidate_current_path(&temporary)?;
        let mut writer = held.file();
        writer.write_all(content)?;
        writer.flush()?;
        backend::finalize_temp(held.file())?;
        held.file().sync_all()?;
        backend::sync_parent_context(&context)?;
        f5_before_install_checkpoint(&context, &held, &temporary, destination)?;
        f5_replace_checkpoint(
            F5ReplacePoint::BeforeNative,
            &context,
            &held,
            &temporary,
            destination,
        )?;
        backend::quarantine_parent(&context)?;
        quarantine_snapshot_matches(&baseline, destination, expected, true)?;
        Ok::<_, io::Error>(())
    })();
    if let Err(error) = prepared {
        return Err(f5_finish_replace_pre_install_error(
            &context,
            &temporary,
            destination,
            held,
            &baseline,
            expected,
            error,
        ));
    }
    // Save actual original-handle authority before any namespace invocation.
    let original_identity = held.identity().clone();
    let original_fingerprint = held.fingerprint();
    let original_policy = held.policy_fingerprint();
    // The safe native function is opaque here. Every invocation error is
    // uncertain; never clean up, adopt a destination or infer no move.
    if let Err(error) = f5_replace_attempt(&context, &held, &temporary, destination) {
        return Err(ProtectedF5WriteError::unknown(error));
    }
    drop(baseline);
    // Rebind the ORIGINAL File through observation only. The temporary's
    // cached final path must not be reused after a legitimate rename.
    let installed = backend::bind_f5_created_temp(destination, held.into_file())
        .map_err(ProtectedF5WriteError::unknown)?;
    if installed.identity().volume() != original_identity.volume()
        || installed.identity().object() != original_identity.object()
        || installed.fingerprint() != original_fingerprint
        || installed.policy_fingerprint() != original_policy
    {
        return Err(ProtectedF5WriteError::unknown(io::Error::from(
            io::ErrorKind::PermissionDenied,
        )));
    }
    let fingerprint = f5_confirm_owned_install(&context, &installed, destination, content)
        .map_err(ProtectedF5WriteError::unknown)?;
    if let Err(error) = f5_replace_checkpoint(
        F5ReplacePoint::AfterOwnedProof,
        &context,
        &installed,
        &temporary,
        destination,
    ) {
        return Err(ProtectedF5WriteError::installed(error, None));
    }
    f5_finish_replace_parent_sync(backend::sync_parent_context(&context), fingerprint)?;
    if let Err(error) = f5_replace_checkpoint(
        F5ReplacePoint::BeforeFinalProof,
        &context,
        &installed,
        &temporary,
        destination,
    ) {
        return Err(ProtectedF5WriteError::installed(error, None));
    }
    f5_confirm_owned_install(&context, &installed, destination, content)
        .map_err(|error| ProtectedF5WriteError::installed(error, None))?;
    Ok(fingerprint)
}

// One attempt-result boundary: native Err and an immediate negative-only
// post-native checkpoint both reach the SAME conservative caller classifier.
fn f5_replace_attempt(
    context: &backend::WriteContext,
    held: &ProtectedFile,
    temporary: &Path,
    destination: &Path,
) -> io::Result<()> {
    backend::replace(context, held.file(), temporary, destination)?;
    f5_replace_checkpoint(
        F5ReplacePoint::AfterNative,
        context,
        held,
        temporary,
        destination,
    )
}

fn f5_finish_replace_pre_install_error(
    context: &backend::WriteContext,
    temporary: &Path,
    destination: &Path,
    held: ProtectedFile,
    baseline: &ProtectedFile,
    expected: &super::SensitiveFileSnapshot,
    original: io::Error,
) -> ProtectedF5WriteError {
    if let Err(cleanup) = f5_cleanup_owned_before_install(context, temporary, destination, held) {
        return ProtectedF5WriteError::pre_install_unconfirmed(original, cleanup);
    }
    // The owned temp has actually been removed, its handle is closed, and
    // the pinned parent/absence checks passed. Reprove the original baseline
    // before preserving a potentially retryable original transient error.
    let unchanged = backend::quarantine_parent(context)
        .and_then(|()| quarantine_snapshot_matches(baseline, destination, expected, true));
    match unchanged {
        Ok(()) => ProtectedF5WriteError::before_install(original),
        Err(proof) => ProtectedF5WriteError::pre_install_unconfirmed(original, proof),
    }
}

fn f5_confirm_owned_install(
    context: &backend::WriteContext,
    owned: &ProtectedFile,
    destination: &Path,
    content: &[u8],
) -> io::Result<SecurityMetadataFingerprint> {
    backend::quarantine_parent(context)?;
    // Windows' creator File is write-only. Read through a separate genuine
    // protected handle, and bind that observation back to the ORIGINAL File.
    let observed = super::read_sensitive_file_snapshot_sync(destination, content.len())?;
    if &observed.identity != owned.identity()
        || observed.fingerprint != owned.fingerprint()
        || observed.policy_fingerprint != owned.policy_fingerprint()
        || observed.bytes.as_slice() != content
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let fingerprint = owned.revalidate_current_path(destination)?;
    backend::quarantine_parent(context)?;
    Ok(fingerprint)
}

fn f5_finish_replace_parent_sync(
    result: io::Result<()>,
    fingerprint: SecurityMetadataFingerprint,
) -> Result<(), ProtectedF5WriteError> {
    result.map_err(|error| {
        // Only the actual Unix backend method is pure directory sync_all.
        // Windows' method verifies parent identity/path/security: no token.
        let token = if cfg!(any(target_os = "linux", target_os = "macos")) {
            Some(fingerprint)
        } else {
            None
        };
        ProtectedF5WriteError::installed(error, token)
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum F5ReplacePoint {
    BeforeNative,
    AfterNative,
    AfterOwnedProof,
    BeforeFinalProof,
}

fn f5_replace_checkpoint(
    _point: F5ReplacePoint,
    _context: &backend::WriteContext,
    _held: &ProtectedFile,
    _temporary: &Path,
    _destination: &Path,
) -> io::Result<()> {
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    {
        let fault = F5_REPLACE_FAULTS.with(|slot| {
            let mut slot = slot.borrow_mut();
            slot.iter()
                .position(|(point, _)| *point == _point)
                .map(|position| slot.remove(position).1)
        });
        if let Some(fault) = fault
            && let Some(error) = fault(_context, _held, _temporary, _destination)
        {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
type F5ReplaceFault =
    Box<dyn FnOnce(&backend::WriteContext, &ProtectedFile, &Path, &Path) -> Option<io::Error>>;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
std::thread_local! {
    static F5_REPLACE_FAULTS: std::cell::RefCell<Vec<(F5ReplacePoint, F5ReplaceFault)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
struct F5ReplaceFaultGuard(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl Drop for F5ReplaceFaultGuard {
    fn drop(&mut self) {
        F5_REPLACE_FAULTS.with(|slot| slot.borrow_mut().clear());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
fn f5_set_replace_faults(faults: Vec<(F5ReplacePoint, F5ReplaceFault)>) -> F5ReplaceFaultGuard {
    F5_REPLACE_FAULTS.with(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(slot.is_empty(), "replace faults already installed");
        *slot = faults;
    });
    F5ReplaceFaultGuard(std::marker::PhantomData)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod f5_strict_replace_tests {
    use super::*;
    use crate::sensitive_file::{
        SensitiveFileSnapshot, is_expected_write, private_test_tempdir,
        read_sensitive_file_snapshot_sync, write_sensitive_file_sync,
        write_sensitive_file_sync_with_outcome,
    };

    fn read(path: &Path) -> SensitiveFileSnapshot {
        read_sensitive_file_snapshot_sync(path, 64).unwrap()
    }

    fn seed() -> (tempfile::TempDir, PathBuf, SensitiveFileSnapshot) {
        let directory = private_test_tempdir().unwrap();
        let path = directory.path().join("state.json");
        write_sensitive_file_sync(&path, b"baseline").unwrap();
        let before = read(&path);
        (directory, path, before)
    }

    fn same(before: &SensitiveFileSnapshot, after: &SensitiveFileSnapshot) {
        assert_eq!(after.identity, before.identity);
        assert_eq!(after.fingerprint, before.fingerprint);
        assert_eq!(after.policy_fingerprint, before.policy_fingerprint);
        assert_eq!(after.bytes.as_slice(), before.bytes.as_slice());
    }

    fn same_object(before: &SensitiveFileSnapshot, after: &SensitiveFileSnapshot) {
        assert_eq!(after.identity.volume(), before.identity.volume());
        assert_eq!(after.identity.object(), before.identity.object());
        assert_eq!(after.fingerprint, before.fingerprint);
        assert_eq!(after.policy_fingerprint, before.policy_fingerprint);
        assert_eq!(after.bytes.as_slice(), before.bytes.as_slice());
    }

    #[test]
    fn f5_strict_replace_uses_original_object_and_protected_read_before_registration() {
        let (directory, path, before) = seed();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        let capture = seen.clone();
        let _fault = f5_set_replace_faults(vec![(
            F5ReplacePoint::AfterNative,
            Box::new(move |_, held, _, destination| {
                let installed = read(destination);
                assert_eq!(installed.identity.volume(), held.identity().volume());
                assert_eq!(installed.identity.object(), held.identity().object());
                assert_eq!(installed.fingerprint, held.fingerprint());
                assert_eq!(installed.policy_fingerprint, held.policy_fingerprint());
                assert_eq!(installed.bytes.as_slice(), b"candidate");
                *capture.borrow_mut() = Some(installed);
                None
            }),
        )]);
        write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap();
        let installed = read(&path);
        same(&seen.borrow_mut().take().unwrap(), &installed);
        assert_ne!(installed.identity.object(), before.identity.object());
        assert!(is_expected_write(
            &path,
            b"candidate",
            installed.fingerprint
        ));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn f5_strict_replace_repeated_closed_transients_leave_no_owned_temp_growth() {
        let (directory, path, before) = seed();
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
        ] {
            for _ in 0..3 {
                let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
                let capture = observed.clone();
                let _fault = f5_set_pre_install_failures(
                    Some(Box::new(move |_, held, temporary, _| {
                        let actual = read(temporary);
                        assert_eq!(&actual.identity, held.identity());
                        assert_eq!(actual.bytes.as_slice(), b"candidate");
                        *capture.borrow_mut() = Some(temporary.to_path_buf());
                        io::Error::new(kind, "original-retry-error")
                    })),
                    None,
                );
                let error = write_sensitive_file_sync_with_outcome(&path, b"candidate", &before)
                    .unwrap_err();
                assert_eq!(
                    error.disposition(),
                    ProtectedF5WriteDisposition::BeforeInstall
                );
                assert_eq!(error.kind(), kind);
                assert_eq!(error.security_fingerprint(), None);
                assert!(!observed.borrow_mut().take().unwrap().exists());
                same(&before, &read(&path));
                assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
                assert!(!is_expected_write(&path, b"candidate", before.fingerprint));
                let (_, original) = error.into_disposition_parts();
                assert_eq!(original.to_string(), "original-retry-error");
            }
        }
        write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap();
        assert_eq!(read(&path).bytes.as_slice(), b"candidate");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn f5_strict_replace_cleanup_refusal_preserves_temp_and_original_error() {
        let (directory, path, before) = seed();
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let capture = observed.clone();
        let _fault = f5_set_pre_install_failures(
            Some(Box::new(move |_, _, temporary, _| {
                *capture.borrow_mut() = Some((temporary.to_path_buf(), read(temporary)));
                io::Error::new(io::ErrorKind::WouldBlock, "original-cleanup-error")
            })),
            Some(Box::new(|_, _, _, _| {
                io::Error::new(io::ErrorKind::PermissionDenied, "cleanup-error-payload")
            })),
        );
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let (temporary, owned) = observed.borrow_mut().take().unwrap();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(error.security_fingerprint(), None);
        same(&owned, &read(&temporary));
        same(&before, &read(&path));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
        assert!(!is_expected_write(&path, b"candidate", owned.fingerprint));
        let diagnostic = format!("{error:?} {error}");
        assert!(!diagnostic.contains("original-cleanup-error"));
        assert!(!diagnostic.contains("cleanup-error-payload"));
        assert_eq!(
            error.into_disposition_parts().1.to_string(),
            "original-cleanup-error"
        );
    }

    #[test]
    fn f5_strict_replace_pre_attempt_changed_binding_preserves_both_names() {
        let (directory, path, before) = seed();
        let saved = directory.path().join("saved-owned");
        let saved_in_fault = saved.clone();
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let capture = observed.clone();
        let _fault = f5_set_pre_install_failures(
            Some(Box::new(move |_, _, temporary, _| {
                let owned = read(temporary);
                std::fs::rename(temporary, &saved_in_fault).unwrap();
                write_sensitive_file_sync(temporary, b"competitor").unwrap();
                *capture.borrow_mut() = Some((temporary.to_path_buf(), owned, read(temporary)));
                io::Error::new(io::ErrorKind::TimedOut, "original-changed-binding")
            })),
            None,
        );
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let (temporary, owned, competitor) = observed.borrow_mut().take().unwrap();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.security_fingerprint(), None);
        same_object(&owned, &read(&saved));
        same(&competitor, &read(&temporary));
        same(&before, &read(&path));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 3);
        assert!(!is_expected_write(&path, b"candidate", owned.fingerprint));
        assert_eq!(
            error.into_disposition_parts().1.to_string(),
            "original-changed-binding"
        );
    }

    #[test]
    fn f5_strict_replace_initial_identity_content_and_absence_drift_never_adopts() {
        for mode in 0..3 {
            let (directory, path, before) = seed();
            let saved = directory.path().join("saved-baseline");
            match mode {
                0 => {
                    std::fs::rename(&path, &saved).unwrap();
                    write_sensitive_file_sync(&path, b"baseline").unwrap();
                }
                1 => std::fs::write(&path, b"changed").unwrap(),
                _ => std::fs::rename(&path, &saved).unwrap(),
            }
            let current = if path.exists() {
                Some(read(&path))
            } else {
                None
            };
            let error =
                write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
            assert_eq!(
                error.disposition(),
                ProtectedF5WriteDisposition::BeforeInstall
            );
            assert_eq!(error.security_fingerprint(), None);
            if let Some(current) = current {
                same(&current, &read(&path));
            } else {
                assert!(!path.exists());
            }
            assert!(!is_expected_write(&path, b"candidate", before.fingerprint));
            assert_eq!(
                std::fs::read_dir(directory.path()).unwrap().count(),
                if mode == 0 { 2 } else { 1 }
            );
        }
    }

    #[test]
    fn f5_strict_replace_final_baseline_reproof_refuses_late_competitor_and_closes_temp() {
        let (directory, path, before) = seed();
        let saved = directory.path().join("saved-baseline");
        let saved_in_fault = saved.clone();
        let saw_native = std::rc::Rc::new(std::cell::Cell::new(false));
        let native_flag = saw_native.clone();
        let _fault = f5_set_replace_faults(vec![
            (
                F5ReplacePoint::BeforeNative,
                Box::new(move |_, _, _, destination| {
                    std::fs::rename(destination, &saved_in_fault).unwrap();
                    write_sensitive_file_sync(destination, b"baseline").unwrap();
                    None
                }),
            ),
            (
                F5ReplacePoint::AfterNative,
                Box::new(move |_, _, _, _| {
                    native_flag.set(true);
                    None
                }),
            ),
        ]);
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
        assert_eq!(error.security_fingerprint(), None);
        assert!(!saw_native.get());
        assert_ne!(read(&path).identity.object(), before.identity.object());
        same_object(&before, &read(&saved));
        assert_eq!(read(&path).bytes.as_slice(), b"baseline");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn f5_strict_replace_actual_move_then_immediate_error_is_unknown_without_registration() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
        ] {
            let (directory, path, before) = seed();
            let _fault = f5_set_replace_faults(vec![(
                F5ReplacePoint::AfterNative,
                Box::new(move |_, held, _, destination| {
                    let actual = read(destination);
                    assert_eq!(actual.identity.object(), held.identity().object());
                    assert_eq!(actual.bytes.as_slice(), b"candidate");
                    Some(io::Error::new(kind, "post-native-original"))
                }),
            )]);
            let error =
                write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
            let actual = read(&path);
            assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.security_fingerprint(), None);
            assert_eq!(actual.bytes.as_slice(), b"candidate");
            assert_ne!(actual.identity.object(), before.identity.object());
            assert!(!is_expected_write(&path, b"candidate", actual.fingerprint));
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
            assert_eq!(
                error.into_disposition_parts().1.to_string(),
                "post-native-original"
            );
        }
    }

    #[test]
    fn f5_strict_replace_post_attempt_restored_source_never_triggers_owned_cleanup() {
        let (directory, path, before) = seed();
        let observed = std::rc::Rc::new(std::cell::RefCell::new(None));
        let capture = observed.clone();
        let _fault = f5_set_replace_faults(vec![(
            F5ReplacePoint::AfterNative,
            Box::new(move |_, _, temporary, destination| {
                let owned = read(destination);
                std::fs::rename(destination, temporary).unwrap();
                write_sensitive_file_sync(destination, b"competitor").unwrap();
                *capture.borrow_mut() = Some((temporary.to_path_buf(), owned, read(destination)));
                Some(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "post-attempt-original",
                ))
            }),
        )]);
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let (temporary, owned, competitor) = observed.borrow_mut().take().unwrap();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
        assert_eq!(error.security_fingerprint(), None);
        same_object(&owned, &read(&temporary));
        same(&competitor, &read(&path));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
        assert!(is_expected_write(
            &path,
            b"competitor",
            competitor.fingerprint
        ));
        assert!(!is_expected_write(&path, b"candidate", owned.fingerprint));
    }

    #[test]
    fn f5_strict_replace_same_bytes_new_object_after_native_cannot_be_rebound_as_owned() {
        let (directory, path, before) = seed();
        let saved = directory.path().join("saved-owned");
        let saved_in_fault = saved.clone();
        let owned_snapshot = std::rc::Rc::new(std::cell::RefCell::new(None));
        let capture = owned_snapshot.clone();
        let _fault = f5_set_replace_faults(vec![(
            F5ReplacePoint::AfterNative,
            Box::new(move |_, _, _, destination| {
                *capture.borrow_mut() = Some(read(destination));
                std::fs::rename(destination, &saved_in_fault).unwrap();
                write_sensitive_file_sync(destination, b"candidate").unwrap();
                None
            }),
        )]);
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let owned = owned_snapshot.borrow_mut().take().unwrap();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Unknown);
        assert_eq!(error.security_fingerprint(), None);
        same_object(&owned, &read(&saved));
        assert_ne!(read(&path).identity.object(), owned.identity.object());
        assert_eq!(read(&path).bytes.as_slice(), b"candidate");
        assert!(!is_expected_write(&path, b"candidate", owned.fingerprint));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn f5_strict_replace_later_content_drift_retains_effect_but_withholds_token() {
        let (directory, path, before) = seed();
        let _fault = f5_set_replace_faults(vec![(
            F5ReplacePoint::BeforeFinalProof,
            Box::new(|_, _, _, destination| {
                std::fs::write(destination, b"later").unwrap();
                None
            }),
        )]);
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let current = read(&path);
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Installed);
        assert_eq!(error.security_fingerprint(), None);
        assert_eq!(current.bytes.as_slice(), b"later");
        assert!(!is_expected_write(&path, b"candidate", current.fingerprint));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn f5_strict_replace_parent_sync_classifier_retains_only_real_platform_eligible_token() {
        let (_directory, path, before) = seed();
        // Real strict transaction proves its owned installation first. The
        // separate error below tests classification, not an OS fsync fault.
        let fingerprint =
            write_protected_file_f5_strict_sync_with_token(&path, b"candidate", &before).unwrap();
        let installed = read(&path);
        assert_eq!(installed.fingerprint, fingerprint);
        assert_eq!(installed.bytes.as_slice(), b"candidate");
        assert!(!is_expected_write(&path, b"candidate", fingerprint));
        let result =
            f5_finish_replace_parent_sync(Err(io::Error::other("sync-original")), fingerprint);
        let error = result.unwrap_err();
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Installed);
        let token_eligible = cfg!(any(target_os = "linux", target_os = "macos"));
        assert_eq!(
            error.security_fingerprint(),
            token_eligible.then_some(fingerprint)
        );
        let error = super::super::finish_sensitive_f5_sync_replace(&path, b"candidate", Err(error))
            .unwrap_err();
        assert_eq!(
            is_expected_write(&path, b"candidate", fingerprint),
            token_eligible
        );
        assert_eq!(
            error.into_disposition_parts().1.to_string(),
            "sync-original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn f5_strict_replace_later_security_drift_is_installed_without_token() {
        use std::os::unix::fs::PermissionsExt;
        let (_directory, path, before) = seed();
        let _fault = f5_set_replace_faults(vec![(
            F5ReplacePoint::AfterOwnedProof,
            Box::new(|_, _, _, destination| {
                std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o400))
                    .unwrap();
                None
            }),
        )]);
        let error =
            write_sensitive_file_sync_with_outcome(&path, b"candidate", &before).unwrap_err();
        let current = read(&path);
        assert_eq!(error.disposition(), ProtectedF5WriteDisposition::Installed);
        assert_eq!(error.security_fingerprint(), None);
        assert_eq!(current.bytes.as_slice(), b"candidate");
        assert!(!is_expected_write(&path, b"candidate", current.fingerprint));
    }
}
