//! Shared protected-file contract for persisted secrets and runtime state.
//!
//! This module is intentionally independent of the proxy and watcher. Callers
//! can retain the opened handle identity and compare the security fingerprint
//! on later observations without trusting a second pathname lookup.

// Bare `OsStr`/`OsString` names are used only by the unix-gated
// descriptor-relative helpers below; the rest of this module spells
// `std::ffi::` in full.
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "protected/unix.rs"]
mod backend;
#[cfg(windows)]
#[path = "protected/windows.rs"]
mod backend;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[path = "protected/unsupported.rs"]
mod backend;

/// The access requested from the opened protected file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectedFileAccess {
    ReadOnly,
    ReadWrite,
}

/// The filesystem object whose policy rejection produced a sentinel outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentinelUntrustedScope {
    Parent,
    Leaf,
}

/// Stable policy reason for an untrusted sentinel object. This is deliberately
/// independent of `io::ErrorKind`, which cannot distinguish policy from OS errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentinelRejectionReason {
    UnsafeAncestor,
    UnsafeOwner,
    UnsafePermissions,
    ExtendedAcl,
    SymlinkOrReparsePoint,
    NotRegularFile,
    MultipleHardLinks,
}

/// Operation that produced an indeterminate sentinel I/O result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SentinelOperation {
    PathResolution,
    AncestorWalk,
    ParentValidation,
    LeafOpen,
    LeafValidation,
    IdentityValidation,
}

/// An OS/backend failure with its operation retained for diagnostics.
#[derive(Debug)]
pub struct SentinelIoFailure {
    pub operation: SentinelOperation,
    pub error: io::Error,
}

/// Structured sentinel observation. `Absent` is constructible only after the
/// containing directory proves that untrusted principals cannot alter it.
#[derive(Debug)]
pub enum SentinelEvaluation {
    Absent,
    VerifiedActive,
    UntrustedExisting {
        scope: SentinelUntrustedScope,
        reason: SentinelRejectionReason,
        error: io::Error,
    },
    UnknownOrUnreadable(SentinelIoFailure),
    InvalidConfiguration(io::Error),
    UnsupportedPlatform,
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
///
/// Unix-only: this is a descriptor-relative handle, and only the unix backend
/// can produce one. Every caller (`audit_index`, `session_modes`) is itself
/// `cfg(any(target_os = "linux", target_os = "macos"))`, so on other platforms
/// the type, its constructors and their `Unsupported` stubs are unreachable
/// and gated out here rather than left as dead code.
#[cfg(any(target_os = "linux", target_os = "macos"))]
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn private_directory_names(
    directory: &PrivateDirectoryHandle,
    max: usize,
) -> io::Result<Vec<OsString>> {
    backend::private_directory_names(&directory.file, max)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn open_private_child_file(
    directory: &PrivateDirectoryHandle,
    name: &OsStr,
) -> io::Result<File> {
    backend::open_private_child_file(&directory.file, name)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn remove_private_child(
    directory: &PrivateDirectoryHandle,
    name: &OsStr,
) -> io::Result<()> {
    backend::remove_private_child(&directory.file, &directory.path, name)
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

/// Run the native protected-parent durability/preflight contract synchronously.
/// Callers must invoke this off the Tokio executor.
pub fn sync_protected_parent_sync(path: &Path) -> io::Result<()> {
    backend::sync_parent(path)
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

fn validate_sentinel_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sentinel path must not be empty or contain parent traversal",
        ));
    }
    Ok(())
}

/// Evaluate a sentinel with its policy/OS origin and parent/leaf scope intact.
/// Unix backends use the structured absence proof; Windows retains its legacy
/// evaluator until native handle-relative evidence is available.
#[cfg(unix)]
pub fn evaluate_sentinel_file(path: &Path) -> SentinelEvaluation {
    if let Err(error) = validate_sentinel_path(path) {
        return SentinelEvaluation::InvalidConfiguration(error);
    }
    backend::evaluate_sentinel_file(path)
}

/// Preserve the compatibility API without letting an indeterminate result
/// impersonate proven absence. Legacy callers may map `Err(NotFound)` to
/// `Ok(false)`, so only the explicit `Absent` outcome may produce that result.
#[cfg(unix)]
fn sentinel_compat_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound {
        io::Error::other(error)
    } else {
        error
    }
}

/// Verify whether `path` is a genuine, regular single-link kill-switch
/// sentinel file in an owner-protected directory without following symlinks.
/// This compatibility adapter preserves the existing `io::Result<bool>` API.
pub fn is_verified_sentinel_file(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        match evaluate_sentinel_file(path) {
            SentinelEvaluation::Absent => Ok(false),
            SentinelEvaluation::VerifiedActive => Ok(true),
            SentinelEvaluation::UntrustedExisting { error, .. } => {
                Err(sentinel_compat_error(error))
            }
            SentinelEvaluation::UnknownOrUnreadable(failure) => {
                Err(sentinel_compat_error(failure.error))
            }
            SentinelEvaluation::InvalidConfiguration(error) => Err(sentinel_compat_error(error)),
            SentinelEvaluation::UnsupportedPlatform => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "protected files are unsupported on this target",
            )),
        }
    }

    #[cfg(not(unix))]
    {
        validate_sentinel_path(path)?;
        backend::verify_sentinel_file(path)
    }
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

fn combine_replace_cleanup_error(error: io::Error, cleanup: io::Result<()>) -> io::Error {
    match cleanup {
        Ok(()) => error,
        Err(cleanup_error) => io::Error::other(format!(
            "protected replace failed ({error}); temporary cleanup also failed: {cleanup_error}"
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
    write_protected_file_sync_if_current(destination, content, || Ok(()))
}

/// Validate the destination after staging and syncing the replacement. Native
/// replacement then uses its existing pinned-parent and source checks. The OS
/// does not make the destination check and rename a single compare-and-swap.
pub(super) fn write_protected_file_sync_if_current(
    destination: &Path,
    content: &[u8],
    check_current: impl FnOnce() -> io::Result<()>,
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
    write_protected_file_sync_with_checks(
        destination,
        content,
        check_current,
        backend::sync_parent_context,
    )
}

fn write_protected_file_sync_with_checks(
    destination: &Path,
    content: &[u8],
    check_current: impl FnOnce() -> io::Result<()>,
    sync_after_replace: impl FnOnce(&backend::WriteContext) -> io::Result<()>,
) -> Result<SecurityMetadataFingerprint, ProtectedReplaceError> {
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
        let cleanup = backend::discard_temp(&context, &temporary, &file);
        drop(file);
        return Err(ProtectedReplaceError::before_replace(
            combine_replace_cleanup_error(error, cleanup),
        ));
    }

    if let Err(error) =
        check_current().and_then(|()| backend::replace(&context, &file, &temporary, destination))
    {
        let cleanup = backend::discard_temp(&context, &temporary, &file);
        drop(file);
        return Err(ProtectedReplaceError::before_replace(
            combine_replace_cleanup_error(error, cleanup),
        ));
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
    fn refused_final_check_preserves_the_named_file_and_cleans_the_staged_restore() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        write_protected_file_sync(&path, b"failed publication").unwrap();
        let failed = security_metadata_fingerprint(&path).unwrap();
        let error = write_protected_file_sync_if_current(&path, b"prior bytes", || {
            assert_eq!(std::fs::read(&path)?, b"failed publication");
            write_protected_file_sync(&path, b"intervening replacement")
                .map_err(|error| error.into_parts().1)?;
            assert_ne!(security_metadata_fingerprint(&path)?, failed);
            Err(io::Error::other("receipt superseded"))
        })
        .unwrap_err();
        assert!(!error.was_replaced());
        assert_eq!(std::fs::read(&path).unwrap(), b"intervening replacement");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn post_replace_sync_failure_reports_replaced_bytes() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("protected-config.json");
        write_protected_file_sync(&path, b"old bytes").unwrap();

        let error = write_protected_file_sync_with_checks(
            &path,
            b"new bytes",
            || Ok(()),
            |_| Err(io::Error::other("synthetic parent sync failure")),
        )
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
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

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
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
