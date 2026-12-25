use super::{
    BackendCreateOutcome, BackendRemoveOutcome, LegacyStorageKind, LegacyStorageStatus,
    ProtectedFile, ProtectedFileAccess, ProtectedFileIdentity, SecurityMetadataFingerprint,
    SecurityPolicyFingerprint, SentinelEvaluation, SentinelIoFailure, SentinelOperation,
    SentinelRejectionReason, SentinelUntrustedScope, is_recognized_legacy_storage_ancestor,
};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
#[path = "unix_private_group.rs"]
mod private_group;

#[cfg(target_os = "macos")]
const NOFOLLOW_PATH_FLAGS: i32 = libc::O_NOFOLLOW_ANY;
#[cfg(not(target_os = "macos"))]
const NOFOLLOW_PATH_FLAGS: i32 = libc::O_NOFOLLOW;

/// A parent directory pinned by descriptor-relative traversal. Keeping this
/// descriptor alive across a protected write prevents a same-user rename of
/// an ancestor from redirecting the temporary or replacement operation.
pub(super) struct WriteContext {
    parent_directory: File,
    parent_path: PathBuf,
}

pub(super) struct LegacyStorageHandle {
    file: File,
    path: PathBuf,
    kind: LegacyStorageKind,
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PrivateDirectorySnapshot {
    uid: u32,
    mode: u32,
    device: u64,
    inode: u64,
    is_directory: bool,
}

impl PrivateDirectorySnapshot {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            uid: metadata.uid(),
            mode: metadata.mode(),
            device: metadata.dev(),
            inode: metadata.ino(),
            is_directory: metadata.is_dir(),
        }
    }
}

fn parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn leaf_name(path: &Path, operation: &str) -> io::Result<CString> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("protected {operation} path has no file component"),
        )
    })?;
    CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("protected {operation} path contains NUL"),
        )
    })
}

fn open_leaf(parent: &File, path: &Path, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let name = leaf_name(path, "file")?;
    // macOS mode_t is u16, so C variadic arguments require integer promotion.
    #[cfg(target_os = "macos")]
    let mode = libc::c_int::from(mode);
    // SAFETY: `parent` is an open directory and `name` is NUL-free. The
    // descriptor-relative operation never re-resolves path ancestors.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returns an owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn prepare_write(destination: &Path) -> io::Result<WriteContext> {
    let parent = parent_path(destination);
    Ok(WriteContext {
        parent_directory: open_directory(parent, false)?,
        parent_path: parent.to_path_buf(),
    })
}

pub(super) fn open(path: &Path, access: ProtectedFileAccess) -> io::Result<ProtectedFile> {
    let parent = open_directory(parent_path(path), false)?;
    let access_flags = match access {
        ProtectedFileAccess::ReadOnly => libc::O_RDONLY,
        ProtectedFileAccess::ReadWrite => libc::O_RDWR,
    };
    let file = open_leaf(
        &parent,
        path,
        access_flags | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )?;
    validate_opened_file(file, access)
}

fn sentinel_unknown(operation: SentinelOperation, error: io::Error) -> SentinelEvaluation {
    SentinelEvaluation::UnknownOrUnreadable(SentinelIoFailure { operation, error })
}

fn sentinel_untrusted(
    scope: SentinelUntrustedScope,
    reason: SentinelRejectionReason,
    error: io::Error,
) -> SentinelEvaluation {
    SentinelEvaluation::UntrustedExisting {
        scope,
        reason,
        error,
    }
}

fn sentinel_invalid(message: &'static str) -> SentinelEvaluation {
    SentinelEvaluation::InvalidConfiguration(io::Error::new(io::ErrorKind::InvalidInput, message))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SentinelMetadataSnapshot {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    is_directory: bool,
    is_file: bool,
}

fn sentinel_snapshot(metadata: &fs::Metadata) -> SentinelMetadataSnapshot {
    SentinelMetadataSnapshot {
        device: metadata.dev(),
        inode: metadata.ino(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
        links: metadata.nlink(),
        is_directory: metadata.is_dir(),
        is_file: metadata.is_file(),
    }
}

fn validate_sentinel_directory_metadata(
    metadata: &fs::Metadata,
    allow_private_group: bool,
) -> Result<(), SentinelEvaluation> {
    if !metadata.is_dir() {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Parent,
            SentinelRejectionReason::NotRegularFile,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kill-switch sentinel parent is not a directory",
            ),
        ));
    }
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid && metadata.uid() != 0 {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Parent,
            SentinelRejectionReason::UnsafeOwner,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel parent ownership or permissions are unsafe",
            ),
        ));
    }

    let mode = metadata.mode();
    #[cfg(target_os = "linux")]
    let private_group = allow_private_group
        && private_group::is_private_group_ancestor(
            metadata.uid(),
            metadata.gid(),
            mode,
            effective_uid,
        );
    #[cfg(not(target_os = "linux"))]
    let private_group = {
        let _ = allow_private_group;
        false
    };
    if mode & 0o022 != 0 && !private_group {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Parent,
            SentinelRejectionReason::UnsafePermissions,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel parent ownership or permissions are unsafe",
            ),
        ));
    }
    Ok(())
}

/// Revalidate a containing directory before trusting either an open parent or
/// a not-found result. The private-group exception is only for a true ancestor
/// during the walk; the final sentinel parent always uses the strict mode check.
fn validate_sentinel_directory(
    directory: &File,
    allow_private_group: bool,
    operation: SentinelOperation,
    expected_path: &Path,
) -> Result<fs::Metadata, SentinelEvaluation> {
    let before = directory
        .metadata()
        .map_err(|error| sentinel_unknown(operation, error))?;
    validate_sentinel_directory_metadata(&before, allow_private_group)?;
    let acl_before = extended_acl(directory).map_err(|error| sentinel_unknown(operation, error))?;
    validate_no_extended_acl(Ok(acl_before.clone()), "kill-switch sentinel parent").map_err(
        |error| {
            sentinel_untrusted(
                SentinelUntrustedScope::Parent,
                SentinelRejectionReason::ExtendedAcl,
                error,
            )
        },
    )?;
    let after = directory
        .metadata()
        .map_err(|error| sentinel_unknown(operation, error))?;
    if sentinel_snapshot(&before) != sentinel_snapshot(&after) {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel parent changed during validation",
            ),
        ));
    }
    let acl_after = extended_acl(directory).map_err(|error| sentinel_unknown(operation, error))?;
    if acl_before != acl_after {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel parent ACL changed during validation",
            ),
        ));
    }
    let opened_path = final_path(directory)
        .map_err(|error| sentinel_unknown(SentinelOperation::IdentityValidation, error))?;
    let expected_path = std::fs::canonicalize(expected_path)
        .map_err(|error| sentinel_unknown(SentinelOperation::IdentityValidation, error))?;
    if opened_path != expected_path {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel parent resolved to a different path",
            ),
        ));
    }
    Ok(after)
}

fn validate_sentinel_walk_acl(
    file: &File,
    subject: &'static str,
) -> Result<(), SentinelEvaluation> {
    #[cfg(target_os = "linux")]
    {
        let acl = extended_acl(file)
            .map_err(|error| sentinel_unknown(SentinelOperation::AncestorWalk, error))?;
        validate_no_extended_acl(Ok(acl), subject).map_err(|error| {
            sentinel_untrusted(
                SentinelUntrustedScope::Parent,
                SentinelRejectionReason::ExtendedAcl,
                error,
            )
        })?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        // The Darwin helper combines OS queries with policy and drift checks.
        // Keep an ambiguous failure in UnknownOrUnreadable rather than guessing
        // its origin from PermissionDenied or display text.
        validate_ancestor_acl(file, subject)
            .map(|_| ())
            .map_err(|error| sentinel_unknown(SentinelOperation::AncestorWalk, error))
    }
}

/// Open a sentinel parent without following links and retain enough typed
/// context to distinguish a proven absence from an untrusted/unknown walk.
fn open_sentinel_parent(path: &Path) -> Result<(File, PathBuf), SentinelEvaluation> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| sentinel_unknown(SentinelOperation::PathResolution, error))?
            .join(path)
    };
    let absolute = absolute.components().collect::<PathBuf>();
    let root = CString::new("/").expect("literal contains no NUL");
    // SAFETY: a valid root path and fixed flags are passed to open.
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd == -1 {
        return Err(sentinel_unknown(
            SentinelOperation::AncestorWalk,
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: successful open returns an owned descriptor.
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    let mut current_expected = PathBuf::from("/");
    #[cfg(target_os = "macos")]
    {
        let metadata = current
            .metadata()
            .map_err(|error| sentinel_unknown(SentinelOperation::AncestorWalk, error))?;
        validate_ancestor_directory(&metadata).map_err(|error| {
            sentinel_untrusted(
                SentinelUntrustedScope::Parent,
                SentinelRejectionReason::UnsafeAncestor,
                error,
            )
        })?;
        validate_sentinel_walk_acl(&current, "protected root ancestor")?;
    }
    let components = absolute.components().collect::<Vec<_>>();
    let Some(last_normal) = components
        .iter()
        .rposition(|component| matches!(component, Component::Normal(_)))
    else {
        return Err(sentinel_invalid("directory path has no leaf"));
    };

    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::CurDir | Component::RootDir) {
                continue;
            }
            return Err(sentinel_invalid(
                "protected directory path contains parent traversal",
            ));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| sentinel_invalid("directory path contains NUL"))?;
        let next_expected = current_expected.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
        // SAFETY: `current` is an open directory and `name` is NUL-free.
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return match validate_sentinel_directory(
                    &current,
                    true,
                    SentinelOperation::AncestorWalk,
                    &current_expected,
                ) {
                    Ok(_) => Err(SentinelEvaluation::Absent),
                    Err(evaluation) => Err(evaluation),
                };
            }
            return Err(sentinel_unknown(SentinelOperation::AncestorWalk, error));
        }
        // SAFETY: successful openat returns a new owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let metadata = next
            .metadata()
            .map_err(|error| sentinel_unknown(SentinelOperation::AncestorWalk, error))?;
        if index == last_normal {
            validate_ancestor_directory(&metadata).map_err(|error| {
                sentinel_untrusted(
                    SentinelUntrustedScope::Parent,
                    SentinelRejectionReason::UnsafeAncestor,
                    error,
                )
            })?;
            validate_sentinel_walk_acl(&next, "protected directory")?;
        } else {
            validate_true_ancestor_directory(&metadata).map_err(|error| {
                sentinel_untrusted(
                    SentinelUntrustedScope::Parent,
                    SentinelRejectionReason::UnsafeAncestor,
                    error,
                )
            })?;
            validate_sentinel_walk_acl(&next, "protected directory ancestor")?;
        }
        current = next;
        current_expected = next_expected;
    }
    Ok((current, current_expected))
}

/// Evaluate a kill-switch sentinel without following symlinks or honoring
/// files planted in world- or group-writable directories (e.g. `/tmp`).
pub(super) fn evaluate_sentinel_file(path: &Path) -> SentinelEvaluation {
    let (parent, parent_expected) = match open_sentinel_parent(parent_path(path)) {
        Ok(parent) => parent,
        Err(evaluation) => return evaluation,
    };
    let parent_meta = match validate_sentinel_directory(
        &parent,
        false,
        SentinelOperation::ParentValidation,
        &parent_expected,
    ) {
        Ok(metadata) => metadata,
        Err(evaluation) => return evaluation,
    };
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    let strict_private_parent =
        parent_meta.uid() == effective_uid && parent_meta.mode() & 0o077 == 0;
    let Some(leaf_name) = path.file_name() else {
        return sentinel_invalid("protected file path has no file component");
    };
    let expected_leaf = parent_expected.join(leaf_name);
    let file = match open_leaf(
        &parent,
        path,
        libc::O_RDONLY | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return match validate_sentinel_directory(
                &parent,
                false,
                SentinelOperation::ParentValidation,
                &parent_expected,
            ) {
                Ok(_) => SentinelEvaluation::Absent,
                Err(evaluation) => evaluation,
            };
        }
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return sentinel_untrusted(
                SentinelUntrustedScope::Leaf,
                SentinelRejectionReason::SymlinkOrReparsePoint,
                error,
            );
        }
        Err(error) => return sentinel_unknown(SentinelOperation::LeafOpen, error),
    };
    if let Err(evaluation) = validate_sentinel_leaf(&file, strict_private_parent, &expected_leaf) {
        return evaluation;
    }
    if let Err(evaluation) = validate_sentinel_directory(
        &parent,
        false,
        SentinelOperation::ParentValidation,
        &parent_expected,
    ) {
        return evaluation;
    }
    SentinelEvaluation::VerifiedActive
}

fn validate_sentinel_leaf(
    file: &File,
    strict_private_parent: bool,
    expected_path: &Path,
) -> Result<(), SentinelEvaluation> {
    let before = file
        .metadata()
        .map_err(|error| sentinel_unknown(SentinelOperation::LeafValidation, error))?;
    if !before.is_file() {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Leaf,
            SentinelRejectionReason::NotRegularFile,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kill-switch sentinel is not a regular file",
            ),
        ));
    }
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    if before.uid() != effective_uid && before.uid() != 0 {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Leaf,
            SentinelRejectionReason::UnsafeOwner,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel is not owned by the proxy user or root",
            ),
        ));
    }
    if before.nlink() != 1 {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Leaf,
            SentinelRejectionReason::MultipleHardLinks,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel has multiple hard links",
            ),
        ));
    }
    let mode = before.mode();
    if mode & 0o7000 != 0 || mode & 0o002 != 0 || (mode & 0o020 != 0 && !strict_private_parent) {
        return Err(sentinel_untrusted(
            SentinelUntrustedScope::Leaf,
            SentinelRejectionReason::UnsafePermissions,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel permissions are unsafe",
            ),
        ));
    }

    let acl_before = extended_acl(file)
        .map_err(|error| sentinel_unknown(SentinelOperation::LeafValidation, error))?;
    validate_no_extended_acl(Ok(acl_before.clone()), "kill-switch sentinel").map_err(|error| {
        sentinel_untrusted(
            SentinelUntrustedScope::Leaf,
            SentinelRejectionReason::ExtendedAcl,
            error,
        )
    })?;
    let after = file
        .metadata()
        .map_err(|error| sentinel_unknown(SentinelOperation::LeafValidation, error))?;
    if sentinel_snapshot(&before) != sentinel_snapshot(&after) {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel changed during validation",
            ),
        ));
    }
    let acl_after = extended_acl(file)
        .map_err(|error| sentinel_unknown(SentinelOperation::LeafValidation, error))?;
    if acl_before != acl_after {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel ACL changed during validation",
            ),
        ));
    }
    let opened_path = final_path(file)
        .map_err(|error| sentinel_unknown(SentinelOperation::IdentityValidation, error))?;
    let expected_path = std::fs::canonicalize(expected_path)
        .map_err(|error| sentinel_unknown(SentinelOperation::IdentityValidation, error))?;
    if opened_path != expected_path {
        return Err(sentinel_unknown(
            SentinelOperation::IdentityValidation,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "kill-switch sentinel resolved to a different path",
            ),
        ));
    }
    Ok(())
}

pub(super) fn open_append(path: &Path, create_new: bool) -> io::Result<ProtectedFile> {
    let context = prepare_write(path)?;
    let mut flags =
        libc::O_RDWR | libc::O_APPEND | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC;
    if create_new {
        flags |= libc::O_CREAT | libc::O_EXCL;
    }
    let file = open_leaf(&context.parent_directory, path, flags, 0o600)?;
    validate_opened_file(file, ProtectedFileAccess::ReadWrite)
}

pub(super) fn remove(
    path: &Path,
    expected: Option<&ProtectedFileIdentity>,
) -> io::Result<BackendRemoveOutcome> {
    let parent = parent_path(path);
    let name = leaf_name(path, "deletion")?;
    // Keep a descriptor for the validated parent so every namespace operation
    // remains relative to the same directory even if an ancestor is renamed.
    let parent_directory = match open_directory(parent, false) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(BackendRemoveOutcome::Absent);
        }
        Err(error) => return Err(error),
    };
    let protected = match open_leaf(
        &parent_directory,
        path,
        libc::O_RDONLY | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )
    .and_then(|file| validate_opened_file(file, ProtectedFileAccess::ReadOnly))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(BackendRemoveOutcome::Absent);
        }
        Err(error) => return Err(error),
    };
    if let Some(expected) = expected
        && protected.identity() != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected file identity changed before deletion",
        ));
    }

    #[cfg(test)]
    run_test_remove_hook(path);

    // POSIX unlink is name-based. First move the currently named entry to a
    // fresh private name with the platform's atomic no-replace primitive. If
    // another process replaced the public basename after `protected` was
    // opened, the replacement is what gets quarantined and is restored below;
    // it is never removed as if it were the expected inode.
    let Some(quarantine) = quarantine_entry(&parent_directory, &name)? else {
        return Ok(BackendRemoveOutcome::Absent);
    };
    let quarantine_path = PathBuf::from(std::ffi::OsStr::from_bytes(quarantine.as_bytes()));
    let quarantined = match open_leaf(
        &parent_directory,
        &quarantine_path,
        libc::O_RDONLY | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )
    .and_then(|file| validate_opened_file(file, ProtectedFileAccess::ReadOnly))
    {
        Ok(file) => file,
        Err(error) => {
            return Ok(restore_quarantine(
                &parent_directory,
                &quarantine,
                &name,
                error,
            ));
        }
    };
    // `ProtectedFileIdentity` also records the handle's final pathname. That
    // path must change when the expected inode moves into quarantine, so only
    // the stable filesystem object fields may be compared after the rename.
    if quarantined.identity().volume() != protected.identity().volume()
        || quarantined.identity().object() != protected.identity().object()
    {
        return Ok(restore_quarantine(
            &parent_directory,
            &quarantine,
            &name,
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected file identity changed during deletion",
            ),
        ));
    }

    // Re-check the descriptor-relative quarantine entry immediately before
    // unlinking it. The final unlink is still name-based on POSIX, so the
    // exact residual limit is documented in the worker report: no POSIX API
    // binds unlinkat to an open inode. The name is private and unpredictable,
    // and no unverified object is removed during the public-basename race.
    // On Linux filesystems that reject `renameat2(RENAME_NOREPLACE)` (e.g.
    // FUSE / Unraid `shfs`), `quarantine_entry` uses atomic `renameat` onto
    // the fresh 128-bit random quarantine name (after an ENOENT pre-check) so
    // the public file still moves atomically with zero two-link window;
    // restore and create-if-absent use `linkat` + `fstatat` verify + `unlinkat`
    // on private source names only (review #25233, review #25229).
    let mut metadata = unsafe { std::mem::zeroed::<libc::stat>() };
    let stat_result = unsafe {
        libc::fstatat(
            parent_directory.as_raw_fd(),
            quarantine.as_ptr(),
            &mut metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_result == -1 {
        let error = io::Error::last_os_error();
        return Ok(restore_quarantine(
            &parent_directory,
            &quarantine,
            &name,
            error,
        ));
    }
    if metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        || !stat_matches_identity(protected.identity(), &metadata)
    {
        let error = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "quarantined protected file identity changed before deletion",
        );
        return Ok(restore_quarantine(
            &parent_directory,
            &quarantine,
            &name,
            error,
        ));
    }

    let result = unsafe { libc::unlinkat(parent_directory.as_raw_fd(), quarantine.as_ptr(), 0) };
    if result == -1 {
        let error = io::Error::last_os_error();
        return Ok(restore_quarantine(
            &parent_directory,
            &quarantine,
            &name,
            error,
        ));
    }
    drop(quarantined);
    drop(protected);
    // Persist the namespace mutation. A failure is reported even though the
    // quarantined name has already been removed, because crash durability is
    // uncertain; callers receive the existing after-remove outcome.
    match parent_directory.sync_all() {
        Ok(()) => Ok(BackendRemoveOutcome::Removed),
        Err(error) => Ok(BackendRemoveOutcome::RemovedDurabilityUncertain(error)),
    }
}

const MAX_QUARANTINE_ATTEMPTS: usize = 8;

#[cfg(test)]
type TestRemoveHook = (PathBuf, Box<dyn FnOnce() + Send>);

#[cfg(test)]
fn test_remove_hook_slot() -> &'static std::sync::Mutex<Option<TestRemoveHook>> {
    static HOOK: std::sync::OnceLock<std::sync::Mutex<Option<TestRemoveHook>>> =
        std::sync::OnceLock::new();
    HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(test)]
fn run_test_remove_hook(path: &Path) {
    let hook = {
        let mut slot = test_remove_hook_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot
            .as_ref()
            .is_some_and(|(hook_path, _)| hook_path == path)
        {
            slot.take()
        } else {
            None
        }
    };
    if let Some((_, hook)) = hook {
        hook();
    }
}

fn quarantine_entry(parent: &File, source: &std::ffi::CStr) -> io::Result<Option<CString>> {
    for _ in 0..MAX_QUARANTINE_ATTEMPTS {
        let quarantine = CString::new(format!(
            ".modelwarden-delete-{}",
            uuid::Uuid::new_v4().simple()
        ))
        .map_err(|_| io::Error::other("protected quarantine name was not valid"))?;
        match rename_to_fresh_quarantine(parent, source, &quarantine) {
            Ok(()) => return Ok(Some(quarantine)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a private protected-file quarantine name",
    ))
}

fn restore_quarantine(
    parent: &File,
    quarantine: &std::ffi::CStr,
    original: &std::ffi::CStr,
    cause: io::Error,
) -> BackendRemoveOutcome {
    restore_quarantine_with_sync(parent, quarantine, original, cause, |parent| {
        parent.sync_all()
    })
}

fn restore_quarantine_with_sync<F>(
    parent: &File,
    quarantine: &std::ffi::CStr,
    original: &std::ffi::CStr,
    cause: io::Error,
    sync_parent: F,
) -> BackendRemoveOutcome
where
    F: FnOnce(&File) -> io::Result<()>,
{
    match rename_no_replace(parent, quarantine, original) {
        Ok(()) => match sync_parent(parent) {
            Ok(()) => BackendRemoveOutcome::NotRemoved(cause),
            Err(error) => BackendRemoveOutcome::Unknown(io::Error::other(format!(
                "protected deletion failed; quarantine was restored, but parent-directory durability could not be confirmed: {cause}; {error}"
            ))),
        },
        Err(error) => BackendRemoveOutcome::Unknown(io::Error::other(format!(
            "protected deletion failed and quarantine restoration could not be confirmed: {cause}; {error}"
        ))),
    }
}

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static TEST_FORCE_RENAMEAT2_ERRNO: std::cell::Cell<Option<libc::c_int>> =
        const { std::cell::Cell::new(None) };
    static TEST_AFTER_LINK_BEFORE_DST_STAT_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_AFTER_LINK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_STALE_DUPLICATE_MIN_AGE_SECS: std::cell::Cell<Option<i64>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn run_test_after_link_before_dst_stat_hook() {
    let hook = TEST_AFTER_LINK_BEFORE_DST_STAT_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(all(test, target_os = "linux"))]
fn run_test_after_link_hook() {
    let hook = TEST_AFTER_LINK_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(target_os = "linux")]
fn fstatat_nofollow(parent: &File, name: &std::ffi::CStr) -> io::Result<libc::stat> {
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `parent` is a validated directory descriptor and `name` is NUL-free.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
fn is_plain_leaf_cstr(name: &std::ffi::CStr) -> bool {
    let bytes = name.to_bytes();
    !bytes.is_empty() && bytes != b"." && bytes != b".." && !bytes.contains(&b'/')
}

#[cfg(target_os = "linux")]
fn stat_matches_reg_inode(
    stat: &libc::stat,
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFREG
        && stat.st_ino == expected_ino
        && canonical_device(stat.st_dev) == canonical_device(expected_dev)
}

#[cfg(target_os = "linux")]
fn verify_dst_sole_link(
    parent: &File,
    destination: &std::ffi::CStr,
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) -> io::Result<()> {
    let current = fstatat_nofollow(parent, destination)?;
    if stat_matches_reg_inode(&current, expected_dev, expected_ino) && current.st_nlink == 1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected destination link state could not be verified after source disappeared",
        ))
    }
}

/// Narrow Linux-only no-replace fallback for filesystems (such as FUSE / Unraid
/// `shfs`) whose kernel driver rejects `renameat2(RENAME_NOREPLACE)` with
/// `EINVAL`, `ENOSYS`, or `EOPNOTSUPP`. Uses atomic no-replace `linkat(..., 0)`
/// (which fails with `EEXIST` if `destination` exists and never follows
/// symlinks), then unlinks `source` only if it still names our linked `(dev, ino)`.
/// Never rolls back `destination` unless `source` is positively proven to still
/// hold our inode, so a concurrent removal or replacement of `source` can never
/// leave zero names (review #25262). Filesystems without hard-link support
/// (`EPERM`, `EXDEV`, `ENOTSUP`) fail closed.
#[cfg(target_os = "linux")]
fn link_and_unlink_no_replace(
    parent: &File,
    source: &std::ffi::CStr,
    destination: &std::ffi::CStr,
    original_error: io::Error,
) -> io::Result<()> {
    // Gate the fallback strictly against argument errors (review #25229, worker-1
    // #25224): both names must be plain leaves and `source` must be a single-link
    // regular file before taking the fallback.
    if !is_plain_leaf_cstr(source) || !is_plain_leaf_cstr(destination) {
        return Err(original_error);
    }
    let initial_src_stat = match fstatat_nofollow(parent, source) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error),
        Err(_) => return Err(original_error),
    };
    if initial_src_stat.st_mode & libc::S_IFMT != libc::S_IFREG || initial_src_stat.st_nlink != 1 {
        return Err(original_error);
    }

    // SAFETY: `parent` is a validated directory descriptor; both names are
    // single NUL-free components; `flags = 0` never follows symlinks and
    // atomically refuses an existing destination with `EEXIST`.
    let linked = unsafe {
        libc::linkat(
            parent.as_raw_fd(),
            source.as_ptr(),
            parent.as_raw_fd(),
            destination.as_ptr(),
            0,
        )
    };
    if linked == -1 {
        let error = io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::EPERM | libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS)
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "protected no-replace move failed: filesystem supports neither renameat2(RENAME_NOREPLACE) nor hard links ({error})"
                ),
            ));
        }
        return Err(error);
    }

    // Only ever roll back `destination` while `source` is positively proven to
    // still name our exact inode, so rollback can never reduce link count from
    // 1 to 0 or unlink another object (review #25262).
    let rollback_dst_if_source_still_holds_inode =
        |expected_dev: libc::dev_t, expected_ino: libc::ino_t| {
            if let Ok(cur_src) = fstatat_nofollow(parent, source)
                && stat_matches_reg_inode(&cur_src, expected_dev, expected_ino)
                && let Ok(cur_dst) = fstatat_nofollow(parent, destination)
                && stat_matches_reg_inode(&cur_dst, expected_dev, expected_ino)
            {
                // SAFETY: both `source` and `destination` still name our exact
                // linked inode, so unlinking `destination` leaves `source` intact.
                let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), destination.as_ptr(), 0) };
            }
        };

    #[cfg(test)]
    run_test_after_link_before_dst_stat_hook();

    let dst_stat = match fstatat_nofollow(parent, destination) {
        Ok(stat) => stat,
        Err(error) => {
            rollback_dst_if_source_still_holds_inode(
                initial_src_stat.st_dev,
                initial_src_stat.st_ino,
            );
            return Err(error);
        }
    };
    if !stat_matches_reg_inode(&dst_stat, initial_src_stat.st_dev, initial_src_stat.st_ino) {
        // `destination` does not name our inode; never unlink someone else's entry.
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected destination identity did not match source after linkat",
        ));
    }

    #[cfg(test)]
    run_test_after_link_hook();

    // Verify `source` still names the exact regular inode we just linked before
    // unlinking it. If `source` was concurrently removed (e.g. crash recovery)
    // or replaced by another inode, `destination` is already our inode's sole
    // link: never roll `destination` back (that would leave zero names); verify
    // `destination` still names our inode with `nlink == 1` and return `Ok(())`
    // while leaving any replacement at `source` untouched (review #25262).
    match fstatat_nofollow(parent, source) {
        Ok(src_stat) if stat_matches_reg_inode(&src_stat, dst_stat.st_dev, dst_stat.st_ino) => {
            // SAFETY: `parent` is a validated directory descriptor and `source`
            // was just verified above to match `destination`'s inode.
            let unlinked = unsafe { libc::unlinkat(parent.as_raw_fd(), source.as_ptr(), 0) };
            if unlinked == -1 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::NotFound {
                    return verify_dst_sole_link(
                        parent,
                        destination,
                        dst_stat.st_dev,
                        dst_stat.st_ino,
                    );
                }
                // Never return Ok (or leave a duplicate link behind) if unlinking
                // `source` failed while `source` still holds our inode.
                rollback_dst_if_source_still_holds_inode(dst_stat.st_dev, dst_stat.st_ino);
                return Err(error);
            }
            Ok(())
        }
        Ok(_) => verify_dst_sole_link(parent, destination, dst_stat.st_dev, dst_stat.st_ino),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            verify_dst_sole_link(parent, destination, dst_stat.st_dev, dst_stat.st_ino)
        }
        Err(error) => Err(error),
    }
}

/// Move a public entry to a freshly generated 128-bit random quarantine name
/// inside a validated private directory. Uses `renameat2(RENAME_NOREPLACE)`
/// first; on Linux filesystems that reject `RENAME_NOREPLACE` (`EINVAL`,
/// `ENOSYS`, `EOPNOTSUPP`), checks that the fresh random name does not exist
/// (`ENOENT`) and performs an atomic plain `renameat` with no two-link window
/// (review #25233, review #25229 option 4).
fn rename_to_fresh_quarantine(
    parent: &File,
    source: &std::ffi::CStr,
    quarantine: &std::ffi::CStr,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let primary_err = primary_rename_no_replace_linux(parent, source, quarantine);
        match primary_err {
            None => Ok(()),
            Some(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) =>
            {
                if !is_plain_leaf_cstr(source)
                    || !is_plain_leaf_cstr(quarantine)
                    || !quarantine.to_bytes().starts_with(b".modelwarden-delete-")
                {
                    return Err(error);
                }
                let src_stat = match fstatat_nofollow(parent, source) {
                    Ok(stat) => stat,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                    Err(_) => return Err(error),
                };
                if src_stat.st_mode & libc::S_IFMT != libc::S_IFREG {
                    return Err(error);
                }
                // Belt-and-braces clash check on the 128-bit random quarantine
                // name before plain `renameat` (review #25233).
                match fstatat_nofollow(parent, quarantine) {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "quarantine name already exists",
                        ));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                // SAFETY: `parent` is a validated private directory descriptor
                // and both names are plain NUL-free leaves.
                let moved = unsafe {
                    libc::renameat(
                        parent.as_raw_fd(),
                        source.as_ptr(),
                        parent.as_raw_fd(),
                        quarantine.as_ptr(),
                    )
                };
                if moved == -1 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }
            Some(error) => Err(error),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        rename_no_replace(parent, source, quarantine)
    }
}

#[cfg(target_os = "linux")]
fn primary_rename_no_replace_linux(
    parent: &File,
    source: &std::ffi::CStr,
    destination: &std::ffi::CStr,
) -> Option<io::Error> {
    #[cfg(test)]
    let injected = TEST_FORCE_RENAMEAT2_ERRNO.with(|slot| slot.get());
    #[cfg(not(test))]
    let injected: Option<libc::c_int> = None;

    if let Some(errno) = injected {
        return Some(io::Error::from_raw_os_error(errno));
    }
    let result = unsafe {
        libc::renameat2(
            parent.as_raw_fd(),
            source.as_ptr(),
            parent.as_raw_fd(),
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == -1 {
        Some(io::Error::last_os_error())
    } else {
        None
    }
}

fn rename_no_replace(
    parent: &File,
    source: &std::ffi::CStr,
    destination: &std::ffi::CStr,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        match primary_rename_no_replace_linux(parent, source, destination) {
            None => Ok(()),
            Some(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) =>
            {
                link_and_unlink_no_replace(parent, source, destination, error)
            }
            Some(error) => Err(error),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let result = unsafe {
            libc::renameatx_np(
                parent.as_raw_fd(),
                source.as_ptr(),
                parent.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (parent, source, destination);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "protected deletion requires a native no-replace rename primitive",
        ))
    }
}

fn stat_matches_identity(identity: &ProtectedFileIdentity, metadata: &libc::stat) -> bool {
    let mut object = [0u8; 16];
    object[..8].copy_from_slice(&metadata.st_ino.to_le_bytes());
    canonical_device(metadata.st_dev).is_some_and(|volume| identity.volume() == volume)
        && identity.object() == &object
}

#[cfg(target_os = "macos")]
fn canonical_device(device: libc::dev_t) -> Option<u64> {
    u64::try_from(device).ok()
}

#[cfg(not(target_os = "macos"))]
fn canonical_device(device: libc::dev_t) -> Option<u64> {
    Some(device)
}

fn validate_opened_file(file: File, access: ProtectedFileAccess) -> io::Result<ProtectedFile> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protected path is not a regular file",
        ));
    }
    validate_file_metadata(&metadata)?;
    let required_owner_bits = match access {
        ProtectedFileAccess::ReadOnly => 0o400,
        ProtectedFileAccess::ReadWrite => 0o600,
    };
    if metadata.mode() & required_owner_bits != required_owner_bits {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected file does not grant the requested owner access",
        ));
    }
    let acl = validate_no_extended_acl(extended_acl(&file), "protected file")?;
    let final_path = final_path(&file)?;
    let identity = file_identity(&metadata, final_path);
    let fingerprint = fingerprint(&metadata, &acl);
    let policy_fingerprint =
        access_policy_fingerprint(metadata.uid(), metadata.gid(), metadata.mode(), &acl);
    Ok(ProtectedFile {
        file,
        identity,
        fingerprint,
        policy_fingerprint,
    })
}

/// Whether `path` names the protected object `identity`, proven without
/// opening `path` (see `ProtectedFile::names_current_path`). The parent is
/// reached by the same descriptor-relative no-follow traversal as `open`, and
/// the leaf is stat-ed without following a link. A matching device and inode
/// mean the caller's handle fingerprints are this object's metadata; the
/// parent's final path plus the leaf is the final path a fresh open would
/// report, so another hard link to the object does not pass.
pub(super) fn path_names_file(path: &Path, identity: &ProtectedFileIdentity) -> io::Result<bool> {
    let parent = open_directory(parent_path(path), false)?;
    let name = leaf_name(path, "file")?;
    // SAFETY: an all-zero stat is a valid output buffer.
    let mut named = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `parent` is an open directory, `name` is NUL-free and `named`
    // is writable; the call never follows a final symbolic link.
    let stat_result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut named,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_result == -1 {
        return Err(io::Error::last_os_error());
    }
    if named.st_mode & libc::S_IFMT != libc::S_IFREG || !stat_matches_identity(identity, &named) {
        return Ok(false);
    }
    let final_path = final_path(&parent)?.join(std::ffi::OsStr::from_bytes(name.as_bytes()));
    Ok(final_path == identity.final_path)
}

pub(super) fn fingerprint_open_file(file: &File) -> io::Result<SecurityMetadataFingerprint> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protected replacement handle is not a regular file",
        ));
    }
    validate_file_metadata(&metadata)?;
    let acl = validate_no_extended_acl(extended_acl(file), "protected replacement")?;
    Ok(fingerprint(&metadata, &acl))
}

pub(super) fn open_legacy_storage_path(
    path: &Path,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "legacy storage migration is supported only on Linux and macOS",
        ));
    }
    let absolute = absolute_legacy_path(path)?;
    let components = absolute.components().collect::<Vec<_>>();
    let last_normal = components
        .iter()
        .rposition(|component| matches!(component, Component::Normal(_)))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy storage path must not name a filesystem root",
            )
        })?;
    let root = CString::new("/").expect("literal contains no NUL");
    // SAFETY: a valid root path and fixed flags are passed to open.
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if root_fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful open returns an owned descriptor.
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    let mut current_path = PathBuf::from("/");
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(component) = component else {
            if matches!(component, Component::RootDir | Component::CurDir) {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy storage path contains parent traversal",
            ));
        };
        let name = CString::new(component.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "legacy path contains NUL"))?;
        current_path.push(component);
        let is_target = index == last_normal;
        let entry_kind = if is_target {
            kind
        } else {
            LegacyStorageKind::Directory
        };
        let flags = match entry_kind {
            LegacyStorageKind::Directory => {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
            }
            LegacyStorageKind::RegularFile => {
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC
            }
        };
        // SAFETY: `current` is a live directory descriptor and `name` is
        // NUL-free. Each component is opened relative to that pinned handle.
        let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful openat returns a new owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        if is_target {
            #[cfg(target_os = "linux")]
            if kind == LegacyStorageKind::RegularFile {
                maybe_recover_legacy_duplicate_link(&current, component.as_bytes(), &next);
            }
            return legacy_storage_handle(next, absolute, kind);
        }
        let metadata = next.metadata()?;
        validate_legacy_ancestor(
            &metadata,
            &next,
            is_recognized_legacy_storage_ancestor(&current_path),
        )?;
        current = next;
    }
    unreachable!("the target component is returned above")
}

pub(super) fn open_legacy_storage_child(
    parent: &LegacyStorageHandle,
    name: &std::ffi::OsStr,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    if parent.kind != LegacyStorageKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage child parent is not a directory",
        ));
    }
    validate_legacy_handle(parent)?;
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage child name is not a single path component",
        ));
    }
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy child name contains NUL",
        )
    })?;
    let flags = match kind {
        LegacyStorageKind::Directory => {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        }
        LegacyStorageKind::RegularFile => {
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC
        }
    };
    // SAFETY: the parent is pinned and the name is one NUL-free component.
    let fd = unsafe { libc::openat(parent.file.as_raw_fd(), name_c.as_ptr(), flags) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returns a new owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    #[cfg(target_os = "linux")]
    if kind == LegacyStorageKind::RegularFile {
        maybe_recover_legacy_duplicate_link(&parent.file, name.as_bytes(), &file);
    }
    legacy_storage_handle(file, parent.path.join(name), kind)
}

pub(super) fn legacy_storage_directory_entries(
    directory: &LegacyStorageHandle,
    max_entries: usize,
) -> io::Result<Vec<std::ffi::OsString>> {
    if directory.kind != LegacyStorageKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage entry is not a directory",
        ));
    }
    validate_legacy_handle(directory)?;
    let dot = CString::new(".").expect("literal contains no NUL");
    // Open `.` relative to the pinned directory to get an independent file
    // description and enumeration offset without resolving any pathname
    // ancestor.
    let duplicate = unsafe {
        libc::openat(
            directory.file.as_raw_fd(),
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if duplicate == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: duplicate is valid and becomes owned by DIR*.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed and did not consume the duplicate.
        unsafe { libc::close(duplicate) };
        return Err(error);
    }
    let mut names = Vec::new();
    loop {
        clear_legacy_errno();
        // SAFETY: stream is live until closed below.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = legacy_errno();
            // SAFETY: stream remains live and is closed exactly once.
            unsafe { libc::closedir(stream) };
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            break;
        }
        // SAFETY: d_name is NUL-terminated in the current dirent.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            if names.len() == max_entries {
                // SAFETY: stream remains live and is closed exactly once.
                unsafe { libc::closedir(stream) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "legacy storage directory exceeds the bounded inventory limit",
                ));
            }
            names.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

pub(super) fn legacy_storage_status(
    entry: &LegacyStorageHandle,
) -> io::Result<LegacyStorageStatus> {
    validate_legacy_handle(entry)?;
    let metadata = entry.file.metadata()?;
    let target_mode = match entry.kind {
        LegacyStorageKind::Directory => 0o700,
        LegacyStorageKind::RegularFile => 0o600,
    };
    Ok(LegacyStorageStatus {
        path: entry.path.clone(),
        kind: entry.kind,
        mode: Some(metadata.mode() & 0o7777),
        target_mode: Some(target_mode),
        needs_repair: metadata.mode() & 0o077 != 0,
        security_descriptor: None,
        pre_repair_descriptor: None,
        mutation_occurred: false,
        acl_durability_note: None,
    })
}

pub(super) fn legacy_storage_path(entry: &LegacyStorageHandle) -> &Path {
    &entry.path
}

pub(super) fn legacy_storage_kind(entry: &LegacyStorageHandle) -> LegacyStorageKind {
    entry.kind
}

pub(super) fn apply_legacy_storage_repair(
    entry: &LegacyStorageHandle,
) -> io::Result<LegacyStorageStatus> {
    validate_legacy_handle(entry)?;
    let before = open_legacy_storage_path(&entry.path, entry.kind)?;
    if before.device != entry.device || before.inode != entry.inode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy storage path identity changed before permission repair",
        ));
    }
    let target_mode = match entry.kind {
        LegacyStorageKind::Directory => 0o700,
        LegacyStorageKind::RegularFile => 0o600,
    };
    let current_mode = entry.file.metadata()?.mode() & 0o7777;
    let mutation_occurred = current_mode & 0o077 != 0;
    if mutation_occurred {
        // SAFETY: the descriptor is pinned and validated, and this only
        // removes group/other permissions from the current-user-owned inode.
        if unsafe { libc::fchmod(entry.file.as_raw_fd(), target_mode) } == -1 {
            return Err(io::Error::last_os_error());
        }
        entry.file.sync_all()?;
    }
    validate_legacy_handle(entry)?;
    let reopened = open_legacy_storage_path(&entry.path, entry.kind)?;
    if reopened.device != entry.device || reopened.inode != entry.inode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy storage path identity changed during permission repair",
        ));
    }
    let mut status = legacy_storage_status(entry)?;
    status.mutation_occurred = mutation_occurred;
    Ok(status)
}

fn absolute_legacy_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage migration refuses parent traversal components",
        ));
    }
    Ok(absolute)
}

fn legacy_storage_handle(
    file: File,
    path: PathBuf,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    validate_legacy_entry(&file, kind)?;
    let metadata = file.metadata()?;
    Ok(LegacyStorageHandle {
        file,
        path,
        kind,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn validate_legacy_handle(entry: &LegacyStorageHandle) -> io::Result<()> {
    validate_legacy_entry(&entry.file, entry.kind)?;
    let metadata = entry.file.metadata()?;
    if metadata.dev() != entry.device || metadata.ino() != entry.inode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy storage handle identity changed",
        ));
    }
    Ok(())
}

fn validate_legacy_entry(file: &File, kind: LegacyStorageKind) -> io::Result<()> {
    let metadata = file.metadata()?;
    match kind {
        LegacyStorageKind::Directory if !metadata.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy storage path is not a directory",
            ));
        }
        LegacyStorageKind::RegularFile if !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy storage path is not a regular file",
            ));
        }
        _ => {}
    }
    // SAFETY: geteuid reads the current process credentials.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy storage path is not owned by the current effective UID",
        ));
    }
    let mode = metadata.mode();
    match kind {
        LegacyStorageKind::Directory => {
            if mode & 0o700 != 0o700 || mode & 0o7000 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "legacy storage directory has missing owner access or special mode bits",
                ));
            }
        }
        LegacyStorageKind::RegularFile => {
            if metadata.nlink() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "legacy storage file has multiple hard links",
                ));
            }
            if mode & 0o600 != 0o600 || mode & (0o7000 | 0o111) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "legacy storage file has missing owner access or executable/special mode bits",
                ));
            }
        }
    }
    validate_no_extended_acl(extended_acl(file), "legacy storage path")?;
    Ok(())
}

fn validate_legacy_ancestor(
    metadata: &fs::Metadata,
    file: &File,
    repairable_modelwarden: bool,
) -> io::Result<()> {
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    let mode = metadata.mode();
    if repairable_modelwarden {
        if metadata.uid() != effective_uid || mode & 0o700 != 0o700 || mode & 0o7000 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "legacy .modelwarden ancestor is not a current-user directory with safe owner bits",
            ));
        }
    } else {
        let trusted_root_sticky = metadata.uid() == 0 && mode & 0o1000 != 0;
        if (metadata.uid() != effective_uid && metadata.uid() != 0)
            || mode & 0o7000 & !0o1000 != 0
            || (mode & 0o022 != 0 && !trusted_root_sticky)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "custom legacy storage ancestor is unsafe and cannot be repaired; move storage beneath a private parent or review and remove group/other write access",
            ));
        }
    }
    validate_no_extended_acl(extended_acl(file), "legacy storage ancestor")?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn clear_legacy_errno() {
    // SAFETY: the platform errno pointer is thread-local and writable.
    unsafe { *legacy_errno_ptr() = 0 };
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn clear_legacy_errno() {}

#[cfg(target_os = "linux")]
fn legacy_errno_ptr() -> *mut libc::c_int {
    // SAFETY: returns this thread's errno storage.
    unsafe { libc::__errno_location() }
}

#[cfg(target_os = "macos")]
fn legacy_errno_ptr() -> *mut libc::c_int {
    // SAFETY: returns this thread's errno storage.
    unsafe { libc::__error() }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn legacy_errno() -> libc::c_int {
    // SAFETY: reads this thread's errno after readdir returned null.
    unsafe { *legacy_errno_ptr() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn legacy_errno() -> libc::c_int {
    // No handle can reach directory enumeration on these targets because
    // `open_legacy_storage_path` returns Unsupported first. This definition
    // keeps the shared Unix backend source-portable without claiming an errno
    // ABI for platforms whose migration backend is intentionally disabled.
    0
}

pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
    let _directory = open_directory(path, true)?;
    Ok(())
}

pub(super) fn create_temp(context: &WriteContext, path: &Path) -> io::Result<File> {
    open_leaf(
        &context.parent_directory,
        path,
        // Retain a read/write descriptor so the writer can query the exact
        // post-replacement ACL fingerprint through this handle before close.
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | NOFOLLOW_PATH_FLAGS | libc::O_CLOEXEC,
        0o600,
    )
}

pub(super) fn finalize_temp(file: &File) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let metadata = file.metadata()?;
    validate_file_metadata(&metadata)?;
    validate_no_extended_acl(extended_acl(file), "protected temporary")?;
    Ok(())
}

pub(super) fn sync_parent(path: &Path) -> io::Result<()> {
    prepare_write(path)?.parent_directory.sync_all()
}

/// SQLite's unix VFS gives the files it creates beside a database that
/// database's mode and owner, so nothing changes here; the caller's strict
/// check decides.
pub(super) fn protect_library_created_file(_: &Path) -> io::Result<()> {
    Ok(())
}

pub(super) fn sync_parent_context(context: &WriteContext) -> io::Result<()> {
    context.parent_directory.sync_all()
}

pub(super) fn replace(
    context: &WriteContext,
    source_file: &File,
    source: &Path,
    destination: &Path,
) -> io::Result<()> {
    if parent_path(source) != context.parent_path || parent_path(destination) != context.parent_path
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected replacement must stay in one directory",
        ));
    }
    let source_name = leaf_name(source, "replacement source")?;
    let destination_name = leaf_name(destination, "replacement destination")?;

    // A hostile same-UID process can still mutate a leaf name in a writable
    // directory between this identity check and renameat. The protected
    // contract therefore requires the parent itself to be private or an
    // accepted sticky root; the descriptor-relative operation closes the
    // ancestor replacement window and never follows a replacement ancestor.
    let source_metadata = source_file.metadata()?;
    let mut named_metadata = unsafe { std::mem::zeroed::<libc::stat>() };
    let stat_result = unsafe {
        libc::fstatat(
            context.parent_directory.as_raw_fd(),
            source_name.as_ptr(),
            &mut named_metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_result == -1 {
        return Err(io::Error::last_os_error());
    }
    if named_metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        || named_metadata.st_ino != source_metadata.ino()
        || canonical_device(named_metadata.st_dev) != Some(source_metadata.dev())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected temporary identity changed before replacement",
        ));
    }
    // SAFETY: both names are NUL-free and the pinned descriptor is a
    // validated directory. renameat replaces only the direct destination
    // entry and does not re-resolve any ancestor pathname.
    let result = unsafe {
        libc::renameat(
            context.parent_directory.as_raw_fd(),
            source_name.as_ptr(),
            context.parent_directory.as_raw_fd(),
            destination_name.as_ptr(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn install_if_absent(
    context: &WriteContext,
    source_file: &File,
    source: &Path,
    destination: &Path,
) -> BackendCreateOutcome {
    if parent_path(source) != context.parent_path || parent_path(destination) != context.parent_path
    {
        return BackendCreateOutcome::NotInstalled(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected create must stay in one directory",
        ));
    }
    let source_name = match leaf_name(source, "create source") {
        Ok(name) => name,
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    };
    let destination_name = match leaf_name(destination, "create destination") {
        Ok(name) => name,
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    };

    let source_metadata = match source_file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    };
    match named_entry_matches_file(&context.parent_directory, &source_name, &source_metadata) {
        Ok(true) => {}
        Ok(false) => {
            return BackendCreateOutcome::NotInstalled(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected temporary identity changed before create",
            ));
        }
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    }

    // Linux renameat2(RENAME_NOREPLACE) and macOS renameatx_np(RENAME_EXCL)
    // atomically reserve the direct destination name. The primitives still
    // accept a source name, so verify the exact destination inode against the
    // held source handle before reporting installation. A same-UID source-name
    // swap can therefore cause a fail-closed Unknown result, never a false
    // Created token for another object.
    match rename_no_replace(&context.parent_directory, &source_name, &destination_name) {
        Ok(()) => match named_entry_matches_file(
            &context.parent_directory,
            &destination_name,
            &source_metadata,
        ) {
            Ok(true) => BackendCreateOutcome::Installed,
            Ok(false) => BackendCreateOutcome::Unknown(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "protected create completed, but destination identity does not match the held temporary",
            )),
            Err(error) => BackendCreateOutcome::Unknown(io::Error::other(format!(
                "protected create completed, but destination identity could not be verified: {error}"
            ))),
        },
        Err(error) => classify_failed_install(
            &context.parent_directory,
            &source_name,
            &destination_name,
            &source_metadata,
            error,
        ),
    }
}

fn named_entry_matches_file(
    parent: &File,
    name: &std::ffi::CStr,
    source_metadata: &fs::Metadata,
) -> io::Result<bool> {
    let mut named_metadata = unsafe { std::mem::zeroed::<libc::stat>() };
    let stat_result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut named_metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(named_metadata.st_mode & libc::S_IFMT == libc::S_IFREG
        && named_metadata.st_ino == source_metadata.ino()
        && canonical_device(named_metadata.st_dev) == Some(source_metadata.dev()))
}

fn classify_failed_install(
    parent: &File,
    source_name: &std::ffi::CStr,
    destination_name: &std::ffi::CStr,
    source_metadata: &fs::Metadata,
    error: io::Error,
) -> BackendCreateOutcome {
    if let Ok(true) = named_entry_matches_file(parent, destination_name, source_metadata) {
        return BackendCreateOutcome::Installed;
    }

    match named_entry_matches_file(parent, source_name, source_metadata) {
        Ok(true) if error.kind() == io::ErrorKind::AlreadyExists => {
            BackendCreateOutcome::AlreadyExists
        }
        Ok(true) => BackendCreateOutcome::NotInstalled(error),
        Ok(false) | Err(_) => BackendCreateOutcome::Unknown(io::Error::other(format!(
            "protected create failed and the held source namespace state could not be proven: {error}"
        ))),
    }
}

pub(super) fn discard_temp(context: &WriteContext, path: &Path, file: &File) -> io::Result<()> {
    let name = leaf_name(path, "temporary cleanup")?;
    let file_metadata = file.metadata()?;
    if !named_entry_matches_file(&context.parent_directory, &name, &file_metadata)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected temporary identity changed before cleanup",
        ));
    }
    let result = unsafe { libc::unlinkat(context.parent_directory.as_raw_fd(), name.as_ptr(), 0) };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn validate_file_owner_and_mode(uid: u32, mode: u32, effective_uid: u32) -> io::Result<()> {
    // Preserve the established Unix policy: effective-UID ownership and no
    // special (setuid/setgid/sticky) or group/other permission bits.
    // On Linux this is the existing 0600 rule.
    if uid != effective_uid || mode & 0o7077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected file ownership or permissions are unsafe (fix: ensure the file is owned by the current user with mode 0600, e.g. `chmod 0600 <file>`, inside a private 0700 directory)",
        ));
    }
    Ok(())
}

fn validate_file_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    // SAFETY: geteuid reads the current process credentials.
    validate_file_owner_and_mode(metadata.uid(), metadata.mode(), unsafe { libc::geteuid() })
}

fn file_identity(metadata: &fs::Metadata, final_path: PathBuf) -> ProtectedFileIdentity {
    let mut object = [0; 16];
    object[..8].copy_from_slice(&metadata.ino().to_le_bytes());
    ProtectedFileIdentity {
        volume: metadata.dev(),
        object,
        final_path,
    }
}

fn fingerprint(metadata: &fs::Metadata, acl: &[u8]) -> SecurityMetadataFingerprint {
    let mut hash = Sha256::new();
    hash.update(metadata.uid().to_le_bytes());
    hash.update(metadata.gid().to_le_bytes());
    hash.update(metadata.mode().to_le_bytes());
    hash.update(metadata.dev().to_le_bytes());
    hash.update(metadata.ino().to_le_bytes());
    hash.update((acl.len() as u64).to_le_bytes());
    hash.update(acl);
    SecurityMetadataFingerprint(hash.finalize().into())
}

fn access_policy_fingerprint(
    uid: u32,
    gid: u32,
    mode: u32,
    acl: &[u8],
) -> SecurityPolicyFingerprint {
    let mut hash = Sha256::new();
    hash.update(b"modelwarden-unix-protected-access-policy-v1\0");
    hash.update(uid.to_le_bytes());
    hash.update(gid.to_le_bytes());
    // Include every Unix permission and special-access bit, while excluding
    // file-type and object-identity bits. The object has already been checked
    // as a regular file by the opened-handle validator.
    hash.update((mode & 0o7777).to_le_bytes());
    hash.update((acl.len() as u64).to_le_bytes());
    hash.update(acl);
    SecurityPolicyFingerprint(hash.finalize().into())
}

fn final_path(file: &File) -> io::Result<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let descriptor = file.as_raw_fd();
        let path = fs::read_link(format!("/proc/self/fd/{descriptor}"))?;
        if !path.is_absolute() || path.as_os_str().as_bytes().ends_with(b" (deleted)") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "opened protected file has no stable final path",
            ));
        }
        Ok(path)
    }
    #[cfg(target_os = "macos")]
    {
        const MACOS_PATH_MAX: usize = 1024;
        let mut bytes = vec![0u8; MACOS_PATH_MAX];
        // SAFETY: macOS F_GETPATH writes at most PATH_MAX bytes to this buffer.
        let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, bytes.as_mut_ptr()) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        let end = bytes.iter().position(|byte| *byte == 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "opened path is not NUL terminated",
            )
        })?;
        let path = PathBuf::from(std::ffi::OsString::from_vec(bytes[..end].to_vec()));
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "opened protected file has no stable final path",
            ));
        }
        Ok(path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = file;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "stable protected-file paths are unsupported on this Unix target",
        ))
    }
}

#[cfg(target_os = "linux")]
fn extended_acl(file: &File) -> io::Result<Vec<u8>> {
    for name in [
        b"system.posix_acl_access\0".as_slice(),
        b"system.posix_acl_default\0".as_slice(),
    ] {
        // SAFETY: names are NUL-terminated and a null value with zero size is
        // the documented xattr size query on an open file descriptor.
        let result = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                name.as_ptr().cast(),
                std::ptr::null_mut(),
                0,
            )
        };
        if result >= 0 {
            return Ok(vec![1]);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENODATA) {
            continue;
        }
        return Err(error);
    }
    Ok(Vec::new())
}

#[cfg(target_os = "macos")]
fn extended_acl(file: &File) -> io::Result<Vec<u8>> {
    use crate::sensitive_file::macos_acl::MacosAclSnapshot;
    if !file.metadata()?.is_dir() {
        return Ok(MacosAclSnapshot::query_fd(file)?.security_bytes().to_vec());
    }
    stable_directory_acl(|| MacosAclSnapshot::query_fd_observed(file))
}

/// A directory's ctime, link count and size move with its namespace: a busy
/// TMPDIR or a shared parent gains and loses entries during the query
/// (native macOS 15/26 run 42). That is not an ACL change. Retry such a
/// directory query within the ancestor bound and return only the bytes of a
/// stable observation whose device, inode, owner, group and mode match the
/// first observation. Any other drift is refused at once.
#[cfg(any(target_os = "macos", test))]
fn stable_directory_acl<F>(mut query: F) -> io::Result<Vec<u8>>
where
    F: FnMut() -> io::Result<crate::sensitive_file::macos_acl::AclQueryObservation>,
{
    use crate::sensitive_file::macos_acl::{
        AclQueryObservation, IdentityChangeFacts, immutable_identity,
    };

    let mut pinned = None;
    for _ in 0..MAX_ANCESTOR_ACL_ATTEMPTS {
        let observation = query()?;
        let before = observation.before_identity();
        let after = observation.after_identity();
        let identity = immutable_identity(&before);
        if immutable_identity(&after) != identity || pinned.is_some_and(|first| first != identity) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Darwin directory ACL identity changed during query ({})",
                    IdentityChangeFacts::new(before, after).describe()
                ),
            ));
        }
        pinned = Some(identity);
        match observation {
            AclQueryObservation::Stable { snapshot, .. } => {
                return Ok(snapshot.security_bytes().to_vec());
            }
            AclQueryObservation::MetadataChanged { facts, .. } => {
                if facts != IdentityChangeFacts::new(before, after)
                    || !facts.is_retryable_forward_directory_drift()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "Darwin ACL object metadata changed during query ({})",
                            facts.describe()
                        ),
                    ));
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Darwin directory ACL query remained unstable after {MAX_ANCESTOR_ACL_ATTEMPTS} attempts"
        ),
    ))
}

fn validate_ancestor_acl(file: &File, subject: &'static str) -> io::Result<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        use crate::sensitive_file::macos_acl::{MacosAclRole, MacosAclSnapshot};
        let metadata = file.metadata()?;
        // Bind the ACL role to metadata that passed the ancestor policy, even
        // if ownership or permissions changed after the caller's earlier read.
        validate_ancestor_directory(&metadata)?;
        let role = if metadata.uid() == 0 {
            MacosAclRole::RootShared
        } else {
            MacosAclRole::CurrentUser
        };
        validate_ancestor_acl_observations(
            (
                metadata.dev(),
                metadata.ino(),
                metadata.uid(),
                metadata.gid(),
                metadata.mode(),
            ),
            role,
            subject,
            || MacosAclSnapshot::query_fd_observed(file),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Preserve the Linux query, rejection policy, and fingerprint bytes.
        validate_no_extended_acl(extended_acl(file), subject)
    }
}

#[cfg(any(target_os = "macos", test))]
const MAX_ANCESTOR_ACL_ATTEMPTS: usize = 3;

/// Validate one already-opened ancestor descriptor while allowing only the
/// directory namespace drift with pinned security metadata. The
/// descriptor's immutable identity stays bound to every observation, and the
/// ACL snapshot must remain byte-identical across the retry sequence. This
/// does not make a pathname safe; it only avoids treating a same-directory
/// child create as an ACL mutation while retaining the no-follow, owner, mode,
/// type, and ACL checks performed by the surrounding caller.
#[cfg(any(target_os = "macos", test))]
fn validate_ancestor_acl_observations<F>(
    expected_identity: crate::sensitive_file::macos_acl::ImmutableMetadataIdentity,
    role: crate::sensitive_file::macos_acl::MacosAclRole,
    subject: &'static str,
    mut query: F,
) -> io::Result<Vec<u8>>
where
    F: FnMut() -> io::Result<crate::sensitive_file::macos_acl::AclQueryObservation>,
{
    use crate::sensitive_file::macos_acl::AclQueryObservation;

    let mut baseline: Option<crate::sensitive_file::macos_acl::MacosAclSnapshot> = None;
    // The outer caller selected the role from this same descriptor before the
    // ACL query. Pin those immutable fields too, so a chown/chmod/object
    // replacement between the outer metadata read and the first query cannot
    // silently change the policy classification.
    let pinned_identity = expected_identity;
    for attempt in 0..MAX_ANCESTOR_ACL_ATTEMPTS {
        let observation = query()?;
        let before = observation.before_identity();
        let after = observation.after_identity();
        let immutable_before = crate::sensitive_file::macos_acl::immutable_identity(&before);
        let immutable_after = crate::sensitive_file::macos_acl::immutable_identity(&after);
        if immutable_before != immutable_after {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{subject} ACL identity changed across one descriptor observation ({})",
                    crate::sensitive_file::macos_acl::IdentityChangeFacts::new(before, after)
                        .describe()
                ),
            ));
        }

        let drifted = match &observation {
            AclQueryObservation::Stable { before, after, .. } => {
                if before != after {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{subject} stable ACL observation reported metadata drift without typed facts"
                        ),
                    ));
                }
                false
            }
            AclQueryObservation::MetadataChanged { facts, .. } => {
                if *facts
                    != crate::sensitive_file::macos_acl::IdentityChangeFacts::new(before, after)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{subject} ACL metadata drift facts did not match the observation"),
                    ));
                }
                // Busy ancestors ($HOME, the per-user temporary directory)
                // also change only ctime. Either kind of forward directory
                // drift is retried, never accepted: acceptance below still
                // needs a stable observation with the baseline ACL bytes.
                if !facts.is_confirmed_directory_namespace_drift()
                    && !facts.is_retryable_forward_directory_drift()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{subject} ACL identity changed outside retryable forward directory drift ({})",
                            facts.describe()
                        ),
                    ));
                }
                true
            }
        };
        let snapshot = observation.snapshot();

        if pinned_identity != immutable_before {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{subject} directory identity changed between ACL observations"),
            ));
        }

        // Validate the ACL role on every observation, including the changed
        // branch. A directory namespace retry never bypasses a foreign grant,
        // deferred inheritance, malformed export, or other ACL denial.
        snapshot.validate_role(role)?;
        if let Some(previous) = &baseline {
            if previous.security_bytes() != snapshot.security_bytes() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{subject} ACL changed during ancestor validation"),
                ));
            }
            if !drifted {
                return Ok(snapshot.security_bytes().to_vec());
            }
        } else {
            baseline = Some(snapshot.clone());
        }

        if attempt + 1 == MAX_ANCESTOR_ACL_ATTEMPTS {
            break;
        }
    }

    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{subject} directory ACL query remained unstable after {MAX_ANCESTOR_ACL_ATTEMPTS} attempts"
        ),
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn extended_acl(_: &File) -> io::Result<Vec<u8>> {
    Ok(Vec::new())
}

fn open_directory(path: &Path, create_leaf: bool) -> io::Result<File> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let root = CString::new("/").expect("literal contains no NUL");
    // SAFETY: a valid root path and fixed flags are passed to open.
    let root_fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful open returns an owned descriptor.
    let mut current = unsafe { File::from_raw_fd(root_fd) };
    #[cfg(target_os = "macos")]
    {
        validate_ancestor_directory(&current.metadata()?)?;
        validate_ancestor_acl(&current, "protected root ancestor")?;
    }
    let components = absolute.components().collect::<Vec<_>>();
    let last_normal = components
        .iter()
        .rposition(|component| matches!(component, Component::Normal(_)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "directory path has no leaf"))?;

    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::CurDir | Component::RootDir) {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected directory path contains parent traversal",
            ));
        };
        let name = CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "directory path contains NUL")
        })?;
        let mut created_leaf = false;
        let mut fd = unsafe {
            // SAFETY: `current` is an open directory and `name` is NUL-free.
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd == -1
            && create_leaf
            && index == last_normal
            && io::Error::last_os_error().kind() == io::ErrorKind::NotFound
        {
            let created = unsafe {
                // SAFETY: `current` is an open directory; mkdirat creates only
                // the named direct child with a private initial mode.
                libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700)
            };
            if created == -1 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            } else {
                created_leaf = true;
            }
            fd = unsafe {
                // SAFETY: retry opens the single child without following links.
                libc::openat(
                    current.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
        }
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returns a new owned descriptor.
        let next = unsafe { File::from_raw_fd(fd) };
        let metadata = next.metadata()?;
        if index == last_normal {
            if created_leaf {
                next.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            let leaf_metadata = next.metadata()?;
            if create_leaf {
                validate_private_directory(&leaf_metadata)?;
                // Explicit private-directory creation keeps the strict policy.
                validate_no_extended_acl(extended_acl(&next), "protected directory")?;
            } else {
                // Existing writers may target a user-owned 0755 configuration
                // directory. Require safe ancestors for the durability open;
                // callers that need private storage create it explicitly.
                validate_ancestor_directory(&leaf_metadata)?;
                validate_ancestor_acl(&next, "protected directory")?;
            }
        } else {
            validate_true_ancestor_directory(&metadata)?;
            validate_ancestor_acl(&next, "protected directory ancestor")?;
        }
        current = next;
    }
    Ok(current)
}

pub(super) fn validate_existing_private_directory(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected private directory path must be absolute",
        ));
    }
    let directory = open_directory(path, false)?;
    validate_opened_private_directory(&directory, path)
}

#[cfg(target_os = "linux")]
fn is_hex32(bytes: &[u8]) -> bool {
    bytes.len() == 32 && bytes.iter().all(|b| b.is_ascii_hexdigit())
}

/// Private temporary or quarantine entry names created by `sensitive_file` on
/// Unix: `.modelwarden-delete-<32hex>` or `.<public_name>.<32hex>.tmp`.
#[cfg(target_os = "linux")]
fn is_protected_private_scratch_name(name: &[u8]) -> bool {
    if let Some(rest) = name.strip_prefix(b".modelwarden-delete-") {
        return is_hex32(rest);
    }
    if let Some(without_dot) = name.strip_prefix(b".")
        && let Some(without_tmp) = without_dot.strip_suffix(b".tmp")
        && let Some(sep) = without_tmp.iter().rposition(|b| *b == b'.')
    {
        return sep > 0 && is_hex32(&without_tmp[sep + 1..]);
    }
    false
}

#[cfg(target_os = "linux")]
const STALE_DUPLICATE_LINK_MIN_AGE_SECS: i64 = 60;

#[cfg(target_os = "linux")]
fn stale_duplicate_min_age_secs() -> i64 {
    #[cfg(test)]
    if let Some(override_secs) = TEST_STALE_DUPLICATE_MIN_AGE_SECS.with(|slot| slot.get()) {
        return override_secs;
    }
    STALE_DUPLICATE_LINK_MIN_AGE_SECS
}

/// On-demand crash recovery for the Linux FUSE `linkat` + `unlinkat` fallback
/// (review #25227 condition 3, review #25229 condition 3, review #25262): if a
/// process crashed between `linkat` and `unlinkat`, both the public file and
/// the private scratch name (`.modelwarden-delete-*` or `.<name>.<uuid>.tmp`)
/// point to the same inode (`st_nlink == 2`), which causes `nlink == 1` checks
/// in `open_private_child_file` and legacy storage opens to reject the file.
/// Called strictly on demand when an open observes `nlink > 1`, skips any
/// in-flight pair whose `st_ctime` is under 60 s old, and removes only private
/// scratch names in a current-user-owned parent directory that share the exact
/// `(dev, ino)` of the opened public file (bounded at 4,096 directory entries).
#[cfg(target_os = "linux")]
fn recover_stale_duplicate_links_for_file(
    directory: &File,
    target_name: &[u8],
    target_metadata: &fs::Metadata,
) {
    const MAX_SCAN: usize = 4096;
    if !target_metadata.is_file()
        || target_metadata.nlink() <= 1
        || is_protected_private_scratch_name(target_name)
    {
        return;
    }
    // SAFETY: geteuid reads current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    if target_metadata.uid() != effective_uid {
        return;
    }
    let Ok(dir_meta) = directory.metadata() else {
        return;
    };
    if !dir_meta.is_dir() || dir_meta.uid() != effective_uid {
        return;
    }
    let Some(now_secs) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
    else {
        return;
    };
    let min_age_secs = stale_duplicate_min_age_secs();
    if now_secs.saturating_sub(target_metadata.ctime()) < min_age_secs {
        return;
    }
    let Ok(names) = private_directory_names(directory, MAX_SCAN) else {
        return;
    };
    let target_dev = target_metadata.dev();
    let target_ino = target_metadata.ino();
    for name in names {
        let bytes = name.as_bytes();
        if bytes == target_name || !is_protected_private_scratch_name(bytes) {
            continue;
        }
        let Ok(name_c) = CString::new(bytes) else {
            continue;
        };
        let Ok(stat) = fstatat_nofollow(directory, &name_c) else {
            continue;
        };
        if stat.st_mode & libc::S_IFMT == libc::S_IFREG
            && stat.st_uid == effective_uid
            && stat.st_nlink > 1
            && canonical_device(stat.st_dev) == Some(target_dev)
            && stat.st_ino == target_ino
            && now_secs.saturating_sub(stat.st_ctime) >= min_age_secs
        {
            // SAFETY: `directory` is a current-user-owned validated directory
            // descriptor and `name_c` is a single NUL-free aged scratch name
            // sharing an inode with the opened public regular file.
            let _ = unsafe { libc::unlinkat(directory.as_raw_fd(), name_c.as_ptr(), 0) };
        }
    }
}

#[cfg(target_os = "linux")]
fn maybe_recover_legacy_duplicate_link(parent_directory: &File, target_name: &[u8], file: &File) {
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if metadata.is_file() && metadata.nlink() > 1 {
        recover_stale_duplicate_links_for_file(parent_directory, target_name, &metadata);
    }
}

/// Open every path component without following a link, then prove the opened
/// leaf is a private directory owned by the effective user.
pub(super) fn open_private_directory_handle(path: &Path) -> io::Result<File> {
    let directory = open_directory(path, false)?;
    validate_opened_private_directory(&directory, path)?;
    Ok(directory)
}

/// Enumerate the direct names in a validated private directory through `.`
/// opened on the pinned descriptor, bounded by `max` entries.
pub(super) fn private_directory_names(
    directory: &File,
    max: usize,
) -> io::Result<Vec<std::ffi::OsString>> {
    let dot = CString::new(".").expect("literal contains no NUL");
    // SAFETY: `directory` is a live descriptor and `dot` is NUL-free.
    let duplicate = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if duplicate == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duplicate` is owned and becomes owned by DIR* on success.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed and did not consume the duplicate.
        unsafe { libc::close(duplicate) };
        return Err(error);
    }
    let mut names = Vec::new();
    loop {
        clear_legacy_errno();
        // SAFETY: `stream` is live until it is closed exactly once below.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = legacy_errno();
            // SAFETY: `stream` remains live and is closed exactly once.
            unsafe { libc::closedir(stream) };
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            break;
        }
        // SAFETY: `d_name` is NUL-terminated in the current dirent.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            if names.len() == max {
                // SAFETY: `stream` remains live and is closed exactly once.
                unsafe { libc::closedir(stream) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "protected directory exceeds the bounded inventory limit",
                ));
            }
            names.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

/// Open one direct child of a validated private directory without following a
/// final link, and require a regular file owned privately by the effective
/// user with a single hard link. A FIFO cannot block the open (`O_NONBLOCK`)
/// and is then refused.
pub(super) fn open_private_child_file(
    directory: &File,
    name: &std::ffi::OsStr,
) -> io::Result<File> {
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected child name is not a single path component",
        ));
    }
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected child name contains NUL",
        )
    })?;
    // Opened before fstat: O_NONBLOCK keeps a FIFO from blocking, a socket fails to open, and a user cannot create a device node, so the open has no reachable side effect.
    // SAFETY: `directory` is a live directory descriptor and `name_c` is
    // NUL-free. The descriptor-relative open never re-resolves an ancestor.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | NOFOLLOW_PATH_FLAGS | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful openat returns an owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != effective_uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected child file ownership or permissions are unsafe (fix: run `chmod 0600 <file>` and ensure the file is owned by the current user)",
        ));
    }
    if metadata.nlink() != 1 {
        #[cfg(target_os = "linux")]
        {
            recover_stale_duplicate_links_for_file(directory, name.as_bytes(), &metadata);
            if file.metadata()?.nlink() == 1 {
                return Ok(file);
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected child file has more than one link",
        ));
    }
    Ok(file)
}

/// Revalidate the pinned private directory against the path it was opened as,
/// then remove one direct child relative to the descriptor.
pub(super) fn remove_private_child(
    directory: &File,
    expected_path: &Path,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    validate_opened_private_directory(directory, expected_path)?;
    if name.is_empty() || name == "." || name == ".." || name.as_bytes().contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected child name is not a single path component",
        ));
    }
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected child name contains NUL",
        )
    })?;
    // SAFETY: `directory` is the revalidated pinned directory and `name_c` is
    // NUL-free. The unlink is relative to that descriptor, never a path join.
    let removed = unsafe { libc::unlinkat(directory.as_raw_fd(), name_c.as_ptr(), 0) };
    if removed == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn validate_opened_private_directory(directory: &File, expected_path: &Path) -> io::Result<()> {
    let before = observe_private_directory(directory, expected_path)?;
    let after = observe_private_directory(directory, expected_path)?;
    validate_stable_private_directory_identity(
        &before.0,
        &before.1,
        &after.0,
        &after.1,
        expected_path,
    )
}

fn observe_private_directory(
    directory: &File,
    expected_path: &Path,
) -> io::Result<(PrivateDirectorySnapshot, PathBuf)> {
    let metadata = directory.metadata()?;
    let snapshot = PrivateDirectorySnapshot::from_metadata(&metadata);
    // SAFETY: geteuid reads the current process credentials.
    validate_private_directory_snapshot(&snapshot, unsafe { libc::geteuid() })?;
    validate_private_directory_acl(extended_acl(directory))?;
    let opened_path = final_path(directory)?;
    validate_private_directory_final_path(&opened_path, expected_path)?;
    let final_snapshot = PrivateDirectorySnapshot::from_metadata(&directory.metadata()?);
    // SAFETY: geteuid reads the current process credentials.
    validate_private_directory_snapshot(&final_snapshot, unsafe { libc::geteuid() })?;
    if snapshot != final_snapshot {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected private directory metadata changed during validation",
        ));
    }
    Ok((snapshot, opened_path))
}

fn validate_private_directory_snapshot(
    snapshot: &PrivateDirectorySnapshot,
    effective_uid: u32,
) -> io::Result<()> {
    if !snapshot.is_directory
        || snapshot.uid != effective_uid
        || snapshot.mode & 0o700 != 0o700
        || snapshot.mode & 0o7077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected directory ownership or permissions are unsafe (fix: run `chmod 0700 <dir>` and ensure the directory is owned by the current user)",
        ));
    }
    Ok(())
}

fn validate_no_extended_acl(
    acl: io::Result<Vec<u8>>,
    subject: &'static str,
) -> io::Result<Vec<u8>> {
    let acl = acl?;
    if !acl.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{subject} has an extended ACL"),
        ));
    }
    Ok(acl)
}

fn validate_private_directory_acl(acl: io::Result<Vec<u8>>) -> io::Result<()> {
    validate_no_extended_acl(acl, "protected directory").map(|_| ())
}

fn validate_private_directory_final_path(
    actual_path: &Path,
    expected_path: &Path,
) -> io::Result<()> {
    if !actual_path.is_absolute() || !expected_path.is_absolute() || actual_path != expected_path {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opened protected directory does not have the expected final path",
        ));
    }
    Ok(())
}

fn validate_stable_private_directory_identity(
    before: &PrivateDirectorySnapshot,
    before_path: &Path,
    after: &PrivateDirectorySnapshot,
    after_path: &Path,
    expected_path: &Path,
) -> io::Result<()> {
    if before != after
        || validate_private_directory_final_path(before_path, expected_path).is_err()
        || validate_private_directory_final_path(after_path, expected_path).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected private directory identity or final path changed during validation",
        ));
    }
    Ok(())
}

fn validate_private_directory(metadata: &fs::Metadata) -> io::Result<()> {
    let snapshot = PrivateDirectorySnapshot::from_metadata(metadata);
    // SAFETY: geteuid reads the current process credentials.
    validate_private_directory_snapshot(&snapshot, unsafe { libc::geteuid() })
}

fn validate_ancestor_directory(metadata: &fs::Metadata) -> io::Result<()> {
    // SAFETY: geteuid reads the current process credentials.
    let effective_uid = unsafe { libc::geteuid() };
    let writable_by_others = metadata.mode() & 0o022 != 0;
    let protected_shared_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
    if (metadata.uid() != effective_uid && metadata.uid() != 0)
        || (writable_by_others && !protected_shared_root)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected directory has an unsafe ancestor",
        ));
    }
    Ok(())
}

/// An ancestor above the folder that holds the protected entry. On Linux a
/// group-writable one also passes when its group is the current user's private
/// group (the umask-002 `~/.local` layout); the holding folder itself keeps the
/// strict check above.
fn validate_true_ancestor_directory(metadata: &fs::Metadata) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid reads the current process credentials.
        let effective_uid = unsafe { libc::geteuid() };
        if private_group::is_private_group_ancestor(
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            effective_uid,
        ) {
            return Ok(());
        }
    }
    validate_ancestor_directory(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory_snapshot(uid: u32, mode: u32) -> PrivateDirectorySnapshot {
        PrivateDirectorySnapshot {
            uid,
            mode,
            device: 17,
            inode: 23,
            is_directory: true,
        }
    }

    #[test]
    fn private_directory_metadata_requires_current_owner_and_private_mode() {
        let valid = directory_snapshot(1000, 0o700);
        assert!(validate_private_directory_snapshot(&valid, 1000).is_ok());

        let wrong_owner = directory_snapshot(0, 0o700);
        assert_eq!(
            validate_private_directory_snapshot(&wrong_owner, 1000)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        for mode in [0o300, 0o500, 0o600, 0o755, 0o1700, 0o2700, 0o4700, 0o1777] {
            assert_eq!(
                validate_private_directory_snapshot(&directory_snapshot(1000, mode), 1000)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "unsafe directory mode accepted: {mode:o}"
            );
        }
        let root_owned_sticky_shared = directory_snapshot(0, 0o1777);
        assert_eq!(
            validate_private_directory_snapshot(&root_owned_sticky_shared, 1000)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let mut regular_file = directory_snapshot(1000, 0o700);
        regular_file.is_directory = false;
        assert_eq!(
            validate_private_directory_snapshot(&regular_file, 1000)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn private_directory_acl_query_must_succeed_and_return_empty() {
        assert!(validate_private_directory_acl(Ok(Vec::new())).is_ok());
        assert_eq!(
            validate_private_directory_acl(Ok(vec![1]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            validate_private_directory_acl(Err(io::Error::other("ACL query failed")))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn protected_acl_interpretation_is_fail_closed_and_changes_the_fingerprint() {
        let temporary = crate::sensitive_file::private_test_tempdir().expect("private root");
        let path = temporary.path().join("acl-fingerprint.json");
        fs::write(&path, b"same bytes").expect("write ACL fingerprint fixture");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("private fixture mode");
        let metadata = fs::metadata(&path).expect("fixture metadata");

        let empty = validate_no_extended_acl(Ok(Vec::new()), "protected file")
            .expect("an empty ACL is accepted");
        let baseline = fingerprint(&metadata, &empty);
        let acl_only_change = fingerprint(&metadata, b"user:fixture:read");
        assert_ne!(
            baseline, acl_only_change,
            "an ACL-only security metadata change must invalidate the fingerprint"
        );
        let baseline_policy =
            access_policy_fingerprint(metadata.uid(), metadata.gid(), metadata.mode(), &empty);
        let acl_policy_change = access_policy_fingerprint(
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            b"user:fixture:read",
        );
        assert_ne!(
            baseline_policy, acl_policy_change,
            "an ACL-only change must invalidate the identity-independent policy fingerprint"
        );

        let non_empty = validate_no_extended_acl(Ok(vec![1]), "protected file").unwrap_err();
        assert_eq!(non_empty.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(non_empty.to_string(), "protected file has an extended ACL");

        let query_error = validate_no_extended_acl(
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ACL parse failed",
            )),
            "protected file",
        )
        .unwrap_err();
        assert_eq!(query_error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(query_error.to_string(), "ACL parse failed");

        // The ACL seam does not replace or relax the independent Unix
        // ownership/mode policy.
        validate_file_metadata(&metadata).expect("current-user 0600 remains valid");
        for special_mode in [0o1600, 0o2600, 0o4600] {
            assert_eq!(
                validate_file_owner_and_mode(1000, 0o100_000 | special_mode, 1000)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "special mode bits accepted on protected file: {special_mode:o}"
            );
        }
        assert!(validate_file_owner_and_mode(1000, 0o100_600, 1000).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
            .expect("set group-readable fixture mode");
        assert_eq!(
            validate_file_metadata(&fs::metadata(&path).expect("changed metadata"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn protected_access_policy_fingerprint_covers_owner_group_mode_and_acl() {
        let baseline = access_policy_fingerprint(1000, 2000, 0o100600, b"");
        assert_ne!(
            baseline,
            access_policy_fingerprint(1001, 2000, 0o100600, b""),
            "a UID change alters the policy fingerprint"
        );
        assert_ne!(
            baseline,
            access_policy_fingerprint(1000, 2001, 0o100600, b""),
            "a GID change alters the policy fingerprint"
        );
        assert_ne!(
            baseline,
            access_policy_fingerprint(1000, 2000, 0o100400, b""),
            "a permission-mode change alters the policy fingerprint"
        );
        assert_ne!(
            baseline,
            access_policy_fingerprint(1000, 2000, 0o100600, b"extended ACL"),
            "an ACL change alters the policy fingerprint"
        );
        assert_eq!(
            baseline,
            access_policy_fingerprint(1000, 2000, 0o0600, b""),
            "file type bits do not participate in the access-policy token"
        );
    }

    #[test]
    fn private_directory_identity_requires_stable_inode_and_final_path() {
        let before = directory_snapshot(1000, 0o700);
        let unchanged = directory_snapshot(1000, 0o700);
        let path = Path::new("/private/user/tmp");
        assert!(
            validate_stable_private_directory_identity(&before, path, &unchanged, path, path)
                .is_ok()
        );

        let replaced = PrivateDirectorySnapshot {
            inode: before.inode + 1,
            ..before
        };
        assert_eq!(
            validate_stable_private_directory_identity(&before, path, &replaced, path, path)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            validate_stable_private_directory_identity(
                &before,
                Path::new("/tmp/alias"),
                &unchanged,
                path,
                path
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn existing_private_directory_boundary_rejects_symlink_leaf() {
        use std::os::unix::fs::symlink;

        let directory = crate::sensitive_file::private_test_tempdir().expect("private root");
        let target = directory.path().join("target");
        create_private_directory(&target).expect("private target");
        validate_existing_private_directory(&target).expect("validate private directory");

        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let error = validate_existing_private_directory(&target)
            .expect_err("group/other-accessible directory must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = directory.path().join("alias");
        symlink(&target, &alias).expect("symlink alias");
        assert!(
            validate_existing_private_directory(&alias).is_err(),
            "the opened-directory validator itself must not follow a symlink"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_private_group_ancestor_admits_protected_storage_and_a_shared_one_does_not() {
        // The umask-002 layout (Reviewer/Home-restart-notice #2718): a user-owned
        // 0775 folder above a private one, as `~/.local/share` above
        // `~/.local/share/modelwarden/dashboard`.
        use private_group::test_accounts::inject;
        use private_group::tests::FakeAccounts;

        let root = crate::sensitive_file::private_test_tempdir().expect("private root");
        let shared = root.path().join("share");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
        let leaf = shared.join("modelwarden");
        let file = leaf.join("last-run.json");
        let gid = fs::metadata(&shared).unwrap().gid();
        // SAFETY: geteuid reads the current process credentials.
        let uid = unsafe { libc::geteuid() };

        let refused = |accounts: FakeAccounts, what: &str| {
            let _injected = inject(accounts);
            let error = open_directory(&leaf, true).expect_err(what);
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{what}");
            assert!(!leaf.exists(), "{what}: nothing is created");
        };
        refused(
            FakeAccounts {
                members: vec![b"tester", b"other"],
                ..FakeAccounts::private(uid, gid)
            },
            "a group with a second member",
        );
        refused(
            FakeAccounts {
                primary_accounts: vec![uid, uid + 1],
                ..FakeAccounts::private(uid, gid)
            },
            "another account's primary group",
        );
        refused(
            FakeAccounts {
                group_name: b"users",
                ..FakeAccounts::private(uid, gid)
            },
            "a group not named after the user",
        );
        refused(
            FakeAccounts {
                fail: Some("group"),
                ..FakeAccounts::private(uid, gid)
            },
            "a failed lookup",
        );

        {
            let _injected = inject(FakeAccounts::private(uid, gid));
            open_directory(&leaf, true).expect("private group ancestor");
            let context = prepare_write(&file).expect("write below the private group ancestor");
            drop(context);
            // The folder that holds a protected entry keeps the strict check.
            assert_eq!(
                prepare_write(&shared.join("direct.json"))
                    .err()
                    .expect("a group-writable holding folder is refused")
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            // World write is never excused.
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(
                prepare_write(&file)
                    .err()
                    .expect("a world-writable ancestor is refused")
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sentinel_absence_private_group_ancestor_requires_successful_lookup() {
        use private_group::test_accounts::inject;
        use private_group::tests::FakeAccounts;

        let root = crate::sensitive_file::private_test_tempdir().expect("private root");
        let shared = root.path().join("share");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o775)).unwrap();
        let missing = shared
            .join("modelwarden")
            .join("nested")
            .join("modelwarden.kill");
        // SAFETY: geteuid reads the current process credentials.
        let uid = unsafe { libc::geteuid() };
        if uid == 0 {
            eprintln!("skipping private-group fixture: root-owned group write is never excused");
            return;
        }
        let gid = fs::metadata(&shared).unwrap().gid();

        {
            let _injected = inject(FakeAccounts::private(uid, gid));
            assert!(
                matches!(evaluate_sentinel_file(&missing), SentinelEvaluation::Absent),
                "a verified private-group true ancestor may prove absence"
            );
        }
        {
            let _injected = inject(FakeAccounts {
                fail: Some("group"),
                ..FakeAccounts::private(uid, gid)
            });
            assert!(
                matches!(
                    evaluate_sentinel_file(&missing),
                    SentinelEvaluation::UntrustedExisting {
                        scope: SentinelUntrustedScope::Parent,
                        ..
                    } | SentinelEvaluation::UnknownOrUnreadable(_)
                ),
                "a failed private-group lookup must not prove absence"
            );
        }
        {
            let _injected = inject(FakeAccounts::private(uid, gid));
            assert!(
                matches!(
                    evaluate_sentinel_file(&shared.join("direct.kill")),
                    SentinelEvaluation::UntrustedExisting {
                        scope: SentinelUntrustedScope::Parent,
                        ..
                    } | SentinelEvaluation::UnknownOrUnreadable(_)
                ),
                "the private-group exception must not apply to the final parent"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_private_directory_boundary_rejects_a_real_extended_acl() {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn acl_from_text(text: *const c_char) -> *mut c_void;
            fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
            fn acl_free(value: *mut c_void) -> c_int;
        }

        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        let temporary = crate::sensitive_file::private_test_tempdir().expect("private root");
        let directory = temporary.path().join("acl-runtime-root");
        create_private_directory(&directory).expect("create private ACL fixture");
        validate_existing_private_directory(&directory).expect("baseline has no extended ACL");

        let handle = File::open(&directory).expect("open ACL fixture directory");
        let text = CString::new("!#acl 1\ngroup::everyone::allow:read\n").unwrap();
        // SAFETY: `text` is NUL-terminated and remains live for the ACL parser.
        let acl = unsafe { acl_from_text(text.as_ptr()) };
        assert!(!acl.is_null(), "macOS must parse the fixed ACL fixture");
        // SAFETY: the file descriptor is an open directory and `acl` is live.
        let result = unsafe { acl_set_fd_np(handle.as_raw_fd(), acl, ACL_TYPE_EXTENDED) };
        let set_error = io::Error::last_os_error();
        // SAFETY: `acl` was allocated by acl_from_text.
        let free_result = unsafe { acl_free(acl) };
        assert_eq!(free_result, 0, "failed to free ACL fixture");
        assert_eq!(result, 0, "failed to set ACL fixture: {set_error}");

        let error = validate_existing_private_directory(&directory)
            .expect_err("non-empty macOS ACL must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_protected_file_rejects_and_fingerprints_a_real_extended_acl() {
        use std::ffi::{CString, c_char, c_int, c_void};
        use std::os::fd::AsRawFd;

        unsafe extern "C" {
            fn acl_from_text(text: *const c_char) -> *mut c_void;
            fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
            fn acl_free(value: *mut c_void) -> c_int;
        }

        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        let temporary = crate::sensitive_file::private_test_tempdir().expect("private root");
        let path = temporary.path().join("acl-protected-file.json");
        fs::write(&path, b"protected bytes").expect("write ACL fixture");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("private fixture mode");
        let protected = open(&path, ProtectedFileAccess::ReadWrite)
            .expect("baseline protected file has no extended ACL");
        let baseline = protected.fingerprint();

        let text = CString::new("!#acl 1\ngroup::everyone::allow:read\n").unwrap();
        // SAFETY: `text` is NUL-terminated and remains live for the ACL parser.
        let acl = unsafe { acl_from_text(text.as_ptr()) };
        assert!(!acl.is_null(), "macOS must parse the fixed ACL fixture");
        // SAFETY: the descriptor is the live protected regular file and the
        // ACL allocation remains valid for the call.
        let result = unsafe { acl_set_fd_np(protected.file().as_raw_fd(), acl, ACL_TYPE_EXTENDED) };
        let set_error = io::Error::last_os_error();
        // SAFETY: `acl` was allocated by acl_from_text.
        let free_result = unsafe { acl_free(acl) };
        assert_eq!(free_result, 0, "failed to free ACL fixture");
        assert_eq!(result, 0, "failed to set ACL fixture: {set_error}");

        let acl_bytes = extended_acl(protected.file()).expect("read real macOS ACL");
        assert!(!acl_bytes.is_empty(), "real ACL must not decode as empty");
        assert_ne!(
            baseline,
            fingerprint(
                &protected.file().metadata().expect("protected metadata"),
                &acl_bytes,
            ),
            "real ACL-only mutation must invalidate the security fingerprint"
        );
        let error = match open(&path, ProtectedFileAccess::ReadOnly) {
            Ok(_) => panic!("a protected regular file with an extended ACL must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn replacement_between_open_and_quarantine_is_restored_without_deletion() {
        #[cfg(target_os = "macos")]
        let outer = crate::sensitive_file::private_test_tempdir().expect("temporary root");
        #[cfg(not(target_os = "macos"))]
        let outer = tempfile::tempdir().expect("temporary root");
        fs::set_permissions(outer.path(), fs::Permissions::from_mode(0o700))
            .expect("private temporary root mode");
        let directory = outer.path().join("private");
        create_private_directory(&directory).expect("private directory");
        let destination = directory.join("target");
        fs::write(&destination, b"expected").expect("expected file");
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o600))
            .expect("expected mode");
        let expected = open(&destination, ProtectedFileAccess::ReadOnly)
            .expect("open expected file")
            .identity()
            .clone();

        let replacement_source = directory.join("replacement-source");
        fs::write(&replacement_source, b"replacement").expect("replacement file");
        fs::set_permissions(&replacement_source, fs::Permissions::from_mode(0o600))
            .expect("replacement mode");
        let hook_destination = destination.clone();
        let hook_source = replacement_source.clone();
        *test_remove_hook_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((
            destination.clone(),
            Box::new(move || {
                fs::rename(&hook_source, &hook_destination)
                    .expect("replace destination in deterministic race hook");
            }),
        ));

        let result = remove(&destination, Some(&expected));
        test_remove_hook_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        assert!(
            matches!(result, Ok(BackendRemoveOutcome::NotRemoved(_))),
            "replacement must fail closed after a confirmed restoration"
        );
        assert_eq!(
            fs::read(&destination).expect("replacement remains named"),
            b"replacement"
        );
        assert!(
            fs::read_dir(&directory)
                .expect("read private directory")
                .filter_map(Result::ok)
                .all(|entry| !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".modelwarden-delete-"))
        );
    }

    #[test]
    fn quarantine_restore_collision_reports_unknown_without_deleting_either_file() {
        let directory = crate::sensitive_file::private_test_tempdir().expect("private tempdir");
        let original_path = directory.path().join("target");
        let quarantine_path = directory.path().join(".modelwarden-delete-test");
        fs::write(&original_path, b"replacement at public name").unwrap();
        fs::write(&quarantine_path, b"original protected object").unwrap();
        fs::set_permissions(&original_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&quarantine_path, fs::Permissions::from_mode(0o600)).unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let original = CString::new("target").unwrap();
        let quarantine = CString::new(".modelwarden-delete-test").unwrap();

        let outcome = restore_quarantine(
            &parent,
            &quarantine,
            &original,
            io::Error::other("identity check failed"),
        );

        assert!(
            matches!(outcome, BackendRemoveOutcome::Unknown(_)),
            "a public-name collision must not be called a confirmed restoration"
        );
        assert_eq!(
            fs::read(original_path).unwrap(),
            b"replacement at public name"
        );
        assert_eq!(
            fs::read(quarantine_path).unwrap(),
            b"original protected object"
        );
    }

    #[test]
    fn quarantine_restore_sync_failure_reports_unknown_after_restoring_public_name() {
        let directory = crate::sensitive_file::private_test_tempdir().expect("private tempdir");
        let original_path = directory.path().join("target");
        let quarantine_path = directory.path().join(".modelwarden-delete-test");
        fs::write(&quarantine_path, b"original protected object").unwrap();
        fs::set_permissions(&quarantine_path, fs::Permissions::from_mode(0o600)).unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let original = CString::new("target").unwrap();
        let quarantine = CString::new(".modelwarden-delete-test").unwrap();

        let outcome = restore_quarantine_with_sync(
            &parent,
            &quarantine,
            &original,
            io::Error::other("identity check failed"),
            |_| Err(io::Error::other("synthetic parent sync failure")),
        );

        let BackendRemoveOutcome::Unknown(error) = outcome else {
            panic!("unconfirmed restoration durability must remain unknown");
        };
        assert!(error.to_string().contains("identity check failed"));
        assert!(error.to_string().contains("synthetic parent sync failure"));
        assert_eq!(
            fs::read(original_path).unwrap(),
            b"original protected object"
        );
        assert!(!quarantine_path.exists());
    }

    #[test]
    fn failed_install_classifier_recovers_an_installed_held_source() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let source_path = directory.path().join("source.tmp");
        let destination_path = directory.path().join("destination.json");
        fs::write(&source_path, b"candidate").unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o600)).unwrap();
        let source_file = File::options()
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        let source_metadata = source_file.metadata().unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let source_name = CString::new("source.tmp").unwrap();
        let destination_name = CString::new("destination.json").unwrap();
        fs::rename(&source_path, &destination_path).unwrap();

        assert!(matches!(
            classify_failed_install(
                &parent,
                &source_name,
                &destination_name,
                &source_metadata,
                io::Error::other("synthetic post-install error"),
            ),
            BackendCreateOutcome::Installed
        ));
        assert_eq!(fs::read(destination_path).unwrap(), b"candidate");
    }

    #[test]
    fn failed_install_classifier_normalizes_a_proven_collision() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let source_path = directory.path().join("source.tmp");
        let destination_path = directory.path().join("destination.json");
        fs::write(&source_path, b"candidate").unwrap();
        fs::write(&destination_path, b"winner").unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&destination_path, fs::Permissions::from_mode(0o600)).unwrap();
        let source_file = File::options()
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        let source_metadata = source_file.metadata().unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let source_name = CString::new("source.tmp").unwrap();
        let destination_name = CString::new("destination.json").unwrap();

        assert!(matches!(
            classify_failed_install(
                &parent,
                &source_name,
                &destination_name,
                &source_metadata,
                io::Error::from_raw_os_error(libc::EEXIST),
            ),
            BackendCreateOutcome::AlreadyExists
        ));
        assert_eq!(fs::read(source_path).unwrap(), b"candidate");
        assert_eq!(fs::read(destination_path).unwrap(), b"winner");
    }

    #[test]
    fn failed_install_classifier_retains_unknown_for_lost_namespace_identity() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let source_path = directory.path().join("source.tmp");
        fs::write(&source_path, b"candidate").unwrap();
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o600)).unwrap();
        let source_file = File::options()
            .read(true)
            .write(true)
            .open(&source_path)
            .unwrap();
        let source_metadata = source_file.metadata().unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let source_name = CString::new("source.tmp").unwrap();
        let destination_name = CString::new("destination.json").unwrap();
        fs::remove_file(&source_path).unwrap();

        assert!(matches!(
            classify_failed_install(
                &parent,
                &source_name,
                &destination_name,
                &source_metadata,
                io::Error::other("synthetic ambiguous native error"),
            ),
            BackendCreateOutcome::Unknown(_)
        ));
    }

    #[cfg(test)]
    fn test_empty_acl() -> crate::sensitive_file::macos_acl::MacosAclSnapshot {
        crate::sensitive_file::macos_acl::MacosAclSnapshot::from_export_bytes(&[]).unwrap()
    }

    #[cfg(test)]
    fn test_namespace_drift() -> crate::sensitive_file::macos_acl::IdentityChangeFacts {
        crate::sensitive_file::macos_acl::IdentityChangeFacts::new(
            (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
            (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
        )
    }

    #[cfg(test)]
    fn test_stable_acl(
        identity: crate::sensitive_file::macos_acl::MetadataIdentity,
    ) -> crate::sensitive_file::macos_acl::AclQueryObservation {
        crate::sensitive_file::macos_acl::AclQueryObservation::Stable {
            snapshot: test_empty_acl(),
            before: identity,
            after: identity,
            acl_present: false,
        }
    }

    #[cfg(test)]
    fn test_expected_identity() -> crate::sensitive_file::macos_acl::ImmutableMetadataIdentity {
        (1, 2, 1000, 1000, 0o040700)
    }

    #[cfg(test)]
    #[test]
    fn directory_object_acl_retries_forward_drift_and_returns_only_a_stable_read() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after = (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31);
        let mut observations = vec![
            AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts: IdentityChangeFacts::new(before, after),
                before,
                after,
                acl_present: false,
            },
            test_stable_acl(after),
        ];
        let mut queries = 0;
        let bytes = stable_directory_acl(|| {
            queries += 1;
            Ok(observations.remove(0))
        })
        .unwrap();
        assert!(bytes.is_empty());
        assert_eq!(queries, 2);
    }

    #[cfg(test)]
    #[test]
    fn directory_object_acl_refuses_identity_change_and_persistent_drift() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        // A mode change inside one observation is refused at once.
        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let chmod = (1, 2, 1000, 1000, 0o040777, 2, 10, 21, 30);
        let error = stable_directory_acl(|| {
            Ok(AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts: IdentityChangeFacts::new(before, chmod),
                before,
                after: chmod,
                acl_present: false,
            })
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        // A replaced directory between observations is refused.
        let mut observations = vec![
            AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts: IdentityChangeFacts::new(
                    before,
                    (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
                ),
                before,
                after: (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
                acl_present: false,
            },
            test_stable_acl((1, 9, 1000, 1000, 0o040700, 3, 11, 20, 31)),
        ];
        let error = stable_directory_acl(|| Ok(observations.remove(0))).unwrap_err();
        assert!(error.to_string().contains("identity changed"), "{error}");

        // Drift that never settles is refused at the fixed bound.
        let after = (1, 2, 1000, 1000, 0o040700, 2, 10, 21, 30);
        let mut queries = 0;
        let error = stable_directory_acl(|| {
            queries += 1;
            Ok(AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts: IdentityChangeFacts::new(before, after),
                before,
                after,
                acl_present: false,
            })
        })
        .unwrap_err();
        assert_eq!(queries, MAX_ANCESTOR_ACL_ATTEMPTS);
        assert!(error.to_string().contains("remained unstable"), "{error}");
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_accepts_one_typed_namespace_drift_then_stable_acl() {
        use crate::sensitive_file::macos_acl::AclQueryObservation;

        let mut observations = vec![
            AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts: test_namespace_drift(),
                before: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                after: (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
                acl_present: false,
            },
            test_stable_acl((1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31)),
        ];
        let result = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || Ok(observations.remove(0)),
        )
        .unwrap();
        assert!(result.is_empty());
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_accepts_ctime_second_boundary_then_stable_acl() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 999_999_999);
        let after = (1, 2, 1000, 1000, 0o040700, 3, 11, 21, 0);
        let facts = IdentityChangeFacts::new(before, after);
        assert!(facts.is_confirmed_directory_namespace_drift());
        let mut observations = vec![
            AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts,
                before,
                after,
                acl_present: false,
            },
            test_stable_acl(after),
        ];

        let result = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || Ok(observations.remove(0)),
        )
        .unwrap();
        assert!(result.is_empty());
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_accepts_ctime_only_drift_only_after_a_stable_matching_acl() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after = (1, 2, 1000, 1000, 0o040700, 2, 10, 21, 31);
        let facts = IdentityChangeFacts::new(before, after);
        assert!(!facts.is_confirmed_directory_namespace_drift());
        assert!(facts.is_retryable_forward_directory_drift());
        let mut observations = vec![
            AclQueryObservation::MetadataChanged {
                snapshot: test_empty_acl(),
                facts,
                before,
                after,
                acl_present: false,
            },
            test_stable_acl(after),
        ];
        let result = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || Ok(observations.remove(0)),
        )
        .unwrap();
        assert!(result.is_empty());
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_denies_persistent_ctime_only_drift_after_fixed_bound() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after = (1, 2, 1000, 1000, 0o040700, 2, 10, 21, 31);
        let facts = IdentityChangeFacts::new(before, after);
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(AclQueryObservation::MetadataChanged {
                    snapshot: test_empty_acl(),
                    facts,
                    before,
                    after,
                    acl_present: false,
                })
            },
        )
        .unwrap_err();
        assert_eq!(attempts, MAX_ANCESTOR_ACL_ATTEMPTS);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("remained unstable"), "{error}");
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_denies_backward_ctime_immediately() {
        use crate::sensitive_file::macos_acl::{AclQueryObservation, IdentityChangeFacts};

        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 21, 30);
        let after = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let facts = IdentityChangeFacts::new(before, after);
        assert!(!facts.is_retryable_forward_directory_drift());
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(AclQueryObservation::MetadataChanged {
                    snapshot: test_empty_acl(),
                    facts,
                    before,
                    after,
                    acl_present: false,
                })
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error
                .to_string()
                .contains("outside retryable forward directory drift"),
            "{error}"
        );
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_exhaustion_is_denied_after_fixed_bound() {
        use crate::sensitive_file::macos_acl::AclQueryObservation;

        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(AclQueryObservation::MetadataChanged {
                    snapshot: test_empty_acl(),
                    facts: test_namespace_drift(),
                    before: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                    after: (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
                    acl_present: false,
                })
            },
        )
        .unwrap_err();
        assert_eq!(attempts, MAX_ANCESTOR_ACL_ATTEMPTS);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_rejects_hostile_identity_and_acl_changes_without_retry() {
        use crate::sensitive_file::macos_acl::{
            AclQueryObservation, IdentityChangeFacts, MacosAclSnapshot,
        };

        let hostile = IdentityChangeFacts::new(
            (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
            (1, 3, 1000, 1000, 0o040700, 3, 11, 20, 31),
        );
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(AclQueryObservation::MetadataChanged {
                    snapshot: test_empty_acl(),
                    facts: hostile,
                    before: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                    after: (1, 3, 1000, 1000, 0o040700, 3, 11, 20, 31),
                    acl_present: false,
                })
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

        let mut explicit_empty = vec![0u8; 44];
        explicit_empty[..4].copy_from_slice(&0x012c_c16du32.to_be_bytes());
        let changed_acl = MacosAclSnapshot::from_export_bytes(&explicit_empty).unwrap();
        let mut observations = vec![
            test_stable_acl((1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30)),
            AclQueryObservation::Stable {
                snapshot: changed_acl,
                before: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                after: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                acl_present: true,
            },
        ];
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || Ok(observations.remove(0)),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_rejects_inconsistent_typed_drift_facts() {
        let before = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after = (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31);
        let reported = crate::sensitive_file::macos_acl::IdentityChangeFacts::new(
            before,
            (1, 2, 1000, 1000, 0o040700, 4, 12, 20, 32),
        );
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(
                    crate::sensitive_file::macos_acl::AclQueryObservation::MetadataChanged {
                        snapshot: test_empty_acl(),
                        facts: reported,
                        before,
                        after,
                        acl_present: false,
                    },
                )
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_rejects_hostile_identity_between_stable_observations() {
        let mut observations = vec![
            test_stable_acl((1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30)),
            test_stable_acl((1, 2, 1001, 1000, 0o040700, 2, 10, 20, 30)),
        ];
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(observations.remove(0))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 2);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_rejects_identity_changed_before_first_observation() {
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(test_stable_acl((1, 2, 1001, 1000, 0o040700, 2, 10, 20, 30)))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ancestor_retry_revalidates_acl_role_on_typed_drift() {
        let mut foreign_export = vec![0u8; 44 + 24];
        foreign_export[..4].copy_from_slice(&0x012c_c16du32.to_be_bytes());
        foreign_export[36..40].copy_from_slice(&1u32.to_be_bytes());
        foreign_export[44..60].copy_from_slice(&[9u8; 16]);
        foreign_export[60..64].copy_from_slice(&1u32.to_be_bytes());
        foreign_export[64..68].copy_from_slice(&(1u32 << 2).to_be_bytes());
        let foreign =
            crate::sensitive_file::macos_acl::MacosAclSnapshot::from_export_bytes(&foreign_export)
                .unwrap();
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Ok(
                    crate::sensitive_file::macos_acl::AclQueryObservation::MetadataChanged {
                        snapshot: foreign.clone(),
                        facts: test_namespace_drift(),
                        before: (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30),
                        after: (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31),
                        acl_present: true,
                    },
                )
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(test)]
    #[test]
    fn ancestor_retry_preserves_acquisition_errors_without_retry() {
        let mut attempts = 0;
        let error = validate_ancestor_acl_observations(
            test_expected_identity(),
            crate::sensitive_file::macos_acl::MacosAclRole::CurrentUser,
            "test ancestor",
            || {
                attempts += 1;
                Err(io::Error::other("synthetic acquire/copy/release failure"))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.kind(), io::ErrorKind::Other);
    }

    #[cfg(target_os = "linux")]
    struct ForcedRenameErrnoGuard;

    #[cfg(target_os = "linux")]
    impl ForcedRenameErrnoGuard {
        fn set(errno: libc::c_int) -> Self {
            TEST_FORCE_RENAMEAT2_ERRNO.with(|slot| slot.set(Some(errno)));
            Self
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for ForcedRenameErrnoGuard {
        fn drop(&mut self) {
            TEST_FORCE_RENAMEAT2_ERRNO.with(|slot| slot.set(None));
            TEST_AFTER_LINK_BEFORE_DST_STAT_HOOK.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
            TEST_AFTER_LINK_HOOK.with(|slot| {
                let _ = slot.borrow_mut().take();
            });
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_no_replace_fuse_einval_fallback_moves_and_preserves_eexist() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let src_path = directory.path().join("src.dat");
        let dst_path = directory.path().join("dst.dat");
        let existing_path = directory.path().join("existing.dat");
        fs::write(&src_path, b"payload-v1").unwrap();
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&existing_path, b"keep-me").unwrap();
        fs::set_permissions(&existing_path, fs::Permissions::from_mode(0o600)).unwrap();

        let parent = open_directory(directory.path(), false).unwrap();
        let src = CString::new("src.dat").unwrap();
        let dst = CString::new("dst.dat").unwrap();
        let existing = CString::new("existing.dat").unwrap();

        let _guard = ForcedRenameErrnoGuard::set(libc::EINVAL);

        // Atomic EEXIST: never overwrite an existing destination on fallback.
        let collision = rename_no_replace(&parent, &src, &existing).unwrap_err();
        assert_eq!(collision.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing_path).unwrap(), b"keep-me");
        assert_eq!(fs::read(&src_path).unwrap(), b"payload-v1");

        // Move to fresh destination succeeds, leaves nlink == 1 and removes src.
        rename_no_replace(&parent, &src, &dst).unwrap();
        assert!(!src_path.exists());
        assert_eq!(fs::read(&dst_path).unwrap(), b"payload-v1");
        assert_eq!(fs::metadata(&dst_path).unwrap().nlink(), 1);

        // Full protected removal under simulated FUSE EINVAL succeeds cleanly via
        // option-4 atomic `renameat` quarantine with zero two-link window.
        let outcome = remove(&dst_path, None).unwrap();
        assert!(matches!(outcome, BackendRemoveOutcome::Removed));
        assert!(!dst_path.exists());

        // Quarantine clash check: if the random quarantine name already exists,
        // `rename_to_fresh_quarantine` refuses with AlreadyExists instead of overwriting.
        let src2 = directory.path().join("src2.dat");
        let existing_q = directory
            .path()
            .join(".modelwarden-delete-11111111111111111111111111111111");
        fs::write(&src2, b"src2").unwrap();
        fs::write(&existing_q, b"keep-q").unwrap();
        let q_clash = rename_to_fresh_quarantine(
            &parent,
            &CString::new("src2.dat").unwrap(),
            &CString::new(".modelwarden-delete-11111111111111111111111111111111").unwrap(),
        )
        .unwrap_err();
        assert_eq!(q_clash.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&existing_q).unwrap(), b"keep-q");
        assert_eq!(fs::read(&src2).unwrap(), b"src2");
    }

    #[cfg(target_os = "linux")]
    struct StaleDuplicateMinAgeGuard;

    #[cfg(target_os = "linux")]
    impl StaleDuplicateMinAgeGuard {
        fn set(min_age_secs: i64) -> Self {
            TEST_STALE_DUPLICATE_MIN_AGE_SECS.with(|slot| slot.set(Some(min_age_secs)));
            Self
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for StaleDuplicateMinAgeGuard {
        fn drop(&mut self) {
            TEST_STALE_DUPLICATE_MIN_AGE_SECS.with(|slot| slot.set(None));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_no_replace_fuse_fallback_succeeds_when_private_source_removed_after_link() {
        // review #25262 pin 1: if the private source is removed during the link
        // window (e.g. concurrent recovery), `dst` is the inode's sole link and
        // must NOT be rolled back; the move completes with `Ok(())` and `nlink == 1`.
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let private_name = ".modelwarden-delete-0123456789abcdef0123456789abcdef";
        let private_path = directory.path().join(private_name);
        let dst_path = directory.path().join("client.json");
        fs::write(&private_path, b"restored-payload").unwrap();
        fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600)).unwrap();

        let parent = open_directory(directory.path(), false).unwrap();
        let src = CString::new(private_name).unwrap();
        let dst = CString::new("client.json").unwrap();

        let _guard = ForcedRenameErrnoGuard::set(libc::EINVAL);
        let private_clone = private_path.clone();
        TEST_AFTER_LINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::remove_file(&private_clone).unwrap();
            }));
        });

        rename_no_replace(&parent, &src, &dst).unwrap();
        assert!(!private_path.exists());
        assert_eq!(
            fs::read(&dst_path).unwrap(),
            b"restored-payload",
            "destination must keep our restored file instead of rolling back to zero names"
        );
        assert_eq!(fs::metadata(&dst_path).unwrap().nlink(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_no_replace_fuse_fallback_preserves_replaced_private_source_and_dst() {
        // review #25262 pin 2 (re-pointed at private source): if another file
        // takes the private source name between `linkat` and `unlinkat`, `dst`
        // is our inode's sole link (`nlink == 1`) and the replacement at `source`
        // must survive untouched while `rename_no_replace` returns `Ok(())`.
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let private_name = ".target.json.0123456789abcdef0123456789abcdef.tmp";
        let private_path = directory.path().join(private_name);
        let swap_path = directory.path().join("replacement.tmp");
        let dst_path = directory.path().join("target.json");
        fs::write(&private_path, b"our-payload").unwrap();
        fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600)).unwrap();

        let parent = open_directory(directory.path(), false).unwrap();
        let src = CString::new(private_name).unwrap();
        let dst = CString::new("target.json").unwrap();

        let _guard = ForcedRenameErrnoGuard::set(libc::EINVAL);
        let private_clone = private_path.clone();
        let swap_clone = swap_path.clone();
        TEST_AFTER_LINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::write(&swap_clone, b"new-replacement").unwrap();
                fs::set_permissions(&swap_clone, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(&swap_clone, &private_clone).unwrap();
            }));
        });

        rename_no_replace(&parent, &src, &dst).unwrap();
        assert_eq!(
            fs::read(&dst_path).unwrap(),
            b"our-payload",
            "destination must keep our inode with nlink == 1"
        );
        assert_eq!(fs::metadata(&dst_path).unwrap().nlink(), 1);
        assert_eq!(
            fs::read(&private_path).unwrap(),
            b"new-replacement",
            "replacement swapped in at private source must survive untouched"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_no_replace_fuse_fallback_does_not_unlink_displaced_dst_on_identity_mismatch() {
        // review #25274 blocking 2: if another file displaces `dst` between
        // `linkat` and `fstatat(dst)`, fail closed without unlinking `dst` and
        // leave both the displaced replacement and `src` intact.
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let private_name = ".target.json.fedcba9876543210fedcba9876543210.tmp";
        let private_path = directory.path().join(private_name);
        let swap_path = directory.path().join("other-dst.tmp");
        let dst_path = directory.path().join("target.json");
        fs::write(&private_path, b"our-source").unwrap();
        fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600)).unwrap();

        let parent = open_directory(directory.path(), false).unwrap();
        let src = CString::new(private_name).unwrap();
        let dst = CString::new("target.json").unwrap();

        let _guard = ForcedRenameErrnoGuard::set(libc::EINVAL);
        let dst_clone = dst_path.clone();
        let swap_clone = swap_path.clone();
        TEST_AFTER_LINK_BEFORE_DST_STAT_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                fs::write(&swap_clone, b"unrelated-dst-file").unwrap();
                fs::set_permissions(&swap_clone, fs::Permissions::from_mode(0o600)).unwrap();
                fs::rename(&swap_clone, &dst_clone).unwrap();
            }));
        });

        let error = rename_no_replace(&parent, &src, &dst).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            fs::read(&dst_path).unwrap(),
            b"unrelated-dst-file",
            "displaced replacement at dst must NOT be unlinked"
        );
        assert_eq!(
            fs::read(&private_path).unwrap(),
            b"our-source",
            "source must remain intact with nlink == 1"
        );
        assert_eq!(fs::metadata(&private_path).unwrap().nlink(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_no_replace_does_not_fallback_on_non_unsupported_errno() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let src_path = directory.path().join("src.dat");
        let dst_path = directory.path().join("dst.dat");
        fs::write(&src_path, b"data").unwrap();
        let parent = open_directory(directory.path(), false).unwrap();
        let src = CString::new("src.dat").unwrap();
        let dst = CString::new("dst.dat").unwrap();

        let _guard = ForcedRenameErrnoGuard::set(libc::EPERM);
        let error = rename_no_replace(&parent, &src, &dst).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        assert!(src_path.exists());
        assert!(!dst_path.exists());

        // An EINVAL caused by invalid arguments (e.g., a directory source or
        // non-leaf name) must never enter the regular-file linkat fallback
        // (review #25229 condition 1).
        let dir_src = directory.path().join("subdir");
        fs::create_dir(&dir_src).unwrap();
        let _einval_guard = ForcedRenameErrnoGuard::set(libc::EINVAL);
        let dir_err = rename_no_replace(
            &parent,
            &CString::new("subdir").unwrap(),
            &CString::new("subdir-dst").unwrap(),
        )
        .unwrap_err();
        assert_eq!(dir_err.raw_os_error(), Some(libc::EINVAL));
        assert!(dir_src.exists());
        assert!(!directory.path().join("subdir-dst").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stale_duplicate_link_recovery_skips_fresh_inflight_pair() {
        // review #25262 recommended #1: default 60 s ctime guard must leave a
        // freshly created two-name pair untouched so in-flight windows are
        // never disturbed.
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let public_file = directory.path().join("fresh.key");
        fs::write(&public_file, b"in-flight").unwrap();
        fs::set_permissions(&public_file, fs::Permissions::from_mode(0o600)).unwrap();
        let fresh_scratch = directory
            .path()
            .join(".fresh.key.0123456789abcdef0123456789abcdef.tmp");
        fs::hard_link(&public_file, &fresh_scratch).unwrap();
        assert_eq!(fs::metadata(&public_file).unwrap().nlink(), 2);

        let handle = open_private_directory_handle(directory.path()).unwrap();
        let error =
            open_private_child_file(&handle, std::ffi::OsStr::new("fresh.key")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            fresh_scratch.exists(),
            "fresh (<60s ctime) scratch link must not be removed by recovery"
        );
        assert_eq!(fs::metadata(&public_file).unwrap().nlink(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn on_demand_open_recovers_aged_stale_duplicate_link_for_private_and_legacy_storage() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let public_a = directory.path().join("cred-a.key");
        let public_b = directory.path().join("cred-b.key");
        let legacy_file = directory.path().join("legacy-config.json");
        let legacy_child = directory.path().join("legacy-child.json");
        for (path, body) in [
            (&public_a, b"secret-a".as_slice()),
            (&public_b, b"secret-b".as_slice()),
            (&legacy_file, b"legacy-a".as_slice()),
            (&legacy_child, b"legacy-b".as_slice()),
        ] {
            fs::write(path, body).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Simulate crashes right between `linkat` and `unlinkat` for quarantine
        // and temp scratch names.
        let stale_quarantine = directory
            .path()
            .join(".modelwarden-delete-abcdef0123456789abcdef0123456789");
        let stale_temp = directory
            .path()
            .join(".cred-b.key.0123456789abcdef0123456789abcdef.tmp");
        let stale_legacy_a = directory
            .path()
            .join(".legacy-config.json.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp");
        let stale_legacy_b = directory
            .path()
            .join(".modelwarden-delete-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        fs::hard_link(&public_a, &stale_quarantine).unwrap();
        fs::hard_link(&public_b, &stale_temp).unwrap();
        fs::hard_link(&legacy_file, &stale_legacy_a).unwrap();
        fs::hard_link(&legacy_child, &stale_legacy_b).unwrap();

        let _age_guard = StaleDuplicateMinAgeGuard::set(0);

        // Opening the private directory itself does NOT scan or unlink anything
        // (recovery is strictly on demand on nlink > 1 child opens).
        let handle = open_private_directory_handle(directory.path()).unwrap();
        assert!(stale_quarantine.exists());
        assert!(stale_temp.exists());
        assert_eq!(fs::metadata(&public_a).unwrap().nlink(), 2);
        assert_eq!(fs::metadata(&public_b).unwrap().nlink(), 2);

        // Opening `cred-a.key` recovers ONLY `cred-a.key`'s stale scratch link.
        let file_a = open_private_child_file(&handle, std::ffi::OsStr::new("cred-a.key")).unwrap();
        assert!(!stale_quarantine.exists());
        assert!(stale_temp.exists());
        assert_eq!(file_a.metadata().unwrap().nlink(), 1);
        assert_eq!(fs::read(&public_a).unwrap(), b"secret-a");

        // Opening `cred-b.key` recovers `cred-b.key`'s stale temp link.
        let file_b = open_private_child_file(&handle, std::ffi::OsStr::new("cred-b.key")).unwrap();
        assert!(!stale_temp.exists());
        assert_eq!(file_b.metadata().unwrap().nlink(), 1);
        assert_eq!(fs::read(&public_b).unwrap(), b"secret-b");

        // Legacy storage opens (`open_legacy_storage_path` and
        // `open_legacy_storage_child`) also recover aged stale duplicate links
        // on demand and pass `validate_legacy_entry`'s `nlink == 1` check.
        let legacy_a_handle =
            open_legacy_storage_path(&legacy_file, LegacyStorageKind::RegularFile).unwrap();
        assert!(!stale_legacy_a.exists());
        assert_eq!(legacy_a_handle.file.metadata().unwrap().nlink(), 1);
        assert_eq!(fs::read(&legacy_file).unwrap(), b"legacy-a");

        let legacy_dir =
            open_legacy_storage_path(directory.path(), LegacyStorageKind::Directory).unwrap();
        let legacy_b_handle = open_legacy_storage_child(
            &legacy_dir,
            std::ffi::OsStr::new("legacy-child.json"),
            LegacyStorageKind::RegularFile,
        )
        .unwrap();
        assert!(!stale_legacy_b.exists());
        assert_eq!(legacy_b_handle.file.metadata().unwrap().nlink(), 1);
        assert_eq!(fs::read(&legacy_child).unwrap(), b"legacy-b");
    }
}
