use super::{
    BackendCreateOutcome, BackendRemoveOutcome, LegacyStorageKind, LegacyStorageStatus,
    ProtectedFile, ProtectedFileAccess, ProtectedFileIdentity, SecurityMetadataFingerprint,
};
use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(unix)]
use super::SentinelEvaluation;

pub(super) struct WriteContext;

pub(super) struct LegacyStorageHandle;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "protected files are unsupported on this target",
    )
}

pub(super) fn open(_: &Path, _: ProtectedFileAccess) -> io::Result<ProtectedFile> {
    // Fail before constructing a ProtectedFile, so unsupported targets cannot
    // synthesize either the exact identity token or the access-policy digest.
    Err(unsupported())
}

pub(super) fn open_append(_: &Path, _: bool) -> io::Result<ProtectedFile> {
    Err(unsupported())
}

pub(super) fn prepare_write(_: &Path) -> io::Result<WriteContext> {
    Err(unsupported())
}

pub(super) fn remove(
    _: &Path,
    _: Option<&ProtectedFileIdentity>,
) -> io::Result<BackendRemoveOutcome> {
    Err(unsupported())
}

pub(super) fn open_legacy_storage_path(
    _: &Path,
    _: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    Err(unsupported())
}

pub(super) fn open_legacy_storage_child(
    _: &LegacyStorageHandle,
    _: &std::ffi::OsStr,
    _: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    Err(unsupported())
}

pub(super) fn legacy_storage_directory_entries(
    _: &LegacyStorageHandle,
    _: usize,
) -> io::Result<Vec<std::ffi::OsString>> {
    Err(unsupported())
}

pub(super) fn legacy_storage_status(_: &LegacyStorageHandle) -> io::Result<LegacyStorageStatus> {
    Err(unsupported())
}

pub(super) fn legacy_storage_path(_: &LegacyStorageHandle) -> &Path {
    Path::new("")
}

pub(super) fn legacy_storage_kind(_: &LegacyStorageHandle) -> LegacyStorageKind {
    LegacyStorageKind::Directory
}

pub(super) fn apply_legacy_storage_repair(
    _: &LegacyStorageHandle,
) -> io::Result<LegacyStorageStatus> {
    Err(unsupported())
}

pub(super) fn create_private_directory(_: &Path) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn create_temp(_: &WriteContext, _: &Path) -> io::Result<File> {
    Err(unsupported())
}

pub(super) fn finalize_temp(_: &File) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn fingerprint_open_file(_: &File) -> io::Result<SecurityMetadataFingerprint> {
    Err(unsupported())
}

pub(super) fn sync_parent(_: &Path) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn protect_library_created_file(_: &Path) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn sync_parent_context(_: &WriteContext) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn replace(_: &WriteContext, _: &File, _: &Path, _: &Path) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn install_if_absent(
    _: &WriteContext,
    _: &File,
    _: &Path,
    _: &Path,
) -> BackendCreateOutcome {
    BackendCreateOutcome::NotInstalled(unsupported())
}

pub(super) fn discard_temp(_: &WriteContext, _: &Path, _: &File) -> io::Result<()> {
    Err(unsupported())
}

pub(super) fn verify_sentinel_file(_: &Path) -> io::Result<bool> {
    Err(unsupported())
}

#[cfg(unix)]
pub(super) fn evaluate_sentinel_file(_: &Path) -> SentinelEvaluation {
    SentinelEvaluation::UnsupportedPlatform
}
