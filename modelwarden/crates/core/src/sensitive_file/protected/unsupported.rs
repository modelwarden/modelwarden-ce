use super::{
    BackendCreateOutcome, BackendRemoveOutcome, LegacyStorageKind, LegacyStorageStatus,
    ProtectedFile, ProtectedFileAccess, ProtectedFileIdentity, SecurityMetadataFingerprint,
};
use std::fs::File;
use std::io;
use std::path::Path;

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

pub(super) fn prepare_quarantine(_: &Path) -> io::Result<(WriteContext, ProtectedFile)> {
    Err(unsupported())
}
pub(super) fn quarantine_parent(_: &WriteContext) -> io::Result<()> {
    Err(unsupported())
}
pub(super) fn quarantine_source_absent(_: &WriteContext, _: &Path) -> io::Result<bool> {
    Err(unsupported())
}
pub(super) fn quarantine_move(
    _: &WriteContext,
    _: &ProtectedFile,
    _: &Path,
    _: &Path,
) -> BackendCreateOutcome {
    BackendCreateOutcome::NotInstalled(unsupported())
}

#[cfg(test)]
mod f5_quarantine_unsupported_tests {
    use super::*;
    #[test]
    fn f5_quarantine_unsupported_cannot_confirm_parent_or_absence() {
        let context = WriteContext;
        assert_eq!(
            quarantine_parent(&context).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            quarantine_source_absent(&context, Path::new("state.json"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(prepare_quarantine(Path::new("state.json")).is_err());
    }
}

pub(super) fn install_if_absent_f5_strict(
    _: &WriteContext,
    _: &File,
    _: &Path,
    _: &Path,
) -> BackendCreateOutcome {
    BackendCreateOutcome::NotInstalled(unsupported())
}

#[cfg(test)]
mod f5_strict_create_unsupported_tests {
    use super::*;

    #[test]
    fn f5_strict_create_unsupported_never_confirms() {
        let error = crate::sensitive_file::create_sensitive_file_if_absent_sync(
            Path::new("state.json"),
            b"created",
        )
        .unwrap_err();
        assert_eq!(
            error.state(),
            super::super::ProtectedCreateState::NotCreated
        );
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(error.security_fingerprint(), None);
        let file = tempfile::tempfile().unwrap();
        match install_if_absent_f5_strict(
            &WriteContext,
            &file,
            Path::new("temporary"),
            Path::new("state.json"),
        ) {
            BackendCreateOutcome::NotInstalled(error) => {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            }
            _ => panic!("unsupported strict create must refuse before installation"),
        }
    }
}

pub(super) fn bind_f5_created_temp(_: &Path, _: File) -> io::Result<ProtectedFile> {
    Err(unsupported())
}

pub(super) fn create_temp_f5_strict(
    _: &WriteContext,
    _: &Path,
) -> Result<File, super::F5TempCreateError> {
    Err(super::F5TempCreateError::BeforeCreate(unsupported()))
}
