//! Native Windows protected-file backend.
//!
//! Every operation fails closed when owner, DACL, reparse, final-path, or
//! file-ID verification cannot be completed.

use super::{
    BackendCreateOutcome, BackendRemoveOutcome, LegacyStorageKind, LegacyStorageStatus,
    ProtectedFile, ProtectedFileAccess, ProtectedFileIdentity, SecurityMetadataFingerprint,
    SecurityPolicyFingerprint, is_recognized_legacy_storage_ancestor,
};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_NO_MORE_FILES, GENERIC_ALL,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileAttributeTagInfo,
    FileDispositionInfoEx, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, FileIdInfo,
    FileStandardInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, OPEN_EXISTING,
    READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS, WRITE_DAC,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const MAX_PATH_UNITS: usize = 32_768;
const PRIVATE_ACE_MASK: u32 = GENERIC_ALL;
/// FILE_ALL_ACCESS, the file object's generic mapping of GENERIC_ALL.
const PRIVATE_ACE_MAPPED_MASK: u32 = 0x001F_01FF;

/// True only for the two encodings of "full control and nothing else" that a
/// private ACE can carry. Windows applies the file generic mapping when it
/// stores an explicit ACE, so a descriptor created with GENERIC_ALL reads back
/// as FILE_ALL_ACCESS (native Windows 11 x64, W3 run w3-v4: icacls shows (F)
/// and the strict comparison refused every file this module had created). Any
/// other mask, including supersets such as ACCESS_SYSTEM_SECURITY or
/// MAXIMUM_ALLOWED, is still refused.
fn is_private_ace_mask(mask: u32) -> bool {
    mask == PRIVATE_ACE_MASK || mask == PRIVATE_ACE_MAPPED_MASK
}
const LEGACY_DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;
const MAX_LEGACY_SECURITY_DESCRIPTOR_BYTES: usize = 64 * 1024;
const MAX_LEGACY_SDDL_UNITS: usize = 16 * 1024;
const WINDOWS_ACL_DURABILITY_NOTE: &str = "Windows ACL metadata was revalidated through the pinned handle; no payload flush was requested, and Windows provides no general directory ACL fsync contract";
const NATIVE_FILE_OPEN: u32 = 1;
const NATIVE_FILE_DIRECTORY_FILE: u32 = 1;
const NATIVE_FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const NATIVE_FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const NATIVE_FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const NATIVE_OBJ_CASE_INSENSITIVE: u32 = 0x40;
/// FILE_INFORMATION_CLASS FileRenameInformationEx.
const NATIVE_FILE_RENAME_INFORMATION_EX: i32 = 65;
const NATIVE_FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
const NATIVE_FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;

// NtCreateFile is used only to open one name relative to a validated directory
// handle. Win32 CreateFileW accepts only a pathname, which would re-resolve the
// parent after inventory and break the pinned-directory guarantee.
#[repr(C)]
struct NativeUnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct NativeObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut NativeUnicodeString,
    attributes: u32,
    security_descriptor: *mut std::ffi::c_void,
    security_quality_of_service: *mut std::ffi::c_void,
}

#[repr(C)]
struct NativeIoStatusBlock {
    status: isize,
    information: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    #[link_name = "NtCreateFile"]
    fn nt_create_file(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *mut NativeObjectAttributes,
        io_status_block: *mut NativeIoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const std::ffi::c_void,
        ea_length: u32,
    ) -> i32;

    #[link_name = "NtSetInformationFile"]
    fn nt_set_information_file(
        file_handle: HANDLE,
        io_status_block: *mut NativeIoStatusBlock,
        file_information: *const std::ffi::c_void,
        length: u32,
        file_information_class: i32,
    ) -> i32;

    #[link_name = "RtlNtStatusToDosError"]
    fn rtl_nt_status_to_dos_error(status: i32) -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    #[link_name = "ConvertStringSidToSidW"]
    fn convert_string_sid_to_sid_w(
        string_sid: *const u16,
        sid: *mut windows_sys::Win32::Security::PSID,
    ) -> i32;
}

/// A validated parent handle retained across a protected write. Replacement
/// and create-if-absent both issue `NtSetInformationFile(FileRenameInformationEx)`
/// relative to this pinned parent handle and revalidate parent/handle identity
/// before and after the operation.
pub(super) struct WriteContext {
    parent: File,
    parent_path: PathBuf,
    parent_identity: FILE_ID_INFO,
}

pub(super) struct LegacyStorageHandle {
    file: Arc<File>,
    path: PathBuf,
    kind: LegacyStorageKind,
    identity: FILE_ID_INFO,
    ancestors: Arc<Vec<Arc<PinnedLegacyAncestor>>>,
}

struct PinnedLegacyAncestor {
    file: Arc<File>,
    path: PathBuf,
    identity: FILE_ID_INFO,
    repairable: bool,
}

fn parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn open(path: &Path, access: ProtectedFileAccess) -> io::Result<ProtectedFile> {
    let requested = match access {
        ProtectedFileAccess::ReadOnly => GENERIC_READ,
        ProtectedFileAccess::ReadWrite => GENERIC_READ | GENERIC_WRITE,
    };
    open_existing(path, requested)
}

pub(super) fn open_append(path: &Path, create_new: bool) -> io::Result<ProtectedFile> {
    if !create_new {
        return open_existing(path, GENERIC_READ | FILE_APPEND_DATA);
    }
    let context = prepare_write(path)?;
    reject_reparse_components(path, true)?;
    let wide = wide_path(path)?;
    let mut security = private_security_descriptor()?;
    let attributes = security.attributes();
    // SAFETY: `wide`, the descriptor and ACL storage remain live for the call.
    // CREATE_NEW cannot replace an existing name, and append-only access gives
    // every WriteFile call kernel-managed end-of-file positioning.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | FILE_APPEND_DATA | DELETE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    if let Err(error) =
        verify_write_parent(&context).and_then(|()| verify_file_parent(&context, &file))
    {
        let _ = mark_handle_deleted(&file);
        return Err(error);
    }
    let canonical = std::fs::canonicalize(path)?;
    validate_opened_file(path, &canonical, file)
}

pub(super) fn prepare_write(destination: &Path) -> io::Result<WriteContext> {
    let parent = parent_path(destination);
    reject_reparse_components(parent, false)?;
    let handle = open_directory_handle(parent)?;
    let result: io::Result<(FILE_ID_INFO, PathBuf)> = (|| {
        let (identity, _) = handle_id_and_tag(handle)?;
        let parent_path = final_handle_path(handle)?;
        validate_security(handle)?;
        Ok((identity, parent_path))
    })();
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let (parent_identity, parent_path) = result?;
    Ok(WriteContext {
        parent: file,
        parent_path,
        parent_identity,
    })
}

pub(super) fn remove(
    path: &Path,
    expected: Option<&ProtectedFileIdentity>,
) -> io::Result<BackendRemoveOutcome> {
    // FILE_FLAG_WRITE_THROUGH asks the filesystem to make metadata changes
    // issued through this handle durable before acknowledging them. Native
    // crash/restart acceptance still verifies the filesystem-specific delete
    // behavior on every qualified Windows architecture.
    let protected =
        match open_existing_with_flags(path, GENERIC_READ | DELETE, FILE_FLAG_WRITE_THROUGH) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(BackendRemoveOutcome::Absent);
            }
            Err(error) => return Err(error),
        };
    let context = prepare_write(path)?;
    verify_write_parent(&context)?;
    verify_file_parent(&context, protected.file())?;
    if let Some(expected) = expected
        && protected.identity() != expected
    {
        return Err(permission_error(
            "protected file identity changed before deletion",
        ));
    }
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: the handle is owned by `protected`, and `disposition` is the
    // documented ABI layout for FileDispositionInfoEx.
    let removed = unsafe {
        SetFileInformationByHandle(
            protected.file().as_raw_handle().cast(),
            FileDispositionInfoEx,
            (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if removed == 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(BackendRemoveOutcome::Absent);
        }
        return Err(error);
    }
    drop(protected);
    Ok(BackendRemoveOutcome::Removed)
}

fn open_existing(path: &Path, requested: u32) -> io::Result<ProtectedFile> {
    open_existing_with_flags(path, requested, 0)
}

fn open_existing_with_flags(
    path: &Path,
    requested: u32,
    additional_flags: u32,
) -> io::Result<ProtectedFile> {
    reject_reparse_components(path, false)?;
    let canonical = std::fs::canonicalize(path)?;
    let wide = wide_path(&canonical)?;
    // SAFETY: `wide` is NUL-terminated and lives through the call. The open
    // requests the final reparse point itself so it can be rejected below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            requested | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | additional_flags,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    validate_opened_file(path, &canonical, file)
}

fn validate_opened_file(path: &Path, canonical: &Path, file: File) -> io::Result<ProtectedFile> {
    let (id, tag) = handle_id_and_tag(file.as_raw_handle().cast())?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error(
            "protected path is a reparse point or directory",
        ));
    }
    verify_handle_path(file.as_raw_handle().cast(), canonical)?;
    reject_reparse_components(path, false)?;
    let security = validate_security(file.as_raw_handle().cast())?;
    let fingerprint = fingerprint(&id, &security);
    let policy_fingerprint = access_policy_fingerprint(&security);
    let final_path = final_handle_path(file.as_raw_handle().cast())?;
    let mut object = [0u8; 16];
    object.copy_from_slice(&id.FileId.Identifier);
    Ok(ProtectedFile {
        file,
        identity: ProtectedFileIdentity {
            volume: id.VolumeSerialNumber,
            object,
            final_path,
        },
        fingerprint,
        policy_fingerprint,
    })
}

pub(super) fn fingerprint_open_file(file: &File) -> io::Result<SecurityMetadataFingerprint> {
    let handle = file.as_raw_handle().cast();
    let (id, tag) = handle_id_and_tag(handle)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error(
            "protected replacement handle is a reparse point or directory",
        ));
    }
    let security = validate_security(handle)?;
    Ok(fingerprint(&id, &security))
}

pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
    reject_reparse_components(path, true)?;
    let wide = wide_path(path)?;
    let mut security = private_security_descriptor()?;
    let attributes = security.attributes();
    // SAFETY: the descriptor and ACL storage remain live for the call.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    if created == 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    reject_reparse_components(path, false)?;
    let handle = open_directory_handle(path)?;
    let result = validate_security(handle).map(|_| ());
    // SAFETY: this directory handle was opened by open_directory_handle.
    unsafe { CloseHandle(handle) };
    result?;
    Ok(())
}

pub(super) fn create_temp(context: &WriteContext, path: &Path) -> io::Result<File> {
    verify_write_parent(context)?;
    reject_reparse_components(path, true)?;
    let wide = wide_path(path)?;
    let mut security = private_security_descriptor()?;
    let attributes = security.attributes();
    // SAFETY: the descriptor and ACL storage remain live for the call. CREATE_NEW
    // rejects a colliding name; OPEN_REPARSE_POINT prevents final-link traversal.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | DELETE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    if let Err(error) =
        verify_write_parent(context).and_then(|()| verify_file_parent(context, &file))
    {
        let _ = mark_handle_deleted(&file);
        return Err(error);
    }
    Ok(file)
}

pub(super) fn finalize_temp(file: &File) -> io::Result<()> {
    let handle = file.as_raw_handle().cast();
    let (_, tag) = handle_id_and_tag(handle)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error("protected temporary changed file type"));
    }
    validate_security(handle)?;
    // The shared writer calls File::sync_all immediately after this security
    // check, before the namespace replacement.
    Ok(())
}

pub(super) fn sync_parent(path: &Path) -> io::Result<()> {
    let context = prepare_write(path)?;
    sync_parent_context(&context)
}

pub(super) fn sync_parent_context(context: &WriteContext) -> io::Result<()> {
    verify_write_parent(context)?;
    // Win32 has no generally available unprivileged directory-fsync contract.
    // Both replacement and no-replace create rename the held temporary opened
    // with FILE_FLAG_WRITE_THROUGH via handle-relative NtSetInformationFile.
    // This context check verifies the parent around those operations. Native
    // filesystem crash/restart evidence is still required for Windows.
    Ok(())
}

pub(super) fn replace(
    context: &WriteContext,
    source_file: &File,
    source: &Path,
    destination: &Path,
) -> io::Result<()> {
    verify_write_parent(context)?;
    if parent_path(source) != parent_path(destination) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected replacement must stay in one directory",
        ));
    }
    reject_reparse_components(source, false)?;
    reject_reparse_components(destination, true)?;
    let canonical_source = std::fs::canonicalize(source)?;
    if final_handle_path(source_file.as_raw_handle().cast())? != canonical_source {
        return Err(permission_error(
            "protected temporary handle path changed before replacement",
        ));
    }
    verify_file_parent(context, source_file)?;
    let (_, source_tag) = handle_id_and_tag(source_file.as_raw_handle().cast())?;
    if source_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || source_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error(
            "protected temporary is a reparse point or directory",
        ));
    }
    let destination_name = match destination.file_name() {
        Some(name) if !name.is_empty() => name,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected replacement destination has no file component",
            ));
        }
    };
    if relative_entry_exists(context, destination_name)? {
        // Validate the existing object under the pinned parent before
        // handle-relative replacement supersedes it.
        let _destination = open(destination, ProtectedFileAccess::ReadOnly)?;
    }
    rename_held_file_replace(context, source_file, destination_name)
}

pub(super) fn install_if_absent(
    context: &WriteContext,
    source_file: &File,
    source: &Path,
    destination: &Path,
) -> BackendCreateOutcome {
    if let Err(error) = verify_write_parent(context) {
        return BackendCreateOutcome::NotInstalled(error);
    }
    if parent_path(source) != parent_path(destination) {
        return BackendCreateOutcome::NotInstalled(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected create must stay in one directory",
        ));
    }
    if let Err(error) = reject_reparse_components(source, false) {
        return BackendCreateOutcome::NotInstalled(error);
    }
    let canonical_source = match std::fs::canonicalize(source) {
        Ok(path) => path,
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    };
    match final_handle_path(source_file.as_raw_handle().cast()) {
        Ok(path) if path == canonical_source => {}
        Ok(_) => {
            return BackendCreateOutcome::NotInstalled(permission_error(
                "protected temporary handle path changed before create",
            ));
        }
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    }
    if let Err(error) = verify_file_parent(context, source_file) {
        return BackendCreateOutcome::NotInstalled(error);
    }
    let (_, source_tag) = match handle_id_and_tag(source_file.as_raw_handle().cast()) {
        Ok(value) => value,
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    };
    if source_tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || source_tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return BackendCreateOutcome::NotInstalled(permission_error(
            "protected temporary is a reparse point or directory",
        ));
    }
    let destination_name = match destination.file_name() {
        Some(name) if !name.is_empty() => name,
        _ => {
            return BackendCreateOutcome::NotInstalled(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected create destination has no file component",
            ));
        }
    };
    match relative_entry_exists(context, destination_name) {
        Ok(true) => return BackendCreateOutcome::AlreadyExists,
        Ok(false) => {}
        Err(error) => return BackendCreateOutcome::NotInstalled(error),
    }

    let expected_destination = context.parent_path.join(destination_name);
    let rename_result = rename_held_file_no_replace(context, source_file, destination_name);
    match final_handle_path(source_file.as_raw_handle().cast()) {
        Ok(path) if path == expected_destination => BackendCreateOutcome::Installed,
        Ok(path) if path == canonical_source => match rename_result {
            Ok(()) => BackendCreateOutcome::Unknown(io::Error::other(
                "Windows reported a successful protected create, but the held source remained at its temporary path",
            )),
            Err(error) if is_windows_create_collision(&error) => {
                BackendCreateOutcome::AlreadyExists
            }
            Err(error) => match relative_entry_exists(context, destination_name) {
                Ok(true) => BackendCreateOutcome::AlreadyExists,
                Ok(false) => BackendCreateOutcome::NotInstalled(error),
                Err(probe_error) => BackendCreateOutcome::Unknown(io::Error::other(format!(
                    "Windows protected create failed ({error}) and destination collision state could not be verified: {probe_error}"
                ))),
            },
        },
        Ok(path) => BackendCreateOutcome::Unknown(io::Error::other(format!(
            "Windows protected create left the held source at an unexpected path: {}",
            path.display()
        ))),
        Err(path_error) => match rename_result {
            Ok(()) => BackendCreateOutcome::Unknown(io::Error::other(format!(
                "Windows protected create succeeded, but the held destination path could not be verified: {path_error}"
            ))),
            Err(error) => BackendCreateOutcome::Unknown(io::Error::other(format!(
                "Windows protected create failed ({error}) and the held source path could not be verified: {path_error}"
            ))),
        },
    }
}

fn rename_held_file_no_replace(
    context: &WriteContext,
    source_file: &File,
    destination_name: &std::ffi::OsStr,
) -> io::Result<()> {
    rename_held_file_with_flags(context, source_file, destination_name, 0)
}

fn rename_held_file_replace(
    context: &WriteContext,
    source_file: &File,
    destination_name: &std::ffi::OsStr,
) -> io::Result<()> {
    let flags = NATIVE_FILE_RENAME_FLAG_REPLACE_IF_EXISTS | NATIVE_FILE_RENAME_FLAG_POSIX_SEMANTICS;
    match rename_held_file_with_flags(context, source_file, destination_name, flags) {
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(c)
                    if c == windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER as i32
                        || c == windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED as i32
            ) =>
        {
            rename_held_file_with_flags(
                context,
                source_file,
                destination_name,
                NATIVE_FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
            )
        }
        other => other,
    }
}

fn rename_held_file_with_flags(
    context: &WriteContext,
    source_file: &File,
    destination_name: &std::ffi::OsStr,
    flags: u32,
) -> io::Result<()> {
    let destination_wide = destination_name.encode_wide().collect::<Vec<_>>();
    if destination_wide.is_empty() || destination_wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected create destination name is empty or contains NUL",
        ));
    }
    let name_bytes = destination_wide
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected create destination name is too long",
            )
        })?;
    let header_bytes = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let total_bytes = header_bytes
        .checked_add(name_bytes as usize)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected create rename information is too large",
            )
        })?;
    let words = (total_bytes as usize).div_ceil(size_of::<usize>());
    let mut storage = vec![0usize; words];
    let information = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        // FileRenameInfoEx interprets this union member as flags.
        (*information).Anonymous.Flags = flags;
        (*information).RootDirectory = context.parent.as_raw_handle().cast();
        (*information).FileNameLength = name_bytes;
        std::ptr::copy_nonoverlapping(
            destination_wide.as_ptr(),
            (*information).FileName.as_mut_ptr(),
            destination_wide.len(),
        );
    }
    // Win32 SetFileInformationByHandle refuses a non-null RootDirectory for
    // FileRenameInfo(Ex) with ERROR_INVALID_PARAMETER (native Windows 11
    // probe, W3 rename-probe v2), so the relative rename goes through
    // NtSetInformationFile, which resolves the name below the held parent
    // handle. FILE_RENAME_INFO has the FILE_RENAME_INFORMATION_EX layout.
    let mut io_status = NativeIoStatusBlock {
        status: 0,
        information: 0,
    };
    let status = unsafe {
        nt_set_information_file(
            source_file.as_raw_handle().cast(),
            &mut io_status,
            information.cast(),
            total_bytes,
            NATIVE_FILE_RENAME_INFORMATION_EX,
        )
    };
    if status < 0 {
        // NTSTATUS values are converted before becoming raw OS errors, so an
        // occupied destination without replace surfaces as ERROR_ALREADY_EXISTS.
        let error = unsafe { rtl_nt_status_to_dos_error(status) };
        Err(io::Error::from_raw_os_error(error as i32))
    } else {
        verify_write_parent(context)
    }
}

fn relative_entry_exists(context: &WriteContext, name: &std::ffi::OsStr) -> io::Result<bool> {
    let mut wide = name.encode_wide().collect::<Vec<_>>();
    if wide.is_empty() || wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected create destination name is empty or contains NUL",
        ));
    }
    let name_bytes = wide
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "protected create destination name is too long",
            )
        })?;
    let mut unicode = NativeUnicodeString {
        length: name_bytes,
        maximum_length: name_bytes,
        buffer: wide.as_mut_ptr(),
    };
    let mut attributes = NativeObjectAttributes {
        length: size_of::<NativeObjectAttributes>() as u32,
        root_directory: context.parent.as_raw_handle().cast(),
        object_name: &mut unicode,
        attributes: NATIVE_OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut status_block = NativeIoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let status = unsafe {
        nt_create_file(
            &mut handle,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &mut attributes,
            &mut status_block,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NATIVE_FILE_OPEN,
            NATIVE_FILE_SYNCHRONOUS_IO_NONALERT | NATIVE_FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        let code = unsafe { rtl_nt_status_to_dos_error(status) };
        let error = io::Error::from_raw_os_error(code as i32);
        return if error.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(error)
        };
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an invalid handle for a protected create collision probe",
        ));
    }
    unsafe { CloseHandle(handle) };
    Ok(true)
}

fn is_windows_create_collision(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == ERROR_ALREADY_EXISTS as i32 || code == ERROR_FILE_EXISTS as i32
    )
}

pub(super) fn discard_temp(_context: &WriteContext, _path: &Path, file: &File) -> io::Result<()> {
    mark_handle_deleted(file)
}

fn mark_handle_deleted(file: &File) -> io::Result<()> {
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let deleted = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            FileDispositionInfoEx,
            (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if deleted == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn verify_write_parent(context: &WriteContext) -> io::Result<()> {
    let (held_identity, tag) = handle_id_and_tag(context.parent.as_raw_handle().cast())?;
    if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !same_file_id(&held_identity, &context.parent_identity)
    {
        return Err(permission_error(
            "protected write parent handle changed or is unsafe",
        ));
    }
    if final_handle_path(context.parent.as_raw_handle().cast())? != context.parent_path {
        return Err(permission_error(
            "protected write parent handle has an unstable path",
        ));
    }
    // Reopen the canonical parent and compare its ID. This catches any
    // persistent ancestor replacement before/after the handle-relative rename;
    // the rename itself stays relative to the held `context.parent` handle.
    let current = open_directory_handle(&context.parent_path)?;
    let result = (|| {
        let (current_identity, _) = handle_id_and_tag(current)?;
        if !same_file_id(&current_identity, &context.parent_identity) {
            return Err(permission_error(
                "protected write parent path resolves to another directory",
            ));
        }
        validate_security(current).map(|_| ())
    })();
    unsafe { CloseHandle(current) };
    result
}

fn verify_file_parent(context: &WriteContext, file: &File) -> io::Result<()> {
    let final_path = final_handle_path(file.as_raw_handle().cast())?;
    if final_path.parent() != Some(context.parent_path.as_path()) {
        return Err(permission_error(
            "protected temporary handle is outside the pinned parent",
        ));
    }
    Ok(())
}

fn same_file_id(left: &FILE_ID_INFO, right: &FILE_ID_INFO) -> bool {
    left.VolumeSerialNumber == right.VolumeSerialNumber
        && left.FileId.Identifier == right.FileId.Identifier
}

pub(super) fn open_legacy_storage_path(
    path: &Path,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    let result = (|| {
        let (file, ancestors) = open_legacy_handle(path, kind)?;
        let entry = legacy_storage_handle(file, path.to_path_buf(), kind, ancestors)?;
        validate_legacy_handle(&entry)?;
        Ok(entry)
    })();
    result.map_err(windows_legacy_repair_error)
}

pub(super) fn open_legacy_storage_child(
    parent: &LegacyStorageHandle,
    name: &std::ffi::OsStr,
    kind: LegacyStorageKind,
) -> io::Result<LegacyStorageHandle> {
    if parent.kind != LegacyStorageKind::Directory
        || name.is_empty()
        || name == "."
        || name == ".."
        || Path::new(name).components().count() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage child is not a single component of a directory",
        ));
    }
    let result = (|| {
        validate_legacy_handle(parent)?;
        let file =
            open_legacy_child_relative(parent.file.as_raw_handle().cast(), name, kind, true)?;
        let path = parent.path.join(name);
        let mut ancestors = parent.ancestors.as_ref().clone();
        ancestors.push(Arc::new(PinnedLegacyAncestor {
            file: Arc::clone(&parent.file),
            path: final_handle_path(parent.file.as_raw_handle().cast())?,
            identity: parent.identity,
            repairable: is_recognized_legacy_storage_ancestor(&parent.path),
        }));
        let child = legacy_storage_handle(file, path, kind, Arc::new(ancestors))?;
        validate_legacy_handle(parent)?;
        validate_legacy_handle(&child)?;
        if child.identity.VolumeSerialNumber != parent.identity.VolumeSerialNumber
            || final_handle_path(child.file.as_raw_handle().cast())?.parent()
                != Some(final_handle_path(parent.file.as_raw_handle().cast())?.as_path())
        {
            return Err(permission_error(
                "legacy storage child is not bound to its pinned parent directory",
            ));
        }
        Ok(child)
    })();
    result.map_err(windows_legacy_repair_error)
}

fn open_legacy_child_relative(
    parent: HANDLE,
    name: &std::ffi::OsStr,
    kind: LegacyStorageKind,
    repair_target: bool,
) -> io::Result<File> {
    let mut wide = name.encode_wide().collect::<Vec<_>>();
    if wide.is_empty()
        || wide
            .iter()
            .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage child name is not a plain Windows path component",
        ));
    }
    let length = wide
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy storage child name is too long",
            )
        })?;
    let maximum_length = length.checked_add(size_of::<u16>() as u16).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy storage child name is too long",
        )
    })?;
    wide.push(0);
    let mut object_name = NativeUnicodeString {
        length,
        maximum_length,
        buffer: wide.as_mut_ptr(),
    };
    let mut attributes = NativeObjectAttributes {
        length: size_of::<NativeObjectAttributes>() as u32,
        root_directory: parent,
        object_name: &mut object_name,
        attributes: NATIVE_OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut io_status = NativeIoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut handle = std::ptr::null_mut();
    let create_type = match kind {
        LegacyStorageKind::Directory => NATIVE_FILE_DIRECTORY_FILE,
        LegacyStorageKind::RegularFile => NATIVE_FILE_NON_DIRECTORY_FILE,
    };
    // NtCreateFile with RootDirectory opens this single component in the
    // object represented by `parent`; OPEN_REPARSE_POINT returns a reparse
    // point itself so the normal handle validation can refuse it without
    // following the target.
    let desired_access = READ_CONTROL
        | FILE_READ_ATTRIBUTES
        | SYNCHRONIZE
        | if repair_target { WRITE_DAC } else { 0 }
        | if kind == LegacyStorageKind::Directory {
            FILE_LIST_DIRECTORY
        } else {
            0
        };
    let status = unsafe {
        nt_create_file(
            &mut handle,
            desired_access,
            &mut attributes,
            &mut io_status,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NATIVE_FILE_OPEN,
            create_type | NATIVE_FILE_SYNCHRONOUS_IO_NONALERT | NATIVE_FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        // Convert the native status before constructing an `io::Error`;
        // NTSTATUS values are not Win32 error codes and must not be exposed as
        // raw_os_error values.
        let error = unsafe { rtl_nt_status_to_dos_error(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an invalid handle for a legacy storage child",
        ));
    }
    // SAFETY: NtCreateFile returned an owned handle.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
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
    let result = (|| {
        let mut names = Vec::new();
        // u64 storage keeps the native buffer aligned for its 8-byte records
        // and their UTF-16 file names.
        let mut buffer = vec![0u64; LEGACY_DIRECTORY_BUFFER_BYTES / size_of::<u64>()];
        let mut first = true;
        loop {
            buffer.fill(0);
            // SAFETY: The directory handle is a validated open handle. The
            // output buffer is writable and large enough for many entries.
            let status = unsafe {
                GetFileInformationByHandleEx(
                    directory.file.as_raw_handle().cast(),
                    if first {
                        FileIdExtdDirectoryRestartInfo
                    } else {
                        FileIdExtdDirectoryInfo
                    },
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * size_of::<u64>()) as u32,
                )
            };
            first = false;
            if status == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                    break;
                }
                return Err(error);
            }

            let buffer_bytes = unsafe {
                std::slice::from_raw_parts(
                    buffer.as_ptr().cast::<u8>(),
                    buffer.len() * size_of::<u64>(),
                )
            };
            let mut offset = 0usize;
            loop {
                let name_offset = std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
                if offset
                    .checked_add(size_of::<FILE_ID_EXTD_DIR_INFO>())
                    .is_none_or(|end| end > buffer_bytes.len())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows returned a truncated legacy directory record",
                    ));
                }
                // SAFETY: `offset` is in bounds and read_unaligned handles the
                // byte buffer's alignment. The record has no owning fields.
                let record = unsafe {
                    std::ptr::read_unaligned(
                        buffer_bytes
                            .as_ptr()
                            .add(offset)
                            .cast::<FILE_ID_EXTD_DIR_INFO>(),
                    )
                };
                let name_bytes = usize::try_from(record.FileNameLength).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows returned an invalid legacy filename length",
                    )
                })?;
                let name_end = offset
                    .checked_add(name_offset)
                    .and_then(|start| start.checked_add(name_bytes))
                    .filter(|end| *end <= buffer_bytes.len());
                let Some(name_end) = name_end else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows returned a legacy filename outside its directory buffer",
                    ));
                };
                if name_bytes == 0 || name_bytes % size_of::<u16>() != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows returned an invalid legacy filename",
                    ));
                }
                let wide_name = unsafe {
                    std::slice::from_raw_parts(
                        buffer_bytes
                            .as_ptr()
                            .add(offset + name_offset)
                            .cast::<u16>(),
                        name_bytes / size_of::<u16>(),
                    )
                };
                let name = std::ffi::OsString::from_wide(wide_name);
                if name != "." && name != ".." {
                    if names.len() == max_entries {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "legacy storage directory exceeds the bounded inventory limit",
                        ));
                    }
                    names.push(name);
                }

                let next = record.NextEntryOffset as usize;
                if next == 0 {
                    break;
                }
                if next < name_end - offset || !next.is_multiple_of(8) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows returned an invalid legacy directory entry offset",
                    ));
                }
                offset = offset
                    .checked_add(next)
                    .filter(|end| *end < buffer_bytes.len())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Windows returned a legacy directory entry outside its buffer",
                        )
                    })?;
            }
        }
        validate_legacy_handle(directory)?;
        names.sort_by(|left, right| left.encode_wide().cmp(right.encode_wide()));
        Ok(names)
    })();
    result.map_err(windows_legacy_repair_error)
}

struct LegacySecuritySnapshot {
    sddl: String,
    is_protected: bool,
}

fn validate_security_descriptor_shape(
    descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
) -> io::Result<usize> {
    use windows_sys::Win32::Security::{GetSecurityDescriptorLength, IsValidSecurityDescriptor};
    let length =
        usize::try_from(unsafe { GetSecurityDescriptorLength(descriptor) }).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "security descriptor length is invalid",
            )
        })?;
    if length == 0 || length > MAX_LEGACY_SECURITY_DESCRIPTOR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "security descriptor exceeds the bounded allocation limit",
        ));
    }
    if unsafe { IsValidSecurityDescriptor(descriptor) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an invalid security descriptor",
        ));
    }
    Ok(length)
}

/// Validate the native ACL allocation and every ACE record before callers
/// inspect a header, mask, or SID. GetAce pointers must follow the exact
/// packed sequence reported by the native ACL APIs; this prevents malformed
/// lengths from turning a later cast into an out-of-allocation read.
fn validate_acl_structure(dacl: *mut ACL) -> io::Result<(usize, u32)> {
    use windows_sys::Win32::Security::{
        ACL_REVISION_INFORMATION, ACL_SIZE_INFORMATION, AclRevisionInformation, GetAce,
        GetAclInformation, IsValidAcl,
    };
    if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an invalid ACL",
        ));
    }
    let mut revision = ACL_REVISION_INFORMATION { AclRevision: 0 };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut revision as *mut ACL_REVISION_INFORMATION).cast(),
            size_of::<ACL_REVISION_INFORMATION>() as u32,
            AclRevisionInformation,
        )
    } == 0
        || !matches!(revision.AclRevision, 2 | 4)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an unsupported ACL revision",
        ));
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            windows_sys::Win32::Security::AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let acl_bytes = usize::try_from(info.AclBytesInUse)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL size is invalid"))?;
    let acl_size = usize::from(unsafe { (*dacl).AclSize });
    let ace_count = info.AceCount;
    if acl_bytes < size_of::<ACL>()
        || acl_bytes > MAX_LEGACY_SECURITY_DESCRIPTOR_BYTES
        || acl_size < acl_bytes
        || acl_size > MAX_LEGACY_SECURITY_DESCRIPTOR_BYTES
        || ace_count > u16::MAX as u32
        || u32::from(unsafe { (*dacl).AceCount }) != ace_count
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an out-of-bounds ACL allocation",
        ));
    }
    let mut cursor = size_of::<ACL>();
    for index in 0..ace_count {
        let mut ace = std::ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(io::Error::last_os_error());
        }
        let header_size = size_of::<windows_sys::Win32::Security::ACE_HEADER>();
        if cursor
            .checked_add(header_size)
            .is_none_or(|end| end > acl_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ACL ACE header exceeds its allocation",
            ));
        }
        let expected = (dacl as usize).checked_add(cursor).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "ACL ACE address overflow")
        })?;
        if ace as usize != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ACL ACE sequence is not contiguous",
            ));
        }
        // SAFETY: native ACL validation succeeded and the sequence check above
        // bounds this header within AclBytesInUse.
        let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        let ace_size = usize::from(header.AceSize);
        if ace_size < header_size
            || ace_size % 4 != 0
            || cursor
                .checked_add(ace_size)
                .is_none_or(|end| end > acl_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ACL ACE length exceeds its allocation",
            ));
        }
        validate_ace_sid(ace, header.AceType, ace_size)?;
        cursor += ace_size;
    }
    if cursor != acl_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACL ACE sequence does not consume its reported allocation",
        ));
    }
    Ok((acl_bytes, ace_count))
}

fn validate_ace_sid(ace: *mut std::ffi::c_void, ace_type: u8, ace_size: usize) -> io::Result<()> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_OBJECT_ACE, GetLengthSid, IsValidSid,
    };
    let sid_offset = match u32::from(ace_type) {
        0..=3 | 9..=11 | 17..=21 => std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart),
        5..=8 | 12..=15 => std::mem::offset_of!(ACCESS_ALLOWED_OBJECT_ACE, SidStart),
        // Reserved/extended ACE types are still covered by IsValidAcl; they
        // do not have a stable SID field that this API can safely interpret.
        _ => return Ok(()),
    };
    if sid_offset.checked_add(8).is_none_or(|end| end > ace_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACL SID header exceeds its ACE",
        ));
    }
    // SAFETY: the ACE sequence and `sid_offset` are bounded above; native ACL
    // validation guarantees the ACE belongs to the returned allocation.
    let sid = unsafe { (ace.cast::<u8>()).add(sid_offset).cast() };
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACL contains an invalid SID",
        ));
    }
    let sid_length = usize::try_from(unsafe { GetLengthSid(sid) })
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ACL SID length is invalid"))?;
    if sid_length < 8
        || sid_offset
            .checked_add(sid_length)
            .is_none_or(|end| end > ace_size)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACL SID exceeds its ACE",
        ));
    }
    Ok(())
}

/// Inspect a legacy object's security metadata without applying the strict
/// ordinary protected-file policy. Historical log trees may have inherited or
/// broad DACLs, which are repair candidates, but the owner, descriptor shape,
/// and evidence conversion remain fail-closed and bounded.
fn legacy_security_snapshot(handle: HANDLE) -> io::Result<LegacySecuritySnapshot> {
    use windows_sys::Win32::Security::{
        ACL_SIZE_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, IsValidSid, OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    };

    let user_sid = current_user_sid()?;
    let system_sid = local_system_sid()?;
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor.cast()) };
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned no legacy security descriptor",
        ));
    }
    let result = (|| {
        validate_security_descriptor_shape(descriptor)?;
        if owner.is_null() || unsafe { IsValidSid(owner) } == 0 {
            return Err(permission_error(
                "legacy storage owner SID is unavailable or invalid",
            ));
        }
        if unsafe {
            windows_sys::Win32::Security::EqualSid(owner, user_sid.as_ptr().cast_mut().cast())
        } == 0
        {
            return Err(permission_error(
                "legacy storage owner SID does not match the effective user",
            ));
        }

        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut present = 0;
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Ok(LegacySecuritySnapshot {
                sddl: legacy_descriptor_sddl(descriptor)?,
                is_protected: false,
            });
        }
        let (acl_bytes, ace_count) = validate_acl_structure(dacl)?;
        let mut acl_info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                windows_sys::Win32::Security::AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(acl_info.AclBytesInUse).ok() != Some(acl_bytes)
            || acl_info.AceCount != ace_count
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy storage ACL changed while being inspected",
            ));
        }

        let mut user_allowed = false;
        let mut system_allowed = false;
        let mut exact = control & SE_DACL_PROTECTED != 0;
        for index in 0..acl_info.AceCount {
            let mut ace = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            let ace_size = usize::from(header.AceSize);
            if header.AceType != 0
                || header.AceFlags != 0
                || ace_size < size_of::<ACCESS_ALLOWED_ACE>()
            {
                exact = false;
                continue;
            }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            if !is_private_ace_mask(allowed.Mask) {
                exact = false;
                continue;
            }
            let sid = std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            if unsafe {
                windows_sys::Win32::Security::EqualSid(sid, user_sid.as_ptr().cast_mut().cast())
            } != 0
            {
                user_allowed = true;
            } else if unsafe {
                windows_sys::Win32::Security::EqualSid(sid, system_sid.as_ptr().cast_mut().cast())
            } != 0
            {
                system_allowed = true;
            } else {
                exact = false;
            }
        }
        exact &= user_allowed && system_allowed && acl_info.AceCount == 2;
        let sddl = legacy_descriptor_sddl(descriptor)?;
        let _ = (defaulted, revision);
        Ok(LegacySecuritySnapshot {
            sddl,
            is_protected: exact,
        })
    })();
    unsafe { LocalFree(descriptor.cast()) };
    result
}

fn legacy_descriptor_sddl(
    descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
    let mut output = std::ptr::null_mut();
    let mut units = 0u32;
    if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut output,
            &mut units,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let units = usize::try_from(units).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "legacy SDDL length is invalid")
        })?;
        if units == 0 || units > MAX_LEGACY_SDDL_UNITS || output.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy SDDL exceeds the bounded evidence limit",
            ));
        }
        let slice = unsafe { std::slice::from_raw_parts(output, units) };
        let mut sddl = String::from_utf16_lossy(slice);
        if sddl.ends_with('\0') {
            sddl.pop();
        }
        if sddl.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy SDDL evidence is empty",
            ));
        }
        Ok(sddl)
    })();
    if !output.is_null() {
        unsafe { LocalFree(output.cast()) };
    }
    result
}

pub(super) fn legacy_storage_status(
    entry: &LegacyStorageHandle,
) -> io::Result<LegacyStorageStatus> {
    validate_legacy_handle(entry)?;
    let security = legacy_security_snapshot(entry.file.as_raw_handle().cast())?;
    Ok(LegacyStorageStatus {
        path: entry.path.clone(),
        kind: entry.kind,
        mode: None,
        target_mode: None,
        needs_repair: !security.is_protected,
        security_descriptor: Some(security.sddl),
        pre_repair_descriptor: None,
        mutation_occurred: false,
        acl_durability_note: Some(WINDOWS_ACL_DURABILITY_NOTE.into()),
    })
}

/// Give a file that a library created inside a private folder the private
/// protected DACL. SQLite creates its WAL sidecars itself (CreateFileW without
/// security attributes), so such a sidecar carries the folder's inherited
/// ACEs, which the strict check refuses. Only the DACL changes, never the
/// owner or SACL. The file must be a regular single-link file owned by the
/// effective user, in a folder that passes the strict check; the caller
/// validates it with the strict check afterwards.
pub(super) fn protect_library_created_file(path: &Path) -> io::Result<()> {
    reject_reparse_components(path, false)?;
    let canonical = std::fs::canonicalize(path)?;
    let parent = canonical
        .parent()
        .ok_or_else(|| permission_error("protected file has no parent directory"))?;
    let directory = open_directory_handle(parent)?;
    let directory_check = validate_security(directory).map(|_| ());
    // SAFETY: open_directory_handle returned this handle; nothing else owns it.
    unsafe { CloseHandle(directory) };
    directory_check?;
    let wide = wide_path(&canonical)?;
    // SAFETY: `wide` is NUL-terminated and lives through the call. A second
    // handle sharing read, write and delete works while SQLite holds the file;
    // OPEN_REPARSE_POINT returns a reparse point itself so it is refused below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let raw = file.as_raw_handle().cast();
    let (_, tag) = handle_id_and_tag(raw)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error(
            "protected path is a reparse point or directory",
        ));
    }
    verify_handle_path(raw, &canonical)?;
    let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
    // SAFETY: the buffer is a FILE_STANDARD_INFO of the stated size.
    let status = unsafe {
        GetFileInformationByHandleEx(
            raw,
            FileStandardInfo,
            (&mut standard as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    if standard.NumberOfLinks != 1 {
        return Err(permission_error("protected file has multiple hard links"));
    }
    // The snapshot refuses a file owned by anyone but the effective user.
    if legacy_security_snapshot(raw)?.is_protected {
        return Ok(());
    }
    let mut security = private_security_descriptor()?;
    // SAFETY: the handle holds WRITE_DAC; only the DACL is replaced.
    let status = unsafe {
        SetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            security.acl_ptr(),
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    verify_handle_path(raw, &canonical)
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
    verify_legacy_current_path_identity(entry)?;
    let before = legacy_security_snapshot(entry.file.as_raw_handle().cast())?;
    if !before.is_protected {
        let mut security = private_security_descriptor()?;
        let status = unsafe {
            SetSecurityInfo(
                entry.file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                security.acl_ptr(),
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // SetSecurityInfo changes ACL metadata through WRITE_DAC. Do not add
        // FILE_WRITE_DATA merely to call FlushFileBuffers: that API requires
        // GENERIC_WRITE, while this repair intentionally never writes payload
        // bytes. The durability boundary is surfaced in the migration report
        // and the current pathname is reopened and revalidated below.
    }

    verify_legacy_current_path_identity(entry)?;
    // Revalidate the pinned identity, final path, owner, hard-link count and
    // ancestor chain before the strict protected-file validator confirms the
    // exact non-inherited user+SYSTEM DACL.
    validate_legacy_handle(entry)?;
    validate_security(entry.file.as_raw_handle().cast())?;
    let mut status = legacy_storage_status(entry)?;
    status.pre_repair_descriptor = Some(before.sddl);
    status.mutation_occurred = !before.is_protected;
    status.acl_durability_note = Some(WINDOWS_ACL_DURABILITY_NOTE.into());
    Ok(status)
}

fn open_legacy_handle(
    path: &Path,
    kind: LegacyStorageKind,
) -> io::Result<(File, Arc<Vec<Arc<PinnedLegacyAncestor>>>)> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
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
    let mut current_path = PathBuf::new();
    let mut parent: Option<Arc<PinnedLegacyAncestor>> = None;
    let mut ancestors = Vec::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::Prefix(prefix) => current_path.push(prefix.as_os_str()),
            Component::RootDir => {
                current_path.push(component.as_os_str());
                if parent.is_none() {
                    let handle = open_legacy_root_directory_handle(&current_path)?;
                    // SAFETY: open_legacy_root_directory_handle returned an owned handle.
                    let file = unsafe { File::from_raw_handle(handle.cast()) };
                    let pinned = pin_legacy_ancestor(file, None, false)?;
                    parent = Some(Arc::clone(&pinned));
                    ancestors.push(pinned);
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(permission_error(
                    "legacy storage path contains parent traversal",
                ));
            }
            Component::Normal(name) => {
                current_path.push(name);
                let pinned_parent = parent.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "legacy storage path has no absolute directory root",
                    )
                })?;
                if index == last_normal {
                    let file = open_legacy_child_relative(
                        pinned_parent.file.as_raw_handle().cast(),
                        name,
                        kind,
                        true,
                    )?;
                    if final_handle_path(file.as_raw_handle().cast())?.parent()
                        != Some(pinned_parent.path.as_path())
                    {
                        return Err(permission_error(
                            "legacy storage path is not bound to its pinned parent directory",
                        ));
                    }
                    return Ok((file, Arc::new(ancestors)));
                }
                let file = open_legacy_child_relative(
                    pinned_parent.file.as_raw_handle().cast(),
                    name,
                    LegacyStorageKind::Directory,
                    false,
                )?;
                let pinned = pin_legacy_ancestor(
                    file,
                    Some(pinned_parent),
                    is_recognized_legacy_storage_ancestor(&current_path),
                )?;
                ancestors.push(Arc::clone(&pinned));
                parent = Some(pinned);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "legacy storage path has no target component",
    ))
}

fn pin_legacy_ancestor(
    file: File,
    parent: Option<&PinnedLegacyAncestor>,
    repairable: bool,
) -> io::Result<Arc<PinnedLegacyAncestor>> {
    let (identity, tag) = handle_id_and_tag(file.as_raw_handle().cast())?;
    if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(permission_error(
            "legacy storage ancestor is a reparse point or non-directory",
        ));
    }
    let path = final_handle_path(file.as_raw_handle().cast())?;
    if parent.is_some_and(|parent| path.parent() != Some(parent.path.as_path())) {
        return Err(permission_error(
            "legacy storage ancestor is not bound to its pinned parent",
        ));
    }
    validate_legacy_ancestor_security(file.as_raw_handle().cast(), repairable)?;
    Ok(Arc::new(PinnedLegacyAncestor {
        file: Arc::new(file),
        path,
        identity,
        repairable,
    }))
}

fn validate_pinned_legacy_ancestor(ancestor: &PinnedLegacyAncestor) -> io::Result<()> {
    let (identity, tag) = handle_id_and_tag(ancestor.file.as_raw_handle().cast())?;
    if !same_file_id(&identity, &ancestor.identity)
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(permission_error(
            "legacy storage ancestor identity or type changed",
        ));
    }
    if final_handle_path(ancestor.file.as_raw_handle().cast())? != ancestor.path {
        return Err(permission_error(
            "legacy storage ancestor path changed after pinning",
        ));
    }
    validate_legacy_ancestor_security(ancestor.file.as_raw_handle().cast(), ancestor.repairable)
}

/// Only names that the migration inventory recognizes below `.modelwarden`
/// may be repaired as historical ancestors. An arbitrary user-created parent
/// remains refusal-only even when it happens to be owned by the current user.
const LEGACY_ANCESTOR_MUTATION_RIGHTS: u32 = 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0000_0002 // FILE_ADD_FILE
    | 0x0000_0004 // FILE_ADD_SUBDIRECTORY
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x4000_0000 // GENERIC_WRITE
    | 0x1000_0000 // GENERIC_ALL
    | 0x0200_0000; // MAXIMUM_ALLOWED

// A verified local volume root can allow creation of new subdirectories without
// allowing an existing pinned child to be replaced, deleted or resecured. This
// narrowly covers the default non-inheriting (A;;LC;;;AU) root grant. Child
// handles still undergo the existing ownership, DACL, reparse and identity checks.
fn legacy_volume_root_creation_grant_is_safe(root: bool, mask: u32, flags: u8) -> bool {
    const CREATE_SUBDIRECTORY: u32 = 0x0000_0004;
    // Explicit nonmutating file/directory rights; no reserved or security-system
    // bits, generic writes, delete rights, or propagation/unsupported ACE flags.
    const READ_ONLY_RIGHTS: u32 = 0x0000_0001 // FILE_LIST_DIRECTORY
        | 0x0000_0008 // FILE_READ_EA
        | 0x0000_0020 // FILE_TRAVERSE
        | 0x0000_0080 // FILE_READ_ATTRIBUTES
        | 0x0002_0000 // READ_CONTROL
        | 0x0010_0000 // SYNCHRONIZE
        | 0x8000_0000 // GENERIC_READ
        | 0x2000_0000; // GENERIC_EXECUTE
    root && flags == 0
        && mask & CREATE_SUBDIRECTORY != 0
        && mask & !(CREATE_SUBDIRECTORY | READ_ONLY_RIGHTS) == 0
}

fn is_normalized_legacy_volume_root(path: &Path) -> bool {
    let wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    wide.len() == 7
        && wide[..4] == [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]
        && ((b'A' as u16..=b'Z' as u16).contains(&wide[4])
            || (b'a' as u16..=b'z' as u16).contains(&wide[4]))
        && wide[5] == b':' as u16
        && wide[6] == b'\\' as u16
}

fn validate_legacy_ancestor_security(handle: HANDLE, repairable: bool) -> io::Result<()> {
    use windows_sys::Win32::Security::{
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
        GetSecurityDescriptorDacl, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
    };

    let volume_root = is_normalized_legacy_volume_root(&final_handle_path(handle)?);
    let trusted = trusted_legacy_principals()?;
    let current_user = current_user_sid()?;
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor.cast()) };
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned no legacy ancestor security descriptor",
        ));
    }
    let result = (|| {
        validate_security_descriptor_shape(descriptor)?;
        if owner.is_null() || unsafe { windows_sys::Win32::Security::IsValidSid(owner) } == 0 {
            return Err(permission_error(
                "legacy storage ancestor owner SID is unavailable or invalid",
            ));
        }
        let owner_is_current_user = unsafe {
            windows_sys::Win32::Security::EqualSid(owner, current_user.as_ptr().cast_mut().cast())
        } != 0;
        if !trusted
            .iter()
            .any(|sid| unsafe {
                windows_sys::Win32::Security::EqualSid(
                    owner,
                    sid.as_ptr().cast_mut().cast(),
                )
            } != 0)
        {
            return Err(permission_error(
                "legacy storage ancestor owner SID is not trusted",
            ));
        }

        let mut present = 0;
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(permission_error(
                "legacy storage ancestor has no explicit effective DACL",
            ));
        }
        let (acl_bytes, ace_count) = validate_acl_structure(dacl)?;
        let _dacl_defaulted = defaulted;
        let mut acl_info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                windows_sys::Win32::Security::AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(acl_info.AclBytesInUse).ok() != Some(acl_bytes)
            || acl_info.AceCount != ace_count
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy storage ancestor ACL changed while being inspected",
            ));
        }
        for index in 0..acl_info.AceCount {
            let mut ace = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            if header.AceType != 0 && header.AceType != 1 {
                return Err(permission_error(
                    "legacy storage ancestor has an unsupported object or callback ACE",
                ));
            }
            if header.AceType == 1 {
                continue;
            }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            if unsafe { windows_sys::Win32::Security::IsValidSid(sid) } == 0 {
                return Err(permission_error(
                    "legacy storage ancestor has an invalid access-control SID",
                ));
            }
            let trusted_principal = trusted.iter().any(|trusted_sid| unsafe {
                windows_sys::Win32::Security::EqualSid(sid, trusted_sid.as_ptr().cast_mut().cast())
                    != 0
            });
            if !(trusted_principal || (repairable && owner_is_current_user))
                && allowed.Mask & LEGACY_ANCESTOR_MUTATION_RIGHTS != 0
                && !legacy_volume_root_creation_grant_is_safe(
                    volume_root,
                    allowed.Mask,
                    header.AceFlags,
                )
            {
                return Err(permission_error(
                    "legacy storage ancestor DACL grants namespace or security mutation rights to an untrusted principal",
                ));
            }
        }
        Ok(())
    })();
    unsafe { LocalFree(descriptor.cast()) };
    result
}

fn trusted_legacy_principals() -> io::Result<&'static [Vec<u8>]> {
    static TRUSTED: OnceLock<Result<Vec<Vec<u8>>, String>> = OnceLock::new();
    match TRUSTED.get_or_init(|| {
        (|| {
            Ok(vec![
                current_user_sid()?,
                local_system_sid()?,
                builtin_administrators_sid()?,
                trusted_installer_sid()?,
            ])
        })()
        .map_err(|error: io::Error| error.to_string())
    }) {
        Ok(sids) => Ok(sids),
        Err(error) => Err(io::Error::other(error.clone())),
    }
}

fn builtin_administrators_sid() -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::{CreateWellKnownSid, WinBuiltinAdministratorsSid};
    let mut storage = vec![0u64; 16];
    let mut length = (storage.len() * size_of::<u64>()) as u32;
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            storage.as_mut_ptr().cast(),
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    copy_sid(storage.as_ptr().cast_mut().cast())
}

fn trusted_installer_sid() -> io::Result<Vec<u8>> {
    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    let wide = TRUSTED_INSTALLER
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut sid = std::ptr::null_mut();
    if unsafe { convert_string_sid_to_sid_w(wide.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return Err(io::Error::last_os_error());
    }
    let result = copy_sid(sid);
    unsafe { LocalFree(sid.cast()) };
    result
}

fn windows_legacy_repair_error(error: io::Error) -> io::Error {
    let message = error.to_string();
    if ["DACL", "ACE", "SID", "security descriptor", "owner SID"]
        .iter()
        .any(|needle| message.contains(needle))
    {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("legacy storage security metadata is unsafe: {message}"),
        )
    } else {
        error
    }
}

fn legacy_storage_handle(
    file: File,
    path: PathBuf,
    kind: LegacyStorageKind,
    ancestors: Arc<Vec<Arc<PinnedLegacyAncestor>>>,
) -> io::Result<LegacyStorageHandle> {
    validate_legacy_file(&file, kind)?;
    let (identity, tag) = handle_id_and_tag(file.as_raw_handle().cast())?;
    if (kind == LegacyStorageKind::Directory)
        != (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0)
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(permission_error(
            "legacy storage path has a type mismatch or reparse point",
        ));
    }
    verify_handle_path(file.as_raw_handle().cast(), &std::fs::canonicalize(&path)?)?;
    Ok(LegacyStorageHandle {
        file: Arc::new(file),
        path,
        kind,
        identity,
        ancestors,
    })
}

fn validate_legacy_handle(entry: &LegacyStorageHandle) -> io::Result<()> {
    validate_legacy_file(&entry.file, entry.kind)?;
    let (identity, tag) = handle_id_and_tag(entry.file.as_raw_handle().cast())?;
    if !same_file_id(&identity, &entry.identity)
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || ((entry.kind == LegacyStorageKind::Directory)
            != (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0))
    {
        return Err(permission_error("legacy storage identity or type changed"));
    }
    verify_handle_path(
        entry.file.as_raw_handle().cast(),
        &std::fs::canonicalize(&entry.path)?,
    )?;
    legacy_security_snapshot(entry.file.as_raw_handle().cast())?;
    for ancestor in entry.ancestors.iter() {
        validate_pinned_legacy_ancestor(ancestor)?;
    }
    Ok(())
}

/// Reopen the configured pathname with final-component no-follow semantics and
/// bind the fresh observation to the object pinned during preflight. This is
/// performed on both sides of SetSecurityInfo so a namespace replacement is
/// never mistaken for a successful repair.
fn verify_legacy_current_path_identity(entry: &LegacyStorageHandle) -> io::Result<()> {
    reject_reparse_components(&entry.path, false)?;
    let wide = wide_path(&entry.path)?;
    let requested = READ_CONTROL
        | FILE_READ_ATTRIBUTES
        | SYNCHRONIZE
        | if entry.kind == LegacyStorageKind::Directory {
            FILE_LIST_DIRECTORY
        } else {
            0
        };
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if entry.kind == LegacyStorageKind::Directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            requested,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned handle.
    let reopened = unsafe { File::from_raw_handle(handle.cast()) };
    validate_legacy_file(&reopened, entry.kind)?;
    let (identity, tag) = handle_id_and_tag(reopened.as_raw_handle().cast())?;
    if !same_file_id(&identity, &entry.identity)
        || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || ((entry.kind == LegacyStorageKind::Directory)
            != (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0))
    {
        return Err(permission_error(
            "legacy storage pathname identity or type changed",
        ));
    }
    if final_handle_path(reopened.as_raw_handle().cast())?
        != final_handle_path(entry.file.as_raw_handle().cast())?
    {
        return Err(permission_error(
            "legacy storage pathname resolved to a different final path",
        ));
    }
    Ok(())
}

fn validate_legacy_file(file: &File, kind: LegacyStorageKind) -> io::Result<()> {
    let metadata = file.metadata()?;
    match kind {
        LegacyStorageKind::Directory if !metadata.is_dir() => {
            return Err(permission_error("legacy storage path is not a directory"));
        }
        LegacyStorageKind::RegularFile if !metadata.is_file() => {
            return Err(permission_error(
                "legacy storage path is not a regular file",
            ));
        }
        _ => {}
    }
    if kind == LegacyStorageKind::RegularFile {
        let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
        let status = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle().cast(),
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if status == 0 {
            return Err(io::Error::last_os_error());
        }
        if standard.NumberOfLinks != 1 {
            return Err(permission_error(
                "legacy storage file has multiple hard links",
            ));
        }
    }
    Ok(())
}

fn open_directory_handle(path: &Path) -> io::Result<HANDLE> {
    let canonical = std::fs::canonicalize(path)?;
    let wide = wide_path(&canonical)?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        verify_handle_path(handle, &canonical)?;
        let (_, tag) = handle_id_and_tag(handle)?;
        if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(permission_error(
                "protected directory is a reparse point or non-directory",
            ));
        }
        Ok(())
    })();
    if let Err(error) = result {
        unsafe { CloseHandle(handle) };
        return Err(error);
    }
    Ok(handle)
}

fn open_legacy_root_directory_handle(path: &Path) -> io::Result<HANDLE> {
    let canonical = std::fs::canonicalize(path)?;
    let wide = wide_path(&canonical)?;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE | FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        verify_handle_path(handle, &canonical)?;
        let (_, tag) = handle_id_and_tag(handle)?;
        if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(permission_error(
                "legacy filesystem root is a reparse point or non-directory",
            ));
        }
        Ok(())
    })();
    if let Err(error) = result {
        unsafe { CloseHandle(handle) };
        return Err(error);
    }
    Ok(handle)
}

fn handle_id_and_tag(handle: HANDLE) -> io::Result<(FILE_ID_INFO, FILE_ATTRIBUTE_TAG_INFO)> {
    let mut id: FILE_ID_INFO = unsafe { zeroed() };
    let id_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if id_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
    let tag_ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if tag_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((id, tag))
}

fn validate_security(handle: HANDLE) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::{
        ACL_SIZE_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, SE_DACL_PROTECTED,
    };

    let user_sid = current_user_sid()?;
    let system_sid = local_system_sid()?;
    let mut owner = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        if !descriptor.is_null() {
            unsafe { LocalFree(descriptor.cast()) };
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if descriptor.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned no security descriptor",
        ));
    }
    let result = (|| {
        let descriptor_length = validate_security_descriptor_shape(descriptor)?;
        if owner.is_null()
            || unsafe { windows_sys::Win32::Security::IsValidSid(owner) } == 0
            || unsafe {
                windows_sys::Win32::Security::EqualSid(owner, user_sid.as_ptr().cast_mut().cast())
            } == 0
        {
            return Err(permission_error(
                "protected file owner SID does not match the effective user",
            ));
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
            || control & SE_DACL_PROTECTED == 0
        {
            return Err(permission_error(
                "protected file DACL is inherited or unavailable",
            ));
        }
        let mut present = 0;
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(permission_error("protected file has no explicit DACL"));
        }
        let (acl_bytes, ace_count) = validate_acl_structure(dacl)?;
        let mut acl_info: ACL_SIZE_INFORMATION = unsafe { zeroed() };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                windows_sys::Win32::Security::AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(acl_info.AclBytesInUse).ok() != Some(acl_bytes)
            || acl_info.AceCount != ace_count
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protected file ACL changed while being inspected",
            ));
        }
        let mut user_allowed = false;
        let mut system_allowed = false;
        for index in 0..acl_info.AceCount {
            let mut ace = std::ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            // ACCESS_ALLOWED_ACE_TYPE is the Windows ABI value 0. Requiring
            // it explicitly rejects deny, audit, object and callback ACEs.
            if header.AceType != 0 || header.AceFlags != 0 {
                return Err(permission_error(
                    "protected file DACL contains a non-private ACE",
                ));
            }
            let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            if !is_private_ace_mask(allowed.Mask) {
                return Err(permission_error(
                    "protected file DACL grants unexpected rights",
                ));
            }
            let sid = std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
            if unsafe {
                windows_sys::Win32::Security::EqualSid(sid, user_sid.as_ptr().cast_mut().cast())
            } != 0
            {
                user_allowed = true;
            } else if unsafe {
                windows_sys::Win32::Security::EqualSid(sid, system_sid.as_ptr().cast_mut().cast())
            } != 0
            {
                system_allowed = true;
            } else {
                return Err(permission_error("protected file DACL grants another SID"));
            }
        }
        if !user_allowed || !system_allowed || acl_info.AceCount != 2 {
            return Err(permission_error(
                "protected file DACL is missing its private principals",
            ));
        }
        Ok(
            unsafe { std::slice::from_raw_parts(descriptor.cast::<u8>(), descriptor_length) }
                .to_vec(),
        )
    })();
    unsafe { LocalFree(descriptor.cast()) };
    let _ = (system_sid, user_sid);
    result
}

fn current_user_sid() -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || needed > 64 * 1024 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                storage.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token_user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
        copy_sid(token_user.User.Sid)
    })();
    unsafe { CloseHandle(token) };
    result
}

fn local_system_sid() -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::{CreateWellKnownSid, WinLocalSystemSid};
    let mut sid = vec![0u64; 16];
    let mut length = (sid.len() * size_of::<u64>()) as u32;
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    sid.truncate((length as usize).div_ceil(size_of::<u64>()));
    let sid_ptr = sid.as_ptr().cast_mut().cast();
    copy_sid(sid_ptr)
}

fn copy_sid(sid: windows_sys::Win32::Security::PSID) -> io::Result<Vec<u8>> {
    if sid.is_null() {
        return Err(permission_error("effective Windows SID is unavailable"));
    }
    use windows_sys::Win32::Security::GetLengthSid;
    let length = unsafe { GetLengthSid(sid) } as usize;
    if !(8..=4096).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Windows SID length",
        ));
    }
    Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), length) }.to_vec())
}

struct PrivateSecurity {
    descriptor: Vec<u64>,
    _acl: Vec<u64>,
    _owner_sid: Vec<u8>,
    _system_sid: Vec<u8>,
}

impl PrivateSecurity {
    fn descriptor_ptr(&mut self) -> *mut SECURITY_DESCRIPTOR {
        self.descriptor.as_mut_ptr().cast()
    }

    fn acl_ptr(&mut self) -> *const ACL {
        self._acl.as_ptr().cast()
    }

    fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor_ptr().cast(),
            bInheritHandle: 0,
        }
    }
}

fn private_security_descriptor() -> io::Result<PrivateSecurity> {
    use windows_sys::Win32::Security::{
        ACL_REVISION, AddAccessAllowedAceEx, InitializeAcl, InitializeSecurityDescriptor,
        SE_DACL_PROTECTED, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner,
    };
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    let user = current_user_sid()?;
    let system = local_system_sid()?;
    let mut acl_storage = vec![0u64; 64];
    let acl = acl_storage.as_mut_ptr().cast::<ACL>();
    let acl_bytes = (acl_storage.len() * size_of::<u64>()) as u32;
    if unsafe { InitializeAcl(acl, acl_bytes, ACL_REVISION) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        AddAccessAllowedAceEx(
            acl,
            ACL_REVISION,
            0,
            PRIVATE_ACE_MASK,
            user.as_ptr().cast_mut().cast(),
        )
    } == 0
        || unsafe {
            AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                0,
                PRIVATE_ACE_MASK,
                system.as_ptr().cast_mut().cast(),
            )
        } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut descriptor = vec![0u64; 32];
    let sd = descriptor.as_mut_ptr().cast::<SECURITY_DESCRIPTOR>();
    if unsafe { InitializeSecurityDescriptor(sd.cast(), SECURITY_DESCRIPTOR_REVISION) } == 0
        || unsafe { SetSecurityDescriptorOwner(sd.cast(), user.as_ptr().cast_mut().cast(), 0) } == 0
        || unsafe { SetSecurityDescriptorDacl(sd.cast(), 1, acl, 0) } == 0
        || unsafe { SetSecurityDescriptorControl(sd.cast(), SE_DACL_PROTECTED, SE_DACL_PROTECTED) }
            == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(PrivateSecurity {
        descriptor,
        _acl: acl_storage,
        _owner_sid: user,
        _system_sid: system,
    })
}

fn fingerprint(id: &FILE_ID_INFO, descriptor: &[u8]) -> SecurityMetadataFingerprint {
    let mut hash = Sha256::new();
    hash.update(id.VolumeSerialNumber.to_le_bytes());
    hash.update(id.FileId.Identifier);
    hash.update((descriptor.len() as u64).to_le_bytes());
    hash.update(descriptor);
    SecurityMetadataFingerprint(hash.finalize().into())
}

fn access_policy_fingerprint(descriptor: &[u8]) -> SecurityPolicyFingerprint {
    let mut hash = Sha256::new();
    hash.update(b"modelwarden-windows-protected-access-policy-v1\0");
    hash.update((descriptor.len() as u64).to_le_bytes());
    hash.update(descriptor);
    SecurityPolicyFingerprint(hash.finalize().into())
}

fn verify_handle_path(handle: HANDLE, expected: &Path) -> io::Result<()> {
    let actual = final_handle_path(handle)?;
    if actual != expected {
        return Err(permission_error(
            "opened handle resolved to a different path",
        ));
    }
    Ok(())
}

fn final_handle_path(handle: HANDLE) -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; MAX_PATH_UNITS];
    let count = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if count == 0 || count >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..count])))
}

fn reject_reparse_components(path: &Path, allow_missing_leaf: bool) -> io::Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let components = absolute.components().collect::<Vec<_>>();
    let leaf_index = components
        .iter()
        .rposition(|component| matches!(component, Component::Normal(_)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file component"))?;
    let mut current = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            // A bare prefix is not an object to probe: GetFileAttributesW
            // refuses a verbatim drive prefix such as `\\?\C:` with
            // ERROR_INVALID_PARAMETER, which broke every protected operation
            // on a canonicalized path (native Windows 11 x64, W3 run w3-v8).
            // Probing starts at the root directory below it.
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
                continue;
            }
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => current.push(name),
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(permission_error("protected path contains parent traversal"));
            }
        }
        let wide = wide_path(&current)?;
        let attributes =
            unsafe { windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(wide.as_ptr()) };
        if attributes == u32::MAX {
            let error = io::Error::last_os_error();
            if allow_missing_leaf && index == leaf_index && error.kind() == io::ErrorKind::NotFound
            {
                continue;
            }
            return Err(error);
        }
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(permission_error("protected path traverses a reparse point"));
        }
    }
    Ok(())
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an embedded NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn permission_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Verify a kill-switch sentinel without following reparse points or hard links.
pub(super) fn verify_sentinel_file(path: &Path) -> io::Result<bool> {
    match reject_reparse_components(parent_path(path), false) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    match reject_reparse_components(path, false) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    let canonical = match std::fs::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let wide = wide_path(&canonical)?;
    // SAFETY: `wide` is NUL-terminated and live for the call; FILE_FLAG_OPEN_REPARSE_POINT
    // refuses to dereference a final link or mount point.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(error);
    }
    // SAFETY: CreateFileW returned an owned handle.
    let file = unsafe { File::from_raw_handle(handle.cast()) };
    let raw = file.as_raw_handle().cast();
    let (_, tag) = handle_id_and_tag(raw)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    {
        return Err(permission_error(
            "kill-switch sentinel is a reparse point or directory",
        ));
    }
    verify_handle_path(raw, &canonical)?;
    let mut standard: FILE_STANDARD_INFO = unsafe { zeroed() };
    // SAFETY: `standard` is a valid FILE_STANDARD_INFO buffer for `FileStandardInfo`.
    let status = unsafe {
        GetFileInformationByHandleEx(
            raw,
            FileStandardInfo,
            (&mut standard as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    if standard.NumberOfLinks != 1 {
        return Err(permission_error(
            "kill-switch sentinel has multiple hard links",
        ));
    }
    Ok(true)
}

#[cfg(test)]
mod policy_fingerprint_tests {
    use super::*;

    #[test]
    fn legacy_root_creation_allowance_never_includes_replacement_or_inheritance() {
        // The outer ancestor rejection must still examine create-only grants.
        assert_eq!(LEGACY_ANCESTOR_MUTATION_RIGHTS & 0x4, 0x4);
        for mask in [0x4, 0x0012_00ad, 0xa000_0004] {
            assert!(legacy_volume_root_creation_grant_is_safe(true, mask, 0));
            assert!(!legacy_volume_root_creation_grant_is_safe(false, mask, 0));
            for flags in 1..=u8::MAX {
                assert!(!legacy_volume_root_creation_grant_is_safe(
                    true, mask, flags
                ));
            }
        }
        for read_only in [0, 0x0012_00a9, 0xa000_0000] {
            assert!(!legacy_volume_root_creation_grant_is_safe(
                true, read_only, 0
            ));
        }
        // Independent documented rights, not a table derived from the production
        // mask: removing any of these bits from that mask must fail this test.
        for (name, right) in [
            ("DELETE", 0x0001_0000),
            ("WRITE_DAC", 0x0004_0000),
            ("WRITE_OWNER", 0x0008_0000),
            ("FILE_ADD_FILE", 0x0000_0002),
            ("FILE_DELETE_CHILD", 0x0000_0040),
            ("FILE_WRITE_ATTRIBUTES", 0x0000_0100),
            ("FILE_WRITE_EA", 0x0000_0010),
            ("GENERIC_WRITE", 0x4000_0000),
            ("GENERIC_ALL", 0x1000_0000),
            ("MAXIMUM_ALLOWED", 0x0200_0000),
        ] {
            assert_eq!(LEGACY_ANCESTOR_MUTATION_RIGHTS & right, right, "{name}");
            assert!(
                !legacy_volume_root_creation_grant_is_safe(true, 0x4 | right, 0),
                "mutation right {name} must remain denied"
            );
        }
        for excluded in [
            0x0100_0000,
            0x0400_0000,
            0x0800_0000,
            0x0000_0200,
            0x0000_8000,
        ] {
            assert!(!legacy_volume_root_creation_grant_is_safe(
                true,
                0x4 | excluded,
                0
            ));
        }
    }

    #[test]
    fn legacy_root_allowance_requires_exact_normalized_local_volume_root() {
        assert!(is_normalized_legacy_volume_root(Path::new(r"\\?\C:\")));
        assert!(is_normalized_legacy_volume_root(Path::new(r"\\?\z:\")));
        for path in [
            r"C:\",
            r"\\?\C:",
            r"\\?\C:\Users",
            r"\\?\C:\..",
            r"\\?\UNC\server\share\",
            r"\\?\Volume{fixture}\",
            r"\\?\1:\",
        ] {
            assert!(
                !is_normalized_legacy_volume_root(Path::new(path)),
                "{path:?}"
            );
        }
    }

    #[test]
    fn reparse_probe_accepts_verbatim_canonical_paths() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let verbatim = std::fs::canonicalize(directory.path()).unwrap();
        assert!(
            matches!(verbatim.components().next(), Some(Component::Prefix(_))),
            "{verbatim:?}"
        );
        reject_reparse_components(&verbatim, false).unwrap();
        reject_reparse_components(&verbatim.join("absent.json"), true).unwrap();
        create_private_directory(&verbatim.join("nested")).unwrap();
    }

    #[test]
    fn private_ace_mask_accepts_only_the_full_control_encodings() {
        assert_eq!(
            PRIVATE_ACE_MAPPED_MASK,
            windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS
        );
        assert!(is_private_ace_mask(GENERIC_ALL));
        assert!(is_private_ace_mask(PRIVATE_ACE_MAPPED_MASK));
        for mask in [
            0,
            GENERIC_READ | GENERIC_WRITE,
            PRIVATE_ACE_MAPPED_MASK & !WRITE_DAC,
            PRIVATE_ACE_MAPPED_MASK | 0x0100_0000, // ACCESS_SYSTEM_SECURITY
            PRIVATE_ACE_MAPPED_MASK | GENERIC_ALL,
            0x0200_0000, // MAXIMUM_ALLOWED
        ] {
            assert!(!is_private_ace_mask(mask), "{mask:#x}");
        }
    }

    #[test]
    fn create_collision_codes_are_normalized_explicitly() {
        assert!(is_windows_create_collision(&io::Error::from_raw_os_error(
            ERROR_ALREADY_EXISTS as i32,
        )));
        assert!(is_windows_create_collision(&io::Error::from_raw_os_error(
            ERROR_FILE_EXISTS as i32,
        )));
        assert!(!is_windows_create_collision(&io::Error::from_raw_os_error(
            windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32,
        )));
    }

    #[test]
    fn windows_policy_fingerprint_binds_owner_and_dacl_not_file_id() {
        let descriptor = b"owner:user-a;dacl:user-system-private";
        let equivalent_descriptor = descriptor.to_vec();
        // SAFETY: FILE_ID_INFO contains only integer fields and a byte array;
        // the all-zero representation is valid before setting the IDs below.
        let mut first_id: FILE_ID_INFO = unsafe { zeroed() };
        first_id.VolumeSerialNumber = 17;
        first_id.FileId.Identifier = [1; 16];
        // SAFETY: see the POD-layout justification above.
        let mut replacement_id: FILE_ID_INFO = unsafe { zeroed() };
        replacement_id.VolumeSerialNumber = 17;
        replacement_id.FileId.Identifier = [2; 16];

        assert_ne!(
            fingerprint(&first_id, descriptor),
            fingerprint(&replacement_id, descriptor),
            "the receipt/security token remains bound to volume and file ID"
        );
        assert_eq!(
            access_policy_fingerprint(descriptor),
            access_policy_fingerprint(&equivalent_descriptor),
            "equivalent owner/DACL descriptors have the same policy fingerprint"
        );
        assert_ne!(
            access_policy_fingerprint(descriptor),
            access_policy_fingerprint(b"owner:user-b;dacl:user-system-private"),
            "an owner change alters the policy fingerprint"
        );
        assert_ne!(
            access_policy_fingerprint(descriptor),
            access_policy_fingerprint(b"owner:user-a;dacl:changed"),
            "a DACL change alters the policy fingerprint"
        );
    }

    /// Deterministic SplitMix64 sweep over the two pure ACE/SDDL decision
    /// functions in this module (Top-6 seeded property backfill, item (d)
    /// part 2). Both are total functions that call no Win32 API, so they need no
    /// FFI and no ACL fixture.
    ///
    /// This module only exists on Windows (`protected.rs` includes
    /// `protected/windows.rs` under `#[cfg(windows)]`), so the sweep runs on a
    /// Windows host only. It is compile-verified for x86_64-pc-windows-gnu and
    /// cross-checked with `cargo check --target` on a Linux host; it does not
    /// execute on Linux. The platform-neutral halves of the ACL policy live in
    /// `macos_acl_prop_test.rs`, which does run on every platform.
    ///
    /// What it pins, fail-closed: no bit outside the private/full-control
    /// encoding is ever accepted, and no mutation or inheritance grant is ever
    /// treated as a safe volume-root creation grant.
    mod seeded_acl_policy_sweep {
        use super::*;

        /// Failing-seed reporting, matching the workspace's other sweeps.
        const SEED: u64 = 0x5749_4E41_434C_5052;

        struct SplitMix64(u64);

        impl SplitMix64 {
            fn new(seed: u64) -> Self {
                Self(seed)
            }

            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }

            fn below(&mut self, bound: usize) -> usize {
                (self.next_u64() % bound as u64) as usize
            }
        }

        fn seed_from_env() -> u64 {
            std::env::var("MW_PROP_SEED")
                .ok()
                .and_then(|value| {
                    let trimmed = value.trim();
                    let hex = trimmed
                        .strip_prefix("0x")
                        .or_else(|| trimmed.strip_prefix("0X"));
                    match hex {
                        Some(digits) => u64::from_str_radix(digits, 16).ok(),
                        None => trimmed.parse().ok(),
                    }
                })
                .unwrap_or(SEED)
        }

        fn cases_from_env(default: usize) -> usize {
            std::env::var("MW_PROP_CASES")
                .ok()
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(default)
        }

        /// Independent statement of the contract: the only masks `is_private_ace_mask`
        /// may accept are the two spellings of full control.
        fn is_the_full_control_encoding(mask: u32) -> bool {
            mask == 0x1000_0000 || mask == 0x001F_01FF
        }

        /// The rights a safe volume-root creation grant may carry, restated here
        /// from the module's documented table rather than imported, plus the
        /// creation bit itself.
        const SAFE_ROOT_RIGHTS: u32 = 0x0000_0004 // FILE_ADD_SUBDIRECTORY
            | 0x0000_0001 // FILE_LIST_DIRECTORY
            | 0x0000_0008 // FILE_READ_EA
            | 0x0000_0020 // FILE_TRAVERSE
            | 0x0000_0080 // FILE_READ_ATTRIBUTES
            | 0x0002_0000 // READ_CONTROL
            | 0x0010_0000 // SYNCHRONIZE
            | 0x8000_0000 // GENERIC_READ
            | 0x2000_0000; // GENERIC_EXECUTE

        /// Every bit the module treats as mutation, delete or security change.
        const MUTATION_BITS: &[(u32, &str)] = &[
            (0x0001_0000, "DELETE"),
            (0x0004_0000, "WRITE_DAC"),
            (0x0008_0000, "WRITE_OWNER"),
            (0x0000_0002, "FILE_ADD_FILE"),
            (0x0000_0040, "FILE_DELETE_CHILD"),
            (0x0000_0100, "FILE_WRITE_ATTRIBUTES"),
            (0x0000_0010, "FILE_WRITE_EA"),
            (0x4000_0000, "GENERIC_WRITE"),
            (0x1000_0000, "GENERIC_ALL"),
            (0x0200_0000, "MAXIMUM_ALLOWED"),
            (0x0100_0000, "ACCESS_SYSTEM_SECURITY"),
        ];

        #[test]
        fn seeded_private_ace_mask_accepts_only_full_control() {
            let seed = seed_from_env();
            let cases = cases_from_env(2_000);
            let mut rng = SplitMix64::new(seed);

            for case in 0..cases {
                // Arbitrary 32-bit masks, plus masks built by adding one random
                // bit to a full-control encoding (the near-miss shapes a real
                // descriptor could carry).
                let mask = match rng.below(3) {
                    0 => rng.next_u64() as u32,
                    1 => PRIVATE_ACE_MAPPED_MASK | (1u32 << rng.below(32)),
                    _ => GENERIC_ALL | (1u32 << rng.below(32)),
                };
                let accepted = is_private_ace_mask(mask);
                assert_eq!(
                    accepted,
                    is_the_full_control_encoding(mask),
                    "seed={seed:#x} case={case}: mask={mask:#x} accepted={accepted}"
                );
                // The refusal direction is the security property: any mask that
                // differs from full control must be refused.
                if !is_the_full_control_encoding(mask) {
                    assert!(
                        !accepted,
                        "seed={seed:#x} case={case}: a non-full-control mask {mask:#x} was accepted"
                    );
                }
            }

            // The two documented encodings, and every single-bit difference from
            // either, are the pinned boundary.
            for accepted in [GENERIC_ALL, PRIVATE_ACE_MAPPED_MASK] {
                assert!(is_private_ace_mask(accepted), "{accepted:#x}");
                for bit in 0..32 {
                    let cleared = accepted & !(1u32 << bit);
                    if cleared != accepted {
                        assert!(
                            !is_private_ace_mask(cleared),
                            "a cleared bit {bit} ({cleared:#x}) must be refused"
                        );
                    }
                    // An added bit only makes a different mask when that bit was
                    // not already set; GENERIC_ALL and FILE_ALL_ACCESS do not
                    // overlap, so each has 32 unset bits.
                    let added = accepted | (1u32 << bit);
                    if added != accepted {
                        assert!(
                            !is_private_ace_mask(added),
                            "an added bit {bit} ({added:#x}) must be refused"
                        );
                    }
                }
            }
            assert!(!is_private_ace_mask(0), "zero rights are not full control");
        }

        #[test]
        fn seeded_volume_root_creation_grant_never_admits_mutation() {
            let seed = seed_from_env();
            let cases = cases_from_env(2_000);
            let mut rng = SplitMix64::new(seed);

            for case in 0..cases {
                let root = rng.below(2) == 0;
                let flags = (rng.next_u64() & 0xff) as u8;
                // Half arbitrary masks, half a safe grant plus one added bit.
                let mask = if rng.below(2) == 0 {
                    rng.next_u64() as u32
                } else {
                    SAFE_ROOT_RIGHTS | (1u32 << rng.below(32))
                };

                let safe = legacy_volume_root_creation_grant_is_safe(root, mask, flags);
                if safe {
                    assert!(
                        root,
                        "seed={seed:#x} case={case}: a non-root path was treated as a safe volume root"
                    );
                    assert_eq!(
                        flags, 0,
                        "seed={seed:#x} case={case}: a non-zero ACE flag ({flags:#x}) was accepted"
                    );
                    assert!(
                        mask & 0x0000_0004 != 0,
                        "seed={seed:#x} case={case}: a grant without the creation bit was accepted"
                    );
                    assert_eq!(
                        mask & !SAFE_ROOT_RIGHTS,
                        0,
                        "seed={seed:#x} case={case}: mask {mask:#x} carried rights outside the read-only table"
                    );
                    for (bit, name) in MUTATION_BITS {
                        assert_eq!(
                            mask & bit,
                            0,
                            "seed={seed:#x} case={case}: accepted {name} in a safe grant ({mask:#x})"
                        );
                    }
                }
            }

            // Every documented mutation right, added to an otherwise safe grant,
            // must be refused — and every flag byte must be refused.
            for (bit, name) in MUTATION_BITS {
                assert!(
                    !legacy_volume_root_creation_grant_is_safe(true, SAFE_ROOT_RIGHTS | bit, 0),
                    "{name} must never be part of a safe grant"
                );
                assert!(
                    !legacy_volume_root_creation_grant_is_safe(true, *bit, 0),
                    "{name} alone must never be a safe grant"
                );
            }
            for flags in 1..=u8::MAX {
                assert!(
                    !legacy_volume_root_creation_grant_is_safe(true, SAFE_ROOT_RIGHTS, flags),
                    "flag {flags:#x} must be refused"
                );
            }
            assert!(
                !legacy_volume_root_creation_grant_is_safe(false, SAFE_ROOT_RIGHTS, 0),
                "a non-root path is never a safe volume root"
            );
        }
    }
}
