#![cfg(windows)]

//! Windows handle based access for the checked filesystem object.
//!
//! The caller has already checked and canonicalized `canonical`.  Opening the
//! path is still a race with pathname replacement, so this module verifies the
//! final path of the resulting handle before any bytes or directory entries
//! are consumed.  Directory enumeration is then performed on that same
//! handle; it never reopens `canonical` by name.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};

use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_NO_MORE_FILES, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FileAttributeTagInfo,
    FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx,
    GetFileType, GetFinalPathNameByHandleW, OPEN_EXISTING, SYNCHRONIZE, VOLUME_NAME_DOS,
};

const INITIAL_FINAL_PATH_UNITS: usize = 512;
const MAX_FINAL_PATH_RESIZES: usize = 4;
// Windows' documented maximum extended path is 32,767 UTF-16 code units.  A
// terminating NUL needs one additional buffer slot when the API reports the
// required size for a too-small buffer.
const MAX_FINAL_PATH_BUFFER_UNITS: usize = 32_768;
const DIRECTORY_BUFFER_BYTES: usize = 64 * 1024;

const NATIVE_FILE_OPEN: u32 = 1;
const NATIVE_FILE_DIRECTORY_FILE: u32 = 1;
const NATIVE_FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const NATIVE_FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const NATIVE_FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const NATIVE_OBJ_CASE_INSENSITIVE: u32 = 0x40;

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
    #[link_name = "RtlNtStatusToDosError"]
    fn rtl_nt_status_to_dos_error(status: i32) -> u32;
}

/// Open the checked canonical local path component-by-component via
/// `NtCreateFile(RootDirectory)` + `FILE_OPEN_REPARSE_POINT` (never following
/// swapped junctions/symlinks, UNC shares, or named pipes before verification),
/// validate `FILE_TYPE_DISK` + `FileAttributeTagInfo`, and verify the handle's
/// normalized final path (Bug 6).
pub(super) fn open(canonical: &Path, directory: bool) -> io::Result<File> {
    if canonical.as_os_str().encode_wide().any(|u| u == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "filesystem path contains an embedded NUL",
        ));
    }

    let mut components = canonical.components();
    let root_prefix = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                format!("\\\\?\\{}:\\", char::from(drive))
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                // Only admit verbatim/canonical UNC if the caller explicitly
                // passed a canonicalized UNC path; open root with OPEN_REPARSE_POINT
                // and verify every child component via NtCreateFile(RootDirectory).
                let s = server.to_string_lossy();
                let h = share.to_string_lossy();
                if s.is_empty() || h.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid UNC root component",
                    ));
                }
                format!("\\\\?\\UNC\\{s}\\{h}\\")
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported or device Windows path prefix",
                ));
            }
        },
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected canonical Windows path with volume prefix",
            ));
        }
    };

    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected root directory after Windows volume prefix",
        ));
    }

    let mut normal_parts: Vec<&OsStr> = Vec::new();
    for comp in components {
        match comp {
            Component::Normal(name) => normal_parts.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected non-normal Windows path component",
                ));
            }
        }
    }

    let mut root_wide: Vec<u16> = OsStr::new(&root_prefix).encode_wide().collect();
    if root_wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "volume root contains an embedded NUL",
        ));
    }
    root_wide.push(0);

    let root_access = if normal_parts.is_empty() && directory {
        GENERIC_READ | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else {
        FILE_READ_ATTRIBUTES | SYNCHRONIZE
    };
    // SAFETY: `root_wide` is NUL-terminated and live through the call.
    // `FILE_FLAG_OPEN_REPARSE_POINT` prevents dereferencing a reparse point at root.
    let root_handle: HANDLE = unsafe {
        CreateFileW(
            root_wide.as_ptr(),
            root_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if root_handle.is_null() || root_handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `root_handle` is a valid owned handle.
    let mut current = unsafe { File::from_raw_handle(root_handle.cast()) };
    verify_disk_and_attributes(current.as_raw_handle() as HANDLE, true)?;

    if normal_parts.is_empty() {
        if !directory {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot open volume root as a regular file",
            ));
        }
        verify_handle_path(current.as_raw_handle() as HANDLE, canonical)?;
        return Ok(current);
    }

    let last_idx = normal_parts.len() - 1;
    for (idx, part) in normal_parts.into_iter().enumerate() {
        let is_leaf = idx == last_idx;
        let open_as_dir = !is_leaf || directory;
        let child = open_relative_component(
            current.as_raw_handle() as HANDLE,
            part,
            open_as_dir,
            is_leaf,
        )?;
        verify_disk_and_attributes(child.as_raw_handle() as HANDLE, open_as_dir)?;
        current = child;
    }

    verify_handle_path(current.as_raw_handle() as HANDLE, canonical)?;
    Ok(current)
}

fn open_relative_component(
    parent: HANDLE,
    name: &OsStr,
    open_as_dir: bool,
    is_leaf: bool,
) -> io::Result<File> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide
            .iter()
            .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component is not a plain Windows filename",
        ));
    }
    let length = wide
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|bytes| u16::try_from(bytes).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path component too long"))?;
    let maximum_length = length
        .checked_add(size_of::<u16>() as u16)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path component too long"))?;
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
    let mut handle: HANDLE = std::ptr::null_mut();

    let desired_access = if !is_leaf {
        FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else if open_as_dir {
        GENERIC_READ | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else {
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    };
    let create_type = if open_as_dir {
        NATIVE_FILE_DIRECTORY_FILE
    } else {
        NATIVE_FILE_NON_DIRECTORY_FILE
    };

    // SAFETY: `parent` is a live directory handle, `wide` and `object_name`
    // outlive the syscall, and `NATIVE_FILE_OPEN_REPARSE_POINT` ensures a
    // swapped symlink/junction is opened as itself and rejected below without
    // ever dereferencing its target.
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
        let error = unsafe { rtl_nt_status_to_dos_error(status) };
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows returned an invalid handle for component open",
        ));
    }
    // SAFETY: `NtCreateFile` returned an owned handle.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

fn verify_disk_and_attributes(handle: HANDLE, expect_directory: bool) -> io::Result<()> {
    // Reject named pipes, character devices, and sockets before reading anything.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened Windows handle is not a disk file or directory",
        ));
    }
    let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refused Windows reparse point during pinned open",
        ));
    }
    let is_dir = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if expect_directory && !is_dir {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened handle is not a directory",
        ));
    }
    if !expect_directory && is_dir {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened handle is a directory, not a regular file",
        ));
    }
    Ok(())
}

/// Enumerate names from the already-open directory handle.
pub(super) fn directory_names(
    file: File,
    _canonical: &Path,
    limit: usize,
) -> io::Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    // A u64 backing allocation provides the alignment required by the
    // FILE_ID_BOTH_DIR_INFO records while keeping the byte capacity bounded.
    let words = DIRECTORY_BUFFER_BYTES / size_of::<u64>();
    let mut storage = vec![0u64; words];
    let buffer = unsafe {
        // SAFETY: `storage` is initialized, has u64 alignment, and its byte
        // length is exactly DIRECTORY_BUFFER_BYTES.
        std::slice::from_raw_parts_mut(
            storage.as_mut_ptr().cast::<u8>(),
            storage.len() * size_of::<u64>(),
        )
    };
    let mut names = std::collections::BTreeMap::new();
    let mut scanned = 0usize;
    let mut restart = true;

    loop {
        buffer.fill(0);
        let information_class = if restart {
            FileIdBothDirectoryRestartInfo
        } else {
            FileIdBothDirectoryInfo
        };

        // SAFETY: `file` owns a live directory handle; `buffer` is writable,
        // aligned, initialized storage of the exact size supplied to the
        // Windows API.  The parser below validates every variable-length
        // record before reading from it.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                information_class,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "directory buffer is too large")
                })?,
            )
        };

        if ok == 0 {
            let error = io::Error::last_os_error();
            match error
                .raw_os_error()
                .and_then(|code| u32::try_from(code).ok())
            {
                Some(ERROR_NO_MORE_FILES) | Some(ERROR_HANDLE_EOF) => break,
                _ => return Err(error),
            }
        }

        if parse_directory_records(buffer, &mut names, &mut scanned, limit)? {
            break;
        }
        // The first query restarts the enumeration.  Later queries use the
        // continuation class and the same handle, as required by the API.
        restart = false;
    }

    Ok(names.into_values().collect())
}

fn verify_handle_path(handle: HANDLE, canonical: &Path) -> io::Result<()> {
    let actual = final_handle_path(handle)?;
    let actual_path = PathBuf::from(actual);

    // std::fs::canonicalize on Windows returns the same verbatim DOS path
    // form requested below.  Compare native OsStr values directly, without a
    // lossy UTF-8 conversion or policy-time case/path rewriting.
    if actual_path.as_os_str() != canonical.as_os_str() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opened handle resolved to a different filesystem path",
        ));
    }
    Ok(())
}

fn final_handle_path(handle: HANDLE) -> io::Result<OsString> {
    let mut buffer = vec![0u16; INITIAL_FINAL_PATH_UNITS];
    let mut resize_attempts = 0usize;

    loop {
        let capacity = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "final path buffer is too large")
        })?;

        // SAFETY: `handle` is borrowed from a live File, and `buffer` is a
        // writable UTF-16 allocation whose capacity is supplied accurately.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buffer.as_mut_ptr(),
                capacity,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if length == 0 {
            return Err(io::Error::last_os_error());
        }

        let length = usize::try_from(length).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "final path length overflows usize",
            )
        })?;
        if length < buffer.len() {
            return Ok(OsString::from_wide(&buffer[..length]));
        }

        // On a short buffer the API reports the required size including the
        // NUL.  Use that size directly; add one only for defensive progress
        // if a provider reports a value equal to the current capacity.
        let next_len = if length > buffer.len() {
            length
        } else {
            buffer.len().checked_add(1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "final path length overflows usize",
                )
            })?
        };
        if resize_attempts >= MAX_FINAL_PATH_RESIZES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "final path requires too many buffer resizes",
            ));
        }
        if next_len > MAX_FINAL_PATH_BUFFER_UNITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "final path exceeds the bounded Windows path length",
            ));
        }
        resize_attempts += 1;
        buffer.resize(next_len, 0);
    }
}

fn parse_directory_records(
    buffer: &[u8],
    names: &mut std::collections::BTreeMap<Vec<u16>, String>,
    scanned: &mut usize,
    limit: usize,
) -> io::Result<bool> {
    let name_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
    let next_offset_field = offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset);
    let name_length_field = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
    let record_alignment = align_of::<FILE_ID_BOTH_DIR_INFO>();
    let mut record_offset = 0usize;

    loop {
        // FILE_ID_BOTH_DIR_INFO ends in a flexible WCHAR[1] member.  Only
        // require the fixed fields through FileName; the last variable-length
        // record need not contain Rust's trailing struct padding.
        let fixed_end = record_offset.checked_add(name_offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory record overflows buffer",
            )
        })?;
        if fixed_end > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory record fixed fields exceed buffer",
            ));
        }

        let next_entry_offset = read_u32_field(buffer, record_offset, next_offset_field)?;
        let file_name_length = read_u32_field(buffer, record_offset, name_length_field)?;
        if file_name_length % 2 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory filename has an odd UTF-16 byte length",
            ));
        }

        let name_length = usize::try_from(file_name_length).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory filename length overflows usize",
            )
        })?;
        let name_start = record_offset.checked_add(name_offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory filename offset overflows",
            )
        })?;
        let name_end = name_start.checked_add(name_length).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory filename exceeds buffer",
            )
        })?;
        if name_end > buffer.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory filename exceeds buffer",
            ));
        }

        let mut utf16 = Vec::with_capacity(name_length / 2);
        for bytes in buffer[name_start..name_end].chunks_exact(2) {
            // Windows uses little-endian UTF-16.  Building code units from
            // bytes avoids assuming alignment for the flexible array member.
            utf16.push(u16::from_le_bytes([bytes[0], bytes[1]]));
        }
        if utf16.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory record has an empty filename",
            ));
        }

        let next_offset = usize::try_from(next_entry_offset).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory record offset overflows usize",
            )
        })?;
        if next_offset != 0 {
            if next_offset < name_offset || next_offset % record_alignment != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory record has an invalid continuation offset",
                ));
            }
            let next_record = record_offset.checked_add(next_offset).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory continuation overflows",
                )
            })?;
            if next_record > buffer.len() || name_end > next_record {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory continuation exceeds record bounds",
                ));
            }
        }

        let is_dot = matches!(utf16.as_slice(), [0x2e] | [0x2e, 0x2e]);
        if !is_dot {
            // Key by raw UTF-16 code units so distinct unpaired-surrogate names
            // never collapse under lossy conversion and defeat `limit` (R15-A-2).
            *scanned += 1;
            names
                .entry(utf16.clone())
                .or_insert_with(|| String::from_utf16_lossy(&utf16));
            if *scanned >= limit {
                return Ok(true);
            }
        }

        if next_offset == 0 {
            return Ok(false);
        }
        record_offset = record_offset.checked_add(next_offset).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory continuation overflows",
            )
        })?;
    }
}

fn read_u32_field(buffer: &[u8], record_offset: usize, field_offset: usize) -> io::Result<u32> {
    let start = record_offset.checked_add(field_offset).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "directory field offset overflows",
        )
    })?;
    let end = start.checked_add(size_of::<u32>()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "directory field exceeds buffer")
    })?;
    let bytes = buffer.get(start..end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "directory field exceeds buffer")
    })?;
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "directory field has invalid length",
        )
    })?;
    Ok(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::windows::fs::{OpenOptionsExt, symlink_file};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FileAttributeTagInfo,
        GetFileInformationByHandle,
    };
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_SYMLINK;

    const PREPARED_SYMLINK_ENV: &str = "MW_WRAPPER_TEST_FILE_SYMLINK_SLOT_V1";
    const OUTSIDE_CANARY: &[u8] = b"outside object";

    fn prepared_symlink_slot(value: &std::ffi::OsStr) -> io::Result<PathBuf> {
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidInput, "invalid prepared symlink slot");
        let value = value.to_str().ok_or_else(invalid)?;
        let version = value
            .strip_prefix(r"C:\Users\mwqualifier\mw-w3-v")
            .and_then(|value| value.strip_suffix(r"\wrapper-file-symlink-workspace-v1"))
            .ok_or_else(invalid)?;
        if version.is_empty()
            || version.len() > 8
            || version.starts_with('0')
            || !version.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(invalid());
        }
        Ok(PathBuf::from(value))
    }

    fn fixture_metadata(path: &Path) -> io::Result<(BY_HANDLE_FILE_INFORMATION, u32)> {
        let file = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: the handle stays live; both output structures have their native layout.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    FileAttributeTagInfo,
                    (&raw mut tag).cast(),
                    size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
                )
            } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((info, tag.ReparseTag))
    }

    fn fixture_identity(info: &BY_HANDLE_FILE_INFORMATION) -> (u32, u32, u32) {
        (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        )
    }

    fn claim_symlink_slot(slot: &Path) -> io::Result<()> {
        let mut claim = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(slot.join("consumer-claimed"))?;
        claim.write_all(b"one full-workspace invocation\n")?;
        claim.sync_all()
    }

    fn assert_file_symlink(path: &Path, outside: &Path) -> (u32, u32, u32) {
        let (info, tag) = fixture_metadata(path).unwrap();
        assert_eq!(
            tag, IO_REPARSE_TAG_SYMLINK,
            "fixture must be a real symlink"
        );
        assert_ne!(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        assert_eq!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY, 0);
        let target = fs::read_link(path).unwrap();
        let outside_canonical = fs::canonicalize(outside).unwrap();
        assert!(target.is_absolute(), "fixture target must be absolute");
        assert!(
            target == outside || target == outside_canonical,
            "unexpected fixture target"
        );
        assert_eq!(fs::canonicalize(path).unwrap(), outside_canonical);
        fixture_identity(&info)
    }

    #[test]
    fn prepared_file_symlink_path_contract_refuses_ambiguous_inputs() {
        let valid = r"C:\Users\mwqualifier\mw-w3-v23\wrapper-file-symlink-workspace-v1";
        assert_eq!(
            prepared_symlink_slot(valid.as_ref()).unwrap(),
            Path::new(valid)
        );
        for value in [
            "",
            "relative",
            r"C:relative",
            r"\\server\share\fixture",
            r"\\?\C:\Users\mwqualifier\mw-w3-v23\wrapper-file-symlink-workspace-v1",
            r"C:\Users\mwqualifier\mw-w3-v0\wrapper-file-symlink-workspace-v1",
            r"C:\Users\mwqualifier\mw-w3-v023\wrapper-file-symlink-workspace-v1",
            r"C:\Users\mwqualifier\mw-w3-v23\..\wrapper-file-symlink-workspace-v1",
            r"C:\Users\mwqualifier\mw-w3-v23\wrapper-file-symlink-workspace-v1:stream",
            r"C:\Users\mwqualifier\mw-w3-v23\wrapper-file-symlink-workspace-v1\",
            r" C:\Users\mwqualifier\mw-w3-v23\wrapper-file-symlink-workspace-v1",
        ] {
            assert!(prepared_symlink_slot(value.as_ref()).is_err(), "{value:?}");
        }
    }

    #[test]
    fn prepared_file_symlink_claim_refuses_reuse() {
        let fixture = tempfile::tempdir().unwrap();
        claim_symlink_slot(fixture.path()).unwrap();
        let before = fs::read(fixture.path().join("consumer-claimed")).unwrap();
        assert_eq!(
            claim_symlink_slot(fixture.path()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read(fixture.path().join("consumer-claimed")).unwrap(),
            before
        );
    }

    fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
        buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn parses_native_utf16_names_and_skips_dot_entries() {
        let name_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let name_length_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
        let record_alignment = align_of::<FILE_ID_BOTH_DIR_INFO>();
        let record_size = (name_offset + 2).div_ceil(record_alignment) * record_alignment;
        let second_name_size = 12;
        let mut buffer = vec![0u8; record_size + name_offset + second_name_size];

        put_u32(&mut buffer, 0, u32::try_from(record_size).unwrap());
        put_u32(&mut buffer, name_length_offset, 2);
        buffer[name_offset..name_offset + 2].copy_from_slice(&0x2e_u16.to_le_bytes());

        let second = record_size;
        put_u32(&mut buffer, second + name_length_offset, 12);
        for (index, unit) in "résumé".encode_utf16().enumerate() {
            buffer[second + name_offset + index * 2..second + name_offset + index * 2 + 2]
                .copy_from_slice(&unit.to_le_bytes());
        }

        let mut names = std::collections::BTreeMap::new();
        let mut scanned = 0usize;
        assert!(!parse_directory_records(&buffer, &mut names, &mut scanned, 10).unwrap());
        assert_eq!(names.into_values().collect::<Vec<_>>(), vec!["résumé"]);
    }

    #[test]
    fn rejects_malformed_continuation_offset() {
        let name_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let name_length_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
        let mut buffer = vec![0u8; name_offset + 2];
        put_u32(&mut buffer, name_length_offset, 2);
        buffer[name_offset..name_offset + 2].copy_from_slice(&0x78_u16.to_le_bytes());
        put_u32(&mut buffer, 0, 1);

        let mut names = std::collections::BTreeMap::new();
        let mut scanned = 0usize;
        assert!(parse_directory_records(&buffer, &mut names, &mut scanned, 10).is_err());
    }

    #[test]
    fn renders_unpaired_utf16_surrogate_for_display() {
        let name_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let name_length_offset = offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength);
        let mut buffer = vec![0u8; name_offset + 2];
        put_u32(&mut buffer, name_length_offset, 2);
        buffer[name_offset..name_offset + 2].copy_from_slice(&0xd800_u16.to_le_bytes());

        let mut names = std::collections::BTreeMap::new();
        let mut scanned = 0usize;
        assert!(!parse_directory_records(&buffer, &mut names, &mut scanned, 10).unwrap());
        assert_eq!(names.into_values().collect::<Vec<_>>(), vec!["\u{fffd}"]);
    }

    #[test]
    fn opens_and_reads_the_checked_file_handle() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("payload.txt");
        fs::write(&path, b"opened through the native handle").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();

        let mut file = open(&canonical, false).unwrap();
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();

        assert_eq!(contents, b"opened through the native handle");
    }

    #[test]
    fn lists_entries_from_the_checked_directory_handle() {
        let fixture = tempfile::tempdir().unwrap();
        fs::write(fixture.path().join("alpha.txt"), b"alpha").unwrap();
        fs::write(fixture.path().join("beta.txt"), b"beta").unwrap();
        fs::create_dir(fixture.path().join("nested")).unwrap();
        let canonical = fs::canonicalize(fixture.path()).unwrap();

        let file = open(&canonical, true).unwrap();
        let names = directory_names(file, &canonical, 16).unwrap();

        assert_eq!(names, vec!["alpha.txt", "beta.txt", "nested"]);
    }

    #[test]
    fn opened_file_survives_leaf_rename_and_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("leaf.txt");
        let moved = fixture.path().join("leaf.moved.txt");
        fs::write(&path, b"original file object").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let mut file = open(&canonical, false).unwrap();

        fs::rename(&path, &moved).unwrap();
        fs::write(&path, b"replacement at the old name").unwrap();

        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"original file object");
    }

    #[test]
    fn opened_directory_survives_ancestor_rename_and_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("owned");
        let moved = fixture.path().join("owned.moved");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("original.txt"), b"original").unwrap();
        let canonical = fs::canonicalize(&path).unwrap();
        let file = open(&canonical, true).unwrap();

        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("replacement.txt"), b"replacement").unwrap();

        let names = directory_names(file, &canonical, 16).unwrap();
        assert_eq!(names, vec!["original.txt"]);
    }

    #[test]
    fn rejects_before_open_symlink_replacement_with_explicit_privilege_gate() {
        let prepared = std::env::var_os(PREPARED_SYMLINK_ENV).map(|value| {
            prepared_symlink_slot(&value).expect("prepared fixture path must be explicit")
        });
        let local = prepared.is_none().then(|| tempfile::tempdir().unwrap());
        let slot = prepared
            .as_deref()
            .unwrap_or_else(|| local.as_ref().unwrap().path());
        let checked_path = slot.join("checked.txt");
        let outside_path = slot.join("outside.txt");
        let replacement = slot.join("replacement.link");
        let prepared_identity = if prepared.is_some() {
            // A prepared fixture is one-shot and never falls back after a setup error.
            for ancestor in slot.ancestors() {
                let (info, tag) = fixture_metadata(ancestor).unwrap();
                assert_eq!(tag, 0, "prepared fixture ancestor is a reparse point");
                assert_eq!(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT, 0);
                assert_ne!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY, 0);
            }
            claim_symlink_slot(slot)
                .expect("prepared symlink slot already consumed or unavailable");
            let (outside_info, tag) = fixture_metadata(&outside_path).unwrap();
            assert_eq!(tag, 0);
            assert_eq!(
                outside_info.dwFileAttributes
                    & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT),
                0
            );
            assert_eq!(outside_info.nNumberOfLinks, 1);
            assert_eq!(fs::read(&outside_path).unwrap(), OUTSIDE_CANARY);
            Some(assert_file_symlink(&replacement, &outside_path))
        } else {
            fs::write(&outside_path, OUTSIDE_CANARY).unwrap();
            None
        };
        let mut checked = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&checked_path)
            .unwrap();
        checked.write_all(b"checked object").unwrap();
        drop(checked);
        let canonical = fs::canonicalize(&checked_path).unwrap();

        fs::remove_file(&checked_path).unwrap();
        if let Some(identity) = prepared_identity {
            let (parent, _) = fixture_metadata(slot).unwrap();
            assert_eq!(
                identity.0, parent.dwVolumeSerialNumber,
                "rename must stay on one volume"
            );
            fs::rename(&replacement, &checked_path).unwrap();
            assert_eq!(assert_file_symlink(&checked_path, &outside_path), identity);
        } else {
            symlink_file(&outside_path, &checked_path).unwrap_or_else(|error| {
                panic!(
                    "Windows symlink privilege is required for this test (enable Developer Mode or SeCreateSymbolicLinkPrivilege): {error}"
                )
            });
            assert_file_symlink(&checked_path, &outside_path);
        }
        // Prove this is the application's path denial, not an unreadable fixture.
        assert_eq!(fs::read(&checked_path).unwrap(), OUTSIDE_CANARY);

        let error = open(&canonical, false).expect_err("replaced symlink must fail pinned open");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "refused Windows reparse point during pinned open"
        );
        assert_eq!(fs::read(&outside_path).unwrap(), OUTSIDE_CANARY);
        if prepared.is_some() {
            let executable = std::env::current_exe().unwrap();
            let result = serde_json::json!({
                "schema": "modelwarden.wrapper-file-symlink.consumer.v1",
                "status": "PASS",
                "slot": slot,
                "pid": std::process::id(),
                "executable": executable,
                "reparse_tag": IO_REPARSE_TAG_SYMLINK,
                "original_canonical": canonical,
                "target_canonical": fs::canonicalize(&outside_path).unwrap(),
                "raw_canary_read": true,
                "exact_path_denial": true,
                "canary_unchanged": true,
            });
            let mut receipt = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(slot.join("consumer-completed.json"))
                .unwrap();
            serde_json::to_writer(&mut receipt, &result).unwrap();
            receipt.sync_all().unwrap();
        }
    }
}
