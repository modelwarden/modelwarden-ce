//! Local filesystem case-insensitivity detection for deny-side policy checks (Bug 8).
//!
//! Kept in a dedicated module outside [`crate::credential_paths`] so remote
//! text-only guards never touch the proxy host's local disk.

use std::path::Path;

use crate::credential_paths::{DenyFold, deny_fold_for_path_lexical};

/// Determine the deny-side fold for a path on the **local** host filesystem.
///
/// - On Windows: [`DenyFold::NtfsUpcase`].
/// - On macOS: [`DenyFold::UnicodeCaseless`].
/// - On Linux: checks lexical WSL automount paths (`/mnt/<drive>`), then probes
///   the nearest existing ancestor's filesystem type (`statfs`) for case-insensitive
///   mounts (exFAT, FAT/vfat, SMB/CIFS, NTFS/ntfs3, WSL 9p/drvfs) and ext4/f2fs
///   `FS_CASEFOLD_FL` directory flags.
///
/// Deny-side only: over-matching only refuses more; never use for allow-side containment.
pub fn deny_fold_for_local_path(path: &Path) -> DenyFold {
    let lexical = deny_fold_for_path_lexical(path);
    #[cfg(not(target_os = "linux"))]
    {
        lexical
    }
    #[cfg(target_os = "linux")]
    {
        if lexical != DenyFold::Exact {
            return lexical;
        }
        linux_mount_deny_fold(path)
    }
}

#[cfg(target_os = "linux")]
fn linux_mount_deny_fold(path: &Path) -> DenyFold {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Known Linux `statfs.f_type` constants for case-insensitive filesystems.
    const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
    const EXFAT_SUPER_MAGIC: i64 = 0x2011_bab0;
    const SMB_SUPER_MAGIC: i64 = 0x517b;
    const SMB2_SUPER_MAGIC: i64 = 0xfe53_4d42;
    const CIFS_SUPER_MAGIC: i64 = 0xff53_4d42;
    const V9FS_MAGIC: i64 = 0x0102_1997;
    const NTFS_SB_MAGIC: i64 = 0x5346_544e;
    const NTFS3_SUPER_MAGIC: i64 = 0x7366_746e;
    const EXT4_SUPER_MAGIC: i64 = 0xef53;
    const F2FS_SUPER_MAGIC: i64 = 0xf2f5_2010;
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    const HFS_SUPER_MAGIC: i64 = 0x4244;
    const HFSPLUS_SUPER_MAGIC: i64 = 0x482b;
    const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;

    // Walk up to the nearest existing ancestor so non-existent leaf paths on
    // case-insensitive mounts are still detected.
    for ancestor in path.ancestors() {
        let bytes = ancestor.as_os_str().as_bytes();
        if bytes.is_empty() {
            continue;
        }
        let Ok(cpath) = CString::new(bytes) else {
            return DenyFold::Exact;
        };
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `cpath` is NUL-terminated and `st` is valid writable storage.
        if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
            continue;
        }
        let f_type = st.f_type as i64;
        if matches!(f_type, HFS_SUPER_MAGIC | HFSPLUS_SUPER_MAGIC) {
            return DenyFold::UnicodeCaseless;
        }
        if matches!(
            f_type,
            MSDOS_SUPER_MAGIC
                | EXFAT_SUPER_MAGIC
                | SMB_SUPER_MAGIC
                | SMB2_SUPER_MAGIC
                | CIFS_SUPER_MAGIC
                | V9FS_MAGIC
                | NTFS_SB_MAGIC
                | NTFS3_SUPER_MAGIC
                | FUSE_SUPER_MAGIC
                | OVERLAYFS_SUPER_MAGIC
        ) {
            return DenyFold::NtfsUpcase;
        }
        if matches!(f_type, EXT4_SUPER_MAGIC | F2FS_SUPER_MAGIC | TMPFS_MAGIC)
            && ancestor_has_casefold_flag(ancestor)
        {
            return DenyFold::UnicodeCaseless;
        }
        break;
    }
    DenyFold::Exact
}

#[cfg(target_os = "linux")]
const fn fs_ioc_getflags() -> libc::c_ulong {
    #[cfg(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))]
    const IOC_READ: libc::c_ulong = 2 << 29;
    #[cfg(not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )))]
    const IOC_READ: libc::c_ulong = 2 << 30;
    IOC_READ
        | ((std::mem::size_of::<libc::c_long>() as libc::c_ulong) << 16)
        | ((b'f' as libc::c_ulong) << 8)
        | 1
}

#[cfg(target_os = "linux")]
fn ancestor_has_casefold_flag(start: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Linux `FS_IOC_GETFLAGS` (`_IOR('f', 1, long)`) and `FS_CASEFOLD_FL`.
    const FS_IOC_GETFLAGS: libc::c_ulong = fs_ioc_getflags();
    const FS_CASEFOLD_FL: libc::c_long = 0x4000_0000;

    // Check the nearest few directory ancestors (bounded to avoid excessive syscalls).
    for dir in start.ancestors().take(16) {
        let bytes = dir.as_os_str().as_bytes();
        let Ok(cpath) = CString::new(bytes) else {
            continue;
        };
        // SAFETY: open directory non-blocking without following symlinks.
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            continue;
        }
        let mut flags: libc::c_long = 0;
        // SAFETY: `fd` is an open directory descriptor and `flags` is writable `c_long`.
        let rc = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut flags) };
        let ioctl_errno = if rc != 0 {
            std::io::Error::last_os_error().raw_os_error()
        } else {
            None
        };
        unsafe { libc::close(fd) };
        if rc == 0 && (flags & FS_CASEFOLD_FL) != 0 {
            return true;
        }
        // R21-05: Fail closed (conservative deny-side overmatch) when ioctl fails
        // for a reason other than "flags unsupported on this filesystem".
        if rc != 0
            && !matches!(
                ioctl_errno,
                Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL)
            )
        {
            return true;
        }
    }
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn fs_ioc_getflags_matches_arch_long_width() {
        let size = (std::mem::size_of::<libc::c_long>() as libc::c_ulong) << 16;
        assert_eq!(fs_ioc_getflags() & (0xff << 16), size);
        assert_eq!(fs_ioc_getflags() & 0xffff, 0x6601);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(fs_ioc_getflags(), 0x8008_6601);
        #[cfg(any(target_arch = "x86", target_arch = "arm"))]
        assert_eq!(fs_ioc_getflags(), 0x8004_6601);
    }
}
