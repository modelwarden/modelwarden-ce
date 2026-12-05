use mw_core::sensitive_file::macos_acl::{MacosAclRole, MacosAclSnapshot};
use std::io;

fn export(entries: &[([u8; 16], u32, u32)]) -> Vec<u8> {
    let mut bytes = vec![0u8; 44];
    bytes[..4].copy_from_slice(&0x012c_c16du32.to_be_bytes());
    bytes[36..40].copy_from_slice(&(entries.len() as u32).to_be_bytes());
    for (uuid, flags, rights) in entries {
        bytes.extend_from_slice(uuid);
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(&rights.to_be_bytes());
    }
    bytes
}

#[test]
fn public_ancestor_policy_preserves_default_deny_and_read_acl_bytes() {
    let bytes = export(&[
        ([7; 16], 2, 1 << 4),
        ([8; 16], 1, (1 << 1) | (1 << 3) | (1 << 11)),
    ]);
    let snapshot = MacosAclSnapshot::from_export_bytes(&bytes).unwrap();
    assert_eq!(snapshot.entry_count(), 2);
    assert_eq!(snapshot.security_bytes(), bytes);
    snapshot.validate_role(MacosAclRole::RootShared).unwrap();
    snapshot.validate_role(MacosAclRole::CurrentUser).unwrap();
}

#[test]
fn public_decoder_does_not_erase_unknown_rights_or_deferred_inheritance() {
    let malformed = export(&[([8; 16], 1, 1 << 31)]);
    assert_eq!(
        MacosAclSnapshot::from_export_bytes(&malformed)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut deferred = export(&[]);
    deferred[40..44].copy_from_slice(&(1u32 << 16).to_be_bytes());
    assert_eq!(
        MacosAclSnapshot::from_export_bytes(&deferred)
            .unwrap()
            .validate_role(MacosAclRole::CurrentUser)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        ffi::{CString, c_char, c_int, c_void},
        fs::{self, File, OpenOptions},
        os::{
            fd::AsRawFd,
            unix::fs::{OpenOptionsExt, PermissionsExt},
        },
        path::Path,
    };

    unsafe extern "C" {
        fn acl_from_text(text: *const c_char) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_int) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }

    struct OwnAclCleanup {
        file: File,
        cleared: bool,
    }

    impl OwnAclCleanup {
        fn install(path: &Path, text: &str) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            let guard = Self {
                file,
                cleared: false,
            };
            replace_owned_acl(&guard.file, text)?;
            Ok(guard)
        }

        fn clear_checked(&mut self) -> io::Result<()> {
            // acl_delete_fd_np is unsupported on Darwin. Replace all fixture
            // entries with a valid empty ACL through the same retained FD.
            replace_owned_acl(&self.file, "!#acl 1\n")?;
            if MacosAclSnapshot::query_fd(&self.file)?.entry_count() != 0 {
                return Err(io::Error::other(
                    "own fixture ACL entries remain after cleanup",
                ));
            }
            self.cleared = true;
            Ok(())
        }
    }

    impl Drop for OwnAclCleanup {
        fn drop(&mut self) {
            if !self.cleared {
                // This runs before TempDir even when an assertion unwinds.
                // A cleanup failure is reported without replacing the primary
                // panic. Normal completion always calls clear_checked itself.
                if let Err(error) = self.clear_checked() {
                    eprintln!("owned Darwin ACL fixture cleanup failed: {error}");
                }
            }
        }
    }

    fn replace_owned_acl(file: &File, text: &str) -> io::Result<()> {
        let text = CString::new(text)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "fixture ACL contains NUL"))?;
        // SAFETY: fixed text and a live own-fixture FD; never an existing
        // customer, system, account, or service path.
        let acl = unsafe { acl_from_text(text.as_ptr()) };
        if acl.is_null() {
            return Err(io::Error::last_os_error());
        }
        let set = unsafe { acl_set_fd_np(file.as_raw_fd(), acl, 0x100) };
        let primary = (set != 0).then(io::Error::last_os_error);
        let free = unsafe { acl_free(acl) };
        let secondary = (free != 0).then(io::Error::last_os_error);
        match (primary, secondary) {
            (Some(primary), Some(secondary)) => Err(io::Error::new(
                primary.kind(),
                format!("{primary}; fixture ACL free also failed: {secondary}"),
            )),
            (Some(primary), None) => Err(primary),
            (None, Some(secondary)) => Err(secondary),
            (None, None) => Ok(()),
        }
    }

    #[test]
    fn actual_core_call_chain_allows_harmless_ancestor_acl_but_keeps_leaf_and_private_directory_strict()
     {
        let temporary = tempfile::tempdir().unwrap();
        // Darwin's ordinary temporary pathname can contain /var aliases;
        // only the already created own fixture is canonicalized here.
        let root = temporary.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let library = root.join("Library");
        fs::create_dir(&library).unwrap();
        fs::set_permissions(&library, fs::Permissions::from_mode(0o700)).unwrap();
        let mut library_acl = OwnAclCleanup::install(&library, "!#acl 1\ngroup::everyone::deny:delete\ngroup::everyone::allow:read,readattr,readsecurity\n").unwrap();
        let file = library.join("config.json");
        mw_core::sensitive_file::write_protected_file_sync(&file, b"{}").unwrap();
        let protected = mw_core::sensitive_file::open_protected_file(
            &file,
            mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
        )
        .unwrap();
        assert!(
            !MacosAclSnapshot::query_fd(protected.file())
                .unwrap()
                .is_present()
        );
        let mut file_acl =
            OwnAclCleanup::install(&file, "!#acl 1\ngroup::everyone::allow:read\n").unwrap();
        assert!(
            mw_core::sensitive_file::open_protected_file(
                &file,
                mw_core::sensitive_file::ProtectedFileAccess::ReadOnly
            )
            .is_err()
        );
        assert!(
            mw_core::sensitive_file::create_private_directory(&library).is_err(),
            "explicit private directory still refuses even harmless ACLs"
        );
        file_acl
            .clear_checked()
            .expect("clear own leaf ACL entries");
        library_acl
            .clear_checked()
            .expect("clear own deny-delete directory ACL entries");
    }

    #[test]
    fn actual_core_ancestor_refuses_foreign_mutation_before_read_or_write() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = root.join("Library");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let file = directory.join("config.json");
        mw_core::sensitive_file::write_protected_file_sync(&file, b"old").unwrap();
        let mut directory_acl = OwnAclCleanup::install(
            &directory,
            "!#acl 1\ngroup::everyone::allow:writesecurity\n",
        )
        .unwrap();
        let facts = MacosAclSnapshot::query_fd(&File::open(&directory).unwrap()).unwrap();
        assert_eq!(
            facts
                .validate_role(MacosAclRole::CurrentUser)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(
            mw_core::sensitive_file::open_protected_file(
                &file,
                mw_core::sensitive_file::ProtectedFileAccess::ReadOnly
            )
            .is_err()
        );
        assert!(mw_core::sensitive_file::write_protected_file_sync(&file, b"new").is_err());
        assert_eq!(fs::read(&file).unwrap(), b"old");
        directory_acl
            .clear_checked()
            .expect("clear own foreign-mutation directory ACL entries");
    }
}
