#![cfg(unix)]

// Linux fixtures exercise the actual retained direct-child traversal with
// synthetic ACL facts. They do not establish Darwin link-FD ACL support.
#[allow(dead_code)]
#[path = "../src/package_paths.rs"]
mod package_paths;

// Native delegation for the directly included pure table/public entrypoint.
// It calls the actual library's root-only checker, never a fake success path.
#[cfg(target_os = "macos")]
mod background {
    pub(crate) fn check_package_paths(
        phase: crate::package_paths::PackagePathPhase,
    ) -> std::io::Result<()> {
        use crate::package_paths::PackagePathPhase as Local;
        use mw_proxy::package_paths::PackagePathPhase as Native;
        mw_proxy::package_paths::check(match phase {
            Local::Preinstall => Native::Preinstall,
            Local::Postinstall => Native::Postinstall,
            Local::Preremove => Native::Preremove,
            Local::Postremove => Native::Postremove,
        })
    }
}
#[allow(dead_code)]
#[path = "../src/background/macos/path_security.rs"]
mod path_security;

use mw_core::sensitive_file::macos_acl::MacosAclSnapshot;
use package_paths::{EntryKind, Presence};
use std::{
    cell::Cell,
    fs::{self, File},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    (temporary, root)
}

fn absent(_: &File) -> io::Result<MacosAclSnapshot> {
    MacosAclSnapshot::from_export_bytes(&[])
}

fn acl(deny: bool, rights: u32) -> MacosAclSnapshot {
    let mut bytes = vec![0_u8; 44];
    bytes[..4].copy_from_slice(&0x012c_c16d_u32.to_be_bytes());
    bytes[36..40].copy_from_slice(&1_u32.to_be_bytes());
    bytes.extend_from_slice(&[9_u8; 16]);
    bytes.extend_from_slice(&(if deny { 2_u32 } else { 1_u32 }).to_be_bytes());
    bytes.extend_from_slice(&rights.to_be_bytes());
    MacosAclSnapshot::from_export_bytes(&bytes).unwrap()
}

fn regular(root: &Path, name: &str) -> PathBuf {
    let file = root.join(name);
    fs::write(&file, b"fixture").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    file
}

fn one<T>(
    root: &Path,
    relative: &str,
    kind: EntryKind,
    presence: Presence,
    query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    path_security::fixture_with_package_entries(
        root,
        &[(Path::new(relative), kind, presence)],
        query,
        action,
    )
}

#[test]
fn optional_missing_prefix_and_final_leaf_are_retained_without_creation() {
    let (_temporary, root) = fixture();
    for name in ["missing/child/payload", "missing-leaf"] {
        one(
            &root,
            name,
            EntryKind::SharedRegular,
            Presence::Optional,
            &absent,
            || Ok(()),
        )
        .unwrap();
        assert!(!root.join(name).exists());
    }
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}

#[test]
fn missing_prefix_appearance_is_not_an_optional_success() {
    let (_temporary, root) = fixture();
    let error = one(
        &root,
        "missing/child/payload",
        EntryKind::SharedRegular,
        Presence::Optional,
        &absent,
        || {
            fs::create_dir(root.join("missing"))?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("appeared"));
}

#[test]
fn absence_readback_refuses_a_new_dangling_symlink() {
    let (_temporary, root) = fixture();
    let error = one(
        &root,
        "leaf",
        EntryKind::PublicLink,
        Presence::Absent,
        &absent,
        || {
            symlink(package_paths::PUBLIC_LINK_TARGET, root.join("leaf"))?;
            Ok(())
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("appeared"));
    assert!(
        fs::symlink_metadata(root.join("leaf"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn required_missing_and_forbidden_existing_objects_refuse_before_action() {
    let (_temporary, root) = fixture();
    let called = Cell::new(false);
    assert!(
        one(
            &root,
            "missing/leaf",
            EntryKind::SharedRegular,
            Presence::Required,
            &absent,
            || {
                called.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    regular(&root, "payload");
    assert!(
        one(
            &root,
            "payload",
            EntryKind::SharedRegular,
            Presence::Absent,
            &absent,
            || {
                called.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link")).unwrap();
    assert!(
        one(
            &root,
            "link",
            EntryKind::PublicLink,
            Presence::Absent,
            &absent,
            || {
                called.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    assert!(!called.get());
}

#[test]
fn typed_acl_enoent_is_an_error_not_optional_absence() {
    let (_temporary, root) = fixture();
    let file = regular(&root, "payload");
    let identity = fs::metadata(&file).unwrap().ino();
    let called = Cell::new(false);
    let query = |file: &File| {
        if file.metadata()?.ino() == identity {
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        } else {
            absent(file)
        }
    };
    let error = one(
        &root,
        "payload",
        EntryKind::SharedRegular,
        Presence::Optional,
        &query,
        || {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
    assert!(!called.get());
}

#[test]
fn intermediate_symlink_and_foreign_mutation_refuse_before_action() {
    let (_temporary, root) = fixture();
    symlink(&root, root.join("alias")).unwrap();
    let called = Cell::new(false);
    assert!(
        one(
            &root,
            "alias/payload",
            EntryKind::SharedRegular,
            Presence::Optional,
            &absent,
            || {
                called.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    let hostile = acl(false, 1 << 12);
    assert!(
        one(
            &root,
            "missing",
            EntryKind::SharedRegular,
            Presence::Optional,
            &|_| Ok(hostile.clone()),
            || {
                called.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    assert!(!called.get());
}

#[test]
fn harmless_directory_acl_is_preserved_but_snapshot_drift_refuses() {
    let (_temporary, root) = fixture();
    one(
        &root,
        "missing",
        EntryKind::SharedRegular,
        Presence::Optional,
        &|_| Ok(acl(true, 1 << 4)),
        || Ok(()),
    )
    .unwrap();
    let altered = Cell::new(false);
    let query = |_: &File| Ok(acl(true, if altered.get() { 1 << 6 } else { 1 << 4 }));
    assert!(
        one(
            &root,
            "missing",
            EntryKind::SharedRegular,
            Presence::Optional,
            &query,
            || {
                altered.set(true);
                Ok(())
            }
        )
        .is_err()
    );
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
}

#[test]
fn retained_parent_replacement_and_primary_error_are_both_reported() {
    let (_temporary, root) = fixture();
    fs::create_dir(root.join("prefix")).unwrap();
    fs::set_permissions(root.join("prefix"), fs::Permissions::from_mode(0o700)).unwrap();
    let error = one(
        &root,
        "prefix/missing",
        EntryKind::SharedRegular,
        Presence::Optional,
        &absent,
        || {
            fs::rename(root.join("prefix"), root.join("saved"))?;
            fs::create_dir(root.join("prefix"))?;
            Err::<(), _>(io::Error::new(
                io::ErrorKind::InvalidData,
                "primary fixture failure",
            ))
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("primary fixture failure"));
    assert!(error.to_string().contains("revalidation also failed"));
}

#[test]
fn all_entries_remain_retained_through_final_cross_entry_readback() {
    let (_temporary, root) = fixture();
    regular(&root, "first");
    regular(&root, "second");
    let entries = [
        (
            Path::new("first"),
            EntryKind::SharedRegular,
            Presence::Required,
        ),
        (
            Path::new("second"),
            EntryKind::SharedRegular,
            Presence::Required,
        ),
    ];
    let error = path_security::fixture_with_package_entries(&root, &entries, &absent, || {
        fs::rename(root.join("first"), root.join("saved"))?;
        regular(&root, "first");
        Ok(())
    })
    .unwrap_err();
    assert!(error.to_string().contains("placement") || error.to_string().contains("changed"));
}

#[test]
fn private_authorization_accepts_only_private_single_link_no_acl_leaf() {
    let (_temporary, root) = fixture();
    let file = regular(&root, "authorization");
    one(
        &root,
        "authorization",
        EntryKind::PrivateAuthorization,
        Presence::Optional,
        &absent,
        || Ok(()),
    )
    .unwrap();
    fs::hard_link(&file, root.join("extra-link")).unwrap();
    assert!(
        one(
            &root,
            "authorization",
            EntryKind::PrivateAuthorization,
            Presence::Optional,
            &absent,
            || Ok(())
        )
        .is_err()
    );
    fs::remove_file(root.join("extra-link")).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        one(
            &root,
            "authorization",
            EntryKind::PrivateAuthorization,
            Presence::Optional,
            &absent,
            || Ok(())
        )
        .is_err()
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let inode = fs::metadata(&file).unwrap().ino();
    let query = |held: &File| {
        if held.metadata()?.ino() == inode {
            Ok(acl(true, 1 << 4))
        } else {
            absent(held)
        }
    };
    assert!(
        one(
            &root,
            "authorization",
            EntryKind::PrivateAuthorization,
            Presence::Optional,
            &query,
            || Ok(())
        )
        .is_err()
    );
    let mut explicit_empty = vec![0_u8; 44];
    explicit_empty[..4].copy_from_slice(&0x012c_c16d_u32.to_be_bytes());
    let query = |held: &File| {
        if held.metadata()?.ino() == inode {
            MacosAclSnapshot::from_export_bytes(&explicit_empty)
        } else {
            absent(held)
        }
    };
    assert!(
        one(
            &root,
            "authorization",
            EntryKind::PrivateAuthorization,
            Presence::Optional,
            &query,
            || Ok(())
        )
        .is_err()
    );
}

#[test]
fn retained_regular_content_metadata_change_is_not_complete() {
    let (_temporary, root) = fixture();
    regular(&root, "payload");
    assert!(
        one(
            &root,
            "payload",
            EntryKind::SharedRegular,
            Presence::Required,
            &absent,
            || {
                fs::write(root.join("payload"), b"changed-length-payload")?;
                Ok(())
            }
        )
        .is_err()
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn link_object_and_exact_fixed_target_are_checked_without_following_it() {
    let (_temporary, root) = fixture();
    symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link")).unwrap();
    one(
        &root,
        "link",
        EntryKind::PublicLink,
        Presence::Required,
        &absent,
        || Ok(()),
    )
    .unwrap();
    fs::remove_file(root.join("link")).unwrap();
    symlink("/different-target", root.join("link")).unwrap();
    assert!(
        one(
            &root,
            "link",
            EntryKind::PublicLink,
            Presence::Optional,
            &absent,
            || Ok(())
        )
        .is_err()
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn link_acl_query_failure_refuses_instead_of_following_or_assuming_no_acl() {
    let (_temporary, root) = fixture();
    symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link")).unwrap();
    let query = |held: &File| {
        if held.metadata()?.file_type().is_symlink() {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "link FD ACL unavailable",
            ))
        } else {
            absent(held)
        }
    };
    let called = Cell::new(false);
    let error = one(
        &root,
        "link",
        EntryKind::PublicLink,
        Presence::Optional,
        &query,
        || {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(!called.get());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn identical_text_link_replacement_still_refuses_retained_identity() {
    let (_temporary, root) = fixture();
    symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link")).unwrap();
    assert!(
        one(
            &root,
            "link",
            EntryKind::PublicLink,
            Presence::Required,
            &absent,
            || {
                fs::rename(root.join("link"), root.join("original"))?;
                symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link"))?;
                Ok(())
            }
        )
        .is_err()
    );
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires separate native Darwin link-FD ACL qualification; no existing package paths are touched"]
fn native_owned_link_object_acl_query_and_readback() {
    let (_temporary, root) = fixture();
    symlink(package_paths::PUBLIC_LINK_TARGET, root.join("link")).unwrap();
    one(
        &root,
        "link",
        EntryKind::PublicLink,
        Presence::Required,
        &MacosAclSnapshot::query_fd,
        || Ok(()),
    )
    .unwrap();
}
