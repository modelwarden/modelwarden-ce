#![cfg(unix)]

#[allow(dead_code)]
#[path = "../src/package_paths.rs"]
mod package_paths;

// The directly included module's native public entrypoint still delegates to
// the real library checker, including effective-root and Darwin restrictions.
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

// The production module uses the native FD query. Its cfg(test) fixture entry
// points let Linux exercise the actual nofollow/retention/mkdirat algorithm.
#[allow(dead_code)]
#[path = "../src/background/macos/path_security.rs"]
mod path_security;

use mw_core::sensitive_file::macos_acl::MacosAclSnapshot;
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

fn read_or_deny(principal: u8, deny: bool) -> MacosAclSnapshot {
    let mut bytes = vec![0u8; 44];
    bytes[..4].copy_from_slice(&0x012c_c16du32.to_be_bytes());
    bytes[36..40].copy_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&[principal; 16]);
    bytes.extend_from_slice(&(if deny { 2u32 } else { 1u32 }).to_be_bytes());
    bytes.extend_from_slice(&(if deny { 1u32 << 4 } else { 1u32 << 1 }).to_be_bytes());
    MacosAclSnapshot::from_export_bytes(&bytes).unwrap()
}

#[test]
fn deny_delete_and_read_only_acl_are_accepted_without_repair() {
    let (_temporary, root) = fixture();
    let action = Cell::new(false);
    path_security::fixture_with_directory(&root, &|_| Ok(read_or_deny(9, true)), || {
        action.set(true);
        Ok(())
    })
    .unwrap();
    assert!(action.get());
    path_security::fixture_with_directory(&root, &|_| Ok(read_or_deny(9, false)), || Ok(()))
        .unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
}

#[test]
fn query_failure_refuses_before_the_action_and_is_not_absence() {
    let (_temporary, root) = fixture();
    let called = Cell::new(false);
    let error = path_security::fixture_with_directory(
        &root,
        &|_| Err(io::Error::other("native ACL query failed")),
        || {
            called.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("query failed"));
    assert!(!called.get());
}

#[test]
fn unsafe_foreign_mutation_fact_never_reaches_the_action() {
    let (_temporary, root) = fixture();
    let mut bytes = read_or_deny(9, false).security_bytes().to_vec();
    bytes[64..68].copy_from_slice(&(1u32 << 12).to_be_bytes());
    let facts = MacosAclSnapshot::from_export_bytes(&bytes).unwrap();
    let called = Cell::new(false);
    assert!(
        path_security::fixture_with_directory(&root, &|_| Ok(facts.clone()), || {
            called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!called.get());
}

#[test]
fn retained_parent_replacement_is_refused_after_action() {
    let (_temporary, root) = fixture();
    let parent = root.join("Library");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let saved = root.join("original-library");
    let error = path_security::fixture_with_directory(&parent, &absent, || {
        fs::rename(&parent, &saved)?;
        fs::create_dir(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("placement"));
    assert!(saved.is_dir());
    assert!(parent.is_dir());
}

#[test]
fn action_primary_error_survives_retained_placement_failure() {
    let (_temporary, root) = fixture();
    let held = root.join("held");
    fs::create_dir(&held).unwrap();
    fs::set_permissions(&held, fs::Permissions::from_mode(0o700)).unwrap();
    let error = path_security::fixture_with_directory(&held, &absent, || {
        fs::rename(&held, root.join("old"))?;
        fs::create_dir(&held)?;
        fs::set_permissions(&held, fs::Permissions::from_mode(0o700))?;
        Err::<(), _>(io::Error::new(
            io::ErrorKind::InvalidData,
            "primary readback failure",
        ))
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("primary readback failure"));
    assert!(error.to_string().contains("revalidation also failed"));
}

#[test]
fn changed_harmless_acl_is_still_a_changed_retained_snapshot() {
    let (_temporary, root) = fixture();
    let altered = Cell::new(false);
    let query = |_: &File| Ok(read_or_deny(if altered.get() { 8 } else { 9 }, false));
    let error = path_security::fixture_with_directory(&root, &query, || {
        altered.set(true);
        Ok(())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("changed"));
}

#[test]
fn mode_change_during_acl_query_and_symlink_component_are_refused() {
    let (_temporary, root) = fixture();
    let inode = fs::metadata(&root).unwrap().ino();
    let changed = Cell::new(false);
    let called = Cell::new(false);
    let query = |file: &File| {
        if file.metadata()?.ino() == inode && !changed.replace(true) {
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        absent(file)
    };
    assert!(
        path_security::fixture_with_directory(&root, &query, || {
            called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!called.get());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = root.join("alias");
    symlink(&root, &alias).unwrap();
    assert!(path_security::fixture_with_directory(&alias, &absent, || Ok(())).is_err());
}

#[test]
fn missing_fixed_directories_created_relative_to_held_parent_without_chmod_of_existing_entries() {
    let (_temporary, root) = fixture();
    path_security::fixture_create_directories(&root, Path::new("Library/LaunchAgents"), &absent)
        .unwrap();
    for relative in ["Library", "Library/LaunchAgents"] {
        assert_eq!(
            fs::metadata(root.join(relative)).unwrap().mode() & 0o777,
            0o700
        );
    }
    let existing = root.join("Library");
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        path_security::fixture_create_directories(&root, Path::new("Library/Logs"), &absent)
            .is_err()
    );
    assert_eq!(fs::metadata(existing).unwrap().mode() & 0o777, 0o777);
    assert!(!root.join("Library/Logs").exists());
}

#[test]
fn unsafe_new_child_acl_refuses_and_is_not_repaired() {
    let (_temporary, root) = fixture();
    let query = |file: &File| {
        if file.metadata()?.ino() == fs::metadata(&root)?.ino() {
            return absent(file);
        }
        let mut bytes = read_or_deny(9, false).security_bytes().to_vec();
        bytes[64..68].copy_from_slice(&(1u32 << 12).to_be_bytes());
        MacosAclSnapshot::from_export_bytes(&bytes)
    };
    // Apply this failure only to the own-created leaf, not to system ancestors.
    let leaf_inode = Cell::new(None);
    let bounded_query = |file: &File| {
        let leaf = root.join("Library");
        if leaf.exists() {
            leaf_inode.set(Some(fs::metadata(leaf)?.ino()));
        }
        if leaf_inode.get() == Some(file.metadata()?.ino()) {
            query(file)
        } else {
            absent(file)
        }
    };
    assert!(
        path_security::fixture_create_directories(
            &root,
            Path::new("Library/LaunchAgents"),
            &bounded_query
        )
        .is_err()
    );
    assert!(root.join("Library").is_dir());
    assert!(!root.join("Library/LaunchAgents").exists());
}

#[test]
fn traversal_and_non_directory_children_never_create_an_unrelated_entry() {
    let (_temporary, root) = fixture();
    fs::write(root.join("Library"), b"fixture").unwrap();
    assert!(
        path_security::fixture_create_directories(&root, Path::new("Library/Logs"), &absent)
            .is_err()
    );
    assert!(
        path_security::fixture_create_directories(&root, Path::new("../outside"), &absent).is_err()
    );
    assert_eq!(fs::read(root.join("Library")).unwrap(), b"fixture");
}
