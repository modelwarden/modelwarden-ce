use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[cfg(windows)]
use mw_core::sensitive_file::legacy_storage_directory_entries;
use mw_core::sensitive_file::{
    LegacyStorageKind, ProtectedFileAccess, apply_legacy_storage_repair, create_private_directory,
    open_legacy_storage_child, open_legacy_storage_path, open_protected_file,
    open_protected_file_for_append, remove_protected_file, remove_protected_file_if_identity,
    security_metadata_fingerprint, sync_protected_parent_async, write_protected_file_sync,
    write_sensitive_file_async, write_sensitive_file_sync,
};
use tempfile::TempDir as RawTempDir;

struct TempDir {
    _owner: RawTempDir,
    path: PathBuf,
}

impl TempDir {
    fn new() -> std::io::Result<Self> {
        let owner = RawTempDir::new()?;
        #[cfg(unix)]
        fs::set_permissions(owner.path(), fs::Permissions::from_mode(0o700))?;
        let path = owner.path().join("protected-test-data");
        create_private_directory(&path)?;
        Ok(Self {
            _owner: owner,
            path,
        })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn file_mode(path: &std::path::Path) -> u32 {
    fs::metadata(path)
        .expect("metadata for mode check")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn assert_mode_0600(path: &std::path::Path) {
    let mode = file_mode(path);
    assert_eq!(
        mode,
        0o600,
        "expected 0600 on {} but got {:o}",
        path.display(),
        mode
    );
}

/// Create a file with 0664 permissions and return its path.
#[cfg(unix)]
fn create_permissive_file(dir: &TempDir, name: &str, content: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(file_mode(&path), 0o664, "precondition: 0664");
    path
}

/// Unique content for each test to avoid accidental passes.
fn content_for(tag: &str) -> Vec<u8> {
    format!("{{\"secret\":\"{tag}-{}\"}}", uuid::Uuid::new_v4()).into_bytes()
}

#[test]
fn protected_file_contract_creates_private_directory_and_returns_stable_handle_identity() {
    let parent = TempDir::new().unwrap();
    let private_dir = parent.path().join("private");
    create_private_directory(&private_dir).expect("create protected directory");

    #[cfg(unix)]
    assert_eq!(file_mode(&private_dir), 0o700);

    let destination = private_dir.join("state.json");
    let content = content_for("protected_contract");
    write_protected_file_sync(&destination, &content).expect("atomic protected write");

    #[cfg(unix)]
    assert_mode_0600(&destination);

    let opened = open_protected_file(&destination, ProtectedFileAccess::ReadOnly)
        .expect("open protected regular file");
    assert_eq!(
        opened.identity().final_path(),
        &fs::canonicalize(&destination).unwrap()
    );
    assert_eq!(
        opened.fingerprint(),
        security_metadata_fingerprint(&destination).expect("fingerprint current file")
    );
    assert_eq!(fs::read(&destination).unwrap(), content);
    for access in [
        ProtectedFileAccess::ReadOnly,
        ProtectedFileAccess::ReadWrite,
    ] {
        let checked =
            open_protected_file(&destination, access).expect("permitted current-user access");
        assert_eq!(checked.identity(), opened.identity());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o400)).unwrap();
        let changed = security_metadata_fingerprint(&destination).unwrap();
        assert_ne!(opened.fingerprint(), changed);
    }
}

#[test]
fn protected_replace_failure_preserves_old_bytes_and_reports_no_replace() {
    let parent = TempDir::new().unwrap();
    let private_dir = parent.path().join("private");
    create_private_directory(&private_dir).expect("create protected directory");
    let destination = private_dir.join("occupied");
    fs::create_dir(&destination).unwrap();
    let old_path = destination.join("old-bytes");
    fs::write(&old_path, b"old bytes survive").unwrap();

    let error = write_protected_file_sync(&destination, b"replacement")
        .expect_err("a regular temp must not replace a directory");
    assert!(!error.was_replaced());
    assert_eq!(fs::read(&old_path).unwrap(), b"old bytes survive");
}

#[test]
fn protected_delete_checks_identity_and_is_idempotent() {
    let parent = TempDir::new().unwrap();
    let destination = parent.path().join("delete.json");
    write_protected_file_sync(&destination, b"delete me").unwrap();
    let identity = open_protected_file(&destination, ProtectedFileAccess::ReadWrite)
        .unwrap()
        .identity()
        .clone();

    assert!(remove_protected_file_if_identity(&destination, &identity).unwrap());
    assert!(!destination.exists());
    assert!(
        fs::read_dir(parent.path())
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".modelwarden-delete-"))
    );
    assert!(!remove_protected_file(&destination).unwrap());
    let missing_parent = parent.path().join("missing").join("target");
    assert!(!remove_protected_file(&missing_parent).unwrap());
}

#[test]
fn protected_delete_rejects_replaced_identity() {
    let parent = TempDir::new().unwrap();
    let destination = parent.path().join("identity.json");
    write_protected_file_sync(&destination, b"original").unwrap();
    let identity = open_protected_file(&destination, ProtectedFileAccess::ReadWrite)
        .unwrap()
        .identity()
        .clone();
    write_protected_file_sync(&destination, b"replacement").unwrap();

    let error = remove_protected_file_if_identity(&destination, &identity)
        .expect_err("replacement must fail closed");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&destination).unwrap(), b"replacement");
}

#[cfg(unix)]
#[test]
fn unix_protected_delete_uses_no_replace_quarantine_contract() {
    let source = include_str!("../src/sensitive_file/protected/unix.rs");

    // The public basename must be moved atomically before the backend opens
    // and validates the quarantine inode. These source guards keep the
    // platform-specific no-overwrite primitive and fail-closed restoration
    // from regressing to check-then-unlink by name.
    assert!(source.contains("fn quarantine_entry"));
    assert!(source.contains("fn rename_no_replace"));
    assert!(source.contains("libc::RENAME_NOREPLACE"));
    assert!(source.contains("libc::renameatx_np"));
    assert!(source.contains("libc::RENAME_EXCL"));
    assert!(source.contains("validate_opened_file"));
    assert!(source.contains("restore_quarantine"));
    assert!(source.contains("BackendRemoveOutcome::RemovedDurabilityUncertain"));
    assert!(!source.contains("unlinkat(parent_directory.as_raw_fd(), name.as_ptr()"));
}

#[cfg(unix)]
#[test]
fn protected_delete_preserves_owner_read_only_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let parent = TempDir::new().unwrap();
    let destination = parent.path().join("read-only.json");
    write_protected_file_sync(&destination, b"read-only cleanup").unwrap();
    fs::set_permissions(&destination, fs::Permissions::from_mode(0o400)).unwrap();

    assert!(remove_protected_file(&destination).unwrap());
    assert!(!destination.exists());
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn protected_parent_sync_uses_native_backend_contract() {
    let parent = TempDir::new().unwrap();
    let destination = parent.path().join("durable.json");
    write_protected_file_sync(&destination, b"durable").unwrap();

    sync_protected_parent_async(&destination)
        .await
        .expect("protected parent sync");
}

#[cfg(not(any(unix, windows)))]
#[tokio::test]
async fn protected_parent_sync_fails_closed_on_unsupported_target() {
    let error = sync_protected_parent_async(std::path::Path::new("unsupported"))
        .await
        .expect_err("unsupported targets must fail closed");
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}

#[test]
fn protected_append_creates_privately_and_uses_native_end_of_file_positioning() {
    use std::io::Write as _;

    let parent = TempDir::new().unwrap();
    let destination = parent.path().join("append.jsonl");
    let mut first = open_protected_file_for_append(&destination)
        .expect("create append file")
        .into_file();
    let mut second = open_protected_file_for_append(&destination)
        .expect("reopen append file")
        .into_file();
    first.write_all(b"first\n").unwrap();
    second.write_all(b"second\n").unwrap();
    first.write_all(b"third\n").unwrap();
    first.sync_all().unwrap();
    second.sync_all().unwrap();

    assert_eq!(fs::read(&destination).unwrap(), b"first\nsecond\nthird\n");
    #[cfg(unix)]
    assert_mode_0600(&destination);
}

#[cfg(unix)]
#[test]
fn protected_file_open_rejects_final_symlinks_and_unsafe_modes() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let parent = TempDir::new().unwrap();
    let private_dir = parent.path().join("private");
    create_private_directory(&private_dir).unwrap();
    let target = private_dir.join("target");
    write_protected_file_sync(&target, b"private").unwrap();

    let linked = private_dir.join("linked");
    symlink(&target, &linked).unwrap();
    assert!(open_protected_file(&linked, ProtectedFileAccess::ReadOnly).is_err());
    assert!(remove_protected_file(&linked).is_err());
    assert!(target.exists());

    for mode in [0o640, 0o604, 0o660, 0o644] {
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
        let Err(error) = open_protected_file(&target, ProtectedFileAccess::ReadOnly) else {
            panic!("unsafe permissions must fail closed for mode {mode:o}");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}

#[cfg(unix)]
#[test]
fn private_directory_creation_rejects_unsafe_existing_leaf_and_symlink_ancestor() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let parent = TempDir::new().unwrap();
    let unsafe_leaf = parent.path().join("already-open");
    fs::create_dir(&unsafe_leaf).unwrap();
    fs::set_permissions(&unsafe_leaf, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(create_private_directory(&unsafe_leaf).is_err());

    let real_parent = parent.path().join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    let linked_parent = parent.path().join("linked-parent");
    symlink(&real_parent, &linked_parent).unwrap();
    assert!(create_private_directory(&linked_parent.join("private")).is_err());
}

#[cfg(unix)]
#[test]
fn protected_write_rejects_symlinked_parent_before_creating_bytes() {
    use std::os::unix::fs::symlink;

    let parent = TempDir::new().unwrap();
    let real_parent = parent.path().join("real-parent");
    create_private_directory(&real_parent).unwrap();
    let linked_parent = parent.path().join("linked-parent");
    symlink(&real_parent, &linked_parent).unwrap();

    let destination = linked_parent.join("state.json");
    assert!(write_protected_file_sync(&destination, b"must not be created").is_err());
    assert!(
        !real_parent.join("state.json").exists(),
        "an ancestor symlink must be rejected before temp creation"
    );
}

#[cfg(unix)]
#[test]
fn legacy_storage_plan_is_read_only_and_apply_tightens_modes_without_touching_bytes() {
    let parent = TempDir::new().unwrap();
    let modelwarden = parent.path().join(".modelwarden");
    let logs = modelwarden.join("logs");
    fs::create_dir(&modelwarden).unwrap();
    fs::create_dir(&logs).unwrap();
    fs::set_permissions(&modelwarden, fs::Permissions::from_mode(0o775)).unwrap();
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o775)).unwrap();
    let payload = b"legacy log bytes must remain identical\n";
    let file = logs.join("audit-2026-09-24.jsonl");
    fs::write(&file, payload).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();

    let modelwarden_plan = open_legacy_storage_path(&modelwarden, LegacyStorageKind::Directory)
        .expect("historical .modelwarden directory is plannable");
    let logs_plan = open_legacy_storage_path(&logs, LegacyStorageKind::Directory)
        .expect("historical log directory is plannable");
    let file_plan = open_legacy_storage_child(
        &logs_plan,
        std::ffi::OsStr::new("audit-2026-09-24.jsonl"),
        LegacyStorageKind::RegularFile,
    )
    .expect("legacy file is plannable through its pinned parent");

    assert_eq!(modelwarden_plan.status().unwrap().mode, Some(0o775));
    assert_eq!(logs_plan.status().unwrap().mode, Some(0o775));
    assert_eq!(file_plan.status().unwrap().mode, Some(0o664));
    assert!(modelwarden_plan.status().unwrap().needs_repair);
    assert!(logs_plan.status().unwrap().needs_repair);
    assert!(file_plan.status().unwrap().needs_repair);
    assert_eq!(fs::metadata(&modelwarden).unwrap().mode() & 0o777, 0o775);
    assert_eq!(fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o664);
    assert_eq!(fs::read(&file).unwrap(), payload);

    assert_eq!(
        apply_legacy_storage_repair(&modelwarden_plan).unwrap().mode,
        Some(0o700)
    );
    assert_eq!(
        apply_legacy_storage_repair(&logs_plan).unwrap().mode,
        Some(0o700)
    );
    assert_eq!(
        apply_legacy_storage_repair(&file_plan).unwrap().mode,
        Some(0o600)
    );
    assert!(
        !apply_legacy_storage_repair(&modelwarden_plan)
            .unwrap()
            .needs_repair
    );
    assert!(
        !apply_legacy_storage_repair(&logs_plan)
            .unwrap()
            .needs_repair
    );
    assert!(
        !apply_legacy_storage_repair(&file_plan)
            .unwrap()
            .needs_repair
    );
    assert_eq!(fs::read(&file).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn legacy_storage_refuses_symlinks_hardlinks_and_type_mismatches() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let parent = TempDir::new().unwrap();
    let directory = parent.path().join("logs");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).unwrap();
    let file = directory.join("audit-2026-09-24.jsonl");
    fs::write(&file, b"bytes").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();

    let linked = directory.join("linked.jsonl");
    symlink(&file, &linked).unwrap();
    assert!(open_legacy_storage_path(&linked, LegacyStorageKind::RegularFile).is_err());
    assert!(open_legacy_storage_path(&directory, LegacyStorageKind::RegularFile).is_err());
    assert!(open_legacy_storage_path(&file, LegacyStorageKind::Directory).is_err());

    let hardlink = directory.join("second-name.jsonl");
    fs::hard_link(&file, &hardlink).unwrap();
    assert!(open_legacy_storage_path(&file, LegacyStorageKind::RegularFile).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"bytes");
    assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o775);
}

#[cfg(unix)]
#[test]
fn legacy_storage_refuses_custom_unsafe_ancestor_without_chmodding_it() {
    use std::os::unix::fs::PermissionsExt;

    let parent = TempDir::new().unwrap();
    let custom = parent.path().join("custom");
    let logs = custom.join("logs");
    fs::create_dir(&custom).unwrap();
    fs::create_dir(&logs).unwrap();
    fs::set_permissions(&custom, fs::Permissions::from_mode(0o775)).unwrap();
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o775)).unwrap();

    let error = match open_legacy_storage_path(&logs, LegacyStorageKind::Directory) {
        Ok(_) => panic!("custom unsafe ancestor must be refusal-only"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(fs::metadata(&custom).unwrap().mode() & 0o777, 0o775);
    assert_eq!(fs::metadata(&logs).unwrap().mode() & 0o777, 0o775);
}

#[cfg(windows)]
#[test]
fn windows_backend_rejects_inherited_directory_and_file_dacls() {
    let outer = RawTempDir::new().unwrap();
    let directory = outer.path().join("inherited-directory");
    fs::create_dir(&directory).unwrap();
    assert!(create_private_directory(&directory).is_err());

    let file = directory.join("inherited-file");
    fs::write(&file, b"not protected").unwrap();
    assert!(open_protected_file(&file, ProtectedFileAccess::ReadOnly).is_err());
}

#[cfg(windows)]
#[test]
fn windows_legacy_storage_enumerates_pinned_private_tree_and_apply_preserves_protected_objects() {
    use std::ffi::OsString;

    let parent = TempDir::new().unwrap();
    let modelwarden = parent.path().join(".modelwarden");
    let logs = modelwarden.join("logs");
    create_private_directory(&modelwarden).expect("create private legacy ancestor");
    create_private_directory(&logs).expect("create private log directory");
    let payload = b"already protected bytes remain unchanged\n";
    let file = logs.join("audit-2026-09-24.jsonl");
    write_protected_file_sync(&file, payload).expect("create private legacy file");

    let modelwarden_handle = open_legacy_storage_path(&modelwarden, LegacyStorageKind::Directory)
        .expect("already-protected legacy ancestor remains plannable");
    let logs_handle = open_legacy_storage_path(&logs, LegacyStorageKind::Directory)
        .expect("already-protected log directory remains plannable");
    let names = legacy_storage_directory_entries(&logs_handle, 4)
        .expect("enumerate from the pinned directory handle");
    assert_eq!(names, vec![OsString::from("audit-2026-09-24.jsonl")]);
    let file_handle = open_legacy_storage_child(
        &logs_handle,
        std::ffi::OsStr::new("audit-2026-09-24.jsonl"),
        LegacyStorageKind::RegularFile,
    )
    .expect("open the child relative to its pinned parent");

    for handle in [&modelwarden_handle, &logs_handle, &file_handle] {
        let descriptor = handle
            .status()
            .unwrap()
            .security_descriptor
            .expect("Windows legacy status must retain bounded SDDL evidence");
        assert!(!descriptor.is_empty());
        assert!(descriptor.len() <= 16 * 1024);
    }
    assert!(!modelwarden_handle.status().unwrap().needs_repair);
    assert!(!logs_handle.status().unwrap().needs_repair);
    assert!(!file_handle.status().unwrap().needs_repair);
    assert!(
        !apply_legacy_storage_repair(&modelwarden_handle)
            .unwrap()
            .needs_repair
    );
    assert!(
        !apply_legacy_storage_repair(&logs_handle)
            .unwrap()
            .needs_repair
    );
    assert!(
        !apply_legacy_storage_repair(&file_handle)
            .unwrap()
            .needs_repair
    );
    let already_protected = apply_legacy_storage_repair(&file_handle).unwrap();
    assert!(!already_protected.mutation_occurred);
    assert!(already_protected.pre_repair_descriptor.is_some());
    assert!(already_protected.acl_durability_note.is_some());
    assert_eq!(fs::read(&file).unwrap(), payload);
}

#[cfg(windows)]
#[test]
fn windows_legacy_storage_repairs_a_raw_leaf_without_rewriting_payload() {
    let parent = TempDir::new().unwrap();
    let modelwarden = parent.path().join(".modelwarden");
    let logs = modelwarden.join("logs");
    create_private_directory(&modelwarden).expect("create private legacy ancestor");
    fs::create_dir(&logs).expect("create historical log directory");
    let file = logs.join("audit-2026-09-24.jsonl");
    let payload = b"historical bytes must survive ACL repair\n";
    fs::write(&file, payload).expect("write historical log bytes");
    let hard_link = logs.join("audit-2026-09-24-alias.jsonl");
    fs::hard_link(&file, &hard_link).expect("create Windows hard-link fixture");
    assert!(
        open_legacy_storage_path(&file, LegacyStorageKind::RegularFile).is_err(),
        "legacy repair must reject multi-link files before changing metadata"
    );
    fs::remove_file(&hard_link).expect("remove hard-link fixture");

    let logs_handle = open_legacy_storage_path(&logs, LegacyStorageKind::Directory)
        .expect("open historical directory through its pinned parent");
    let file_handle = open_legacy_storage_child(
        &logs_handle,
        std::ffi::OsStr::new("audit-2026-09-24.jsonl"),
        LegacyStorageKind::RegularFile,
    )
    .expect("open historical file through its pinned parent");
    let before = file_handle.status().unwrap();
    assert!(before.security_descriptor.is_some());
    let repaired = apply_legacy_storage_repair(&file_handle)
        .expect("current-user-owned historical file is repairable");
    assert!(!repaired.needs_repair);
    assert!(repaired.mutation_occurred);
    assert!(repaired.pre_repair_descriptor.is_some());
    assert!(repaired.acl_durability_note.is_some());
    assert_eq!(fs::read(&file).unwrap(), payload);
}

#[cfg(windows)]
#[test]
fn windows_protected_reads_do_not_require_a_private_parent_but_mutations_do() {
    let parent = TempDir::new().unwrap();
    let protected_directory = parent.path().join("private-source");
    create_private_directory(&protected_directory).expect("create protected source directory");
    let source = protected_directory.join("credential.json");
    write_protected_file_sync(&source, b"protected credential")
        .expect("write protected credential");

    let ordinary_directory = parent._owner.path().join("ordinary-parent");
    fs::create_dir(&ordinary_directory).expect("create inherited-DACL directory");
    assert!(
        create_private_directory(&ordinary_directory).is_err(),
        "fixture directory should retain its inherited DACL"
    );
    assert!(
        !remove_protected_file(&ordinary_directory.join("absent.json")).unwrap(),
        "removing a missing path remains idempotent regardless of parent ACL"
    );
    let destination = ordinary_directory.join("credential.json");
    fs::rename(&source, &destination).expect("move protected file to ordinary parent");

    let opened = open_protected_file(&destination, ProtectedFileAccess::ReadOnly)
        .expect("valid file DACL should permit reads without a private parent DACL");
    let mut opened = opened.into_file();
    let mut content = Vec::new();
    std::io::Read::read_to_end(&mut opened, &mut content).unwrap();
    assert_eq!(content, b"protected credential");
    drop(opened);

    assert!(
        write_protected_file_sync(&destination, b"replacement").is_err(),
        "writes must continue to require the validated protected parent"
    );
    assert!(
        remove_protected_file(&destination).is_err(),
        "deletes must continue to require the validated protected parent"
    );
    assert_eq!(fs::read(&destination).unwrap(), b"protected credential");
}

#[cfg(windows)]
#[test]
fn windows_write_source_requires_parent_revalidation_and_uses_handle_relative_rename() {
    let source = include_str!("../src/sensitive_file/protected/windows.rs");
    assert!(source.contains("verify_write_parent(context)?"));
    assert!(source.contains("same_file_id"));
    assert!(source.contains("nt_set_information_file"));
    assert!(source.contains("NATIVE_FILE_RENAME_INFORMATION_EX"));
    assert!(!source.contains("MoveFileExW"));
}

// ---------------------------------------------------------------------------
// Async: absent destination → exact content + 0600
// ---------------------------------------------------------------------------

#[tokio::test]
async fn async_absent_destination_creates_0600_exact_content() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("absent.json");
    let content = content_for("async_absent");

    write_sensitive_file_async(&dest, &content)
        .await
        .expect("async write to absent destination");

    let on_disk = fs::read(&dest).expect("read destination");
    assert_eq!(on_disk, content, "exact content must match");

    #[cfg(unix)]
    assert_mode_0600(&dest);
}

// ---------------------------------------------------------------------------
// Sync: absent destination → exact content + 0600
// ---------------------------------------------------------------------------

#[test]
fn sync_absent_destination_creates_0600_exact_content() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("absent_sync.json");
    let content = content_for("sync_absent");

    write_sensitive_file_sync(&dest, &content).expect("sync write to absent destination");

    let on_disk = fs::read(&dest).expect("read destination");
    assert_eq!(on_disk, content, "exact content must match");

    #[cfg(unix)]
    assert_mode_0600(&dest);
}

// ---------------------------------------------------------------------------
// Async: replace pre-existing 0664 destination → 0600 + exact content
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn async_replaces_0664_destination_with_0600() {
    let dir = TempDir::new().unwrap();
    let old_content = b"{\"old\":\"data\"}";
    let dest = create_permissive_file(&dir, "existing.json", old_content);
    let content = content_for("async_replace");

    write_sensitive_file_async(&dest, &content)
        .await
        .expect("async replace");

    let on_disk = fs::read(&dest).expect("read replaced destination");
    assert_eq!(on_disk, content, "replaced content must match new content");
    assert_mode_0600(&dest);
}

// ---------------------------------------------------------------------------
// Sync: replace pre-existing 0664 destination → 0600 + exact content
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn sync_replaces_0664_destination_with_0600() {
    let dir = TempDir::new().unwrap();
    let old_content = b"{\"old\":\"data\"}";
    let dest = create_permissive_file(&dir, "existing_sync.json", old_content);
    let content = content_for("sync_replace");

    write_sensitive_file_sync(&dest, &content).expect("sync replace");

    let on_disk = fs::read(&dest).expect("read replaced destination");
    assert_eq!(on_disk, content, "replaced content must match new content");
    assert_mode_0600(&dest);
}

// ---------------------------------------------------------------------------
// Umask 0002 isolation: child process tests
// ---------------------------------------------------------------------------

/// Helper: spawn a child test that sets umask 0002, writes a file, and exits.
/// The child re-invokes the test binary targeting the `_child_umask_helper` test.
#[cfg(unix)]
fn spawn_umask_child(mode: &str, dest: &std::path::Path) -> bool {
    use std::process::Command;

    let exe = std::env::current_exe().expect("current_exe");

    let output = Command::new(&exe)
        .env("MW_CHILD_MODE", mode)
        .env("MW_CHILD_DEST", dest)
        .arg("_child_umask_helper")
        .arg("--exact")
        .arg("--nocapture")
        .output()
        .expect("spawn child");

    output.status.success()
}

/// Inner child test: sets umask 0002 and writes a file using the secure writer.
/// This is invoked as a subprocess by the umask isolation tests.
/// When env vars are absent (normal test run), it passes as a no-op.
#[cfg(unix)]
#[test]
fn _child_umask_helper() {
    let mode = match std::env::var("MW_CHILD_MODE") {
        Ok(v) => v,
        Err(_) => return, // no-op in normal test run
    };
    let dest_str = std::env::var("MW_CHILD_DEST").expect("MW_CHILD_DEST");
    let dest = PathBuf::from(dest_str);

    // Set permissive umask 0002 — only in this child process
    unsafe extern "C" {
        fn umask(mask: u32) -> u32;
    }
    unsafe {
        umask(0o002);
    }

    let content = format!("{{\"secret\":\"child-{}\"}}", mode);

    match mode.as_str() {
        "async" => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async { write_sensitive_file_async(&dest, content.as_bytes()).await })
                .expect("async write in child");
        }
        "sync" => {
            write_sensitive_file_sync(&dest, content.as_bytes()).expect("sync write in child");
        }
        _ => panic!("unknown mode: {mode}"),
    }
}

#[cfg(unix)]
#[test]
fn umask_0002_async_writer_produces_0600_in_child_process() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("umask_child.json");

    assert!(
        spawn_umask_child("async", &dest),
        "child process should succeed"
    );

    let on_disk = fs::read(&dest).expect("child wrote dest");
    assert!(
        on_disk.starts_with(b"{\"secret\""),
        "child content starts correctly"
    );
    assert_mode_0600(&dest);
}

#[cfg(unix)]
#[test]
fn umask_0002_sync_writer_produces_0600_in_child_process() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("umask_child_sync.json");

    assert!(
        spawn_umask_child("sync", &dest),
        "child process should succeed"
    );

    let on_disk = fs::read(&dest).expect("child wrote dest");
    assert!(
        on_disk.starts_with(b"{\"secret\""),
        "child content starts correctly"
    );
    assert_mode_0600(&dest);
}

// ---------------------------------------------------------------------------
// Failure: nonexistent parent → error, no temp left behind
// ---------------------------------------------------------------------------

#[tokio::test]
async fn async_nonexistent_parent_leaves_no_temp() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonexistent_dir").join("file.json");

    let result = write_sensitive_file_async(&dest, b"test").await;
    assert!(result.is_err(), "should fail on nonexistent parent");

    let temps: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".") && name.ends_with(".tmp")
        })
        .collect();
    assert!(temps.is_empty(), "no temp files should survive");
}

#[test]
fn sync_nonexistent_parent_leaves_no_temp() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonexistent_dir").join("file.json");

    let result = write_sensitive_file_sync(&dest, b"test");
    assert!(result.is_err(), "should fail on nonexistent parent");

    let temps: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".") && name.ends_with(".tmp")
        })
        .collect();
    assert!(temps.is_empty(), "no temp files should survive");
}

// ---------------------------------------------------------------------------
// Failure: pre-existing temp/symlink collision is not followed/overwritten
// ---------------------------------------------------------------------------

/// When the destination is a symlink to a canary, the writer must replace the
/// symlink itself (atomic rename), NOT follow it and overwrite the canary.
#[cfg(unix)]
#[tokio::test]
async fn async_preexisting_symlink_destination_not_followed() {
    let dir = TempDir::new().unwrap();
    let real_target = dir.path().join("real_target.json");
    fs::write(&real_target, b"canary_data").unwrap();

    let dest = dir.path().join("dest_link.json");
    std::os::unix::fs::symlink(&real_target, &dest).unwrap();

    let new_content = b"new_secret_data";
    write_sensitive_file_async(&dest, new_content)
        .await
        .expect("should succeed replacing symlink");

    // The real target must NOT be overwritten (symlink was replaced, not followed)
    let real_content = fs::read(&real_target).unwrap();
    assert_eq!(
        real_content, b"canary_data",
        "real target behind symlink must not be overwritten"
    );

    // The dest is now a real file with new content
    assert!(fs::symlink_metadata(&dest).unwrap().is_file());
    let dest_content = fs::read(&dest).unwrap();
    assert_eq!(dest_content, new_content, "dest must have new content");

    // Destination must be 0600
    assert_mode_0600(&dest);
}

#[cfg(unix)]
#[test]
fn sync_preexisting_symlink_destination_not_followed() {
    let dir = TempDir::new().unwrap();
    let real_target = dir.path().join("real_target_sync.json");
    fs::write(&real_target, b"canary_data").unwrap();

    let dest = dir.path().join("dest_link_sync.json");
    std::os::unix::fs::symlink(&real_target, &dest).unwrap();

    let new_content = b"new_secret_data";
    write_sensitive_file_sync(&dest, new_content).expect("should succeed replacing symlink");

    let real_content = fs::read(&real_target).unwrap();
    assert_eq!(
        real_content, b"canary_data",
        "real target behind symlink must not be overwritten"
    );

    assert!(fs::symlink_metadata(&dest).unwrap().is_file());
    let dest_content = fs::read(&dest).unwrap();
    assert_eq!(dest_content, new_content, "dest must have new content");

    assert_mode_0600(&dest);
}

// Exact temp-collision tests live as private unit tests in sensitive_file.rs
// where create_write_sync_enforce_* can be called directly with a
// pre-created temp path.

// ---------------------------------------------------------------------------
// Failure: pre-rename failure preserves previous destination content
// ---------------------------------------------------------------------------

/// Read-only parent directory causes rename to fail; previous destination
/// content must survive and no temp should be left behind.
#[cfg(unix)]
#[tokio::test]
async fn async_preexisting_destination_preserved_on_failure() {
    let dir = TempDir::new().unwrap();
    let old_content = b"{\"old\":\"preserved\"}".to_vec();

    let sub = dir.path().join("subdir");
    fs::create_dir(&sub).unwrap();
    let dest_in_sub = sub.join("file.json");
    fs::write(&dest_in_sub, &old_content).unwrap();

    // Make subdir read-only: temp creation inside it will succeed (create_new
    // needs write+execute on dir) — actually create_new also fails on
    // read-only dir. Let's test: on Unix, creating a file in a 0o555 dir fails
    // at the open step, which is a pre-rename failure. That still proves the
    // point: previous content preserved, no temp survives.
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o444)).unwrap();

    let result = write_sensitive_file_async(&dest_in_sub, b"new").await;
    assert!(result.is_err(), "should fail with read-only parent dir");

    // Restore permissions for cleanup
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

    let preserved = fs::read(&dest_in_sub).unwrap();
    assert_eq!(
        preserved, old_content,
        "previous destination content must be preserved"
    );

    // No temp files left behind
    let temps: Vec<_> = fs::read_dir(&sub)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".") && name.ends_with(".tmp")
        })
        .collect();
    assert!(
        temps.is_empty(),
        "no temp files should survive in read-only dir"
    );
}

#[cfg(unix)]
#[test]
fn sync_preexisting_destination_preserved_on_failure() {
    let dir = TempDir::new().unwrap();
    let old_content = b"{\"old\":\"preserved_sync\"}".to_vec();

    let sub = dir.path().join("subdir_sync");
    fs::create_dir(&sub).unwrap();
    let dest_in_sub = sub.join("file.json");
    fs::write(&dest_in_sub, &old_content).unwrap();

    fs::set_permissions(&sub, fs::Permissions::from_mode(0o444)).unwrap();

    let result = write_sensitive_file_sync(&dest_in_sub, b"new");
    assert!(result.is_err(), "should fail with read-only parent dir");

    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

    let preserved = fs::read(&dest_in_sub).unwrap();
    assert_eq!(preserved, old_content, "previous content must be preserved");

    let temps: Vec<_> = fs::read_dir(&sub)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".") && name.ends_with(".tmp")
        })
        .collect();
    assert!(temps.is_empty(), "no temp files should survive");
}

// ---------------------------------------------------------------------------
// Failure: rename failure after successful temp create/write/enforce
// ---------------------------------------------------------------------------

/// Force a rename failure by making `dest` a non-empty directory. On Unix,
/// `rename(file, non_empty_dir)` fails with `ENOTEMPTY`. The temp file must
/// be removed and no `.<basename>.*.tmp` may survive.
#[cfg(unix)]
#[tokio::test]
async fn async_rename_failure_cleans_temp() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonempty_dir");

    // Create a non-empty directory at dest so rename(file, dest) fails
    fs::create_dir(&dest).unwrap();
    let blocker = dest.join("blocker.txt");
    let old_content = b"dir_content";
    fs::write(&blocker, old_content).unwrap();

    let result = write_sensitive_file_async(&dest, b"new_secret").await;
    assert!(result.is_err(), "rename onto non-empty dir should fail");

    // The non-empty directory and its contents must remain unchanged
    assert!(dest.is_dir(), "non-empty dir must still exist");
    let preserved = fs::read(&blocker).unwrap();
    assert_eq!(
        preserved, old_content,
        "content inside target dir must be unchanged"
    );

    // No temp files (.<basename>.*.tmp) survive in the parent directory
    let temps: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".nonempty_dir.") && name.ends_with(".tmp")
        })
        .collect();
    assert!(
        temps.is_empty(),
        "no secret temp file should survive rename failure"
    );
}

#[cfg(unix)]
#[test]
fn sync_rename_failure_cleans_temp() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonempty_dir_sync");

    fs::create_dir(&dest).unwrap();
    let blocker = dest.join("blocker_sync.txt");
    let old_content = b"dir_content_sync";
    fs::write(&blocker, old_content).unwrap();

    let result = write_sensitive_file_sync(&dest, b"new_secret");
    assert!(result.is_err(), "rename onto non-empty dir should fail");

    assert!(dest.is_dir(), "non-empty dir must still exist");
    let preserved = fs::read(&blocker).unwrap();
    assert_eq!(
        preserved, old_content,
        "content inside target dir must be unchanged"
    );

    let temps: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".nonempty_dir_sync.") && name.ends_with(".tmp")
        })
        .collect();
    assert!(
        temps.is_empty(),
        "no secret temp file should survive rename failure"
    );
}

// ---------------------------------------------------------------------------
// No secret data in error strings
// ---------------------------------------------------------------------------

#[tokio::test]
async fn async_error_does_not_leak_secret_content() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonexistent_subdir").join("file.json");
    let secret = b"super_secret_value_12345";

    let err = write_sensitive_file_async(&dest, secret).await;
    let err_msg = err.unwrap_err().to_string();
    assert!(
        !err_msg.contains("super_secret_value_12345"),
        "error string must not contain secret data: {err_msg}"
    );
}

#[test]
fn sync_error_does_not_leak_secret_content() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("nonexistent_subdir").join("file.json");
    let secret = b"super_secret_value_12345";

    let err = write_sensitive_file_sync(&dest, secret);
    let err_msg = err.unwrap_err().to_string();
    assert!(
        !err_msg.contains("super_secret_value_12345"),
        "error string must not contain secret data: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// Temp file name must not contain secret data
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn temp_file_name_does_not_contain_secret() {
    let dir = TempDir::new().unwrap();
    let dest = dir.path().join("tempname.json");
    let secret = b"unique_secret_marker_xyz";

    write_sensitive_file_sync(&dest, secret).unwrap();

    for entry in fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.contains("unique_secret_marker_xyz"),
            "temp file name leaked secret: {name}"
        );
    }
}

/// Whether another process sees a read lock on byte `offset` of `path`: a
/// forked child asks with `F_GETLK` and exits with the answer. Record locks
/// belong to a process, so only another process can see this one's.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::unnecessary_cast)] // The lock constants' types differ by platform.
fn another_process_sees_read_lock(path: &std::path::Path, offset: i64) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: the child calls only async-signal-safe functions, then exits.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        // SAFETY: `path` is NUL-terminated and `lock` is a valid flock.
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            let mut lock: libc::flock = std::mem::zeroed();
            lock.l_type = libc::F_WRLCK as libc::c_short;
            lock.l_whence = libc::SEEK_SET as libc::c_short;
            lock.l_start = offset;
            lock.l_len = 1;
            let held = fd >= 0
                && libc::fcntl(fd, libc::F_GETLK, &mut lock) == 0
                && lock.l_type == libc::F_RDLCK as libc::c_short;
            libc::_exit(if held { 0 } else { 1 });
        }
    }
    let mut status = 0;
    // SAFETY: `child` is this process's own child.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
}

/// SQLite's WAL locks are POSIX record locks, and closing any descriptor of a
/// file drops every such lock the process holds on it. Revalidating a pinned
/// file must therefore not open and close its path (3758 SIGBUS,
/// 2026-10-19): another process still sees the lock afterwards.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[allow(clippy::unnecessary_cast)] // The lock constants' types differ by platform.
fn revalidation_keeps_the_record_locks_of_this_process() {
    use std::os::fd::AsRawFd;
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("index.sqlite3-shm");
    drop(open_protected_file_for_append(&path).unwrap());
    let pinned = open_protected_file(&path, ProtectedFileAccess::ReadOnly).unwrap();
    // The descriptor SQLite would own, holding a read lock on one byte.
    let locked = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    // SAFETY: an all-zero flock is valid; the descriptor is open.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_RDLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock.l_start = 128;
    lock.l_len = 1;
    assert_eq!(
        unsafe { libc::fcntl(locked.as_raw_fd(), libc::F_SETLK, &lock) },
        0
    );
    assert!(another_process_sees_read_lock(&path, 128));

    pinned.revalidate_current_path(&path).unwrap();
    assert!(pinned.names_current_path(&path).unwrap());
    assert!(
        another_process_sees_read_lock(&path, 128),
        "revalidation dropped this process's record lock"
    );

    // A replaced name is reported as another object, a missing one as such.
    let moved = dir.path().join("moved");
    fs::rename(&path, &moved).unwrap();
    drop(open_protected_file_for_append(&path).unwrap());
    assert!(!pinned.names_current_path(&path).unwrap());
    assert!(pinned.revalidate_current_path(&path).is_err());
    fs::remove_file(&path).unwrap();
    assert_eq!(
        pinned.names_current_path(&path).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    drop(locked);
}
