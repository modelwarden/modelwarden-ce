#![cfg(unix)]

use mw_wrapper::{LoopbackWrapper, WrapperAccessError, WrapperClient, WrapperConfig};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn assert_blocked_by(error: WrapperAccessError, expected_prefix: &Path) {
    let expected_prefix = expected_prefix
        .to_str()
        .expect("blocked-prefix fixture path is UTF-8");
    match error {
        WrapperAccessError::BlockedPrefix { prefix, .. } => assert_eq!(prefix, expected_prefix),
        other => panic!("expected blocked-prefix error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_blocked_prefix_alias_protects_its_resolved_file_and_directory() {
    let workspace = tempfile::tempdir().unwrap();
    let target = workspace.path().join("real-blocked");
    let alias = workspace.path().join("blocked-alias");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("fixture.txt"), b"blocked synthetic canary").unwrap();
    symlink(&target, &alias).unwrap();
    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path())
            .with_blocked_prefixes(vec![alias.to_str().unwrap().to_owned()]),
    );
    for directory in [&alias, &target] {
        assert_blocked_by(
            wrapper
                .list_directory(directory.to_str().unwrap())
                .await
                .unwrap_err(),
            &alias,
        );
        assert_blocked_by(
            wrapper
                .read_file(directory.join("fixture.txt").to_str().unwrap())
                .await
                .unwrap_err(),
            &alias,
        );
    }
}

#[tokio::test]
async fn existing_symlinks_to_outside_workspace_are_readable_and_listable() {
    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("outside-file.txt");
    let outside_directory = outside.path().join("outside-directory");
    let outside_entry = outside_directory.join("entry.txt");
    std::fs::create_dir(&outside_directory).unwrap();
    std::fs::write(&outside_file, b"outside synthetic file").unwrap();
    std::fs::write(&outside_entry, b"outside synthetic entry").unwrap();

    let linked_file = workspace.path().join("linked-file.txt");
    let linked_directory = workspace.path().join("linked-directory");
    symlink(&outside_file, &linked_file).unwrap();
    symlink(&outside_directory, &linked_directory).unwrap();

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path()).with_blocked_prefixes(Vec::new()),
    );

    let linked_file_response = wrapper.read_file("linked-file.txt").await.unwrap();
    let linked_directory_response = wrapper.list_directory("linked-directory").await.unwrap();
    assert_eq!(linked_file_response.content, "outside synthetic file");
    assert_eq!(linked_directory_response.content, "entry.txt");

    // An absolute path outside the workspace remains a valid public wrapper path.
    let absolute_file_response = wrapper
        .read_file(outside_file.to_str().unwrap())
        .await
        .unwrap();
    let absolute_directory_response = wrapper
        .list_directory(outside_directory.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(absolute_file_response.content, "outside synthetic file");
    assert_eq!(absolute_directory_response.content, "entry.txt");
}

#[tokio::test]
async fn symlinks_to_blocked_targets_are_rejected_for_reads_and_lists() {
    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let blocked_directory = outside.path().join("blocked-target");
    let blocked_file = blocked_directory.join("secret-fixture.txt");
    std::fs::create_dir(&blocked_directory).unwrap();
    std::fs::write(&blocked_file, b"blocked synthetic canary").unwrap();

    let linked_file = workspace.path().join("linked-blocked-file.txt");
    let linked_directory = workspace.path().join("linked-blocked-directory");
    symlink(&blocked_file, &linked_file).unwrap();
    symlink(&blocked_directory, &linked_directory).unwrap();

    let blocked_prefix = blocked_directory.to_str().unwrap().to_owned();
    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path())
            .with_blocked_prefixes(vec![blocked_prefix.clone()]),
    );

    let read_error = wrapper
        .read_file("linked-blocked-file.txt")
        .await
        .unwrap_err();
    let list_error = wrapper
        .list_directory("linked-blocked-directory")
        .await
        .unwrap_err();
    assert_blocked_by(read_error, &blocked_directory);
    assert_blocked_by(list_error, &blocked_directory);

    // The target itself remains blocked when addressed by its absolute path.
    assert_blocked_by(
        wrapper
            .read_file(blocked_file.to_str().unwrap())
            .await
            .unwrap_err(),
        &blocked_directory,
    );
    assert_blocked_by(
        wrapper
            .list_directory(blocked_directory.to_str().unwrap())
            .await
            .unwrap_err(),
        &blocked_directory,
    );
}

#[tokio::test]
async fn blocked_prefixes_are_component_wise_for_file_and_directory_paths() {
    let workspace = tempfile::tempdir().unwrap();
    let blocked_directory = workspace.path().join("safe");
    let safe_evil_directory = workspace.path().join("safe_evil");
    let safe_evil_file = safe_evil_directory.join("item.txt");
    std::fs::create_dir(&blocked_directory).unwrap();
    std::fs::create_dir(&safe_evil_directory).unwrap();
    std::fs::write(&safe_evil_file, b"safe evil synthetic fixture").unwrap();

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path())
            .with_blocked_prefixes(vec![blocked_directory.to_str().unwrap().to_owned()]),
    );

    let file_response = wrapper
        .read_file(safe_evil_file.to_str().unwrap())
        .await
        .unwrap();
    let directory_response = wrapper
        .list_directory(safe_evil_directory.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(file_response.content, "safe evil synthetic fixture");
    assert_eq!(directory_response.content, "item.txt");
}

#[tokio::test]
async fn relative_workspace_paths_read_and_list_under_the_configured_root() {
    let workspace = tempfile::tempdir().unwrap();
    let source_directory = workspace.path().join("src");
    let source_file = source_directory.join("fixture.rs");
    std::fs::create_dir(&source_directory).unwrap();
    std::fs::write(&source_file, b"pub fn synthetic_fixture() {}").unwrap();

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path()).with_blocked_prefixes(Vec::new()),
    );

    let file_response = wrapper.read_file("src/fixture.rs").await.unwrap();
    let directory_response = wrapper.list_directory("src").await.unwrap();
    assert_eq!(file_response.content, "pub fn synthetic_fixture() {}");
    assert_eq!(directory_response.content, "fixture.rs");
}

#[tokio::test]
#[cfg_attr(
    target_os = "macos",
    ignore = "APFS refuses non-UTF-8 file names (EILSEQ, native macOS 15 run 31)"
)]
async fn non_utf8_workspace_roots_keep_native_path_identity_for_file_and_listing() {
    let parent = tempfile::tempdir().unwrap();
    let workspace = parent.path().join(OsStr::from_bytes(b"workspace-\xff"));
    let file = workspace.join("fixture.txt");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(&file, b"non utf8 workspace synthetic fixture").unwrap();

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(&workspace).with_blocked_prefixes(Vec::new()),
    );

    let file_response = wrapper.read_file("fixture.txt").await.unwrap();
    let directory_response = wrapper.list_directory(".").await.unwrap();
    let workspace_response = wrapper.get_workspace_listing().await.unwrap();
    assert_eq!(
        file_response.content,
        "non utf8 workspace synthetic fixture"
    );
    assert_eq!(directory_response.content, "fixture.txt");
    assert_eq!(workspace_response.content, "fixture.txt");
}

#[tokio::test]
#[cfg_attr(
    target_os = "macos",
    ignore = "APFS refuses non-UTF-8 file names (EILSEQ, native macOS 15 run 31)"
)]
async fn utf8_symlink_paths_reach_non_utf8_canonical_targets_for_file_and_list() {
    let workspace = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let non_utf8_directory = outside.path().join(OsStr::from_bytes(b"target-\xfe"));
    let non_utf8_file = non_utf8_directory.join("fixture.txt");
    std::fs::create_dir(&non_utf8_directory).unwrap();
    std::fs::write(&non_utf8_file, b"non utf8 target synthetic fixture").unwrap();

    let linked_file = workspace.path().join("utf8-file-link");
    let linked_directory = workspace.path().join("utf8-directory-link");
    symlink(&non_utf8_file, &linked_file).unwrap();
    symlink(&non_utf8_directory, &linked_directory).unwrap();
    assert!(linked_file.to_str().is_some());
    assert!(linked_directory.to_str().is_some());

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(workspace.path()).with_blocked_prefixes(Vec::new()),
    );

    let file_response = wrapper
        .read_file(linked_file.to_str().unwrap())
        .await
        .unwrap();
    let directory_response = wrapper
        .list_directory(linked_directory.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(file_response.content, "non utf8 target synthetic fixture");
    assert_eq!(directory_response.content, "fixture.txt");
}

#[tokio::test]
async fn workspace_listing_uses_a_relative_root_without_mutating_process_cwd() {
    let workspace = tempfile::Builder::new()
        .prefix("mw-wrapper-relative-root-")
        .tempdir_in(".")
        .unwrap();
    let relative_root = PathBuf::from(".").join(
        workspace
            .path()
            .file_name()
            .expect("relative tempfile has a final component"),
    );
    assert!(relative_root.is_relative());
    std::fs::write(
        workspace.path().join("fixture.txt"),
        b"relative root synthetic fixture",
    )
    .unwrap();

    let wrapper = LoopbackWrapper::with_config(
        WrapperConfig::for_workspace(&relative_root).with_blocked_prefixes(Vec::new()),
    );
    let cwd_before = std::env::current_dir().unwrap();

    let file_response = wrapper.read_file("fixture.txt").await.unwrap();
    let directory_response = wrapper.list_directory(".").await.unwrap();
    let workspace_response = wrapper.get_workspace_listing().await.unwrap();

    assert_eq!(file_response.content, "relative root synthetic fixture");
    assert_eq!(directory_response.content, "fixture.txt");
    assert_eq!(workspace_response.content, "fixture.txt");
    assert_eq!(std::env::current_dir().unwrap(), cwd_before);
}
