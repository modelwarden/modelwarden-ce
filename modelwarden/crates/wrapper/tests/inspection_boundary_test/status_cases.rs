use super::{git, helper, repository};
use mw_wrapper::{LoopbackWrapper, WrapperClient, WrapperConfig};
use std::ffi::OsStr;
use std::path::Path;

fn commit_fixture(root: &Path) {
    git(root, &["config", "user.name", "I075 Test"]);
    git(root, &["config", "user.email", "i075@example.invalid"]);
    git(root, &["add", "."]);
    git(root, &["commit", "--quiet", "-m", "fixture"]);
}

fn wrapper(root: &Path) -> LoopbackWrapper {
    LoopbackWrapper::with_config(WrapperConfig::for_workspace(root))
}

#[tokio::test]
async fn i075_status_reports_ordinary_states_without_changing_index() {
    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    for name in [
        "modified.txt",
        "staged.txt",
        "deleted.txt",
        "rename-old.txt",
    ] {
        std::fs::write(root.join(name), format!("{name}\n")).unwrap();
    }
    commit_fixture(&root);

    let clean = wrapper(&root).get_git_status().await.unwrap();
    assert!(clean.content.starts_with("## "));
    assert!(!clean.content.contains("modified.txt"));

    std::fs::write(root.join("modified.txt"), "changed\n").unwrap();
    std::fs::write(root.join("staged.txt"), "staged change\n").unwrap();
    git(&root, &["add", "staged.txt"]);
    std::fs::remove_file(root.join("deleted.txt")).unwrap();
    git(&root, &["mv", "rename-old.txt", "rename-new.txt"]);
    std::fs::write(root.join("untracked.txt"), "untracked\n").unwrap();

    let index_before = std::fs::read(root.join(".git/index")).unwrap();
    let status = wrapper(&root).get_git_status().await.unwrap();
    let index_after = std::fs::read(root.join(".git/index")).unwrap();

    assert_eq!(index_before, index_after, "status must not write the index");
    assert!(status.content.contains(" M modified.txt"), "{status:?}");
    assert!(status.content.contains("M  staged.txt"), "{status:?}");
    assert!(status.content.contains(" D deleted.txt"), "{status:?}");
    assert!(status.content.contains("?? untracked.txt"), "{status:?}");
    assert!(
        status.content.contains("R "),
        "rename status missing: {status:?}"
    );
    assert!(status.content.contains("rename-new.txt"), "{status:?}");
}

#[tokio::test]
async fn i075_status_limits_a_configured_subdirectory() {
    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    let subtree = root.join("subtree");
    let sibling = root.join("sibling");
    std::fs::create_dir(&subtree).unwrap();
    std::fs::create_dir(&sibling).unwrap();
    std::fs::write(subtree.join("inside.txt"), "inside\n").unwrap();
    std::fs::write(sibling.join("sibling.txt"), "sibling\n").unwrap();
    std::fs::write(root.join("outside.txt"), "outside\n").unwrap();
    commit_fixture(&root);

    std::fs::write(subtree.join("inside.txt"), "inside changed\n").unwrap();
    std::fs::write(sibling.join("sibling.txt"), "sibling changed\n").unwrap();
    std::fs::write(root.join("outside.txt"), "outside changed\n").unwrap();

    let status = wrapper(&subtree).get_git_status().await.unwrap();
    assert!(status.content.contains("inside.txt"), "{status:?}");
    assert!(!status.content.contains("sibling.txt"), "{status:?}");
    assert!(!status.content.contains("outside.txt"), "{status:?}");
}

#[tokio::test]
async fn i075_status_rejects_core_worktree_redirect_to_parent() {
    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    commit_fixture(&root);
    let parent = temp.path().canonicalize().unwrap();
    git(
        &root,
        &["config", "core.worktree", parent.to_str().unwrap()],
    );

    let result = wrapper(&root).get_git_status().await;
    assert!(
        result.is_err(),
        "core.worktree redirect must fail closed: {result:?}"
    );
}

#[tokio::test]
async fn i075_status_does_not_execute_included_process_filter() {
    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    let marker = temp.path().join("included-process-ran");
    let executable = temp.path().join("included-process.sh");
    helper(&executable, &marker, "exit 0");

    // Complete all Git setup before enabling the include. `git add` itself can
    // consult a clean filter, so it must not be part of the canary window.
    std::fs::write(root.join(".gitattributes"), "*.txt filter=included\n").unwrap();
    git(&root, &["add", ".gitattributes"]);
    let include = temp.path().join("included.config");
    std::fs::write(
        &include,
        format!(
            "[filter \"included\"]\n\tprocess = {}\n",
            executable.display()
        ),
    )
    .unwrap();
    git(
        &root,
        &["config", "include.path", include.to_str().unwrap()],
    );
    std::fs::write(root.join("tracked.txt"), "changed after include\n").unwrap();

    let status = wrapper(&root).get_git_status().await.unwrap();
    assert!(
        !marker.exists(),
        "included process filter executed: {status:?}"
    );
    assert!(status.content.contains("tracked.txt"), "{status:?}");
}

#[tokio::test]
async fn i075_status_has_explicit_bounded_truncation() {
    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    for index in 0..260 {
        std::fs::write(root.join(format!("untracked-{index:03}.txt")), "x\n").unwrap();
    }

    let status = wrapper(&root).get_git_status().await.unwrap();
    assert!(
        status.content.contains("[git status truncated]"),
        "large status must say that it was truncated: {status:?}"
    );
    assert!(status.content.len() <= 8 * 1024, "status exceeded byte cap");
    assert!(
        status.content.lines().count() <= 200,
        "status exceeded line cap"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn i075_status_uses_conditional_git_like_path_quoting() {
    use std::os::unix::ffi::OsStrExt;

    let temp = tempfile::tempdir().unwrap();
    let root = repository(temp.path());
    std::fs::write(root.join("plain.txt"), "plain\n").unwrap();
    let newline = OsStr::from_bytes(b"line\nname.txt");
    std::fs::write(root.join(newline), "newline\n").unwrap();
    // APFS refuses non-UTF-8 names (EILSEQ, native macOS 15 run 31), so the
    // byte-escape case runs only where the filesystem can hold the name.
    let non_utf8 = OsStr::from_bytes(b"nonutf8-\xff.txt");
    let non_utf8_supported = !cfg!(target_os = "macos");
    if non_utf8_supported {
        std::fs::write(root.join(non_utf8), "non-utf8\n").unwrap();
    }

    let status = wrapper(&root).get_git_status().await.unwrap();
    assert!(status.content.contains("?? plain.txt"), "{status:?}");
    assert!(!status.content.contains("\"plain.txt\""), "{status:?}");
    assert!(
        status.content.contains("\"line\\nname.txt\"")
            || status.content.contains("line\\nname.txt"),
        "newline pathname was not escaped: {status:?}"
    );
    if non_utf8_supported {
        assert!(status.content.contains("nonutf8-"), "{status:?}");
        assert!(status.content.contains("nonutf8-\\377.txt"), "{status:?}");
    }
    assert!(!status.content.contains('\u{fffd}'), "{status:?}");
}

#[tokio::test]
async fn i075_status_reports_supported_detached_and_unborn_heads() {
    let temp = tempfile::tempdir().unwrap();
    let unborn_root = repository(temp.path());
    let unborn = wrapper(&unborn_root).get_git_status().await.unwrap();
    assert!(unborn.content.contains("No commits yet on"), "{unborn:?}");

    let committed_parent = temp.path().join("committed");
    std::fs::create_dir(&committed_parent).unwrap();
    let committed_root = repository(&committed_parent);
    commit_fixture(&committed_root);
    git(&committed_root, &["branch", "-M", "main"]);
    let main = wrapper(&committed_root).get_git_status().await.unwrap();
    assert!(main.content.contains("## main"), "{main:?}");

    git(&committed_root, &["checkout", "--quiet", "--detach"]);
    let detached = wrapper(&committed_root).get_git_status().await.unwrap();
    assert!(
        detached.content.contains("HEAD (detached)")
            || detached.content.contains("HEAD (no branch)"),
        "{detached:?}"
    );
}
