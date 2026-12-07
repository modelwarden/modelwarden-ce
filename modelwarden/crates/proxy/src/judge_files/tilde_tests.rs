//! Reviewer, PLAN judge-e2e §0a step 3 (2), W-18: `~` names the home folder,
//! never a folder called `~` in the agent's root. Before this, `~/x` was
//! joined onto the root, so `mkdir './~'` could plant a decoy the judge was
//! shown while the shell ran `$HOME/x`. Every case injects its own home; the
//! real `$HOME` is never read or set.
use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-tilde",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-tilde".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

/// A private folder holding `home/` and `proj/`, each with a `notes.txt`,
/// and a decoy `~/notes.txt` (a folder literally named `~`) in both.
struct Tree {
    _dir: tempfile::TempDir,
    home: PathBuf,
    proj: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let home = base.join("home");
        let proj = base.join("proj");
        for folder in [&home, &proj] {
            std::fs::create_dir_all(folder.join("~")).unwrap();
            std::fs::create_dir_all(folder.join("~other")).unwrap();
            std::fs::write(folder.join("~").join("notes.txt"), "mw-tilde-decoy").unwrap();
            std::fs::write(folder.join("~other").join("notes.txt"), "mw-tilde-decoy").unwrap();
        }
        std::fs::write(home.join("notes.txt"), "mw-tilde-home").unwrap();
        Self {
            _dir: dir,
            home,
            proj,
        }
    }
}

fn scoped<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    home: Option<&Path>,
    config: &ModelWardenConfig,
    command: &str,
) -> JudgeFileGuard<'a> {
    JudgeFileGuard::new(inner, Ok(root.to_path_buf()), config)
        .with_home(home.map(Path::to_path_buf))
        .for_command(&call(command), &mw_core::command_facts::FactsCache::new())
}

async fn read(guard: &JudgeFileGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// With the agent working in its home folder, `~/notes.txt` is the home
/// file, not `./~/notes.txt`.
#[tokio::test]
async fn a_tilde_reads_the_home_file_not_a_decoy_in_the_root() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &tree.home,
        Some(&tree.home),
        &config,
        "cat ~/notes.txt",
    );
    assert_eq!(read(&guard, "~/notes.txt").await.unwrap(), "mw-tilde-home");
}

/// With the agent in a project outside its home, `~/notes.txt` is outside
/// the root, and the decoy in the project is never shown. Root condition
/// (review #16280, #16297): the judge's read of it is the home file's, the
/// block-list the only limit.
#[tokio::test]
async fn a_tilde_outside_the_root_reads_the_home_file_never_the_decoy() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &tree.proj,
        Some(&tree.home),
        &config,
        "cat ~/notes.txt",
    );
    assert_eq!(read(&guard, "~/notes.txt").await.unwrap(), "mw-tilde-home");
}

/// No home folder known: `~` is refused as unresolvable, never joined onto
/// the root.
#[tokio::test]
async fn an_unknown_home_refuses_a_tilde() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(&inner, &tree.proj, None, &config, "cat ~/notes.txt");
    let error = read(&guard, "~/notes.txt").await.unwrap_err();
    assert!(error.contains("home directory"), "{error}");
    assert!(!error.contains("mw-tilde"), "{error}");
    let causes = guard.unavailable_by_cause();
    assert!(
        causes.keys().any(|key| key.ends_with("/root_unknown")),
        "{causes:?}"
    );
}

/// `~other/…` names another user's home: not resolved, and not the
/// `./~other` decoy either.
#[tokio::test]
async fn another_users_home_is_not_resolved() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    for root in [&tree.home, &tree.proj] {
        let guard = scoped(
            &inner,
            root,
            Some(&tree.home),
            &config,
            "cat ~other/notes.txt",
        );
        let error = read(&guard, "~other/notes.txt").await.unwrap_err();
        assert!(error.contains("another user's home"), "{error}");
        assert!(!error.contains("mw-tilde"), "{error}");
    }
}

/// The block-list holds for a `~` path (control).
#[tokio::test]
async fn the_block_list_holds_for_a_tilde_path() {
    let tree = Tree::new();
    std::fs::create_dir_all(tree.home.join(".ssh")).unwrap();
    std::fs::write(tree.home.join(".ssh").join("id_ed25519"), "mw-tilde-key").unwrap();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = scoped(
        &inner,
        &tree.home,
        Some(&tree.home),
        &config,
        "cat ~/.ssh/id_ed25519",
    );
    let error = read(&guard, "~/.ssh/id_ed25519").await.unwrap_err();
    assert!(!error.contains("mw-tilde-key"), "{error}");
}

/// The unscoped (legacy) guard resolves `~` the same way.
#[tokio::test]
async fn the_unscoped_guard_uses_the_same_home() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    let guard = JudgeFileGuard::new(&inner, Ok(tree.home.clone()), &config)
        .with_home(Some(tree.home.clone()));
    assert_eq!(read(&guard, "~/notes.txt").await.unwrap(), "mw-tilde-home");
    let unknown = JudgeFileGuard::new(&inner, Ok(tree.home.clone()), &config).with_home(None);
    let error = read(&unknown, "~/notes.txt").await.unwrap_err();
    assert!(error.contains("home directory"), "{error}");
}
