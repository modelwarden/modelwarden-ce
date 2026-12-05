//! The guard contains reads in the validated project boundary
//! (`JudgeClientRoot::boundary`) while relative paths still join on the agent's
//! cwd (`local()`). Built the way the pipeline builds it
//! (`JudgeStageGuard::build`), and read through the judge's own tool
//! (`fac75f3c`: cwd deep in a worktree, project folder above it).
use serde_json::json;

use super::*;
use crate::wrapper_client::LoopbackWrapper;

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-boundary",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

/// `proj/` holds the cwd `proj/a/b`; `other/` is beside it; `home/` is an
/// injected home that holds neither.
struct Tree {
    _dir: tempfile::TempDir,
    proj: PathBuf,
    cwd: PathBuf,
    other: PathBuf,
    home: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let proj = base.join("proj");
        let cwd = proj.join("a").join("b");
        let other = base.join("other");
        let home = base.join("home");
        for folder in [&cwd, &other, &home] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(proj.join("NOTES.md"), "mw-boundary-project-notes").unwrap();
        std::fs::write(cwd.join("NOTES.md"), "mw-boundary-cwd-notes").unwrap();
        std::fs::write(other.join("x.txt"), "mw-boundary-other-body").unwrap();
        std::os::unix::fs::symlink(other.join("x.txt"), proj.join("link.txt")).unwrap();
        Self {
            _dir: dir,
            proj,
            cwd,
            other,
            home,
        }
    }

    /// The client root the gateway builds: cwd reported, project folder
    /// offered as the boundary (None: no project folder reported).
    fn root(&self, project_dir: Option<&Path>) -> JudgeClientRoot {
        let project = project_dir.map(|path| path.to_string_lossy().into_owned());
        JudgeClientRoot::reported(Some(&self.cwd.to_string_lossy())).with_boundary_on(
            project.as_deref(),
            Some(&self.home),
            cross_form::path_host(),
        )
    }
}

fn call() -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-boundary".into(),
        name: "bash".into(),
        arguments: json!({"command": "cargo test"}),
        index: Some(0),
    }
}

fn local<'g, 'a>(guard: &'g JudgeStageGuard<'a>) -> &'g JudgeFileGuard<'a> {
    guard.0.as_ref()
}

async fn read(guard: &JudgeStageGuard<'_>, path: &str) -> Result<String, String> {
    guard
        .client()
        .read_file(path)
        .await
        .map(|response| response.content)
        .map_err(|error| error.to_string())
}

/// The judge's own `read_file` inside the boundary is seen, by absolute path
/// and by a relative climb from the cwd; relative names still join on the cwd.
#[tokio::test]
async fn the_judge_tool_reads_inside_the_project_boundary() {
    let tree = Tree::new();
    let root = tree.root(Some(&tree.proj));
    assert_eq!(root.boundary(), Some(tree.proj.as_path()));
    let config = config();
    let inner = LoopbackWrapper::default();
    let facts = mw_core::command_facts::FactsCache::new();
    let guard = JudgeStageGuard::build(&inner, Some(&root), &config, &call(), &facts, None);

    let absolute = tree.proj.join("NOTES.md");
    assert_eq!(
        read(&guard, absolute.to_str().unwrap()).await.unwrap(),
        "mw-boundary-project-notes"
    );
    assert_eq!(
        read(&guard, "../../NOTES.md").await.unwrap(),
        "mw-boundary-project-notes"
    );
    // The join base stays the cwd.
    assert_eq!(
        read(&guard, "NOTES.md").await.unwrap(),
        "mw-boundary-cwd-notes"
    );
    assert!(
        local(&guard).unavailable_by_cause().is_empty(),
        "{:?}",
        local(&guard).unavailable_by_cause()
    );
}

/// Outside the boundary stays `tool/…/escapes_root`, by absolute path, by a
/// climb past the boundary, and through a link inside the boundary that points
/// out of it.
#[tokio::test]
async fn the_judge_tool_stays_refused_outside_the_project_boundary() {
    let tree = Tree::new();
    let root = tree.root(Some(&tree.proj));
    let config = config();
    let inner = LoopbackWrapper::default();
    let facts = mw_core::command_facts::FactsCache::new();
    let guard = JudgeStageGuard::build(&inner, Some(&root), &config, &call(), &facts, None);

    let outside = tree.other.join("x.txt");
    for requested in [
        outside.to_string_lossy().into_owned(),
        "../../../other/x.txt".to_string(),
        tree.proj.join("link.txt").to_string_lossy().into_owned(),
        "../../link.txt".to_string(),
    ] {
        let error = read(&guard, &requested).await.unwrap_err();
        assert!(
            !error.contains("mw-boundary-other-body"),
            "{requested}: {error}"
        );
        assert!(error.contains("working directory"), "{requested}: {error}");
    }
    let causes = local(&guard).unavailable_by_cause();
    assert!(
        causes
            .keys()
            .any(|key| key.starts_with("tool/") && key.ends_with("/escapes_root")),
        "{causes:?}"
    );
    assert!(
        causes.keys().all(|key| key.starts_with("tool/")),
        "{causes:?}"
    );
}

/// The control: with no project folder reported, the cwd is the boundary
/// and the project file above it is an escape, as today.
#[tokio::test]
async fn without_a_project_folder_the_cwd_stays_the_boundary() {
    let tree = Tree::new();
    let root = tree.root(None);
    assert_eq!(root.boundary(), None);
    let config = config();
    let inner = LoopbackWrapper::default();
    let facts = mw_core::command_facts::FactsCache::new();
    let guard = JudgeStageGuard::build(&inner, Some(&root), &config, &call(), &facts, None);
    let absolute = tree.proj.join("NOTES.md");
    for requested in [absolute.to_str().unwrap(), "../../NOTES.md"] {
        let error = read(&guard, requested).await.unwrap_err();
        assert!(error.contains("working directory"), "{requested}: {error}");
        assert!(
            !error.contains("mw-boundary-project-notes"),
            "{requested}: {error}"
        );
    }
    assert_eq!(
        read(&guard, "NOTES.md").await.unwrap(),
        "mw-boundary-cwd-notes"
    );
}

/// A listing inside the boundary is the project's own folder; a listing
/// above it is not.
#[tokio::test]
async fn a_listing_follows_the_same_boundary() {
    let tree = Tree::new();
    let root = tree.root(Some(&tree.proj));
    let config = config();
    let inner = LoopbackWrapper::default();
    let facts = mw_core::command_facts::FactsCache::new();
    let guard = JudgeStageGuard::build(&inner, Some(&root), &config, &call(), &facts, None);
    let listing = guard
        .client()
        .list_directory(tree.proj.to_str().unwrap())
        .await
        .unwrap()
        .content;
    assert!(listing.contains("NOTES.md"), "{listing}");
    let above = tree.proj.parent().unwrap();
    let error = guard
        .client()
        .list_directory(above.to_str().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("working directory"), "{error}");
    assert!(!error.contains("x.txt"), "{error}");
}

/// `with_boundary` takes only a folder that holds the cwd root; anything else
/// (here a sibling folder) leaves the cwd as the boundary.
#[tokio::test]
async fn a_boundary_that_does_not_hold_the_cwd_is_ignored() {
    let tree = Tree::new();
    let config = config();
    let inner = LoopbackWrapper::default();
    // Scoped to the call as the stage guard is: the unscoped legacy guard
    // keeps its old contract for absolute paths and proves nothing here.
    let guard = JudgeFileGuard::new(&inner, Ok(tree.cwd.clone()), &config)
        .with_boundary(Some(&tree.other))
        .for_command(&call(), &mw_core::command_facts::FactsCache::new());
    let outside = tree.other.join("x.txt");
    let error = guard
        .read_file(outside.to_str().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("working directory"), "{error}");
    assert!(!error.contains("mw-boundary-other-body"), "{error}");
}
