//! Look-back fix 2: the validated project boundary on `JudgeClientRoot`.
//! Every case injects its own home folder; the real `$HOME` is never used.

use super::*;

struct Tree {
    _root: tempfile::TempDir,
    root: PathBuf,
    proj: PathBuf,
    other: PathBuf,
    sibling: PathBuf,
    home: PathBuf,
    cwd: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let proj = root.join("proj");
        let other = root.join("other");
        let sibling = root.join("sibling");
        let home = root.join("home");
        let cwd = proj.join("a/b");
        for dir in [&cwd, &other, &sibling, &home] {
            std::fs::create_dir_all(dir).unwrap();
        }
        Self {
            _root: temp,
            root,
            proj,
            other,
            sibling,
            home,
            cwd,
        }
    }

    fn text(&self, path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn boundary_only(&self, project_dir: Option<&str>, cwd: &Path) -> JudgeClientRoot {
        self.boundary_with_home(project_dir, cwd, Some(&self.home))
    }

    fn boundary_with_home(
        &self,
        project_dir: Option<&str>,
        cwd: &Path,
        home: Option<&Path>,
    ) -> JudgeClientRoot {
        JudgeClientRoot::reported(Some(&self.text(cwd))).with_boundary_on(
            project_dir,
            home,
            cross_form::path_host(),
        )
    }
}

fn known(root: &JudgeClientRoot) -> &Path {
    match root.local() {
        Some(JudgeClientRoot::Known(path)) => path,
        other => panic!("expected a Known local root, got {other:?}"),
    }
}

#[test]
fn a_project_folder_above_the_cwd_becomes_the_boundary() {
    let tree = Tree::new();
    let root = tree.boundary_only(Some(&tree.text(&tree.proj)), &tree.cwd);
    assert_eq!(root.boundary(), Some(tree.proj.as_path()));
    assert_eq!(
        known(&root),
        tree.cwd.as_path(),
        "local() remains the join base"
    );
}

#[test]
fn a_cwd_outside_the_project_folder_gets_no_boundary() {
    let tree = Tree::new();
    let root = tree.boundary_only(Some(&tree.text(&tree.proj)), &tree.other);
    assert_eq!(root.boundary(), None);
}

#[test]
fn the_file_system_root_is_never_a_boundary() {
    let tree = Tree::new();
    let root = tree.boundary_only(Some("/"), &tree.cwd);
    assert_eq!(root.boundary(), None);
}

#[test]
fn the_home_folder_and_its_parents_are_excluded() {
    let tree = Tree::new();
    let child = tree.home.join("proj");
    std::fs::create_dir_all(&child).unwrap();

    let home = tree.boundary_only(Some(&tree.text(&tree.home)), &child);
    assert_eq!(home.boundary(), None, "the home folder is excluded");

    let parent = tree.boundary_only(Some(&tree.text(&tree.root)), &child);
    assert_eq!(parent.boundary(), None, "a parent of home is excluded");
}

#[test]
fn an_unknown_home_gives_no_boundary() {
    let tree = Tree::new();
    let project = tree.text(&tree.proj);

    let no_home = tree.boundary_with_home(Some(&project), &tree.cwd, None);
    assert_eq!(
        no_home.boundary(),
        None,
        "an unknown home refuses a boundary"
    );

    let missing_home = tree.root.join("not-a-home");
    let uncanonical = tree.boundary_with_home(Some(&project), &tree.cwd, Some(&missing_home));
    assert_eq!(
        uncanonical.boundary(),
        None,
        "a home that cannot be canonicalised refuses a boundary"
    );
}

#[test]
fn a_relative_blank_or_missing_project_folder_is_ignored() {
    let tree = Tree::new();
    let missing = tree.proj.join("nope");
    for project_dir in [
        Some("proj".to_string()),
        Some("   ".to_string()),
        Some("".to_string()),
        Some(tree.text(&missing)),
        None,
    ] {
        let root = tree.boundary_only(project_dir.as_deref(), &tree.cwd);
        assert_eq!(root.boundary(), None, "{project_dir:?}");
    }
}

#[cfg(unix)] // `std::os::unix::fs::symlink`
#[test]
fn a_symlinked_project_folder_uses_its_canonical_target() {
    let tree = Tree::new();
    let link = tree.root.join("proj-link");
    std::os::unix::fs::symlink(&tree.proj, &link).unwrap();
    let root = tree.boundary_only(Some(&tree.text(&link)), &tree.cwd);
    assert_eq!(root.boundary(), Some(tree.proj.as_path()));
}

#[cfg(unix)] // `std::os::unix::fs::symlink`
#[test]
fn a_symlink_to_another_folder_is_not_a_boundary() {
    let tree = Tree::new();
    let link = tree.root.join("other-link");
    std::os::unix::fs::symlink(&tree.other, &link).unwrap();
    let root = tree.boundary_only(Some(&tree.text(&link)), &tree.cwd);
    assert_eq!(root.boundary(), None);
}

#[test]
fn a_cwd_canonicalised_out_of_the_project_folder_gets_no_boundary() {
    let tree = Tree::new();
    let spelled = tree.proj.join("../sibling");
    let root = tree.boundary_only(Some(&tree.text(&tree.proj)), &spelled);
    assert_eq!(root.boundary(), None);
    assert_eq!(known(&root), tree.sibling.as_path());
}

#[test]
fn a_project_folder_equal_to_the_cwd_gets_no_boundary() {
    let tree = Tree::new();
    let root = tree.boundary_only(Some(&tree.text(&tree.cwd)), &tree.cwd);
    assert_eq!(root.boundary(), None, "cwd-only boundary is implicit");
}

#[test]
fn an_unknown_cwd_stays_unknown_with_no_boundary() {
    let tree = Tree::new();
    let missing = tree.root.join("not-here");
    let root = tree.boundary_only(Some(&tree.text(&tree.proj)), &missing);
    assert!(
        matches!(root.local(), Some(JudgeClientRoot::Unknown(_))),
        "the cwd is still Unknown: {root:?}"
    );
    assert_eq!(root.boundary(), None);
}
