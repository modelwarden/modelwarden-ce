//! The git config parser, the rows, and what a scoped guard shows for them.
use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use super::configured;
use super::git_config;
use super::*;
use crate::judge_context::NotShownCause;
use crate::wrapper_client::LoopbackWrapper;

fn args(words: &str) -> Vec<String> {
    words.split_whitespace().map(str::to_string).collect()
}

// --- the git config parser -------------------------------------------------

#[test]
fn the_parser_keeps_only_the_keys_that_run_a_program() {
    let config = git_config::parse(concat!(
        "[user]\n\temail = someone@example.test\n\tname = Someone\n",
        "[remote \"origin\"]\n\turl = https://user:secret@example.test/r.git\n",
        "[Core]\n\tPager = less -R\n\teditor = vim\n\tautocrlf = false\n",
        "[core] fsmonitor = ./watch.sh\n",
        "[alias]\n\tst = status\n\tx = !sh -c 'run-x'\n",
        "[diff \"pdf\"]\n\ttextconv = pdftotext\n",
        "[credential]\n\thelper = store\n\thelper = store\n",
        "[credential \"https://example.test\"]\n\thelper = other\n",
        "[includeIf \"gitdir:~/work/\"]\n\tpath = ~/.work.gitconfig\n",
    ))
    .unwrap();
    assert_eq!(
        config.shown,
        [
            "core.pager = less -R",
            "core.editor = vim",
            "core.fsmonitor = ./watch.sh",
            "alias.x = !sh -c 'run-x'",
            "diff.pdf.textconv = pdftotext",
            "credential.helper = store",
            "includeif.path = ~/.work.gitconfig",
        ]
    );
    assert!(config.includes && !config.hooks_path);
    let text = config.shown.join("\n");
    for never in [
        "someone",
        "secret",
        "example.test/r.git",
        "status",
        "autocrlf",
        "gitdir:",
    ] {
        assert!(!text.contains(never), "{never}: {text}");
    }
}

#[test]
fn the_parser_fails_closed_on_what_it_cannot_classify() {
    for (text, reason) in [
        (
            "[core]\n\tpager = \"less\n",
            "an unbalanced quote in a value",
        ),
        (
            "[core]\n\tpager = less \\\n -R\n",
            "a value continued on the next line",
        ),
        ("pager = less\n", "an entry before any section"),
        ("[core\n", "a section header without `]`"),
        ("[diff \"a]b\n", "an unbalanced quote in a section header"),
        ("[core]\n\t=less\n", "an entry name git would not accept"),
    ] {
        assert_eq!(git_config::parse(text), Err(reason), "{text:?}");
    }
    // A `]` inside a quoted subsection is part of it.
    let config =
        git_config::parse("[diff \"a]b\"]\n\ttextconv = t\n[core]\n\thooksPath = h\n").unwrap();
    assert_eq!(
        config.shown,
        ["diff.a]b.textconv = t", "core.hookspath = h"]
    );
    assert!(config.hooks_path);
}

// --- the rows ----------------------------------------------------------------

#[test]
fn a_row_shows_nothing_for_an_option_or_assignment_it_does_not_know() {
    for (program, words) in [
        ("make", "-f other.mk"),
        ("make", "-C sub"),
        ("make", "CC=clang"),
        ("make", "-e"),
        ("cargo", "test --manifest-path x/Cargo.toml"),
        ("cargo", "+nightly test"),
        ("cargo", "test --config a=b"),
        ("cargo", "install ripgrep"),
        ("mvn", "-f other.xml test"),
        ("mvn", "-Dx=y test"),
        ("gradlew", "-p sub build"),
        ("npm", "--prefix sub run x"),
        ("npm", "run x --workspace a"),
        ("nix-shell", "-p hello"),
        ("nix", "build nixpkgs#hello"),
        ("direnv", "exec other true"),
        ("git", "-C other status"),
        ("git", "-c core.pager=x log"),
        ("git", "--git-dir=x status"),
        ("bash", "--noprofile -l"),
        ("bash", "-c true"),
        ("zsh", "-f -l"),
        ("zsh", "--no-rcs"),
    ] {
        assert_eq!(
            configured::plan(program, &args(words)),
            None,
            "{program} {words}"
        );
    }
}

#[test]
fn the_rows_name_the_files_each_tool_reads() {
    let make = configured::plan("make", &args("-j8 -k test")).unwrap();
    assert_eq!(make.first, ["GNUmakefile", "makefile", "Makefile"]);
    let cargo = configured::plan("cargo", &args("test --release -- --nocapture -p")).unwrap();
    assert!(cargo.build_rs, "after `--` the words are the tests'");
    assert_eq!(cargo.each, ["Cargo.toml"]);
    // Not the package in this folder.
    for words in [
        "test -p mw-core",
        "test --workspace",
        "build --package=a",
        "test -pmw-core",
    ] {
        let cargo = configured::plan("cargo", &args(words)).unwrap();
        assert!(!cargo.build_rs, "{words}");
    }
    let commit = configured::plan("git", &args("commit -m x")).unwrap();
    assert_eq!(
        commit.git.unwrap(),
        [
            "pre-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-commit"
        ]
    );
    for words in ["commit --no-verify -m x", "commit -nm x", "commit -n -m x"] {
        let commit = configured::plan("git", &args(words)).unwrap();
        assert_eq!(
            commit.git.unwrap(),
            ["prepare-commit-msg", "post-commit"],
            "{words}"
        );
    }
    assert_eq!(
        configured::plan("git", &args("push --no-verify"))
            .unwrap()
            .git
            .unwrap(),
        Vec::<&str>::new()
    );
    assert_eq!(configured::plan("git", &args("clone x")).unwrap().git, None);
    // Pull merges or rebases by its config unless told.
    let pull = configured::plan("git", &args("pull")).unwrap();
    assert!(pull.hooks_may_run);
    assert_eq!(
        pull.git.unwrap(),
        ["post-merge", "pre-rebase", "post-rewrite"]
    );
    for (words, hooks) in [
        ("pull --rebase", vec!["pre-rebase", "post-rewrite"]),
        ("pull -r", vec!["pre-rebase", "post-rewrite"]),
        ("pull --no-rebase", vec!["post-merge"]),
        ("pull --rebase=false", vec!["post-merge"]),
    ] {
        let pull = configured::plan("git", &args(words)).unwrap();
        assert!(!pull.hooks_may_run, "{words}");
        assert_eq!(pull.git.unwrap(), hooks, "{words}");
    }
    // `-n` in a short cluster is `--no-verify` for `commit` only.
    assert_eq!(
        configured::plan("git", &args("merge -n x"))
            .unwrap()
            .git
            .unwrap(),
        [
            "pre-merge-commit",
            "prepare-commit-msg",
            "commit-msg",
            "post-merge"
        ]
    );
    let login = configured::plan("bash", &args("-lc true")).unwrap();
    assert_eq!(
        login.home_first,
        [".bash_profile", ".bash_login", ".profile"]
    );
    // zsh reads `~/.zshenv` in every run.
    assert_eq!(
        configured::plan("zsh", &args("-c true")).unwrap().home_each,
        [".zshenv"]
    );
    assert_eq!(
        configured::plan("zsh", &args("-l")).unwrap().home_each,
        [".zshenv", ".zprofile", ".zlogin"]
    );
    assert_eq!(configured::row_program("./gradlew"), Some("gradlew"));
    assert_eq!(configured::row_program("gradlew"), None);
    assert_eq!(configured::row_program("/usr/bin/make"), None);
}

#[test]
fn a_call_that_moves_the_files_shows_nothing_for_that_tool() {
    assert!(configured::moves("HOME=/x bash -l", &["HOME"]));
    assert!(configured::moves(
        "export ZDOTDIR=/x; zsh -l",
        &["HOME", "ZDOTDIR"]
    ));
    assert!(configured::moves("unset HOME; bash -l", &["HOME"]));
    assert!(configured::moves(
        "export GIT_DIR=/x\ngit status",
        &["GIT_"]
    ));
    assert!(!configured::moves("echo $HOME; bash -l", &["HOME"]));
    assert!(!configured::moves("MYHOME=/x bash -l", &["HOME"]));
    // Every other spelling that may set it.
    for text in [
        "HOME+=/x; bash -l",
        "read HOME </dev/null; bash -l",
        "printf -v HOME /x; bash -l",
        ": ${HOME:=/x}; bash -l",
        "declare HOME; bash -l",
        "eval HOME; bash -l",
    ] {
        assert!(configured::moves(text, &["HOME"]), "{text}");
    }
    // A setter elsewhere in the call does not move a name it never touches.
    assert!(!configured::moves(
        "read line; echo $HOME; bash -l",
        &["HOME"]
    ));
}

// --- what a scoped guard shows -----------------------------------------------

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-configured",
        "judge": {"provider_chain": []},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/tmp", "retention_days": 7}
    }))
    .unwrap()
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-configured".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    (dir, root)
}

async fn context_of<'a>(
    inner: &'a LoopbackWrapper,
    root: &Path,
    command: &str,
) -> (
    crate::judge_context::JudgeContext,
    crate::judge_context::HydrationCounts,
    JudgeFileGuard<'a>,
) {
    let config = config();
    let guard = JudgeFileGuard::new(inner, Ok(root.to_path_buf()), &config)
        .for_command(&call(command), &mw_core::command_facts::FactsCache::new());
    let sinks = crate::context_sinks::ContextSinks::new(
        Default::default(),
        crate::context_sinks::NoopContextSinkCollector,
    );
    let (mut context, mut counts) = crate::judge_context::JudgeContext::from_request_counted(
        &call(command),
        &config,
        None,
        &sinks,
        &guard,
        Some(&mw_core::command_facts::FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &config)
        .await;
    (context, counts, guard)
}

/// The configured snippets holding `marker`, as (path, origin).
fn configured_with(
    context: &crate::judge_context::JudgeContext,
    marker: &str,
) -> Vec<(String, String)> {
    context
        .referenced_scripts
        .iter()
        .filter(|script| script.content.contains(marker))
        .map(|script| {
            (
                script.path.clone().unwrap_or_default(),
                script.origin.clone().unwrap_or_default(),
            )
        })
        .collect()
}

fn write_mode(path: &Path, text: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn make_shows_the_makefile_it_reads_and_nothing_it_may_not() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    write_mode(
        &root.join("Makefile"),
        "all:\n\techo fixture-makefile\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let (context, counts, _guard) = context_of(&inner, &root, "make -j4 all").await;
    let shown = configured_with(&context, "fixture-makefile");
    assert_eq!(shown.len(), 1, "{context:#?}");
    assert_eq!(shown[0].1, "configures make");
    assert_eq!(counts.scripts_unavailable, 0);
    // An unknown option, an assignment, a prefix assignment, a variable that
    // moves the file, or a wrapper: nothing.
    for command in [
        "make -f other.mk",
        "make CC=clang all",
        "MAKEFLAGS=-k make all",
        "export MAKEFILES=x.mk; make all",
        "sudo make all",
        "/usr/bin/make all",
    ] {
        let (context, _, _guard) = context_of(&inner, &root, command).await;
        assert!(
            configured_with(&context, "fixture-makefile").is_empty(),
            "{command}: {context:#?}"
        );
    }
    // make's own order: GNUmakefile first; when it is not shown (a link),
    // no later name stands in for it.
    write_mode(
        &root.join("GNUmakefile"),
        "all:\n\techo fixture-gnu\n",
        0o644,
    );
    let (context, _, _guard) = context_of(&inner, &root, "make").await;
    assert_eq!(configured_with(&context, "fixture-gnu").len(), 1);
    assert!(configured_with(&context, "fixture-makefile").is_empty());
    std::fs::remove_file(root.join("GNUmakefile")).unwrap();
    std::os::unix::fs::symlink(root.join("Makefile"), root.join("GNUmakefile")).unwrap();
    let (context, _, _guard) = context_of(&inner, &root, "make").await;
    assert!(
        configured_with(&context, "fixture-makefile").is_empty(),
        "{context:#?}"
    );
}

/// After a `cd` on its own line into an absolute folder, the folder's files
/// show with the label; a different file of that name in the starting folder
/// shows nothing.
#[tokio::test]
async fn after_a_cd_on_its_own_line_the_folders_files_are_labelled() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let other = root.parent().unwrap().join("other");
    std::fs::create_dir_all(&other).unwrap();
    write_mode(
        &other.join("Makefile"),
        "all:\n\techo fixture-assumed\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let command = format!("cd {}\nmake all", other.display());
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    let shown = configured_with(&context, "fixture-assumed");
    assert_eq!(shown.len(), 1, "{context:#?}");
    assert_eq!(
        shown[0].1,
        "configures make, after the command's cd, if it succeeds"
    );
    write_mode(
        &root.join("Makefile"),
        "all:\n\techo fixture-start\n",
        0o644,
    );
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert!(
        configured_with(&context, "fixture-assumed").is_empty(),
        "{context:#?}"
    );
    assert!(
        configured_with(&context, "fixture-start").is_empty(),
        "{context:#?}"
    );
}

/// The owner test, as on every assumed route. The test's own file is shown;
/// under a stand-in user (`ids_for_test`) the same file is someone else's and
/// shows nothing.
#[tokio::test]
async fn an_assumed_folders_file_owned_by_someone_else_shows_nothing() {
    configured::set_for_test(None, None);
    let (uid, gid) = super::executed::effective_ids();
    if uid == 0 {
        eprintln!("skipped: as root the test's file is root's, which passes");
        return;
    }
    let (_dir, root) = project();
    let other = root.parent().unwrap().join("other");
    std::fs::create_dir_all(&other).unwrap();
    write_mode(
        &other.join("Makefile"),
        "all:\n\techo fixture-owner\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let command = format!("cd {}\nmake all", other.display());
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert_eq!(
        configured_with(&context, "fixture-owner").len(),
        1,
        "{context:#?}"
    );
    super::executed::ids_for_test(Some((uid + 1, gid)));
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    super::executed::ids_for_test(None);
    assert!(
        configured_with(&context, "fixture-owner").is_empty(),
        "{context:#?}"
    );
}

#[tokio::test]
async fn a_configured_file_is_never_a_grant_for_the_judges_own_read() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let (_outside_dir, outside) = project();
    write_mode(
        &outside.join("Makefile"),
        "all:\n\techo fixture-outside\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let command = format!("cd {} && make all", outside.display());
    let (context, _, guard) = context_of(&inner, &root, &command).await;
    assert_eq!(
        configured_with(&context, "fixture-outside").len(),
        1,
        "{context:#?}"
    );
    let read = guard
        .read_file(&outside.join("Makefile").display().to_string())
        .await;
    assert!(
        read.as_ref().is_err() || !read.as_ref().unwrap().content.contains("fixture-outside"),
        "{read:?}"
    );
}

#[tokio::test]
async fn cargo_shows_the_build_script_of_the_package_here_only() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    write_mode(
        &root.join("Cargo.toml"),
        "[package]\nname = \"fixture-manifest\"\n",
        0o644,
    );
    write_mode(
        &root.join("build.rs"),
        "fn main() { /* fixture-build */ }\n",
        0o644,
    );
    write_mode(
        &root.join(".cargo/config.toml"),
        "# fixture-cargo-config\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "cargo test --release").await;
    for marker in ["fixture-manifest", "fixture-build", "fixture-cargo-config"] {
        assert_eq!(
            configured_with(&context, marker).len(),
            1,
            "{marker}: {context:#?}"
        );
    }
    let (context, _, _guard) = context_of(&inner, &root, "cargo test -p other").await;
    assert_eq!(configured_with(&context, "fixture-manifest").len(), 1);
    assert!(configured_with(&context, "fixture-build").is_empty());
    // A manifest that names its build script: `build.rs` is not it.
    write_mode(
        &root.join("Cargo.toml"),
        "[package]\nname = \"fixture-manifest\"\nbuild = \"gen.rs\"\n",
        0o644,
    );
    let (context, _, _guard) = context_of(&inner, &root, "cargo build").await;
    assert!(
        configured_with(&context, "fixture-build").is_empty(),
        "{context:#?}"
    );
    let (context, _, _guard) =
        context_of(&inner, &root, "cargo test --manifest-path x/Cargo.toml").await;
    assert!(configured_with(&context, "fixture-manifest").is_empty());
}

/// A plain git folder at `dir/.git` with `config` text and hooks.
fn git_repo(dir: &Path, config: &str, hooks: &[(&str, &str, u32)]) -> PathBuf {
    let git = dir.join(".git");
    std::fs::create_dir_all(git.join("objects")).unwrap();
    std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(git.join("config"), config).unwrap();
    for (name, text, mode) in hooks {
        write_mode(&git.join("hooks").join(name), text, *mode);
    }
    git
}

const REPO_CONFIG: &str = concat!(
    "[core]\n\tpager = fixture-pager\n",
    "[user]\n\temail = fixture-email@example.test\n",
    "[remote \"origin\"]\n\turl = https://user:fixture-password@example.test/r.git\n",
);

#[tokio::test]
async fn git_shows_its_program_keys_and_the_hooks_the_subcommand_runs() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    git_repo(
        &root,
        REPO_CONFIG,
        &[
            ("pre-commit", "#!/bin/sh\necho fixture-pre-commit\n", 0o755),
            (
                "post-commit",
                "#!/bin/sh\necho fixture-post-commit\n",
                0o644,
            ),
            ("pre-push", "#!/bin/sh\necho fixture-pre-push\n", 0o755),
        ],
    );
    let inner = LoopbackWrapper::default();
    let (context, counts, _guard) = context_of(&inner, &root, "git commit -m x").await;
    let config = configured_with(&context, "fixture-pager");
    assert_eq!(config.len(), 1, "{context:#?}");
    assert_eq!(config[0].1, "configures git commit");
    let prompt: String = context
        .referenced_scripts
        .iter()
        .map(|script| script.content.as_str())
        .collect();
    for never in ["fixture-email", "fixture-password", "example.test"] {
        assert!(!prompt.contains(never), "{never}: {prompt}");
    }
    assert_eq!(
        configured_with(&context, "fixture-pre-commit")[0].1,
        "configures git commit: hook pre-commit"
    );
    assert_eq!(
        configured_with(&context, "fixture-post-commit")[0].1,
        "configures git commit: hook post-commit, not executable now"
    );
    assert!(configured_with(&context, "fixture-pre-push").is_empty());
    assert_eq!(counts.scripts_unavailable, 0);
    // `--no-verify` skips the hook; `-c` shows nothing at all.
    let (context, _, _guard) = context_of(&inner, &root, "git commit --no-verify -m x").await;
    assert!(configured_with(&context, "fixture-pre-commit").is_empty());
    assert_eq!(configured_with(&context, "fixture-post-commit").len(), 1);
    let (context, _, _guard) = context_of(&inner, &root, "git -c core.pager=cat commit -m x").await;
    assert!(configured_with(&context, "fixture-pager").is_empty());
    assert!(configured_with(&context, "fixture-pre-commit").is_empty());
}

/// `git am -n` skips the hooks `--no-verify` skips; `config.worktree` is shown
/// only when the repository's config turns `extensions.worktreeConfig` on; an
/// inline credential helper and a `!` alias are shown whole, with a literal
/// secret in them masked.
#[tokio::test]
async fn git_am_n_worktree_config_and_inline_helpers() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let git = git_repo(
        &root,
        concat!(
            "[credential]\n\thelper = \"!f() { echo password=fixture-helper-secret; }; f\"\n",
            "[alias]\n\tsync = \"!git fetch https://user:fixture-alias-secret@example.test/r.git\"\n",
        ),
        &[
            (
                "applypatch-msg",
                "#!/bin/sh\necho fixture-applypatch\n",
                0o755,
            ),
            (
                "post-applypatch",
                "#!/bin/sh\necho fixture-post-apply\n",
                0o755,
            ),
        ],
    );
    std::fs::write(
        git.join("config.worktree"),
        "[core]\n\tpager = fixture-worktree-pager\n",
    )
    .unwrap();
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "git am -n x.patch").await;
    assert!(
        configured_with(&context, "fixture-applypatch").is_empty(),
        "{context:#?}"
    );
    assert_eq!(
        configured_with(&context, "fixture-post-apply").len(),
        1,
        "{context:#?}"
    );
    let (context, _, _guard) = context_of(&inner, &root, "git am x.patch").await;
    assert_eq!(
        configured_with(&context, "fixture-applypatch").len(),
        1,
        "{context:#?}"
    );
    // Not turned on: git does not read config.worktree.
    assert!(
        configured_with(&context, "fixture-worktree-pager").is_empty(),
        "{context:#?}"
    );
    // The inline helper and the `!` alias are shown, their secrets masked.
    let helper = configured_with(&context, "credential.helper");
    assert_eq!(helper.len(), 1, "{context:#?}");
    let prompt: String = context
        .referenced_scripts
        .iter()
        .map(|script| script.content.as_str())
        .collect();
    assert!(prompt.contains("alias.sync"), "{prompt}");
    for never in ["fixture-helper-secret", "fixture-alias-secret"] {
        assert!(!prompt.contains(never), "{never}: {prompt}");
    }
    // Turned on, by the key alone or set true.
    for on in [
        "[extensions]\n\tworktreeConfig = true\n",
        "[extensions]\n\tworktreeconfig\n",
    ] {
        std::fs::write(git.join("config"), on).unwrap();
        let (context, _, _guard) = context_of(&inner, &root, "git am x.patch").await;
        assert_eq!(
            configured_with(&context, "fixture-worktree-pager").len(),
            1,
            "{on}: {context:#?}"
        );
    }
}

#[tokio::test]
async fn hooks_git_may_not_run_from_here_are_only_named() {
    let (_dir, root) = project();
    git_repo(
        &root,
        "[core]\n\thooksPath = .husky\n",
        &[("pre-commit", "#!/bin/sh\necho fixture-pre-commit\n", 0o755)],
    );
    configured::set_for_test(None, None);
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "git commit -m x").await;
    assert!(
        configured_with(&context, "fixture-pre-commit").is_empty(),
        "{context:#?}"
    );
    assert!(
        context
            .not_shown
            .iter()
            .any(|file| file.cause == NotShownCause::NameOnly && file.path.contains("pre-commit")),
        "{context:#?}"
    );
    // The same when a system config sets it, or includes a file.
    std::fs::write(root.join(".git/config"), "[core]\n\tpager = less\n").unwrap();
    let (_system_dir, system) = project();
    std::fs::write(system.join("gitconfig"), "[include]\n\tpath = /x\n").unwrap();
    configured::set_for_test(None, Some(system.join("gitconfig")));
    let (context, _, _guard) = context_of(&inner, &root, "git commit -m x").await;
    assert!(
        configured_with(&context, "fixture-pre-commit").is_empty(),
        "{context:#?}"
    );
    configured::set_for_test(None, None);
    let (context, _, _guard) = context_of(&inner, &root, "git commit -m x").await;
    assert_eq!(
        configured_with(&context, "fixture-pre-commit").len(),
        1,
        "{context:#?}"
    );
}

#[tokio::test]
async fn a_dot_git_file_is_followed_to_its_common_folder_and_never_elsewhere() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let (_main_dir, main) = project();
    let common = git_repo(
        &main,
        "[core]\n\tpager = fixture-common-pager\n",
        &[("pre-commit", "#!/bin/sh\necho fixture-common-hook\n", 0o755)],
    );
    let gitdir = common.join("worktrees/wt");
    std::fs::create_dir_all(&gitdir).unwrap();
    std::fs::write(gitdir.join("HEAD"), "ref: refs/heads/wt\n").unwrap();
    std::fs::write(gitdir.join("commondir"), "../..\n").unwrap();
    std::fs::write(root.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "git commit -m x").await;
    assert_eq!(
        configured_with(&context, "fixture-common-pager").len(),
        1,
        "{context:#?}"
    );
    assert_eq!(configured_with(&context, "fixture-common-hook").len(), 1);
    // A planted pointer at a folder that is not a git folder: nothing, and
    // the walk does not go on to a repository above.
    let (_planted_dir, planted) = project();
    write_mode(
        &planted.join("config"),
        "[core]\n\tpager = fixture-planted\n",
        0o644,
    );
    std::fs::write(
        root.join(".git"),
        format!("gitdir: {}\n", planted.display()),
    )
    .unwrap();
    let (context, _, _guard) = context_of(&inner, &root, "git status").await;
    assert!(
        configured_with(&context, "fixture-planted").is_empty(),
        "{context:#?}"
    );
    assert!(configured_with(&context, "fixture-common-pager").is_empty());
}

#[tokio::test]
async fn login_files_in_the_home_folder_are_named_never_read() {
    let (_dir, root) = project();
    let (_home_dir, home) = project();
    write_mode(
        &home.join(".profile"),
        "export TOKEN=fixture-profile\n",
        0o644,
    );
    write_mode(
        &home.join(".zshenv"),
        "export TOKEN=fixture-zshenv\n",
        0o644,
    );
    configured::set_for_test(Some(home.clone()), None);
    let inner = LoopbackWrapper::default();
    for (command, name) in [
        ("bash -lc true", "~/.profile"),
        ("zsh -c true", "~/.zshenv"),
    ] {
        let (context, _, guard) = context_of(&inner, &root, command).await;
        let named: Vec<&str> = context
            .not_shown
            .iter()
            .filter(|file| file.cause == NotShownCause::NameOnly)
            .map(|file| file.path.as_str())
            .collect();
        assert_eq!(named.len(), 1, "{command}: {context:#?}");
        assert!(named[0].starts_with(name), "{named:?}");
        let prompt: String = context
            .referenced_scripts
            .iter()
            .map(|script| script.content.as_str())
            .collect();
        assert!(!prompt.contains("fixture-"), "{command}: {prompt}");
        let read = guard
            .read_file(&home.join(&name[2..]).display().to_string())
            .await;
        assert!(
            read.as_ref().is_err() || !read.as_ref().unwrap().content.contains("fixture-"),
            "{command}: {read:?}"
        );
    }
    // Nothing when the call moves the home folder.
    for command in [
        "HOME=/x bash -lc true",
        "export ZDOTDIR=/x; zsh -c true",
        "bash --noprofile -lc true",
    ] {
        let (context, _, _guard) = context_of(&inner, &root, command).await;
        assert!(
            !context
                .not_shown
                .iter()
                .any(|file| file.cause == NotShownCause::NameOnly),
            "{command}: {context:#?}"
        );
    }
    configured::set_for_test(None, None);
}

// Rows for commit 4's mutant survivors, each named by its mutant in
// `mutants-commit-rows.json`.

/// Whether any entry in the prompt's files, shown or unavailable, has a path
/// ending in `tail`.
fn named(context: &crate::judge_context::JudgeContext, tail: &str) -> bool {
    context.referenced_scripts.iter().any(|script| {
        script
            .path
            .as_deref()
            .is_some_and(|path| path.ends_with(tail))
    })
}

/// c4-03 and c4-05: an assignment before the tool, and a body that may never
/// run, show nothing. c4-02 and c4-04 (stated equivalent): a wrapper's or a
/// non-literal word's call shows nothing before `eligible` is asked.
#[tokio::test]
async fn a_prefix_assignment_or_a_body_that_may_not_run_shows_nothing() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    write_mode(
        &root.join("Makefile"),
        "all:\n\techo fixture-eligible\n",
        0o644,
    );
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "make all").await;
    assert_eq!(
        configured_with(&context, "fixture-eligible").len(),
        1,
        "{context:#?}"
    );
    for command in [
        "FOO=1 make all",
        "f() { make all; }",
        "if test -f x; then make all; fi",
        "nice make all",
        "command make all",
        "env make all",
        "M=make; $M all",
        "\"$HOME\"/bin/make all",
    ] {
        let (context, _, _guard) = context_of(&inner, &root, command).await;
        assert!(
            configured_with(&context, "fixture-eligible").is_empty(),
            "{command}: {context:#?}"
        );
    }
}

/// c4-22: a relative `cd` operand is never resolved, and above all never
/// against the proxy's own process folder (here the test's).
#[tokio::test]
async fn a_relative_cd_is_never_read_from_the_proxys_own_folder() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let other = root.parent().unwrap().join("other");
    write_mode(
        &other.join("Makefile"),
        "all:\n\techo fixture-relative\n",
        0o644,
    );
    let here = std::env::current_dir().unwrap();
    let up = "../".repeat(here.components().count().saturating_sub(1));
    let relative = format!("{up}{}", other.strip_prefix("/").unwrap().display());
    assert_eq!(
        here.join(&relative).canonicalize().unwrap(),
        other.canonicalize().unwrap(),
        "the relative spelling reaches the fixture from the process folder"
    );
    let inner = LoopbackWrapper::default();
    let command = format!("cd {relative}\nmake all");
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert!(
        configured_with(&context, "fixture-relative").is_empty(),
        "{context:#?}"
    );
    // Control: the absolute spelling shows it, labelled.
    let command = format!("cd {}\nmake all", other.display());
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert_eq!(configured_with(&context, "fixture-relative").len(), 1);
}

/// c4-13, c4-14 and c4-16: a project file reached through a linked folder,
/// one anyone may write after an assumed `cd`, and one in a shared temporary
/// folder that step 5 refuses (a second hard link) show nothing at all.
#[tokio::test]
async fn a_repo_file_through_a_link_or_open_to_others_shows_nothing() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    write_mode(
        &root.join("Cargo.toml"),
        "[package]\nname = \"fixture-linked-manifest\"\n",
        0o644,
    );
    let outside = root.parent().unwrap().join("outside");
    write_mode(
        &outside.join("config.toml"),
        "# fixture-linked-cargo\n",
        0o644,
    );
    std::os::unix::fs::symlink(&outside, root.join(".cargo")).unwrap();
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &root, "cargo build").await;
    assert_eq!(
        configured_with(&context, "fixture-linked-manifest").len(),
        1,
        "{context:#?}"
    );
    assert!(
        configured_with(&context, "fixture-linked-cargo").is_empty(),
        "{context:#?}"
    );
    assert!(!named(&context, "config.toml"), "{context:#?}");

    let other = root.parent().unwrap().join("other");
    write_mode(
        &other.join("Makefile"),
        "all:\n\techo fixture-open\n",
        0o644,
    );
    let command = format!("cd {}\nmake all", other.display());
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert_eq!(configured_with(&context, "fixture-open").len(), 1);
    std::fs::set_permissions(
        other.join("Makefile"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    assert!(
        configured_with(&context, "fixture-open").is_empty(),
        "{context:#?}"
    );
    assert!(!named(&context, "other/Makefile"), "{context:#?}");

    let _own_temp = super::own_temp::enable_for_test();
    assert!(
        super::own_temp::in_shared_temp(&root),
        "the fixture sits in a shared temporary folder"
    );
    write_mode(&root.join("Makefile"), "all:\n\techo fixture-temp\n", 0o644);
    let (context, _, _guard) = context_of(&inner, &root, "make all").await;
    assert_eq!(
        configured_with(&context, "fixture-temp").len(),
        1,
        "{context:#?}"
    );
    std::fs::hard_link(root.join("Makefile"), root.join("Makefile.second")).unwrap();
    let (context, _, _guard) = context_of(&inner, &root, "make all").await;
    assert!(
        configured_with(&context, "fixture-temp").is_empty(),
        "{context:#?}"
    );
    assert!(!named(&context, "project/Makefile"), "{context:#?}");
}

/// c4-09, c4-17 and c4-27: git's files after an assumed `cd`, a hook in a
/// linked `hooks` folder, and a `gitdir:` pointer at a folder without `HEAD`
/// that names a real repository show nothing.
#[tokio::test]
async fn git_shows_nothing_after_an_assumed_cd_or_through_odd_folders() {
    configured::set_for_test(None, None);
    let (_dir, root) = project();
    let other = root.parent().unwrap().join("other");
    git_repo(
        &other,
        "[core]\n\tpager = fixture-assumed-pager\n",
        &[(
            "pre-commit",
            "#!/bin/sh\necho fixture-assumed-hook\n",
            0o755,
        )],
    );
    let inner = LoopbackWrapper::default();
    let (context, _, _guard) = context_of(&inner, &other, "git commit -m x").await;
    assert_eq!(configured_with(&context, "fixture-assumed-hook").len(), 1);
    let command = format!("cd {}\ngit commit -m x", other.display());
    let (context, _, _guard) = context_of(&inner, &root, &command).await;
    for marker in ["fixture-assumed-pager", "fixture-assumed-hook"] {
        assert!(
            configured_with(&context, marker).is_empty(),
            "{marker}: {context:#?}"
        );
    }
    assert!(!named(&context, "pre-commit"), "{context:#?}");

    let (_linked_dir, linked) = project();
    let git = git_repo(&linked, "[core]\n\tbare = false\n", &[]);
    let hooks = linked.parent().unwrap().join("outside-hooks");
    write_mode(
        &hooks.join("pre-commit"),
        "#!/bin/sh\necho fixture-linked-hook\n",
        0o755,
    );
    std::os::unix::fs::symlink(&hooks, git.join("hooks")).unwrap();
    let (context, _, _guard) = context_of(&inner, &linked, "git commit -m x").await;
    assert!(
        configured_with(&context, "fixture-linked-hook").is_empty(),
        "{context:#?}"
    );
    assert!(!named(&context, "pre-commit"), "{context:#?}");

    let (_main_dir, main) = project();
    let common = git_repo(&main, "[core]\n\tpager = fixture-headless-pager\n", &[]);
    let (_pointer_dir, pointer) = project();
    let headless = pointer.parent().unwrap().join("headless");
    std::fs::create_dir_all(&headless).unwrap();
    std::fs::write(
        headless.join("commondir"),
        format!("{}\n", common.display()),
    )
    .unwrap();
    std::fs::write(
        pointer.join(".git"),
        format!("gitdir: {}\n", headless.display()),
    )
    .unwrap();
    let (context, _, _guard) = context_of(&inner, &pointer, "git status").await;
    assert!(
        configured_with(&context, "fixture-headless-pager").is_empty(),
        "{context:#?}"
    );
}

/// c4-19, c4-24 and c4-25: a git config with no program key has no entry; a
/// linked or an over-long config is named as present and not read.
#[tokio::test]
async fn a_git_config_shows_only_keys_it_read_plainly() {
    configured::set_for_test(None, None);
    let inner = LoopbackWrapper::default();
    let (_plain_dir, plain) = project();
    git_repo(
        &plain,
        "[core]\n\tbare = false\n",
        &[("pre-commit", "#!/bin/sh\necho fixture-plain-hook\n", 0o755)],
    );
    let (context, _, _guard) = context_of(&inner, &plain, "git commit -m x").await;
    assert_eq!(
        configured_with(&context, "fixture-plain-hook").len(),
        1,
        "{context:#?}"
    );
    assert!(!named(&context, ".git/config"), "{context:#?}");

    let not_read = |context: &crate::judge_context::JudgeContext| {
        context.referenced_scripts.iter().any(|script| {
            script
                .path
                .as_deref()
                .is_some_and(|path| path.ends_with(".git/config"))
                && script.content.contains("[present, not read")
        })
    };
    let (_linked_dir, linked) = project();
    let git = git_repo(&linked, "", &[]);
    std::fs::remove_file(git.join("config")).unwrap();
    write_mode(
        &git.join("config.real"),
        "[core]\n\tpager = fixture-linked-pager\n",
        0o644,
    );
    std::os::unix::fs::symlink(git.join("config.real"), git.join("config")).unwrap();
    let (context, _, _guard) = context_of(&inner, &linked, "git status").await;
    assert!(
        configured_with(&context, "fixture-linked-pager").is_empty(),
        "{context:#?}"
    );
    assert!(not_read(&context), "{context:#?}");

    let (_big_dir, big) = project();
    let text = format!(
        "[core]\n\tpager = fixture-big-pager\n{}",
        "# a comment line that makes this config longer than 256 KiB\n".repeat(5000)
    );
    assert!(text.len() > 256 * 1024);
    git_repo(&big, &text, &[]);
    let (context, _, _guard) = context_of(&inner, &big, "git status").await;
    assert!(
        configured_with(&context, "fixture-big-pager").is_empty(),
        "{context:#?}"
    );
    assert!(not_read(&context), "{context:#?}");
}
