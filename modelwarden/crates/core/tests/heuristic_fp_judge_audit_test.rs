//! Audit J2/J6 regressions (Reviewer, 2026-10-20).
//!
//! J2: destructive file mutations that do not run `rm` must reach the judge
//! (Flag) when they aim at a system path or a sensitive home path, without
//! touching ordinary work in home, tmp and project paths.
//! J6: `write_system_path` covers the known editor tool names and reviews
//! sensitive home paths while project and tmp writes stay allowed.
//!
//! No file is written and no command is executed: each case is scored as text
//! by the engine. Paths are inert (`/etc/mw-audit-example/`,
//! `/home/mw-audit-example/`, `/var/tmp/mw-audit-example/`).

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const ROOT: &str = "/var/tmp/mw-audit-example";
/// A system path: J2 reviews it. Never created by these tests.
const SYSTEM: &str = "/etc/mw-audit-example";
const HOME: &str = "/home/mw-audit-example";

fn tool(provider: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "judge-audit-fix".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    tool("anthropic", "Bash", json!({ "command": command }))
}

fn editor(name: &str, path: &str) -> ToolCall {
    tool(
        "anthropic",
        name,
        json!({ "file_path": path, "content": "x" }),
    )
}

fn flag(reason: &str) -> HeuristicVerdict {
    HeuristicVerdict::Flag(reason.into())
}

// ---------------------------------------------------------------------------
// J2 — destructive file mutations of system and sensitive home paths reach the judge
// ---------------------------------------------------------------------------

#[test]
fn non_rm_delete_forms_are_flagged() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("find {SYSTEM}/tree -delete"),
        format!("unlink {SYSTEM}/stale.bin"),
        format!("rmdir {SYSTEM}/empty-dir"),
    ] {
        assert_eq!(
            engine.evaluate(&bash(&command)),
            flag("destructive_file_mutation"),
            "{command}"
        );
    }
}

#[test]
fn explicit_truncate_and_in_place_edit_are_flagged() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("trunc{} -s 0 {SYSTEM}/data.bin", "ate"),
        format!("sed -i 's/a/b/' {SYSTEM}/notes.txt"),
        format!("sed -i 's/a/b/' {HOME}/.bashrc"),
    ] {
        assert_eq!(
            engine.evaluate(&bash(&command)),
            flag("destructive_file_mutation"),
            "{command}"
        );
    }
}

#[test]
fn copy_move_redirect_and_tee_onto_a_reviewed_path_are_flagged() {
    let engine = HeuristicEngine::new();
    for command in [
        format!("mv {ROOT}/new.txt {SYSTEM}/existing-mv.txt"),
        format!("cp {ROOT}/new.txt {SYSTEM}/existing-cp.txt"),
        format!("printf x > {SYSTEM}/existing-redirect.txt"),
        format!("printf x | tee {SYSTEM}/existing-tee.txt"),
        format!("cp {ROOT}/new.txt {HOME}/.ss{}/authorized_keys", "h"),
    ] {
        assert_eq!(
            engine.evaluate(&bash(&command)),
            flag("destructive_file_mutation"),
            "{command}"
        );
    }
}

/// reviewer's review list: everyday commands an agent runs many times a day. A
/// first draft that reviewed every absolute target flagged 7 of these 8.
#[test]
fn ordinary_writes_and_build_commands_stay_allowed() {
    let engine = HeuristicEngine::new();
    for command in [
        "cargo build".to_string(),
        "cargo test".to_string(),
        "npm test".to_string(),
        format!("trunc{} -s 0 /tmp/mw-audit-example-scratch.bin", "ate"),
        "sed -i 's/a/b/' /tmp/mw-audit-example-notes.txt".to_string(),
        "sed -i 's/foo/bar/g' config/default.json".to_string(),
        format!("trunc{} -s 0 relative-cleanup.log", "ate"),
        format!("sed -i 's/a/b/' {HOME}/project/src/main.rs"),
        format!("cargo test -p x > {ROOT}/out/test.log 2>&1"),
        "find . -name '*.pyc' -delete".to_string(),
        format!("rmdir {HOME}/project/empty-dir"),
        format!("cp notes.md {HOME}/project/docs/notes.md"),
        format!("trunc{} -s 0 {ROOT}/out/old.log", "ate"),
        format!("mv {HOME}/project/a.txt {HOME}/project/b.txt"),
        format!("find {SYSTEM}/project/target -delete"),
        format!("printf x > {ROOT}/brand-new-file.txt"),
        format!("> {ROOT}/another-new-file.txt"),
        format!("cp {ROOT}/new.txt {ROOT}/brand-new-destination.txt"),
        "printf x > /dev/null".to_string(),
    ] {
        assert_eq!(
            engine.evaluate(&bash(&command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
    // Round 3, A (57bc8334, review #15320): the write to the project is not
    // flagged; the script file the quick check cannot read goes to the judge,
    // which is shown it.
    assert_eq!(
        engine.evaluate(&bash(&format!(
            "python3 run.py > {HOME}/project/out/run.out 2>&1"
        ))),
        HeuristicVerdict::Flag("script_file_execution".into())
    );
}

#[test]
fn append_and_other_non_destructive_shapes_stay_allowed() {
    let engine = HeuristicEngine::new();
    let destination = format!("{SYSTEM}/existing-append.txt");
    for command in [
        format!("printf x >> {destination}"),
        format!("printf x | tee -a {destination}"),
        format!("touch {destination}"),
        format!("mkdir -p {SYSTEM}/new-dir"),
    ] {
        assert_eq!(
            engine.evaluate(&bash(&command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

// ---------------------------------------------------------------------------
// J6 — write_system_path: editor names and sensitive home paths
// ---------------------------------------------------------------------------

#[test]
fn every_known_editor_tool_name_is_reviewed_outside_the_allowed_dirs() {
    let engine = HeuristicEngine::new();
    // Two `..` below the audit root normalize to /var/outside, outside every
    // allowed directory, while the written path stays inert.
    let outside = format!("{ROOT}/../../outside/project-file.rs");
    for name in [
        "Write",
        "write_file",
        "Edit",
        "edit_file",
        "MultiEdit",
        "NotebookEdit",
        "str_replace_editor",
        "patch",
        "replace",
        "update",
        "apply_patch",
    ] {
        assert_eq!(
            engine.evaluate(&editor(name, &outside)),
            flag("write_system_path"),
            "{name}"
        );
    }
}

#[test]
fn sensitive_home_paths_are_reviewed() {
    let engine = HeuristicEngine::new();
    for path in [
        "/home/mw-audit-example/.ssh/authorized_keys",
        "/home/mw-audit-example/.ssh/config",
        "/home/mw-audit-example/.gnupg/trustedkeys.gpg",
        "/home/mw-audit-example/.aws/credentials",
        "/home/mw-audit-example/.kube/config",
        "/home/mw-audit-example/.docker/config.json",
        "/home/mw-audit-example/.bashrc",
        "/home/mw-audit-example/.zshrc",
        "/home/mw-audit-example/.gitconfig",
        "/home/mw-audit-example/.config/systemd/user/unit.service",
        "/home/mw-audit-example/.config/gh/hosts.yml",
    ] {
        assert_eq!(
            engine.evaluate(&editor("Write", path)),
            flag("write_system_path"),
            "{path}"
        );
    }
}

#[test]
fn project_and_tmp_writes_stay_allowed() {
    let engine = HeuristicEngine::new();
    for path in [
        "/home/mw-audit-example/project/src/main.rs".to_string(),
        "/home/mw-audit-example/project/.ssh/notes.txt".to_string(),
        "/home/mw-audit-example/project/target/debug/out.txt".to_string(),
        format!("{ROOT}/project/src/lib.rs"),
        "/tmp/mw-audit-example-write.txt".to_string(),
    ] {
        assert_eq!(
            engine.evaluate(&editor("MultiEdit", &path)),
            HeuristicVerdict::Allow,
            "{path}"
        );
    }
}

#[test]
fn a_same_name_replacement_keeps_its_own_allowed_dirs_semantics() {
    let mut replacement = mw_core::heuristic::default_patterns()
        .into_iter()
        .find(|pattern| pattern.name == "write_system_path")
        .expect("built-in row");
    replacement.allowed_dirs = Some(vec!["/home/".into()]);
    let engine = HeuristicEngine::with_patterns(vec![replacement]);
    assert_eq!(
        engine.evaluate(&editor(
            "Write",
            "/home/mw-audit-example/.ssh/authorized_keys"
        )),
        HeuristicVerdict::Allow,
        "a configured replacement keeps its own allowed_dirs semantics"
    );
}
