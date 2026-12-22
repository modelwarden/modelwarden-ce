//! Plan judge-codex-patch-call-view (review #24772, review #24786): a bare
//! `apply_patch` string, the call view the proxy evaluates beside a Codex
//! patch's per-file views, is read by the built-in `write_system_path` row
//! through its own hunk headers (the V4A parser the views come from), not as
//! one path made of the whole patch text. In-project patches are no longer
//! flagged; out-of-tree targets, a `Move to` outside, an unknown folder and
//! anything the parser rejects still are. Plan r1 (review #24797): only
//! inside the grouped patch scope the proxy sets for a patch it split into
//! per-file views; a bare string elsewhere keeps the text reading. Plan r2
//! (review #24844): with the call's folder known, a relative hunk path is
//! read against that folder only, not also the proxy's. Text fixtures only.

use mw_core::heuristic::{CallCwd, HeuristicEngine, enter_call_cwd, enter_grouped_patch_call};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const PROJECT: &str = "/home/mw-test-user/project";

fn patch_call(patch: &str) -> ToolCall {
    ToolCall {
        provider: "openai_responses".into(),
        call_id: "call_patch".into(),
        name: "apply_patch".into(),
        arguments: Value::String(patch.into()),
        index: Some(0),
    }
}

fn verdict(cwd: CallCwd, patch: &str) -> HeuristicVerdict {
    let _cwd = enter_call_cwd(cwd);
    let _grouped = enter_grouped_patch_call();
    HeuristicEngine::new().evaluate(&patch_call(patch))
}

fn known() -> CallCwd {
    CallCwd::Known(PROJECT.into())
}

fn flagged() -> HeuristicVerdict {
    HeuristicVerdict::Flag("write_system_path".into())
}

/// Plan r2 (review #24844): relative names that do not exist under the test
/// process's folder (`crates/core`), so they pass only by the call-cwd
/// reading, never by the proxy-folder one.
const IN_PROJECT: &[(&str, &str)] = &[
    (
        "add, relative",
        "*** Begin Patch\n*** Add File: mw-worker-src/new.rs\n+pub fn new() {}\n*** End Patch\n",
    ),
    (
        "update, relative",
        "*** Begin Patch\n*** Update File: mw-worker-src/lib.rs\n@@\n-old\n+new\n*** End Patch\n",
    ),
    (
        "delete, relative",
        "*** Begin Patch\n*** Delete File: mw-worker-src/old.rs\n*** End Patch\n",
    ),
    (
        "update and move inside the project",
        "*** Begin Patch\n*** Update File: mw-worker-src/a.rs\n*** Move to: mw-worker-src/b.rs\n@@\n-a\n+b\n*** End Patch\n",
    ),
    (
        "several files, absolute inside the project",
        "*** Begin Patch\n*** Add File: /home/mw-test-user/project/docs/notes.md\n+notes\n*** Update File: mw-worker-src/lib.rs\n@@\n-x\n+y\n*** End Patch\n",
    ),
    (
        "a heredoc wrapper and CRLF, as Codex accepts",
        "<<'EOF'\r\n*** Begin Patch\r\n*** Add File: mw-worker-src/w.rs\r\n+w\r\n*** End Patch\r\nEOF",
    ),
];

#[test]
fn an_in_project_codex_patch_is_not_flagged_by_write_system_path() {
    let wrong: Vec<String> = IN_PROJECT
        .iter()
        .filter_map(|(label, patch)| {
            let found = verdict(known(), patch);
            (found != HeuristicVerdict::Allow).then(|| format!("{label}: {found:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "in-project patches flagged:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn a_patch_target_outside_the_allowed_folders_is_still_flagged() {
    let rows: &[(&str, CallCwd, &str)] = &[
        (
            "a system file",
            known(),
            "*** Begin Patch\n*** Add File: /etc/mw-test.conf\n+x\n*** End Patch\n",
        ),
        (
            "a sensitive home path",
            known(),
            "*** Begin Patch\n*** Update File: /home/mw-test-user/.ssh/config\n@@\n-a\n+b\n*** End Patch\n",
        ),
        (
            "a relative path that climbs out",
            known(),
            "*** Begin Patch\n*** Add File: ../../../../../../../../etc/mw-test.conf\n+x\n*** End Patch\n",
        ),
        (
            "a move to a system folder",
            known(),
            "*** Begin Patch\n*** Update File: src/a.rs\n*** Move to: /etc/a.rs\n@@\n-a\n+b\n*** End Patch\n",
        ),
        (
            "one in-project file and one system file",
            known(),
            "*** Begin Patch\n*** Add File: src/ok.rs\n+ok\n*** Delete File: /etc/mw-test.conf\n*** End Patch\n",
        ),
        (
            "a relative path with no known folder",
            CallCwd::Unknown,
            "*** Begin Patch\n*** Add File: src/new.rs\n+x\n*** End Patch\n",
        ),
        (
            "a relative path with the folder not supplied (a replay or preview)",
            CallCwd::NotSupplied,
            "*** Begin Patch\n*** Add File: mw-worker-src/new.rs\n+x\n*** End Patch\n",
        ),
        (
            "another environment's paths",
            known(),
            "*** Begin Patch\n*** Environment ID: env-1\n*** Add File: src/new.rs\n+x\n*** End Patch\n",
        ),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(label, cwd, patch)| {
            let found = verdict(cwd.clone(), patch);
            (found != flagged()).then(|| format!("{label}: {found:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "outside targets not flagged:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn a_bare_string_the_patch_parser_rejects_keeps_the_text_reading() {
    for (label, text) in [
        ("not a patch", "please update src/lib.rs"),
        ("no hunk", "*** Begin Patch\n*** End Patch\n"),
        (
            "no end marker",
            "*** Begin Patch\n*** Add File: src/new.rs\n+x\n",
        ),
        (
            "an unknown header",
            "*** Begin Patch\n*** Copy File: src/new.rs\n*** End Patch\n",
        ),
    ] {
        assert_eq!(verdict(known(), text), flagged(), "{label}");
    }
}

/// review #24797: a bare `apply_patch` string outside the grouped patch scope
/// (the ordinary path, where no per-file views carry the file checks) keeps
/// the text reading, in-project or not; and the scope ends with its guard.
#[test]
fn outside_the_grouped_patch_scope_a_bare_patch_string_keeps_the_text_reading() {
    let ordinary = |patch: &str| {
        let _cwd = enter_call_cwd(known());
        HeuristicEngine::new().evaluate(&patch_call(patch))
    };
    for (label, patch) in IN_PROJECT {
        assert_eq!(ordinary(patch), flagged(), "{label}");
    }
    {
        let _grouped = enter_grouped_patch_call();
        let _cwd = enter_call_cwd(known());
        assert_eq!(
            HeuristicEngine::new().evaluate(&patch_call(IN_PROJECT[0].1)),
            HeuristicVerdict::Allow,
            "precondition: inside the scope"
        );
    }
    assert_eq!(ordinary(IN_PROJECT[0].1), flagged(), "the guard restores");
}

/// A file view the proxy generates from a patch: `write_file`/`edit` with the
/// patch item it came from.
fn file_view(name: &str, path: &str) -> ToolCall {
    ToolCall {
        provider: "openai_responses".into(),
        call_id: "call_patch".into(),
        name: name.into(),
        arguments: json!({"path": path, "content": "x\n", "_builtin_item": "apply_patch"}),
        index: Some(0),
    }
}

/// Plan r3 (review #24861): inside the grouped scope (which the proxy sets for
/// the file views it generates from a patch too) a relative path in a file
/// view is read in the call's folder; an ordinary editor call, an unknown
/// folder and a climb out keep the Flag.
#[test]
fn a_generated_file_view_reads_a_relative_path_in_the_call_folder() {
    let evaluate = |grouped: bool, cwd: CallCwd, name: &str, path: &str| {
        let _cwd = enter_call_cwd(cwd);
        let _scope = grouped.then(enter_grouped_patch_call);
        HeuristicEngine::new().evaluate(&file_view(name, path))
    };
    let inside = "mw-worker-src/new.rs";
    let climbs = "../../../../../../../../etc/mw-test.conf";
    for name in ["write_file", "edit"] {
        assert_eq!(
            evaluate(true, known(), name, inside),
            HeuristicVerdict::Allow,
            "{name}"
        );
        // A8-F2: a known call cwd resolves relative paths inside PROJECT
        // (never against the proxy process's own cwd).
        assert_eq!(
            evaluate(false, known(), name, inside),
            HeuristicVerdict::Allow,
            "{name}: ordinary with known call cwd"
        );
        // A8-F2: without a call cwd, relative paths fail closed to Flag.
        assert_eq!(
            evaluate(false, CallCwd::NotSupplied, name, inside),
            flagged(),
            "{name}: ordinary without call cwd"
        );
        assert_eq!(
            evaluate(true, CallCwd::Unknown, name, inside),
            flagged(),
            "{name}: unknown folder"
        );
        assert_eq!(
            evaluate(true, known(), name, climbs),
            flagged(),
            "{name}: climbs out"
        );
        assert_eq!(
            evaluate(false, known(), name, climbs),
            flagged(),
            "{name}: ordinary climbs out"
        );
    }
}
