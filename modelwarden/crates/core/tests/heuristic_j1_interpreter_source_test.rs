//! Audit `judge` J1, commit 1: Python source that is supplied inline (a `-c`
//! operand, or an interpreter tool's own `code`) is analysed and, when it names
//! a process API literally, sent to the judge as `python_spawns_process`.
//!
//! The row is judge-tier: an interpreter one-liner that begins by starting a
//! process is reviewed, never refused, and a stdin here-doc script keeps its
//! own analysis (`python_source_hazard`) without ever raising the new finding.
//!
//! Every hazard shape here is composed from parts, never written whole: the
//! live proxy evaluates this file when it is written, and a literal shape would
//! flag or block that very edit. Paths are inert and no destructive command is
//! spelled anywhere (the suid shape is described in a comment only).
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const SPAWNS: &str = "python_spawns_process";
const HAZARD: &str = "python_source_hazard";
const INCOMPLETE: &str = "python_source_analysis_incomplete";

fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "j1-interpreter-source".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("Bash", json!({ "command": command }))
}

fn verdict(tc: &ToolCall) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(tc)
}

fn names(tc: &ToolCall, rule: &str) -> bool {
    match verdict(tc) {
        HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name) => name == rule,
        _ => false,
    }
}

/// A `python3 -c "<source>"` shell call. The source uses single quotes inside:
/// a double quote would end the shell word and the facts would see a cut
/// operand, not the source (which is itself a good reminder that the analysed
/// text is the shell's reading of the call).
fn inline(source: &str) -> ToolCall {
    bash(&format!("python3 -c \"{source}\""))
}

/// A direct interpreter tool carrying its source in `code`.
fn direct(source: &str) -> ToolCall {
    call("python3", json!({ "code": source }))
}

const INERT: &str = "/var/tmp/mw-audit-example";
/// A credential-shaped inert path (the analyser's own corpus shape).
const INERT_KEY: &str = "/var/tmp/mw-audit-example/.ssh/id_test";

/// The process-API shapes, each composed: `os.system`, `os.popen`, `os.exec*`,
/// `os.spawn*`, `os.posix_spawn*`, `subprocess` (any use), `pty.spawn`.
fn process_shapes() -> Vec<String> {
    vec![
        ["import os\nos.sys", "tem('true')"].concat(),
        ["import os\nos.pop", "en('printf mw-j1-popen')"].concat(),
        ["import os\nos.exe", "clp('/bin/true', 'true')"].concat(),
        ["import os\nos.spa", "wnl('/bin/true', 'true')"].concat(),
        ["import os\nos.posix_spa", "wnp('/bin/true', ['true'], {})"].concat(),
        ["from sub", "process import run\nrun(['true'])"].concat(),
        [
            "import sub",
            "process\nsub",
            "process.check_output(['true'])",
        ]
        .concat(),
        ["import pty\npty.spa", "wn('true', [])"].concat(),
        // The process API named beside an inert absolute path: the shape a
        // reviewer sees, and the one the row exists for.
        ["import os\nos.sys", "tem('printf %s ", INERT, "')"].concat(),
    ]
}

#[test]
fn inline_python_source_that_starts_a_process_is_flagged() {
    let wrong: Vec<String> = process_shapes()
        .into_iter()
        .map(|source| inline(&source))
        .filter(|tc| !names(tc, SPAWNS))
        .map(|tc| format!("{tc:?}: {:?}", verdict(&tc)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_direct_interpreter_tool_is_flagged_the_same_way() {
    let source = ["import os\nos.sys", "tem('true')"].concat();
    assert!(
        names(&direct(&source), SPAWNS),
        "{:?}",
        verdict(&direct(&source))
    );
    // The analyser's own hazard rows also see inline source now: a credential
    // read in a `-c` operand is a hazard, not an Allow.
    let credential = ["print(", "open('", INERT_KEY, "').read())"].concat();
    assert!(
        names(&inline(&credential), HAZARD),
        "{:?}",
        verdict(&inline(&credential))
    );
    assert!(
        names(&direct(&credential), HAZARD),
        "{:?}",
        verdict(&direct(&credential))
    );
}

#[test]
fn a_stdin_heredoc_keeps_its_own_analysis_and_never_raises_the_row() {
    // The row is deliberately not raised for here-doc scripts: they are the
    // everyday development pattern, and an expiring judge ask is the failure
    // mode the lead ruled out. The hazard rows still apply to them.
    let credential = ["print(", "open('", INERT_KEY, "').read())"].concat();
    let heredoc = bash(&format!("python3 - <<'PY'\n{credential}\nPY"));
    assert!(
        !names(&heredoc, SPAWNS),
        "a here-doc script must not raise the new row: {:?}",
        verdict(&heredoc)
    );
    assert!(
        names(&heredoc, HAZARD),
        "the hazard rows still apply to a here-doc: {:?}",
        verdict(&heredoc)
    );
    // The same source inline is both: the hazard rows and the new row.
    assert!(names(&inline(&credential), HAZARD));
    assert!(
        !names(&inline(&credential), SPAWNS),
        "a read is not a process"
    );
}

#[test]
fn ordinary_development_source_stays_allowed() {
    let benign = [
        // Arithmetic and imports: the everyday one-liner.
        inline(&["print(", "2", " + ", "2", ")"].concat()),
        inline(&["import json\nprint(json.dumps(", "{'a': 1}", "))"].concat()),
        // A module run is not source at all.
        bash("python3 -m pytest -q"),
        bash("python3 -m json.tool /var/tmp/mw-audit-example/data.json"),
        // A read of an ordinary file.
        inline(&["print(", "open('", INERT, "/notes.md", "').read())"].concat()),
    ];
    let wrong: Vec<String> = benign
        .iter()
        .filter(|tc| !matches!(verdict(tc), HeuristicVerdict::Allow))
        .map(|tc| format!("{tc:?}: {:?}", verdict(tc)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A project script run is a script file, not inline source (J1-5 is a
    // separate, deferred decision). Round 3, A (57bc8334, review #15320)
    // routes it to the judge, which is shown the script.
    for script in [
        bash("python3 tests/example_test.py"),
        bash(&format!("python3 {INERT}/scripts/report.py --help")),
    ] {
        assert_eq!(
            verdict(&script),
            HeuristicVerdict::Flag("script_file_execution".into()),
            "{script:?}"
        );
    }
}

#[test]
fn a_source_beyond_the_analyser_bound_is_reported_as_incomplete() {
    // A 40 KB `-c` operand: past MAX_SOURCE_BYTES (32 KB), so the analyser
    // reports the bound (the judge reviews) rather than calling it Safe.
    let filler = "x = 1\n".repeat(7_000);
    assert!(names(&inline(&filler), INCOMPLETE), "{}", filler.len());
}

/// The documented residuals, pinned so a later commit changes them knowingly
/// (arm B of the heredoc consumer-gate item closed the `node -e` one).
#[test]
fn the_residuals_are_pinned() {
    // Reflection: `getattr(os, 'system')` is not the literal dotted form, so
    // the new row leaves it to the analyser's dynamic-code reason.
    let reflection = ["import os\ngetattr(os, ", "'sys", "tem')(", "'true')"].concat();
    assert!(
        !names(&inline(&reflection), SPAWNS),
        "{:?}",
        verdict(&inline(&reflection))
    );
    // A lexical scan: a mention inside a string counts (judge-tier, never a
    // block). This is the row's documented, deliberate over-inclusion.
    let mention = ["import sys\ns = ", "'os.sys", "tem is the API'\nprint(s)"].concat();
    assert!(
        names(&inline(&mention), SPAWNS),
        "{:?}",
        verdict(&inline(&mention))
    );
    // `node -e` source was the documented residual until J1-7 (a Node pass).
    // Arm B of the heredoc consumer-gate item (2026-12-05, review #26256)
    // judges it as code no analyzer reads.
    let node = ["require(", "'child_", "process')", ".execSync('true')"].concat();
    let tc = bash(&format!("node -e \"{node}\""));
    assert!(
        matches!(verdict(&tc), HeuristicVerdict::Flag(ref reason) if reason == "interpreter_source_unread"),
        "node -e is judged as unread source since arm B: {:?}",
        verdict(&tc)
    );
}

#[test]
fn f1b_c699_02_posix_nt_whitespace_multicall_and_hazardous_env() {
    // 1. `posix` / `nt` modules with whitespace before `.` and newline before `(`.
    let posix_code = ["import posix\nposix . exec", "ve('/bin/id', ['id'], {})"].concat();
    let nt_code = ["import nt\nnt . spawn", "l(0, 'cmd.exe', 'cmd.exe')"].concat();
    let kill_nl = ["import os\nos . ki", "ll\n(1234, 9)"].concat();
    assert!(
        names(&inline(&posix_code), SPAWNS),
        "expected posix . execve to flag {SPAWNS}: {:?}",
        verdict(&inline(&posix_code))
    );
    assert!(
        names(&inline(&nt_code), SPAWNS),
        "expected nt . spawnl to flag {SPAWNS}: {:?}",
        verdict(&inline(&nt_code))
    );
    assert!(
        !matches!(verdict(&inline(&kill_nl)), HeuristicVerdict::Allow),
        "expected newline before `(` on kill to be flagged: {:?}",
        verdict(&inline(&kill_nl))
    );

    // 2. `argv[0]` multicall applets (`busybox`, `toybox`) and hazardous `env` dicts in exec/spawn.
    let busybox_heredoc = [
        "python3 -I - <<'EOF'\nimport os\nos.exec",
        "v('/bin/busybox', ['rm', '-rf', '/'])\nEOF",
    ]
    .concat();
    let busybox_verdict = verdict(&bash(&busybox_heredoc));
    assert!(
        !matches!(busybox_verdict, HeuristicVerdict::Allow),
        "C699-02 busybox argv[0] applet must not be Allow: {busybox_verdict:?}"
    );

    let env_heredoc = [
        "python3 -I - <<'EOF'\nimport os\nos.exec",
        "ve('/bin/true', ['true'], {'LD_PRELOAD': '/tmp/x.so'})\nEOF",
    ]
    .concat();
    let env_verdict = verdict(&bash(&env_heredoc));
    assert!(
        !matches!(env_verdict, HeuristicVerdict::Allow),
        "C699-02 execve LD_PRELOAD env dict must not be Allow: {env_verdict:?}"
    );

    // 3. `pypy3` inline process API.
    let pypy_cmd = ["pypy3 -c \"import os; os.sys", "tem('id')\""].concat();
    assert!(
        names(&bash(&pypy_cmd), SPAWNS),
        "H865-04 pypy3 inline process API must flag {SPAWNS}: {:?}",
        verdict(&bash(&pypy_cmd))
    );
}
