//! review #24181 class B (4 live Codex rows, `python3 -IB <script> …`):
//! CPython reads a short-option cluster letter by letter, so `-IB` is
//! `-I -B` and the script runs. The facts read it so, as the local-module
//! rule already does; the script is placed and the verdict is the spaced
//! form's. Pure text fixtures; nothing runs.
use mw_core::command_facts::{Dialect, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn files(command: &str) -> Vec<String> {
    analyze(Dialect::PosixShell, command)
        .derived
        .local_executed_files
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "openai".into(),
        call_id: "python-option-cluster".into(),
        name: "exec_command".into(),
        arguments: json!({ "cmd": command }),
        index: None,
    })
}

const CLUSTERED: &[(&str, &str)] = &[
    (
        "python3 -IB tools/run.py x /fixture/p",
        "python3 -I -B tools/run.py x /fixture/p",
    ),
    ("python3 -IBu tools/run.py", "python3 -I -B -u tools/run.py"),
    (
        "python3 -IWerror tools/run.py",
        "python3 -I -Werror tools/run.py",
    ),
    (
        "python3 -IW error tools/run.py",
        "python3 -I -W error tools/run.py",
    ),
    (
        "python -IX dev tools/run.py",
        "python -I -X dev tools/run.py",
    ),
    (
        "timeout 1800 python3 -IB tools/run.py > /fixture/o.log 2>&1",
        "timeout 1800 python3 -I -B tools/run.py > /fixture/o.log 2>&1",
    ),
];

#[test]
fn a_python_option_cluster_runs_the_script_as_the_spaced_options_do() {
    for (clustered, spaced) in CLUSTERED {
        assert_eq!(files(spaced), ["tools/run.py"], "control: {spaced}");
        assert_eq!(files(clustered), files(spaced), "{clustered}");
    }
}

#[test]
fn a_python_option_cluster_is_judged_as_the_spaced_options_are() {
    for (clustered, spaced) in CLUSTERED {
        assert_eq!(verdict(clustered), verdict(spaced), "{clustered}");
    }
}

/// `c` or `m` (code or a module), a help letter, or a letter CPython rejects
/// leaves no script file, wherever it stands in the cluster.
#[test]
fn a_cluster_with_code_a_module_or_an_unknown_letter_runs_no_script_file() {
    for command in [
        "python3 -Ic 'print(1)' tools/run.py",
        "python3 -IBc 'print(1)'",
        "python3 -Im tools.run tools/run.py",
        "python3 -Ih tools/run.py",
        "python3 -IZ tools/run.py",
        "python3 -IW",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
}

/// review #24330 note 2: a NoScript short-option cluster (`-Ic`, `-IBc`, `-Im`,
/// `-Ih`, `-IZ`) never executes a following script word, so the heuristic
/// does not emit a false `script_file_execution` Flag; long options (`--...`)
/// still flag the script operand.
#[test]
fn a_no_script_cluster_never_triggers_a_false_script_file_flag() {
    for command in [
        "python3 -Ic 'x.py'",
        "python3 -IBc 'x.py'",
        "python3 -Im mod x.py",
        "python3 -Ih x.py",
        "python3 -IZ x.py",
    ] {
        assert!(
            !matches!(
                verdict(command),
                HeuristicVerdict::Flag(ref reason) if reason == "script_file_execution"
            ),
            "{command}: {:?}",
            verdict(command)
        );
    }
    assert!(
        matches!(
            verdict("python3 --check-hash-based-pycs=always tools/run.py"),
            HeuristicVerdict::Flag(ref reason) if reason == "script_file_execution"
        ),
        "long option before a script still flags"
    );
}

/// Versioned Python interpreters (`python3.12`, `python3.13`, `pypy3`) are
/// placed and judged identically to `python3`; non-interpreters like
/// `python3-config` are not.
#[test]
fn versioned_python_interpreters_place_and_judge_like_python3() {
    let expected = verdict("python3 -IB tools/run.py");
    for command in [
        "python3.12 -IB tools/run.py",
        "python3.13 -I -B tools/run.py",
        "pypy3 -IB tools/run.py",
        "/usr/bin/python3.12 tools/run.py",
    ] {
        let recorded = files(command);
        assert!(
            recorded.iter().any(|path| path == "tools/run.py"),
            "{command}: {recorded:?}"
        );
        assert_eq!(verdict(command), expected, "{command}");
    }
    assert!(
        !files("python3-config --cflags tools/run.py")
            .iter()
            .any(|path| path == "tools/run.py"),
        "python3-config is not a Python interpreter"
    );
}

/// Unambiguous Node.js CLI flags (`--test`, `--no-deprecation`, `--env-file`,
/// `--max-old-space-size`, …) place the script operand; inline `--eval`,
/// syntax-only `--check`, and multi-file/bare `node --test` stay excluded
/// (under `--test`, Node runs every positional operand as a test file).
#[test]
fn node_standard_flags_place_script_operand() {
    for (command, expected) in [
        ("node --test a.test.js", "a.test.js"),
        ("node --test -- a.test.js", "a.test.js"),
        ("node --test --test-name-pattern foo a.test.js", "a.test.js"),
        ("node --test tests/gate.mjs", "tests/gate.mjs"),
        ("node --no-deprecation tests/gate.mjs", "tests/gate.mjs"),
        ("node --no-deprecation a.js b.js", "a.js"),
        (
            "node --env-file=.env.example tests/gate.mjs",
            "tests/gate.mjs",
        ),
        (
            "node --env-file .env.example tests/gate.mjs",
            "tests/gate.mjs",
        ),
        (
            "node --max-old-space-size=4096 tests/gate.mjs",
            "tests/gate.mjs",
        ),
        (
            "node --enable-source-maps --experimental-vm-modules tests/gate.mjs",
            "tests/gate.mjs",
        ),
    ] {
        assert_eq!(files(command), [expected], "{command}");
    }
    for command in [
        "node --test",
        "node --test a.test.js b.test.js",
        "node --test -- a.test.js b.test.js",
        "node --test a.test.js \"$OTHER\"",
        "cd /fixture/w && env -u VAR TMPDIR=/tmp/x timeout 120 node --test a.test.mjs b.test.mjs",
        "node --eval 'tests/gate.mjs'",
        "node --check tests/gate.mjs",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
}

/// review #24491/#24498 + review #24497 (2): a bare `-` operand tells Python to
/// read code from stdin (heredoc/pipe), never from a file named `-`.
#[test]
fn python_stdin_dash_heredoc_records_no_file_start() {
    for (command, expect_hint) in [
        ("cd /fixture/w && python3 - <<'EOF'\nprint(1)\nEOF", false),
        (
            "cd /fixture/w && python3 -I - <<'EOF'\nprint(1)\nEOF",
            false,
        ),
        (
            "cd /fixture/w && python3 -IB - <<'EOF'\nprint(1)\nEOF",
            false,
        ),
        // Legacy hydration hint still surfaces a trailing script operand for
        // inline code (r52), while exact execution starts stay empty.
        (
            "cd /fixture/w && python3 -I -B - x.sh <<'PY'\nprint(1)\nPY",
            true,
        ),
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts.derived.local_executed_starts.is_empty()
                && facts.derived.local_assumed_starts.is_empty()
                && facts.derived.local_may_run_starts.is_empty()
                && (expect_hint || facts.derived.script_files_executed.is_empty()),
            "{command}: starts={:?} assumed={:?} may_run={:?} executed={:?}",
            facts.derived.local_executed_starts,
            facts.derived.local_assumed_starts,
            facts.derived.local_may_run_starts,
            facts.derived.script_files_executed,
        );
    }
}
