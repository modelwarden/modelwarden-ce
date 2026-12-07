//! U25-R5b (Reviewer H1 #13578, Reviewer F1/S2 #13576/#13605, review #13599/#13614,
//! Coordinator #13607): every process API the analysis can name is read.
//! Before, a heredoc `os.popen(x)`, `os.execv('/bin/sh', ['sh', '-c', x])`,
//! `pty.spawn(x)` or an asyncio subprocess was analysis Safe and an Allow.
//! The shell-string APIs go through `os.system`'s path, the argv APIs build
//! the vector they run (the program given, not the display name), and the
//! R5 rules then apply unchanged.
//!
//! Every row comes from reviewer's measured probe (R5 v5 against R5 v5 + R5b).
//! The analysis status is checked separately from the heredoc verdict.
//! Sources are inert data; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::python_hazards::{PythonAnalysisStatus, analyze_python_source};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const PRELUDE: &str = "import os, subprocess, sys, pty, asyncio\nx = sys.argv[1]\n";
const PROTECTED_DELETE: &str = "python.protected_subprocess_delete";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Clear,
    Incomplete,
    /// Analysis Hazard with the protected-delete reason.
    Hazard,
}

fn heredoc_verdict(source: &str) -> HeuristicVerdict {
    HeuristicEngine::shared_default().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "python-process-api".into(),
        name: "Bash".into(),
        arguments: json!({ "command": format!("python3 -I - <<'PYEOF'\n{source}\nPYEOF") }),
        index: None,
    })
}

fn check(rows: &[(&str, Expect)]) {
    let mut wrong = Vec::new();
    for (body, expect) in rows {
        let source = format!("{PRELUDE}{body}");
        let analysis = analyze_python_source(&source);
        let analysis_ok = match expect {
            Expect::Clear => analysis.status == PythonAnalysisStatus::Safe,
            Expect::Incomplete => analysis.status == PythonAnalysisStatus::Incomplete,
            Expect::Hazard => {
                analysis.status == PythonAnalysisStatus::Hazard
                    && analysis.reasons.contains(&PROTECTED_DELETE)
            }
        };
        if !analysis_ok {
            wrong.push(format!(
                "{} => expected {expect:?}, analysis {:?} {:?} {:?}",
                body.replace('\n', " | "),
                analysis.status,
                analysis.limit,
                analysis.reasons
            ));
        }
        let verdict = heredoc_verdict(&source);
        let verdict_ok = match expect {
            Expect::Clear => verdict == HeuristicVerdict::Allow,
            Expect::Incomplete | Expect::Hazard => verdict != HeuristicVerdict::Allow,
        };
        if !verdict_ok {
            wrong.push(format!(
                "{} => expected {expect:?}, heredoc {verdict:?}",
                body.replace('\n', " | ")
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

use Expect::{Clear, Hazard, Incomplete};

#[test]
fn a_shell_string_api_is_read_like_os_system() {
    check(&[
        ("os.popen(x)", Incomplete),
        ("from os import popen\npopen(x)", Incomplete),
        ("subprocess.getoutput(x)", Incomplete),
        ("import posix\nposix.system(x)", Incomplete),
        (
            "asyncio.run(asyncio.create_subprocess_shell(x))",
            Incomplete,
        ),
        ("os.popen('ls -la').read()", Clear),
        ("subprocess.getstatusoutput('git status')", Clear),
    ]);
}

#[test]
fn an_argv_api_runs_the_program_it_is_given() {
    check(&[
        ("os.execv('/bin/sh', ['sh', '-c', x])", Incomplete),
        ("os.execl('/bin/sh', 'sh', '-c', x)", Incomplete),
        ("os.posix_spawn('/bin/sh', ['sh', '-c', x], {})", Incomplete),
        ("os.spawnl(os.P_WAIT, '/bin/sh', 'sh', '-c', x)", Incomplete),
        ("os.spawnl(os.P_WAIT, x, 'tool')", Incomplete),
        ("pty.spawn(x)", Incomplete),
        (
            "asyncio.run(asyncio.create_subprocess_exec('sh', '-c', x))",
            Incomplete,
        ),
        (
            "os.execv('/bin/rmdir', ['rmdir', '/etc/modelwarden-example'])",
            Hazard,
        ),
        ("os.execvp('git', ['git', 'status'])", Clear),
        (
            "os.execle('/usr/bin/git', 'git', 'status', {'A': 'b'})",
            Clear,
        ),
        ("pty.spawn(['git', 'status'])", Clear),
        (
            "asyncio.run(asyncio.create_subprocess_exec('git', 'status'))",
            Clear,
        ),
    ]);
}

/// review #13605 S2: code run by file or module name.
#[test]
fn code_run_by_file_or_module_name_is_reviewed() {
    check(&[
        (
            "import runpy\nrunpy.run_path('/var/tmp/mwfp/x.py')",
            Incomplete,
        ),
        ("import runpy\nrunpy.run_module('json')", Incomplete),
        ("import importlib\nimportlib.import_module(x)", Incomplete),
        (
            "import importlib\nprint(importlib.import_module('json').dumps({}))",
            Clear,
        ),
        ("def system(c):\n    print(c)\nsystem(x)", Clear),
    ]);
}
