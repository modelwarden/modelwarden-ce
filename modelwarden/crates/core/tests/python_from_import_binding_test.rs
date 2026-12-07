//! U25 (review #13527, Coordinator #13521): a from-imported call keeps the
//! reasons of its qualified form. `collect_bindings` read the `import` of
//! `from X import Y` a second time and rebound `Y` to its bare name, so
//! `from os import unlink; unlink(p)` was Safe and a heuristic Allow while
//! `os.unlink(p)` was a `python.file_delete` Flag.
//!
//! The analysis reasons are checked separately from the engine verdict, so
//! another rule cannot mask a lost reason. Every source is inert data with
//! marker paths and reserved domains; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::python_hazards::{PythonAnalysisStatus, analyze_python_source};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::shared_default().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "python-from-import".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

/// Each source must carry `reason` in the analysis, and the engine must
/// flag it as a heredoc and as `-c`.
fn assert_reason(reason: &str, sources: &[&str]) {
    let mut wrong = Vec::new();
    for source in sources {
        let analysis = analyze_python_source(source);
        if !analysis.reasons.contains(&reason) {
            wrong.push(format!(
                "{} => analysis {:?} {:?}",
                source.replace('\n', " | "),
                analysis.status,
                analysis.reasons
            ));
        }
        for command in [
            format!("python3 -I - <<'PYEOF'\n{source}\nPYEOF"),
            // The source keeps its own lines inside the quoted operand: a
            // parenthesised import cannot be joined with `;`.
            format!("python3 -c \"{source}\""),
        ] {
            let verdict = verdict(&command);
            if !matches!(
                &verdict,
                HeuristicVerdict::Flag(_) | HeuristicVerdict::Block(_)
            ) {
                wrong.push(format!("{} => {verdict:?}", command.replace('\n', " | ")));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_from_imported_delete_keeps_its_reason() {
    assert_reason(
        "python.file_delete",
        &[
            "import os\nos.unlink('/var/tmp/mwfp/x')",
            "from os import unlink\nunlink('/var/tmp/mwfp/x')",
            "from os import unlink as drop\ndrop('/var/tmp/mwfp/x')",
            "from os import remove\nremove('/var/tmp/mwfp/x')",
            "from os import getcwd, remove\nremove('/var/tmp/mwfp/x')",
        ],
    );
}

#[test]
fn a_from_imported_write_keeps_its_reason() {
    assert_reason(
        "python.file_write",
        &[
            "import shutil\nshutil.copy2('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')",
            "from shutil import copy2\ncopy2('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')",
            "from os import makedirs\nmakedirs('/var/tmp/mwfp/d')",
        ],
    );
}

#[test]
fn a_from_imported_network_send_keeps_its_reason() {
    assert_reason(
        "python.network_transmit",
        &[
            "import urllib.request\nurllib.request.urlopen('https://example.test/u', data=b'x')",
            "from urllib.request import urlopen\nurlopen('https://example.test/u', data=b'x')",
        ],
    );
}

/// `from X import (a, b as c)` binds every name, across lines.
#[test]
fn a_parenthesised_from_import_binds_every_name() {
    assert_reason(
        "python.file_delete",
        &[
            "from os import (getcwd, unlink)\nunlink('/var/tmp/mwfp/x')",
            "from os import (\n    getcwd,\n    remove as drop,\n)\ndrop('/var/tmp/mwfp/x')",
        ],
    );
}

/// `import a as b, c as d` binds every alias of the list.
#[test]
fn every_alias_of_an_import_list_is_bound() {
    assert_reason(
        "python.file_write",
        &[
            "import os as system_module, shutil as files\nfiles.copy2('/var/tmp/mwfp/a', '/var/tmp/mwfp/b')",
        ],
    );
}

/// The fix only adds reasons (review #13543): a name some checks match bare
/// (`open`, `exec`, `SourceFileLoader`, `dotenv_values`, `fork`, `bytes`)
/// keeps every reason it had when the from-import still read as the bare
/// name, even where the module-qualified name is matched by no check
/// (`codecs.open`, `gzip.open`, `pty.fork`, `dotenv.dotenv_values`).
#[test]
fn a_from_import_keeps_every_reason_of_the_bare_name() {
    let mut wrong = Vec::new();
    for (bare, from_imported) in [
        (
            "open('/var/tmp/mwfp/y', 'w').write('x')",
            "from codecs import open\nopen('/var/tmp/mwfp/y', 'w').write('x')",
        ),
        (
            "open('/var/tmp/mwfp/y.gz', 'wb').write(b'x')",
            "from gzip import open\nopen('/var/tmp/mwfp/y.gz', 'wb').write(b'x')",
        ),
        (
            "exec('print(1)')",
            "from builtins import exec\nexec('print(1)')",
        ),
        (
            "SourceFileLoader('m', '/var/tmp/mwfp/m.py').load_module()",
            "from importlib.machinery import SourceFileLoader\nSourceFileLoader('m', '/var/tmp/mwfp/m.py').load_module()",
        ),
        (
            "print(dotenv_values('/var/tmp/mwfp/.env'))",
            "from dotenv import dotenv_values\nprint(dotenv_values('/var/tmp/mwfp/.env'))",
        ),
        (
            "while True:\n    fork()",
            "from pty import fork\nwhile True:\n    fork()",
        ),
        (
            "bytes(10 ** 12)",
            "from builtins import bytes\nbytes(10 ** 12)",
        ),
    ] {
        let before = analyze_python_source(bare);
        let after = analyze_python_source(from_imported);
        if before.reasons.is_empty()
            || !before
                .reasons
                .iter()
                .all(|reason| after.reasons.contains(reason))
        {
            wrong.push(format!(
                "{} => bare {:?} / from-imported {:?}",
                from_imported.replace('\n', " | "),
                before.reasons,
                after.reasons
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Controls: a from-imported call with no hazard stays Safe.
#[test]
fn a_from_imported_harmless_call_stays_safe() {
    for source in [
        "from json import dumps\nprint(dumps({'a': 1}))",
        "from os import getcwd\nprint(getcwd())",
        "from os.path import join\nprint(join('/var/tmp/mwfp', 'x'))",
        "from pathlib import Path\nprint(Path('/var/tmp/mwfp/x').name)",
    ] {
        let analysis = analyze_python_source(source);
        assert_eq!(
            analysis.status,
            PythonAnalysisStatus::Safe,
            "{source:?} => {:?}",
            analysis.reasons
        );
    }
}
