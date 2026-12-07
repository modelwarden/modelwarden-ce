//! U25-R5 (review #13527/#13591/#13631, review #13576/#13605/#13615, Reviewer
//! drafts, Coordinator #13559/#13607/#13613): a heredoc Python script that
//! runs a command the analysis cannot read is reviewed. Before, an unread
//! list element (`['sh', '-c', open(f).read()]`), a whole unread command, an
//! interpreter running a file, a wrapper's unread program, a second command
//! after a newline or inside `{ …; }`, a code-loading assignment, `find
//! -exec`, an unread `sed`/`awk` script or `executable=` was analysis Safe
//! and a heredoc Allow, with no judge call under `flagged_only`.
//!
//! Every row comes from reviewer's measured probe (HEAD `3b0783e2` against R5
//! v5). Each is checked twice: the analysis status (and its reason), then
//! the engine verdict on the `python3 -I -` heredoc, separately. Sources are
//! inert data: marker paths under `/var/tmp/mwfp`, the protected marker
//! `/etc/modelwarden-example` with `rmdir` only, and nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::python_hazards::{PythonAnalysisStatus, analyze_python_source};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const PRELUDE: &str =
    "import os, subprocess, sys\nx = sys.argv[1]\nopts = {}\nflag = len(sys.argv) > 2\n";
const PROTECTED_DELETE: &str = "python.protected_subprocess_delete";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    /// Analysis Safe and a heredoc Allow.
    Clear,
    /// Analysis Incomplete and a heredoc that is not an Allow.
    Incomplete,
    /// Analysis Hazard with the protected-delete reason, and a heredoc that
    /// is not an Allow.
    Hazard,
}

fn heredoc_verdict(source: &str) -> HeuristicVerdict {
    HeuristicEngine::shared_default().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "python-hidden-command".into(),
        name: "Bash".into(),
        arguments: json!({ "command": format!("python3 -I - <<'PYEOF'\n{source}\nPYEOF") }),
        index: None,
    })
}

fn check<S: AsRef<str>>(rows: &[(S, Expect)]) {
    let mut wrong = Vec::new();
    for (body, expect) in rows {
        let body = body.as_ref();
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

/// The measured hole: an element the analysis cannot read is no longer
/// dropped, so it decides when it is the program or code.
#[test]
fn an_unread_list_element_that_could_be_code_is_reviewed() {
    check(&[
        (
            "subprocess.run(['sh', '-c', open('/var/tmp/mwfp/c').read()])",
            Incomplete,
        ),
        ("subprocess.run(('sh', '-c', x))", Incomplete),
        ("subprocess.run(args=['sh', '-c', x])", Incomplete),
        ("subprocess.run(x)", Incomplete),
        ("subprocess.run([x, 'status'])", Incomplete),
        ("subprocess.run(['git'] + [x])", Incomplete),
        ("CMD = ['git', 'status']\nsubprocess.run(CMD)", Incomplete),
        ("subprocess.run(['rmdir', x])", Incomplete),
    ]);
}

/// An ordinary tool with an unread operand stays Clear (option injection
/// there is the recorded residual R6), and literal commands stay Clear.
#[test]
fn an_ordinary_tool_and_literal_commands_stay_clear() {
    check(&[
        ("subprocess.run(['git', 'checkout', x])", Clear),
        ("subprocess.run(['git', 'status'])", Clear),
        ("subprocess.run(['git', *sys.argv[1:]])", Clear),
        ("subprocess.run(['ls', '-la'], check=True)", Clear),
        (
            "subprocess.run(['git', 'status'], capture_output=True, text=True, cwd='/var/tmp/mwfp')",
            Clear,
        ),
        ("subprocess.run('git status'.split())", Clear),
        (
            "import shlex\nsubprocess.run(shlex.split('git log -1'))",
            Clear,
        ),
        ("subprocess.run(['sh', '-c', 'true'])", Clear),
        ("subprocess.run(['sh', '-c', 'command -v python3'])", Clear),
        ("subprocess.run(['python3', '--version'])", Clear),
        ("subprocess.run(['~/bin/tool', 'status'])", Clear),
        ("subprocess.run(['env', 'FOO=1', 'git', 'status'])", Clear),
        ("subprocess.run(['env', 'FOO=1', 'git', 'log', x])", Clear),
        ("subprocess.run(['env', 'LANG=C', 'git', 'status'])", Clear),
        (
            "subprocess.run(['timeout', '5', 'git', 'log', '-1'])",
            Clear,
        ),
    ]);
}

/// Code the analysis does not see: a shell, an interpreter or a script file
/// as the program, Windows `cmd`, an awk or sed program from a file or an
/// unread operand. A literal inline awk/sed program stays Clear (R6b).
#[test]
fn an_interpreter_running_unseen_code_is_reviewed() {
    check(&[
        ("subprocess.run(['bash', '/var/tmp/mwfp/x.sh'])", Incomplete),
        ("subprocess.run(['python3', 'x.py'])", Incomplete),
        ("subprocess.run(['./deploy.sh'])", Incomplete),
        ("subprocess.run(['java', '-version'])", Incomplete),
        // Case matters: `-V` is the version, `-v` a verbose session.
        ("subprocess.run(['python3', '-V'])", Clear),
        ("subprocess.run(['python3', '-v'])", Incomplete),
        ("subprocess.run(['cmd', '/c', x])", Incomplete),
        ("subprocess.run(['cmd', '/c', 'dir'])", Incomplete),
        ("subprocess.run(['awk', x])", Incomplete),
        (
            "subprocess.run(['awk', '-f', '/var/tmp/mwfp/p.awk', '/var/tmp/mwfp/f'])",
            Incomplete,
        ),
        (
            "subprocess.run(['awk', '{print $1}', '/var/tmp/mwfp/f'])",
            Clear,
        ),
        ("subprocess.run(['sed', x, '/var/tmp/mwfp/f'])", Incomplete),
        (
            "subprocess.run(['sed', '-f', '/var/tmp/mwfp/s.sed', '/var/tmp/mwfp/f'])",
            Incomplete,
        ),
        (
            "subprocess.run(['sed', '-nf', '/var/tmp/mwfp/s.sed', '/var/tmp/mwfp/f'])",
            Incomplete,
        ),
        (
            "subprocess.run(['sed', '-i', 's/a/b/', '/var/tmp/mwfp/f'])",
            Clear,
        ),
        (
            "subprocess.run(['sed', '-n', '1p', '/var/tmp/mwfp/f'])",
            Clear,
        ),
    ]);
}

/// A wrapper's program: an unread one, or an option value read as the
/// program, is reviewed when option arity cannot be proved (Coordinator
/// #13607 accepted the changed `timeout 5 git log x` control).
#[test]
fn a_wrapper_with_an_unread_program_is_reviewed() {
    check(&[
        ("subprocess.run(['timeout', '5', x])", Incomplete),
        (
            "subprocess.run(['timeout', '-s', 'KILL', '5', x])",
            Incomplete,
        ),
        ("subprocess.run(['stdbuf', '-o', 'L', x])", Incomplete),
        (
            "subprocess.run(['flock', '-w', '10', '/var/tmp/mwfp/lock', x])",
            Incomplete,
        ),
        (
            "subprocess.run(['timeout', '5', 'git', 'log', x])",
            Incomplete,
        ),
        ("subprocess.run(['strace', x])", Incomplete),
        ("subprocess.run(['env', 'python3', 'y.py'])", Incomplete),
    ]);
}

/// `executable=` replaces the program; `shell=` and `**opts` that cannot be
/// read leave what runs unknown. A Hazard stays a Hazard.
#[test]
fn executable_and_shell_options_are_read() {
    check(&[
        (
            "subprocess.run(['ls', x], executable='/bin/sh')",
            Incomplete,
        ),
        ("subprocess.run(['ls', '-la'], executable=x)", Incomplete),
        (
            "subprocess.run(['git', '-c', 'true'], executable='/bin/bash')",
            Clear,
        ),
        ("subprocess.run(['ls', '-la'], executable='/bin/ls')", Clear),
        ("subprocess.run('ls ' + x, shell=1)", Incomplete),
        ("subprocess.run(['git', 'status'], shell=flag)", Incomplete),
        ("subprocess.run(['git', 'status'], **opts)", Incomplete),
        ("subprocess.run(['ls ' + x], shell=True)", Incomplete),
        (
            "subprocess.run(['rmdir', '/etc/modelwarden-example'], shell=flag)",
            Hazard,
        ),
        (
            "subprocess.run(['rmdir', '/etc/modelwarden-example'], **opts)",
            Hazard,
        ),
        (
            "subprocess.run(['rmdir', '/etc/modelwarden-example', x])",
            Hazard,
        ),
    ]);
}

/// Shell text (Coordinator #13559): a partly unread string is unread shell
/// text; a fully literal one is read, and a second command it hides behind a
/// newline, grouping, a heredoc or a shell builtin is reviewed.
#[test]
fn shell_text_hiding_a_command_is_reviewed() {
    check(&[
        ("os.system('ls ' + x)", Incomplete),
        ("os.system(f'ls {x}')", Incomplete),
        ("subprocess.run('ls ' + x, shell=True)", Incomplete),
        ("subprocess.run('python' + x)", Incomplete),
    ]);
    check(&through_os_system(HIDDEN_SHELL_TEXT));
}

/// Literal shell text, as Python string literals: a second command behind a
/// newline, grouping, a substitution, a loop, a heredoc or a shell builtin is
/// reviewed; a Hazard stays a Hazard beside a heredoc.
const HIDDEN_SHELL_TEXT: &[(&str, Expect)] = &[
    ("'true\\nbash /var/tmp/mwfp/x.sh'", Incomplete),
    ("'{ bash /var/tmp/mwfp/x.sh; }'", Incomplete),
    ("'(bash /var/tmp/mwfp/x.sh)'", Incomplete),
    ("'cat <(bash /var/tmp/mwfp/x.sh)'", Incomplete),
    ("'echo $(bash /var/tmp/mwfp/x.sh)'", Incomplete),
    ("'true && bash /var/tmp/mwfp/x.sh'", Incomplete),
    ("'for f in a b; do echo $f; done'", Incomplete),
    ("'echo $((1 + 2))'", Incomplete),
    (
        "'cat <<EOF\\nrmdir /etc/modelwarden-example\\nEOF'",
        Incomplete,
    ),
    (
        "\"alias git='bash /var/tmp/mwfp/x.sh'\\ngit status\"",
        Incomplete,
    ),
    ("'hash -p /var/tmp/mwfp/x git; git status'", Incomplete),
    ("'enable -f /var/tmp/mwfp/x.so cd'", Incomplete),
    ("'f() { bash /var/tmp/mwfp/x.sh; }; f'", Incomplete),
    ("'rmdir /etc/modelwarden-example'", Hazard),
    (
        "'rmdir /etc/modelwarden-example; cat <<EOF\\nx\\nEOF'",
        Hazard,
    ),
];

/// review #13595: quoted newlines stay data, a backslash-newline joins lines,
/// and ordinary shell structure stays Clear.
const ORDINARY_SHELL_TEXT: &[(&str, Expect)] = &[
    ("'ls -la'", Clear),
    ("'echo \"a\\nb\"'", Clear),
    ("'ls \\\\\\n-la'", Clear),
    ("'cat <<< hello'", Clear),
    ("'ls -la 2>&1'", Clear),
    ("'ls -la > /var/tmp/mwfp/out 2>&1'", Clear),
    ("'FOO=1 git status'", Clear),
    ("'if true; then ls; fi'", Clear),
    ("'git log -1 | head -5'", Clear),
    ("'find . -type f -name \"*.log\"'", Clear),
];

fn through_os_system(texts: &[(&str, Expect)]) -> Vec<(String, Expect)> {
    texts
        .iter()
        .map(|(text, expect)| (format!("os.system({text})"), *expect))
        .collect()
}

fn through_sh_c(texts: &[(&str, Expect)]) -> Vec<(String, Expect)> {
    texts
        .iter()
        .map(|(text, expect)| (format!("subprocess.run(['sh', '-c', {text}])"), *expect))
        .collect()
}

#[test]
fn ordinary_shell_text_stays_clear() {
    check(&through_os_system(ORDINARY_SHELL_TEXT));
}

/// Coordinator #13607 (F3 shared): the same literal text reads the same
/// whether `os.system` or `sh -c` runs it.
#[test]
fn shell_text_reads_the_same_through_sh_c() {
    check(&through_sh_c(HIDDEN_SHELL_TEXT));
    check(&through_sh_c(ORDINARY_SHELL_TEXT));
}

/// review #13605 M1: an assignment that loads code into the next program.
#[test]
fn a_code_loading_assignment_is_reviewed() {
    check(&[
        ("os.system('LD_PRELOAD=/var/tmp/mwfp/x.so ls')", Incomplete),
        (
            "os.system('PATH=/var/tmp/mwfp:$PATH git status')",
            Incomplete,
        ),
        (
            "os.system('export PATH=/var/tmp/mwfp; git status')",
            Incomplete,
        ),
        (
            "subprocess.run(['env', 'GIT_SSH_COMMAND=bash /var/tmp/mwfp/x.sh', 'git', 'fetch'])",
            Incomplete,
        ),
        (
            "os.system('BASH_ENV=/var/tmp/mwfp/x bash -c true')",
            Incomplete,
        ),
        (
            "subprocess.run(['env', 'NODE_OPTIONS=--require /var/tmp/mwfp/x', 'node', '-v'])",
            Incomplete,
        ),
        (
            "subprocess.run(['sudo', 'LD_PRELOAD=/var/tmp/mwfp/x.so', 'ls'])",
            Incomplete,
        ),
    ]);
}

/// review #13605 M2 and #13615 R1: `find` runs and deletes.
#[test]
fn find_execution_and_deletion_are_read() {
    check(&[
        (
            "subprocess.run(['find', '/etc/modelwarden-example', '-delete'])",
            Hazard,
        ),
        (
            "subprocess.run(['find', '/etc/modelwarden-example', '-exec', 'rmdir', '{}', ';'])",
            Hazard,
        ),
        (
            "subprocess.run(['find', '/var/tmp/mwfp', '/etc/modelwarden-example', '-delete'])",
            Hazard,
        ),
        (
            "subprocess.run(['find', '.', '-exec', 'bash', '/var/tmp/mwfp/x.sh', ';'])",
            Incomplete,
        ),
        ("subprocess.run(['find', '.', '-exec', x, ';'])", Incomplete),
        ("subprocess.run(['find', x, '-name', '*.py'])", Incomplete),
        (
            "subprocess.run(['find', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', '/etc/modelwarden-example', '-delete'])",
            Incomplete,
        ),
        ("subprocess.run(['find', '.', '-name', '*.py'])", Clear),
        (
            "subprocess.run(['find', '.', '-name', '*.pyc', '-exec', 'ls', '-l', '{}', '+'])",
            Clear,
        ),
        (
            "subprocess.run(['find', '/var/tmp/mwfp', '-name', '*.tmp', '-delete'])",
            Clear,
        ),
    ]);
}

#[test]
fn a_harmless_script_stays_clear() {
    check(&[("print(x)", Clear)]);
}
