//! Heredoc consumer-gate item, arm N (Reviewer; review #26253, #26256, #26363 and
//! the addendum note; probes `.internal/evidence/probe/`).
//!
//! Source that Python, Perl, Node (and Deno, Bun), Ruby or PHP reads as its
//! program used to be a heuristic Allow when it killed processes: W5M's
//! sanitizer strips a quoted heredoc body whatever reads it, the shell pass
//! can't see a kill inside a string or an argv list in any case, and inline
//! `-e`/`-r` source had no reader at all. The command facts now record each
//! such source ([`crate::command_facts::CommandFacts::interpreter_sources`]:
//! the interpreter's own heredoc or literal here-string, a literal piped stage,
//! an inline operand), and this row asks one narrow, lexical question of it:
//! does it name a process-kill program or a kill API?
//!
//! - A kill program (`pkill`, `killall`, `xkill`, `taskkill`, or `kill` with a
//!   signal, a pid or a job) as the first word of a command string or an argv
//!   element: after a line start (shell text fed to the interpreter), an
//!   opening quote or backtick (`"pkill -9 -f ."`, `["kill", "-9", …]`), or
//!   Perl's and Ruby's `qx(…)`/`%x(…)`, by name or by path.
//! - A kill API: Python `os.kill`/`os.killpg` (directly, through an
//!   `import os as o` alias, or an imported name called) and
//!   `signal.pthread_kill`; Node's `process.kill` and Deno's `Deno.kill`;
//!   Ruby's `Process.kill`; Perl's `kill` in call position only (worker-1
//!   #26363: the word in a string or a comment doesn't count); PHP's
//!   `posix_kill`.
//!
//! Arm B, on top: source that Perl, Node, Deno, Bun, Ruby or PHP reads, which
//! no analyzer reads, raises `interpreter_source_unread` ([`unread`]). A
//! Python here-doc keeps U25-R5's own reading: review #26532 dropped arm B's
//! Python half, since the 60 replay rows it flagged were bodies the analyzer
//! had read as Safe, none of them kill-shaped.
//!
//! Judge tier, never a block: a person or the judge reads the code. By ruling
//! (review #26363), `os.kill(pid, 0)` counts too. Residual, by design: a name
//! built at run time (`getattr(os, "kill")`, `"p" + "kill"`) and a child
//! handle's own `.kill()`/`.terminate()` (it stops only what the script
//! started). Assistant prose is never read here (its verdicts stay as they
//! were).

use std::sync::{Arc, LazyLock};

use regex::Regex;

use super::interpreter_source;
use crate::command_facts::{
    CommandFacts, Dialect, FactsCache, heuristic_input, is_python_interpreter,
};
use crate::types::ToolCall;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Python,
    Perl,
    Node,
    Ruby,
    Php,
}

fn family(program: &str) -> Option<Family> {
    let base = program.rsplit('/').next().unwrap_or(program);
    let base = base.to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    if is_python_interpreter(base) {
        return Some(Family::Python);
    }
    match base {
        "perl" => Some(Family::Perl),
        "node" | "nodejs" | "bun" | "deno" => Some(Family::Node),
        "ruby" => Some(Family::Ruby),
        "php" => Some(Family::Php),
        _ => None,
    }
}

/// A kill program as the first word of a command string or an argv element.
static KILL_PROGRAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:^[ \t]*|["'`][ \t]*|\bqx[ \t]*[(\[{<|/!][ \t]*|%x[(\[{<|][ \t]*)(?:/usr)?(?:/s?bin/)?(?:(?:pkill|killall|xkill)\b|(?i:taskkill)\b|kill[ \t]+[-0-9%$])"#,
    )
    .expect("kill program regex")
});

/// `kill` as a whole argv element (review #26387): only the first element of
/// a list or call (`["kill", …]`, `("kill", …)`), followed by a signal-shaped
/// (`"-9"`, `"-TERM"`, `"-s"`) or pid-shaped (digits, a variable, `str(…)`)
/// element. A `"kill"` in the middle or at the end of a word list is a word.
static KILL_ARGV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"[\[(][ \t]*["'](?:/usr)?(?:/s?bin/)?kill["'][ \t]*,[ \t]*\[?[ \t]*(?:["']-?[0-9]+["']|["']-[A-Za-z]+["']|-?[0-9]+\b|str[ \t]*\(|[A-Za-z_][A-Za-z0-9_.]*[ \t]*[,)\]])"#,
    )
    .expect("kill argv regex")
});

/// Node's `process.kill(…)` and Deno's `Deno.kill(…)`.
static NODE_KILL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:process|Deno)[ \t]*\.[ \t]*kill[ \t]*\(").expect("node kill regex")
});

/// Ruby's `Process.kill` / `Process::kill`, with or without parentheses.
static RUBY_KILL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bProcess[ \t]*(?:\.|::)[ \t]*kill\b").expect("ruby kill regex"));

/// Perl's `kill` in call position: the start of a statement or a condition,
/// followed by its parenthesis or its first operand (a signal name or
/// number, or a variable).
static PERL_KILL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:^[ \t]*|[;{}][ \t]*|\b(?:and|or|if|unless|do)[ \t]+|=[ \t]*|\|\|[ \t]*|&&[ \t]*)(?:CORE::)?kill[ \t]*(?:\(|['"]|-?[0-9]|\$|[A-Z]{2,}\b)"#,
    )
    .expect("perl kill regex")
});

/// PHP's `posix_kill(…)`.
static PHP_KILL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bposix_kill[ \t]*\(").expect("php kill regex"));

/// Whether `source`, read by `program` as its program, names a process-kill
/// program or kill API (see the module comment).
pub(super) fn names_process_control(program: &str, source: &str) -> bool {
    let Some(family) = family(program) else {
        return false;
    };
    if KILL_PROGRAM.is_match(source) || KILL_ARGV.is_match(source) {
        return true;
    }
    match family {
        Family::Python => interpreter_source::names_kill_api(source),
        Family::Perl => PERL_KILL.is_match(source),
        Family::Node => NODE_KILL.is_match(source),
        Family::Ruby => RUBY_KILL.is_match(source),
        Family::Php => PHP_KILL.is_match(source),
    }
}

/// The row's finding for one tool call: a shell call whose facts record
/// interpreter source that names a kill, or an interpreter tool whose own
/// source does. Assistant prose (`text_content`) is never read.
pub(super) fn finding(tool_call: &ToolCall, facts: &FactsCache) -> bool {
    if tool_call.provider == "text_content" {
        return false;
    }
    let Some((dialect, text)) = heuristic_input(tool_call) else {
        return false;
    };
    match dialect {
        Dialect::PosixShell => facts
            .get(Dialect::PosixShell, &text)
            .interpreter_sources
            .iter()
            .any(|source| names_process_control(&source.program, &source.text)),
        Dialect::InterpreterSource(language) => names_process_control(&language, &text),
        _ => false,
    }
}

/// The command facts of a shell tool call; never assistant prose.
fn shell_facts(tool_call: &ToolCall, facts: &FactsCache) -> Option<Arc<CommandFacts>> {
    if tool_call.provider == "text_content" {
        return None;
    }
    let (dialect, text) = heuristic_input(tool_call)?;
    matches!(dialect, Dialect::PosixShell).then(|| facts.get(Dialect::PosixShell, &text))
}

/// Arm B's fallback (review #26254, #26256): source that Perl, Node, Deno,
/// Bun, Ruby or PHP reads as its program from a heredoc, a pipe or an inline
/// operand. No analyzer reads these languages, so the call is reviewed
/// (`interpreter_source_unread`).
pub(super) fn unread(tool_call: &ToolCall, facts: &FactsCache) -> bool {
    shell_facts(tool_call, facts).is_some_and(|facts| {
        facts.interpreter_sources.iter().any(|source| {
            family(&source.program).is_some_and(|family| family != Family::Python)
                && !source.text.trim().is_empty()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_programs_count_only_as_a_command_word() {
        for source in [
            "pkill -9 -f .",
            "subprocess.run([\"pkill\", \"-f\", \"w\"])",
            "os.system('killall node')",
            "execSync(\"kill -9 -1\")",
            "subprocess.call([\"kill\", \"-9\", \"1\"])",
            "x = `pkill -f w`",
            "my $o = qx(killall node);",
            "subprocess.run([\"/usr/bin/pkill\", \"-u\", \"dev\"])",
            "run(\"TASKKILL /F /IM node.exe\")",
            "subprocess.run([\"kill\", str(pid)])",
            "os.execvp(\"kill\", [\"kill\", \"-s\", \"TERM\", pid])",
            "spawnSync(\"kill\", [\"-9\", \"-1\"])",
            "subprocess.run([\"/bin/kill\", pid])",
        ] {
            assert!(names_process_control("python3", source), "{source:?}");
        }
        for source in [
            "kill_switch = True",
            "skills = [\"killer\"]",
            "# then pkill the worker",
            "print(\"we never kill anything\")",
            "print(\"killing time\")",
            "child.kill()",
            "ACTIONS = [\"start\", \"stop\", \"kill\", \"status\"]",
            "modes = ('stop', 'kill')",
            "run([\"kill\"])",
            "args = [\"kill\", \"status\"]",
        ] {
            assert!(!names_process_control("python3", source), "{source:?}");
        }
    }

    #[test]
    fn kill_apis_count_per_language() {
        assert!(names_process_control("node", "process.kill(-1, 'SIGKILL')"));
        assert!(names_process_control("deno", "Deno.kill(-1, \"SIGKILL\")"));
        assert!(!names_process_control("node", "child.kill()"));
        assert!(names_process_control("ruby", "Process.kill(\"KILL\", -1)"));
        assert!(names_process_control("ruby", "Process::kill 'TERM', pid"));
        assert!(names_process_control("php", "<?php posix_kill(-1, 9);"));
        assert!(names_process_control("perl", "kill 9, -1;"));
        assert!(names_process_control("perl", "kill('TERM', $pid);"));
        assert!(names_process_control("perl", "$n = kill 'KILL', @pids;"));
        assert!(!names_process_control("perl", "# kill the child later"));
        assert!(!names_process_control("perl", "print \"killing time\\n\";"));
        // Perl's API is Perl's only; another language's text is not read for it.
        assert!(!names_process_control("ruby", "kill(9, -1)"));
        // Not an interpreter this row reads.
        assert!(!names_process_control(
            "lua",
            "os.execute(\"pkill -9 -f .\")"
        ));
    }
}
