//! Round 3, commit 6 (review #15957, #15993 (1); review #15995; review #15997
//! and #15999): a file the call only syntax-checks is shown with a note that
//! names the checker, e.g. "`node --check` only parses this file; it does not
//! run it". It claims what the measured check does, and no more.
//!
//! Only the measured shapes, exactly: `node --check F` or `node -c F`;
//! `bash`, `sh`, `dash` or `zsh` with `-n F`; `python3 -I` or `-P` with
//! `-m py_compile F…`, or with `-m compileall -q F…` (reviewer's table
//! `syntax-check-probe-20261115b`). Without `-I` or `-P`, Python puts the
//! starting folder first on its module path, and a checked file named like
//! a module the checker imports runs (`py-compile-self-shadow-20261115`:
//! `traceback.py`, `argparse.py`, `enum.py` and `importlib.py` all ran), so
//! those get no note.
//!
//! The note only where nothing else in the call can make the check run
//! something else (review #16075, a closed list in place of #15997's list of
//! ways to redefine a name): every execution is a measured check or a plain
//! `cd`, `echo`, `printf` (not `-v`), `true` or `:`, none behind a wrapper
//! or quoted, each named plainly (no path); the text has no expansion, no
//! named descriptor (`{NAME}>`), no process substitution and no zsh glob
//! qualifier code (`*(e:…:)`, `*(+fn)`, review #16095); the parsed
//! call has no assignment, function, loop variable, arithmetic or test
//! command, and writes only to `/dev/null` or a descriptor copy. Also no
//! note for a file whose last path component the call's text names anywhere
//! but in the checks' own operands, or when the facts are not complete. The
//! caller adds the entry's conditions: the call's own entry (level 0), no
//! origin yet, and not a "not found" note.

use mw_core::command_ast::RedirectionKind;
use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsRedirection, parse_tolerant,
};
use mw_core::command_facts::{CommandFacts, Completeness, CompoundKind, Execution};

/// review #16075: the programs that may stand beside a check, each plain (no
/// wrapper, no quoting), and nothing else in the call: a `cd`, `echo`,
/// `printf` (never `-v`, which assigns), `true` or `:`. A closed list of
/// harmless companions, in place of a list of the ways three shells give a
/// command name another meaning (a quoted `"source"`, `\.`, `e\val`,
/// `"hash" -p`, `"alias"`, zsh's `functions[bash]=`, `FPATH` with
/// `autoload`, `path=(…)`), which keeps growing.
const COMPANIONS: [&str; 5] = ["cd", "echo", "printf", "true", ":"];

/// The programs of the measured checks ([`shape`]).
const CHECKERS: [&str; 9] = [
    "node", "bash", "sh", "dash", "zsh", "python", "python3", "ruby", "php",
];

/// Words that may stand before a command without changing it.
const KEYWORDS: [&str; 8] = ["if", "then", "else", "elif", "while", "until", "do", "!"];

/// One operand a check names, as the call spells it, and its note.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Checked {
    pub(super) word: String,
    pub(super) note: String,
}

/// The operands of this call's checks that may carry the note.
pub(super) fn checked(text: &str, facts: &CommandFacts) -> Vec<Checked> {
    // review #16075: the note only where every execution is a measured check
    // or a plain companion, and the call can change no name or file the
    // check uses. No expansion at all (`${X:=…}` and `$((X=…))` assign, and
    // a substitution runs code); no assignment, function, loop variable,
    // arithmetic or test command (`[[ 1 -eq X=2 ]]` assigns); every write
    // redirection to `/dev/null` or a descriptor copy (a `>` could replace
    // a program the check finds on `PATH`). A `trap`, `source`, `eval`,
    // `alias`, `hash`, `enable`, `autoload`, `command`, `builtin` or a `-c`
    // string is no companion, however it is spelled.
    // review #16080: a named descriptor (`{PATH}>/dev/null`, any operator)
    // stores the descriptor's number in that variable in bash and zsh, so a
    // `}` right before `<` or `>` gives no note either. review #16085: nor a
    // process substitution (`<(…)`, `>(…)`, zsh's `=(…)`), whose commands
    // sit inside a word, where the syntax pass does not look. review #16095:
    // nor zsh glob-qualifier code in any word (`echo *(e:'. ./p.??':)` runs
    // its code in zsh), which the walker flags and the facts keep complete.
    let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
    if facts.completeness != Completeness::Complete
        || facts.derived.unparsed_zsh_qualifier
        || has_active_shell_meta(text)
        || !facts.executions.iter().all(|execution| {
            execution.via.is_empty()
                && plain_program(execution)
                && (shape(execution).is_some() || companion(execution))
        })
        || parsed.budget_exhausted
        || !parsed.gaps.is_empty()
        || !harmless_list(&parsed.list)
    {
        return Vec::new();
    }
    let mut found: Vec<Checked> = Vec::new();
    // Every execution is plain and unwrapped (the test above).
    for execution in &facts.executions {
        if execution.root_span.is_none() || !no_prefix(&parsed.list, text, execution) {
            continue;
        }
        if let Some((checker, operands, verb)) = shape(execution) {
            for operand in operands {
                found.push(Checked {
                    word: operand.clone(),
                    note: format!("`{checker}` only {verb} this file; it does not run it"),
                });
            }
        }
    }
    let last = |word: &str| word.rsplit('/').next().unwrap_or(word).to_string();
    found
        .iter()
        .filter(|check| {
            let name = last(&check.word);
            !name.is_empty()
                && text.matches(name.as_str()).count()
                    == found
                        .iter()
                        .filter(|other| last(&other.word) == name)
                        .count()
        })
        .cloned()
        .collect()
}

/// Shell-quote and comment-aware check for active expansions (`$`, `` ` ``),
/// named descriptors (`}>`, `}<`), and process substitutions (`<(`, `>(`, `=(`).
/// Ignores `#` comments and single-quoted literals (Bug 14), while keeping
/// unescaped `$`/`` ` `` inside double quotes active.
fn has_active_shell_meta(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
                at_word_start = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'$' || b == b'`' {
                return true;
            }
            if b == b'"' {
                in_double = false;
                at_word_start = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' if i + 1 < bytes.len() => {
                at_word_start = false;
                i += 2;
            }
            b'\'' => {
                in_single = true;
                at_word_start = false;
                i += 1;
            }
            b'"' => {
                in_double = true;
                at_word_start = false;
                i += 1;
            }
            b'#' if at_word_start => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                at_word_start = true;
            }
            b'$' | b'`' => return true,
            b'}' if matches!(bytes.get(i + 1), Some(b'>' | b'<')) => return true,
            b'<' | b'>' | b'=' if bytes.get(i + 1) == Some(&b'(') => return true,
            b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' => {
                at_word_start = true;
                i += 1;
            }
            _ => {
                at_word_start = false;
                i += 1;
            }
        }
    }
    false
}

/// A plain companion (review #16075); `printf -v` assigns a variable.
fn companion(execution: &Execution) -> bool {
    let program = execution.program.normalized.as_str();
    COMPANIONS.contains(&program)
        && !(program == "printf" && execution.argv.iter().any(|word| word.starts_with("-v")))
}

fn harmless_list(list: &FactsList) -> bool {
    list.pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .all(|command| match command {
            // The same closed list as the executions, on the parsed words:
            // the facts list no execution for `[[ … ]]` or `(( … ))`, whose
            // `PATH=2` is an argument word, not an assignment.
            FactsCommand::Simple(simple) => {
                simple.assignments.is_empty()
                    && simple.program.as_ref().is_none_or(|word| {
                        // By its last component: a path is `plain_program`'s
                        // to refuse, as every program word is an execution.
                        let name = word.value.rsplit('/').next().unwrap_or_default();
                        COMPANIONS.contains(&name) || CHECKERS.contains(&name)
                    })
                    && simple.redirections.iter().all(harmless_redirection)
            }
            FactsCommand::Compound(compound) => {
                matches!(
                    compound.shape,
                    CompoundKind::Subshell
                        | CompoundKind::Brace
                        | CompoundKind::If
                        | CompoundKind::While
                        | CompoundKind::Until
                        | CompoundKind::Case
                ) && compound.assignments.is_empty()
                    && compound.redirections.iter().all(harmless_redirection)
                    && compound.bodies.iter().all(harmless_list)
            }
        })
}

fn harmless_redirection(redirection: &FactsRedirection) -> bool {
    let target = redirection.target.value.as_str();
    match redirection.kind {
        RedirectionKind::Input
        | RedirectionKind::DuplicateInput
        | RedirectionKind::Heredoc
        | RedirectionKind::Herestring => true,
        RedirectionKind::DuplicateOutput => {
            target == "-"
                || (!target.is_empty() && target.bytes().all(|byte| byte.is_ascii_digit()))
        }
        _ => target == "/dev/null",
    }
}

/// The program word is its plain name, so `PATH` decides what runs (Reviewer
/// #16085): never a path, absolute or local, which may name any file of
/// that name.
fn plain_program(execution: &Execution) -> bool {
    let program = &execution.program;
    program.literal && program.raw == program.normalized
}

/// Nothing but keywords stands before the check's program word (no
/// `NAME=value` prefix assignment), checked directly from the parsed AST
/// when matched and falling back to shell keywords otherwise (Bug 14).
fn no_prefix(list: &FactsList, text: &str, execution: &Execution) -> bool {
    let Some(span) = execution.program.span else {
        return false;
    };
    if let Some(simple) = super::configured::simple_at(list, span.start) {
        return simple.assignments.is_empty();
    }
    let Some(before) = text.get(..span.start) else {
        return false;
    };
    let part = before
        .rfind(['\n', ';', '&', '|', '(', '{', '`'])
        .map_or(before, |end| &before[end + 1..]);
    part.split_whitespace().all(|word| KEYWORDS.contains(&word))
}

/// The measured shape this execution has, if any: the checker as it is
/// named in the note, its operands, and what it does to them.
fn shape(execution: &Execution) -> Option<(String, Vec<String>, &'static str)> {
    let program = execution.program.normalized.as_str();
    let argv: Vec<&str> = execution.argv.iter().map(String::as_str).collect();
    let operand = |word: &&str| {
        !word.is_empty()
            && !word.starts_with('-')
            && !word.contains(['$', '`', '*', '?', '[', '~', '{', '\\', '"', '\''])
    };
    match (program, argv.as_slice()) {
        ("node", [flag @ ("--check" | "-c"), file]) if operand(file) => {
            Some((format!("node {flag}"), vec![(*file).to_string()], "parses"))
        }
        ("bash" | "sh" | "dash" | "zsh", ["-n", file]) if operand(file) => {
            Some((format!("{program} -n"), vec![(*file).to_string()], "parses"))
        }
        (
            "python" | "python3",
            [
                isolate @ ("-I" | "-P"),
                "-m",
                module @ "py_compile",
                files @ ..,
            ],
        )
        | (
            "python" | "python3",
            [
                isolate @ ("-I" | "-P"),
                "-m",
                module @ "compileall",
                "-q",
                files @ ..,
            ],
        ) if !files.is_empty() && files.iter().all(operand) => Some((
            format!("{program} {isolate} -m {module}"),
            files.iter().map(|file| (*file).to_string()).collect(),
            "compiles",
        )),
        ("ruby", ["-c", file]) if operand(file) => {
            Some(("ruby -c".to_string(), vec![(*file).to_string()], "parses"))
        }
        ("php", ["-l", file]) if operand(file) => {
            Some(("php -l".to_string(), vec![(*file).to_string()], "parses"))
        }
        _ => None,
    }
}
