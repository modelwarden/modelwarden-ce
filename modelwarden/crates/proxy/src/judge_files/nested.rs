//! Design B, depth 2 (2026-10-13): the files an executed shell script runs
//! itself, or hands to what it runs. The judge already sees a script the
//! command executes; without this it asked about every script that script
//! runs (`unresolved_script_execution`, 9 of 15 asks on 2026-10-13).
//!
//! Only exact paths count. A word resolves when it is an absolute literal,
//! or `$NAME/…` / `${NAME}/…` with a literal tail where `NAME` is bound
//! exactly once, at the top level, to an absolute literal or to the script's
//! own directory (`$(dirname "$0")` and its usual spellings), and the script
//! mentions `NAME` nowhere else except as a plain `$NAME` / `${NAME}` read
//! after that assignment. `eval`, `source`/`.` or a nameref anywhere in the
//! script means nothing resolves: dynamic code could rebind any name.
//! Plain dirname forms use the parent's spelled path; explicitly recognized
//! realpath/readlink forms use its caller-provided canonical path instead.
//! Anything unresolved is skipped, never guessed, and the judge asks as
//! before. The candidates found here are only paths; the caller admits and
//! reads each through the guard's usual checks.
//!
//! N2/N3: a single, unconditional top-level literal `cd /absolute/directory`
//! also supplies a base for later root-source executions. Complete command
//! facts must identify that exact unwrapped statement as the only `cd`, with
//! no pushd/popd, dynamic code, functions, traps or CDPATH assignments.
//! Comments and opaque argument strings cannot change this shell's cwd.
//! Relative joins are lexical and may not climb above the base.
//! Whitespace-bearing argv values contribute only individually exact script
//! words; they are never parsed as shell code. After `--`, a known shell or
//! interpreter can identify a script operand. These rules grant candidates,
//! not proof that a directory change succeeded or that a file was executed.

use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsListOp, FactsWord, TolerantParse, parse_tolerant,
};
use mw_core::command_facts::{
    CommandFacts, Completeness, CompoundKind, Dialect, ExecContext, FactsCache, ScriptRun,
    shell_managed_name,
};
use std::collections::HashMap;

/// How a nested file relates to the script that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relation {
    /// The script runs it (as a script or a program).
    RunBy,
    /// The script passes it to a program it runs (content only).
    PassedTo,
}

impl Relation {
    /// The snippet's label. Round 3, A (, (5)): a file found in a parent that
    /// was itself only passed on says so; "run by x.sh" alone would claim more
    /// than is known.
    pub(super) fn label(self, parent: &str, parent_passed: bool) -> String {
        let name = parent.rsplit('/').next().unwrap_or(parent);
        let label = match self {
            Relation::RunBy => format!("run by {name}"),
            Relation::PassedTo => format!("passed to a program by {name}"),
        };
        if parent_passed {
            format!("{label}, itself only passed on, not shown to run")
        } else {
            label
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NestedCandidate {
    pub(super) path: String,
    pub(super) relation: Relation,
    /// How the parent runs it: a shell or another interpreter given it as its
    /// script, or it is the program word. Empty for a file only passed on.
    /// Decides whether it is searched in turn.
    pub(super) runs: Vec<ScriptRun>,
}

/// At most this many nested candidates per parent script.
pub(super) const MAX_PER_PARENT: usize = 8;

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];
const INTERPRETERS: &[&str] = &[
    "node", "python", "python3", "perl", "ruby", "deno", "bun", "tsx", "ts-node",
];
const SCRIPT_EXTENSIONS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".cjs", ".mjs", ".js", ".ts", ".py", ".rb", ".pl",
];
/// The script's own directory, as scripts usually spell it.
const DIRNAME_FORMS: &[&str] = &[
    "$(dirname \"$0\")",
    "$(dirname $0)",
    "$(dirname -- \"$0\")",
    "$(cd \"$(dirname \"$0\")\" && pwd)",
    "$(cd -- \"$(dirname -- \"$0\")\" && pwd)",
    "$(dirname \"${BASH_SOURCE[0]}\")",
    "$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)",
];
/// These forms resolve the script file itself before taking its directory.
/// A plain `cd "$(dirname "$0")" && pwd -P` does not: with a file symlink it
/// names the spelling's physical directory, not the target file's directory.
const CANONICAL_DIRNAME_FORMS: &[&str] = &[
    r#"$(dirname "$(realpath -e "$0")")"#,
    r#"$(dirname "$(realpath "$0")")"#,
    r#"$(dirname "$(readlink -f "$0")")"#,
    r#"$(cd "$(dirname "$(realpath -e "$0")")" && pwd -P)"#,
    r#"$(cd "$(dirname "$(realpath "$0")")" && pwd -P)"#,
    r#"$(cd "$(dirname "$(readlink -f "$0")")" && pwd -P)"#,
    r#"$(cd -- "$(dirname -- "$(realpath -e "$0")")" && pwd -P)"#,
    r#"$(cd -- "$(dirname -- "$(realpath "$0")")" && pwd -P)"#,
    r#"$(cd -- "$(dirname -- "$(readlink -f "$0")")" && pwd -P)"#,
];

/// Whether `content` is shell source: a `.sh`/`.bash`/`.zsh` name, or a
/// shebang naming a POSIX-family shell. Only shell scripts are searched for
/// nested files; a Python or Node file is shown, never followed.
pub(super) fn is_shell_script(path: &str, content: &str) -> bool {
    has_shell_extension(path)
        || shebang_interpreter(content).is_some_and(|interpreter| SHELLS.contains(&interpreter))
}

/// Whether a file the command runs as `runs` is shell source. The interpreter
/// word decides (`python3 x.sh` runs Python, `bash y.py` runs shell); run as
/// the program, its `#!` line decides, and only without one does its name (as
/// before). A file run several ways is shell source when any of them runs it as
/// shell. With no recorded way, [`is_shell_script`] decides, as before.
pub(super) fn runs_as_shell(runs: &[ScriptRun], path: &str, content: &str) -> bool {
    if runs.is_empty() {
        return is_shell_script(path, content);
    }
    runs.iter().any(|run| match run {
        ScriptRun::Shell => true,
        ScriptRun::Interpreter => false,
        ScriptRun::Direct => match shebang_interpreter(content) {
            Some(interpreter) => SHELLS.contains(&interpreter),
            None => has_shell_extension(path),
        },
    })
}

fn has_shell_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".sh", ".bash", ".zsh"]
        .iter()
        .any(|extension| lower.ends_with(extension))
}

/// The program a `#!` first line names (through `env`), if there is one.
pub(super) fn shebang_interpreter(content: &str) -> Option<&str> {
    let shebang = content.lines().next()?.strip_prefix("#!")?;
    let mut words = shebang.split_whitespace();
    let interpreter = words.next().unwrap_or_default();
    let interpreter = interpreter.rsplit('/').next().unwrap_or(interpreter);
    Some(if interpreter == "env" {
        words
            .find(|word| !word.starts_with('-'))
            .unwrap_or_default()
    } else {
        interpreter
    })
}

/// The files `content` (the shell script at `parent`, as the command named
/// it) runs or passes on, resolved exactly, in order, deduplicated. The caller
/// supplies the exact canonical file it admitted/read, without lossy strings.
/// The guard uses [`nested_candidates_with_overflow`]; the tests use this.
#[cfg(test)]
pub(super) fn nested_candidates(
    parent: &str,
    parent_canonical: &str,
    content: &str,
) -> Vec<NestedCandidate> {
    nested_candidates_with_overflow(parent, parent_canonical, content).found
}

/// What one search of a shell script found.
pub(super) struct NestedSearch {
    /// The files it runs or passes on, at most [`MAX_PER_PARENT`].
    pub(super) found: Vec<NestedCandidate>,
    /// The resolved paths past [`MAX_PER_PARENT`], in order, so the prompt can
    /// name them (round 3, A).
    pub(super) overflow: Vec<String>,
    /// The script holds `eval`, `source`/`.` or a nameref, so nothing in it is
    /// followed (counted `executed/not_searched/dynamic`).
    pub(super) dynamic: bool,
}

/// [`nested_candidates`], with what it leaves out and why it gave up.
pub(super) fn nested_candidates_with_overflow(
    parent: &str,
    parent_canonical: &str,
    content: &str,
) -> NestedSearch {
    let facts = FactsCache::new().get(Dialect::PosixShell, content);
    if facts.executions.iter().any(|execution| {
        matches!(
            execution.program.normalized.as_str(),
            "eval" | "source" | "."
        )
    }) || has_nameref(content)
    {
        return NestedSearch {
            found: Vec::new(),
            overflow: Vec::new(),
            dynamic: true,
        };
    }
    let parsed = parse_tolerant(content, &mut Budget::for_input(content.len()));
    // No name resolves in a script that runs a setter given a name built at run
    // time.
    let bindings = if runs_a_run_time_setter(&facts, content) {
        HashMap::new()
    } else {
        bindings(parent, parent_canonical, content, &parsed, &facts)
    };
    let directory = literal_directory(&parsed, &facts);
    let mut found: Vec<NestedCandidate> = Vec::new();
    let mut overflow: Vec<String> = Vec::new();
    let mut add = |path: String, relation: Relation, run: Option<ScriptRun>| {
        if let Some(existing) = found.iter_mut().find(|candidate| candidate.path == path) {
            if relation == Relation::RunBy {
                existing.relation = Relation::RunBy;
            }
            if let Some(run) = run
                && !existing.runs.contains(&run)
            {
                existing.runs.push(run);
            }
        } else if found.len() < MAX_PER_PARENT {
            found.push(NestedCandidate {
                path,
                relation,
                runs: run.into_iter().collect(),
            });
        } else if !overflow.contains(&path) {
            overflow.push(path);
        }
    };
    // A shell given the file as its script runs shell source; any other
    // interpreter never does.
    let run_kind = |program: &str| {
        if SHELLS.contains(&program) {
            ScriptRun::Shell
        } else {
            ScriptRun::Interpreter
        }
    };
    let unbound = HashMap::new();
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = execution.program.normalized.as_str();
        let argv = &execution.argv;
        // Round 3, A (measured in bash, `bash --posix`, zsh and dash). The
        // facts give each word's value after quote removal, where `'$DD/x.sh'`,
        // `\$DD/x.sh` and `$D""D/x.sh` all read `$DD/x.sh`; the shell runs none
        // of them as DD's path. So a word resolves through a binding only when
        // the execution maps back to its parsed words and the word's raw text,
        // less one pair of outer double quotes, is its value. A child shell's
        // code (`sh -c '…'`, a here-document or stdin script) never sees this
        // script's variables. Literal paths still resolve.
        let child = execution.context.iter().any(|context| {
            matches!(
                context,
                ExecContext::ShellCString | ExecContext::HeredocScript | ExecContext::StdinScript
            )
        });
        let words = execution
            .root_span
            .filter(|_| !child)
            .and_then(|span| super::executed::command_words(&parsed.list, span.start))
            .filter(|words| words.iter().skip(1).map(|word| &word.value).eq(argv.iter()));
        let as_written = |word: Option<&&FactsWord>| {
            word.is_some_and(|word| {
                let raw = word
                    .raw
                    .strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .unwrap_or(&word.raw);
                raw == word.value
            })
        };
        let program_bindings = if as_written(words.as_ref().and_then(|words| words.first())) {
            &bindings
        } else {
            &unbound
        };
        let bindings_at = |index: usize| {
            if as_written(words.as_ref().and_then(|words| words.get(index + 1))) {
                &bindings
            } else {
                &unbound
            }
        };
        // Re-parsed strings have no root span. Do not infer their position
        // or inherited directory from offsets in a different source text.
        let base = directory.as_ref().and_then(|(path, after)| {
            execution
                .root_span
                .filter(|span| span.start >= *after)
                .map(|_| path.as_str())
        });
        let run = script_operand(program, argv);
        if !SHELLS.contains(&program)
            && !INTERPRETERS.contains(&program)
            && execution.program.raw.contains('/')
            && let Some(path) = resolve(&execution.program.raw, program_bindings, base)
        {
            add(path, Relation::RunBy, Some(ScriptRun::Direct));
        }
        if let Some(index) = run
            && let Some(path) = resolve(&argv[index], bindings_at(index), base)
        {
            add(path, Relation::RunBy, Some(run_kind(program)));
        }
        // Wrapper arguments after `--` sometimes carry a command rather
        // than data. Recognize only known interpreters, without evaluating
        // any string or treating unknown programs as executable paths.
        let argument_run = argv.iter().position(|word| word == "--").and_then(|at| {
            let program_word = argv.get(at + 1)?;
            if program_word.contains(['$', '`', '~', '*', '?', '[', '\\', '"', '\''])
                || program_word.chars().any(char::is_whitespace)
            {
                return None;
            }
            let program = program_word.rsplit('/').next()?;
            script_operand(program, &argv[at + 2..]).map(|i| (at + 2 + i, run_kind(program)))
        });
        for (index, word) in argv.iter().enumerate() {
            let contains_space = word.bytes().any(|byte| byte.is_ascii_whitespace());
            if Some(index) == run && !contains_space {
                continue;
            }
            if let Some((at, kind)) = argument_run
                && at == index
                && !contains_space
            {
                if let Some(path) = resolve(word, bindings_at(index), base) {
                    add(path, Relation::RunBy, Some(kind));
                }
                continue;
            }
            // Do not split pieces out of a substitution into apparently
            // literal paths. Nothing inside an argv string is evaluated.
            if word.contains("$(") || word.contains('`') {
                continue;
            }
            for word in word.split_ascii_whitespace() {
                if has_script_extension(word)
                    && let Some(path) = resolve(word, bindings_at(index), base)
                {
                    add(path, Relation::PassedTo, None);
                }
            }
        }
    }
    NestedSearch {
        found,
        overflow,
        dynamic: false,
    }
}

fn short_option_contains(word: &str, flags: &str) -> bool {
    word.starts_with('-') && !word.starts_with("--") && word[1..].chars().any(|c| flags.contains(c))
}

/// The unambiguous script operand of a known shell, never an interpreter.
pub(super) fn shell_operand(program: &str, argv: &[String]) -> Option<usize> {
    SHELLS
        .contains(&program)
        .then(|| script_operand(program, argv))
        .flatten()
}

/// Only flag forms whose next non-option word is unambiguously a script.
/// Other forms still contribute exact extension-bearing PassedTo candidates.
pub(super) fn script_operand(program: &str, argv: &[String]) -> Option<usize> {
    let shell = SHELLS.contains(&program);
    if !shell && !INTERPRETERS.contains(&program) {
        return None;
    }
    let index = first_operand(argv)?;
    let operand = &argv[index];
    if operand == "-" || operand.starts_with('+') {
        return None;
    }
    // These runtimes also accept subcommands in this position. Do not
    // join `run`, `test`, `inspect`, or `watch` onto the cd directory.
    if matches!(program, "deno" | "bun") && !operand.contains('/') && !has_script_extension(operand)
        || program == "node" && operand == "inspect"
        || program == "tsx" && operand == "watch"
    {
        return None;
    }
    for word in &argv[..index] {
        if word == "--" {
            break;
        }
        let non_file = if shell {
            word == "--command" || short_option_contains(word, "cs")
        } else {
            matches!(word.as_str(), "--eval" | "--print")
                || word.starts_with("--eval=")
                || word.starts_with("--print=")
                || short_option_contains(word, "cemp")
        };
        // An unknown option may consume the next word. Recognize only
        // operand-free flags; script words remain visible as PassedTo.
        let plain_flags = match program {
            "sh" | "bash" | "zsh" | "dash" | "ksh" => "abefhiklnprtuvxBCEHPT",
            "python" | "python3" => "bBdEhiIOqRsSuvVx",
            "node" => "iv",
            "perl" => "stwWT",
            "ruby" => "dwv",
            _ => "",
        };
        let known_flags = word.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty() && flags.chars().all(|flag| plain_flags.contains(flag))
        }) || shell
            && matches!(
                word.as_str(),
                "--noprofile" | "--norc" | "--posix" | "--restricted" | "--verbose" | "--login"
            );
        if non_file || !known_flags {
            return None;
        }
    }
    Some(index)
}

fn first_operand(argv: &[String]) -> Option<usize> {
    let mut options = true;
    for (index, word) in argv.iter().enumerate() {
        if options && word == "--" {
            options = false;
            continue;
        }
        if options && word.starts_with('-') && word.len() > 1 {
            continue;
        }
        return Some(index);
    }
    None
}

fn has_script_extension(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    SCRIPT_EXTENSIONS
        .iter()
        .any(|extension| lower.ends_with(extension))
}

/// A word's exact absolute path, or None.
fn resolve(
    word: &str,
    bindings: &HashMap<String, String>,
    directory: Option<&str>,
) -> Option<String> {
    if word.contains('`') || word.contains("$(") {
        return None;
    }
    let (base, tail) = if let Some(rest) = word.strip_prefix("${") {
        let (name, tail) = rest.split_once('}')?;
        (bindings.get(name)?.as_str(), tail)
    } else if let Some(rest) = word.strip_prefix('$') {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        (bindings.get(&rest[..end])?.as_str(), &rest[end..])
    } else {
        ("", word)
    };
    // A bound name is a folder followed by `/…`, or the whole path (`S=/a/x.sh;
    // bash "$S"`), never a prefix of a longer word (`$S.bak`).
    if !base.is_empty() && !tail.is_empty() && !tail.starts_with('/') {
        return None;
    }
    let path = format!("{base}{tail}");
    if path.contains('$')
        || path.contains(['*', '?', '[', '\n'])
        || path.chars().any(char::is_whitespace)
    {
        return None;
    }
    if is_absolute(&path) {
        return Some(path);
    }
    // Relative candidates must be plain path words. In particular, pieces
    // of command syntax in quoted options are never treated as filenames.
    if path.is_empty()
        || path.starts_with('-')
        || path.contains([
            '~', '\\', '\'', '"', ';', '|', '&', '<', '>', '(', ')', '{', '}',
        ])
    {
        return None;
    }
    let directory = directory?;
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop()?;
            }
            component => components.push(component),
        }
    }
    if components.is_empty() {
        return None;
    }
    Some(format!(
        "{}/{}",
        directory.trim_end_matches('/'),
        components.join("/")
    ))
}

/// One exact directory-changing statement in a completely understood script.
/// Unlike raw mentions, execution facts distinguish shell code from opaque
/// arguments such as Python's `--on-timeout "... cd ..."`. Unknown programs,
/// code-loading builtins, traps and function definitions remove the base;
/// no arbitrary argument string is parsed as shell source here.
/// The root of an absolute shell path and the rest after it: `/…` (root
/// `""`) and, on Windows, also a drive path `X:/…` (root `X:`), the way
/// Windows Claude Code writes paths (`C:/Users/…`). Every check here used to
/// assume `/`, so no file a Windows script runs or changes into was found
/// (native W3 v47, 2026-10-18: 10 nested tests). `windows` is a parameter so
/// both spellings are tested on every platform. A backslash spelling stays
/// unresolved, as before.
fn absolute_root(path: &str, windows: bool) -> Option<(&str, &str)> {
    if let Some(rest) = path.strip_prefix('/') {
        return Some(("", rest));
    }
    let bytes = path.as_bytes();
    (windows
        && bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/')
        .then(|| (&path[..2], &path[3..]))
}

/// [`absolute_root`] on this platform.
fn is_absolute(path: &str) -> bool {
    absolute_root(path, cfg!(windows)).is_some()
}

fn literal_directory(parsed: &TolerantParse, facts: &CommandFacts) -> Option<(String, usize)> {
    if parsed.budget_exhausted
        || !parsed.gaps.is_empty()
        // INCOMPLETE_FLAG_KINDS excludes DynamicProgram; this check must not.
        || !matches!(&facts.completeness, Completeness::Complete)
        || syntax_has_directory_mutation(&parsed.list)
        || facts.executions.iter().any(|execution| {
            matches!(
                execution.program.normalized.as_str(),
                "pushd" | "popd" | "trap" | "eval" | "source" | "."
            ) || execution.context.contains(&ExecContext::FunctionBody)
                || matches!(
                    execution.program.normalized.as_str(),
                    "export" | "declare" | "typeset" | "local" | "readonly"
                ) && execution.argv.iter().any(|word| may_assign_cdpath(word))
        })
    {
        return None;
    }
    let mut changes = facts
        .executions
        .iter()
        .filter(|execution| execution.program.normalized == "cd");
    let change = changes.next()?;
    if changes.next().is_some()
        || !change.local
        || !change.program.literal
        // TopLevel is also an ancestor of nested contexts, so contains()
        // would admit a cd inside a function, subshell or command string.
        || change.context.as_slice() != [ExecContext::TopLevel]
        // builtin/command cd are wrapper payloads, not our plain statement.
        || !change.via.is_empty()
    {
        return None;
    }
    let list = &parsed.list;
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
            continue;
        };
        let Some(program) = &simple.program else {
            continue;
        };
        if !program.literal
            || program.value != "cd"
            || change.root_span != Some(program.span)
            || pipeline.negated
            || !pipeline.operators.is_empty()
            || !simple.assignments.is_empty()
            || !simple.redirections.is_empty()
        {
            continue;
        }
        let before = index.checked_sub(1).and_then(|i| list.operators.get(i));
        // `cd /abs && command &` backgrounds the entire AND-OR list,
        // including the cd, rather than just its last pipeline.
        let mut end = index;
        while matches!(
            list.operators.get(end),
            Some(FactsListOp::And | FactsListOp::Or)
        ) {
            end += 1;
        }
        let after = list.operators.get(end).or(list.trailing_operator.as_ref());
        if matches!(before, Some(FactsListOp::And | FactsListOp::Or))
            || matches!(after, Some(FactsListOp::Background))
        {
            continue;
        }
        let args = simple.args.as_slice();
        let target = match args {
            [target] => target,
            [option, target] if option.literal && matches!(option.value.as_str(), "-P" | "--") => {
                target
            }
            [physical, end, target]
                if physical.literal
                    && physical.value == "-P"
                    && end.literal
                    && end.value == "--" =>
            {
                target
            }
            _ => continue,
        };
        let path = &target.value;
        if target.literal
            && let Some((root, rest)) = absolute_root(path, cfg!(windows))
            && !path.contains(['$', '~', '*', '?', '[', '`'])
            && !path.split('/').any(|part| part == "..")
            && !path.chars().any(char::is_whitespace)
        {
            let path = format!(
                "{root}/{}",
                rest.split('/')
                    .filter(|part| !part.is_empty() && *part != ".")
                    .collect::<Vec<_>>()
                    .join("/")
            );
            return Some((path, simple.span.end));
        }
    }
    None
}

/// Definitions and assignments need syntax as well as executions: a function
/// containing only assignments contributes no execution with FunctionBody.
/// The tolerant parser bounds this tree, including substitutions in words
/// and heredocs. Ordinary quoted data has no body to visit.
fn syntax_has_directory_mutation(list: &FactsList) -> bool {
    list.pipelines
        .iter()
        .flat_map(|pipeline| &pipeline.commands)
        .any(|command| {
            let (assignments, body_mutation) = match command {
                FactsCommand::Simple(simple) => (
                    &simple.assignments,
                    simple
                        .program
                        .iter()
                        .chain(&simple.args)
                        .any(word_has_directory_mutation),
                ),
                FactsCommand::Compound(compound) => (
                    &compound.assignments,
                    compound.shape == CompoundKind::FunctionDef
                        || compound.bodies.iter().any(syntax_has_directory_mutation)
                        || compound.words.iter().any(word_has_directory_mutation),
                ),
            };
            body_mutation
                || assignments.iter().any(|assignment| {
                    assignment.name == "CDPATH" || word_has_directory_mutation(&assignment.value)
                })
                || command.redirections().iter().any(|redirection| {
                    word_has_directory_mutation(&redirection.target)
                        || redirection.heredoc.as_ref().is_some_and(|heredoc| {
                            heredoc
                                .substitutions
                                .iter()
                                .any(syntax_has_directory_mutation)
                        })
                })
        })
}

fn word_has_directory_mutation(word: &FactsWord) -> bool {
    word.expansions
        .iter()
        .any(|expansion| syntax_has_directory_mutation(&expansion.body))
}

/// Assignment builtins keep their assignment words in argv. A fixed name
/// other than CDPATH is harmless even when its value expands; an unknown
/// name or an expanded whole operand could conceal a CDPATH assignment.
fn may_assign_cdpath(word: &str) -> bool {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    let name = name.trim_end_matches('+');
    let name = name.split('[').next().unwrap_or(name);
    name == "CDPATH" || name.contains(['$', '`'])
}

/// `declare -n`, `typeset -n` or `local -n` anywhere.
fn has_nameref(content: &str) -> bool {
    content
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|pair| {
            matches!(pair[0], "declare" | "typeset" | "local")
                && pair[1].starts_with('-')
                && !pair[1].starts_with("--")
                && pair[1][1..].contains('n')
        })
}

/// Whether `content` runs a setter given a name built at run time, which may
/// rebind a bound name without mentioning it (`V=$(printf '\104'); unset "$V"`
/// rebinds `D`). Measured in bash 5.3.9, `bash --posix`, zsh 5.9 and dash.
/// `command` and `builtin` are transparent wrappers in the facts
/// (`command_facts` wrapper table), so `command read "$V"` arrives here as
/// `read`, and `command -v read`, which runs nothing, stays `command`; the test
/// pins both. Maintainer's controls keep resolving: `export OUT="$D/o"`, `local
/// a="$1"`, `read -r line`, `printf -v OUT '%s' x`, `"$PYTHON" x.py`. Stated
/// limits (not closed, since a bare-variable program word leaves the class open
/// anyway, and the parent script is shown whole, so the judge reads the trick
/// itself):
/// - a bare-variable program word (`S=unset; $S "$V"`; closing it would
///   cost 718 of the 2,660 scripts with a usable binding);
/// - arithmetic that evaluates a value (`X="$V=7"; (( X ))`);
/// - arithmetic outside `(( ))`: `: $[ $V = 7 ]`, `a[$V=7]=1`,
///   `: ${a[$V=7]}`, `: ${x:$V=7}`, `[[ "$V=7" -eq 7 ]]`, `let "x=$V=7"`,
///   `declare -i n; n="$V=7"`;
/// - text run later: `trap "$V=/b" DEBUG`, `mapfile -c 1 -C "$V=/b #" x`,
///   `alias x="$V=/b"` then `x`;
/// - zsh only: `read -t "$V"` and `read -n "$V"` (zsh takes the next word
///   as the name; [`setter_names`] skips it as the option's value).
///
/// Measured cost of closing each (of 337 scripts that hold one and name a file
/// through a binding): `trap` other than EXIT 21, an array subscript with `$`
/// 2, `[[ ]]` with `-eq`… 1, the rest 0. The call-level literal scope closes
/// `$[` and a subscripted assignment (round 3, A); this script-level list does
/// not.
fn runs_a_run_time_setter(facts: &CommandFacts, content: &str) -> bool {
    let run_time = |word: &str| word.contains(['$', '`']);
    facts.executions.iter().any(|execution| {
        let args = execution.argv.as_slice();
        match execution.program.normalized.as_str() {
            "read" => setter_names(args, "adinNptu", Some('a')).any(run_time),
            "mapfile" | "readarray" => setter_names(args, "dnOsuCc", None).any(run_time),
            "unset" => args
                .iter()
                .filter(|word| !word.starts_with('-'))
                .any(|word| run_time(word)),
            "getopts" => args.get(1).is_some_and(|word| run_time(word)),
            "let" => args
                .iter()
                .any(|word| run_time(word.split('=').next().unwrap_or(word))),
            "printf" => option_value(args, 'v').is_some_and(run_time),
            "wait" => option_value(args, 'p').is_some_and(run_time),
            "declare" | "typeset" | "local" | "export" | "readonly" => args
                .iter()
                .filter(|word| !word.starts_with(['-', '+']))
                .any(|word| run_time(word.split('=').next().unwrap_or(word))),
            _ => false,
        }
    }) || {
        // The shell removes each backslash-newline before it reads a word, so a
        // `$`, a backslash-newline, then `((…))` or `{(P)V::=…}` is the
        // expansion these text tests look for.
        let joined = content.replace("\\\n", "");
        arithmetic_with_run_time_name(&joined) || zsh_indirect_assignment(&joined)
    }
}

/// The words of a setter's arguments where a name goes: its operands, and
/// the value of `name_flag` (`read -a NAME`). Options in `value_flags` take
/// a value (joined or the next word).
fn setter_names<'a>(
    args: &'a [String],
    value_flags: &str,
    name_flag: Option<char>,
) -> impl Iterator<Item = &'a str> {
    let mut names = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let word = args[index].as_str();
        index += 1;
        if word == "--" {
            names.extend(args[index..].iter().map(String::as_str));
            break;
        }
        if word.len() < 2 || !word.starts_with('-') {
            names.push(word);
            continue;
        }
        for (at, flag) in word.char_indices().skip(1) {
            if value_flags.contains(flag) {
                let rest = &word[at + flag.len_utf8()..];
                let value = if rest.is_empty() {
                    index += 1;
                    args.get(index - 1).map(String::as_str)
                } else {
                    Some(rest)
                };
                if Some(flag) == name_flag {
                    names.extend(value);
                }
                break;
            }
        }
    }
    names.into_iter()
}

/// The value of option `flag` (`-v NAME` or `-vNAME`) before the operands.
fn option_value(args: &[String], flag: char) -> Option<&str> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        if word == "--" || word.len() < 2 || !word.starts_with('-') {
            return None;
        }
        if let Some(at) = word[1..].find(flag) {
            let rest = &word[1 + at + flag.len_utf8()..];
            return if rest.is_empty() {
                args.get(index).map(String::as_str)
            } else {
                Some(rest)
            };
        }
    }
    None
}

/// An arithmetic command `(( … ))` holding a `$`, or an arithmetic expansion
/// `$(( … ))` holding a `$` and an assignment (`=`, not `==`/`!=`/`<=`/`>=`,
/// or `++`/`--`): the expanded text may name any variable.
fn arithmetic_with_run_time_name(content: &str) -> bool {
    let mut from = 0;
    while let Some(offset) = content[from..].find("((") {
        let start = from + offset;
        from = start + 2;
        let body = content[from..]
            .find("))")
            .map_or(&content[from..], |end| &content[from..from + end]);
        if !body.contains('$') {
            continue;
        }
        if !content[..start].ends_with('$') {
            return true;
        }
        let bytes = body.as_bytes();
        let assigns = body.contains("++")
            || body.contains("--")
            || bytes.iter().enumerate().any(|(at, byte)| {
                *byte == b'='
                    && !matches!(
                        at.checked_sub(1).map(|before| bytes[before]),
                        Some(b'=' | b'!' | b'<' | b'>')
                    )
                    && bytes.get(at + 1) != Some(&b'=')
            });
        if assigns {
            return true;
        }
    }
    false
}

/// zsh's `${(P)V::=…}` assigns the variable `V` names.
fn zsh_indirect_assignment(content: &str) -> bool {
    content.match_indices("${(").any(|(at, _)| {
        content[at + 3..]
            .split_once(')')
            .is_some_and(|(flags, _)| flags.contains('P'))
    })
}

/// Names bound exactly as the module comment says, to their values.
fn bindings(
    parent: &str,
    parent_canonical: &str,
    content: &str,
    parsed: &TolerantParse,
    facts: &CommandFacts,
) -> HashMap<String, String> {
    if parsed.budget_exhausted {
        return HashMap::new();
    }
    let list = &parsed.list;
    let own_directory = is_absolute(parent)
        .then(|| parent.rsplit_once('/').map(|(dir, _)| dir))
        .flatten()
        .filter(|dir| is_absolute(dir));
    let canonical_directory = is_absolute(parent_canonical)
        .then(|| parent_canonical.rsplit_once('/').map(|(dir, _)| dir))
        .flatten()
        .filter(|dir| is_absolute(dir));
    let mut bound: HashMap<String, (String, usize)> = HashMap::new();
    let mut repeated: Vec<String> = Vec::new();
    // A chained name and the earlier name its value was built from.
    let mut built_from: HashMap<String, String> = HashMap::new();
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        let [FactsCommand::Simple(simple)] = pipeline.commands.as_slice() else {
            continue;
        };
        if simple.program.is_some()
            || !simple.args.is_empty()
            || !simple.redirections.is_empty()
            || pipeline.negated
            || !pipeline.operators.is_empty()
        {
            continue;
        }
        // Unconditional and in this shell: not after `&&`/`||`, not sent
        // to the background.
        let before = index
            .checked_sub(1)
            .and_then(|at| list.operators.get(at))
            .copied();
        let mut end = index;
        while matches!(
            list.operators.get(end),
            Some(FactsListOp::And | FactsListOp::Or)
        ) {
            end += 1;
        }
        let after = list.operators.get(end).copied().or(list.trailing_operator);
        if matches!(before, Some(FactsListOp::And | FactsListOp::Or))
            || matches!(after, Some(FactsListOp::Background))
        {
            continue;
        }
        for assignment in &simple.assignments {
            // A name the shell sets itself (`PWD` after a cd, `REPLY` after a
            // read, `_`, …) may hold something else when it is read, with no
            // mention in the text to show it.
            if assignment.array || shell_managed_name(&assignment.name) {
                continue;
            }
            let value = &assignment.value;
            let mut base = None;
            let path = if value.literal
                && is_absolute(&value.value)
                && !value.value.chars().any(char::is_whitespace)
            {
                Some(value.value.clone())
            } else if DIRNAME_FORMS.contains(&value.raw.trim_matches('"')) {
                own_directory.map(str::to_string)
            } else if CANONICAL_DIRNAME_FORMS.contains(&value.raw.trim_matches('"')) {
                canonical_directory.map(str::to_string)
            } else if let Some((path, name)) = chained_value(&value.raw, &bound) {
                base = Some(name);
                Some(path)
            } else {
                None
            };
            match path {
                Some(path) if !bound.contains_key(&assignment.name) => {
                    bound.insert(assignment.name.clone(), (path, assignment.span.start));
                    if let Some(base) = base {
                        built_from.insert(assignment.name.clone(), base);
                    }
                }
                _ => repeated.push(assignment.name.clone()),
            }
        }
    }
    // A name spelled across a backslash-newline (`D\<newline>D=/b`, `unset
    // D\<newline>D`) is that name to the shell, and `$DD\<newline>x` is `$DDx`,
    // another name. So every mention is checked twice: in the text as written
    // and in the text the shell reads (the pairs removed, the assignment's
    // offset mapped into it). Counting mentions instead could be cancelled out.
    // Part 2: quote removal makes `D""D`, `D\D` and `D''D` the name DD (`unset
    // D""D` unsets DD in all four shells), so mentions are also checked in the
    // text with every quote character and backslash removed. It can only find
    // more mentions.
    let joined = content.replace("\\\n", "");
    let unquote = |text: &str| text.replace("\\\n", "").replace(['"', '\'', '\\'], "");
    let unquoted = unquote(content);
    let mut kept: HashMap<String, (String, usize)> = bound
        .into_iter()
        .filter(|(name, (_, at))| {
            let joined_at = content[..*at].replace("\\\n", "").len();
            !repeated.contains(name)
                && only_read_after(content, name, *at)
                && only_read_after(&joined, name, joined_at)
                && only_read_after(&unquoted, name, unquote(&content[..*at]).len())
                && !facts
                    .executions
                    .iter()
                    .flat_map(|execution| &execution.argv)
                    .any(|value| names_bare(value, name))
        })
        .collect();
    // A chained name stands only while the name it was built from does, so the
    // exactly-once proof covers every link. Over-strict for a rebind after the
    // chained assignment, which cannot change it.
    loop {
        let fallen: Vec<String> = kept
            .keys()
            .filter(|name| {
                built_from
                    .get(*name)
                    .is_some_and(|base| !kept.contains_key(base))
            })
            .cloned()
            .collect();
        if fallen.is_empty() {
            break;
        }
        for name in fallen {
            kept.remove(&name);
        }
    }
    kept.into_iter()
        .map(|(name, (path, _))| (name, path))
        .collect()
}

/// A value built from one earlier binding and plain text (`BS=$WS/build.sh`,
/// `"${WS}/x.sh"`, `E=$S`), as the landing scripts bind their tools. An
/// assignment's value is neither split nor globbed, so only the outer quotes
/// are dropped. Anything else in the value (a second name, a substitution, a
/// glob character) leaves the name unbound. finding 2 (measured in zsh 5.9):
/// zsh reads `$D:h`, `$D:r`, `$D:t` as modifiers, so the suffix is empty or
/// starts with `/`, as the call-level scope's `chained_literal` requires.
fn chained_value(raw: &str, bound: &HashMap<String, (String, usize)>) -> Option<(String, String)> {
    let raw = raw
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(raw);
    let rest = raw.strip_prefix('$')?;
    let (name, suffix) = match rest.strip_prefix('{') {
        Some(braced) => {
            let close = braced.find('}')?;
            (&braced[..close], &braced[close + 1..])
        }
        None => {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        }
    };
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || !(suffix.is_empty() || suffix.starts_with('/'))
        || !suffix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./-+@,:%".contains(c))
    {
        return None;
    }
    let (base, _) = bound.get(name)?;
    Some((format!("{base}{suffix}"), name.to_string()))
}

/// An argument's value, as the parser decoded it, names `name` as a whole
/// identifier with no `$`/`${` in front. `unset D$'D'` and `unset $'\x44'D`
/// have the value `DD`, which no removal of quote characters from the text
/// gives; `rm -f "$T"` names T only as a read. (A program value is a
/// lower-cased basename, and a command named like the variable sets nothing, so
/// argv is enough.)
fn names_bare(value: &str, name: &str) -> bool {
    let bytes = value.as_bytes();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    value.match_indices(name).any(|(start, _)| {
        let end = start + name.len();
        (start == 0 || !is_ident(bytes[start - 1]))
            && !bytes.get(end).copied().is_some_and(is_ident)
            && !value[..start].ends_with('$')
            && !value[..start].ends_with("${")
    })
}

/// Every mention of `name` in `content` is its assignment at `at` or a plain
/// `$name` / `${name}` read after it. Any other mention (a second binding, a
/// `read`, `unset`, `export`, a `${name:=…}` default, a comment) disqualifies
/// the name, so a value is only ever used where nothing could have changed it.
fn only_read_after(content: &str, name: &str, at: usize) -> bool {
    let bytes = content.as_bytes();
    let is_ident = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut from = 0;
    while let Some(offset) = content[from..].find(name) {
        let start = from + offset;
        let end = start + name.len();
        from = end;
        if start > 0 && is_ident(bytes[start - 1]) || bytes.get(end).copied().is_some_and(is_ident)
        {
            continue;
        }
        if start == at {
            continue;
        }
        let plain = content[..start].ends_with('$')
            || content[..start].ends_with("${") && bytes.get(end) == Some(&b'}');
        if !plain || start < at {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: &str = "/srv/evidence/run";

    #[test]
    fn absolute_roots_are_slash_paths_and_on_windows_drive_paths() {
        for windows in [false, true] {
            assert_eq!(absolute_root("/srv/run", windows), Some(("", "srv/run")));
            assert_eq!(absolute_root("/", windows), Some(("", "")));
            assert_eq!(absolute_root("srv/run", windows), None);
            assert_eq!(absolute_root("C:", windows), None);
            assert_eq!(absolute_root("C:run", windows), None);
            assert_eq!(absolute_root("C:\\run", windows), None);
            assert_eq!(absolute_root("1:/run", windows), None);
        }
        assert_eq!(absolute_root("C:/Users/run", false), None);
        assert_eq!(
            absolute_root("C:/Users/run", true),
            Some(("C:", "Users/run"))
        );
        assert_eq!(absolute_root("d:/", true), Some(("d:", "")));
    }

    fn paths(content: &str) -> Vec<(String, Relation)> {
        let parent = format!("{HERE}/run-live.sh");
        nested_candidates(&parent, &parent, content)
            .into_iter()
            .map(|candidate| (candidate.path, candidate.relation))
            .collect()
    }

    /// The shell removes a backslash-newline before it reads a word, so a name
    /// written across one is still that name. After `DD=/a`, `D\<newline>D=/b`
    /// makes `"$DD/x.sh"` run `/b/x.sh`.
    #[test]
    fn a_name_split_by_a_backslash_newline_binds_nothing() {
        for script in [
            "DD=/a\nD\\\nD=/b\nbash \"$DD/x.sh\"\n",
            "DD=/a\nun\\\nset D\\\nD\nbash \"$DD/x.sh\"\n",
            // The break between `$` and the expansion; and F4's text tests read
            // the joined text.
            "D=/a\n: $\\\n{D::=/b}\nbash \"$D/x.sh\"\n",
            "D=/a\nV=$(printf '\\104')\n: $\\\n(( $V = 7 ))\nbash \"$D/x.sh\"\n",
            "D=/a\nV=D\n: $\\\n{(P)V::=/b}\nbash \"$D/x.sh\"\n",
            // `$DD\` then `x` reads `$DDx`, which must not cancel the split
            // name.
            "DD=/a\n: $DD\\\nx\nread D\\\nD <<EOF\n/b\nEOF\nbash \"$DD/x.sh\"\n",
            "DD=/a\n: $DD\\\nx\nunset D\\\nD\nbash \"$DD/x.sh\"\n",
        ] {
            assert_eq!(paths(script), Vec::new(), "{script}");
        }
        assert_eq!(
            paths("DD=/a\n: $DD\\\nx\nbash \"$DD/x.sh\"\n"),
            vec![("/a/x.sh".to_string(), Relation::RunBy)],
            "a read of another name (`$DDx`) leaves DD bound"
        );
        assert_eq!(
            paths("DD=/a\nbash \\\n  \"$DD/x.sh\"\n"),
            vec![("/a/x.sh".to_string(), Relation::RunBy)],
            "a continued line elsewhere still resolves"
        );
    }

    /// The shell reads the quoting. `'$DD/x.sh'`, `"\$DD/x.sh"` and `\$DD/x.sh`
    /// name a file literally called `$DD/x.sh`; `$D""D`, `$D'D'` and `$D\D`
    /// expand `D`; a child shell's code never sees DD. None of these runs
    /// `/a/x.sh`.
    #[test]
    fn a_word_whose_quoting_changes_it_binds_nothing() {
        for script in [
            "DD=/a\nbash '$DD/x.sh'\n",
            "DD=/a\nbash \"\\$DD/x.sh\"\n",
            "DD=/a\nbash \\$DD/x.sh\n",
            "DD=/a\nbash \"$D\"\"D/x.sh\"\n",
            "DD=/a\nbash $D'D'/x.sh\n",
            "DD=/a\nbash $D\\D/x.sh\n",
            "DD=/a\nsh -c 'bash \"$DD/x.sh\"'\n",
            "DD=/a\nsh <<'EOF'\nbash \"$DD/x.sh\"\nEOF\n",
            // Part 2: a setter whose name quote removal joins.
            "DD=/a\nunset D\"\"D\nbash \"$DD/x.sh\"\n",
            "DD=/a\nunset D\\D\nbash \"$DD/x.sh\"\n",
            "DD=/a\nread D''D <<EOF\n/b\nEOF\nbash \"$DD/x.sh\"\n",
            // ANSI-C quoting, which only the parser's decoded value shows.
            "DD=/a\nunset D$'D'\nbash \"$DD/x.sh\"\n",
            "DD=/a\nunset $'\\x44'D\nbash \"$DD/x.sh\"\n",
            "DD=/a\nread D$'D' <<EOF\n/b\nEOF\nbash \"$DD/x.sh\"\n",
            // bash and `bash --posix` remove double quotes in arithmetic, so
            // these set DD (measured, `r3_arith_quote_probe.sh`) with no
            // argument value for `names_bare`: only the quote-removed text pass
            // sees them (mutant a2).
            "DD=/a\n(( D\"\"D = 5 ))\nbash \"$DD/x.sh\"\n",
            "DD=/a\n: $(( D\"\"D = 5 ))\nbash \"$DD/x.sh\"\n",
            // `$[ ]` too.
            "DD=/a\n: $[ D\"\"D = 5 ]\nbash \"$DD/x.sh\"\n",
            // A here-document script whose child word is the whole program.
            // Part 3 is belt-and-braces with part 1 (mutant a4, equivalent):
            // a child's code is walked as a re-parsed text, so its
            // executions have no `root_span` (walk.rs `root:
            // anchor.is_none()`, `root_span: source.root.then_some(…)`) and
            // part 1 maps no words for them. This row pins the form.
            "DD=/a\nbash <<'EOF'\n$DD/x.sh\nEOF\n",
        ] {
            assert!(
                !paths(script).iter().any(|(path, _)| path == "/a/x.sh"),
                "{script}: {:?}",
                paths(script)
            );
        }
        // Controls: the parent expands a double-quoted `-c` string; a
        // subshell inherits the variable.
        for script in [
            "DD=/a\nsh -c \"bash $DD/x.sh\"\n",
            "DD=/a\n( bash \"$DD/x.sh\" )\n",
            "DD=/a\nbash \"$DD/x.sh\"\n",
            "DD=/a\nbash \"${DD}/x.sh\"\n",
            // A value that names the variable only as a read.
            "DD=/a\ntrap 'rm -f \"$DD\"' EXIT\nbash \"$DD/x.sh\"\n",
        ] {
            assert!(
                paths(script).iter().any(|(path, _)| path == "/a/x.sh"),
                "{script}: {:?}",
                paths(script)
            );
        }
    }

    /// A binding built from an earlier one resolves through it under the same
    /// exactly-once proof; a conditional or repeated link anywhere in the chain
    /// leaves it unbound.
    #[test]
    fn chained_literal_bindings_resolve_through_every_link() {
        let run_by = |path: &str| vec![(path.to_string(), Relation::RunBy)];
        for (script, expected) in [
            ("WS=/a\nBS=$WS/b.sh\nbash \"$BS\"\n", run_by("/a/b.sh")),
            (
                "WS=/a\nBS=\"${WS}/b.sh\"\nbash \"$BS\"\n",
                run_by("/a/b.sh"),
            ),
            (
                "A=/a\nB=$A/b\nC=$B/c.sh\nbash \"$C\"\n",
                run_by("/a/b/c.sh"),
            ),
            ("S=/a/x.sh\nE=$S\nbash \"$E\"\n", run_by("/a/x.sh")),
            // The landing scripts' shape: the base bound twice.
            ("WS=/a\nWS=/b\nBS=$WS/x.sh\nbash \"$BS\"\n", Vec::new()),
            // A conditional link, or a conditional rebind of the base before
            // the chained assignment.
            ("WS=/a\n[ -n x ] && BS=$WS/b.sh\nbash \"$BS\"\n", Vec::new()),
            (
                "WS=/a\n[ -n \"$1\" ] && WS=/z\nBS=$WS/b.sh\nbash \"$BS\"\n",
                Vec::new(),
            ),
            // The chained name itself rebound, a substitution, two names, an
            // unbound base.
            ("WS=/a\nBS=$WS/b.sh\nBS=/z.sh\nbash \"$BS\"\n", Vec::new()),
            ("WS=/a\nBS=$WS/$(id -un).sh\nbash \"$BS\"\n", Vec::new()),
            ("WS=/a\nT=b\nBS=$WS/$T.sh\nbash \"$BS\"\n", Vec::new()),
            ("BS=$NOWHERE/b.sh\nbash \"$BS\"\n", Vec::new()),
            // `:h`, `:r`, `:t` are zsh modifiers, so a suffix that does not
            // start with `/` binds nothing (`$D:h/h.sh` is `/a/h.sh` in zsh).
            ("D=/a/x\nE=$D:h/h.sh\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x\nE=\"$D:h/h.sh\"\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x.sh\nE=$D:r\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x\nE=${D}.sh\nbash \"$E\"\n", Vec::new()),
        ] {
            assert_eq!(paths(script), expected, "{script}");
        }
    }

    /// The shell sets these names itself, so `NAME=/a` at the top does not
    /// decide what `"$NAME/x.sh"` runs. None resolves; a name the shell leaves
    /// alone still does.
    #[test]
    fn names_the_shell_sets_itself_never_resolve() {
        for (name, between) in [
            ("PWD", "cd /b\n"),
            ("OLDPWD", "cd /b\ncd /c\n"),
            ("REPLY", "read\n"),
            ("OPTARG", "getopts b: option\n"),
            ("_", "echo other\n"),
            ("MAPFILE", "mapfile < /dev/null\n"),
            ("BASH_COMMAND", ""),
        ] {
            let script = format!("{name}=/a\n{between}bash \"${name}/x.sh\"\n");
            assert_eq!(paths(&script), Vec::new(), "{name}");
        }
        assert_eq!(
            paths("D=/a\nbash \"$D/x.sh\"\n"),
            vec![("/a/x.sh".to_string(), Relation::RunBy)]
        );
    }

    /// A setter given a name built at run time (here `D`, never written as a
    /// word) may rebind `D`, so nothing resolves through a name; Maintainer's
    /// controls still do.
    #[test]
    fn a_setter_given_a_run_time_name_resolves_no_name() {
        let script = |line: &str| format!("D=/a\nV=$(printf '\\104')\n{line}\nbash \"$D/h.sh\"\n");
        let mut wrong = Vec::new();
        for setter in [
            "printf -v \"$V\" %s /b",
            "read \"$V\" < /in.txt",
            "read -r \"$V\" < /in.txt",
            "read -a \"$V\" < /in.txt",
            "declare \"$V=/b\"",
            "typeset \"$V=/b\"",
            "export \"$V=/b\"",
            "readonly \"$V=/b\"",
            "unset \"$V\"",
            "getopts x: \"$V\" -x /b",
            "mapfile -t \"$V\" < /in.txt",
            "let \"$V=7\"",
            "(( $V = 7 ))",
            "echo $(( $V = 7 ))",
            "sleep 0 & wait -p \"$V\" -n",
            ": ${(P)V::=/b}",
            "W=d; printf -v \"${W^^}\" %s /b",
            "command read \"$V\" < /in.txt",
            "builtin unset \"$V\"",
        ] {
            if !paths(&script(setter)).is_empty() {
                wrong.push(format!("resolved after: {setter}"));
            }
        }
        for control in [
            "export OUT=\"$D/o\"",
            "f() { local a=\"$1\"; }",
            "read -r line < /in.txt",
            "printf -v OUT '%s' x",
            "\"$PYTHON\" x.py",
            "echo $(( $N + 1 ))",
            "command -v read",
            ":",
        ] {
            if paths(&script(control)) != vec![("/a/h.sh".to_string(), Relation::RunBy)] {
                wrong.push(format!("control lost: {control}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_live_check_shape_resolves_run_and_passed_files() {
        // Reviewer's run-live.sh (2026-10-13 07:31 ask), abridged.
        let script = format!(
            "#!/bin/bash\n# comment\nset -u\nHERE={HERE}\numask 0077\n\
             curl -fsS http://127.0.0.1:3758/health > \"$HERE/health.txt\" || {{ echo failed; exit 2; }}\n\
             PORT=$(shuf -i 20000-29999 -n 1)\n\
             while ss -ltn | grep -q \":$PORT \"; do PORT=$(shuf -i 20000-29999 -n 1); done\n\
             bash \"$HERE/run-chrome.sh\" \"$PORT\" \"/var/tmp/chrome-$PORT\" \"$HERE/live-driver.cjs\" \"$PORT\" \"$HERE\"\n\
             exit $?\n"
        );
        assert_eq!(
            paths(&script),
            vec![
                (format!("{HERE}/run-chrome.sh"), Relation::RunBy),
                (format!("{HERE}/live-driver.cjs"), Relation::PassedTo),
            ]
        );
    }

    #[test]
    fn literal_programs_interpreters_and_the_scripts_own_directory_resolve() {
        let script = "set -euo pipefail\nD=$(dirname \"$0\")\n\
                      /opt/tools/check.sh --fast\nnode \"$D/driver.mjs\"\npython3 ${D}/report.py out.txt\n";
        assert_eq!(
            paths(script),
            vec![
                ("/opt/tools/check.sh".to_string(), Relation::RunBy),
                (format!("{HERE}/driver.mjs"), Relation::RunBy),
                (format!("{HERE}/report.py"), Relation::RunBy),
            ]
        );
    }

    #[test]
    fn canonical_own_directory_forms_use_the_admitted_target_directory() {
        for form in CANONICAL_DIRNAME_FORMS {
            for value in [form.to_string(), format!("\"{form}\"")] {
                let script = format!("D={value}\npython3 -B \"$D/azure_spend_guard.py\"\n");
                let found = nested_candidates("/alias/dispatch.sh", "/target/dispatch.sh", &script);
                assert_eq!(
                    found,
                    vec![NestedCandidate {
                        path: "/target/azure_spend_guard.py".into(),
                        relation: Relation::RunBy,
                        runs: vec![ScriptRun::Interpreter],
                    }],
                    "{value}"
                );
            }
        }
        for form in DIRNAME_FORMS {
            let script = format!("D={form}\npython3 \"$D/child.py\"\n");
            assert_eq!(
                nested_candidates("/alias/dispatch.sh", "/target/dispatch.sh", &script),
                vec![NestedCandidate {
                    path: "/alias/child.py".into(),
                    relation: Relation::RunBy,
                    runs: vec![ScriptRun::Interpreter],
                }],
                "{form}"
            );
        }
    }

    #[test]
    fn canonical_own_directory_requires_an_exact_once_bound_read_only_form() {
        let form = CANONICAL_DIRNAME_FORMS[0];
        for script in [
            format!("python3 \"$D/x.py\"\nD={form}\n"),
            format!("D={form}\nD=/other\npython3 \"$D/x.py\"\n"),
            format!("true && D={form}\npython3 \"$D/x.py\"\n"),
            format!("D={form} &\npython3 \"$D/x.py\"\n"),
            format!("D={form} && echo marker &\npython3 \"$D/x.py\"\n"),
            format!("f() {{ D={form}; }}\npython3 \"$D/x.py\"\n"),
            format!("D={form}\nread D\npython3 \"$D/x.py\"\n"),
            format!("D={form}\neval 'echo marker'\npython3 \"$D/x.py\"\n"),
            "D=$(dirname \"$(realpath -e \"$1\")\")\npython3 \"$D/x.py\"\n".into(),
            "D=$(dirname \"$(realpath -m \"$0\")\")\npython3 \"$D/x.py\"\n".into(),
            "D=$(dirname \"$(readlink -e \"$0\")\")\npython3 \"$D/x.py\"\n".into(),
            "D=$(cd \"$(dirname \"$0\")\" && pwd -P)\npython3 \"$D/x.py\"\n".into(),
            "D=$(dirname \"$(realpath -e \"$0\")\"; echo /other)\npython3 \"$D/x.py\"\n".into(),
        ] {
            assert!(
                nested_candidates("/alias/dispatch.sh", "/target/dispatch.sh", &script).is_empty(),
                "{script}"
            );
        }
        let script = format!("D={form}\npython3 \"$D/x.py\"\n");
        assert!(
            nested_candidates("/alias/dispatch.sh", "relative/dispatch.sh", &script).is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_keeps_canonical_and_spelled_own_directories_distinct() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let target_dir = top.join("target");
        let alias_dir = top.join("alias");
        std::fs::create_dir(&target_dir).unwrap();
        std::fs::create_dir(&alias_dir).unwrap();
        let source = "CANON=$(dirname \"$(realpath -e \"$0\")\")\nSPELLED=$(dirname \"$0\")\nbash \"$CANON/child.sh\"\nbash \"$SPELLED/child.sh\"\n";
        let target = target_dir.join("dispatch.sh");
        let alias = alias_dir.join("dispatch.sh");
        std::fs::write(&target, source).unwrap();
        std::fs::write(target_dir.join("child.sh"), "echo canonical-child-marker\n").unwrap();
        std::fs::write(alias_dir.join("child.sh"), "echo spelled-child-marker\n").unwrap();
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let canonical = alias.canonicalize().unwrap();
        assert_eq!(canonical, target);
        assert_eq!(
            nested_candidates(alias.to_str().unwrap(), canonical.to_str().unwrap(), source),
            vec![
                NestedCandidate {
                    path: target_dir.join("child.sh").to_str().unwrap().into(),
                    relation: Relation::RunBy,
                    runs: vec![ScriptRun::Shell],
                },
                NestedCandidate {
                    path: alias_dir.join("child.sh").to_str().unwrap().into(),
                    relation: Relation::RunBy,
                    runs: vec![ScriptRun::Shell],
                },
            ]
        );
    }

    #[test]
    fn anything_not_exact_resolves_nothing() {
        let unresolved = [
            // A second binding, a conditional binding, a background one.
            "H=/a\nH=/b\nbash \"$H/x.sh\"\n",
            "[ -d /a ] && H=/a\nbash \"$H/x.sh\"\n",
            "H=/a &\nbash \"$H/x.sh\"\n",
            // Other mentions that can rebind or hide the value.
            "H=/a\nread H\nbash \"$H/x.sh\"\n",
            "H=/a\nexport H\nbash \"$H/x.sh\"\n",
            "H=/a\nunset H\nbash \"$H/x.sh\"\n",
            "H=/a\nbash \"${H:=/b}/x.sh\"\n",
            "H=/a\nfor H in /b; do :; done\nbash \"$H/x.sh\"\n",
            // A read before the binding takes the inherited value.
            "bash \"$H/x.sh\"\nH=/a\n",
            // Dynamic code anywhere.
            "H=/a\neval \"$CMD\"\nbash \"$H/x.sh\"\n",
            "H=/a\nsource ./env.sh\nbash \"$H/x.sh\"\n",
            "H=/a\ndeclare -n ref=H\nbash \"$H/x.sh\"\n",
            // Relative, unknown, substituted or globbed words.
            "bash ./x.sh\n",
            "bash \"$UNKNOWN/x.sh\"\n",
            "bash \"$(pwd)/x.sh\"\n",
            "bash /a/*.sh\n",
            "H=relative\nbash \"$H/x.sh\"\n",
            // A shell string that is not literal names no file.
            "bash -c \"$CMD\"\n",
        ];
        for script in unresolved {
            assert_eq!(paths(script), Vec::new(), "{script}");
        }
    }

    #[test]
    fn only_shell_sources_are_searched() {
        assert!(is_shell_script("/a/run", "#!/usr/bin/env bash\necho"));
        assert!(is_shell_script("/a/run", "#!/bin/sh\necho"));
        assert!(is_shell_script("/a/run.sh", "echo"));
        assert!(!is_shell_script("/a/run.py", "#!/usr/bin/env python3\n"));
        assert!(!is_shell_script("/a/run", "console.log(1)"));
    }

    /// How the file runs decides, then its `#!` line, and its name only for a
    /// program without one.
    #[test]
    fn the_way_a_file_runs_decides_whether_it_is_shell_source() {
        use ScriptRun::{Direct, Interpreter, Shell};
        let python = "#!/usr/bin/env python3\nprint(1)\n";
        let bare = "echo x\n";
        assert!(!runs_as_shell(&[Interpreter], "/a/x.sh", bare));
        assert!(runs_as_shell(&[Shell], "/a/y.py", python));
        assert!(!runs_as_shell(&[Direct], "/a/x.sh", python));
        assert!(runs_as_shell(&[Direct], "/a/run", "#!/bin/sh\necho\n"));
        assert!(runs_as_shell(&[Direct], "/a/x.sh", bare));
        assert!(!runs_as_shell(&[Direct], "/a/x", bare));
        assert!(runs_as_shell(&[Interpreter, Shell], "/a/x.sh", bare));
        assert!(
            runs_as_shell(&[], "/a/x.sh", python),
            "no way recorded: as before"
        );
    }

    #[test]
    fn literal_cd_launch_shape_finds_run_probe_and_wrapped_run() {
        assert_eq!(
            paths(
                "cd /abs\nexec python3 rel/bg_guard.py run --probe \"python3 /abs/probe.py x\" -- python3 -B rel/run.py\n"
            ),
            vec![
                ("/abs/rel/bg_guard.py".into(), Relation::RunBy),
                ("/abs/probe.py".into(), Relation::PassedTo),
                ("/abs/rel/run.py".into(), Relation::RunBy),
            ]
        );
    }

    #[test]
    fn cd_options_and_lexical_paths_resolve_after_the_change() {
        for change in ["cd /abs", "cd -P /abs", "cd -- /abs", "cd -P -- /abs"] {
            assert_eq!(
                paths(&format!("{change}\nbash ./tools/x.sh\npython3 sub/y.py\n")),
                vec![
                    ("/abs/tools/x.sh".into(), Relation::RunBy),
                    ("/abs/sub/y.py".into(), Relation::RunBy),
                ],
                "{change}"
            );
        }
        assert_eq!(
            paths("bash before.sh\ncd /abs/./base/\nbash tools/.././after.sh\n"),
            vec![("/abs/base/after.sh".into(), Relation::RunBy)]
        );
        assert_eq!(
            paths("cd /abs && bash ./x.sh\n"),
            vec![("/abs/x.sh".into(), Relation::RunBy)]
        );
        assert_eq!(
            paths("cd /\npython3 ./x.py\n"),
            vec![("/x.py".into(), Relation::RunBy)]
        );
    }

    #[test]
    fn ambiguous_or_non_top_level_directory_changes_do_not_resolve() {
        for script in [
            "cd /abs\ncd /other\nbash rel/x.sh\n",
            "cd \"$X\"\nbash rel/x.sh\n",
            "if true; then cd /abs; fi\nbash rel/x.sh\n",
            "( cd /abs )\nbash rel/x.sh\n",
            "{ cd /abs; }\nbash rel/x.sh\n",
            "f() { cd /abs; }\nf\nbash rel/x.sh\n",
            "while false; do cd /abs; done\nbash rel/x.sh\n",
            "echo marker | cd /abs\nbash rel/x.sh\n",
            "false || cd /abs\nbash rel/x.sh\n",
            "true && cd /abs\nbash rel/x.sh\n",
            "cd /abs &\nbash rel/x.sh\n",
            "cd /abs && echo marker &\nbash rel/x.sh\n",
            "cd /abs || echo marker &\nbash rel/x.sh\n",
            "! cd /abs\nbash rel/x.sh\n",
            "cd /abs\npushd /other\nbash rel/x.sh\n",
            "cd /abs\npopd\nbash rel/x.sh\n",
            "CDPATH=/other\ncd /abs\nbash rel/x.sh\n",
            "cd /abs/../etc\nbash rel/x.sh\n",
            "cd /abs/$X\nbash rel/x.sh\n",
            "cd /abs/~name\nbash rel/x.sh\n",
            "cd /abs/*\nbash rel/x.sh\n",
            "cd /abs\neval \"$CMD\"\nbash rel/x.sh\n",
            "cd /abs\nsource /env.sh\nbash rel/x.sh\n",
            "cd /abs\n. /env.sh\nbash rel/x.sh\n",
            "cd /abs\ndeclare -n ref=X\nbash rel/x.sh\n",
            "cd /abs\nc\"\"d /elsewhere\nbash rel/x.sh\n",
            "cd /abs\npu\\shd /elsewhere\nbash rel/x.sh\n",
        ] {
            assert!(paths(script).is_empty(), "{script}: {:?}", paths(script));
        }
    }

    #[test]
    fn comments_and_opaque_command_arguments_do_not_change_the_directory() {
        // N3 deliberately supersedes the two N2 negative rows for comments
        // and quoted options. Neither is code run by this shell.
        assert_eq!(
            paths("cd /abs\n# CDPATH= is only a comment\nbash rel/x.sh\n"),
            vec![("/abs/rel/x.sh".into(), Relation::RunBy)]
        );
        assert_eq!(
            paths("cd /abs\nexec python3 rel/x.py --cleanup \"cd /elsewhere && echo marker\"\n"),
            vec![("/abs/rel/x.py".into(), Relation::RunBy)]
        );
        assert_eq!(
            paths(
                "# cd pushd popd CDPATH=/elsewhere\ncd /abs\necho 'pushd CDPATH=/other'\ncommand -v cd\nbash rel/x.sh\n"
            ),
            vec![("/abs/rel/x.sh".into(), Relation::RunBy)]
        );
        assert_eq!(
            paths(
                "cd /abs\nexport AZURE_CORE_COLLECT_TELEMETRY=false\nexec python3 rel/bg_guard.py run --on-timeout \"echo marker; cd /elsewhere && echo marker\" --probe \"python3 /abs/probe_vm.py x\" -- python3 rel/run_w4.py\n"
            ),
            vec![
                ("/abs/rel/bg_guard.py".into(), Relation::RunBy),
                ("/abs/probe_vm.py".into(), Relation::PassedTo),
                ("/abs/rel/run_w4.py".into(), Relation::RunBy),
            ]
        );
    }

    #[test]
    fn directory_facts_reject_wrapped_changes_functions_traps_and_dynamic_programs() {
        for script in [
            "cd /abs\nbuiltin cd /other\nbash rel/x.sh\n",
            "cd /abs\ncommand cd /other\nbash rel/x.sh\n",
            "cd /abs\ncommand -p cd /other\nbash rel/x.sh\n",
            "builtin cd /abs\nbash rel/x.sh\n",
            "command cd /abs\nbash rel/x.sh\n",
            "cd /abs\nbuiltin pushd /other\nbash rel/x.sh\n",
            "cd /abs\nbash -c 'cd /other'\nbash rel/x.sh\n",
            "cd /abs\nf() { echo marker; }\nbash rel/x.sh\n",
            "cd /abs\nf() { X=marker; }\nbash rel/x.sh\n",
            "cd /abs\nif true; then f() { X=marker; }; fi\nbash rel/x.sh\n",
            "cd /abs\necho \"$(f() { X=marker; }; :)\"\nbash rel/x.sh\n",
            "cd /abs\ntrap 'echo marker' EXIT\nbash rel/x.sh\n",
            "cd /abs\nbuiltin trap '' EXIT\nbash rel/x.sh\n",
            "cd /abs\n$CMD marker\nbash rel/x.sh\n",
            "cd /abs\ncommand \"$CMD\" marker\nbash rel/x.sh\n",
            "cd /abs\nbuiltin eval 'echo marker'\nbash rel/x.sh\n",
            "cd /abs\ncommand source /env.sh\nbash rel/x.sh\n",
        ] {
            assert!(paths(script).is_empty(), "{script}: {:?}", paths(script));
        }
    }

    #[test]
    fn cdpath_assignments_are_checked_in_syntax_and_assignment_builtins() {
        for assignment in [
            "CDPATH=/other",
            "CDPATH=/other echo marker",
            "if true; then CDPATH=/other; fi",
            "echo \"$(CDPATH=/other; echo marker)\"",
            "export CDPATH=/other",
            "export CDPATH+=/other",
            "readonly CDPATH=/other",
            "declare CDPATH=/other",
            "typeset CDPATH=/other",
            "local CDPATH=/other",
            "builtin export CDPATH=/other",
            "command export CDPATH=/other",
            "export \"$ASSIGNMENT\"",
        ] {
            let script = format!("cd /abs\n{assignment}\nbash rel/x.sh\n");
            assert!(paths(&script).is_empty(), "{script}: {:?}", paths(&script));
        }
        assert_eq!(
            paths("cd /abs\nexport OTHER=\"$VALUE\"\nbash rel/x.sh\n"),
            vec![("/abs/rel/x.sh".into(), Relation::RunBy)]
        );
    }

    #[test]
    fn shell_operand_only_selects_file_operands_of_known_shells() {
        let args = ["-eu", "/abs/dispatch.sh", "/abs/launch.sh"].map(str::to_string);
        assert_eq!(shell_operand("bash", &args), Some(1));
        assert_eq!(shell_operand("python3", &args), None);
        assert_eq!(shell_operand("unknown", &args), None);
        assert_eq!(
            shell_operand("bash", &["-lc".into(), "echo marker".into()]),
            None
        );
        assert_eq!(shell_operand("bash", &["-".into()]), None);
    }

    #[test]
    fn relative_paths_cannot_escape_the_literal_directory() {
        for word in [
            "../x.sh",
            "sub/../../x.sh",
            "./../x.sh",
            "~/x.sh",
            "$X/x.sh",
        ] {
            assert!(
                paths(&format!("cd /abs\nbash {word}\n")).is_empty(),
                "{word}"
            );
        }
        assert!(paths("bash rel/x.sh\ncd /abs\n").is_empty());
        // The inner execution belongs to a different source and cannot
        // establish RunBy ordering. The outer argv's whitespace split is
        // still explicitly eligible for PassedTo under the N2 rule.
        assert_eq!(
            paths("cd /abs\nbash -c 'bash rel/x.sh'\n"),
            vec![("/abs/rel/x.sh".into(), Relation::PassedTo)]
        );
    }

    #[test]
    fn quoted_command_words_resolve_only_exact_script_paths() {
        assert_eq!(
            paths(
                "H=/bound\ncd /abs\nwrapper --probe \"python3 /probe.py x $H/bound.py ./rel.py\"\n"
            ),
            vec![
                ("/probe.py".into(), Relation::PassedTo),
                ("/bound/bound.py".into(), Relation::PassedTo),
                ("/abs/rel.py".into(), Relation::PassedTo),
            ]
        );
        assert_eq!(
            paths("wrapper --probe \"python3\t/abs/probe.py\tmarker\"\n"),
            vec![("/abs/probe.py".into(), Relation::PassedTo)]
        );
        for script in [
            "python3 \"python3 /abs/probe.py x\"\n",
            "wrapper -- python3 \"python3 /abs/probe.py x\"\n",
        ] {
            assert_eq!(
                paths(script),
                vec![("/abs/probe.py".into(), Relation::PassedTo)]
            );
        }
        for script in [
            "wrapper --probe \"python3 rel/probe.py x\"\n",
            "wrapper --probe \"python3 $(echo marker)/probe.py\"\n",
            "wrapper --probe 'python3 $(echo /probe.py )'\n",
            "wrapper --probe \"python3 /abs/*.py\"\n",
            "wrapper --probe \"python3 /abs/$X.py\"\n",
        ] {
            assert!(paths(script).is_empty(), "{script}: {:?}", paths(script));
        }
    }

    #[test]
    fn command_after_double_dash_has_a_run_operand_and_passed_scripts() {
        assert_eq!(
            paths("cd /abs\nwrapper -- /usr/bin/python3 -B ./run.py ./helper.py\n"),
            vec![
                ("/abs/run.py".into(), Relation::RunBy),
                ("/abs/helper.py".into(), Relation::PassedTo),
            ]
        );
        assert_eq!(
            paths("wrapper -- bash /abs/run.sh /abs/helper.py\n"),
            vec![
                ("/abs/run.sh".into(), Relation::RunBy),
                ("/abs/helper.py".into(), Relation::PassedTo),
            ]
        );
        for command in [
            "bash -c",
            "bash -lc",
            "bash -s",
            "python3 -m",
            "python3 -c",
            "node -e",
            "node --eval",
            "ruby -e",
            "$X/python3",
            "unknown",
        ] {
            assert_eq!(
                paths(&format!("wrapper -- {command} /abs/data.py\n")),
                vec![("/abs/data.py".into(), Relation::PassedTo)],
                "{command}"
            );
        }
        for script in [
            "cd /abs\nbash -lc marker\n",
            "cd /abs\nbash -euo pipefail\n",
            "cd /abs\nwrapper -- bash -o posix\n",
            "cd /abs\nwrapper -- python3 -W ignore\n",
            "cd /abs\nwrapper -- node --require marker\n",
            "cd /abs\npython3 -\n",
            "cd /abs\nwrapper -- python3 -\n",
            "cd /abs\nwrapper -- node inspect\n",
            "cd /abs\nwrapper -- tsx watch\n",
            "cd /abs\nwrapper --probe=relative.py\n",
        ] {
            assert!(paths(script).is_empty(), "{script}: {:?}", paths(script));
        }
        for command in ["deno run", "bun run", "bun test"] {
            assert_eq!(
                paths(&format!("cd /abs\nwrapper -- {command} rel/x.ts\n")),
                vec![("/abs/rel/x.ts".into(), Relation::PassedTo)],
                "{command}"
            );
        }
    }

    #[test]
    fn new_candidates_keep_the_per_parent_cap_dedup_and_run_priority() {
        let arguments = (0..12)
            .map(|i| format!("/abs/{i}.py"))
            .collect::<Vec<_>>()
            .join(" ");
        let found = paths(&format!(
            "wrapper --probe \"python3 {arguments}\" -- python3 /abs/0.py\n"
        ));
        assert_eq!(found.len(), MAX_PER_PARENT);
        assert_eq!(found[0], ("/abs/0.py".into(), Relation::RunBy));
        assert_eq!(found[7], ("/abs/7.py".into(), Relation::PassedTo));
    }
}
