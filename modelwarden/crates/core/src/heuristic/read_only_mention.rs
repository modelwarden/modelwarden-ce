//! The read-only proof for a protected text (review #24280, review #24283;
//! shared with the fail-open rule's (b), review #24284): a call that only
//! prints, searches or records the text never runs it, so a rule that would
//! hard-block the text may send that call to the judge instead (a Flag that
//! keeps the rule's name). The proof reads the call through the tolerant
//! facts parse and the command facts (option (A), review #24314, worker-1
//! #24317): a part that carries the text must be a named consumer, an
//! allow-list; a part that doesn't may hold more, but never the shapes that
//! run text or change what a later program loads. Anything it doesn't cover
//! fails it, and the caller keeps its hard Block.

use crate::command_ast::{RedirectionKind, Span};
use crate::command_facts::syntax::{
    Budget, FactsAssignment, FactsCommand, FactsListOp, FactsRedirection, FactsSimple, FactsWord,
    parse_tolerant,
};
use crate::command_facts::{Completeness, Dialect, analyze};

/// Options that make a search program run another command (`rg --pre`, `git
/// grep --open-files-in-pager`, an external diff or text conversion). `git
/// grep -O` (also bundled, as in `-nO`) is the short form.
const RUNS_A_COMMAND: &[&str] = &["--pre", "--open-files-in-pager", "--ext-diff", "--textconv"];

pub(super) fn runs_a_command(word: &str) -> bool {
    RUNS_A_COMMAND.iter().any(|option| word.starts_with(option))
        || (word.starts_with('-') && !word.starts_with("--") && word.contains('O'))
}

/// Programs that may not appear anywhere in a proved call, even without the
/// text: each runs text it is given (review #24283).
const RUNS_GIVEN_TEXT: &[&str] = &["eval", "source", ".", "env"];

/// Programs that change the shell's own state for the parts after them (an
/// exported `GIT_CONFIG_*`, say): never in a proved call (review #24308).
const SETS_SHELL_STATE: &[&str] = &["export", "declare", "typeset", "readonly", "local", "set"];

/// Words that configure git's hooks, however set (`git config
/// core.hooksPath`, `GIT_CONFIG_*`): never in a part without the text, since
/// a commit runs hooks (review #24283, #24308, #24314). A consumer configures
/// nothing, so a message naming them is still proved. Compared ignoring case.
const HOOK_CONFIG: &[&str] = &["hookspath", "git_config"];

/// `git commit` options a mention may use (named, never denied: Reviewer
/// #24283). `-m` and `-F` take the next word.
const COMMIT_FLAGS: &[&str] = &["-q", "--quiet", "-a", "--all", "--allow-empty"];

/// Shells whose `-c` or script-file execution runs arbitrary commands (`H699-05`).
const SHELLS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "pwsh",
    "powershell",
];

/// The one shell layer a part carrying the text may use, and the options it
/// may give (review #24192 Q3, #24287): `bash` or `sh` reading one script.
const LAYER_SHELLS: &[&str] = &["bash", "sh"];
const LAYER_OPTIONS: &[&[&str]] = &[&["-c"], &["-lc"], &["-l", "-c"]];

/// Interpreters and code-executing tools forbidden in any non-layer execution
/// of a proved read-only mention (`H699-05`), covering inline flags (`-c`, `-e`,
/// `-m`, `-r`, `-M`), script-file execution (`sh evil.sh`, `python3 evil.py`),
/// and embedded command engines (`awk`, `sed`, `xargs`, `make`).
const INTERPRETER_FAMILIES: &[&str] = &[
    "python",
    "pypy",
    "pythonw",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "deno",
    "bun",
    "lua",
    "luajit",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "gsed",
    "tclsh",
    "expect",
    "osascript",
];

/// Safe `stage == 0` plain commands permitted in a part that does not carry the
/// protected text (`H699-05`). Enforced as an explicit allowlist alongside
/// [`text_filter`] and safe `git` subcommands so arbitrary executables, script
/// runners, `xargs`, `make`, `rm`, `awk`, `sed`, and `sort --compress-program`
/// can never downgrade a hard-Block rule to a Judge Flag.
const SAFE_PLAIN_STAGE0: &[&str] = &[
    "cd", "pwd", "true", "false", ":", "echo", "ls", "stat", "basename", "dirname", "date",
];

/// Safe `git` subcommands allowed in a plain part (without `-c` / `--config-env`
/// or command-executing options).
const SAFE_PLAIN_GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "status",
    "log",
    "diff",
    "show",
    "branch",
    "rev-parse",
    "grep",
    "ls-files",
    "describe",
    "tag",
];

/// The programs a part without the text may pipe into: they only count,
/// cut, sort or search text (review #24317).
const FILTERS: &[&str] = &[
    "wc", "head", "tail", "sort", "uniq", "cut", "cat", "grep", "egrep", "fgrep", "rg",
];

/// Names a part may not assign: each changes what a later program loads
/// (review #24314, review #24315), as does any `GIT_*`. `RIPGREP_CONFIG_PATH`
/// names a file `rg` reads as more arguments, so it can carry `--pre`
/// (review #24354, review #24353).
const LOADER_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "ENV",
    "BASH_ENV",
    "RIPGREP_CONFIG_PATH",
];

/// Whether `text` is proved read-only for the protected text that `count`
/// finds (`count` returns how many times a word or the whole text holds it).
///
/// - **The whole call:** a tolerant parse without gaps, no background job,
///   complete command facts, no shell given `-c` and no interpreter given
///   inline code (through any wrapper), and every part a simple command
///   without redirection (a here-string included).
/// - **A part that carries the text:** one consumer that only prints,
///   searches or records it, with a literal system program, no assignment,
///   and every word literal; only a `git commit` pathspec after `--` may
///   expand, and it never carries the text. It may pipe into text filters
///   with literal words (review #24354), and a text filter may read a quoted
///   heredoc, whose body then counts as given to it; no other redirection.
/// - **A part that doesn't:** a standalone assignment of literal values (an
///   array included), or literal system programs that run no given text and
///   change no shell state, with parameter expansions in arguments only, a
///   text filter in every stage after the first, and no word configuring
///   git's hooks.
/// - **Every occurrence** of the text in the raw call is one a consumer was
///   given: none in a comment, a heredoc body or anything left out.
/// - **One shell layer** (review #24192 Q3, #24287): a part carrying the text
///   may instead be the system `bash` or `sh` with exactly `-c`, `-lc` or
///   `-l -c` and one literal script word last. The script must pass this
///   same proof with no layer of its own, and only that shell is spared the
///   inline-code check: two layers, or a shell or interpreter inside the
///   script, fail.
///
/// Nothing else in the call can consume the mention, except by reading back
/// what a consumer persisted (a commit's message): that is run-time assembly
/// (the threat model), and the call still goes to the judge.
pub(super) fn proved(text: &str, count: fn(&str) -> usize) -> bool {
    proved_with(text, count, true)
}

/// [`proved`], with the one shell layer allowed or not.
fn proved_with(text: &str, count: fn(&str) -> usize, layer_allowed: bool) -> bool {
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    if !parse.gaps.is_empty() || parse.budget_exhausted {
        return false;
    }
    let list = &parse.list;
    if list
        .operators
        .iter()
        .chain(list.trailing_operator.iter())
        .any(|operator| matches!(operator, FactsListOp::Background))
    {
        return false;
    }
    let mut consumed = 0;
    // The shell layers proved below: their own shell is the one execution
    // the inline-code check spares.
    let mut layers = Vec::new();
    for pipeline in &list.pipelines {
        let mut commands = Vec::with_capacity(pipeline.commands.len());
        for command in &pipeline.commands {
            // A group, a compound command or a function definition.
            let FactsCommand::Simple(simple) = command else {
                return false;
            };
            if !simple.redirections.iter().all(|redirection| {
                quoted_heredoc_into_filter(simple, redirection) || is_stderr_dev_null(redirection)
            }) {
                return false;
            }
            commands.push(simple);
        }
        let Some(source) = text.get(pipeline.span.start..pipeline.span.end) else {
            return false;
        };
        // The text may sit in the source or only in a word's value
        // (`--move-disc"overy-pin"`).
        let in_words: usize = commands
            .iter()
            .flat_map(|command| words(command))
            .map(|word| count(&word.value))
            .sum();
        let in_bodies: usize = commands
            .iter()
            .flat_map(|command| &command.redirections)
            .filter_map(|redirection| redirection.heredoc.as_ref())
            .map(|heredoc| count(&heredoc.body))
            .sum();
        if count(source) == 0 && in_words == 0 && in_bodies == 0 {
            if !plain_part(&commands) {
                return false;
            }
            continue;
        }
        if layer_allowed
            && let [command] = commands.as_slice()
            && let Some(script) = shell_layer(command)
        {
            if !proved_with(&script.value, count, false) {
                return false;
            }
            consumed += count(&script.value);
            layers.push(pipeline.span);
            continue;
        }
        let Some(carried) = carrying_part(&commands, count) else {
            return false;
        };
        consumed += carried;
    }
    runs_no_inline_code(text, &layers) && consumed >= count(text)
}

/// Every word of a command: its program, arguments and assigned values.
fn words(command: &FactsSimple) -> impl Iterator<Item = &FactsWord> {
    command.program.iter().chain(&command.args).chain(
        command
            .assignments
            .iter()
            .map(|assignment| &assignment.value),
    )
}

/// The facts of the whole call are complete, and no execution, however
/// wrapped (`timeout 5 bash -c …`, `find -exec sh -c …`), is a shell given
/// `-c` or an interpreter given inline code, except the shell of a proved
/// layer: the one execution found in the root text inside that part (the
/// script's own executions have no root span, so they are still checked).
fn runs_no_inline_code(text: &str, layers: &[Span]) -> bool {
    let facts = analyze(Dialect::PosixShell, text);
    let in_layer = |span: Option<Span>| {
        span.is_some_and(|span| {
            layers
                .iter()
                .any(|layer| layer.start <= span.start && span.end <= layer.end)
        })
    };
    matches!(facts.completeness, Completeness::Complete)
        && facts.derived.script_files_executed.is_empty()
        && !facts.executions.iter().any(|execution| {
            !in_layer(execution.root_span)
                && runs_code_or_interpreter(&execution.program.normalized, &execution.argv)
        })
}

/// A part that is the one shell layer: the system `bash` or `sh`, no
/// assignment, exactly one of [`LAYER_OPTIONS`], then one literal script
/// word and nothing after it. Returns the script word.
fn shell_layer(command: &FactsSimple) -> Option<&FactsWord> {
    if !command.assignments.is_empty() {
        return None;
    }
    let name = system_name(command.program.as_ref()?)?;
    if !LAYER_SHELLS.contains(&name)
        || !command
            .args
            .iter()
            .all(|word| word.literal && word.expansions.is_empty())
    {
        return None;
    }
    let (script, options) = command.args.split_last()?;
    let options: Vec<&str> = options.iter().map(|word| word.value.as_str()).collect();
    LAYER_OPTIONS
        .contains(&options.as_slice())
        .then_some(script)
}

fn runs_code_or_interpreter(program: &str, _argv: &[String]) -> bool {
    let canonical = crate::command_facts::wrappers::canonical_program_name(program);
    let trimmed = canonical.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let stem = trimmed.trim_end_matches(['t', 'w']);
    SHELLS.contains(&canonical.as_str())
        || SHELLS.contains(&trimmed)
        || INTERPRETER_FAMILIES.contains(&canonical.as_str())
        || INTERPRETER_FAMILIES.contains(&trimmed)
        || INTERPRETER_FAMILIES.contains(&stem)
        || crate::command_facts::is_python_interpreter(&canonical)
}

/// A program word naming a system program: literal, and bare or under
/// `/usr/bin` or `/bin`.
fn system_name(program: &FactsWord) -> Option<&str> {
    if !program.literal || !program.expansions.is_empty() {
        return None;
    }
    let name = program
        .value
        .strip_prefix("/usr/bin/")
        .or_else(|| program.value.strip_prefix("/bin/"))
        .unwrap_or(&program.value);
    (!name.contains(['/', '\\'])).then_some(name)
}

/// A part that carries the text (review #24314, #24354): its first stage a
/// consumer, or a text filter reading a quoted heredoc; every later stage a
/// text filter. Only a consumer's words may carry the text (a search in a
/// later stage; never a filter's file operand). Returns how many occurrences
/// its stages were given (words and quoted heredoc bodies), or `None` when
/// it isn't proved.
fn carrying_part(commands: &[&FactsSimple], count: fn(&str) -> usize) -> Option<usize> {
    let (first, rest) = commands.split_first()?;
    let mut carried = match consumer_part(first, count) {
        Some(carried) => carried,
        None if first.redirections.iter().any(|r| r.heredoc.is_some())
            && filter_stage(first, count)? == 0 =>
        {
            0
        }
        None => return None,
    };
    for stage in rest {
        let words = filter_stage(stage, count)?;
        if words > 0 {
            consumer_part(stage, count)?;
        }
        carried += words;
    }
    let in_bodies: usize = commands
        .iter()
        .flat_map(|command| &command.redirections)
        .filter_map(|redirection| redirection.heredoc.as_ref())
        .map(|heredoc| count(&heredoc.body))
        .sum();
    Some(carried + in_bodies)
}

/// A stage that only counts, cuts, sorts or searches text it reads: a text
/// filter with a literal system program, no assignment and only literal
/// words. Returns how many occurrences its words hold.
fn filter_stage(command: &FactsSimple, count: fn(&str) -> usize) -> Option<usize> {
    if !command.assignments.is_empty() {
        return None;
    }
    let name = system_name(command.program.as_ref()?)?;
    if !text_filter(name, &command.args) {
        return None;
    }
    let mut carried = 0;
    for word in &command.args {
        if !word.literal || !word.expansions.is_empty() {
            return None;
        }
        carried += count(&word.value);
    }
    Some(carried)
}

/// A benign `2>/dev/null` stderr suppression redirection that writes no real
/// file and runs no expansion.
fn is_stderr_dev_null(redirection: &FactsRedirection) -> bool {
    matches!(
        redirection.kind,
        RedirectionKind::Output | RedirectionKind::Clobber
    ) && redirection.fd == Some(2)
        && redirection.target.literal
        && redirection.target.expansions.is_empty()
        && redirection.target.value == "/dev/null"
}

/// A redirection a proved part may have (review #24354): a quoted heredoc
/// (its body never expands) read by a text filter. Anything else, a write,
/// a here-string or an unquoted heredoc, fails the proof.
fn quoted_heredoc_into_filter(command: &FactsSimple, redirection: &FactsRedirection) -> bool {
    matches!(redirection.kind, RedirectionKind::Heredoc)
        && redirection.fd.is_none_or(|fd| fd == 0)
        && redirection
            .heredoc
            .as_ref()
            .is_some_and(|heredoc| heredoc.quoted && heredoc.substitutions.is_empty())
        && command
            .program
            .as_ref()
            .and_then(system_name)
            .is_some_and(|name| text_filter(name, &command.args))
}

/// A part that carries the text: how many occurrences its consumer was
/// given, or `None` when it isn't proved.
fn consumer_part(command: &FactsSimple, count: fn(&str) -> usize) -> Option<usize> {
    if !command.assignments.is_empty() {
        return None;
    }
    let program = command.program.as_ref()?;
    // A consumer is named, so a program word holding the text is never one.
    let name = system_name(program)?;
    let args: Vec<&str> = command
        .args
        .iter()
        .map(|word| word.value.as_str())
        .collect();
    let pathspecs = consumer(name, &args)?;
    let mut carried = 0;
    for (index, word) in command.args.iter().enumerate() {
        if !word.expansions.is_empty() {
            return None;
        }
        let carries = count(&word.value);
        // Only a `git commit` pathspec may expand (review #24314): it can't
        // become an option, and it never carries the text.
        if !word.literal && (index < pathspecs || carries > 0) {
            return None;
        }
        carried += carries;
    }
    Some(carried)
}

/// A program, with its arguments, that only prints, searches or records text
/// it is given: where its pathspecs start (after a `git commit`'s `--`;
/// `args.len()` otherwise), or `None` when it isn't one.
fn consumer(name: &str, args: &[&str]) -> Option<usize> {
    let all = args.len();
    match name {
        "echo" => Some(all),
        "printf" => (!args.iter().any(|arg| arg.starts_with("-v"))).then_some(all),
        "grep" | "egrep" | "fgrep" | "rg" => {
            (!args.iter().any(|arg| runs_a_command(arg))).then_some(all)
        }
        "git" => {
            let mut idx = 0;
            while let Some(&arg) = args.get(idx) {
                match arg {
                    "-C" => {
                        args.get(idx + 1)?;
                        idx += 2;
                    }
                    "--no-pager" | "-P" => {
                        idx += 1;
                    }
                    s if s.starts_with("-C") && s.len() > 2 => {
                        idx += 1;
                    }
                    _ => break,
                }
            }
            match args.get(idx..).and_then(|tail| tail.split_first()) {
                Some((&"grep", rest)) => {
                    (!rest.iter().any(|arg| runs_a_command(arg))).then_some(all)
                }
                Some((&"commit", rest)) if idx == 0 => {
                    commit_records_only(rest).map(|start| start + 1)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// `git commit` with only the named options: it records the message. Returns
/// where its pathspecs start in `args`: after its `--` (never a `-m` or `-F`
/// value), or `args.len()`.
fn commit_records_only(args: &[&str]) -> Option<usize> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        match *word {
            "--" => return Some(index),
            "-m" | "-F" => {
                // The message or its file.
                args.get(index)?;
                index += 1;
            }
            flag if COMMIT_FLAGS.contains(&flag) => {}
            other if other.starts_with('-') => return None,
            _ => {}
        }
    }
    Some(args.len())
}

/// A part without the text (review #24314, review #24317, tightened for `H699-05`).
fn plain_part(commands: &[&FactsSimple]) -> bool {
    for (stage, command) in commands.iter().enumerate() {
        if words(command).any(configures_hooks) {
            return false;
        }
        let Some(program) = &command.program else {
            // A standalone assignment.
            if !command.assignments.iter().all(literal_assignment) {
                return false;
            }
            continue;
        };
        if let Some(_prefix) = command.assignments.first() {
            return false;
        }
        let Some(name) = system_name(program) else {
            return false;
        };
        if RUNS_GIVEN_TEXT.contains(&name) || SETS_SHELL_STATE.contains(&name) {
            return false;
        }
        // Parameter expansions only: no substitution in any argument.
        if command.args.iter().any(|word| !word.expansions.is_empty()) {
            return false;
        }
        if stage > 0 {
            if !text_filter(name, &command.args) {
                return false;
            }
        } else if !safe_plain_stage0(name, &command.args) {
            return false;
        }
    }
    true
}

/// Explicit allowlist for `stage == 0` plain commands (`H699-05`): text filters
/// (enforcing `!runs_a_command` and `!starts_with("--compress-program")`),
/// read-only shell/fs builtins, `printf` without `-v`, or safe `git`
/// subcommands without `-c`/`--config-env`/command-running flags.
fn safe_plain_stage0(name: &str, args: &[FactsWord]) -> bool {
    if text_filter(name, args) {
        return true;
    }
    if SAFE_PLAIN_STAGE0.contains(&name) {
        return true;
    }
    if name == "printf" {
        return !args.iter().any(|word| word.value.starts_with("-v"));
    }
    if name == "git" {
        return safe_plain_git(args);
    }
    false
}

fn safe_plain_git(args: &[FactsWord]) -> bool {
    if args
        .iter()
        .any(|word| runs_a_command(&word.value) || word.value.starts_with("--compress-program"))
    {
        return false;
    }
    let mut idx = 0;
    while let Some(word) = args.get(idx) {
        let arg = word.value.as_str();
        match arg {
            "-C" => {
                if args.get(idx + 1).is_none() {
                    return false;
                }
                idx += 2;
            }
            "--no-pager" | "-P" => {
                idx += 1;
            }
            s if s.starts_with("-C") && s.len() > 2 => {
                idx += 1;
            }
            // Reject `-c`, `--config-env`, `--exec-path`, `--git-dir`, or any
            // other top-level git option before the subcommand (`git -c alias.x=!sh`).
            s if s.starts_with('-') => return false,
            _ => break,
        }
    }
    let Some(subcmd) = args.get(idx) else {
        return false;
    };
    if !subcmd.literal {
        return false;
    }
    if SAFE_PLAIN_GIT_SUBCOMMANDS.contains(&subcmd.value.as_str()) {
        return true;
    }
    if idx == 0 && subcmd.value == "commit" {
        let rest: Vec<&str> = args[idx + 1..].iter().map(|w| w.value.as_str()).collect();
        return commit_records_only(&rest).is_some();
    }
    false
}

/// A pipe stage that only counts, cuts, sorts or searches text: a named
/// filter without an option that runs a command.
fn text_filter(name: &str, args: &[FactsWord]) -> bool {
    FILTERS.contains(&name)
        && !args.iter().any(|word| {
            runs_a_command(&word.value)
                || word.value.starts_with("--compress-program")
                || (name == "sort"
                    && (word.value.starts_with("--compress")
                        || word.value == "-o"
                        || word.value.starts_with("--output")
                        || (word.value.starts_with('-')
                            && !word.value.starts_with("--")
                            && word.value.contains('o'))))
        })
}

/// An assignment of a literal value to a name that changes no later
/// program's loading. An array's value is never marked literal: it is
/// literal when nothing in it expands.
fn literal_assignment(assignment: &FactsAssignment) -> bool {
    let name = assignment.name.as_str();
    if LOADER_NAMES.contains(&name) || name.starts_with("GIT_") {
        return false;
    }
    let value = &assignment.value;
    value.expansions.is_empty()
        && (value.literal || (assignment.array && !value.raw.contains(['$', '`'])))
}

fn configures_hooks(word: &FactsWord) -> bool {
    let lower = word.value.to_ascii_lowercase();
    HOOK_CONFIG.iter().any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::proved;

    /// A stand-in protected text, so these rows pin the proof itself for every
    /// rule that calls it (c11c: through a rule, an ordinary row's Block or the
    /// caller's complete-facts check can answer first).
    fn count(text: &str) -> usize {
        text.to_ascii_lowercase().matches("--needle-text").count()
    }

    /// The consumers, and both live commit shapes (review #24280, #24313),
    /// masked.
    const PROVED: &[&str] = &[
        "echo 'x --needle-text'",
        "printf '%s\\n' 'x --needle-text'",
        "grep -n -- --needle-text a.md && rg -- --needle-text docs/",
        "git grep -n -e --needle-text",
        "cd /var/tmp/w && git add -- a b && git commit -q -m 'x --needle-text' -F m.txt -- a",
        "cd /var/tmp/w && git add -- crates docs && git commit -q -m \"pin: --needle-text (blocked)\"",
        "cd /var/tmp/w && P=(crates/a.rs crates/b.rs) && git add -- \"${P[@]}\" && git commit -q -m \"x --needle-text (\\\"y\\\")\n\nz\" -- \"${P[@]}\" && git log --oneline -1 && git status --short | wc -l",
        "X=abc; echo 'x --needle-text'",
        "git commit -m 'x --needle-text: not core.hooksPath'",
        // The one shell layer (review #24192 Q3): each form, and Codex's argv
        // as `extract_wrapped_command` joins it.
        "bash -lc \"echo 'x --needle-text'\"",
        "sh -c 'git commit -q -m \"x --needle-text\"'",
        "cd /var/tmp/w && bash -l -c \"grep -n -- --needle-text a.md\"",
        "bash -lc 'git commit -m '\\''x --needle-text'\\'''",
        // Text filters after a consumer, and a quoted heredoc read by one
        // (review #24354).
        "echo 'x --needle-text' | cat",
        "grep -rn -- --needle-text docs/ | head -5",
        "git grep -n -e --needle-text | cut -d: -f1 | sort | uniq",
        "cat <<'EOF'\nx --needle-text\nEOF",
        "cat <<'EOF' | grep -c -- --needle-text\nx --needle-text\nEOF",
    ];

    /// One row or more per clause. Every row that a weakened proof accepts is
    /// listed when this fails.
    const NOT_PROVED: &[&str] = &[
        // The whole call.
        "echo 'x --needle-text' &",
        "( echo 'x --needle-text' )",
        "echo 'x --needle-text' > out.txt",
        "echo 'x --needle-text' <<< y",
        "echo hi # --needle-text",
        "echo 'x --needle-text' && bash -c true",
        "echo 'x --needle-text' && timeout 5 sh -c true",
        "echo 'x --needle-text' && bash -c \"$(git log -1 --format=%B)\"",
        "echo 'x --needle-text' && python3 -c 'import os'",
        "echo 'x --needle-text' && perl -e 1",
        "echo 'x --needle-text' && node --eval 1",
        // A part that carries the text.
        "A=1 echo 'x --needle-text'",
        "P=(--needle-text) && git commit -m x -- \"${P[@]}\"",
        "./echo 'x --needle-text'",
        "$E 'x --needle-text'",
        "--needle-text x",
        "cat a.md --needle-text",
        "mw --needle-\"text\"",
        "printf -v X 'x --needle-text'",
        "git commit --template=t -m 'x --needle-text'",
        "git -c a.b=c commit -m 'x --needle-text'",
        "rg --pre cat -- --needle-text",
        "git commit -m 'x --needle-text' $OPT",
        "git commit -m -- 'x --needle-text' $OPT",
        "echo 'x --needle-text' \"$X\"",
        "echo \"$(printf x) --needle-text\"",
        "git commit -m 'x --needle-text' -- \"$()\"",
        "git commit -m x -- \"${U:---needle-text}\"",
        // A part that doesn't.
        "echo 'x --needle-text' && $NEXT",
        "./run && echo 'x --needle-text'",
        "echo 'x --needle-text' && eval true",
        "export A=1; echo 'x --needle-text'",
        "git config core.hooksPath /h && git commit -m 'x --needle-text'",
        "A=1 git status && echo 'x --needle-text'",
        "X=$Y; echo 'x --needle-text'",
        "P=(\"$X\") && echo 'x --needle-text'",
        "PATH=/var/tmp/b; echo 'x --needle-text'",
        "HOME=/var/tmp/h; echo 'x --needle-text'",
        "XDG_CONFIG_HOME=/var/tmp/x; echo 'x --needle-text'",
        "ENV=/var/tmp/e; echo 'x --needle-text'",
        "BASH_ENV=/var/tmp/e; echo 'x --needle-text'",
        "GIT_DIR=/var/tmp/g; echo 'x --needle-text'",
        "git log \"$()\" && echo 'x --needle-text'",
        "git log -1 | tr a b && echo 'x --needle-text'",
        "git log -1 | sort --compress-program=gzip && echo 'x --needle-text'",
        "git log -1 --format=%B | sh && echo 'x --needle-text'",
        "git log -1 --format=%B | xargs sh && echo 'x --needle-text'",
        "git log -1 --format=%B | python3 && echo 'x --needle-text'",
        // The shell layer: its shell, options, script word and position, and
        // the script's own proof.
        "zsh -c 'echo x --needle-text'",
        "./bash -c 'echo x --needle-text'",
        "bash -x -c 'echo x --needle-text'",
        "bash -c 'echo x --needle-text' y",
        "A=1 bash -c 'echo x --needle-text'",
        "bash -c \"echo x --needle-text $X\"",
        "bash -c \"bash -c 'echo x --needle-text'\"",
        // Two layers through the option cluster (review #24904): an outer
        // `-lc` around `sh -c`, and a split outer `-l -c` around `-lc`. The
        // recursion's layer flag and the whole-call inline-code check each
        // refuse a second layer alone; only both mutated together turn these
        // (and the row above) red (review #24903).
        "bash -lc \"sh -c 'echo x --needle-text'\"",
        "bash -l -c \"bash -lc 'echo x --needle-text'\"",
        "bash -lc \"echo 'x --needle-text' | sh\"",
        "bash -c 'python3 -c 1; echo x --needle-text'",
        "bash -c 'echo x --needle-text' && bash -c true",
        // The filter pipe and the heredoc: a writer or a shell after the
        // consumer, a write, an unquoted heredoc, a heredoc into a non-filter,
        // a word that expands in a later stage, and `rg`'s config file.
        "grep -n -- --needle-text a | sh",
        "grep -n -- --needle-text a | tee f",
        "grep -n -- --needle-text a | head > out",
        "grep -n -- --needle-text a | head -n \"$N\"",
        "cat <<EOF\nx --needle-text $(id)\nEOF",
        "cat <<EOF\nx --needle-text\nEOF",
        "sh <<'EOF'\nx --needle-text\nEOF",
        "RIPGREP_CONFIG_PATH=/var/tmp/r; rg -- --needle-text",
        // Inside the layer: a comment, a second shell, an interpreter (Reviewer
        // #24353).
        "bash -c \"echo x # --needle-text\"",
        "bash -c \"echo 'x --needle-text' && bash -c true\"",
        "bash -c \"echo 'x --needle-text' && python3 -c 1\"",
        // Inside the layer: a write, a substitution, `eval` (review #24722).
        "bash -c \"echo x --needle-text > run.sh\"",
        "bash -c \"echo x --needle-text >> run.sh\"",
        "bash -c \"echo x --needle-text | tee run.sh\"",
        "bash -c 'echo $(echo x --needle-text)'",
        "bash -c 'echo `echo x --needle-text`'",
        "bash -c \"eval 'echo x --needle-text'\"",
        // Shell state handed to the layer, which runs before its script
        // (review #24725, review #24729).
        "BASH_ENV=./x.sh bash -c \"echo 'x --needle-text'\"",
        "BASH_ENV=./x.sh bash -lc \"echo 'x --needle-text'\"",
        "env BASH_ENV=./x.sh bash -c \"echo 'x --needle-text'\"",
        "export BASH_ENV=./x.sh; bash -c \"echo 'x --needle-text'\"",
        "BASH_ENV=./x.sh; export BASH_ENV; bash -c \"echo 'x --needle-text'\"",
        "declare -x BASH_ENV=./x.sh; bash -c \"echo 'x --needle-text'\"",
        "ENV=./x.sh sh -c \"echo 'x --needle-text'\"",
        "bash -i -c \"echo 'x --needle-text'\"",
        "bash --rcfile ./x -i -c \"echo 'x --needle-text'\"",
        "bash --init-file ./x -i -c \"echo 'x --needle-text'\"",
        "f() { :; }; export -f f; bash -c \"echo 'x --needle-text'\"",
        // A filter's own words never carry the text: only a consumer's, and
        // a filter starts a part only to read a quoted heredoc.
        "cat a.md | cat -- --needle-text",
        "cat a.md | grep -- --needle-text",
        "echo 'x --needle-text' <<'EOF'\ny\nEOF",
        "echo x | cat -- --needle-text",
        "cat --needle-text <<'EOF'\ny\nEOF",
    ];

    #[test]
    fn each_clause_fails_the_proof_on_its_own() {
        let missed: Vec<&str> = PROVED
            .iter()
            .copied()
            .filter(|text| !proved(text, count))
            .collect();
        assert!(missed.is_empty(), "proved:\n{}", missed.join("\n"));
        let wrong: Vec<&str> = NOT_PROVED
            .iter()
            .copied()
            .filter(|text| proved(text, count))
            .collect();
        assert!(wrong.is_empty(), "not proved:\n{}", wrong.join("\n"));
    }
}
