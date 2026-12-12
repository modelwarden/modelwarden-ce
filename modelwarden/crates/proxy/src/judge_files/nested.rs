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
//!
//! Round 3 (review #20188, case 2; dry case `C3-wrapper-runs-child-script`):
//! the caller may also give the folder the script starts in, when that is
//! proved (the call's own folder or a proved `cd` folder, the same for every
//! start; never assumed). A relative word then joins it, under the same
//! complete-facts conditions, wherever no `cd` has run before it (the
//! script's own facts say `CdBase::Start`), behind no wrapper that may start
//! it elsewhere, with no `..` in the word: that join is lexical and the
//! kernel's is not through a linked folder. Only the program word and a
//! shell's or interpreter's script operand join it; a word handed to a
//! program joins only a `cd` target, since the program may pick its own
//! folder. Without a start folder a relative word still resolves nothing.

use mw_core::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsListOp, FactsWord, TolerantParse, parse_tolerant,
};
use mw_core::command_facts::{
    CdBase, CommandFacts, Completeness, CompoundKind, Dialect, ExecContext, FactsCache, ScriptRun,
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
    /// The snippet's label. Round 3, A (review #15361, review #15363 (5)): a
    /// file found in a parent that was itself only passed on says so; "run
    /// by x.sh" alone would claim more than is known.
    pub(super) fn label(self, parent: &str, parent_passed: bool) -> String {
        let name = parent.rsplit('/').next().unwrap_or(parent);
        let label = match self {
            Relation::RunBy => format!("run by {name}"),
            Relation::PassedTo => format!("passed to a program by {name}"),
        };
        if parent_passed {
            format!("{label}{PASSED_PARENT_SUFFIX}")
        } else {
            label
        }
    }
}

/// Appended to a nested file's label when its parent was only passed on.
const PASSED_PARENT_SUFFIX: &str = ", itself only passed on, not shown to run";

/// review #20895 item 1: whether a nested file's label ([`Relation::label`])
/// says the call runs it: run by a script that itself runs, never a file only
/// passed to a program, nor one found in a parent that was only passed on.

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NestedCandidate {
    pub(super) path: String,
    pub(super) relation: Relation,
    /// How the parent runs it (review #15361 note 1): a shell or another
    /// interpreter given it as its script, or it is the program word. Empty
    /// for a file only passed on. Decides whether it is searched in turn.
    pub(super) runs: Vec<ScriptRun>,
    /// review #21158: the ways of `runs` the parent surely runs it, never a
    /// parse-only use (`bash -n F`) or a guess after `--`. Only these decide
    /// whether a run of it runs what its text runs.
    pub(super) sure: Vec<ScriptRun>,
}

impl NestedCandidate {
    /// review #21158: whether a run of this file runs what its text runs:
    /// its parent surely runs it as shell source.
    pub(super) fn surely_runs_as_shell(&self, content: &str) -> bool {
        !self.sure.is_empty() && runs_as_shell(&self.sure, &self.path, content)
    }
}

/// At most this many nested candidates per parent script.
pub(super) const MAX_PER_PARENT: usize = 8;

/// Round 3 (case 2): the wrappers whose command runs in the folder the
/// wrapper itself runs in, as far as the facts do not already say otherwise
/// (`env -C`, `sudo -i`/`-D`, which `sets_child_folder` marks, give no
/// `CdBase::Start`). Only behind these, or no wrapper, does a word join the
/// start folder. Others are left out on purpose: `find -execdir` runs in
/// each found file's folder, a `tmux` window in its session's or `-c`
/// folder, `gdb --cd` elsewhere, and the facts mark none of them.
const FOLDER_KEEPING_HOPS: &[&str] = &[
    "exec",
    "command",
    "builtin",
    "noglob",
    "nocorrect",
    "env",
    "sudo",
    "doas",
    "nice",
    "nohup",
    "setsid",
    "ionice",
    "timeout",
    "stdbuf",
    "taskset",
    "chrt",
    "prlimit",
    "time",
    "unbuffer",
    "chronic",
    "flock",
    "xargs",
];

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

/// Round 3, A (review #15333 row 12, measured): whether a file the command
/// runs as `runs` is shell source. The interpreter word decides (`python3
/// x.sh` runs Python, `bash y.py` runs shell); run as the program, its `#!`
/// line decides, and only without one does its name (as before). A file run
/// several ways is shell source when any of them runs it as shell. With no
/// recorded way, [`is_shell_script`] decides, as before.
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
    nested_candidates_with_overflow(parent, parent_canonical, content, None).found
}

/// What one search of a shell script found.
pub(super) struct NestedSearch {
    /// The files it runs or passes on, at most [`MAX_PER_PARENT`].
    pub(super) found: Vec<NestedCandidate>,
    /// The resolved paths past [`MAX_PER_PARENT`], in order, so the prompt
    /// can name them (round 3, A, review #15378).
    pub(super) overflow: Vec<String>,
    /// The script holds `eval`, `source`/`.` or a nameref, so nothing in it
    /// is followed (counted `executed/not_searched/dynamic`, review #15398).
    pub(super) dynamic: bool,
    /// review #20895 item 1 (review #20963): found paths no execution is
    /// shown to run: only parsed (`bash -n F`, the walker's exact shape) or
    /// the command after `--` of a program not known to run one (`tool --
    /// bash F`). Searched and labelled as before; never recorded as run for
    /// the Ask cap.
    pub(super) not_run: Vec<String>,
}

/// [`nested_candidates`], with what it leaves out and why it gave up.
/// `start` is the proved folder the script starts in, in shell spelling, or
/// None (then relative words resolve only after a literal `cd`).
pub(super) fn nested_candidates_with_overflow(
    parent: &str,
    parent_canonical: &str,
    content: &str,
    start: Option<&str>,
) -> NestedSearch {
    let facts = FactsCache::new().get(Dialect::PosixShell, content);
    if facts.executions.iter().any(|execution| {
        matches!(
            execution.program.normalized.as_str(),
            "eval" | "source" | "."
        )
    }) || has_nameref(&facts)
    {
        return NestedSearch {
            found: Vec::new(),
            overflow: Vec::new(),
            dynamic: true,
            not_run: Vec::new(),
        };
    }
    let parsed = parse_tolerant(content, &mut Budget::for_input(content.len()));
    // Round 3, A (review #15362, F4): no name resolves in a script that runs a
    // setter given a name built at run time.
    let bindings = if runs_a_run_time_setter(&facts, content) {
        HashMap::new()
    } else {
        bindings(parent, parent_canonical, content, &parsed, &facts)
    };
    let folders = script_folders(&parsed, &facts);
    let mut found: Vec<NestedCandidate> = Vec::new();
    let mut overflow: Vec<String> = Vec::new();
    // `sure`: the parent surely runs it so (review #21158).
    let mut add = |path: String, relation: Relation, run: Option<ScriptRun>, sure: bool| {
        if let Some(existing) = found.iter_mut().find(|candidate| candidate.path == path) {
            if relation == Relation::RunBy {
                existing.relation = Relation::RunBy;
            }
            if let Some(run) = run {
                if !existing.runs.contains(&run) {
                    existing.runs.push(run);
                }
                if sure && !existing.sure.contains(&run) {
                    existing.sure.push(run);
                }
            }
        } else if found.len() < MAX_PER_PARENT {
            found.push(NestedCandidate {
                path,
                relation,
                runs: run.into_iter().collect(),
                sure: run.filter(|_| sure).into_iter().collect(),
            });
        } else if !overflow.contains(&path) {
            overflow.push(path);
        }
    };
    // A shell given the file as its script runs shell source; any other
    // interpreter never does (review #15333 row 12).
    let run_kind = |program: &str| {
        if SHELLS.contains(&program) {
            ScriptRun::Shell
        } else {
            ScriptRun::Interpreter
        }
    };
    let unbound = HashMap::new();
    // What an execution is shown to run, and what is found as run but not
    // shown to run (only parsed, or a guess after `--`).
    let (mut sure_runs, mut not_run) = (Vec::<String>::new(), Vec::<String>::new());
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = execution.program.normalized.as_str();
        let argv = &execution.argv;
        // Round 3, A (review #15522 parts 1 and 3, review #15523; measured in
        // bash, `bash --posix`, zsh and dash). The facts give each word's
        // value after quote removal, where `'$DD/x.sh'`, `\$DD/x.sh` and
        // `$D""D/x.sh` all read `$DD/x.sh`; the shell runs none of them as
        // DD's path. So a word resolves through a binding only when the
        // execution maps back to its parsed words and the word's raw text,
        // less one pair of outer double quotes, is its value. A child shell's
        // code (`sh -c '…'`, a here-document or stdin script) never sees
        // this script's variables. Literal paths still resolve.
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
        let base = execution.root_span.and_then(|span| match &folders {
            ScriptFolders::Unknown => None,
            ScriptFolders::ChangedAt(path, after) if span.start >= *after => Some(Base {
                folder: path.as_str(),
                start: false,
            }),
            // Round 3 (review #20188, case 2): before any `cd`, where the
            // script starts, as its own facts also say, and behind no
            // wrapper that may start it elsewhere (FOLDER_KEEPING_HOPS).
            ScriptFolders::ChangedAt(..) | ScriptFolders::Unchanged => start
                .filter(|_| {
                    matches!(execution.cd_base, CdBase::Start)
                        && execution
                            .via
                            .iter()
                            .all(|via| FOLDER_KEEPING_HOPS.contains(&via.wrapper.as_str()))
                })
                .map(|folder| Base {
                    folder,
                    start: true,
                }),
        });
        // A word this execution hands to its program is read in the folder
        // that program picks (`env -C`, `git -C`, a runner's own option), so
        // only a `cd` target, never the start folder, joins it.
        let word_base = base.filter(|base| !base.start);
        let run = script_operand(program, argv);
        if !SHELLS.contains(&program)
            && !INTERPRETERS.contains(&program)
            && execution.program.raw.contains('/')
            && let Some(path) = resolve(&execution.program.raw, program_bindings, base)
        {
            sure_runs.push(path.clone());
            add(path, Relation::RunBy, Some(ScriptRun::Direct), true);
        }
        if let Some(index) = run
            && let Some(path) = resolve(&argv[index], bindings_at(index), base)
        {
            // review #20895 item 1 (review #20963): a shell given exactly
            // `-n F` only parses F, as the walker's parse-only start says.
            // review #21158: it still marks F as shell text to search, but
            // never as a way F surely runs, so a file also run through
            // Python (`bash -n w.sh; python3 w.sh`) runs none of its shell
            // children.
            if SHELLS.contains(&program) && parses_only(argv, index) {
                not_run.push(path.clone());
                add(path, Relation::RunBy, Some(run_kind(program)), false);
            } else {
                sure_runs.push(path.clone());
                add(path, Relation::RunBy, Some(run_kind(program)), true);
            }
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
                // review #21158: a guess, never a way it surely runs.
                if let Some(path) = resolve(word, bindings_at(index), word_base) {
                    not_run.push(path.clone());
                    add(path, Relation::RunBy, Some(kind), false);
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
                    && let Some(path) = resolve(word, bindings_at(index), word_base)
                {
                    add(path, Relation::PassedTo, None, false);
                }
            }
        }
    }
    not_run.retain(|path| !sure_runs.contains(path));
    not_run.dedup();
    NestedSearch {
        found,
        overflow,
        dynamic: false,
        not_run,
    }
}

/// A shell given a literal `-n` (alone, or with `-x` or `-v`, review #21032)
/// and its script, the last word: it only parses the script. The walker's
/// parse-only shape (`walk.rs`, the `ScriptFile` arm) and
/// `shell_parse_only`; any other spelling counts as a run.
fn parses_only(argv: &[String], index: usize) -> bool {
    index + 1 == argv.len()
        && mw_core::command_facts::shell_options_only_parse(
            argv[..index].iter().map(String::as_str),
        )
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
    let python = mw_core::command_facts::is_python_interpreter(program);
    if !shell && !python && !INTERPRETERS.contains(&program) {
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
            _ if python => "bBdEhiIOPqRsSuvVx",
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

/// The folder a relative word joins.
#[derive(Clone, Copy)]
struct Base<'a> {
    folder: &'a str,
    /// The folder the script starts in (round 3, case 2), not a `cd` target:
    /// a `..` in the word is then refused, never joined lexically.
    start: bool,
}

/// A word's exact absolute path, or None.
fn resolve(
    word: &str,
    bindings: &HashMap<String, String>,
    directory: Option<Base<'_>>,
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
    // bash "$S"`; round 3, A: variable literals, review #15353), never a
    // prefix of a longer word (`$S.bak`).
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
            ".." if directory.start => return None,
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
        directory.folder.trim_end_matches('/'),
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

/// Where a script's own executions run, as far as it is understood here.
enum ScriptFolders {
    /// Not completely understood, or its folder changes in a way not read
    /// here: no execution has a known folder.
    Unknown,
    /// Completely understood, and no `cd` anywhere in it (round 3, case 2):
    /// every execution of its own runs where the script starts.
    Unchanged,
    /// [`literal_directory`]: from this offset on, its executions run in this
    /// absolute folder; earlier ones where the script starts.
    ChangedAt(String, usize),
}

fn script_folders(parsed: &TolerantParse, facts: &CommandFacts) -> ScriptFolders {
    if let Some((path, after)) = literal_directory(parsed, facts) {
        return ScriptFolders::ChangedAt(path, after);
    }
    if folders_understood(parsed, facts)
        && !facts
            .executions
            .iter()
            .any(|execution| matches!(execution.program.normalized.as_str(), "cd" | "chdir"))
    {
        ScriptFolders::Unchanged
    } else {
        ScriptFolders::Unknown
    }
}

/// The script is completely understood, and nothing in it but a plain `cd`
/// could change its folder (no pushd/popd, zsh's `chdir`, dynamic code,
/// traps, functions or CDPATH).
fn folders_understood(parsed: &TolerantParse, facts: &CommandFacts) -> bool {
    !(parsed.budget_exhausted
        || !parsed.gaps.is_empty()
        // INCOMPLETE_FLAG_KINDS excludes DynamicProgram; this check must not.
        || !matches!(&facts.completeness, Completeness::Complete)
        || syntax_has_directory_mutation(&parsed.list)
        || facts.executions.iter().any(|execution| {
            matches!(
                execution.program.normalized.as_str(),
                "pushd" | "popd" | "chdir" | "trap" | "eval" | "source" | "."
            ) || execution.context.contains(&ExecContext::FunctionBody)
                || matches!(
                    execution.program.normalized.as_str(),
                    "export" | "declare" | "typeset" | "local" | "readonly"
                ) && execution.argv.iter().any(|word| may_assign_cdpath(word))
        }))
}

fn literal_directory(parsed: &TolerantParse, facts: &CommandFacts) -> Option<(String, usize)> {
    if !folders_understood(parsed, facts) {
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

/// `declare -n`, `typeset -n` or `local -n` anywhere in real executions,
/// ignoring `#` comments and single-quoted string arguments (Bug 14).
fn has_nameref(facts: &CommandFacts) -> bool {
    facts.executions.iter().any(|execution| {
        matches!(
            execution.program.normalized.as_str(),
            "declare" | "typeset" | "local"
        ) && execution
            .argv
            .iter()
            .any(|arg| arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('n'))
    })
}

/// Blank out shell `#` comments (keeping byte offsets identical with spaces)
/// so comment text never produces false positives in text-level checks
/// (Bug 14). Single-quoted strings are optionally blanked only where `trap`
/// / word-splitting cannot evaluate them.
fn blank_shell_comments(text: &str, blank_single_quotes: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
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
            } else if blank_single_quotes && b != b'\n' {
                out[i] = b' ';
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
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
                    out[i] = b' ';
                    i += 1;
                }
                at_word_start = true;
            }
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
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// Round 3, A (review #15362, F4; review #15363 (2)): whether `content` runs a
/// setter given a name built at run time, which may rebind a bound name
/// without mentioning it (`V=$(printf '\104'); unset "$V"` rebinds `D`).
/// Measured in bash 5.3.9, `bash --posix`, zsh 5.9 and dash. `command` and
/// `builtin` are transparent wrappers in the facts (`command_facts`
/// wrapper table), so `command read "$V"` arrives here as `read`, and
/// `command -v read`, which runs nothing, stays `command`; the test pins
/// both. reviewer's controls keep resolving: `export OUT="$D/o"`, `local
/// a="$1"`, `read -r line`, `printf -v OUT '%s' x`, `"$PYTHON" x.py`.
/// Stated limits (review #15362, #15383 finding 3; review #15398: not closed,
/// since a bare-variable program word leaves the class open anyway, and the
/// parent script is shown whole, so the judge reads the trick itself):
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
/// Measured cost of closing each (reviewer's closure count, of 337 scripts that
/// hold one and name a file through a binding): `trap` other than EXIT 21,
/// an array subscript with `$` 2, `[[ ]]` with `-eq`… 1, the rest 0. The
/// call-level literal scope closes `$[` and a subscripted assignment
/// (round 3, A); this script-level list does not.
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
        // Round 3, A (review #15495 finding 4): the shell removes each
        // backslash-newline before it reads a word, so a `$`, a
        // backslash-newline, then `((…))` or `{(P)V::=…}` is the expansion
        // these text tests look for. Ignore `#` comments and single-quoted
        // strings so benign comments/messages don't suppress binding (Bug 14).
        let joined = blank_shell_comments(&content.replace("\\\n", ""), true);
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
            // Round 3, A (review #15340): a name the shell sets itself (`PWD`
            // after a cd, `REPLY` after a read, `_`, …) may hold something
            // else when it is read, with no mention in the text to show it.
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
    // Round 3, A (review #15495 finding 1, #15516 finding 1): a name spelled
    // across a backslash-newline (`D\<newline>D=/b`, `unset D\<newline>D`) is
    // that name to the shell, and `$DD\<newline>x` is `$DDx`, another name.
    // So every mention is checked twice: in the text as written and in the
    // text the shell reads (the pairs removed, the assignment's offset mapped
    // into it). Counting mentions instead could be cancelled out.
    // Part 2 (review #15522, review #15523): quote removal makes `D""D`,
    // `D\D` and `D''D` the name DD (`unset D""D` unsets DD in all four
    // shells), so mentions are also checked in the text with every quote
    // character and backslash removed. It can only find more mentions.
    let uncommented = blank_shell_comments(content, false);
    let joined = uncommented.replace("\\\n", "");
    let unquote = |text: &str| text.replace("\\\n", "").replace(['"', '\'', '\\'], "");
    let unquoted = unquote(&uncommented);
    let mut kept: HashMap<String, (String, usize)> = bound
        .into_iter()
        .filter(|(name, (_, at))| {
            let joined_at = uncommented[..*at].replace("\\\n", "").len();
            !repeated.contains(name)
                && only_read_after(&uncommented, name, *at)
                && only_read_after(&joined, name, joined_at)
                && only_read_after(&unquoted, name, unquote(&uncommented[..*at]).len())
                && !facts
                    .executions
                    .iter()
                    .flat_map(|execution| &execution.argv)
                    .any(|value| names_bare(value, name))
        })
        .collect();
    // A chained name stands only while the name it was built from does, so
    // the exactly-once proof covers every link (review #15339). Over-strict
    // for a rebind after the chained assignment, which cannot change it.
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

/// Round 3, A (review #15339, review #15353): a value built from one earlier
/// binding and plain text (`BS=$WS/binary.sh`, `"${WS}/x.sh"`, `E=$S`), as
/// the landing scripts bind their tools. An assignment's value is neither
/// split nor globbed, so only the outer quotes are dropped. Anything else in
/// the value (a second name, a substitution, a glob character) leaves the
/// name unbound. review #15495 finding 2 (measured in zsh 5.9): zsh reads
/// `$D:h`, `$D:r`, `$D:t` as modifiers, so the suffix is empty or starts with
/// `/`, as the call-level scope's `chained_literal` requires.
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

/// Round 3, A (review #15531, review #15533): an argument's value, as the
/// parser decoded it, names `name` as a whole identifier with no `$`/`${` in
/// front. `unset D$'D'` and `unset $'\x44'D` have the value `DD`, which no
/// removal of quote characters from the text gives; `rm -f "$T"` names T
/// only as a read. (A program value is a lower-cased basename, and a command
/// named like the variable sets nothing, so argv is enough.)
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

    /// Round 3, A (review #15495 finding 1, measured in bash, `bash --posix`,
    /// zsh and dash): the shell removes a backslash-newline before it reads a
    /// word, so a name written across one is still that name. After `DD=/a`,
    /// `D\<newline>D=/b` makes `"$DD/x.sh"` run `/b/x.sh`.
    #[test]
    fn a_name_split_by_a_backslash_newline_binds_nothing() {
        for script in [
            "DD=/a\nD\\\nD=/b\nbash \"$DD/x.sh\"\n",
            "DD=/a\nun\\\nset D\\\nD\nbash \"$DD/x.sh\"\n",
            // review #15495 finding 4, #15502 (zsh 5.9): the break between `$`
            // and the expansion; and F4's text tests read the joined text.
            "D=/a\n: $\\\n{D::=/b}\nbash \"$D/x.sh\"\n",
            "D=/a\nV=$(printf '\\104')\n: $\\\n(( $V = 7 ))\nbash \"$D/x.sh\"\n",
            "D=/a\nV=D\n: $\\\n{(P)V::=/b}\nbash \"$D/x.sh\"\n",
            // review #15516 finding 1 (measured in four shells): `$DD\` then
            // `x` reads `$DDx`, which must not cancel the split name.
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

    /// Round 3, A (review #15522 parts 1 and 3, review #15523; measured in
    /// bash, `bash --posix`, zsh and dash): the shell reads the quoting.
    /// `'$DD/x.sh'`, `"\$DD/x.sh"` and `\$DD/x.sh` name a file literally
    /// called `$DD/x.sh`; `$D""D`, `$D'D'` and `$D\D` expand `D`; a child
    /// shell's code never sees DD. None of these runs `/a/x.sh`.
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
            // review #15531 (bash, `bash --posix`, zsh): ANSI-C quoting, which
            // only the parser's decoded value shows.
            "DD=/a\nunset D$'D'\nbash \"$DD/x.sh\"\n",
            "DD=/a\nunset $'\\x44'D\nbash \"$DD/x.sh\"\n",
            "DD=/a\nread D$'D' <<EOF\n/b\nEOF\nbash \"$DD/x.sh\"\n",
            // bash and `bash --posix` remove double quotes in arithmetic, so
            // these set DD (measured, `r3_arith_quote_probe.sh`) with no
            // argument value for `names_bare`: only the quote-removed text
            // pass sees them (review #15538, mutant a2).
            "DD=/a\n(( D\"\"D = 5 ))\nbash \"$DD/x.sh\"\n",
            "DD=/a\n: $(( D\"\"D = 5 ))\nbash \"$DD/x.sh\"\n",
            // review #15543 (measured, bash and `bash --posix`): `$[ ]` too.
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
            // review #15531: a value that names the variable only as a read.
            "DD=/a\ntrap 'rm -f \"$DD\"' EXIT\nbash \"$DD/x.sh\"\n",
        ] {
            assert!(
                paths(script).iter().any(|(path, _)| path == "/a/x.sh"),
                "{script}: {:?}",
                paths(script)
            );
        }
    }

    /// Round 3, A (review #15339, review #15353): a binding built from an
    /// earlier one resolves through it under the same exactly-once proof; a
    /// conditional or repeated link anywhere in the chain leaves it unbound.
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
            // The landing scripts' shape (review #15339): the base bound twice.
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
            // review #15495 finding 2 (zsh 5.9): `:h`, `:r`, `:t` are zsh
            // modifiers, so a suffix that does not start with `/` binds
            // nothing (`$D:h/h.sh` is `/a/h.sh` in zsh).
            ("D=/a/x\nE=$D:h/h.sh\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x\nE=\"$D:h/h.sh\"\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x.sh\nE=$D:r\nbash \"$E\"\n", Vec::new()),
            ("D=/a/x\nE=${D}.sh\nbash \"$E\"\n", Vec::new()),
        ] {
            assert_eq!(paths(script), expected, "{script}");
        }
    }

    /// Round 3, A (review #15340, measured in bash 5.3.9, `bash --posix`, zsh
    /// 5.9 and dash): the shell sets these names itself, so `NAME=/a` at the
    /// top does not decide what `"$NAME/x.sh"` runs. None resolves; a name
    /// the shell leaves alone still does.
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

    /// Round 3, A (review #15362, F4; review #15363 (2)): a setter given a
    /// name built at run time (here `D`, never written as a word) may rebind
    /// `D`, so nothing resolves through a name; reviewer's controls still do.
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
        // reviewer's run-live.sh (2026-10-13 07:31 ask), abridged.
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
                        sure: vec![ScriptRun::Interpreter],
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
                    sure: vec![ScriptRun::Interpreter],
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
                    sure: vec![ScriptRun::Shell],
                },
                NestedCandidate {
                    path: alias_dir.join("child.sh").to_str().unwrap().into(),
                    relation: Relation::RunBy,
                    runs: vec![ScriptRun::Shell],
                    sure: vec![ScriptRun::Shell],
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

    /// Round 3, A (review #15333 row 12): how the file runs decides, then its
    /// `#!` line, and its name only for a program without one.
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

    /// [`paths`] for a script whose start folder is proved.
    fn paths_from(content: &str, start: &str) -> Vec<(String, Relation)> {
        let parent = format!("{HERE}/run-live.sh");
        nested_candidates_with_overflow(&parent, &parent, content, Some(start))
            .found
            .into_iter()
            .map(|candidate| (candidate.path, candidate.relation))
            .collect()
    }

    /// Round 3 (review #20188, case 2; dry case
    /// `C3-wrapper-runs-child-script`): with its start folder proved, a
    /// script's relative words join it where no `cd` ran before them.
    #[test]
    fn relative_words_join_a_proved_start_folder() {
        let start = "/srv/proj";
        let cases: [(&str, &[&str]); 6] = [
            // The dry case's wrapper.
            (
                "#!/bin/sh\nexec ./steps/format.sh \"$@\"\n",
                &["/srv/proj/steps/format.sh"],
            ),
            ("bash ./x.sh\n", &["/srv/proj/x.sh"]),
            ("sh steps/x.sh\n", &["/srv/proj/steps/x.sh"]),
            ("./tools/run.sh --fast\n", &["/srv/proj/tools/run.sh"]),
            ("python3 tools/gen.py\n", &["/srv/proj/tools/gen.py"]),
            // Before a literal `cd` the start folder, after it the target.
            (
                "bash ./before.sh\ncd /abs\nbash ./after.sh\n",
                &["/srv/proj/before.sh", "/abs/after.sh"],
            ),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .map(|(script, want)| (script, want, paths_from(script, start)))
            .filter(|(_, want, got)| {
                got.iter()
                    .map(|(path, _)| path.as_str())
                    .ne(want.iter().copied())
            })
            .map(|(script, want, got)| format!("{script:?}: {got:?}, wanted {want:?}"))
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // Behind wrappers that keep the folder.
        for script in [
            "timeout 5 ./x.sh\n",
            "nice -n 5 bash ./x.sh\n",
            "exec ./x.sh\n",
        ] {
            assert_eq!(
                paths_from(script, start),
                vec![("/srv/proj/x.sh".into(), Relation::RunBy)],
                "{script}"
            );
        }
        // A trailing slash on the folder is not doubled.
        assert_eq!(
            paths_from("bash ./x.sh\n", "/srv/proj/"),
            vec![("/srv/proj/x.sh".into(), Relation::RunBy)]
        );
    }

    /// The start folder is never joined where the script's folder is not
    /// known, nor through `..`, nor without the start folder (row
    /// `bash ./x.sh` of [`anything_not_exact_resolves_nothing`]).
    #[test]
    fn a_start_folder_never_joins_where_the_folder_is_not_known() {
        for script in [
            // `..` is refused, not joined lexically.
            "bash ../x.sh\n",
            "bash steps/../x.sh\n",
            "bash ./a/../../x.sh\n",
            // A `cd` that is not one plain top-level literal one.
            "cd steps\nbash ./x.sh\n",
            "cd \"$X\"\nbash ./x.sh\n",
            "( cd /abs )\nbash ./x.sh\n",
            "true && cd /abs\nbash ./x.sh\n",
            "cd /abs\ncd /other\nbash ./x.sh\n",
            // zsh's other `cd`, pushd/popd, functions, traps, CDPATH.
            "chdir /abs\nbash ./x.sh\n",
            "pushd /abs\nbash ./x.sh\n",
            "popd\nbash ./x.sh\n",
            "f() { :; }\nbash ./x.sh\n",
            "trap 'cd /abs' USR1\nbash ./x.sh\n",
            "CDPATH=/abs\nbash ./x.sh\n",
            // Dynamic code anywhere.
            "eval \"$CMD\"\nbash ./x.sh\n",
            "source ./env.sh\nbash ./x.sh\n",
            ". ./env.sh\nbash ./x.sh\n",
            // A program word that is not literal.
            "$RUN\nbash ./x.sh\n",
            // A wrapper that starts the child elsewhere.
            "env -C /abs ./x.sh\n",
            "env --chdir=/abs bash ./x.sh\n",
            "sudo -i ./x.sh\n",
            "find . -name '*.txt' -execdir ./x.sh {} \\;\n",
            "tmux new-window ./x.sh\n",
            "gdb --cd=/abs --args ./x.sh\n",
            // A word handed to a program, which picks its own folder.
            "make -C sub ./x.sh\n",
            "runner --workdir sub -- bash ./x.sh\n",
            // A loop that changes folder between rounds.
            "for d in a b; do cd \"$d\"; bash ./x.sh; done\n",
            // A shell string's words are never joined.
            "sh -c './x.sh'\n",
            // Not path words.
            "bash ~/x.sh\n",
            "bash ./*.sh\n",
        ] {
            assert_eq!(paths_from(script, "/srv/proj"), Vec::new(), "{script}");
        }
        // The interpreter's own script joins; the word it is handed does not.
        assert_eq!(
            paths_from("node ./tools/build.mjs ./x.sh\n", "/srv/proj"),
            vec![("/srv/proj/tools/build.mjs".into(), Relation::RunBy)]
        );
        // Without a start folder, nothing relative before a `cd` resolves.
        assert_eq!(paths("bash ./x.sh\n"), Vec::new());
        assert_eq!(
            paths("bash ./before.sh\ncd /abs\nbash ./after.sh\n"),
            vec![("/abs/after.sh".into(), Relation::RunBy)]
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
