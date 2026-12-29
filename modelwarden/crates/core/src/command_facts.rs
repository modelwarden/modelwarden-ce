//! Shared command facts: one bounded, non-executing answer to "which programs
//! does this shell command run, in which context, through which wrappers?".
//!
//! Facts are descriptions, never verdicts. The layer reads no files, resolves
//! no environment, executes nothing, uses no network and never panics. The
//! strict `command_ast::parse_command` stays unchanged; this layer has its
//! own tolerant parse mode (shared-command-parser plan).

pub mod cache;
mod derived;
pub mod dialect;
pub mod model;
pub mod syntax;
mod walk;
pub mod wrappers;

pub use cache::FactsCache;
/// The walker's test for a literal file word it records
/// (`derived::literal_path`), shared with the `script_file_execution` vote.
pub(crate) use derived::literal_path as literal_script_path;
pub(crate) use derived::{PythonCluster, python_option_cluster};
pub use derived::{interpreter_options_only_parse, is_python_interpreter};
pub use model::{
    CdBase, CommandFacts, Completeness, CompoundKind, DerivedFacts, Dialect, ExecContext,
    Execution, Gap, GapKind, InterpreterSourceOrigin, InterpreterSourceText, LocalStart,
    PriorWriterDetail, PriorWriterMatch, ProgramName, RawWriteRedirect, RedirectTarget, ScriptRun,
    StdinScriptText, UnlistedWriteTarget, UnplacedRun, UnplacedRunCause, UnsafePathDetail,
    UnsafePathEntry, WrapperHop,
};
pub use walk::SAFE_INTERPRETER_PATH_DIRS;
/// The walker's list of variables that move program lookup or load code,
/// for a rule that refuses a call naming one (Wren, Neon #27073 1).
pub(crate) use walk::changes_program_authority;
/// The walker's inline-code extractor (bundled short flags and attached
/// operands), shared with interpreter heuristics and protected-file checks.
pub(crate) use walk::extract_inline_sources;
pub(crate) use walk::normalize_lexical_path;
/// The walker's carriers that start their child elsewhere, for a rule that
/// reads a nested script's folder the same way (Sieve #24455).
pub(crate) use walk::sets_child_folder;
pub use walk::shell_managed_name;
/// `env -S`'s own split (D4), for a rule that reads env's options from it
/// exactly as the walker splices them (Quill #23278 item 5).
pub(crate) use walk::split_env_string;
/// Whether a command or a compound's own words may set a shell variable, for
/// the proxy's configured-run proof (Sieve #28250).
pub use walk::{
    awk_program_is_self_contained, awk_var_assignment_is_literal, compound_words_may_assign,
    head_tail_count_is_literal, may_set_variables, sed_program_is_self_contained,
};

use crate::types::ToolCall;
use crate::wrapper_tools::{extract_wrapped_command, wrapper_match_name};

/// Whether `options`, the words between a shell (`bash`, `sh`, `dash`,
/// `zsh`) and its script operand, make it only parse the script (Quill
/// #21032; measured 2026-11-25 on all four with a script that writes a
/// marker): one or more literal clusters of `n`, `x` and `v`, at least one
/// with `n` (`-n`, `-x -n`, `-xn`, `-n -v`). Any other option keeps the run,
/// a `+` one included (`-n +n` runs: the last one wins).
pub fn shell_options_only_parse<'w>(options: impl IntoIterator<Item = &'w str>) -> bool {
    let mut parses = false;
    let mut any = false;
    for option in options {
        let Some(letters) = option.strip_prefix('-') else {
            return false;
        };
        if letters.is_empty()
            || !letters
                .chars()
                .all(|letter| matches!(letter, 'n' | 'x' | 'v'))
        {
            return false;
        }
        parses |= letters.contains('n');
        any = true;
    }
    any && parses
}

/// Analyses `text` as `dialect`, with its own budget. Only `PosixShell` text
/// is analysed; every other dialect yields no executions. A shell dialect
/// that is not parsed (PowerShell, cmd, an unsupported shell) is `Partial`
/// with one [`GapKind::UnparsedDialect`] gap, never `Complete`: its text runs
/// commands nobody listed (Sieve #16294). The other dialects (interpreter
/// source, editor, prose, not wrapped) have no gap, as before.
pub fn analyze(dialect: Dialect, text: &str) -> CommandFacts {
    if dialect != Dialect::PosixShell {
        let completeness = if unparsed_shell(&dialect) {
            // The gap covers the whole text: none of it was read.
            Completeness::Partial(vec![Gap {
                span: Some(crate::command_ast::Span {
                    start: 0,
                    end: text.len(),
                }),
                at_text: std::sync::Arc::from(text),
                kind: GapKind::UnparsedDialect,
            }])
        } else {
            Completeness::Complete
        };
        let mut derived = DerivedFacts::default();
        if matches!(dialect, Dialect::PowerShell | Dialect::WindowsCmd) {
            derived.script_files_executed = extract_windows_script_args(&dialect, text);
        }
        return CommandFacts {
            dialect,
            executions: Vec::new(),
            derived,
            completeness,
            only_cd_targets: None,
            dynamic_program_bases: Vec::new(),
            stdin_scripts: Vec::new(),
            interpreter_sources: Vec::new(),
            work_units: 0,
        };
    }
    let walked = walk::walk(text);
    let completeness = if walked.gaps.is_empty() {
        Completeness::Complete
    } else {
        Completeness::Partial(walked.gaps)
    };
    CommandFacts {
        dialect,
        executions: walked.executions,
        derived: walked.derived,
        completeness,
        only_cd_targets: walked.only_cd_targets,
        dynamic_program_bases: walked.dynamic_program_bases,
        stdin_scripts: walked.stdin_scripts,
        interpreter_sources: walked.interpreter_sources,
        work_units: walked.work_units,
    }
}

/// A shell dialect whose text runs commands but is not parsed here.
fn unparsed_shell(dialect: &Dialect) -> bool {
    matches!(
        dialect,
        Dialect::PowerShell | Dialect::WindowsCmd | Dialect::UnsupportedShell(_)
    )
}

/// Bounded script-argument extraction for `PowerShell` and `WindowsCmd`
/// commands (Bug 13): keeps `Completeness::Partial([UnparsedDialect])`
/// fail-closed while surfacing literal invoked `.ps1`/`.bat`/`.cmd`/`.py`/
/// `.js`/`.ts`/`.sh`/etc. scripts so Windows sessions hydrate them for the Judge.
fn extract_windows_script_args(dialect: &Dialect, text: &str) -> Vec<String> {
    const MAX_TOKENS: usize = 1024;
    const MAX_SCRIPTS: usize = 32;
    const EXTENSIONS: &[&str] = &[
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts",
        ".cts", ".sh", ".bash", ".rb", ".pl", ".lua",
    ];
    const RUNNERS: &[&str] = &[
        "pwsh",
        "powershell",
        "cmd",
        "call",
        "python",
        "python3",
        "py",
        "node",
        "bun",
        "deno",
        "tsx",
        "ts-node",
        "ruby",
        "perl",
        "lua",
        "bash",
        "sh",
    ];

    let has_ext = |word: &str| {
        let lower = word.to_ascii_lowercase();
        EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
    };
    let is_safe_literal = |word: &str| {
        !word.is_empty()
            && !word.starts_with('-')
            && !word.contains(['$', '%', '`', '*', '?', '<', '>', '|', '\n', '\r', '\0'])
    };
    let normalize_prog = |word: &str| -> String {
        let base = word
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(word)
            .to_ascii_lowercase();
        for ext in [".exe", ".cmd", ".bat", ".com"] {
            if let Some(stem) = base.strip_suffix(ext) {
                return stem.to_string();
            }
        }
        base
    };

    // Split into command segments separated by unquoted `;`, `&`, `|`, `\n`, `\r`
    // (preserving leading `&` call operator in PowerShell).
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut tokens_scanned = 0usize;

    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if tokens_scanned >= MAX_TOKENS {
            break;
        }
        if let Some(q) = quote {
            if ch == q {
                if q == '\'' && *dialect == Dialect::PowerShell && chars.peek() == Some(&'\'') {
                    chars.next();
                    current_tok.push('\'');
                } else {
                    quote = None;
                }
            } else if ch == '`' && q == '"' && *dialect == Dialect::PowerShell {
                if let Some(next) = chars.next() {
                    current_tok.push(next);
                }
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
            }
            ';' | '|' | '\n' | '\r' => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tokens_scanned += 1;
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
            }
            '&' => {
                let is_and_and = chars.peek() == Some(&'&');
                if is_and_and {
                    chars.next();
                }
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tokens_scanned += 1;
                }
                if !current_seg.is_empty() || is_and_and {
                    if !current_seg.is_empty() {
                        segments.push(std::mem::take(&mut current_seg));
                    }
                } else if *dialect == Dialect::PowerShell {
                    // Leading `&` is PowerShell's call operator; skip it so the
                    // following token is parsed as the invoked command/script.
                }
            }
            c if c.is_whitespace() => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                    tokens_scanned += 1;
                }
            }
            _ => current_tok.push(ch),
        }
    }
    if !current_tok.is_empty() && tokens_scanned < MAX_TOKENS {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }

    let mut push_script = |word: &str| {
        if out.len() < MAX_SCRIPTS
            && is_safe_literal(word)
            && has_ext(word)
            && seen.insert(word.to_string())
        {
            out.push(word.to_string());
        }
    };

    for seg in segments {
        let mut idx = 0;
        if seg.first().map(String::as_str) == Some(".") && *dialect == Dialect::PowerShell {
            idx = 1;
        }
        let Some(head) = seg.get(idx) else {
            continue;
        };
        if has_ext(head) {
            push_script(head);
            continue;
        }
        let prog = normalize_prog(head);
        if !RUNNERS.contains(&prog.as_str()) && !derived::is_python_interpreter(&prog) {
            continue;
        }
        let rest = &seg[idx + 1..];
        match prog.as_str() {
            "pwsh" | "powershell" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = rest[i].as_str();
                    if arg.eq_ignore_ascii_case("-file")
                        || arg.eq_ignore_ascii_case("-f")
                        || arg.eq_ignore_ascii_case("--file")
                    {
                        if let Some(target) = rest.get(i + 1) {
                            push_script(target);
                        }
                        break;
                    }
                    if let Some((opt, target)) = arg.split_once(['=', ':'])
                        && (opt.eq_ignore_ascii_case("-file")
                            || opt.eq_ignore_ascii_case("-f")
                            || opt.eq_ignore_ascii_case("--file"))
                    {
                        push_script(target);
                        break;
                    }
                    let lower = arg.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "-command"
                            | "-c"
                            | "--command"
                            | "-commandwithargs"
                            | "-cwa"
                            | "-encodedcommand"
                            | "--encodedcommand"
                            | "-enc"
                            | "-e"
                            | "-ec"
                    ) {
                        break;
                    }
                    let (opt_name, attached) = match lower.split_once(['=', ':']) {
                        Some((name, _)) => (name, true),
                        None => (lower.as_str(), false),
                    };
                    if matches!(
                        opt_name,
                        "-configurationfile"
                            | "-configurationname"
                            | "-custompipename"
                            | "-encodedarguments"
                            | "-ep"
                            | "-ex"
                            | "-executionpolicy"
                            | "-if"
                            | "-inp"
                            | "-inputformat"
                            | "-o"
                            | "-of"
                            | "-outputformat"
                            | "-psconsolefile"
                            | "-settings"
                            | "-settingsfile"
                            | "-version"
                            | "-w"
                            | "-wd"
                            | "-windowstyle"
                            | "-wo"
                            | "-workingdirectory"
                    ) {
                        i += if attached { 1 } else { 2 };
                        continue;
                    }
                    if arg.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    push_script(arg);
                    break;
                }
            }
            "cmd" => {
                let mut i = 0;
                while i < rest.len() {
                    let arg = rest[i].as_str();
                    if arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k") {
                        if let Some(target) = rest.get(i + 1) {
                            push_script(target);
                        }
                        break;
                    }
                    if arg.starts_with('/') {
                        i += 1;
                        continue;
                    }
                    push_script(arg);
                    break;
                }
            }
            "call" => {
                if let Some(target) = rest.first() {
                    push_script(target);
                }
            }
            _ => {
                let mut i = 0;
                if ((prog == "deno" || prog == "bun")
                    && rest.first().map(String::as_str) == Some("run"))
                    || (prog == "tsx" && rest.first().map(String::as_str) == Some("watch"))
                {
                    i = 1;
                }
                while i < rest.len() {
                    let arg = rest[i].as_str();
                    if matches!(
                        arg,
                        "-c" | "-e" | "-p" | "-m" | "--eval" | "--print" | "--command"
                    ) || arg.starts_with("--eval=")
                        || arg.starts_with("--print=")
                    {
                        break;
                    }
                    if arg.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    push_script(arg);
                    break;
                }
            }
        }
    }
    out
}

/// Whether `program` is a reader whose literal operands are in
/// `derived.files_read` (the J3 credential row uses this to avoid checking a
/// reader's argv twice).
pub(crate) fn is_file_reader(program: &str) -> bool {
    derived::is_file_reader(program)
}

/// The chain classifier's input for a tool call (T7.2): the text
/// `ToolChainTracker::classify` reads, in its precedence (the normalized
/// text, then `extract_wrapped_command` on the raw tool name, then on the
/// qualified name's base tool), with the chains dialect gate.
pub fn chains_input(call: &ToolCall, normalized: Option<&str>) -> Option<(Dialect, String)> {
    let text = normalized
        .map(str::to_string)
        .or_else(|| extract_wrapped_command(&call.name, &call.arguments))
        .or_else(|| {
            crate::tool_chains::base_tool_name(&call.name)
                .and_then(|base| extract_wrapped_command(base, &call.arguments))
        })?;
    Some((dialect::for_chains(&call.provider, &call.name), text))
}

/// The heuristic engine's input for a tool call: the dialect from its name
/// gate (`wrapper_match_name`), and the command text `extract_wrapped_command`
/// finds. `None` when the call carries no wrapped command.
pub fn heuristic_input(call: &ToolCall) -> Option<(Dialect, String)> {
    let name = wrapper_match_name(&call.provider, &call.name);
    let text = extract_wrapped_command(name, &call.arguments)?;
    Some((dialect::for_heuristic(&call.provider, &call.name), text))
}
