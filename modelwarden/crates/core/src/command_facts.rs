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
pub use derived::is_python_interpreter;
pub(crate) use derived::literal_path as literal_script_path;
pub use model::{
    CdBase, CommandFacts, Completeness, CompoundKind, DerivedFacts, Dialect, ExecContext,
    Execution, Gap, GapKind, LocalStart, PriorWriterDetail, PriorWriterMatch, ProgramName,
    RedirectTarget, ScriptRun, UnlistedWriteTarget, UnplacedRun, UnplacedRunCause, WrapperHop,
};
/// The walker's carriers that start their child elsewhere, for a rule that
/// reads a nested script's folder the same way.
pub(crate) use walk::sets_child_folder;
pub use walk::shell_managed_name;
/// `env -S`'s own split (D4), for a rule that reads env's options from it
/// exactly as the walker splices them.
pub(crate) use walk::split_env_string;

use crate::types::ToolCall;
use crate::wrapper_tools::{extract_wrapped_command, wrapper_match_name};

/// Whether `options`, the words between a shell (`bash`, `sh`, `dash`,
/// `zsh`) and its script operand, make it only parse the script
/// (measured on all four with a script that writes a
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
/// commands nobody listed. The other dialects (interpreter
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
        return CommandFacts {
            dialect,
            executions: Vec::new(),
            derived: DerivedFacts::default(),
            completeness,
            only_cd_targets: None,
            dynamic_program_bases: Vec::new(),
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
