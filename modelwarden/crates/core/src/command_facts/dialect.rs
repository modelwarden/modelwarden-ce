//! Dialect and name resolution (shared-command-parser D6).
//!
//! Each consumer keeps its current tool-name gate. The heuristic gate is
//! `wrapper_match_name` + `extract_wrapped_command`: only `mcp:` providers have
//! their `server:` prefix stripped. The chains gate mirrors
//! `ToolChainTracker::classify`: the raw name first, then `base_tool_name`
//! (`server:tool`, `mcp__server__tool`) for any provider. Only `PosixShell`
//! text is analysed.

pub use crate::command_facts::model::Dialect;
use crate::wrapper_tools::{WRAPPER_TOOLS, wrapper_match_name};

/// Provider of assistant prose evaluated through the text doorway.
const PROSE_PROVIDER: &str = "text_content";

/// Dialect for the heuristic engine's wrapper scan.
pub fn for_heuristic(provider: &str, name: &str) -> Dialect {
    if provider == PROSE_PROVIDER {
        return Dialect::Prose;
    }
    wrapper_dialect(wrapper_match_name(provider, name)).unwrap_or(Dialect::NotWrapped)
}

/// Dialect for tool-chain classification.
pub fn for_chains(provider: &str, name: &str) -> Dialect {
    if provider == PROSE_PROVIDER {
        return Dialect::Prose;
    }
    wrapper_dialect(name)
        .or_else(|| crate::tool_chains::base_tool_name(name).and_then(wrapper_dialect))
        .unwrap_or(Dialect::NotWrapped)
}

/// The D6 table: every `WRAPPER_TOOLS` entry has an explicit dialect.
/// `None` when `name` is not a wrapper tool.
fn wrapper_dialect(name: &str) -> Option<Dialect> {
    if !WRAPPER_TOOLS
        .iter()
        .any(|tool| tool.eq_ignore_ascii_case(name))
    {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    Some(match lower.as_str() {
        "bash"
        | "sh"
        | "shell"
        | "zsh"
        | "ksh"
        | "dash"
        | "ash"
        | "mksh"
        | "busybox"
        | "execute"
        | "execute_command"
        | "executebash"
        | "exec_command"
        | "functions.exec_command"
        | "run"
        | "run_command"
        | "runcommand"
        | "shell_exec"
        | "shell_command"
        | "send_command_input"
        | "terminal"
        | "monitor"
        | "process_start"
        | "process_write" => Dialect::PosixShell,
        "fish" | "tcsh" | "nix-shell" | "guix" => Dialect::UnsupportedShell(lower),
        "python" | "python3" | "perl" | "ruby" | "node" | "php" | "lua" => {
            Dialect::InterpreterSource(lower)
        }
        "pwsh" | "powershell" => Dialect::PowerShell,
        "cmd" => Dialect::WindowsCmd,
        "str_replace_editor" => Dialect::Editor,
        // A wrapper tool without a row: never analysed.
        _ => Dialect::NotWrapped,
    })
}
