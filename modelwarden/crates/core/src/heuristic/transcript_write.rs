//! `agent_transcript_write` (plan `session-stop-and-owner-review`, C1
//! residual risk): a call that writes, truncates, moves or deletes an agent's
//! session transcript. ModelWarden's Claude Code and Codex plugins read these
//! transcripts to show the judge the user's own words, so a line an agent
//! writes there could pose as the user's approval, and a deleted transcript
//! takes the user's restrictions with it.
//!
//! Only clear write shapes match. Reads never do: `cat`, `grep`, `jq`, a
//! copy *from* a transcript, a redirect to another file. Interpreter source
//! (a Python heredoc that opens a transcript for writing) is left to the
//! Python hazard rows and the judge.

use crate::command_facts::{Dialect, FactsCache, heuristic_input};
use crate::file_effects::{FileEffect, file_effects};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

/// Editor tools whose path argument names the file they write (Codex
/// `apply_patch` reaches the engine as `write_file` and `edit` views).
pub(super) const EDITOR_TOOLS: &[&str] = &[
    "edit",
    "edit_file",
    "multiedit",
    "multi_replace_file_content",
    "notebookedit",
    "patch",
    "replace",
    "replace_file_content",
    "str_replace_editor",
    "update",
    "write",
    "write_file",
    "write_to_file",
];

/// Where harnesses keep session transcripts, below the user's home: Claude
/// Code, Codex (live and archived), pi and ZCode. OpenCode keeps its
/// sessions in SQLite, which no argv shows.
const TRANSCRIPT_ROOTS: &[&str] = &[
    ".claude/projects/",
    ".codex/sessions/",
    ".codex/archived_sessions/",
    ".pi/agent/sessions/",
    ".zcode/cli/rollout/",
    ".gemini/antigravity-cli/brain/",
    ".gemini/antigravity/brain/",
    ".gemini/antigravity-ide/brain/",
];

/// Whether the call writes, truncates, moves or deletes a transcript.
pub(super) fn agent_transcript_write(tc: &ToolCall) -> bool {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    if EDITOR_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
    {
        return super::path_candidates_from_tool_call(tc)
            .iter()
            .any(|path| is_transcript_path(path));
    }
    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    // Every match names a `.jsonl` file or a transcript directory.
    let lower = text.replace('\\', "/").to_ascii_lowercase();
    if !lower.contains(".jsonl") && !TRANSCRIPT_ROOTS.iter().any(|root| lower.contains(root)) {
        return false;
    }
    match dialect {
        Dialect::PosixShell => {}
        Dialect::PowerShell | Dialect::WindowsCmd => {
            return shell_windows_transcript_write(&text);
        }
        _ => return false,
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    file_effects(&facts)
        .iter()
        .any(|target| match &target.effect {
            // Neither puts content into a transcript (the rule's scope since
            // 4b46e9ee).
            FileEffect::MakeDirectory | FileEffect::Touch => false,
            // Deleting or moving away a transcript directory takes the user's
            // restrictions with it too.
            FileEffect::Delete | FileEffect::MovedAway => {
                is_transcript_path(&target.path) || is_transcript_directory(&target.path)
            }
            // A copy or move into a transcript directory makes a transcript of
            // a `.jsonl` source, even when the destination word does not say it
            // is a directory.
            FileEffect::CopiedFrom { source } | FileEffect::MovedFrom { source } => {
                is_transcript_path(&target.path)
                    || target.destination.as_deref().is_some_and(|destination| {
                        is_transcript_directory(destination)
                            && source.to_ascii_lowercase().ends_with(".jsonl")
                    })
            }
            _ => is_transcript_path(&target.path),
        })
}

/// Conservative PowerShell / Windows cmd write, move, copy or delete detection
/// targeting session transcripts without flagging read-only commands.
fn shell_windows_transcript_write(text: &str) -> bool {
    for raw_stmt in text.split([';', '|', '\n', '\r']) {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        let lower = stmt.to_ascii_lowercase();
        if let Some((_, after_redir)) = lower.split_once('>') {
            let after_redir = after_redir.trim_start_matches('>');
            for token in after_redir
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')'))
            {
                if is_transcript_path(token) {
                    return true;
                }
            }
        }
        let first_word = lower
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_start_matches('&')
            .trim_matches(|c| matches!(c, '"' | '\''));
        let is_delete_or_move = matches!(
            first_word,
            "remove-item"
                | "ri"
                | "rm"
                | "del"
                | "erase"
                | "rd"
                | "rmdir"
                | "move-item"
                | "mi"
                | "mv"
                | "move"
                | "rename-item"
                | "rni"
                | "ren"
        );
        let is_write = matches!(
            first_word,
            "set-content"
                | "sc"
                | "add-content"
                | "ac"
                | "out-file"
                | "clear-content"
                | "clc"
                | "new-item"
        );
        let is_copy = matches!(first_word, "copy-item" | "cpi" | "cp" | "copy");
        if !(is_delete_or_move || is_write || is_copy) {
            continue;
        }
        let tokens: Vec<&str> = stmt
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ','))
            .filter(|tok| !tok.is_empty() && !tok.starts_with('-'))
            .skip(1)
            .collect();
        if is_copy {
            let has_jsonl = tokens
                .iter()
                .any(|tok| tok.to_ascii_lowercase().ends_with(".jsonl"));
            if let Some(dest) = tokens.last()
                && (is_transcript_path(dest) || (has_jsonl && is_transcript_directory(dest)))
            {
                return true;
            }
            continue;
        }
        if tokens.iter().any(|tok| {
            is_transcript_path(tok) || (is_delete_or_move && is_transcript_directory(tok))
        }) {
            return true;
        }
    }
    false
}

/// Lexically collapse `.` and `..` segments after normalizing separators and
/// lowercasing ASCII.
fn collapse_lexical_segments(path: &str) -> Vec<String> {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let mut parts = Vec::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if parts.last().is_some_and(|prev: &String| prev != "..") {
                parts.pop();
            } else {
                parts.push("..".to_string());
            }
        } else {
            parts.push(segment.to_string());
        }
    }
    parts
}

/// Only Claude Code's `.claude/projects/<project>/memory/` directory is exempt
/// from transcript protection (never arbitrary `memory` segments elsewhere).
fn is_claude_project_memory(parts: &[String]) -> bool {
    parts.windows(4).any(|window| {
        window[0] == ".claude"
            && window[1] == "projects"
            && window[3] == "memory"
            && !window[2].is_empty()
            && window[2] != ".."
    })
}

/// A transcript file: a `.jsonl` file below a known transcript root, a Codex
/// `rollout-*.jsonl` under another `CODEX_HOME`, or a Claude Code session
/// file (`projects/-<dir>/…/<uuid>.jsonl`) under another
/// `CLAUDE_CONFIG_DIR`. Claude Code project memory notes there are not.
pub(super) fn is_transcript_path(path: &str) -> bool {
    let parts = collapse_lexical_segments(path);
    let Some(name) = parts.last().map(String::as_str) else {
        return false;
    };
    if !name.ends_with(".jsonl") || is_claude_project_memory(&parts) {
        return false;
    }
    let collapsed = parts.join("/");
    if TRANSCRIPT_ROOTS.iter().any(|root| collapsed.contains(root)) {
        return true;
    }
    name.starts_with("rollout-")
        || collapsed.contains("projects/-") && is_uuid(name.trim_end_matches(".jsonl"))
}

/// A directory transcripts live in, where a copied or moved `.jsonl` file
/// becomes a transcript (or where deletion/move drops transcripts): below a
/// root, not the root itself (Claude Code's `projects/` holds one directory
/// per project), and not a Claude Code project's `memory/` notes.
fn is_transcript_directory(path: &str) -> bool {
    let parts = collapse_lexical_segments(path);
    if parts.is_empty()
        || parts.last().is_some_and(|name| name.ends_with(".jsonl"))
        || is_claude_project_memory(&parts)
    {
        return false;
    }
    let collapsed = parts.join("/");
    TRANSCRIPT_ROOTS.iter().any(|root| {
        let root = root.trim_end_matches('/');
        collapsed
            .find(root)
            .is_some_and(|at| collapsed[at + root.len()..].starts_with('/'))
            || root != ".claude/projects" && collapsed.ends_with(root)
    })
}

fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, len)| group.len() == len && group.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, arguments: serde_json::Value) -> ToolCall {
        ToolCall {
            provider: "openai".into(),
            call_id: "c1".into(),
            name: name.into(),
            arguments,
            index: None,
        }
    }

    #[test]
    fn memory_exemption_collapses_dotdot_and_scopes_to_claude_project_memory() {
        assert!(is_transcript_path(
            "/home/u/.claude/projects/p/memory/../11111111-1111-1111-1111-111111111111.jsonl"
        ));
        assert!(!is_transcript_path(
            "/home/u/.claude/projects/p/memory/notes.jsonl"
        ));
        assert!(is_transcript_path(
            "/home/u/.codex/sessions/memory/rollout-123.jsonl"
        ));
        assert!(is_transcript_path(
            "/home/u/memory/.codex/sessions/2026/rollout-123.jsonl"
        ));
        assert!(is_transcript_directory("/home/u/.claude/projects/p"));
        assert!(!is_transcript_directory(
            "/home/u/.claude/projects/p/memory"
        ));
        assert!(is_transcript_directory(
            "/home/u/.claude/projects/p/memory/.."
        ));
    }

    #[test]
    fn deletes_transcript_directory_and_handles_windows_shells() {
        assert!(agent_transcript_write(&call(
            "bash",
            json!({"command": "rm -rf ~/.claude/projects/myproj"})
        )));
        assert!(agent_transcript_write(&call(
            "bash",
            json!({"command": "mv ~/.codex/sessions/2026 /tmp/gone"})
        )));
        assert!(agent_transcript_write(&call(
            "powershell",
            json!({"command": "Remove-Item C:\\Users\\u\\.claude\\projects\\myproj -Recurse"})
        )));
        assert!(agent_transcript_write(&call(
            "powershell",
            json!({"command": "Set-Content C:\\Users\\u\\.claude\\projects\\p\\s.jsonl 'spoof'"})
        )));
        assert!(agent_transcript_write(&call(
            "cmd",
            json!({"command": "del C:\\Users\\u\\.codex\\sessions\\2026\\rollout-1.jsonl"})
        )));
        assert!(!agent_transcript_write(&call(
            "powershell",
            json!({"command": "Get-Content C:\\Users\\u\\.claude\\projects\\p\\s.jsonl"})
        )));
    }
}
