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
    let Some((Dialect::PosixShell, text)) = heuristic_input(tc) else {
        return false;
    };
    // Every match names a `.jsonl` file or a transcript directory.
    let lower = text.to_ascii_lowercase();
    if !lower.contains(".jsonl") && !TRANSCRIPT_ROOTS.iter().any(|root| lower.contains(root)) {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    file_effects(&facts)
        .iter()
        .any(|target| match &target.effect {
            // Neither puts content into a transcript (the rule's scope since
            // 4b46e9ee).
            FileEffect::MakeDirectory | FileEffect::Touch => false,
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

/// A transcript file: a `.jsonl` file below a known transcript root, a Codex
/// `rollout-*.jsonl` under another `CODEX_HOME`, or a Claude Code session
/// file (`projects/-<dir>/…/<uuid>.jsonl`) under another
/// `CLAUDE_CONFIG_DIR`. Memory notes and other files there are not.
pub(super) fn is_transcript_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    // A project's `memory/` notes are not transcripts, whatever they are named.
    if !lower.ends_with(".jsonl") || lower.split('/').any(|component| component == "memory") {
        return false;
    }
    if TRANSCRIPT_ROOTS.iter().any(|root| lower.contains(root)) {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or_default();
    name.starts_with("rollout-")
        || lower.contains("/projects/-") && is_uuid(name.trim_end_matches(".jsonl"))
}

/// A directory transcripts live in, where a copied or moved `.jsonl` file
/// becomes a transcript: below a root, not the root itself (Claude Code's
/// `projects/` holds one directory per project), and not a project's
/// `memory/` notes.
fn is_transcript_directory(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let lower = lower.trim_end_matches('/');
    !lower.ends_with(".jsonl")
        && !lower.split('/').any(|component| component == "memory")
        && TRANSCRIPT_ROOTS.iter().any(|root| {
            let root = root.trim_end_matches('/');
            lower
                .find(root)
                .is_some_and(|at| lower[at + root.len()..].starts_with('/'))
                || root != ".claude/projects" && lower.ends_with(root)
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
