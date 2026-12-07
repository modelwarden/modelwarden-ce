//! The old binary's selection: a frozen port of base `359323af`'s shedding
//! loop in `render_judge_prompt`, its measure and its cut helpers (worker-1
//! #19500). The budget-total renderer starts from what this returns and only
//! adds to it, so the judge is never shown less than the old binary showed
//! under the same saved settings.
//!
//! Frozen: the loop, `fit_messages`, `fit_scripts`, `fair_caps`, `cut_to` and
//! `deepest_then_largest` below are base's, byte for byte apart from carrying
//! each item's original position, and without the notes base wrote from it
//! (the renderer writes its own). Do not "fix" them here; a change to what
//! the judge is shown belongs in the renderer, above this floor.
//!
//! The caller passes base's inputs under the same saved file: a limit saved
//! as 0 is 0 (no rows; empty file and script texts, so no nested script), and
//! a limit left out is base's default (3 rows, 200 lines, 300 characters).

use super::{
    ContextSinkSummary, ConversationMessage, NEWEST_USER_REQUEST_MARKER, ReferencedFileSnippet,
    ReferencedScriptSnippet, newest_user_request_index,
};

const CHARS_PER_TOKEN: usize = 4;
const MESSAGE_TRUNCATED_MARK: &str = " …[truncated]";
const MIN_FITTED_MESSAGE_BYTES: usize = 120;
const MIN_FITTED_SCRIPT_BYTES: usize = 400;
const SCRIPT_CUT_MARK: &str =
    "\n…[the rest of this script was cut to fit judge.context_token_budget]";

/// What base's loop starts from.
pub(super) struct LegacyInput {
    /// Base's prompt before its loop: the mandatory sections, with base's own
    /// rendering of the call.
    pub prompt_bytes: usize,
    pub capped_note_chars: usize,
    pub custom_instructions: usize,
    pub output_contract: usize,
    pub budget_tokens: usize,
    pub sinks: Vec<ContextSinkSummary>,
    /// Each with its position in the renderer's list.
    pub scripts: Vec<(usize, ReferencedScriptSnippet)>,
    pub files: Vec<(usize, ReferencedFileSnippet)>,
    pub messages: Vec<ConversationMessage>,
}

/// What base's loop kept, already cut and marked as base cut it.
pub(super) struct LegacySelection {
    pub sinks: Vec<ContextSinkSummary>,
    pub scripts: Vec<(usize, ReferencedScriptSnippet)>,
    pub files: Vec<(usize, ReferencedFileSnippet)>,
    pub messages: Vec<ConversationMessage>,
}

pub(super) fn select(input: LegacyInput) -> LegacySelection {
    let LegacyInput {
        prompt_bytes,
        capped_note_chars,
        custom_instructions,
        output_contract,
        budget_tokens,
        mut sinks,
        scripts,
        files,
        mut messages,
    } = input;
    let (mut script_at, mut scripts): (Vec<usize>, Vec<ReferencedScriptSnippet>) =
        scripts.into_iter().unzip();
    let (mut file_at, mut files): (Vec<usize>, Vec<ReferencedFileSnippet>) =
        files.into_iter().unzip();
    let mut scripts_fitted = false;
    let mut messages_fitted = false;

    let used_tokens = |sinks: &[ContextSinkSummary],
                       scripts: &[ReferencedScriptSnippet],
                       files: &[ReferencedFileSnippet],
                       messages: &[ConversationMessage]| {
        let mut chars = prompt_bytes + capped_note_chars + custom_instructions + output_contract;
        for sink in sinks {
            chars += 40 + sink.name.len() + sink.summary_placeholder.len();
            chars += sink.redacted_text.as_deref().map_or(15, str::len);
        }
        for script in scripts {
            chars += 40 + script.content.len() + script.path.as_deref().map_or(0, str::len);
        }
        for file in files {
            chars += 40 + file.content.len() + file.path.len();
        }
        for message in messages {
            chars += 10 + message.role.len() + message.content.len();
        }
        if newest_user_request_index(messages).is_some() {
            chars += NEWEST_USER_REQUEST_MARKER.len();
        }
        chars.div_ceil(CHARS_PER_TOKEN)
    };

    while used_tokens(&sinks, &scripts, &files, &messages) > budget_tokens {
        if !sinks.is_empty() {
            sinks.clear();
        } else if let Some(at) = deepest_then_largest(&scripts) {
            scripts.remove(at);
            script_at.remove(at);
        } else if !scripts.is_empty() && !scripts_fitted {
            scripts_fitted = true;
            let fixed_chars = used_tokens(&sinks, &[], &files, &messages) * CHARS_PER_TOKEN;
            let room = (budget_tokens * CHARS_PER_TOKEN).saturating_sub(fixed_chars);
            fit_scripts(&mut scripts, room);
        } else if !scripts.is_empty() {
            scripts.clear();
            script_at.clear();
        } else if !files.is_empty() {
            files.clear();
            file_at.clear();
        } else if !messages.is_empty() && !messages_fitted {
            messages_fitted = true;
            let fixed_chars = used_tokens(&sinks, &scripts, &files, &[]) * CHARS_PER_TOKEN;
            let marker_chars = if newest_user_request_index(&messages).is_some() {
                NEWEST_USER_REQUEST_MARKER.len()
            } else {
                0
            };
            let room = (budget_tokens * CHARS_PER_TOKEN)
                .saturating_sub(fixed_chars)
                .saturating_sub(marker_chars);
            fit_messages(&mut messages, room);
        } else if !messages.is_empty() {
            messages.clear();
        } else {
            break;
        }
    }

    LegacySelection {
        sinks,
        scripts: script_at.into_iter().zip(scripts).collect(),
        files: file_at.into_iter().zip(files).collect(),
        messages,
    }
}

fn deepest_then_largest(scripts: &[ReferencedScriptSnippet]) -> Option<usize> {
    scripts
        .iter()
        .enumerate()
        .filter(|(_, script)| script.level > 0)
        .max_by_key(|(at, script)| (script.level, script.content.len(), *at))
        .map(|(at, _)| at)
}

fn fit_messages(messages: &mut [ConversationMessage], room: usize) -> bool {
    let overhead: usize = messages.iter().map(|message| 10 + message.role.len()).sum();
    let lengths: Vec<usize> = messages
        .iter()
        .map(|message| message.content.len())
        .collect();
    let Some(caps) = fair_caps(&lengths, overhead, room, MIN_FITTED_MESSAGE_BYTES) else {
        return false;
    };
    let mut cut = false;
    for (message, cap) in messages.iter_mut().zip(caps) {
        let Some(cap) = cap else { continue };
        cut_to(&mut message.content, cap, MESSAGE_TRUNCATED_MARK);
        cut = true;
    }
    cut
}

fn fit_scripts(scripts: &mut [ReferencedScriptSnippet], room: usize) -> bool {
    let overhead: usize = scripts
        .iter()
        .map(|script| 40 + script.path.as_deref().map_or(0, str::len))
        .sum();
    let lengths: Vec<usize> = scripts.iter().map(|script| script.content.len()).collect();
    let Some(caps) = fair_caps(&lengths, overhead, room, MIN_FITTED_SCRIPT_BYTES) else {
        return false;
    };
    let mut cut = false;
    for (script, cap) in scripts.iter_mut().zip(caps) {
        let Some(cap) = cap else { continue };
        let before = script.content.clone();
        cut_to(&mut script.content, cap, SCRIPT_CUT_MARK);
        // What base kept of its own text, its note gone (review #19845): the
        // shape is recorded with the cut, never read back from it.
        let keep = script.content.len() - SCRIPT_CUT_MARK.len();
        script.shape = script.shape.cut_of(&before, keep, &script.content);
        script.truncated = true;
        cut = true;
    }
    cut
}

fn fair_caps(
    lengths: &[usize],
    overhead: usize,
    room: usize,
    minimum: usize,
) -> Option<Vec<Option<usize>>> {
    let mut left = room.checked_sub(overhead)?;
    let mut order: Vec<usize> = (0..lengths.len()).collect();
    order.sort_by_key(|&index| lengths[index]);
    let mut caps = vec![None; lengths.len()];
    for (position, &index) in order.iter().enumerate() {
        let share = left / (lengths.len() - position);
        if lengths[index] <= share {
            left -= lengths[index];
        } else if share < minimum {
            return None;
        } else {
            caps[index] = Some(share);
            left -= share;
        }
    }
    Some(caps)
}

fn cut_to(text: &mut String, cap: usize, mark: &str) {
    let mut keep = cap.saturating_sub(mark.len());
    while !text.is_char_boundary(keep) {
        keep -= 1;
    }
    text.truncate(keep);
    text.push_str(mark);
}
