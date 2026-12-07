//! Masks a stored Session Replay record with the running keys, for showing it and for storing a capture.
//!
//! A record is redacted once, when it is captured, with the keys configured at that moment. A key configured
//! later must still hide its member wherever the record is shown or searched, so the dashboard passes every record
//! it serves through [`mask_shown`]: the request, each tool call's arguments and reason, and the reply as stored
//! (its formatted views already re-read it through `replay_reply::read_reply_redacted`). The store keeps what was
//! captured.
//!
//! [`mask_stream`] masks a stored stream (server-sent events, JSON lines, or text) and keeps the bytes of every
//! part it does not change, so an unmasked reply stays its byte-exact receipt. An event keeps its bytes only when
//! masking changes neither its data value, nor any of its raw text (`id:`, `event:`, `retry:` and comment lines
//! included, review #19676), nor any of those fields' values masked alone (review #19767); otherwise it is rewritten
//! as the capture path rewrites it.

use super::replay_reply::{TRUNCATED_KEY, is_cut};
use super::session_replay::ReplayEntry;
use crate::redaction::redact_json;
use serde_json::Value;

#[cfg(test)]
mod tests;

/// What of a record the dashboard shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// The whole record: request, reply, and every call.
    Whole,
    /// Only the calls (a session step's summary, which shows call targets and never a body).
    Calls,
}

/// Masks `entry` with the running keys (the built-in names and secret patterns always apply).
pub fn mask_shown(entry: &mut ReplayEntry, redact_keys: &[String], shown: Shown) {
    for call in &mut entry.tool_calls {
        call.arguments_redacted = mask_value(&call.arguments_redacted, redact_keys);
        if let Some(reason) = &mut call.reason {
            *reason = mask_text(reason, redact_keys);
        }
    }
    if shown == Shown::Whole {
        entry.request_body_redacted = mask_value(&entry.request_body_redacted, redact_keys);
        entry.response_body_redacted = mask_reply(&entry.response_body_redacted, redact_keys);
    }
}

/// A stored reply, masked: a JSON value structurally, stored text by [`mask_stream`]. A reply that is one JSON
/// document held in a string stays that string when nothing in it is masked.
pub fn mask_reply(body: &Value, redact_keys: &[String]) -> Value {
    match body {
        Value::String(text) => {
            if serde_json::from_str::<Value>(text.trim()).is_ok() {
                // The string branch parses the document, masks it structurally, and returns it unchanged when
                // nothing is masked.
                return Value::String(mask_text(text, redact_keys));
            }
            Value::String(mask_stream(text, redact_keys))
        }
        other => mask_value(other, redact_keys),
    }
}

/// A stored request, call arguments or JSON reply, masked as `redact_json` masks them (rewritten member names
/// included); a cut one keeps its `replay_truncated: true` marker whatever the keys are named, since a key `truncated`
/// would otherwise mask it and the record would read as stored (review #19735). Nothing else is exempt: a derived
/// reply's `replay_assembled` member is masked like any member, since an upstream reply can carry the same two
/// fields and its origin cannot be told apart (review #19783).
pub fn mask_value(value: &Value, redact_keys: &[String]) -> Value {
    keep_cut_marker(value, redact_json(value, redact_keys))
}

fn keep_cut_marker(stored: &Value, mut masked: Value) -> Value {
    if is_cut(stored)
        && let Value::Object(members) = &mut masked
    {
        members.insert(TRUNCATED_KEY.to_owned(), Value::Bool(true));
    }
    masked
}

/// Stored stream text, masked part by part; the parts masking does not change keep their bytes.
///
/// Server-sent events are framed as the replay reader frames them (`replay_reply::sse_payloads`): an event ends at
/// every line that is empty once its line ending is stripped (`\n\n`, `\r\n\r\n`, and the mixed `\n\r\n` and
/// `\r\n\n`, review #19735), and its `data:` lines are joined with newlines, one leading space stripped from each.
/// Text without `data:` lines is masked line by line (JSON lines structurally, other lines by the text rules), then
/// as a whole, for a field split across a line break.
pub fn mask_stream(text: &str, redact_keys: &[String]) -> String {
    if !text.lines().any(|line| line.starts_with("data:")) {
        let lined: String = text
            .split_inclusive('\n')
            .map(|line| mask_line(line, redact_keys))
            .collect();
        // A field split across a line break (`password:` with its value on the next line) is a field only to the
        // whole text, whose field patterns span the newline (review #19725 item 2). Bytes change only when it masks.
        let whole = mask_text(&lined, redact_keys);
        if whole == lined
            || crate::redaction::normalize_mask(&whole) == crate::redaction::normalize_mask(&lined)
        {
            return lined;
        }
        // Preserve valid line-delimited JSON objects/arrays (`NDJSON`, e.g. Ollama streams)
        // when cross-line text rules trigger elsewhere in a mixed stream, while still masking
        // contiguous runs of non-JSON lines together.
        if lined.lines().any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with('{') || trimmed.starts_with('['))
                && serde_json::from_str::<Value>(trimmed).is_ok()
        }) {
            let mut out = String::with_capacity(lined.len());
            let mut plain_run = String::new();
            for line in lined.split_inclusive('\n') {
                let trimmed = line.trim();
                let is_json_doc = (trimmed.starts_with('{') || trimmed.starts_with('['))
                    && serde_json::from_str::<Value>(trimmed).is_ok();
                if is_json_doc {
                    if !plain_run.is_empty() {
                        let masked_run = mask_text(&plain_run, redact_keys);
                        if crate::redaction::normalize_mask(&masked_run)
                            == crate::redaction::normalize_mask(&plain_run)
                        {
                            out.push_str(&plain_run);
                        } else {
                            out.push_str(&masked_run);
                        }
                        plain_run.clear();
                    }
                    out.push_str(line);
                } else {
                    plain_run.push_str(line);
                }
            }
            if !plain_run.is_empty() {
                let masked_run = mask_text(&plain_run, redact_keys);
                if crate::redaction::normalize_mask(&masked_run)
                    == crate::redaction::normalize_mask(&plain_run)
                {
                    out.push_str(&plain_run);
                } else {
                    out.push_str(&masked_run);
                }
            }
            return out;
        }
        return whole;
    }
    sse_events(text)
        .into_iter()
        .map(|event| mask_event(event, redact_keys))
        .collect()
}

/// Text masked by the string branch of the redactor: JSON held in it structurally, any text by the patterns.
/// Unchanged text comes back byte for byte.
fn mask_text(text: &str, redact_keys: &[String]) -> String {
    match redact_json(&Value::String(text.to_owned()), redact_keys) {
        Value::String(masked) => masked,
        // Unreachable: the string branch always returns a string.
        _ => String::new(),
    }
}

fn mask_line(line: &str, redact_keys: &[String]) -> String {
    let (content, ending) = split_ending(line);
    let masked = mask_text(content, redact_keys);
    if masked == content {
        return line.to_owned();
    }
    masked + ending
}

fn split_ending(line: &str) -> (&str, &str) {
    if let Some(content) = line.strip_suffix("\r\n") {
        (content, "\r\n")
    } else if let Some(content) = line.strip_suffix('\n') {
        (content, "\n")
    } else {
        (line, "")
    }
}

/// Each raw event with the blank line that ends it, and a trailing incomplete event, in order. Concatenated they
/// are `text`. A blank line is one that is empty once its `\n` and one `\r` are stripped, the reader's rule; every
/// delimiter the proxy writes is one, so the proxy's own events split where they did.
fn sse_events(text: &str) -> Vec<&str> {
    let mut events = Vec::new();
    let mut start = 0;
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        end += line.len();
        let content = line.strip_suffix('\n').unwrap_or(line);
        let content = content.strip_suffix('\r').unwrap_or(content);
        if content.is_empty() && line.ends_with('\n') {
            events.push(&text[start..end]);
            start = end;
        }
    }
    if start < text.len() {
        events.push(&text[start..]);
    }
    events
}

/// The event name and joined data of one raw event, as the proxy's `parse_sse` reads them; `None` without data.
fn parse_event(raw: &str) -> Option<(Option<&str>, String)> {
    let mut event = None;
    let mut data = Vec::new();
    for line in raw.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("event:") {
            event = Some(strip_one_space(rest));
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(strip_one_space(rest));
        }
    }
    (!data.is_empty()).then(|| (event, data.join("\n")))
}

fn strip_one_space(value: &str) -> &str {
    value.strip_prefix(' ').unwrap_or(value)
}

/// Whether every field of a raw event other than its data (`event:`, `id:`, `retry:`, a comment) is unchanged when
/// its value is masked on its own. The whole-event pass can miss `event: authorization=…`, whose outer field takes
/// the assignment as its value (review #19767, review #19764; the nested-field gap is #19707).
fn fields_clean(raw: &str, redact_keys: &[String]) -> bool {
    raw.lines().all(|line| {
        let line = line.strip_suffix('\r').unwrap_or(line);
        match line.split_once(':') {
            Some(("data", _)) | None => true,
            Some((_, value)) => {
                let value = strip_one_space(value);
                mask_text(value, redact_keys) == value
            }
        }
    })
}

fn mask_event(raw: &str, redact_keys: &[String]) -> String {
    // Fast RegexSet precheck (BUG-014-14): skip JSON parsing and tree walks
    // for SSE chunks that provably contain no secret tokens, unicode escapes,
    // zero-width characters, or sensitive key names.
    if !crate::redaction::may_contain_sensitive_content(raw, redact_keys) {
        return raw.to_owned();
    }
    let unchanged_text = mask_text(raw, redact_keys) == raw && fields_clean(raw, redact_keys);
    let Some((event, data)) = parse_event(raw) else {
        // An event without data carries nothing a reader shows; one the text rules would change is dropped, as
        // the capture path drops every event without data.
        return if unchanged_text {
            raw.to_owned()
        } else {
            String::new()
        };
    };
    let trimmed = data.trim();
    let masked_data = if trimmed == "[DONE]" {
        data.clone()
    } else {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(value) => {
                let masked = redact_json(&value, redact_keys);
                if masked == value && unchanged_text {
                    return raw.to_owned();
                }
                serde_json::to_string(&masked).unwrap_or_default()
            }
            Err(_) => mask_text(&data, redact_keys),
        }
    };
    if unchanged_text && masked_data == data {
        return raw.to_owned();
    }
    // Rewritten as the capture path writes an event: its name, then each data line, then a blank line.
    let mut output = String::new();
    if let Some(event) = event {
        output.push_str("event: ");
        output.push_str(&mask_text(event, redact_keys));
        output.push('\n');
    }
    for line in masked_data.split('\n') {
        output.push_str("data: ");
        output.push_str(line);
        output.push('\n');
    }
    output.push('\n');
    output
}
