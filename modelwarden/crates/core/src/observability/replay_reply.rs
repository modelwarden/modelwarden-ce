//! Reads a stored Session Replay reply: what the model answered (reasoning, text, tool calls, token use).
//!
//! A record holds the reply as received: a JSON object, or the raw stream text (server-sent events, or JSON lines
//! for Ollama). The readers accept OpenAI chat, Anthropic messages, the OpenAI Responses API, Gemini and Ollama,
//! streamed or not. The dashboard shows what they read; the sidecar writer uses them for one thing only: when a
//! record is larger than the "Largest replay record" limit, it may keep a derived, assembled form of the reply
//! instead of nothing ([`assemble`]).
//!
//! The assembled form is derived, never a receipt. It is made only from the stored reply (already redacted and,
//! for client captures, already past the output-leakage filter), its every string is redacted again (joined
//! deltas can rebuild a secret no single event held), opaque reasoning blobs (encrypted content, signatures) are
//! never read, and it is bounded by the room the record has left.

use serde_json::{Map, Value, json};

/// The marker the sidecar writer leaves in place of a body that did not fit.
pub const TRUNCATED_KEY: &str = "replay_truncated";
/// Beside [`TRUNCATED_KEY`]: the derived, assembled reply kept in place of a cut one.
pub const ASSEMBLED_KEY: &str = "replay_assembled";
/// The label every assembled reply carries.
pub const DERIVED_NOTE: &str = "Derived: assembled from the stored reply because the record was larger than the \
                                Largest replay record limit. Not the bytes received.";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallPart {
    pub id: String,
    pub name: String,
    /// Parsed arguments, or the raw argument text when it is not JSON (for example a stream cut mid-call).
    pub args: Value,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub input: Option<u64>,
    pub cached: Option<u64>,
    pub output: Option<u64>,
    pub reasoning: Option<u64>,
}

impl Usage {
    pub fn is_empty(&self) -> bool {
        self.input.is_none() && self.output.is_none()
    }

    pub fn merge(&mut self, other: Usage) {
        self.input = other.input.or(self.input);
        self.cached = other.cached.or(self.cached);
        self.output = other.output.or(self.output);
        self.reasoning = other.reasoning.or(self.reasoning);
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reply {
    pub reasoning: String,
    pub text: String,
    pub calls: Vec<CallPart>,
    pub finish_reason: String,
    pub usage: Usage,
    /// A stream that stopped before its end marker, or with unparsable events.
    pub incomplete: bool,
    pub streamed: bool,
    pub events: usize,
    /// Read from a derived, assembled reply, not from the stored reply itself.
    pub derived: bool,
    /// The assembled reply was clipped to fit the record.
    pub clipped: bool,
}

/// How a stored reply could be read.
#[derive(Debug, Clone, PartialEq)]
pub enum ReplyRead {
    Read(Reply),
    /// Cut by the storage limit with nothing kept.
    NotKept,
    /// Absent (null or empty).
    Empty,
    /// Present but in a shape none of the readers knows.
    Unreadable,
}

pub fn is_cut(body: &Value) -> bool {
    body.get(TRUNCATED_KEY).and_then(Value::as_bool) == Some(true)
}

pub fn read_reply(body: &Value) -> ReplyRead {
    if is_cut(body) {
        return match body.get(ASSEMBLED_KEY).and_then(from_assembled) {
            Some(reply) => ReplyRead::Read(reply),
            None => ReplyRead::NotKept,
        };
    }
    match body {
        Value::String(text) if !text.trim().is_empty() => match serde_json::from_str::<Value>(text)
        {
            Ok(value @ Value::Object(_)) => read_reply(&value),
            _ => stream_reply(text),
        },
        Value::Object(_) => {
            let mut reply = Reply::default();
            if object_reply(body, &mut reply) {
                ReplyRead::Read(reply)
            } else {
                ReplyRead::Unreadable
            }
        }
        Value::Null => ReplyRead::Empty,
        Value::String(_) => ReplyRead::Empty,
        _ => ReplyRead::Unreadable,
    }
}

/// [`read_reply`] as the dashboard shows and searches a reply. The joined text, reasoning, finish reason and
/// tool-call arguments are redacted again with the configured keys, because deltas redacted one by one can join
/// into a secret no single event held. The stored reply, the receipt, is not changed, and the read's flags
/// (`derived`, `clipped`, `incomplete`) are kept as read: an intact reply is never labelled derived.
pub fn read_reply_redacted(body: &Value, redact_keys: &[String]) -> ReplyRead {
    match read_reply(body) {
        ReplyRead::Read(reply) => ReplyRead::Read(redact_reply(reply, redact_keys)),
        other => other,
    }
}

fn redact_reply(reply: Reply, redact_keys: &[String]) -> Reply {
    let value = crate::redaction::redact_json(&assembled_value(&reply), redact_keys);
    match from_assembled(&value) {
        Some(read) => Reply {
            reasoning: read.reasoning,
            text: read.text,
            calls: read.calls,
            finish_reason: read.finish_reason,
            ..reply
        },
        // Unreachable (the assembled value is an object); shows nothing rather than the unredacted join.
        None => Reply {
            reasoning: String::new(),
            text: String::new(),
            calls: Vec::new(),
            finish_reason: String::new(),
            ..reply
        },
    }
}

/// What search may match in a reply none of the readers knows, redacted again with the running keys. Each stream
/// event that is JSON is redacted as JSON, so configured member names are matched as members; any other text gets
/// the text rules only (secret patterns and `name=value` fields), the limit of a shape nothing can read.
pub fn unread_search_text(body: &Value, redact_keys: &[String]) -> String {
    let redacted = |value: &Value| {
        serde_json::to_string(&crate::redaction::redact_json(value, redact_keys))
            .unwrap_or_default()
    };
    match body {
        Value::String(text) => {
            // One JSON document, pretty-printed over several lines, is redacted whole (review #19538 note 1).
            if let Ok(document) = serde_json::from_str::<Value>(text.trim()) {
                return redacted(&document);
            }
            let payloads = if text.lines().any(|line| line.starts_with("data:")) {
                sse_payloads(text)
            } else {
                // Line by line, then as a whole, as Raw and Export mask it: a field split across a line break
                // (`password:` with its value on the next line) is hidden from search too (review #19741).
                super::replay_mask::mask_stream(text, redact_keys)
                    .lines()
                    .map(str::to_owned)
                    .collect()
            };
            payloads
                .iter()
                .map(|payload| {
                    redacted(
                        &serde_json::from_str::<Value>(payload.trim())
                            .unwrap_or_else(|_| Value::String(payload.clone())),
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }
        other => redacted(other),
    }
}

// ---- the derived, assembled form ------------------------------------------------------------------------------

/// Hard input byte cap for [`assemble`] before reading/redacting a stored reply.
const MAX_ASSEMBLE_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of tool calls retained during replay assembly/clipping.
const MAX_CLIPPED_TOOL_CALLS: usize = 64;
/// Maximum character length of clipped tool-call `id`, `name`, and `finish_reason`.
const MAX_CLIPPED_META_CHARS: usize = 256;

struct BoundedLenWriter {
    len: usize,
    limit: usize,
}

impl std::io::Write for BoundedLenWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.len.saturating_add(buf.len());
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "limit exceeded",
            ));
        }
        self.len = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fits_within<T: serde::Serialize>(value: &T, max_bytes: usize) -> bool {
    let mut writer = BoundedLenWriter {
        len: 0,
        limit: max_bytes,
    };
    serde_json::to_writer(&mut writer, value).is_ok()
}

#[derive(serde::Serialize)]
struct WrappedAssembled<'a> {
    replay_truncated: bool,
    replay_assembled: &'a Value,
}

/// The cut-body value with an assembled reply, redacted and serialized within `max_bytes`; `None` when the stored
/// reply cannot be read (the caller then keeps today's bare marker) or cannot be made to fit.
pub fn assemble(body: &Value, redact_keys: &[String], max_bytes: usize) -> Option<Value> {
    if is_cut(body) || !fits_within(body, MAX_ASSEMBLE_INPUT_BYTES) {
        return None;
    }
    let ReplyRead::Read(mut reply) = read_reply(body) else {
        return None;
    };
    let omitted_calls = reply.calls.len().saturating_sub(MAX_CLIPPED_TOOL_CALLS);
    if omitted_calls > 0 {
        reply.calls.truncate(MAX_CLIPPED_TOOL_CALLS);
        reply.clipped = true;
    }
    // Redact the whole strings first, so a secret split across deltas is matched once joined; clipping after it
    // can only remove text.
    let mut assembled = crate::redaction::redact_json(&assembled_value(&reply), redact_keys);
    if omitted_calls > 0 {
        assembled["clipped"] = Value::Bool(true);
        assembled["tool_calls_omitted"] = Value::from(omitted_calls);
    }
    let wrap = |assembled: Value| {
        let mut body = Map::new();
        body.insert(TRUNCATED_KEY.to_owned(), Value::Bool(true));
        body.insert(ASSEMBLED_KEY.to_owned(), assembled);
        Value::Object(body)
    };
    let fits_ref = |value: &Value| {
        fits_within(
            &WrappedAssembled {
                replay_truncated: true,
                replay_assembled: value,
            },
            max_bytes,
        )
    };
    if fits_ref(&assembled) {
        return Some(wrap(assembled));
    }
    let mut room = max_bytes / 2;
    while room >= 512 {
        let clipped = clip_assembled(&assembled, room);
        if fits_ref(&clipped) {
            return Some(wrap(clipped));
        }
        room /= 2;
    }
    None
}

fn assembled_value(reply: &Reply) -> Value {
    json!({
        "derived": DERIVED_NOTE,
        "streamed": reply.streamed,
        "events": reply.events,
        "incomplete": reply.incomplete,
        "reasoning": reply.reasoning,
        "text": reply.text,
        "tool_calls": reply.calls.iter().map(|call| json!({
            "id": call.id,
            "name": call.name,
            "arguments": call.args,
        })).collect::<Vec<_>>(),
        "finish_reason": reply.finish_reason,
        "usage": {
            "input": reply.usage.input,
            "cached": reply.usage.cached,
            "output": reply.usage.output,
            "reasoning": reply.usage.reasoning,
        },
        "clipped": false,
    })
}

/// Shortens the long strings and tool-call list/metadata of an assembled reply
/// to about `room` characters in all without cloning the unclipped `Value`, and
/// marks it clipped.
fn clip_assembled(assembled: &Value, room: usize) -> Value {
    let mut clipped = Map::with_capacity(11);
    for key in ["derived", "streamed", "events", "incomplete", "usage"] {
        if let Some(value) = assembled.get(key) {
            clipped.insert(key.to_owned(), value.clone());
        }
    }
    let existing_omitted = assembled
        .get("tool_calls_omitted")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let raw_calls = assembled.get("tool_calls").and_then(Value::as_array);
    let max_calls = (room / 128).clamp(1, MAX_CLIPPED_TOOL_CALLS);
    let keep_calls = raw_calls.map_or(0, |calls| calls.len().min(max_calls));
    let share = room / (2 + keep_calls).max(1);
    let meta_limit = (share / 2).clamp(MIN_PART, MAX_CLIPPED_META_CHARS);

    for key in ["text", "reasoning"] {
        if let Some(text) = assembled.get(key).and_then(Value::as_str) {
            clipped.insert(key.to_owned(), clip_string(text, share, 0));
        }
    }
    if let Some(reason) = assembled.get("finish_reason").and_then(Value::as_str) {
        clipped.insert(
            "finish_reason".to_owned(),
            Value::String(clip_text(reason, meta_limit)),
        );
    }

    let mut kept_calls = Vec::with_capacity(keep_calls);
    let mut omitted = existing_omitted;
    if let Some(calls) = raw_calls {
        omitted = omitted.saturating_add(calls.len().saturating_sub(keep_calls));
        let arg_limit = share.saturating_mul(4).max(MIN_PART * 16);
        for call in calls.iter().take(keep_calls) {
            let id = Value::String(clip_text(str_at(call, "id"), meta_limit));
            let name = Value::String(clip_text(str_at(call, "name"), meta_limit));
            let raw_args = call.get("arguments").unwrap_or(&Value::Null);
            let arguments = if fits_within(raw_args, share) {
                raw_args.clone()
            } else {
                // Clipped inside its own shape, never into a JSON text: member names stay members, so a key
                // configured later still masks its value when the reply is read (review #19497 finding 1). Arguments
                // whose names and punctuation alone outgrow the room several times over are left out.
                let clipped_args = clip_structure(raw_args, share, 0);
                if fits_within(&clipped_args, arg_limit) {
                    clipped_args
                } else {
                    Value::Null
                }
            };
            kept_calls.push(json!({
                "id": id,
                "name": name,
                "arguments": arguments,
            }));
        }
    }
    clipped.insert("tool_calls".to_owned(), Value::Array(kept_calls));
    if omitted > 0 {
        clipped.insert("tool_calls_omitted".to_owned(), Value::from(omitted));
    }
    clipped.insert("clipped".to_owned(), Value::Bool(true));
    Value::Object(clipped)
}

/// The least one clipped string or one kept member or item is given.
const MIN_PART: usize = 16;

/// How deep JSON documents held in strings are clipped inside their own shape; deeper ones are left out.
const EMBEDDED_CLIP_DEPTH: usize = 8;

/// What stands for a string left out by clipping.
const CLIPPED_OUT: &str = "…[clipped]";

/// Shortens the strings inside a JSON value to about `room` characters in all and keeps its shape. Member names are
/// never cut; members or items past the room are left out, and a shortened array says how many it left out.
/// `embedded` counts the JSON documents held in strings around this value.
fn clip_structure(value: &Value, room: usize, embedded: usize) -> Value {
    match value {
        Value::String(text) => clip_string(text, room, embedded),
        Value::Array(items) => {
            let keep = items.len().min((room / MIN_PART).max(1));
            let share = room / keep.max(1);
            let mut kept: Vec<Value> = items
                .iter()
                .take(keep)
                .map(|item| clip_structure(item, share, embedded))
                .collect();
            if keep < items.len() {
                kept.push(Value::String(format!(
                    "…[{} more clipped]",
                    items.len() - keep
                )));
            }
            Value::Array(kept)
        }
        Value::Object(members) => {
            let keep = members.len().min((room / MIN_PART).max(1));
            let share = room / keep.max(1);
            Value::Object(
                members
                    .iter()
                    .take(keep)
                    .map(|(name, item)| (name.clone(), clip_structure(item, share, embedded)))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

/// A string shortened to about `room` characters. Redaction reads a string that holds a JSON document as JSON, so
/// such a document is clipped inside its own shape and stays whole, keeping its member names for keys configured
/// later (review #19542). One nested too deep, or whose names alone outgrow the room, is left out.
fn clip_string(text: &str, room: usize, embedded: usize) -> Value {
    let room = room.max(MIN_PART);
    if text.chars().count() <= room {
        return Value::String(text.to_owned());
    }
    let trimmed = text.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        if embedded < EMBEDDED_CLIP_DEPTH
            && let Ok(document) =
                serde_json::to_string(&clip_structure(&parsed, room, embedded + 1))
            && document.len() <= room.saturating_mul(4)
        {
            return Value::String(document);
        }
        return Value::String(CLIPPED_OUT.to_owned());
    }
    Value::String(clip_text(text, room))
}

fn clip_text(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_owned();
    }
    let mut clipped: String = text.chars().take(limit).collect();
    clipped.push_str(" …[clipped]");
    clipped
}

/// Reads an assembled reply written by [`assemble`].
fn from_assembled(value: &Value) -> Option<Reply> {
    let object = value.as_object()?;
    let text_of = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let usage = &value["usage"];
    Some(Reply {
        reasoning: text_of("reasoning"),
        text: text_of("text"),
        calls: value["tool_calls"]
            .as_array()
            .map(|calls| {
                calls
                    .iter()
                    .map(|call| CallPart {
                        id: str_at(call, "id").to_owned(),
                        name: str_at(call, "name").to_owned(),
                        args: call.get("arguments").cloned().unwrap_or(Value::Null),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        finish_reason: text_of("finish_reason"),
        usage: Usage {
            input: number(usage, "input"),
            cached: number(usage, "cached"),
            output: number(usage, "output"),
            reasoning: number(usage, "reasoning"),
        },
        incomplete: object.get("incomplete").and_then(Value::as_bool) == Some(true),
        streamed: object.get("streamed").and_then(Value::as_bool) == Some(true),
        events: number(value, "events").unwrap_or(0) as usize,
        derived: true,
        clipped: object.get("clipped").and_then(Value::as_bool) == Some(true),
    })
}

// ---- shared helpers -------------------------------------------------------------------------------------------

/// Plain text of a content value: a string, or text parts of an array (OpenAI, Anthropic and Responses part shapes).
pub fn content_text(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| match part {
                Value::String(text) => Some(text.as_str()),
                Value::Object(part) => part
                    .get("text")
                    .and_then(Value::as_str)
                    .or_else(|| part.get("content").and_then(Value::as_str)),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

pub fn str_at<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// Tool arguments arrive as a JSON object or as JSON text; keep the text when it does not parse.
pub fn args_value(raw: &Value) -> Value {
    match raw {
        Value::String(text) => parse_args_text(text),
        other => other.clone(),
    }
}

pub fn parse_args_text(text: &str) -> Value {
    if text.trim().is_empty() {
        return Value::Object(Map::new());
    }
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
}

pub fn push_text(target: &mut String, text: &str) {
    if text.is_empty() {
        return;
    }
    if !target.is_empty() {
        target.push_str("\n\n");
    }
    target.push_str(text);
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

// ---- complete replies -----------------------------------------------------------------------------------------

/// A complete (non-streamed) reply object.
fn object_reply(body: &Value, reply: &mut Reply) -> bool {
    if let Some(choices) = body.get("choices").and_then(Value::as_array) {
        let choice = choices.first().cloned().unwrap_or(Value::Null);
        let message = &choice["message"];
        for key in ["reasoning_content", "reasoning"] {
            push_text(&mut reply.reasoning, str_at(message, key));
        }
        reply.text = content_text(&message["content"]);
        if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
            reply.calls = calls
                .iter()
                .map(|call| CallPart {
                    id: str_at(call, "id").to_owned(),
                    name: str_at(&call["function"], "name").to_owned(),
                    args: args_value(&call["function"]["arguments"]),
                })
                .collect();
        }
        // The legacy Chat form, which the proxy evaluates and returns as `message.function_call` (no call id).
        if let Some(function) = message.get("function_call").filter(|call| call.is_object()) {
            reply.calls.push(CallPart {
                id: String::new(),
                name: str_at(function, "name").to_owned(),
                args: args_value(&function["arguments"]),
            });
        }
        reply.finish_reason = str_at(&choice, "finish_reason").to_owned();
        reply.usage.merge(openai_usage(&body["usage"]));
        return true;
    }
    if body.get("type").and_then(Value::as_str) == Some("message")
        || body.get("stop_reason").is_some()
    {
        let blocks = body["content"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        for block in blocks {
            match str_at(block, "type") {
                "text" => push_text(&mut reply.text, str_at(block, "text")),
                "thinking" => push_text(&mut reply.reasoning, str_at(block, "thinking")),
                "tool_use" => reply.calls.push(CallPart {
                    id: str_at(block, "id").to_owned(),
                    name: str_at(block, "name").to_owned(),
                    args: block.get("input").cloned().unwrap_or(Value::Null),
                }),
                _ => {}
            }
        }
        reply.finish_reason = str_at(body, "stop_reason").to_owned();
        reply.usage.merge(anthropic_usage(&body["usage"]));
        return true;
    }
    if let Some(output) = body.get("output").and_then(Value::as_array) {
        for item in output {
            responses_output_item(item, reply);
        }
        reply.finish_reason = str_at(body, "status").to_owned();
        reply.usage.merge(responses_usage(&body["usage"]));
        return true;
    }
    if let Some(candidates) = body.get("candidates").and_then(Value::as_array) {
        gemini_chunk(candidates, body, reply);
        return true;
    }
    if body.get("message").is_some() && body.get("done").is_some() {
        ollama_chunk(body, reply);
        return true;
    }
    false
}

fn responses_output_item(item: &Value, reply: &mut Reply) {
    match str_at(item, "type") {
        "message" => push_text(&mut reply.text, &content_text(&item["content"])),
        "reasoning" => {
            // Readable summary or text only; `encrypted_content` is opaque and never read.
            let text = item
                .get("summary")
                .map(content_text)
                .filter(|text| !text.is_empty())
                .or_else(|| item.get("content").map(content_text))
                .unwrap_or_default();
            push_text(&mut reply.reasoning, &text);
        }
        kind @ ("function_call" | "custom_tool_call" | "local_shell_call") => {
            reply.calls.push(CallPart {
                id: str_at(item, "call_id").to_owned(),
                name: item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(kind)
                    .to_owned(),
                args: item
                    .get("arguments")
                    .or_else(|| item.get("input"))
                    .or_else(|| item.get("action"))
                    .map(args_value)
                    .unwrap_or(Value::Null),
            })
        }
        _ => {}
    }
}

fn openai_usage(usage: &Value) -> Usage {
    Usage {
        input: number(usage, "prompt_tokens"),
        cached: number(&usage["prompt_tokens_details"], "cached_tokens")
            .or_else(|| number(usage, "prompt_cache_hit_tokens")),
        output: number(usage, "completion_tokens"),
        reasoning: number(&usage["completion_tokens_details"], "reasoning_tokens"),
    }
}

fn anthropic_usage(usage: &Value) -> Usage {
    let read = number(usage, "cache_read_input_tokens");
    let created = number(usage, "cache_creation_input_tokens");
    Usage {
        // Anthropic counts cached input apart from `input_tokens`; the page shows the total sent.
        input: number(usage, "input_tokens").map(|input| {
            input
                .saturating_add(read.unwrap_or(0))
                .saturating_add(created.unwrap_or(0))
        }),
        cached: read,
        output: number(usage, "output_tokens"),
        reasoning: None,
    }
}

fn responses_usage(usage: &Value) -> Usage {
    Usage {
        input: number(usage, "input_tokens"),
        cached: number(&usage["input_tokens_details"], "cached_tokens"),
        output: number(usage, "output_tokens"),
        reasoning: number(&usage["output_tokens_details"], "reasoning_tokens"),
    }
}

fn gemini_usage(usage: &Value) -> Usage {
    Usage {
        input: number(usage, "promptTokenCount"),
        cached: number(usage, "cachedContentTokenCount"),
        output: number(usage, "candidatesTokenCount")
            .map(|output| output.saturating_add(number(usage, "thoughtsTokenCount").unwrap_or(0))),
        reasoning: number(usage, "thoughtsTokenCount"),
    }
}

fn gemini_chunk(candidates: &[Value], chunk: &Value, reply: &mut Reply) {
    if let Some(candidate) = candidates.first() {
        let parts = candidate["content"]["parts"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        for part in parts {
            // `thoughtSignature` is opaque and never read.
            if let Some(call) = part.get("functionCall") {
                reply.calls.push(CallPart {
                    id: str_at(call, "id").to_owned(),
                    name: str_at(call, "name").to_owned(),
                    args: call.get("args").cloned().unwrap_or(Value::Null),
                });
            } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                if part.get("thought").and_then(Value::as_bool) == Some(true) {
                    reply.reasoning.push_str(text);
                } else {
                    reply.text.push_str(text);
                }
            }
        }
        if let Some(reason) = candidate.get("finishReason").and_then(Value::as_str) {
            reply.finish_reason = reason.to_owned();
        }
    }
    if let Some(usage) = chunk.get("usageMetadata") {
        reply.usage.merge(gemini_usage(usage));
    }
}

fn ollama_chunk(chunk: &Value, reply: &mut Reply) {
    let message = &chunk["message"];
    reply.text.push_str(str_at(message, "content"));
    reply.reasoning.push_str(str_at(message, "thinking"));
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        reply.calls.extend(calls.iter().map(|call| CallPart {
            id: str_at(call, "id").to_owned(),
            name: str_at(&call["function"], "name").to_owned(),
            args: args_value(&call["function"]["arguments"]),
        }));
    }
    if chunk.get("done").and_then(Value::as_bool) == Some(true) {
        reply.finish_reason = chunk
            .get("done_reason")
            .and_then(Value::as_str)
            .unwrap_or("stop")
            .to_owned();
        reply.usage.merge(Usage {
            input: number(chunk, "prompt_eval_count"),
            cached: None,
            output: number(chunk, "eval_count"),
            reasoning: None,
        });
    }
}

// ---- streams --------------------------------------------------------------------------------------------------

/// Tool calls streamed in pieces, keyed by the index the stream gives them.
#[derive(Default)]
struct PartialCalls(Vec<(u64, CallPart, String)>);

impl PartialCalls {
    fn entry(&mut self, key: u64) -> &mut (u64, CallPart, String) {
        if let Some(position) = self.0.iter().position(|(index, _, _)| *index == key) {
            return &mut self.0[position];
        }
        self.0.push((key, CallPart::default(), String::new()));
        let last = self.0.len() - 1;
        &mut self.0[last]
    }

    fn finish(self, reply: &mut Reply) {
        for (_, mut call, text) in self.0 {
            if call.args.is_null() {
                call.args = parse_args_text(&text);
            }
            reply.calls.push(call);
        }
    }
}

/// The data of each server-sent event, framed as the proxy's `stream_sse::parse_sse` frames it (review #19411
/// finding 6): events end at a blank line, an event's `data:` lines are joined with newlines (one leading space
/// stripped from each), and an event without data is skipped. JSON spread over several data lines reads whole.
pub(crate) fn sse_payloads(text: &str) -> Vec<String> {
    let mut payloads = Vec::new();
    let mut data: Vec<&str> = Vec::new();
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !data.is_empty() {
                payloads.push(data.join("\n"));
                data.clear();
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if !data.is_empty() {
        payloads.push(data.join("\n"));
    }
    payloads
}

fn stream_reply(text: &str) -> ReplyRead {
    let mut reply = Reply {
        streamed: true,
        ..Reply::default()
    };
    let has_sse = text.lines().any(|line| line.starts_with("data:"));
    let payloads = if has_sse {
        sse_payloads(text)
    } else {
        text.lines().map(str::to_owned).collect()
    };
    let mut partial = PartialCalls::default();
    let mut ended = false;
    let mut unparsable = 0usize;
    let mut known = 0usize;
    // Responses API: the final event carries the whole answer; prefer it to the pieces.
    let mut completed: Option<Value> = None;
    for payload in &payloads {
        let payload = payload.trim();
        if payload.is_empty() {
            continue;
        }
        if payload == "[DONE]" {
            ended = true;
            continue;
        }
        let Ok(event) = serde_json::from_str::<Value>(payload) else {
            unparsable += 1;
            continue;
        };
        reply.events += 1;
        if let Some(choices) = event.get("choices").and_then(Value::as_array) {
            known += 1;
            openai_chunk(choices, &event, &mut reply, &mut partial);
        } else if let Some(kind) = event.get("type").and_then(Value::as_str) {
            let (recognized, is_end) = if kind.starts_with("response.") {
                responses_event(kind, &event, &mut reply, &mut partial, &mut completed)
            } else {
                anthropic_event(kind, &event, &mut reply, &mut partial)
            };
            if recognized {
                known += 1;
            }
            ended |= is_end;
        } else if let Some(candidates) = event.get("candidates").and_then(Value::as_array) {
            known += 1;
            gemini_chunk(candidates, &event, &mut reply);
            ended |= !reply.finish_reason.is_empty();
        } else if event.get("message").is_some() && event.get("done").is_some() {
            known += 1;
            ollama_chunk(&event, &mut reply);
            ended |= event.get("done").and_then(Value::as_bool) == Some(true);
        }
    }
    partial.finish(&mut reply);
    if let Some(response) = completed {
        let mut whole = Reply::default();
        if object_reply(&response, &mut whole)
            && (!whole.text.is_empty() || !whole.calls.is_empty() || !whole.reasoning.is_empty())
        {
            reply.text = whole.text;
            reply.reasoning = whole.reasoning;
            reply.calls = whole.calls;
        }
        reply.usage.merge(whole.usage);
        reply.finish_reason = whole.finish_reason;
        ended = true;
    }
    if known == 0 {
        return ReplyRead::Unreadable;
    }
    if !ended && !reply.finish_reason.is_empty() {
        // OpenAI-style streams without the [DONE] line still end with a finish reason.
        ended = true;
    }
    reply.incomplete = !ended || unparsable > 0;
    ReplyRead::Read(reply)
}

fn openai_chunk(choices: &[Value], chunk: &Value, reply: &mut Reply, partial: &mut PartialCalls) {
    if let Some(choice) = choices.first() {
        let delta = &choice["delta"];
        for key in ["reasoning_content", "reasoning"] {
            reply.reasoning.push_str(str_at(delta, key));
        }
        reply.text.push_str(&content_text(&delta["content"]));
        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            for (position, call) in calls.iter().enumerate() {
                let key = number(call, "index").unwrap_or(position as u64);
                let (_, part, text) = partial.entry(key);
                if let Some(id) = call
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                {
                    part.id = id.to_owned();
                }
                if let Some(name) = call["function"].get("name").and_then(Value::as_str) {
                    part.name.push_str(name);
                }
                match &call["function"]["arguments"] {
                    Value::String(piece) => text.push_str(piece),
                    Value::Object(_) => part.args = call["function"]["arguments"].clone(),
                    _ => {}
                }
            }
        }
        // The legacy Chat form streams `delta.function_call` fragments; they gather in their own slot.
        if let Some(function) = delta.get("function_call").filter(|call| call.is_object()) {
            let (_, part, text) = partial.entry(LEGACY_CALL_SLOT);
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                part.name.push_str(name);
            }
            match &function["arguments"] {
                Value::String(piece) => text.push_str(piece),
                Value::Object(_) => part.args = function["arguments"].clone(),
                _ => {}
            }
        }
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            reply.finish_reason = reason.to_owned();
        }
    }
    if chunk.get("usage").is_some_and(Value::is_object) {
        reply.usage.merge(openai_usage(&chunk["usage"]));
    }
}

/// The partial-call slot of a streamed legacy `delta.function_call`, apart from every `tool_calls` index.
const LEGACY_CALL_SLOT: u64 = u64::MAX;

/// Returns `(recognized, ended)`. `signature_delta` and redacted thinking are
/// opaque and never read; unknown event types return `(false, false)` so raw
/// search fallback is preserved.
fn anthropic_event(
    kind: &str,
    event: &Value,
    reply: &mut Reply,
    partial: &mut PartialCalls,
) -> (bool, bool) {
    match kind {
        "message_start" => reply
            .usage
            .merge(anthropic_usage(&event["message"]["usage"])),
        "content_block_start" => {
            let block = &event["content_block"];
            let index = number(event, "index").unwrap_or(0);
            match str_at(block, "type") {
                "tool_use" => {
                    let (_, part, _) = partial.entry(index);
                    part.id = str_at(block, "id").to_owned();
                    part.name = str_at(block, "name").to_owned();
                }
                "text" => reply.text.push_str(str_at(block, "text")),
                "thinking" => reply.reasoning.push_str(str_at(block, "thinking")),
                _ => {}
            }
        }
        "content_block_delta" => {
            let delta = &event["delta"];
            match str_at(delta, "type") {
                "text_delta" => reply.text.push_str(str_at(delta, "text")),
                "thinking_delta" => reply.reasoning.push_str(str_at(delta, "thinking")),
                "input_json_delta" => {
                    let index = number(event, "index").unwrap_or(0);
                    partial
                        .entry(index)
                        .2
                        .push_str(str_at(delta, "partial_json"));
                }
                _ => {}
            }
        }
        "content_block_stop" | "ping" => {}
        "message_delta" => {
            if let Some(reason) = event["delta"].get("stop_reason").and_then(Value::as_str) {
                reply.finish_reason = reason.to_owned();
            }
            let usage = &event["usage"];
            if let Some(output) = number(usage, "output_tokens") {
                reply.usage.output = Some(output);
            }
        }
        "message_stop" => return (true, true),
        _ => return (false, false),
    }
    (true, false)
}

/// Returns `(recognized, ended)`. Unknown event types return `(false, false)`
/// so raw search fallback is preserved.
fn responses_event(
    kind: &str,
    event: &Value,
    reply: &mut Reply,
    partial: &mut PartialCalls,
    completed: &mut Option<Value>,
) -> (bool, bool) {
    match kind {
        "response.output_text.delta" => reply.text.push_str(str_at(event, "delta")),
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            reply.reasoning.push_str(str_at(event, "delta"));
        }
        "response.output_item.added" | "response.output_item.done" => {
            let item = &event["item"];
            let kind = str_at(item, "type");
            if matches!(
                kind,
                "function_call" | "custom_tool_call" | "local_shell_call"
            ) {
                let index = number(event, "output_index").unwrap_or(0);
                let (_, part, text) = partial.entry(index);
                part.id = str_at(item, "call_id").to_owned();
                part.name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(kind)
                    .to_owned();
                if let Some(arguments) = item
                    .get("arguments")
                    .or_else(|| item.get("input"))
                    .and_then(Value::as_str)
                    && !arguments.is_empty()
                {
                    *text = arguments.to_owned();
                }
            }
        }
        "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
            let index = number(event, "output_index").unwrap_or(0);
            partial.entry(index).2.push_str(str_at(event, "delta"));
        }
        "response.created"
        | "response.in_progress"
        | "response.content_part.added"
        | "response.content_part.done"
        | "response.output_text.done"
        | "response.function_call_arguments.done"
        | "response.reasoning_summary_part.added"
        | "response.reasoning_summary_part.done"
        | "response.reasoning_summary_text.done"
        | "response.reasoning_text.done"
        | "response.custom_tool_call_input.done" => {}
        "response.completed" | "response.incomplete" | "response.failed" => {
            *completed = Some(event["response"].clone());
            return (true, true);
        }
        _ => return (false, false),
    }
    (true, false)
}

#[cfg(test)]
mod tests;
