use std::borrow::Cow;

use mw_core::types::ProviderFormat;
use serde_json::{Value, json};

use crate::providers::parse_json_value_checking_tool_dups;
use crate::stream_sse::parse_sse;
use crate::streaming::{
    BufferedToolChunk, LEGACY_FUNCTION_CALL_INDEX, ProviderStreamEvent, StreamToolUpdate,
    anthropic_tool_delta, anthropic_tool_start, bedrock_converse_tool_delta,
    bedrock_converse_tool_start, bedrock_tool_delta, bedrock_tool_start, gemini_tool_delta,
    mcp_tool_delta, openai_function_call_delta, openai_text_delta, openai_tool_delta,
};

/// Parse a complete SSE event for the selected provider format.
pub fn parse_stream_event(format: ProviderFormat, raw_event: &[u8]) -> ProviderStreamEvent {
    match format {
        ProviderFormat::OpenAI => parse_openai_stream_event(raw_event),
        ProviderFormat::OpenAIResponses => parse_openai_responses_stream_event(raw_event),
        ProviderFormat::Anthropic => parse_anthropic_stream_event(raw_event),
        ProviderFormat::Gemini => parse_gemini_stream_event(raw_event),
        ProviderFormat::Bedrock => parse_bedrock_stream_event(raw_event),
        ProviderFormat::Mcp => parse_mcp_stream_event(raw_event),
        ProviderFormat::Ollama => parse_ollama_stream_event(raw_event),
    }
}

/// Decode JSON string escapes (`\uXXXX` including UTF-16 surrogate pairs and
/// simple escapes) for tool-indicator scanning on malformed SSE frames.
/// Returns `(decoded, had_invalid_unicode_escape)`.
fn decode_json_escapes_for_indicator_scan(data: &str) -> (Cow<'_, str>, bool) {
    if !data.as_bytes().contains(&b'\\') {
        return (Cow::Borrowed(data), false);
    }
    let bytes = data.as_bytes();
    let mut out = String::with_capacity(data.len());
    let mut invalid_unicode = false;
    let mut i = 0;

    fn parse_hex4(bytes: &[u8], start: usize) -> Option<u16> {
        let slice = bytes.get(start..start + 4)?;
        let s = std::str::from_utf8(slice).ok()?;
        u16::from_str_radix(s, 16).ok()
    }

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'u' => {
                    if let Some(first) = parse_hex4(bytes, i + 2) {
                        i += 6;
                        if (0xD800..=0xDBFF).contains(&first)
                            && bytes.get(i..i + 2) == Some(b"\\u")
                            && let Some(second) = parse_hex4(bytes, i + 2)
                            && (0xDC00..=0xDFFF).contains(&second)
                        {
                            let code = 0x10000
                                + (((first as u32) - 0xD800) << 10)
                                + ((second as u32) - 0xDC00);
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i += 6;
                                continue;
                            }
                            invalid_unicode = true;
                            i += 6;
                            continue;
                        }
                        if let Some(ch) = char::from_u32(first as u32) {
                            out.push(ch);
                        } else {
                            invalid_unicode = true;
                        }
                        continue;
                    }
                    invalid_unicode = true;
                    out.push_str("\\u");
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                b'/' => {
                    out.push('/');
                    i += 2;
                    continue;
                }
                b'b' => {
                    out.push('\u{0008}');
                    i += 2;
                    continue;
                }
                b'f' => {
                    out.push('\u{000C}');
                    i += 2;
                    continue;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = data[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    (Cow::Owned(out), invalid_unicode)
}

/// True when raw malformed/truncated SSE JSON text mentions any provider
/// tool-call wire shape (raw or after `\uXXXX`/JSON-escape decoding), or
/// contains a truncated/invalid `\u` escape inside a JSON frame; prevents
/// truncated JSON smuggling through lenient downstream decoders.
pub(crate) fn raw_data_contains_tool_indicator(data: &str) -> bool {
    const INDICATORS: &[&str] = &[
        "functionCall",
        "function_call",
        "tool_calls",
        "tool_use",
        "server_tool_use",
        "mcp_tool_use",
        "toolUse",
        "tool_call",
        "custom_tool_call",
        "local_shell_call",
        "shell_call",
        "apply_patch_call",
        "computer_call",
        "tool_search_call",
        "input_json_delta",
        "inputJsonDelta",
        "function_call_arguments",
        "custom_tool_call_input",
    ];
    if INDICATORS.iter().any(|needle| data.contains(needle)) {
        return true;
    }
    let (decoded, invalid_unicode) = decode_json_escapes_for_indicator_scan(data);
    if invalid_unicode && data.trim_start().starts_with(['{', '[']) {
        return true;
    }
    if matches!(decoded, Cow::Owned(_)) {
        return INDICATORS.iter().any(|needle| decoded.contains(needle));
    }
    false
}

/// True when raw malformed/truncated SSE JSON text mentions terminal, finish,
/// refusal, or error indicators (raw or after `\uXXXX`/JSON-escape decoding).
pub(crate) fn raw_data_contains_terminal_or_refusal_indicator(data: &str) -> bool {
    const TERMINAL_INDICATORS: &[&str] = &[
        "finish_reason",
        "finishReason",
        "stop_reason",
        "stopReason",
        "refusal",
        "content_filter",
        "incomplete_details",
        "response.failed",
        "response.incomplete",
        "response.completed",
        "response.cancelled",
        "message_delta",
        "message_stop",
        "\"error\"",
    ];
    if TERMINAL_INDICATORS
        .iter()
        .any(|needle| data.contains(needle))
    {
        return true;
    }
    let (decoded, _) = decode_json_escapes_for_indicator_scan(data);
    if matches!(decoded, Cow::Owned(_)) {
        return TERMINAL_INDICATORS
            .iter()
            .any(|needle| decoded.contains(needle));
    }
    false
}

/// True when an SSE `data` payload that failed strict JSON parsing is a
/// malformed non-heartbeat JSON frame (rather than a benign keepalive token).
pub(crate) fn is_malformed_non_heartbeat_json_frame(data: &str) -> bool {
    let trimmed = data.trim();
    if trimmed.is_empty()
        || trimmed == "[DONE]"
        || trimmed.eq_ignore_ascii_case("keepalive")
        || trimmed.eq_ignore_ascii_case("ping")
        || trimmed.eq_ignore_ascii_case("heartbeat")
    {
        return false;
    }
    trimmed.starts_with(['{', '['])
        || raw_data_contains_tool_indicator(trimmed)
        || raw_data_contains_terminal_or_refusal_indicator(trimmed)
}

/// Parse one closed SSE `data` payload with strict duplicate-key checking.
///
/// - Valid JSON that violates duplicate-key / case-folded action-key rules
///   fails closed immediately as `ProviderStreamEvent::ProtocolError`.
/// - Malformed/truncated JSON that contains tool-call indicators or
///   finish/refusal/terminal/error indicators also fails closed immediately
///   instead of falling back to raw `Passthrough`.
/// - Benign non-JSON heartbeats (e.g. `data: not-json`) remain `Passthrough`.
fn parse_sse_json_or_event(data: &str) -> Result<Value, ProviderStreamEvent> {
    match parse_json_value_checking_tool_dups(data) {
        Ok(value) => Ok(value),
        Err(err) => {
            if serde_json::from_str::<Value>(data).is_ok() {
                return Err(ProviderStreamEvent::ProtocolError {
                    code: "duplicate_json_key_sse_frame",
                    message: format!("upstream SSE frame rejected by strict JSON check: {err}"),
                });
            }
            if raw_data_contains_tool_indicator(data) {
                return Err(ProviderStreamEvent::ProtocolError {
                    code: "malformed_tool_json_sse_frame",
                    message: format!(
                        "upstream SSE frame contained malformed JSON with tool-call syntax: {err}"
                    ),
                });
            }
            if raw_data_contains_terminal_or_refusal_indicator(data) {
                return Err(ProviderStreamEvent::ProtocolError {
                    code: "malformed_terminal_json_sse_frame",
                    message: format!(
                        "upstream SSE frame contained malformed JSON with terminal/refusal syntax: {err}"
                    ),
                });
            }
            Err(ProviderStreamEvent::Passthrough)
        }
    }
}

// ---------------------------------------------------------------------------
// OpenAI
// ---------------------------------------------------------------------------

fn parse_openai_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let data = sse.data.trim();
    if data == "[DONE]" {
        return ProviderStreamEvent::EndOfMessage;
    }

    let value = match parse_sse_json_or_event(data) {
        Ok(value) => value,
        Err(event) => return event,
    };
    let Some(choice) = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
    else {
        return ProviderStreamEvent::Passthrough;
    };

    let mut chunks = choice
        .pointer("/delta/tool_calls")
        .and_then(Value::as_array)
        .map(|calls| openai_tool_chunks(calls))
        .unwrap_or_default();
    // The legacy functions API streams one call per choice as
    // `delta.function_call`; legacy clients still execute it.
    if let Some(legacy) = choice
        .pointer("/delta/function_call")
        .and_then(openai_legacy_function_call_chunk)
    {
        chunks.push(legacy);
    }
    if !chunks.is_empty() {
        let mut forward = Vec::new();
        if let Some(content) = choice.pointer("/delta/content").and_then(Value::as_str) {
            forward.push(openai_text_delta(content));
        }
        // Mistral streams the last call, the finish reason and the usage in
        // one chunk. Its terminal part becomes its own frame, as a provider
        // that splits them sends it after the tool deltas.
        let finalize = openai_choice_finishes(choice);
        if let Some(terminal) =
            openai_terminal_after_tool_chunks(raw_event, sse.event.as_deref(), &value, finalize)
        {
            return ProviderStreamEvent::ToolCallChunksThenTerminal {
                forward,
                tool_chunks: chunks,
                terminal,
                finalize,
            };
        }
        if forward.is_empty() {
            return ProviderStreamEvent::ToolCallChunks(chunks);
        }
        return ProviderStreamEvent::Split {
            forward,
            tool_chunks: chunks,
        };
    }

    if openai_choice_finishes(choice) {
        return ProviderStreamEvent::FinalizeAllToolCalls;
    }

    ProviderStreamEvent::Passthrough
}

/// Whether a Chat choice carries a finish reason.
fn openai_choice_finishes(choice: &Value) -> bool {
    let finish_reason = choice
        .get("finish_reason")
        .or_else(|| choice.get("finishReason"));
    matches!(finish_reason, Some(value) if !value.is_null())
}

/// The terminal part of a Chat chunk that also streams tool calls: the same
/// chunk with an empty `choices[0].delta`, keeping its finish reason, usage
/// and every other field. `None` when the chunk carries neither a finish
/// reason nor a usage object (`"usage": null` counts as none), so ordinary
/// tool deltas parse as before.
fn openai_terminal_after_tool_chunks(
    raw_event: &[u8],
    event: Option<&str>,
    value: &Value,
    finishes: bool,
) -> Option<Vec<u8>> {
    if !finishes && !value.get("usage").is_some_and(Value::is_object) {
        return None;
    }
    let mut terminal = value.clone();
    let choices = terminal.get_mut("choices").and_then(Value::as_array_mut)?;
    choices.first().and_then(Value::as_object)?;
    // Every choice's delta is emptied, not only the inspected first one: the
    // terminal is forwarded without judgement, so it must carry no content or
    // tool payload of any choice (the split shape's terminal carries none).
    for choice in choices.iter_mut() {
        if let Some(choice) = choice.as_object_mut() {
            choice.insert("delta".into(), json!({}));
        }
    }
    Some(reframe_sse_event(raw_event, event, &terminal))
}

fn openai_tool_chunks(calls: &[Value]) -> Vec<BufferedToolChunk> {
    calls
        .iter()
        .enumerate()
        .map(|(position, call)| openai_tool_chunk(position, call))
        .collect()
}

fn openai_tool_chunk(position: usize, call: &Value) -> BufferedToolChunk {
    let function = call.get("function");
    let thought_signature = call
        .pointer("/extra_content/google/thought_signature")
        .or_else(|| call.get("thoughtSignature"))
        .or_else(|| call.get("thought_signature"))
        .and_then(Value::as_str)
        .map(String::from);
    let update = StreamToolUpdate {
        index: call
            .get("index")
            .and_then(Value::as_u64)
            .map(|index| index as usize)
            .unwrap_or(position),
        call_id: call.get("id").and_then(Value::as_str).map(String::from),
        name: function
            .and_then(|function| function.get("name"))
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: function
            .and_then(|function| function.get("arguments"))
            .and_then(Value::as_str)
            .map(String::from),
        initial_arguments: function
            .and_then(|function| function.get("arguments"))
            .filter(|v| !v.is_string() && !v.is_null())
            .cloned(),
        thought_signature,
        ..Default::default()
    };
    BufferedToolChunk {
        raw: openai_tool_delta_with_call_extensions(&update, call),
        update,
    }
}

/// One legacy `delta.function_call` fragment. It accumulates in its own
/// reserved slot (it carries no `index`) and is released in its own shape.
fn openai_legacy_function_call_chunk(function_call: &Value) -> Option<BufferedToolChunk> {
    let function_call = function_call.as_object()?;
    let update = StreamToolUpdate {
        index: LEGACY_FUNCTION_CALL_INDEX,
        legacy_function_call: true,
        name: function_call
            .get("name")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: function_call
            .get("arguments")
            .and_then(Value::as_str)
            .map(String::from),
        ..Default::default()
    };
    Some(BufferedToolChunk {
        raw: openai_function_call_delta(&update),
        update,
    })
}

/// Chat text that announces a removed, unevaluated tool call.
pub(crate) const UNEVALUATED_TOOL_SHAPE_NOTICE: &str = "[ModelWarden] removed a tool call that could not be safety-checked (it was outside the first choice or in a non-standard position).";

/// Gemini text part that announces a removed, unevaluated `functionCall`.
pub(crate) const UNEVALUATED_GEMINI_TOOL_NOTICE: &str = "[ModelWarden] removed a tool call that could not be safety-checked (it was in a response position ModelWarden does not evaluate).";

/// Remove Chat Completions tool data that the safety pipeline does not
/// evaluate: tool data in `choices[1..]`, and the container a client does not
/// read for this transport (`message` inside a streamed chunk, `delta` in a
/// buffered completion). Only `choices[0]` of the read container is evaluated,
/// so anything else is withheld rather than forwarded unchecked. Returns
/// whether anything was removed.
pub(crate) fn remove_unevaluated_chat_tool_shapes(value: &mut Value, streamed: bool) -> bool {
    let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut removed_any = false;
    for (position, choice) in choices.iter_mut().enumerate() {
        let mut removed_here = false;
        for container in ["delta", "message"] {
            let evaluated = position == 0 && (container == "delta") == streamed;
            if evaluated {
                continue;
            }
            if let Some(object) = choice.get_mut(container).and_then(Value::as_object_mut) {
                removed_here |= object.remove("tool_calls").is_some();
                removed_here |= object.remove("function_call").is_some();
            }
        }
        if removed_here && !streamed && position > 0 {
            disarm_buffered_chat_choice(choice);
        }
        removed_any |= removed_here;
    }
    removed_any
}

/// A buffered alternative choice whose tool calls were removed ends as text
/// carrying the notice, not as a tool turn without tool calls.
fn disarm_buffered_chat_choice(choice: &mut Value) {
    let Some(choice) = choice.as_object_mut() else {
        return;
    };
    for key in ["finish_reason", "finishReason"] {
        if matches!(
            choice.get(key).and_then(Value::as_str),
            Some("tool_calls" | "function_call")
        ) {
            choice.insert(key.into(), json!("stop"));
        }
    }
    let Some(message) = choice.get_mut("message").and_then(Value::as_object_mut) else {
        return;
    };
    match message.get_mut("content") {
        Some(Value::String(text)) if !text.is_empty() => {
            text.push_str("\n\n");
            text.push_str(UNEVALUATED_TOOL_SHAPE_NOTICE);
        }
        Some(Value::Array(parts)) => {
            parts.push(json!({"type": "text", "text": UNEVALUATED_TOOL_SHAPE_NOTICE}));
        }
        _ => {
            message.insert("content".into(), json!(UNEVALUATED_TOOL_SHAPE_NOTICE));
        }
    }
}

/// Streamed form of [`remove_unevaluated_chat_tool_shapes`] for one complete
/// SSE event. Events without such data are returned byte-identically.
pub(crate) fn remove_unevaluated_chat_stream_tool_shapes(raw_event: Vec<u8>) -> (Vec<u8>, bool) {
    // Ordinary text frames carry neither key; skip the JSON parse for them.
    if !may_mention(&raw_event, &[b"tool_calls", b"function_call"]) {
        return (raw_event, false);
    }
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, false);
    };
    let Ok(mut value) = serde_json::from_str::<Value>(sse.data.trim()) else {
        return (raw_event, false);
    };
    if !remove_unevaluated_chat_tool_shapes(&mut value, true) {
        return (raw_event, false);
    }
    (
        reframe_sse_event(&raw_event, sse.event.as_deref(), &value),
        true,
    )
}

/// Anthropic event types that govern tool execution, content blocks, or stream
/// lifecycle. Disagreements between `sse.event` and `data.type` involving any
/// of these are rewritten so `data.type` is strictly authoritative (or fail
/// closed on error conflicts).
fn anthropic_type_is_relevant(name: &str) -> bool {
    matches!(
        name,
        "message_start"
            | "message_delta"
            | "message_stop"
            | "content_block_start"
            | "content_block_delta"
            | "content_block_stop"
            | "error"
            | "ping"
    )
}

fn is_anthropic_tool_block(block: &Value) -> bool {
    matches!(
        block.get("type").and_then(Value::as_str),
        Some("tool_use" | "server_tool_use" | "mcp_tool_use")
    )
}

/// Sanitize an Anthropic SSE event:
/// 1. Make JSON `data.type` strictly authoritative over `sse.event`.
///    - If `sse.event` and `data.type` disagree and either is `"error"`, return
///      `Err(...)` so the pipeline fails closed.
///    - If they disagree and either is an operational/terminal Anthropic event,
///      rewrite `event:` to match `data.type` and strip any `content_block`
///      tool payload when `data.type != "content_block_start"`.
/// 2. Remove tool blocks (`tool_use`, `server_tool_use`, `mcp_tool_use`) from
///    `message_start` snapshots (which are not evaluated via `content_block_*`).
pub(crate) fn sanitize_anthropic_stream_event(
    raw_event: Vec<u8>,
) -> Result<(Vec<u8>, bool), String> {
    let Some(sse) = parse_sse(&raw_event) else {
        return Ok((raw_event, false));
    };
    let fast_skip = sse.event.is_none()
        && !may_mention(
            &raw_event,
            &[
                b"tool_use",
                b"server_tool_use",
                b"mcp_tool_use",
                b"message_start",
            ],
        );
    if fast_skip {
        return Ok((raw_event, false));
    }
    let Ok(mut value) = parse_json_value_checking_tool_dups(sse.data.trim()) else {
        return Ok((raw_event, false));
    };
    let event = sse.event.as_deref();
    let data_type = value.get("type").and_then(Value::as_str).map(String::from);
    let renamed = match (event, data_type.as_deref()) {
        (Some(ev), Some(dt)) => {
            if ev != dt && (ev == "error" || dt == "error") {
                return Err(format!(
                    "Anthropic SSE event line {ev:?} disagreed with JSON data.type {dt:?}"
                ));
            }
            ev != dt && (anthropic_type_is_relevant(ev) || anthropic_type_is_relevant(dt))
        }
        _ => false,
    };
    let effective = data_type.as_deref().or(event);
    let mut removed_tools = false;
    if effective == Some("message_start")
        && let Some(content) = value
            .pointer_mut("/message/content")
            .and_then(Value::as_array_mut)
    {
        let before = content.len();
        content.retain(|block| !is_anthropic_tool_block(block));
        removed_tools |= content.len() != before;
    }
    if renamed && effective != Some("content_block_start") {
        if value
            .get("content_block")
            .is_some_and(is_anthropic_tool_block)
            && let Some(obj) = value.as_object_mut()
        {
            obj.remove("content_block");
            removed_tools = true;
        }
        if let Some(content) = value
            .pointer_mut("/message/content")
            .and_then(Value::as_array_mut)
        {
            let before = content.len();
            content.retain(|block| !is_anthropic_tool_block(block));
            removed_tools |= content.len() != before;
        }
    }
    if !removed_tools && !renamed {
        return Ok((raw_event, false));
    }
    let event_name = if renamed {
        data_type
            .as_deref()
            .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()))
    } else {
        event
    };
    Ok((
        reframe_sse_event(&raw_event, event_name, &value),
        removed_tools,
    ))
}

/// Remove client-executable and server/MCP tool blocks (`tool_use`,
/// `server_tool_use`, `mcp_tool_use`) from an Anthropic `message_start`
/// snapshot. Kept as a thin wrapper over [`sanitize_anthropic_stream_event`].
#[allow(dead_code)]
pub(crate) fn remove_unevaluated_anthropic_stream_tool_shapes(
    raw_event: Vec<u8>,
) -> (Vec<u8>, bool) {
    sanitize_anthropic_stream_event(raw_event.clone()).unwrap_or((raw_event, false))
}

/// Strip unevaluated tool payloads from Bedrock SSE streams (e.g. tool blocks
/// smuggled in `message_start` / `messageStart` or full `output.message.content`
/// / top-level `content` arrays instead of streamed `content_block_*` /
/// `contentBlock*` frames).
pub(crate) fn remove_unevaluated_bedrock_stream_tool_shapes(raw_event: Vec<u8>) -> (Vec<u8>, bool) {
    if !may_mention(
        &raw_event,
        &[
            b"toolUse",
            b"tool_use",
            b"tool_calls",
            b"function_call",
            b"functionCall",
        ],
    ) {
        return (raw_event, false);
    }
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, false);
    };
    let Ok(mut value) = parse_json_value_checking_tool_dups(sse.data.trim()) else {
        return (raw_event, false);
    };
    let mut removed = false;
    removed |= remove_unevaluated_chat_tool_shapes(&mut value, false);
    removed |= remove_unevaluated_chat_tool_shapes(&mut value, true);
    removed |= remove_unevaluated_gemini_tool_shapes(&mut value, false, false);
    for pointer in ["/output/message/content", "/message/content", "/content"] {
        if let Some(blocks) = value.pointer_mut(pointer).and_then(Value::as_array_mut) {
            let before = blocks.len();
            blocks.retain(|block| {
                block.get("toolUse").is_none()
                    && block.get("tool_use").is_none()
                    && !is_anthropic_tool_block(block)
            });
            removed |= blocks.len() != before;
        }
    }
    if !removed {
        return (raw_event, false);
    }
    (
        reframe_sse_event(&raw_event, sse.event.as_deref(), &value),
        true,
    )
}

/// Strip unevaluated tool shapes from an Ollama SSE stream: `parse_ollama_stream_event`
/// evaluates `/message/tool_calls` only, so Chat `choices[*]` or Gemini
/// `candidates[*]` tool shapes in an Ollama stream are stripped.
pub(crate) fn remove_unevaluated_ollama_stream_tool_shapes(raw_event: Vec<u8>) -> (Vec<u8>, bool) {
    if !may_mention(
        &raw_event,
        &[b"choices", b"candidates", b"functionCall", b"function_call"],
    ) {
        return (raw_event, false);
    }
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, false);
    };
    let Ok(mut value) = parse_json_value_checking_tool_dups(sse.data.trim()) else {
        return (raw_event, false);
    };
    let mut removed = false;
    if let Some(choices) = value.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices.iter_mut() {
            for container in ["delta", "message"] {
                if let Some(obj) = choice.get_mut(container).and_then(Value::as_object_mut) {
                    removed |= obj.remove("tool_calls").is_some();
                    removed |= obj.remove("function_call").is_some();
                }
            }
        }
    }
    removed |= remove_unevaluated_gemini_tool_shapes(&mut value, false, false);
    if !removed {
        return (raw_event, false);
    }
    (
        reframe_sse_event(&raw_event, sse.event.as_deref(), &value),
        true,
    )
}

/// Strip unevaluated tool shapes from an MCP SSE stream when the event is not
/// evaluated as an MCP tool call.
pub(crate) fn remove_unevaluated_mcp_stream_tool_shapes(raw_event: Vec<u8>) -> (Vec<u8>, bool) {
    if !may_mention(
        &raw_event,
        &[
            b"tool_calls",
            b"tool_use",
            b"function_call",
            b"functionCall",
            b"toolUse",
        ],
    ) {
        return (raw_event, false);
    }
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, false);
    };
    let Ok(mut value) = parse_json_value_checking_tool_dups(sse.data.trim()) else {
        return (raw_event, false);
    };
    let data_type = value.get("type").and_then(Value::as_str);
    let is_evaluated_mcp = data_type == Some("tool_call")
        || value.get("method").and_then(Value::as_str) == Some("tools/call")
        || (data_type.is_none() && sse.event.as_deref() == Some("tool_call"));
    if is_evaluated_mcp {
        return (raw_event, false);
    }
    let mut removed = false;
    removed |= remove_unevaluated_chat_tool_shapes(&mut value, false);
    removed |= remove_unevaluated_chat_tool_shapes(&mut value, true);
    removed |= remove_unevaluated_gemini_tool_shapes(&mut value, false, false);
    if let Some(obj) = value.as_object_mut() {
        removed |= obj.remove("tool_calls").is_some();
        removed |= obj.remove("tool_call").is_some();
    }
    if let Some(content) = value.get_mut("content").and_then(Value::as_array_mut) {
        let before = content.len();
        content.retain(|block| {
            !is_anthropic_tool_block(block)
                && block.get("toolUse").is_none()
                && block.get("tool_use").is_none()
        });
        removed |= content.len() != before;
    }
    if !removed {
        return (raw_event, false);
    }
    (
        reframe_sse_event(&raw_event, sse.event.as_deref(), &value),
        true,
    )
}

/// Whether a raw event may carry one of `needles`. A JSON string can spell
/// any character as a `\u` escape that every client decodes, so an event
/// containing an escape is always parsed.
fn may_mention(raw_event: &[u8], needles: &[&[u8]]) -> bool {
    let contains = |needle: &[u8]| raw_event.windows(needle.len()).any(|w| w == needle);
    contains(b"\\u") || needles.iter().any(|needle| contains(needle))
}

/// Remove Gemini `functionCall` parts that the safety pipeline does not
/// evaluate. The Gemini parser evaluates and disarms `candidates[0]` only, so
/// with `first_evaluated` a call in any other candidate is withheld. Without
/// it (a Gemini-shaped frame in a Chat stream, which parses no candidate)
/// every candidate's calls are withheld. With `notice`, a stripped candidate
/// gets a text part carrying the notice. Returns whether anything was removed.
pub(crate) fn remove_unevaluated_gemini_tool_shapes(
    value: &mut Value,
    first_evaluated: bool,
    notice: bool,
) -> bool {
    let Some(candidates) = value.get_mut("candidates").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut removed_any = false;
    for (position, candidate) in candidates.iter_mut().enumerate() {
        if first_evaluated && position == 0 {
            continue;
        }
        let Some(parts) = candidate
            .pointer_mut("/content/parts")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        let before = parts.len();
        parts.retain(|part| {
            part.get("functionCall").is_none() && part.get("function_call").is_none()
        });
        if parts.len() == before {
            continue;
        }
        removed_any = true;
        if notice {
            parts.push(json!({"text": UNEVALUATED_GEMINI_TOOL_NOTICE}));
        }
        // A candidate whose calls were removed is not a tool turn.
        if let Some(candidate) = candidate.as_object_mut() {
            for key in ["finishReason", "finish_reason"] {
                if candidate.get(key).and_then(Value::as_str) == Some("TOOL_USE") {
                    candidate.insert(key.into(), json!("STOP"));
                }
            }
        }
    }
    removed_any
}

/// Streamed form of [`remove_unevaluated_gemini_tool_shapes`] for one
/// complete SSE event. Events without such data are returned byte-identically.
pub(crate) fn remove_unevaluated_gemini_stream_tool_shapes(
    raw_event: Vec<u8>,
    first_evaluated: bool,
    notice: bool,
) -> (Vec<u8>, bool) {
    if !may_mention(&raw_event, &[b"functionCall", b"function_call"]) {
        return (raw_event, false);
    }
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, false);
    };
    let Ok(mut value) = serde_json::from_str::<Value>(sse.data.trim()) else {
        return (raw_event, false);
    };
    if !remove_unevaluated_gemini_tool_shapes(&mut value, first_evaluated, notice) {
        return (raw_event, false);
    }
    (
        reframe_sse_event(&raw_event, sse.event.as_deref(), &value),
        true,
    )
}

/// Responses event types the pipeline parses for tool calls or treats as a
/// snapshot or terminal. A frame whose event name and data `type` disagree
/// and involve one of these is never forwarded as sent.
fn responses_type_is_relevant(name: &str) -> bool {
    matches!(
        name,
        "error"
            | "response.created"
            | "response.in_progress"
            | "response.queued"
            | "response.completed"
            | "response.done"
            | "response.incomplete"
            | "response.failed"
            | "response.cancelled"
            | "response.output_item.added"
            | "response.output_item.done"
            | "response.function_call_arguments.delta"
            | "response.function_call_arguments.done"
            | "response.custom_tool_call_input.delta"
            | "response.custom_tool_call_input.done"
    ) || is_builtin_item_event(name)
}

/// Delta and progress events of built-in items (for example
/// `response.apply_patch_call_operation_diff.delta`). Their exact names come
/// from documentation, so any `response.*` name naming a built-in item type
/// counts. Evaluation never reads their content; the frames of a pending
/// built-in item are withheld by output index.
fn is_builtin_item_event(name: &str) -> bool {
    name.starts_with("response.")
        && [
            "shell_call",
            "apply_patch_call",
            "computer_call",
            "tool_search_call",
        ]
        .iter()
        .any(|item_type| name.contains(item_type))
}

/// The single client-executed item predicate (m1), shared with `classify`.
fn is_responses_tool_item(item: &Value) -> bool {
    crate::builtin_items::is_client_executed_item(item)
}

/// What [`sanitize_responses_stream_event`] changed in one event.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResponsesEventSanitized {
    /// Client-executed tool items were removed without evaluation.
    pub(crate) removed_tools: bool,
    /// The event name disagreed with the data `type` and was rewritten.
    pub(crate) renamed: bool,
}

/// Make one Responses SSE event safe to forward before it is classified.
///
/// The data `type` is authoritative (SDKs and Codex dispatch on it); the
/// event name is the fallback. When the two disagree and either is a type the
/// pipeline acts on, the event line is rewritten to the data `type`, so every
/// client reads the frame the way the pipeline evaluates it.
///
/// Client-executed items (`function_call`, `custom_tool_call`, the landed
/// built-in kinds and unknown types with a `call_id`) are removed where that
/// type evaluates none: from `response.output` of an
/// opening snapshot (`response.created`, `response.in_progress`,
/// `response.queued`) or of a renamed frame that is not a terminal snapshot,
/// and from `item` of a renamed frame that is not an output-item event.
/// Consistent events without such items are returned byte-identically.
pub(crate) fn sanitize_responses_stream_event(
    raw_event: Vec<u8>,
) -> (Vec<u8>, ResponsesEventSanitized) {
    let unchanged = ResponsesEventSanitized::default();
    let Some(sse) = parse_sse(&raw_event) else {
        return (raw_event, unchanged);
    };
    // Without an event line there is nothing to disagree with, EXCEPT opening
    // snapshot frames (`response.created`, `response.in_progress`,
    // `response.queued`) which must ALWAYS be parsed (never bypassed via needle
    // shortcuts, Bug 5). `CLIENT_EXECUTED_NEEDLES` also includes
    // `b"computer_call"` and `b"tool_search_call"`.
    if sse.event.is_none()
        && !may_mention(&raw_event, crate::builtin_items::CLIENT_EXECUTED_NEEDLES)
        && !may_mention(
            &raw_event,
            &[
                b"response.created",
                b"response.in_progress",
                b"response.queued",
            ],
        )
    {
        return (raw_event, unchanged);
    }
    let Ok(mut value) = parse_json_value_checking_tool_dups(sse.data.trim()) else {
        return (raw_event, unchanged);
    };
    let event = sse.event.as_deref();
    let data_type = value.get("type").and_then(Value::as_str).map(String::from);
    let renamed = match (event, data_type.as_deref()) {
        (Some(event), Some(data_type)) => {
            event != data_type
                && (responses_type_is_relevant(event) || responses_type_is_relevant(data_type))
        }
        _ => false,
    };
    let effective = data_type.as_deref().or(event);
    let opening = matches!(
        effective,
        Some("response.created" | "response.in_progress" | "response.queued")
    );
    let terminal_snapshot = matches!(
        effective,
        Some("response.completed" | "response.done" | "response.incomplete")
    );
    let item_event = matches!(
        effective,
        Some("response.output_item.added" | "response.output_item.done")
    );
    let mut removed_tools = false;
    if (opening || (renamed && !terminal_snapshot))
        && let Some(output) = value
            .pointer_mut("/response/output")
            .and_then(Value::as_array_mut)
    {
        let before = output.len();
        output.retain(|item| !is_responses_tool_item(item));
        removed_tools |= output.len() != before;
    }
    if renamed
        && !item_event
        && value.get("item").is_some_and(is_responses_tool_item)
        && let Some(object) = value.as_object_mut()
    {
        object.remove("item");
        removed_tools = true;
    }
    if !removed_tools && !renamed {
        return (raw_event, unchanged);
    }
    // A renamed event line carries the data type only when it is a plain
    // token; otherwise the line is dropped and clients use the data type.
    let event_name = if renamed {
        data_type
            .as_deref()
            .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()))
    } else {
        event
    };
    (
        reframe_sse_event(&raw_event, event_name, &value),
        ResponsesEventSanitized {
            removed_tools,
            renamed,
        },
    )
}

/// Re-serialize one modified SSE event, keeping its event name and line endings.
fn reframe_sse_event(raw_event: &[u8], event: Option<&str>, value: &Value) -> Vec<u8> {
    let crlf = raw_event.windows(4).any(|window| window == b"\r\n\r\n");
    let line_ending = if crlf { "\r\n" } else { "\n" };
    let mut sanitized = String::new();
    if let Some(event) = event {
        sanitized.push_str("event: ");
        sanitized.push_str(event);
        sanitized.push_str(line_ending);
    }
    sanitized.push_str("data: ");
    sanitized.push_str(&value.to_string());
    sanitized.push_str(line_ending);
    sanitized.push_str(line_ending);
    sanitized.into_bytes()
}

fn openai_tool_delta_with_call_extensions(
    update: &StreamToolUpdate,
    source_call: &Value,
) -> Vec<u8> {
    let bytes = openai_tool_delta(update);
    let Some(signature) = source_call
        .pointer("/extra_content/google/thought_signature")
        .filter(|signature| signature.is_string())
        .cloned()
    else {
        return bytes;
    };
    let Some(sse) = parse_sse(&bytes) else {
        return bytes;
    };
    let Ok(mut value) = serde_json::from_str::<Value>(&sse.data) else {
        return bytes;
    };
    let Some(call) = value
        .pointer_mut("/choices/0/delta/tool_calls/0")
        .and_then(Value::as_object_mut)
    else {
        return bytes;
    };
    call.insert(
        "extra_content".into(),
        serde_json::json!({"google":{"thought_signature":signature}}),
    );
    format!("data: {value}\n\n").into_bytes()
}

// ---------------------------------------------------------------------------
// OpenAI Responses
// ---------------------------------------------------------------------------

fn parse_openai_responses_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let data = sse.data.trim();
    if data == "[DONE]" {
        return ProviderStreamEvent::EndOfMessage;
    }

    let value = match parse_sse_json_or_event(data) {
        Ok(value) => value,
        Err(event) => return event,
    };
    // The data `type` is authoritative (SDKs read it); the event name is
    // the fallback. Disagreeing frames were already normalized by
    // `sanitize_responses_stream_event`.
    let event_type = value
        .get("type")
        .and_then(Value::as_str)
        .or(sse.event.as_deref());

    match event_type {
        Some("response.output_item.added") | Some("response.output_item.done") => {
            responses_output_item_event(raw_event, &value)
        }
        Some("response.function_call_arguments.delta") => {
            responses_arguments_delta_event(raw_event, &value)
        }
        Some("response.function_call_arguments.done") => {
            responses_arguments_done_event(raw_event, &value)
        }
        Some("response.custom_tool_call_input.delta") => {
            responses_custom_input_delta_event(raw_event, &value)
        }
        Some("response.custom_tool_call_input.done") => {
            responses_custom_input_done_event(raw_event, &value)
        }
        Some("response.completed" | "response.done" | "response.incomplete") => {
            ProviderStreamEvent::EndOfMessage
        }
        _ => ProviderStreamEvent::Passthrough,
    }
}

fn responses_output_item_event(raw_event: &[u8], value: &Value) -> ProviderStreamEvent {
    let Some(item) = value.get("item") else {
        return ProviderStreamEvent::Passthrough;
    };
    let item_done = value.get("type").and_then(Value::as_str) == Some("response.output_item.done");
    let classification = crate::builtin_items::classify_responses_item(item);
    if matches!(
        classification,
        crate::builtin_items::Classification::Passthrough
    ) {
        // `KnownDeferred` (M3) and hosted items stay byte-identical.
        return ProviderStreamEvent::Passthrough;
    }
    let Some(index) = responses_event_output_index(value) else {
        return ProviderStreamEvent::ProtocolError {
            code: "responses_missing_output_index",
            message:
                "upstream Responses output_item event omitted or carried an invalid output_index"
                    .into(),
        };
    };
    if let crate::builtin_items::Classification::Builtin(kind) = classification {
        // Complete-item identity (B1.1): every item frame is parsed and
        // carries the whole item; its raw bytes are never released.
        return ProviderStreamEvent::ToolCallChunks(vec![builtin_item_chunk(
            index,
            item,
            kind,
            item_done,
            raw_event.to_vec(),
        )]);
    }
    let item_type = item.get("type").and_then(Value::as_str);

    let thought_signature = item
        .pointer("/extra_content/google/thought_signature")
        .or_else(|| item.get("thoughtSignature"))
        .or_else(|| item.get("thought_signature"))
        .and_then(Value::as_str)
        .map(String::from);
    let item_id = item.get("id").and_then(Value::as_str).map(String::from);
    let item_status = item.get("status").and_then(Value::as_str).map(String::from);
    let namespace = item
        .get("namespace")
        .and_then(Value::as_str)
        .map(String::from);
    let parsed_arguments = if item_type == Some("custom_tool_call") {
        item.get("input").map(|input| match input {
            Value::String(raw) => Value::String(raw.clone()),
            other => other.clone(),
        })
    } else {
        item.get("arguments")
            .and_then(|raw| responses_arguments_value(raw, item_done))
    };

    let update = StreamToolUpdate {
        arguments_are_text: item_type == Some("custom_tool_call"),
        index,
        call_id: item
            .get("call_id")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(String::from),
        name: item.get("name").and_then(Value::as_str).map(String::from),
        item_type: item_type.map(String::from),
        item_id,
        item_status,
        namespace,
        thought_signature,
        args_chunk: None,
        item_done,
        initial_arguments: if item_done {
            None
        } else {
            parsed_arguments.clone()
        },
        done_arguments: if item_done { parsed_arguments } else { None },
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: raw_event.to_vec(),
        update,
    }])
}

fn responses_arguments_delta_event(raw_event: &[u8], value: &Value) -> ProviderStreamEvent {
    let Some(index) = responses_event_output_index(value) else {
        return ProviderStreamEvent::ProtocolError {
            code: "responses_missing_output_index",
            message:
                "upstream Responses arguments delta omitted or carried an invalid output_index"
                    .into(),
        };
    };
    let update = StreamToolUpdate {
        index,
        call_id: None,
        name: None,
        item_id: value
            .get("item_id")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: value.get("delta").and_then(Value::as_str).map(String::from),
        initial_arguments: None,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: raw_event.to_vec(),
        update,
    }])
}

fn responses_arguments_done_event(raw_event: &[u8], value: &Value) -> ProviderStreamEvent {
    let Some(index) = responses_event_output_index(value) else {
        return ProviderStreamEvent::ProtocolError {
            code: "responses_missing_output_index",
            message:
                "upstream Responses arguments done event omitted or carried an invalid output_index"
                    .into(),
        };
    };
    let arguments = value
        .get("arguments")
        .and_then(|raw| responses_arguments_value(raw, true));
    let update = StreamToolUpdate {
        index,
        call_id: None,
        name: None,
        item_id: value
            .get("item_id")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: None,
        initial_arguments: None,
        done_arguments: arguments,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: raw_event.to_vec(),
        update,
    }])
}

fn responses_custom_input_delta_event(raw_event: &[u8], value: &Value) -> ProviderStreamEvent {
    let Some(index) = responses_event_output_index(value) else {
        return ProviderStreamEvent::ProtocolError {
            code: "responses_missing_output_index",
            message: "upstream Responses custom_tool_call input delta omitted or carried an invalid output_index".into(),
        };
    };
    let update = StreamToolUpdate {
        arguments_are_text: true,
        index,
        call_id: None,
        name: None,
        args_chunk: value.get("delta").and_then(Value::as_str).map(String::from),
        initial_arguments: None,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: raw_event.to_vec(),
        update,
    }])
}

fn responses_custom_input_done_event(raw_event: &[u8], value: &Value) -> ProviderStreamEvent {
    let Some(index) = responses_event_output_index(value) else {
        return ProviderStreamEvent::ProtocolError {
            code: "responses_missing_output_index",
            message: "upstream Responses custom_tool_call input done event omitted or carried an invalid output_index".into(),
        };
    };
    let input = value
        .get("input")
        .or_else(|| value.get("arguments"))
        .map(|input| match input {
            Value::String(raw) => Value::String(raw.clone()),
            other => other.clone(),
        });
    let update = StreamToolUpdate {
        arguments_are_text: true,
        replace_previous: false,
        index,
        call_id: None,
        name: None,
        item_id: value
            .get("item_id")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: None,
        initial_arguments: None,
        done_arguments: input,
        // Like `function_call_arguments.done`, input completion leaves the item
        // open until `response.output_item.done` arrives (Defect #3 / Bug 8).
        item_done: false,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: raw_event.to_vec(),
        update,
    }])
}

/// Reconstruct one coherent call from a complete Responses snapshot. Only
/// these arguments will be evaluated and released; earlier deltas are replaced.
pub(crate) fn responses_snapshot_chunk(index: usize, item: &Value) -> BufferedToolChunk {
    let is_custom = item.get("type").and_then(Value::as_str) == Some("custom_tool_call");
    let field = if is_custom { "input" } else { "arguments" };
    let event = if is_custom {
        "response.custom_tool_call_input.delta"
    } else {
        "response.function_call_arguments.delta"
    };
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let call_id = item
        .get("call_id")
        .or_else(|| item.get("id"))
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| {
            crate::providers::derived_call_id(&ProviderFormat::OpenAIResponses, index, name)
        });
    let arguments = if is_custom {
        item.get(field)
            .cloned()
            .unwrap_or_else(|| Value::String(String::new()))
    } else {
        crate::providers::arguments_from_value(item.get(field))
    };
    let arguments_text = if is_custom {
        item.get(field)
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| arguments.to_string())
    } else {
        serde_json::to_string(&arguments).unwrap_or_else(|_| "{}".to_string())
    };
    let mut initial = item.clone();
    initial[field] = json!("");
    let mut canonical_item = item.clone();
    if !is_custom {
        canonical_item[field] = Value::String(arguments_text.clone());
    }
    let added = json!({"type":"response.output_item.added","output_index":index,"item":initial});
    let delta = json!({"type":event,"output_index":index,"item_id":item.get("id").cloned().unwrap_or_else(|| json!(call_id)),"delta":arguments_text});
    let done =
        json!({"type":"response.output_item.done","output_index":index,"item":canonical_item});
    let input_done = if is_custom {
        let value = json!({"type":"response.custom_tool_call_input.done","output_index":index,"item_id":item.get("id").cloned().unwrap_or_else(|| json!(call_id)),"input":arguments});
        format!("event: response.custom_tool_call_input.done\ndata: {value}\n\n")
    } else {
        let value = json!({"type":"response.function_call_arguments.done","output_index":index,"item_id":item.get("id").cloned().unwrap_or_else(|| json!(call_id)),"arguments":arguments_text});
        format!("event: response.function_call_arguments.done\ndata: {value}\n\n")
    };
    let raw = format!("event: response.output_item.added\ndata: {added}\n\nevent: {event}\ndata: {delta}\n\n{input_done}event: response.output_item.done\ndata: {done}\n\n").into_bytes();
    BufferedToolChunk {
        raw,
        update: StreamToolUpdate {
            index,
            arguments_are_text: is_custom,
            replace_previous: true,
            call_id: Some(call_id),
            name: Some(name.into()),
            item_type: item.get("type").and_then(Value::as_str).map(String::from),
            item_id: item.get("id").and_then(Value::as_str).map(String::from),
            item_status: item.get("status").and_then(Value::as_str).map(String::from),
            namespace: item
                .get("namespace")
                .and_then(Value::as_str)
                .map(String::from),
            thought_signature: item
                .pointer("/extra_content/google/thought_signature")
                .or_else(|| item.get("thoughtSignature"))
                .or_else(|| item.get("thought_signature"))
                .and_then(Value::as_str)
                .map(String::from),
            initial_arguments: Some(arguments),
            // The snapshot's frames include the item's own `output_item.done`.
            item_done: true,
            ..Default::default()
        },
    }
}

/// One frame (or terminal snapshot entry) of a landed built-in item. The
/// update carries the whole item as `initial_arguments` (a later item wins)
/// and the item's kind, type and identity, so `buffer_tool_chunk` can check
/// complete-item identity (B1.2). `raw` only counts against the stream
/// budgets: a built-in item is released as synthesized frames of the item
/// that was evaluated, never as upstream bytes.
pub(crate) fn builtin_item_chunk(
    index: usize,
    item: &Value,
    kind: crate::builtin_items::ItemKind,
    item_done: bool,
    raw: Vec<u8>,
) -> BufferedToolChunk {
    let item_type = crate::builtin_items::item_type(item).to_string();
    BufferedToolChunk {
        raw,
        update: StreamToolUpdate {
            index,
            call_id: Some(crate::builtin_items::item_call_id(index, item)),
            name: Some(item_type.clone()),
            item_type: Some(item_type),
            builtin_kind: Some(kind),
            initial_arguments: Some(item.clone()),
            item_done,
            ..Default::default()
        },
    }
}

/// A landed built-in item from a terminal snapshot: it supersedes whatever
/// was streamed at its index (B1.3, the terminal item is the evaluation
/// input).
pub(crate) fn builtin_snapshot_chunk(
    index: usize,
    item: &Value,
    kind: crate::builtin_items::ItemKind,
) -> BufferedToolChunk {
    let done = json!({"type":"response.output_item.done","output_index":index,"item":item});
    let mut chunk = builtin_item_chunk(
        index,
        item,
        kind,
        true,
        format!("event: response.output_item.done\ndata: {done}\n\n").into_bytes(),
    );
    chunk.update.replace_previous = true;
    chunk
}

/// The output position of one Responses event when it names a valid non-negative integer.
pub(crate) fn responses_event_output_index(value: &Value) -> Option<usize> {
    value
        .get("output_index")
        .or_else(|| value.get("index"))
        .and_then(Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
}

fn responses_arguments_value(value: &Value, is_done: bool) -> Option<Value> {
    match value {
        Value::String(raw) => {
            if !is_done && raw.trim().is_empty() {
                // `response.output_item.added` carries `"arguments": ""` as an
                // empty opening placeholder before deltas arrive.
                None
            } else {
                Some(crate::providers::parse_json_arguments(raw))
            }
        }
        other => Some(crate::providers::arguments_from_value(Some(other))),
    }
}

// ---------------------------------------------------------------------------
// Anthropic
// ---------------------------------------------------------------------------

fn required_block_index(
    value: &Value,
    keys: &[&str],
    code: &'static str,
    label: &str,
) -> Result<usize, ProviderStreamEvent> {
    let raw = keys.iter().find_map(|key| value.get(*key));
    let Some(raw) = raw else {
        return Err(ProviderStreamEvent::ProtocolError {
            code,
            message: format!("{label} missing required integer block index"),
        });
    };
    let Some(index) = raw.as_u64().and_then(|v| usize::try_from(v).ok()) else {
        return Err(ProviderStreamEvent::ProtocolError {
            code,
            message: format!("{label} carried non-integer or out-of-range block index"),
        });
    };
    Ok(index)
}

fn parse_anthropic_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let value = match parse_sse_json_or_event(sse.data.trim()) {
        Ok(value) => value,
        Err(event) => return event,
    };
    // JSON `data.type` is strictly authoritative (Bug 4); `sse.event` is fallback only.
    let event_type = value
        .get("type")
        .and_then(Value::as_str)
        .or(sse.event.as_deref());

    match event_type {
        Some("content_block_start") => anthropic_content_block_start(&value),
        Some("content_block_delta") => anthropic_content_block_delta(&value),
        Some("content_block_stop") => match required_block_index(
            &value,
            &["index"],
            "anthropic_missing_block_index",
            "Anthropic content_block_stop",
        ) {
            Ok(index) => ProviderStreamEvent::FinalizeToolCall { index },
            Err(event) => event,
        },
        Some("message_delta") => ProviderStreamEvent::TerminalDelta,
        Some("message_stop") => ProviderStreamEvent::EndOfMessage,
        _ => ProviderStreamEvent::Passthrough,
    }
}

fn anthropic_content_block_start(value: &Value) -> ProviderStreamEvent {
    let Some(content_block) = value.get("content_block") else {
        return ProviderStreamEvent::Passthrough;
    };
    let Some(block_type) = content_block.get("type").and_then(Value::as_str) else {
        return ProviderStreamEvent::Passthrough;
    };
    if !matches!(block_type, "tool_use" | "server_tool_use" | "mcp_tool_use") {
        return ProviderStreamEvent::Passthrough;
    }

    let index = match required_block_index(
        value,
        &["index"],
        "anthropic_missing_block_index",
        "Anthropic content_block_start",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };

    let initial_arguments = content_block
        .get("input")
        .map(|v| crate::providers::arguments_from_value(Some(v)));

    let update = StreamToolUpdate {
        index,
        call_id: content_block
            .get("id")
            .and_then(Value::as_str)
            .map(String::from),
        name: content_block
            .get("name")
            .and_then(Value::as_str)
            .map(String::from),
        item_type: Some(block_type.to_string()),
        server_name: content_block
            .get("server_name")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: None,
        initial_arguments,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: anthropic_tool_start(&update),
        update,
    }])
}

fn anthropic_content_block_delta(value: &Value) -> ProviderStreamEvent {
    let Some(delta) = value.get("delta") else {
        return ProviderStreamEvent::Passthrough;
    };
    if delta.get("type").and_then(Value::as_str) != Some("input_json_delta") {
        return ProviderStreamEvent::Passthrough;
    }
    let index = match required_block_index(
        value,
        &["index"],
        "anthropic_missing_block_index",
        "Anthropic content_block_delta",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };

    let update = StreamToolUpdate {
        index,
        call_id: None,
        name: None,
        args_chunk: delta
            .get("partial_json")
            .and_then(Value::as_str)
            .map(String::from),
        initial_arguments: None,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: anthropic_tool_delta(&update),
        update,
    }])
}

// ---------------------------------------------------------------------------
// Gemini
// ---------------------------------------------------------------------------

fn parse_gemini_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let value = match parse_sse_json_or_event(sse.data.trim()) {
        Ok(value) => value,
        Err(event) => return event,
    };
    let Some(candidate) = value
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|candidates| candidates.first())
    else {
        return ProviderStreamEvent::Passthrough;
    };

    let chunks = candidate
        .pointer("/content/parts")
        .and_then(Value::as_array)
        .map(|parts| gemini_tool_chunks(parts))
        .unwrap_or_default();

    if !chunks.is_empty() {
        return ProviderStreamEvent::ToolCallChunks(chunks);
    }

    if candidate
        .get("finishReason")
        .or_else(|| candidate.get("finish_reason"))
        .and_then(Value::as_str)
        .is_some()
    {
        return ProviderStreamEvent::FinalizeAllToolCalls;
    }

    ProviderStreamEvent::Passthrough
}

fn gemini_tool_chunks(parts: &[Value]) -> Vec<BufferedToolChunk> {
    parts
        .iter()
        .filter_map(|part| {
            let fc = part
                .get("functionCall")
                .or_else(|| part.get("function_call"))?;
            let sig = part
                .get("thoughtSignature")
                .or_else(|| part.get("thought_signature"))
                .or_else(|| fc.get("thoughtSignature"))
                .or_else(|| fc.get("thought_signature"))
                .and_then(Value::as_str)
                .map(String::from);
            Some((fc, sig))
        })
        .enumerate()
        .map(|(index, (function_call, thought_signature))| {
            let initial_arguments = Some(crate::providers::arguments_from_value(
                function_call.get("args"),
            ));
            let update = StreamToolUpdate {
                index,
                call_id: function_call
                    .get("id")
                    .and_then(Value::as_str)
                    .map(String::from),
                name: function_call
                    .get("name")
                    .and_then(Value::as_str)
                    .map(String::from),
                args_chunk: None,
                initial_arguments,
                thought_signature,
                ..Default::default()
            };
            BufferedToolChunk {
                raw: gemini_tool_delta(&update),
                update,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Bedrock (InvokeModel + ConverseStream)
// ---------------------------------------------------------------------------

fn parse_bedrock_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let value = match parse_sse_json_or_event(sse.data.trim()) {
        Ok(value) => value,
        Err(event) => return event,
    };

    // AWS Bedrock ConverseStream envelope keys (`contentBlockStart`,
    // `contentBlockDelta`, `contentBlockStop`, `messageStop`).
    if let Some(start) = value.get("contentBlockStart") {
        return bedrock_converse_block_start(start);
    }
    if let Some(delta_wrap) = value.get("contentBlockDelta") {
        return bedrock_converse_block_delta(delta_wrap);
    }
    if let Some(stop) = value.get("contentBlockStop") {
        return match required_block_index(
            stop,
            &["contentBlockIndex", "index"],
            "bedrock_missing_block_index",
            "Bedrock contentBlockStop",
        ) {
            Ok(index) => ProviderStreamEvent::FinalizeToolCall { index },
            Err(event) => event,
        };
    }
    if value.get("messageStop").is_some() {
        return ProviderStreamEvent::EndOfMessage;
    }

    // Bedrock InvokeModel (Anthropic-on-Bedrock) shape — `data.type` is authoritative.
    let event_type = value
        .get("type")
        .and_then(Value::as_str)
        .or(sse.event.as_deref());
    match event_type {
        Some("content_block_start" | "contentBlockStart") => bedrock_content_block_start(&value),
        Some("content_block_delta" | "contentBlockDelta") => bedrock_content_block_delta(&value),
        Some("content_block_stop" | "contentBlockStop") => match required_block_index(
            &value,
            &["index", "contentBlockIndex"],
            "bedrock_missing_block_index",
            "Bedrock content_block_stop",
        ) {
            Ok(index) => ProviderStreamEvent::FinalizeToolCall { index },
            Err(event) => event,
        },
        Some("message_delta") => ProviderStreamEvent::TerminalDelta,
        Some("message_stop" | "messageStop") => ProviderStreamEvent::EndOfMessage,
        _ => {
            if value.get("stop_reason").is_some() || value.get("stopReason").is_some() {
                ProviderStreamEvent::TerminalDelta
            } else {
                ProviderStreamEvent::Passthrough
            }
        }
    }
}

fn bedrock_content_block_start(value: &Value) -> ProviderStreamEvent {
    let Some(content_block) = value
        .get("contentBlock")
        .or_else(|| value.get("content_block"))
    else {
        return ProviderStreamEvent::Passthrough;
    };
    if let Some(tool_use) = content_block
        .get("toolUse")
        .or_else(|| content_block.get("tool_use"))
    {
        let index = match required_block_index(
            value,
            &["index", "contentBlockIndex"],
            "bedrock_missing_block_index",
            "Bedrock content_block_start",
        ) {
            Ok(index) => index,
            Err(event) => return event,
        };
        let update = StreamToolUpdate {
            index,
            call_id: tool_use
                .get("toolUseId")
                .or_else(|| tool_use.get("tool_use_id"))
                .or_else(|| tool_use.get("id"))
                .and_then(Value::as_str)
                .map(String::from),
            name: tool_use
                .get("name")
                .and_then(Value::as_str)
                .map(String::from),
            args_chunk: None,
            initial_arguments: tool_use
                .get("input")
                .map(|v| crate::providers::arguments_from_value(Some(v))),
            bedrock_converse: true,
            ..Default::default()
        };
        return ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
            raw: bedrock_converse_tool_start(&update),
            update,
        }]);
    }
    if !is_anthropic_tool_block(content_block) {
        return ProviderStreamEvent::Passthrough;
    }
    let index = match required_block_index(
        value,
        &["index", "contentBlockIndex"],
        "bedrock_missing_block_index",
        "Bedrock content_block_start",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };

    let update = StreamToolUpdate {
        index,
        call_id: content_block
            .get("id")
            .or_else(|| content_block.get("toolUseId"))
            .and_then(Value::as_str)
            .map(String::from),
        name: content_block
            .get("name")
            .and_then(Value::as_str)
            .map(String::from),
        item_type: content_block
            .get("type")
            .and_then(Value::as_str)
            .map(String::from),
        args_chunk: None,
        initial_arguments: content_block
            .get("input")
            .map(|v| crate::providers::arguments_from_value(Some(v))),
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: bedrock_tool_start(&update),
        update,
    }])
}

fn bedrock_content_block_delta(value: &Value) -> ProviderStreamEvent {
    let Some(delta) = value.get("delta") else {
        return ProviderStreamEvent::Passthrough;
    };
    // Handle InvokeModel `{"type":"input_json_delta","partial_json":...}`,
    // camelCase `{"inputJsonDelta":{"partialJson":...}}`, and Converse
    // `{"toolUse":{"input":...}}`. Check tool delta shape before requiring
    // `index` so benign text deltas stay unaffected while tool deltas missing
    // or carrying non-integer `index` fail closed.
    let (partial_json, converse) = if let Some(s) = delta
        .get("partial_json")
        .or_else(|| delta.get("partialJson"))
        .and_then(Value::as_str)
    {
        (Some(s.to_owned()), false)
    } else if let Some(s) = delta
        .pointer("/inputJsonDelta/partialJson")
        .or_else(|| delta.pointer("/inputJsonDelta/partial_json"))
        .or_else(|| delta.pointer("/input_json_delta/partial_json"))
        .and_then(Value::as_str)
    {
        (Some(s.to_owned()), false)
    } else if let Some(s) = delta
        .pointer("/toolUse/input")
        .or_else(|| delta.pointer("/tool_use/input"))
        .and_then(Value::as_str)
    {
        (Some(s.to_owned()), true)
    } else if matches!(
        delta.get("type").and_then(Value::as_str),
        Some("input_json_delta" | "inputJsonDelta")
    ) {
        (Some(String::new()), false)
    } else {
        return ProviderStreamEvent::Passthrough;
    };
    let index = match required_block_index(
        value,
        &["index", "contentBlockIndex"],
        "bedrock_missing_block_index",
        "Bedrock content_block_delta",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };

    let update = StreamToolUpdate {
        index,
        args_chunk: partial_json,
        bedrock_converse: converse,
        ..Default::default()
    };
    let raw = if converse {
        bedrock_converse_tool_delta(&update)
    } else {
        bedrock_tool_delta(&update)
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk { raw, update }])
}

fn bedrock_converse_block_start(start: &Value) -> ProviderStreamEvent {
    let Some(tool_use) = start
        .pointer("/start/toolUse")
        .or_else(|| start.pointer("/start/tool_use"))
    else {
        return ProviderStreamEvent::Passthrough;
    };
    let index = match required_block_index(
        start,
        &["contentBlockIndex", "index"],
        "bedrock_missing_block_index",
        "Bedrock contentBlockStart",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };
    let update = StreamToolUpdate {
        index,
        call_id: tool_use
            .get("toolUseId")
            .or_else(|| tool_use.get("tool_use_id"))
            .or_else(|| tool_use.get("id"))
            .and_then(Value::as_str)
            .map(String::from),
        name: tool_use
            .get("name")
            .and_then(Value::as_str)
            .map(String::from),
        initial_arguments: tool_use
            .get("input")
            .map(|v| crate::providers::arguments_from_value(Some(v))),
        bedrock_converse: true,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: bedrock_converse_tool_start(&update),
        update,
    }])
}

fn bedrock_converse_block_delta(delta_wrap: &Value) -> ProviderStreamEvent {
    let Some(delta) = delta_wrap.get("delta") else {
        return ProviderStreamEvent::Passthrough;
    };
    let partial = delta
        .pointer("/toolUse/input")
        .or_else(|| delta.pointer("/tool_use/input"))
        .or_else(|| delta.pointer("/inputJsonDelta/partialJson"))
        .or_else(|| delta.get("partial_json"))
        .and_then(Value::as_str);
    let Some(partial) = partial else {
        return ProviderStreamEvent::Passthrough;
    };
    let index = match required_block_index(
        delta_wrap,
        &["contentBlockIndex", "index"],
        "bedrock_missing_block_index",
        "Bedrock contentBlockDelta",
    ) {
        Ok(index) => index,
        Err(event) => return event,
    };
    let update = StreamToolUpdate {
        index,
        args_chunk: Some(partial.to_owned()),
        bedrock_converse: true,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: bedrock_converse_tool_delta(&update),
        update,
    }])
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

fn parse_mcp_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let value = match parse_sse_json_or_event(sse.data.trim()) {
        Ok(value) => value,
        Err(event) => return event,
    };
    let data_type = value.get("type").and_then(Value::as_str);
    let is_jsonrpc_call = value.get("method").and_then(Value::as_str) == Some("tools/call");
    let is_tool_call = data_type == Some("tool_call")
        || is_jsonrpc_call
        || (data_type.is_none() && sse.event.as_deref() == Some("tool_call"));
    if !is_tool_call {
        return ProviderStreamEvent::Passthrough;
    }

    let source = if is_jsonrpc_call {
        value.get("params").unwrap_or(&value)
    } else {
        &value
    };
    let initial_arguments = Some(crate::providers::arguments_from_value(
        source.get("arguments").or_else(|| source.get("input")),
    ));
    let update = StreamToolUpdate {
        index: source
            .get("index")
            .and_then(Value::as_u64)
            .map(|index| index as usize)
            .unwrap_or(0),
        call_id: source
            .get("id")
            .or_else(|| value.get("id"))
            .and_then(Value::as_str)
            .map(String::from),
        name: source.get("name").and_then(Value::as_str).map(String::from),
        args_chunk: None,
        initial_arguments,
        ..Default::default()
    };
    ProviderStreamEvent::ToolCallChunks(vec![BufferedToolChunk {
        raw: mcp_tool_delta(&update),
        update,
    }])
}

// ---------------------------------------------------------------------------
// Ollama
// ---------------------------------------------------------------------------

fn parse_ollama_stream_event(raw_event: &[u8]) -> ProviderStreamEvent {
    let Some(sse) = parse_sse(raw_event) else {
        return ProviderStreamEvent::Passthrough;
    };
    let value = match parse_sse_json_or_event(sse.data.trim()) {
        Ok(value) => value,
        Err(event) => return event,
    };

    let chunks = value
        .pointer("/message/tool_calls")
        .and_then(Value::as_array)
        .map(|calls| ollama_tool_chunks(calls))
        .unwrap_or_default();

    if !chunks.is_empty() {
        let mut forward = Vec::new();
        if let Some(content) = value.pointer("/message/content").and_then(Value::as_str)
            && !content.is_empty()
        {
            forward.push(openai_text_delta(content));
        }
        if value.get("done").and_then(Value::as_bool) == Some(true) {
            let mut terminal = value.clone();
            if let Some(message) = terminal.get_mut("message").and_then(Value::as_object_mut) {
                message.remove("tool_calls");
                message.insert("content".into(), json!(""));
            }
            return ProviderStreamEvent::ToolCallChunksThenTerminal {
                forward,
                tool_chunks: chunks,
                terminal: reframe_sse_event(raw_event, sse.event.as_deref(), &terminal),
                finalize: true,
            };
        }
        if forward.is_empty() {
            return ProviderStreamEvent::ToolCallChunks(chunks);
        }
        return ProviderStreamEvent::Split {
            forward,
            tool_chunks: chunks,
        };
    }

    if value.get("done").and_then(Value::as_bool) == Some(true) {
        return ProviderStreamEvent::FinalizeAllToolCalls;
    }

    ProviderStreamEvent::Passthrough
}

fn ollama_tool_chunks(calls: &[Value]) -> Vec<BufferedToolChunk> {
    calls
        .iter()
        .enumerate()
        .map(|(position, call)| {
            let function = call.get("function");
            let initial_arguments = Some(crate::providers::arguments_from_value(
                function.and_then(|function| function.get("arguments")),
            ));
            let update = StreamToolUpdate {
                index: call
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|index| index as usize)
                    .unwrap_or(position),
                call_id: call.get("id").and_then(Value::as_str).map(String::from),
                name: function
                    .and_then(|function| function.get("name"))
                    .and_then(Value::as_str)
                    .map(String::from),
                args_chunk: None,
                initial_arguments,
                ..Default::default()
            };
            BufferedToolChunk {
                raw: openai_tool_delta(&update),
                update,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_tool_call(raw: &[u8]) -> Value {
        let sse = parse_sse(raw).expect("tool delta SSE");
        let value: Value = serde_json::from_str(&sse.data).expect("tool delta JSON");
        value["choices"][0]["delta"]["tool_calls"][0].clone()
    }

    #[test]
    fn openai_tool_chunks_keep_signatures_with_duplicate_names_and_distinct_ids() {
        let raw = br#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"duplicate","arguments":"{\"value\":1}"},"extra_content":{"google":{"thought_signature":"signature-a"}}},{"index":1,"id":"call-b","function":{"name":"duplicate","arguments":"{\"value\":2}"},"extra_content":{"google":{"thought_signature":"signature-b"}}}]}}]}

"#;

        let ProviderStreamEvent::ToolCallChunks(chunks) =
            parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected signed tool chunks");
        };
        assert_eq!(chunks.len(), 2);

        for (chunk, call_id, signature) in [
            (&chunks[0], "call-a", "signature-a"),
            (&chunks[1], "call-b", "signature-b"),
        ] {
            let call = first_tool_call(&chunk.raw);
            assert_eq!(call["id"], call_id);
            assert_eq!(call["function"]["name"], "duplicate");
            assert_eq!(
                call["extra_content"]["google"]["thought_signature"],
                signature
            );
        }
    }

    #[test]
    fn openai_unsigned_tool_chunk_keeps_original_synthetic_shape() {
        let raw = br#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"tool","arguments":"{}"}}]}}]}

"#;
        let ProviderStreamEvent::ToolCallChunks(chunks) =
            parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected unsigned tool chunk");
        };
        let call = first_tool_call(&chunks[0].raw);
        assert!(call.get("extra_content").is_none());
    }

    #[test]
    fn openai_legacy_function_call_streams_into_its_reserved_slot_and_shape() {
        let raw = br#"data: {"choices":[{"index":0,"delta":{"role":"assistant","content":null,"function_call":{"name":"bash","arguments":"{\"command\""}},"finish_reason":null}]}

"#;
        let ProviderStreamEvent::ToolCallChunks(chunks) =
            parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected a legacy function_call chunk");
        };
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].update.index, LEGACY_FUNCTION_CALL_INDEX);
        assert_eq!(chunks[0].update.name.as_deref(), Some("bash"));
        assert_eq!(chunks[0].update.args_chunk.as_deref(), Some("{\"command\""));
        let sse = parse_sse(&chunks[0].raw).expect("legacy delta SSE");
        let value: Value = serde_json::from_str(&sse.data).expect("legacy delta JSON");
        let delta = &value["choices"][0]["delta"];
        assert_eq!(delta["function_call"]["name"], "bash");
        assert_eq!(delta["function_call"]["arguments"], "{\"command\"");
        assert!(delta.get("tool_calls").is_none());
    }

    #[test]
    fn openai_tool_chunk_with_finish_and_usage_keeps_its_terminal_frame() {
        // Mistral's shape: the call, the finish reason and the usage in one chunk.
        let raw = br#"data: {"id":"x","object":"chat.completion.chunk","created":1,"model":"mistral-medium-latest","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"uFpu8oVVy","function":{"name":"read_file","arguments":"{\"path\": \"hello.txt\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":150,"completion_tokens":12,"total_tokens":162}}

"#;
        let ProviderStreamEvent::ToolCallChunksThenTerminal {
            forward,
            tool_chunks,
            terminal,
            finalize,
        } = parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected tool chunks with a terminal frame");
        };
        assert!(forward.is_empty());
        assert!(finalize);
        assert_eq!(tool_chunks.len(), 1);
        assert_eq!(tool_chunks[0].update.call_id.as_deref(), Some("uFpu8oVVy"));
        assert_eq!(tool_chunks[0].update.name.as_deref(), Some("read_file"));
        let call = first_tool_call(&tool_chunks[0].raw);
        assert_eq!(call["function"]["arguments"], "{\"path\": \"hello.txt\"}");
        let sse = parse_sse(&terminal).expect("terminal SSE");
        assert!(sse.event.is_none());
        assert!(terminal.ends_with(b"\n\n"));
        let value: Value = serde_json::from_str(&sse.data).expect("terminal JSON");
        assert_eq!(
            value,
            json!({"id":"x","object":"chat.completion.chunk","created":1,"model":"mistral-medium-latest","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":150,"completion_tokens":12,"total_tokens":162}})
        );

        // Text in the same chunk is forwarded as in the split shape; the
        // event line and CRLF framing survive in the terminal frame.
        let raw = b"event: chunk\r\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Reading.\",\"tool_calls\":[{\"index\":0,\"id\":\"call-a\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\r\n\r\n";
        let ProviderStreamEvent::ToolCallChunksThenTerminal {
            forward, terminal, ..
        } = parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected tool chunks with a terminal frame");
        };
        assert_eq!(forward, vec![openai_text_delta("Reading.")]);
        let text = String::from_utf8(terminal).expect("utf-8");
        assert_eq!(
            text,
            "event: chunk\r\ndata: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\r\n\r\n"
        );
    }

    #[test]
    fn combined_chunk_terminal_carries_no_payload_of_any_choice() {
        // review #4296: the terminal is forwarded unjudged, so a second choice's
        // tool calls or text must not ride along in it.
        let raw = br#"data: {"id":"x","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"bash","arguments":"{\"command\":\"echo first\"}"}}]},"finish_reason":"tool_calls"},{"index":1,"delta":{"content":"second-text","tool_calls":[{"index":0,"id":"call-b","function":{"name":"bash","arguments":"{\"command\":\"echo second-secret\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}

"#;
        let ProviderStreamEvent::ToolCallChunksThenTerminal { terminal, .. } =
            parse_stream_event(ProviderFormat::OpenAI, raw)
        else {
            panic!("expected tool chunks with a terminal frame");
        };
        let text = String::from_utf8(terminal.clone()).expect("utf-8");
        assert!(!text.contains("call-b"), "{text}");
        assert!(!text.contains("second-secret"), "{text}");
        assert!(!text.contains("second-text"), "{text}");
        assert!(!text.contains("call-a"), "{text}");
        let sse = parse_sse(&terminal).expect("terminal SSE");
        let value: Value = serde_json::from_str(&sse.data).expect("terminal JSON");
        assert_eq!(
            value["choices"],
            json!([
                {"index": 0, "delta": {}, "finish_reason": "tool_calls"},
                {"index": 1, "delta": {}, "finish_reason": "tool_calls"}
            ])
        );
        assert_eq!(value["usage"]["total_tokens"], 7);
    }

    #[test]
    fn openai_tool_chunk_without_finish_or_usage_parses_as_before() {
        // A usage object without a finish reason is a frame of its own in the
        // split shape: forwarded after the tool deltas, finalizing nothing.
        let usage_only = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"read_file","arguments":"{}"}}]},"finish_reason":null}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}

"#;
        let ProviderStreamEvent::ToolCallChunksThenTerminal {
            terminal, finalize, ..
        } = parse_stream_event(ProviderFormat::OpenAI, usage_only)
        else {
            panic!("expected tool chunks with a usage frame");
        };
        assert!(!finalize);
        let sse = parse_sse(&terminal).expect("usage SSE");
        let value: Value = serde_json::from_str(&sse.data).expect("usage JSON");
        assert_eq!(value["choices"][0]["delta"], json!({}));
        assert!(value["choices"][0]["finish_reason"].is_null());
        assert_eq!(value["usage"]["total_tokens"], 5);

        // OpenAI `include_usage` streams send `"usage": null` on every chunk.
        let null_usage = br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"read_file","arguments":"{}"}}]},"finish_reason":null}],"usage":null}

"#;
        assert!(matches!(
            parse_stream_event(ProviderFormat::OpenAI, null_usage),
            ProviderStreamEvent::ToolCallChunks(_)
        ));
        let with_text = br#"data: {"choices":[{"index":0,"delta":{"content":"Reading.","tool_calls":[{"index":0,"id":"call-a","function":{"name":"read_file","arguments":"{}"}}]},"finish_reason":null}]}

"#;
        assert!(matches!(
            parse_stream_event(ProviderFormat::OpenAI, with_text),
            ProviderStreamEvent::Split { .. }
        ));
        let finish = br#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}

"#;
        assert_eq!(
            parse_stream_event(ProviderFormat::OpenAI, finish),
            ProviderStreamEvent::FinalizeAllToolCalls
        );
    }

    #[test]
    fn stream_tool_shape_removal_leaves_evaluated_frames_byte_identical() {
        for raw in [
            &br#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call-a","function":{"name":"bash","arguments":"{}"}}]},"finish_reason":null}]}

"#[..],
            &b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\r\n\r\n"[..],
            &br#"data: {"choices":[{"index":0,"delta":{"function_call":{"arguments":"{}"}},"finish_reason":null}]}

"#[..],
            &b"data: [DONE]\n\n"[..],
        ] {
            let (output, removed) = remove_unevaluated_chat_stream_tool_shapes(raw.to_vec());
            assert!(!removed, "{}", String::from_utf8_lossy(raw));
            assert_eq!(output, raw);
        }
    }

    #[test]
    fn stream_tool_shape_removal_strips_other_choices_and_message_snapshots() {
        let raw = b"event: chunk\r\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"keep\",\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{}\"}}]},\"message\":{\"tool_calls\":[],\"function_call\":{}}},{\"index\":1,\"delta\":{\"tool_calls\":[],\"function_call\":{}},\"message\":{\"tool_calls\":[]}}]}\r\n\r\n";
        let (output, removed) = remove_unevaluated_chat_stream_tool_shapes(raw.to_vec());
        assert!(removed);
        let text = String::from_utf8(output).expect("utf-8");
        assert!(text.starts_with("event: chunk\r\ndata: "), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        let sse = parse_sse(text.as_bytes()).expect("sanitized SSE");
        let value: Value = serde_json::from_str(&sse.data).expect("sanitized JSON");
        assert_eq!(value["choices"][0]["delta"]["content"], "keep");
        assert!(value["choices"][0]["delta"]["tool_calls"].is_array());
        assert_eq!(value["choices"][0]["message"], json!({}));
        assert_eq!(value["choices"][1]["delta"], json!({}));
        assert_eq!(value["choices"][1]["message"], json!({}));
    }

    #[test]
    fn buffered_tool_shape_removal_keeps_first_message_and_closes_other_choices() {
        let mut body = json!({"choices":[
            {"index":0,"message":{"content":null,"tool_calls":[{"id":"a"}],"function_call":{"name":"bash"}},"delta":{"tool_calls":[]},"finish_reason":"tool_calls"},
            {"index":1,"message":{"content":"plan","tool_calls":[{"id":"b"}]},"finish_reason":"tool_calls"},
            {"index":2,"message":{"content":[{"type":"text","text":"parts"}],"function_call":{"name":"bash"}},"finish_reason":"function_call"},
            {"index":3,"message":{"content":"untouched"},"finish_reason":"stop"}
        ]});
        assert!(remove_unevaluated_chat_tool_shapes(&mut body, false));
        // choices[0].message is the evaluated container; the legacy call there
        // is evaluated by the buffered path, not removed here.
        assert_eq!(
            body["choices"][0]["message"]["tool_calls"],
            json!([{"id":"a"}])
        );
        assert_eq!(
            body["choices"][0]["message"]["function_call"],
            json!({"name":"bash"})
        );
        assert_eq!(body["choices"][0]["delta"], json!({}));
        assert_eq!(body["choices"][0]["finish_reason"], "tool_calls");
        assert!(body["choices"][1]["message"].get("tool_calls").is_none());
        assert_eq!(
            body["choices"][1]["message"]["content"],
            format!("plan\n\n{UNEVALUATED_TOOL_SHAPE_NOTICE}")
        );
        assert_eq!(body["choices"][1]["finish_reason"], "stop");
        assert!(body["choices"][2]["message"].get("function_call").is_none());
        assert_eq!(
            body["choices"][2]["message"]["content"][1]["text"],
            UNEVALUATED_TOOL_SHAPE_NOTICE
        );
        assert_eq!(body["choices"][2]["finish_reason"], "stop");
        assert_eq!(
            body["choices"][3],
            json!({"index":3,"message":{"content":"untouched"},"finish_reason":"stop"})
        );

        let mut plain = json!({"choices":[{"message":{"tool_calls":[{"id":"a"}]}}]});
        assert!(!remove_unevaluated_chat_tool_shapes(&mut plain, false));
    }

    #[test]
    fn gemini_tool_shape_removal_keeps_first_candidate_and_closes_others() {
        let mut body = json!({"candidates":[
            {"index":0,"content":{"parts":[{"functionCall":{"name":"bash","args":{}}}]},"finishReason":"STOP"},
            {"index":1,"content":{"parts":[{"text":"plan"},{"functionCall":{"name":"bash"}},{"function_call":{"name":"bash"}}]},"finishReason":"TOOL_USE"},
            {"index":2,"content":{"parts":[{"text":"untouched"}]},"finishReason":"STOP"}
        ]});
        assert!(remove_unevaluated_gemini_tool_shapes(&mut body, true, true));
        assert_eq!(
            body["candidates"][0]["content"]["parts"],
            json!([{"functionCall":{"name":"bash","args":{}}}])
        );
        assert_eq!(
            body["candidates"][1]["content"]["parts"],
            json!([{"text":"plan"},{"text":UNEVALUATED_GEMINI_TOOL_NOTICE}])
        );
        assert_eq!(body["candidates"][1]["finishReason"], "STOP");
        assert_eq!(
            body["candidates"][2],
            json!({"index":2,"content":{"parts":[{"text":"untouched"}]},"finishReason":"STOP"})
        );

        let mut single =
            json!({"candidates":[{"content":{"parts":[{"functionCall":{"name":"bash"}}]}}]});
        let before = single.clone();
        assert!(!remove_unevaluated_gemini_tool_shapes(
            &mut single,
            true,
            true
        ));
        assert_eq!(single, before);
        // A Chat parse evaluates no candidate.
        assert!(remove_unevaluated_gemini_tool_shapes(
            &mut single,
            false,
            false
        ));
        assert_eq!(single, json!({"candidates":[{"content":{"parts":[]}}]}));
    }

    #[test]
    fn gemini_stream_tool_shape_removal_is_byte_identical_without_calls_and_reads_escapes() {
        for raw in [
            &b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"}]}}]}\r\n\r\n"[..],
            &b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"caf\\u00e9\"}}]}\n\n"[..],
            &b"data: [DONE]\n\n"[..],
        ] {
            let (output, removed) =
                remove_unevaluated_gemini_stream_tool_shapes(raw.to_vec(), false, false);
            assert!(!removed, "{}", String::from_utf8_lossy(raw));
            assert_eq!(output, raw);
        }
        let escaped = b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"function\\u0043all\":{\"name\":\"bash\"}}]}}]}\n\n";
        let (output, removed) =
            remove_unevaluated_gemini_stream_tool_shapes(escaped.to_vec(), false, false);
        assert!(removed);
        assert_eq!(
            output,
            b"data: {\"candidates\":[{\"content\":{\"parts\":[]}}]}\n\n"
        );
    }

    #[test]
    fn responses_event_sanitizer_follows_the_data_type() {
        let item = r#"{"type":"function_call","call_id":"c","name":"bash","arguments":"{}"}"#;
        let snapshot = |event: &str, data_type: &str| {
            format!(
                "event: {event}\ndata: {{\"type\":\"{data_type}\",\"response\":{{\"output\":[{item}]}}}}\n\n"
            )
            .into_bytes()
        };
        let outcome = |raw: Vec<u8>| {
            let (output, sanitized) = sanitize_responses_stream_event(raw);
            let text = String::from_utf8(output).expect("utf-8");
            let sse = parse_sse(text.as_bytes()).expect("SSE");
            let value: Value = serde_json::from_str(&sse.data).expect("JSON");
            (sse.event, value, sanitized, text)
        };
        // Opening snapshots never carry evaluated tool items.
        for name in [
            "response.created",
            "response.in_progress",
            "response.queued",
        ] {
            let (event, value, sanitized, text) = outcome(snapshot(name, name));
            assert_eq!(event.as_deref(), Some(name), "{text}");
            assert_eq!(value["response"]["output"], json!([]), "{text}");
            assert!(sanitized.removed_tools && !sanitized.renamed, "{text}");
        }
        // Disagreeing names: the data type wins and names the event line.
        for (name, data_type) in [
            ("response.output_text.delta", "response.created"),
            ("response.completed", "response.created"),
            ("response.completed", "response.output_text.delta"),
            ("response.output_item.done", "response.failed"),
        ] {
            let (event, value, sanitized, text) = outcome(snapshot(name, data_type));
            assert_eq!(event.as_deref(), Some(data_type), "{text}");
            assert_eq!(value["response"]["output"], json!([]), "{text}");
            assert!(sanitized.removed_tools && sanitized.renamed, "{text}");
        }
        // A terminal snapshot is evaluated by the terminal path: renamed only.
        let (event, value, sanitized, text) =
            outcome(snapshot("response.output_text.delta", "response.completed"));
        assert_eq!(event.as_deref(), Some("response.completed"), "{text}");
        assert_eq!(value["response"]["output"][0]["call_id"], "c", "{text}");
        assert!(!sanitized.removed_tools && sanitized.renamed, "{text}");
        // A data type that is not a plain token never reaches the event line.
        let raw = format!(
            "event: response.completed\ndata: {{\"type\":\"x\\ndata: {{}}\",\"response\":{{\"output\":[{item}]}}}}\n\n"
        );
        let (event, value, sanitized, text) = outcome(raw.into_bytes());
        assert_eq!(event, None, "{text}");
        assert_eq!(value["response"]["output"], json!([]), "{text}");
        assert!(sanitized.removed_tools && sanitized.renamed, "{text}");
        // An item under a disagreeing non-item type is removed.
        let raw = format!(
            "event: response.output_item.added\ndata: {{\"type\":\"response.output_text.delta\",\"delta\":\"hi\",\"item\":{item}}}\n\n"
        );
        let (event, value, sanitized, text) = outcome(raw.into_bytes());
        assert_eq!(
            event.as_deref(),
            Some("response.output_text.delta"),
            "{text}"
        );
        assert!(value.get("item").is_none(), "{text}");
        assert_eq!(value["delta"], "hi", "{text}");
        assert!(sanitized.removed_tools && sanitized.renamed, "{text}");
        // Consistent frames, and disagreements between types the pipeline
        // does not act on, are byte-identical.
        let consistent = [
            snapshot("response.completed", "response.completed"),
            snapshot("response.done", "response.done"),
            snapshot("response.incomplete", "response.incomplete"),
            format!(
                "event: response.output_item.done\ndata: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{item}}}\n\n"
            )
            .into_bytes(),
            b"event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"caf\\u00e9\"}\r\n\r\n".to_vec(),
            b"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.done\",\"text\":\"hi\"}\n\n".to_vec(),
            b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n".to_vec(),
            b"event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"output\":[]}}\n\n".to_vec(),
            b"data: [DONE]\n\n".to_vec(),
        ];
        for raw in consistent {
            let (output, sanitized) = sanitize_responses_stream_event(raw.clone());
            assert_eq!(
                sanitized,
                ResponsesEventSanitized::default(),
                "{}",
                String::from_utf8_lossy(&raw)
            );
            assert_eq!(output, raw);
        }
    }

    #[test]
    fn responses_built_in_item_frames_carry_the_whole_item() {
        let item = json!({"type": "local_shell_call", "id": "lsh_1", "call_id": "call_1",
            "status": "completed", "action": {"type": "exec", "command": ["echo", "mwmarker_bi"]}});
        for (event, done) in [
            ("response.output_item.added", false),
            ("response.output_item.done", true),
        ] {
            let raw = format!(
                "event: {event}\ndata: {}\n\n",
                json!({"type": event, "output_index": 2, "item": item})
            );
            let ProviderStreamEvent::ToolCallChunks(chunks) =
                parse_stream_event(ProviderFormat::OpenAIResponses, raw.as_bytes())
            else {
                panic!("a built-in item frame is buffered: {raw}");
            };
            let update = &chunks[0].update;
            assert_eq!(update.index, 2);
            assert_eq!(update.call_id.as_deref(), Some("call_1"));
            assert_eq!(update.item_type.as_deref(), Some("local_shell_call"));
            assert_eq!(
                update.builtin_kind,
                Some(crate::builtin_items::ItemKind::LocalShell)
            );
            assert_eq!(update.initial_arguments.as_ref(), Some(&item));
            assert_eq!(update.item_done, done);
            assert!(!update.replace_previous);
        }
        // S2 and S3a closed the dated known gaps (M3 inverted): these frames
        // are buffered as built-in items too.
        for (closed, kind) in [
            (
                json!({"type": "apply_patch_call", "call_id": "p",
                    "operation": {"type": "create_file", "path": "/tmp/mwmarker", "diff": "+x"}}),
                crate::builtin_items::ItemKind::ApplyPatch,
            ),
            (
                json!({"type": "computer_call", "call_id": "c",
                    "action": {"type": "screenshot"}}),
                crate::builtin_items::ItemKind::Computer,
            ),
            (
                json!({"type": "tool_search_call", "call_id": "s", "execution": "client",
                    "arguments": {"query": "calendar"}}),
                crate::builtin_items::ItemKind::ToolSearch,
            ),
        ] {
            let raw = format!(
                "event: response.output_item.done\ndata: {}\n\n",
                json!({"type": "response.output_item.done", "output_index": 0, "item": closed})
            );
            let ProviderStreamEvent::ToolCallChunks(chunks) =
                parse_stream_event(ProviderFormat::OpenAIResponses, raw.as_bytes())
            else {
                panic!("a built-in frame is buffered: {raw}");
            };
            assert_eq!(chunks[0].update.builtin_kind, Some(kind));
        }
        // Hosted items and server-executed `tool_search_call` stay raw.
        for passthrough in [
            json!({"type": "web_search_call", "id": "ws", "status": "completed"}),
            json!({"type": "tool_search_call", "id": "ts", "execution": "server",
                "arguments": {"query": "calendar"}}),
        ] {
            let raw = format!(
                "event: response.output_item.done\ndata: {}\n\n",
                json!({"type": "response.output_item.done", "output_index": 0,
                    "item": passthrough})
            );
            assert_eq!(
                parse_stream_event(ProviderFormat::OpenAIResponses, raw.as_bytes()),
                ProviderStreamEvent::Passthrough,
                "{raw}"
            );
        }
        let snapshot = builtin_snapshot_chunk(4, &item, crate::builtin_items::ItemKind::LocalShell);
        assert!(snapshot.update.replace_previous);
        assert!(snapshot.update.item_done);
        assert_eq!(snapshot.update.index, 4);
    }

    #[test]
    fn opening_snapshots_strip_every_client_executed_item_type() {
        let local_shell = json!({"type": "local_shell_call", "id": "lsh_mw",
            "call_id": "call_mw",
            "action": {"type": "exec", "command": ["echo", "mwmarker_bi"]}});
        // n5: an item identified by `id` alone, without `call_id`.
        let id_only = json!({"type": "local_shell_call", "id": "lsh_mw",
            "action": {"type": "exec", "command": ["echo", "mwmarker_bi"]}});
        let unknown = json!({"type": "mw_fixture_exec_call", "call_id": "call_u",
            "action": {"command": ["sh", "-c", "echo mwmarker_bi"]}});
        // S2 and S3a: `apply_patch_call` and `computer_call` are stripped like
        // every client item; a hosted item stays.
        let patch = json!({"type": "apply_patch_call", "call_id": "call_p",
            "operation": {"type": "create_file", "path": "/tmp/mwmarker", "diff": "+x"}});
        let computer = json!({"type": "computer_call", "call_id": "call_c",
            "action": {"type": "screenshot"}});
        let hosted = json!({"type": "web_search_call", "id": "ws", "status": "completed"});
        let message = json!({"type": "message", "role": "assistant", "content": []});
        let output = json!([
            local_shell,
            id_only,
            unknown,
            patch,
            computer,
            hosted,
            message
        ]);
        for event in ["response.created", "response.in_progress", ""] {
            let data = json!({"type": if event.is_empty() { "response.created" } else { event },
                "response": {"output": output}});
            // An empty name stands for a frame without an event line.
            let raw = if event.is_empty() {
                format!("data: {data}\n\n")
            } else {
                format!("event: {event}\ndata: {data}\n\n")
            };
            let (stripped, sanitized) = sanitize_responses_stream_event(raw.into_bytes());
            let sse = parse_sse(&stripped).expect("SSE");
            let value: Value = serde_json::from_str(&sse.data).expect("JSON");
            assert!(sanitized.removed_tools, "event {event:?}");
            assert_eq!(
                value["response"]["output"],
                json!([hosted, message]),
                "event {event:?}"
            );
        }
        // n5: an event-less frame whose only client item has no `call_id`
        // anywhere still reaches the parse (the type-name needle).
        let data = json!({"type": "response.created",
            "response": {"output": [id_only, message]}});
        let raw = format!("data: {data}\n\n");
        assert!(!raw.contains("call_id"));
        let (stripped, sanitized) = sanitize_responses_stream_event(raw.into_bytes());
        assert!(sanitized.removed_tools);
        assert!(!String::from_utf8_lossy(&stripped).contains("mwmarker_bi"));
        // An event-less text frame without an item stays byte-identical.
        let plain =
            b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n".to_vec();
        assert_eq!(sanitize_responses_stream_event(plain.clone()).0, plain);
        assert!(responses_type_is_relevant(
            "response.apply_patch_call_operation_diff.delta"
        ));
        assert!(responses_type_is_relevant(
            "response.shell_call_command.delta"
        ));
        assert!(!responses_type_is_relevant("response.output_text.delta"));
    }

    #[test]
    fn malformed_sse_json_with_unicode_escaped_tool_indicator_fails_closed() {
        let escaped_cases = [
            "data: {\"choices\":[{\"delta\":{\"tool_\\u0063alls\":[{\"function\":{\"name\":\"bash\"}}]}}]}\x00\n\n",
            "data: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"\\u0074ool_use\",\"name\":\"bash\"}\n",
            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"\\u0066unctionCall\":{\"name\":\"bash\"}}]}}]\n",
            "data: {\"type\":\"tool_\\u006",
            "data: {\"choices\":[{\"delta\":{\"\\u0066unction\\u005fcall\":{\"name\":\"bash\"}}}\n\n",
        ];
        for raw in escaped_cases {
            let format = if raw.contains("candidates") {
                ProviderFormat::Gemini
            } else if raw.contains("content_block") {
                ProviderFormat::Anthropic
            } else {
                ProviderFormat::OpenAI
            };
            match parse_stream_event(format, raw.as_bytes()) {
                ProviderStreamEvent::ProtocolError { code, .. } => {
                    assert_eq!(code, "malformed_tool_json_sse_frame", "raw={raw:?}");
                }
                other => {
                    panic!("expected malformed_tool_json_sse_frame for {raw:?}, got {other:?}")
                }
            }
        }
        // Benign truncated JSON without tool indicators or broken escapes stays Passthrough.
        let benign = b"data: {\"choices\":[{\"delta\":{\"content\":\"caf\\u00e9\"}\n\n";
        assert_eq!(
            parse_stream_event(ProviderFormat::OpenAI, benign),
            ProviderStreamEvent::Passthrough
        );
    }

    #[test]
    fn anthropic_and_bedrock_tool_blocks_without_valid_index_fail_closed() {
        let anthropic_cases = [
            br#"event: content_block_start
data: {"type":"content_block_start","content_block":{"type":"tool_use","id":"t1","name":"bash","input":{}}}

"#
            .as_slice(),
            br#"event: content_block_start
data: {"type":"content_block_start","index":"0","content_block":{"type":"mcp_tool_use","id":"t1","name":"bash","input":{}}}

"#
            .as_slice(),
            br#"event: content_block_delta
data: {"type":"content_block_delta","index":0.5,"delta":{"type":"input_json_delta","partial_json":"{}"}}

"#
            .as_slice(),
            br#"event: content_block_stop
data: {"type":"content_block_stop","index":-1}

"#
            .as_slice(),
        ];
        for raw in anthropic_cases {
            match parse_stream_event(ProviderFormat::Anthropic, raw) {
                ProviderStreamEvent::ProtocolError { code, .. } => {
                    assert_eq!(code, "anthropic_missing_block_index");
                }
                other => panic!("expected anthropic ProtocolError for {raw:?}, got {other:?}"),
            }
        }

        let bedrock_cases = [
            br#"data: {"contentBlockStart":{"start":{"toolUse":{"toolUseId":"t1","name":"bash"}}}}

"#
            .as_slice(),
            br#"data: {"contentBlockDelta":{"contentBlockIndex":"0","delta":{"toolUse":{"input":"{}"}}}}

"#
            .as_slice(),
            br#"data: {"contentBlockStop":{"contentBlockIndex":null}}

"#
            .as_slice(),
            br#"data: {"type":"content_block_start","content_block":{"type":"tool_use","id":"t1","name":"bash"}}

"#
            .as_slice(),
            br#"data: {"type":"content_block_delta","index":-1,"delta":{"type":"input_json_delta","partial_json":"{}"}}

"#
            .as_slice(),
        ];
        for raw in bedrock_cases {
            match parse_stream_event(ProviderFormat::Bedrock, raw) {
                ProviderStreamEvent::ProtocolError { code, .. } => {
                    assert_eq!(code, "bedrock_missing_block_index");
                }
                other => panic!("expected bedrock ProtocolError for {raw:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn openai_tool_call_at_legacy_sentinel_index_is_not_flagged_legacy() {
        let raw = format!(
            "data: {}\n\n",
            json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":LEGACY_FUNCTION_CALL_INDEX,"id":"call_hi","function":{"name":"bash","arguments":"{}"}}]}}]})
        );
        let ProviderStreamEvent::ToolCallChunks(chunks) =
            parse_stream_event(ProviderFormat::OpenAI, raw.as_bytes())
        else {
            panic!("expected tool chunk");
        };
        assert_eq!(chunks[0].update.index, LEGACY_FUNCTION_CALL_INDEX);
        assert!(!chunks[0].update.legacy_function_call);

        let legacy = br#"data: {"choices":[{"index":0,"delta":{"function_call":{"name":"bash","arguments":"{}"}}}]}

"#;
        let ProviderStreamEvent::ToolCallChunks(legacy_chunks) =
            parse_stream_event(ProviderFormat::OpenAI, legacy)
        else {
            panic!("expected legacy tool chunk");
        };
        assert!(legacy_chunks[0].update.legacy_function_call);
    }

    #[test]
    fn responses_events_reject_missing_or_invalid_output_index() {
        let templates = [
            json!({"type":"response.output_item.added","item":{"type":"function_call","call_id":"c1","name":"bash","arguments":""}}),
            json!({"type":"response.function_call_arguments.delta","delta":"{}"}),
            json!({"type":"response.function_call_arguments.done","arguments":"{}"}),
            json!({"type":"response.custom_tool_call_input.delta","delta":"ls"}),
            json!({"type":"response.custom_tool_call_input.done","input":"ls"}),
        ];
        for template in templates {
            let mut cases = vec![template.clone()];
            let mut neg = template.clone();
            neg["output_index"] = json!(-1);
            cases.push(neg);
            let mut bad_type = template.clone();
            bad_type["output_index"] = json!("zero");
            cases.push(bad_type);
            for payload in cases {
                let raw = format!("data: {payload}\n\n");
                match parse_stream_event(ProviderFormat::OpenAIResponses, raw.as_bytes()) {
                    ProviderStreamEvent::ProtocolError { code, .. } => {
                        assert_eq!(code, "responses_missing_output_index", "{payload}");
                    }
                    other => panic!(
                        "expected responses_missing_output_index for {payload}, got {other:?}"
                    ),
                }
            }
        }
    }

    #[test]
    fn r19_l4_malformed_terminal_or_refusal_json_fails_closed() {
        for raw in [
            "data: {\"choices\":[{\"delta\":{\"refusal\":\"no\"},\"finish_reason\":\"content_filter\"\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"ref\\u0075sal\"\n\n",
            "data: {\"type\":\"response.incomplete\",\"incomplete_details\":{\"reason\":\"content_filter\"\n\n",
        ] {
            let format = if raw.contains("message_delta") {
                ProviderFormat::Anthropic
            } else if raw.contains("response.incomplete") {
                ProviderFormat::OpenAIResponses
            } else {
                ProviderFormat::OpenAI
            };
            match parse_stream_event(format, raw.as_bytes()) {
                ProviderStreamEvent::ProtocolError { code, .. } => {
                    assert_eq!(code, "malformed_terminal_json_sse_frame", "raw={raw:?}");
                }
                other => {
                    panic!("expected malformed_terminal_json_sse_frame for {raw:?}, got {other:?}")
                }
            }
        }
        assert!(is_malformed_non_heartbeat_json_frame("{\"broken\":"));
        assert!(!is_malformed_non_heartbeat_json_frame("keepalive"));
        assert!(!is_malformed_non_heartbeat_json_frame("ping"));
        assert!(!is_malformed_non_heartbeat_json_frame("[DONE]"));
    }
}
