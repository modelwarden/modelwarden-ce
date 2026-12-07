//! A privacy-safe description of a request body's shape, for diagnosing an
//! upstream 4xx whose body is withheld (`forward::upstream_error_summary`).
//!
//! The line carries structure only: allow-listed top-level field names,
//! counts, byte sizes, and names taken from fixed allow-lists (roles,
//! content-part types, tool types, JSON-schema keywords, `tool_choice`
//! kinds). It never carries a value the client wrote: no text, no tool or
//! property names, no descriptions, no enum values, no model name. A name
//! outside an allow-list is counted, never printed. (reviewer's note,
//! 2026-11-29: the `mini` route's withheld 189-byte 400.)
//!
//! The shape is taken at send time, from the finalized bytes of each refused
//! send ([`note_send`], called by `forward::send_request` after the
//! send-time rewrites), never recomputed after the response (review #22929).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::protocol_bridge::WireProtocol;

/// A refused (4xx) send of a bridged call: its status, the wire it went out
/// on, and the shape of the exact bytes sent.
#[derive(Clone, Debug)]
pub(crate) struct RefusedSend {
    pub(crate) status: u16,
    pub(crate) protocol: WireProtocol,
    pub(crate) shape: String,
}

#[derive(Default)]
struct SendWatch {
    /// The wire of the call's next sends when they are bridged, else `None`.
    bridged: Option<WireProtocol>,
    /// The call's last send, when it was a bridged 4xx.
    last: Option<RefusedSend>,
}

tokio::task_local! {
    static SEND_WATCH: RefCell<SendWatch>;
}

/// Runs one bridged-call attempt chain with its sends watched, returning its
/// output and its last refused bridged send, if the last send was one.
pub(crate) async fn watch_sends<F: std::future::Future>(
    call: F,
) -> (F::Output, Option<RefusedSend>) {
    SEND_WATCH
        .scope(RefCell::new(SendWatch::default()), async move {
            let output = call.await;
            let last = SEND_WATCH.with(|watch| watch.borrow_mut().last.take());
            (output, last)
        })
        .await
}

/// The wire the watched call's next sends go out on, `None` when they are
/// not bridged. A no-op outside [`watch_sends`].
pub(crate) fn set_dispatch(bridged: Option<WireProtocol>) {
    let _ = SEND_WATCH.try_with(|watch| watch.borrow_mut().bridged = bridged);
}

/// Takes the last refused send before a retry whose failure may hand the
/// original error back ([`restore_refused`]).
pub(crate) fn take_refused() -> Option<RefusedSend> {
    SEND_WATCH
        .try_with(|watch| watch.borrow_mut().last.take())
        .ok()
        .flatten()
}

/// Puts back the send whose error the call returns after all.
pub(crate) fn restore_refused(refused: Option<RefusedSend>) {
    let _ = SEND_WATCH.try_with(|watch| watch.borrow_mut().last = refused);
}

/// What the line says instead of a shape when the refusal answered a
/// followed redirect: the request refused is not provably the bytes sent (a
/// 303 turns the POST into a body-less GET; review #22962).
pub(crate) const AFTER_REDIRECT: &str = "after a redirect, shape not provable";

/// One send's outcome, with the finalized bytes that went out. Describes
/// them only for a bridged 4xx inside [`watch_sends`], and only when the
/// response answered those bytes (`followed_redirect` false); any other send
/// clears the last refusal. A no-op outside a watched call.
pub(crate) fn note_send(status: u16, sent: &[u8], followed_redirect: bool) {
    let _ = SEND_WATCH.try_with(|watch| {
        let mut watch = watch.borrow_mut();
        watch.last = match watch.bridged {
            Some(protocol) if (400..500).contains(&status) => Some(RefusedSend {
                status,
                protocol,
                shape: if followed_redirect {
                    AFTER_REDIRECT.to_owned()
                } else {
                    describe(sent)
                },
            }),
            _ => None,
        };
    });
}

/// JSON-schema keywords (2020-12, draft-07 and the OpenAPI additions) that
/// the line may name. Anything else is counted as an unknown keyword.
const SCHEMA_KEYWORDS: &[&str] = &[
    "$anchor",
    "$comment",
    "$defs",
    "$dynamicAnchor",
    "$dynamicRef",
    "$id",
    "$ref",
    "$schema",
    "additionalItems",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "contains",
    "contentEncoding",
    "contentMediaType",
    "contentSchema",
    "default",
    "definitions",
    "dependencies",
    "dependentRequired",
    "dependentSchemas",
    "deprecated",
    "description",
    "discriminator",
    "else",
    "enum",
    "example",
    "examples",
    "exclusiveMaximum",
    "exclusiveMinimum",
    "format",
    "if",
    "items",
    "maxContains",
    "maxItems",
    "maxLength",
    "maxProperties",
    "maximum",
    "minContains",
    "minItems",
    "minLength",
    "minProperties",
    "minimum",
    "multipleOf",
    "not",
    "nullable",
    "oneOf",
    "pattern",
    "patternProperties",
    "prefixItems",
    "properties",
    "propertyNames",
    "readOnly",
    "required",
    "strict",
    "then",
    "title",
    "type",
    "unevaluatedItems",
    "unevaluatedProperties",
    "uniqueItems",
    "writeOnly",
];

/// Keywords whose value maps names (client-written) to sub-schemas.
const NAMED_SCHEMA_MAPS: &[&str] = &[
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];

/// Keywords whose value is one sub-schema (or, for `items`, a list of them).
const SUB_SCHEMAS: &[&str] = &[
    "items",
    "additionalItems",
    "additionalProperties",
    "contains",
    "contentSchema",
    "else",
    "if",
    "not",
    "propertyNames",
    "then",
    "unevaluatedItems",
    "unevaluatedProperties",
];

/// Keywords whose value is a list of sub-schemas.
const SCHEMA_LISTS: &[&str] = &["allOf", "anyOf", "oneOf", "prefixItems"];

const ROLES: &[&str] = &[
    "assistant",
    "developer",
    "function",
    "model",
    "system",
    "tool",
    "user",
];

const PART_TYPES: &[&str] = &[
    "audio",
    "document",
    "file",
    "function_call",
    "function_call_output",
    "image",
    "image_url",
    "input_audio",
    "input_file",
    "input_image",
    "input_text",
    "item_reference",
    "message",
    "output_text",
    "reasoning",
    "redacted_thinking",
    "refusal",
    "text",
    "thinking",
    "tool_result",
    "tool_use",
];

/// Gemini parts carry their kind as the object key, not a `type` field.
const GEMINI_PART_KEYS: &[&str] = &[
    "executableCode",
    "fileData",
    "functionCall",
    "functionResponse",
    "inlineData",
    "text",
    "thought",
];

const TOOL_TYPES: &[&str] = &[
    "code_interpreter",
    "computer_use_preview",
    "custom",
    "file_search",
    "function",
    "image_generation",
    "local_shell",
    "mcp",
    "web_search",
    "web_search_preview",
];

const TOOL_CHOICE_KINDS: &[&str] = &["any", "auto", "none", "required", "function", "tool"];

/// Top-level request fields of the Chat, Messages, Responses, Gemini and
/// Ollama protocols and their common extensions; any other key is counted.
const TOP_LEVEL_FIELDS: &[&str] = &[
    "audio",
    "background",
    "betas",
    "cachedContent",
    "chat_template_kwargs",
    "container",
    "contents",
    "context_management",
    "conversation",
    "enable_thinking",
    "format",
    "frequency_penalty",
    "function_call",
    "functions",
    "generationConfig",
    "include",
    "input",
    "instructions",
    "keep_alive",
    "logit_bias",
    "logprobs",
    "max_completion_tokens",
    "max_output_tokens",
    "max_tokens",
    "max_tool_calls",
    "mcp_servers",
    "messages",
    "metadata",
    "min_p",
    "modalities",
    "model",
    "n",
    "options",
    "output_config",
    "parallel_tool_calls",
    "prediction",
    "presence_penalty",
    "previous_response_id",
    "prompt",
    "prompt_cache_key",
    "prompt_mode",
    "random_seed",
    "reasoning",
    "reasoning_effort",
    "repetition_penalty",
    "response_format",
    "safe_prompt",
    "safetySettings",
    "safety_identifier",
    "seed",
    "service_tier",
    "stop",
    "stop_sequences",
    "store",
    "stream",
    "stream_options",
    "system",
    "systemInstruction",
    "temperature",
    "text",
    "think",
    "thinking",
    "toolConfig",
    "tool_choice",
    "tools",
    "top_k",
    "top_logprobs",
    "top_p",
    "truncation",
    "user",
    "verbosity",
    "web_search_options",
];

/// Keys a conversation item may carry, by protocol; any other is counted.
const MESSAGE_KEYS: &[&str] = &[
    "arguments",
    "audio",
    "cache_control",
    "call_id",
    "content",
    "encrypted_content",
    "function_call",
    "id",
    "name",
    "output",
    "partial",
    "parts",
    "prefix",
    "reasoning",
    "reasoning_content",
    "refusal",
    "role",
    "signature",
    "status",
    "summary",
    "thinking",
    "tool_call_id",
    "tool_calls",
    "type",
];

/// Keys a content part may carry, by protocol; any other is counted.
const PART_KEYS: &[&str] = &[
    "annotations",
    "cache_control",
    "citations",
    "content",
    "data",
    "detail",
    "executableCode",
    "file",
    "fileData",
    "file_id",
    "filename",
    "functionCall",
    "functionResponse",
    "id",
    "image_url",
    "inlineData",
    "input",
    "input_audio",
    "is_error",
    "logprobs",
    "media_type",
    "name",
    "signature",
    "source",
    "text",
    "thinking",
    "thought",
    "thoughtSignature",
    "tool_use_id",
    "type",
    "url",
];

/// Numeric request settings whose values the line may print: limits a
/// provider can refuse (an output cap above its maximum, a sampling value
/// out of range). Numbers only, never text.
const NUMERIC_SETTINGS: &[&str] = &[
    "frequency_penalty",
    "max_completion_tokens",
    "max_output_tokens",
    "max_tokens",
    "n",
    "presence_penalty",
    "temperature",
    "top_k",
    "top_p",
];

const EFFORTS: &[&str] = &["high", "low", "max", "medium", "minimal", "none", "xhigh"];
const THINKING_TYPES: &[&str] = &["adaptive", "auto", "disabled", "enabled"];

/// Upper bounds, so a hostile body cannot make the description expensive.
const MAX_SCHEMA_DEPTH: usize = 64;
const MAX_SCHEMA_NODES: usize = 20_000;
const MAX_ROLES_SHOWN: usize = 12;
const MAX_WALK_NODES: usize = 50_000;

/// The shape of `body` as one line, or a note when it is not a JSON object.
pub(crate) fn describe(body: &[u8]) -> String {
    let value = match serde_json::from_slice::<Value>(body) {
        Ok(value) => value,
        Err(_) => return format!("bytes={} not JSON", body.len()),
    };
    let Some(object) = value.as_object() else {
        return format!("bytes={} JSON {}", body.len(), kind(&value));
    };
    let mut parts = vec![format!("bytes={}", body.len())];
    parts.push(fields(object));
    parts.extend(settings(object));
    parts.extend(messages(object));
    parts.extend(tools(object));
    if let Some(choice) = object.get("tool_choice") {
        parts.push(format!("tool_choice={}", tool_choice_kind(choice)));
    }
    let mut marks = 0usize;
    let mut nodes = 0usize;
    count_cache_marks(&value, &mut marks, &mut nodes);
    parts.push(format!("cache_control_marks={marks}"));
    parts.join(" ")
}

/// Settings a provider commonly refuses: allow-listed numeric limits, the
/// stream flag, the system field's kind, the thinking type and budget, and
/// an allow-listed reasoning effort.
///
/// Numbers print as `name(value)`, never `name=value`: the error store
/// redacts every report on push, and its credential rule masks the value
/// after any `…token…=` (`max_tokens`, `budget_tokens`), which would hide the
/// very caps a refusal is most often about.
fn settings(object: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    for key in NUMERIC_SETTINGS {
        if let Some(number) = object.get(*key).filter(|value| value.is_number()) {
            out.push(format!("{key}({number})"));
        }
    }
    if let Some(Value::Bool(stream)) = object.get("stream") {
        out.push(format!("stream={stream}"));
    }
    match object.get("system") {
        Some(Value::Array(blocks)) => out.push(format!("system=array({})", blocks.len())),
        Some(other) => out.push(format!("system={}", kind(other))),
        None => {}
    }
    if let Some(thinking) = object.get("thinking") {
        let kind = allowed(thinking.get("type").and_then(Value::as_str), THINKING_TYPES);
        match thinking
            .get("budget_tokens")
            .filter(|value| value.is_number())
        {
            Some(budget) => out.push(format!("thinking={kind}/budget_tokens({budget})")),
            None => out.push(format!("thinking={kind}")),
        }
    }
    if let Some(effort) = object.get("reasoning_effort") {
        out.push(format!(
            "reasoning_effort={}",
            allowed(effort.as_str(), EFFORTS)
        ));
    }
    if let Some(effort) = object
        .get("reasoning")
        .and_then(|reasoning| reasoning.get("effort"))
    {
        out.push(format!(
            "reasoning.effort={}",
            allowed(effort.as_str(), EFFORTS)
        ));
    }
    out
}

/// Objects anywhere in the body that carry a `cache_control` mark.
fn count_cache_marks(value: &Value, marks: &mut usize, nodes: &mut usize) {
    if *nodes >= MAX_WALK_NODES {
        return;
    }
    *nodes += 1;
    match value {
        Value::Object(object) => {
            if object.contains_key("cache_control") {
                *marks += 1;
            }
            for child in object.values() {
                count_cache_marks(child, marks, nodes);
            }
        }
        Value::Array(items) => {
            for child in items {
                count_cache_marks(child, marks, nodes);
            }
        }
        _ => {}
    }
}

/// The allow-listed key names of `object` into `seen`, the others counted.
fn note_keys(
    object: &Map<String, Value>,
    list: &'static [&'static str],
    seen: &mut BTreeSet<&'static str>,
    unknown: &mut usize,
) {
    for key in object.keys() {
        match list.iter().find(|name| **name == key.as_str()) {
            Some(name) => {
                seen.insert(*name);
            }
            None => *unknown += 1,
        }
    }
}

fn names(seen: &BTreeSet<&'static str>) -> String {
    seen.iter().copied().collect::<Vec<_>>().join(",")
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn json_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(0, |bytes| bytes.len())
}

/// The top-level field names, allow-listed ([`TOP_LEVEL_FIELDS`]); any other
/// key is only counted, since a client-chosen key (an identifier-looking
/// `acct_7f3a…` too) could carry data (review #22911).
fn fields(object: &Map<String, Value>) -> String {
    let mut named = BTreeSet::new();
    let mut other = 0usize;
    note_keys(object, TOP_LEVEL_FIELDS, &mut named, &mut other);
    if other > 0 {
        format!("fields=[{}] other_fields={other}", names(&named))
    } else {
        format!("fields=[{}]", names(&named))
    }
}

fn allowed<'a>(value: Option<&'a str>, list: &[&str]) -> &'a str {
    match value {
        Some(name) if list.contains(&name) => name,
        Some(_) => "other",
        None => "none",
    }
}

fn counts(map: &BTreeMap<&str, usize>) -> String {
    map.iter()
        .map(|(name, count)| format!("{name}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The conversation: `messages` (Chat, Messages), `input` (Responses) or
/// `contents` (Gemini).
fn messages(object: &Map<String, Value>) -> Vec<String> {
    let Some((field, list)) = ["messages", "input", "contents"]
        .iter()
        .find_map(|field| object.get(*field).map(|value| (*field, value)))
    else {
        return Vec::new();
    };
    let Some(items) = list.as_array() else {
        return vec![format!(
            "{field}={} {field}_bytes={}",
            kind(list),
            json_len(list)
        )];
    };
    let mut roles: Vec<&str> = Vec::new();
    let mut part_types: BTreeMap<&str, usize> = BTreeMap::new();
    let mut tool_calls = 0usize;
    let mut largest = 0usize;
    let mut message_keys = BTreeSet::new();
    let mut unknown_message_keys = 0usize;
    let mut part_keys = BTreeSet::new();
    let mut unknown_part_keys = 0usize;
    let mut empty_text = 0usize;
    for item in items {
        largest = largest.max(json_len(item));
        if let Some(object) = item.as_object() {
            note_keys(
                object,
                MESSAGE_KEYS,
                &mut message_keys,
                &mut unknown_message_keys,
            );
        }
        let role = item.get("role").and_then(Value::as_str);
        let role = match role {
            Some(_) => allowed(role, ROLES),
            // Responses input items without a role name their type.
            None => allowed(item.get("type").and_then(Value::as_str), PART_TYPES),
        };
        roles.push(role);
        if let Some(calls) = item.get("tool_calls").and_then(Value::as_array) {
            tool_calls += calls.len();
        }
        match item.get("content").or_else(|| item.get("parts")) {
            Some(Value::String(text)) => {
                *part_types.entry("string").or_default() += 1;
                if text.trim().is_empty() {
                    empty_text += 1;
                }
            }
            Some(Value::Array(parts)) => {
                for part in parts {
                    if let Some(object) = part.as_object() {
                        note_keys(object, PART_KEYS, &mut part_keys, &mut unknown_part_keys);
                    }
                    let is_text = matches!(
                        part.get("type").and_then(Value::as_str),
                        Some("text" | "input_text" | "output_text")
                    );
                    if is_text
                        && part
                            .get("text")
                            .and_then(Value::as_str)
                            .is_none_or(|text| text.trim().is_empty())
                    {
                        empty_text += 1;
                    }
                    let name = match part.get("type").and_then(Value::as_str) {
                        Some(kind) => allowed(Some(kind), PART_TYPES),
                        None => part
                            .as_object()
                            .and_then(|part| {
                                part.keys()
                                    .find(|key| GEMINI_PART_KEYS.contains(&key.as_str()))
                            })
                            .map_or("other", String::as_str),
                    };
                    *part_types.entry(name).or_default() += 1;
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => *part_types.entry("other").or_default() += 1,
        }
    }
    let shown: Vec<&str> = roles.iter().take(MAX_ROLES_SHOWN).copied().collect();
    let more = roles.len().saturating_sub(MAX_ROLES_SHOWN);
    let sequence = if more > 0 {
        format!("{},+{more}", shown.join(","))
    } else {
        shown.join(",")
    };
    vec![
        format!("{field}={}", items.len()),
        format!("roles=[{sequence}]"),
        format!("last={}", roles.last().copied().unwrap_or("none")),
        format!("parts{{{}}}", counts(&part_types)),
        format!("empty_text={empty_text}"),
        format!(
            "message_keys=[{}] unknown_message_keys={unknown_message_keys}",
            names(&message_keys)
        ),
        format!(
            "part_keys=[{}] unknown_part_keys={unknown_part_keys}",
            names(&part_keys)
        ),
        format!("history_tool_calls={tool_calls}"),
        format!("{field}_bytes={}", json_len(list)),
        format!("largest_item_bytes={largest}"),
    ]
}

#[derive(Default)]
struct SchemaWalk {
    keywords: BTreeSet<&'static str>,
    unknown: usize,
    max_depth: usize,
    nodes: usize,
    truncated: bool,
}

impl SchemaWalk {
    fn walk(&mut self, schema: &Value, depth: usize) {
        let Some(object) = schema.as_object() else {
            return;
        };
        if depth > MAX_SCHEMA_DEPTH || self.nodes >= MAX_SCHEMA_NODES {
            self.truncated = true;
            return;
        }
        self.nodes += 1;
        self.max_depth = self.max_depth.max(depth);
        for (key, value) in object {
            match SCHEMA_KEYWORDS
                .iter()
                .find(|keyword| **keyword == key.as_str())
            {
                Some(keyword) => {
                    self.keywords.insert(*keyword);
                }
                None => {
                    // Not printed: it may be a name the client wrote.
                    self.unknown += 1;
                    continue;
                }
            }
            let key = key.as_str();
            if NAMED_SCHEMA_MAPS.contains(&key) {
                if let Some(named) = value.as_object() {
                    for sub in named.values() {
                        self.walk(sub, depth + 1);
                    }
                }
            } else if SUB_SCHEMAS.contains(&key) {
                match value {
                    Value::Array(list) => list.iter().for_each(|sub| self.walk(sub, depth + 1)),
                    sub => self.walk(sub, depth + 1),
                }
            } else if SCHEMA_LISTS.contains(&key)
                && let Some(list) = value.as_array()
            {
                list.iter().for_each(|sub| self.walk(sub, depth + 1));
            }
        }
    }
}

/// The tools: count, types, bytes, and the JSON-schema keywords their
/// parameter schemas use.
fn tools(object: &Map<String, Value>) -> Vec<String> {
    let Some(list) = object.get("tools") else {
        return Vec::new();
    };
    let Some(tools) = list.as_array() else {
        return vec![format!("tools={}", kind(list))];
    };
    let mut types: BTreeMap<&str, usize> = BTreeMap::new();
    let mut walk = SchemaWalk::default();
    let mut schemas = 0usize;
    for tool in tools {
        let name = match tool.get("type").and_then(Value::as_str) {
            Some(kind) => allowed(Some(kind), TOOL_TYPES),
            None if tool.get("functionDeclarations").is_some() => "function_declarations",
            None => "untyped",
        };
        *types.entry(name).or_default() += 1;
        let mut found = Vec::new();
        if let Some(schema) = tool.pointer("/function/parameters") {
            found.push(schema);
        }
        for field in ["parameters", "input_schema"] {
            if let Some(schema) = tool.get(field) {
                found.push(schema);
            }
        }
        if let Some(declarations) = tool.get("functionDeclarations").and_then(Value::as_array) {
            found.extend(declarations.iter().filter_map(|d| d.get("parameters")));
        }
        for schema in found {
            schemas += 1;
            walk.walk(schema, 1);
        }
    }
    let mut out = vec![
        format!("tools={}", tools.len()),
        format!("tool_types{{{}}}", counts(&types)),
        format!("tool_bytes={}", json_len(list)),
        format!("tool_schemas={schemas}"),
        format!(
            "schema_keywords=[{}]",
            walk.keywords.iter().copied().collect::<Vec<_>>().join(",")
        ),
        format!("unknown_schema_keys={}", walk.unknown),
        format!("max_schema_depth={}", walk.max_depth),
    ];
    if walk.truncated {
        out.push("schema_walk=truncated".into());
    }
    out
}

fn tool_choice_kind(choice: &Value) -> String {
    match choice {
        Value::String(kind) => allowed(Some(kind), TOOL_CHOICE_KINDS).to_string(),
        Value::Object(object) => {
            let kind = allowed(
                object.get("type").and_then(Value::as_str),
                TOOL_CHOICE_KINDS,
            );
            // A named choice names a tool: say so, never which.
            let named = object.contains_key("name")
                || object
                    .get("function")
                    .is_some_and(|f| f.get("name").is_some());
            if named {
                format!("{kind}(named)")
            } else {
                kind.to_string()
            }
        }
        other => kind(other).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Strings the line must never carry: message text, a tool name, a
    /// property name, a description, an enum value, a pattern, a model name,
    /// a client-written schema key and a client-written top-level key.
    const CANARIES: &[&str] = &[
        "CANARY_TEXT",
        "CANARY_TOOL",
        "CANARY_PROPERTY",
        "CANARY_DESCRIPTION",
        "CANARY_ENUM",
        "CANARY_PATTERN",
        "CANARY_MODEL",
        "x-canary-vendor",
        "canary top level",
        "CANARY_SYSTEM",
        "CANARY_ARGS",
        // review #22911: an identifier-looking, secret-like top-level key.
        "acct_7f3a9c",
    ];

    fn chat_body() -> Value {
        json!({
            "model": "CANARY_MODEL",
            "stream": true,
            "max_tokens": 64,
            "canary top level": 1,
            "acct_7f3a9c41d2e8b05f": "CANARY_TEXT",
            "messages": [
                {"role": "system", "content": "CANARY_SYSTEM"},
                {"role": "user", "content": [
                    {"type": "text", "text": "CANARY_TEXT"},
                    {"type": "image_url", "image_url": {"url": "data:CANARY_TEXT"}}
                ]},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "CANARY_TOOL", "arguments": "CANARY_ARGS"}}
                ]},
                {"role": "tool", "tool_call_id": "c1", "content": "CANARY_TEXT"},
                {"role": "CANARY_TEXT", "content": "x"}
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "CANARY_TOOL",
                    "description": "CANARY_DESCRIPTION",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "CANARY_PROPERTY": {
                                "type": "string",
                                "enum": ["CANARY_ENUM"],
                                "pattern": "CANARY_PATTERN",
                                "x-canary-vendor": {"type": "string"}
                            },
                            "list": {"type": "array", "items": {"anyOf": [
                                {"type": "string", "format": "uri"},
                                {"type": "null"}
                            ]}}
                        },
                        "required": ["CANARY_PROPERTY"],
                        "additionalProperties": false
                    }
                }
            }],
            "tool_choice": {"type": "function", "function": {"name": "CANARY_TOOL"}}
        })
    }

    #[test]
    fn the_line_carries_structure_and_never_a_client_value() {
        let body = serde_json::to_vec(&chat_body()).unwrap();
        let line = describe(&body);
        for canary in CANARIES {
            assert!(!line.contains(canary), "{canary} leaked: {line}");
        }
        for expected in [
            format!("bytes={}", body.len()),
            "fields=[max_tokens,messages,model,stream,tool_choice,tools] other_fields=2".into(),
            "messages=5".into(),
            "roles=[system,user,assistant,tool,other]".into(),
            "last=other".into(),
            "parts{image_url:1,string:3,text:1}".into(),
            "history_tool_calls=1".into(),
            "tools=1".into(),
            "tool_types{function:1}".into(),
            "tool_schemas=1".into(),
            "schema_keywords=[additionalProperties,anyOf,enum,format,items,pattern,properties,required,type]"
                .into(),
            "unknown_schema_keys=1".into(),
            "max_schema_depth=4".into(),
            "tool_choice=function(named)".into(),
        ] {
            assert!(line.contains(&expected), "missing {expected}: {line}");
        }
    }

    #[test]
    fn messages_responses_and_gemini_shapes_are_described() {
        let messages = json!({
            "system": "CANARY_SYSTEM",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "CANARY_TEXT"},
                {"type": "tool_result", "tool_use_id": "t", "content": "CANARY_TEXT"}
            ]}],
            "tools": [{"name": "CANARY_TOOL", "input_schema": {"type": "object"}}],
            "tool_choice": {"type": "any"}
        });
        let messages_line = describe(&serde_json::to_vec(&messages).unwrap());
        assert!(
            messages_line.contains("parts{text:1,tool_result:1}"),
            "{messages_line}"
        );
        assert!(
            messages_line.contains("tool_types{untyped:1}"),
            "{messages_line}"
        );
        assert!(messages_line.contains("tool_choice=any"), "{messages_line}");

        let responses = json!({
            "input": [
                {"type": "function_call", "name": "CANARY_TOOL", "arguments": "CANARY_ARGS"},
                {"type": "function_call_output", "output": "CANARY_TEXT"}
            ],
            "tools": [{"type": "function", "name": "CANARY_TOOL", "parameters": {"type": "object"}}]
        });
        let responses_line = describe(&serde_json::to_vec(&responses).unwrap());
        assert!(
            responses_line.contains("input=2 roles=[function_call,function_call_output]"),
            "{responses_line}"
        );

        let gemini = json!({
            "contents": [{"role": "user", "parts": [{"text": "CANARY_TEXT"}, {"inlineData": {}}]}],
            "tools": [{"functionDeclarations": [{"name": "CANARY_TOOL", "parameters": {"type": "object"}}]}]
        });
        let gemini_line = describe(&serde_json::to_vec(&gemini).unwrap());
        assert!(
            gemini_line.contains("parts{inlineData:1,text:1}"),
            "{gemini_line}"
        );
        assert!(
            gemini_line.contains("tool_types{function_declarations:1}"),
            "{gemini_line}"
        );
        for line in [&messages_line, &responses_line, &gemini_line] {
            for canary in CANARIES {
                assert!(!line.contains(canary), "{canary} leaked: {line}");
            }
        }
    }

    /// The faults a protocol translation tends to introduce show as structure:
    /// a thinking budget against the output cap, an empty text block, cache
    /// marks, the system field's kind, an unexpected item key.
    #[test]
    fn translation_faults_are_visible_as_structure_only() {
        let body = json!({
            "model": "CANARY_MODEL",
            "max_tokens": 1024,
            "temperature": 0.5,
            "stream": true,
            "thinking": {"type": "enabled", "budget_tokens": 2048},
            "reasoning_effort": "CANARY_EFFORT",
            "system": [
                {"type": "text", "text": "CANARY_SYSTEM", "cache_control": {"type": "ephemeral"}},
                {"type": "text", "text": "CANARY_SYSTEM"}
            ],
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "CANARY_TEXT", "cache_control": {"type": "ephemeral"}},
                    {"type": "text", "text": "  "},
                    {"type": "text", "text": "x", "x_canary_part": 1}
                ]},
                {"role": "assistant", "content": "", "x_canary_key": true}
            ]
        });
        let line = describe(&serde_json::to_vec(&body).unwrap());
        for expected in [
            "max_tokens(1024)",
            "temperature(0.5)",
            "stream=true",
            "system=array(2)",
            "thinking=enabled/budget_tokens(2048)",
            "reasoning_effort=other",
            "empty_text=2",
            "message_keys=[content,role] unknown_message_keys=1",
            "part_keys=[cache_control,text,type] unknown_part_keys=1",
            "cache_control_marks=2",
        ] {
            assert!(line.contains(expected), "missing {expected}: {line}");
        }
        for canary in CANARIES.iter().chain(&["CANARY_EFFORT", "x_canary"]) {
            assert!(!line.contains(canary), "{canary} leaked: {line}");
        }
        // The store redacts on push and the dashboard with the default keys:
        // the whole line must reach the reader unchanged.
        let keys = mw_core::redaction::effective_redact_keys(&[]);
        for line in [line, describe(&serde_json::to_vec(&chat_body()).unwrap())] {
            assert_eq!(
                mw_core::redaction::redact_text_with_keys(&line, &keys),
                line,
                "redaction changed the shape line"
            );
        }
    }

    #[test]
    fn a_body_that_is_not_a_json_object_is_only_measured() {
        assert_eq!(describe(b"CANARY_TEXT"), "bytes=11 not JSON");
        assert_eq!(describe(b"[1,2]"), "bytes=5 JSON array");
    }

    #[test]
    fn a_deep_schema_is_bounded() {
        let mut schema = json!({"type": "string"});
        for _ in 0..(MAX_SCHEMA_DEPTH + 10) {
            schema = json!({"type": "array", "items": schema});
        }
        let body = json!({"tools": [{"type": "function", "function": {"parameters": schema}}]});
        let line = describe(&serde_json::to_vec(&body).unwrap());
        assert!(line.contains("schema_walk=truncated"), "{line}");
    }
}
