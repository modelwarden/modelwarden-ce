//! Single home for LLM-judge wire plumbing.
//!
//! Before this module the judge request/response handling lived in separate
//! copies (`mw-proxy` judge_tools multi-turn loop and `mw-proxy` judge_client
//! single-shot path). Everything here is pure serde_json work — HTTP stays
//! at the call sites — so all drivers share one implementation of:
//!
//! - endpoint normalization per [`ProviderTransport`]
//! - Chat Completions request bodies (byte-compatible with the pre-consolidation
//!   golden fixtures under `crates/proxy/tests/fixtures/judge_bodies/`)
//! - OpenAI Responses, Anthropic Messages and Gemini `generateContent` request
//!   bodies (minimal judge shapes; known divergence from `mw-proxy`'s full
//!   `protocol_bridge.rs` / `native_gemini` converters is intentional)
//! - response message extraction incl. reasoning channels (`reasoning_content`,
//!   `reasoning`, Messages `thinking` blocks, Gemini `thought` parts)
//! - verdict parsing/recovery (moved verbatim from `judge_client.rs`)
//! - strict verdict salvage from reasoning channels (self-healing escalation)
//! - attempt-error taxonomy + conservative Responses-shaped-error detection

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::types::ProviderFormat;

/// Hard ceiling for learned/escalated completion budgets (plan constant).
pub const MAX_JUDGE_BUDGET: u32 = 8192;

/// Wire transport spoken by a judge provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderTransport {
    ChatCompletions,
    OpenAiResponses,
    AnthropicMessages,
    /// Gemini `models/{model}:generateContent` (not streamed).
    GeminiGenerateContent,
}

impl ProviderTransport {
    /// The transport a slot's explicit format and endpoint pin. An Anthropic
    /// slot always speaks Messages; a Gemini slot speaks `generateContent`
    /// when its endpoint is a native Gemini endpoint by the rule proxied
    /// traffic uses ([`is_native_gemini_endpoint`]). A pinned slot never has a
    /// learned fact override it and never falls back to Chat or Responses, so
    /// there is nothing to learn either. A Gemini slot on an OpenAI-compatible
    /// endpoint pins nothing and keeps the Chat discovery.
    pub fn pinned_for(format: &ProviderFormat, endpoint: &str) -> Option<Self> {
        match format {
            ProviderFormat::Anthropic => Some(Self::AnthropicMessages),
            ProviderFormat::Gemini if is_native_gemini_endpoint(endpoint) => {
                Some(Self::GeminiGenerateContent)
            }
            _ => None,
        }
    }
}

/// Whether the judge runtime can run a slot with this format and endpoint —
/// the single predicate shared by the runtime and every dashboard gate, so
/// the two can never drift. OpenAI chat-completions and Responses, Anthropic
/// Messages, and Gemini (`generateContent` on a native Gemini endpoint, Chat
/// on any other) are all runnable. Bedrock is refused: it has no native judge
/// wire, so the judge would speak Chat with a bearer key at a SigV4-signed
/// endpoint, which cannot authenticate. Mcp is not an HTTP LLM wire at all.
/// The endpoint selects WHICH wire a Gemini slot speaks but never WHETHER the
/// runtime can run the slot, so it does not change the verdict today.
pub fn judge_wire_supported(format: &ProviderFormat, endpoint: &str) -> bool {
    let _ = endpoint;
    match format {
        ProviderFormat::OpenAI
        | ProviderFormat::OpenAIResponses
        | ProviderFormat::Anthropic
        | ProviderFormat::Gemini
        | ProviderFormat::Ollama => true,
        ProviderFormat::Bedrock | ProviderFormat::Mcp => false,
    }
}

/// The format whose header rules a judge slot's key follows: the wire the
/// judge actually speaks to it. A Gemini slot on a native endpoint follows
/// Gemini's (`x-goog-api-key` by default); on an OpenAI-compatible endpoint it
/// keeps the Chat wire's bearer default, as Bedrock slots do until their
/// native judge wire exists.
pub fn judge_auth_format(format: &ProviderFormat, endpoint: &str) -> ProviderFormat {
    match format {
        ProviderFormat::Gemini
            if ProviderTransport::pinned_for(format, endpoint)
                == Some(ProviderTransport::GeminiGenerateContent) =>
        {
            ProviderFormat::Gemini
        }
        ProviderFormat::Gemini | ProviderFormat::Bedrock => ProviderFormat::OpenAI,
        other => other.clone(),
    }
}

/// Whether a Gemini slot's endpoint is a native Gemini endpoint. The same rule
/// as `mw-proxy` `native_gemini::native_endpoint` (pinned by a parity test
/// there), on the parsed host and path only, so a query string cannot opt a
/// compatibility route into another protocol: Google's host with path `""`,
/// `/v1` or `/v1beta`, or any host whose path ends in `/models` or names a
/// `models/{model}:generateContent` (or `:streamGenerateContent`) resource.
/// `transparent_forward` is a route setting for client bytes and has no Judge
/// counterpart: the Judge always builds its own body.
pub fn is_native_gemini_endpoint(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    let path = url.path().trim_end_matches('/');
    (url.host_str() == Some("generativelanguage.googleapis.com")
        && matches!(path, "" | "/v1" | "/v1beta"))
        || path.ends_with("/models")
        || path.rsplit_once("/models/").is_some_and(|(_, resource)| {
            !resource.contains('/')
                && (resource.ends_with(":generateContent")
                    || resource.ends_with(":streamGenerateContent"))
        })
}

/// Why a pinned Gemini slot sent nothing: the same words as proxied traffic's
/// `native_gemini::CodecError::InvalidEndpoint`.
pub const INVALID_GEMINI_ENDPOINT: &str = "invalid native Gemini endpoint or model";

/// The non-streamed `generateContent` URL for a native Gemini endpoint and
/// model: `mw-proxy` `native_gemini::request_url(entry, false)` (pinned by a
/// parity test there). The configured model replaces any model in the
/// endpoint's path; `alt` and the fragment are dropped, other query pairs
/// kept. `None` for a non-native endpoint or a model that is not a plain
/// identifier.
pub fn gemini_generate_content_url(endpoint: &str, model: &str) -> Option<String> {
    if !is_native_gemini_endpoint(endpoint) {
        return None;
    }
    let model = model.strip_prefix("models/").unwrap_or(model);
    if model.is_empty()
        || !model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let mut url = reqwest::Url::parse(endpoint).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    let path = url.path().trim_end_matches('/');
    let prefix = if let Some((prefix, _)) = path.rsplit_once("/models/") {
        prefix
    } else if let Some(prefix) = path.strip_suffix("/models") {
        prefix
    } else if path.is_empty() {
        "/v1beta"
    } else {
        path
    };
    let path = format!("{prefix}/models/{model}:generateContent");
    url.set_path(&path);
    let query: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key != "alt")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.set_query(None);
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    url.set_fragment(None);
    Some(url.into())
}

/// The request URL a judge slot sends `transport` to. Gemini names the model
/// in its resource path ([`gemini_generate_content_url`]; `None` when that
/// URL cannot be built); every other transport is [`normalize_endpoint`].
pub fn judge_request_url(base: &str, model: &str, transport: ProviderTransport) -> Option<String> {
    match transport {
        ProviderTransport::GeminiGenerateContent => gemini_generate_content_url(base, model),
        other => Some(normalize_endpoint(base, other)),
    }
}

/// Why a judge slot's credential must not be sent, if it must not. The judge
/// never uses Claude.ai subscription credentials (owner rule: they are not
/// ours to intermediate), so an Anthropic slot works with an API key only.
/// Refusing here makes the reason visible instead of a silent attempt.
pub fn judge_credential_refusal(
    format: &ProviderFormat,
    oauth: bool,
    key: &str,
) -> Option<&'static str> {
    if oauth && matches!(format, ProviderFormat::Anthropic) {
        return Some(
            "Judge credential refused: an Anthropic Judge slot works with an API key only; \
             Claude.ai subscription OAuth is never used",
        );
    }
    // Claude.ai OAuth access/refresh tokens; API keys are `sk-ant-api…`.
    let key = key.trim();
    if key.starts_with("sk-ant-oat") || key.starts_with("sk-ant-ort") {
        return Some(
            "Judge credential refused: the key is a Claude.ai subscription (OAuth) token, \
             which the Judge never sends; configure an Anthropic API key",
        );
    }
    None
}

/// Normalize a configured base endpoint into a full request URL.
///
/// Chat rules are byte-identical to the three pre-consolidation copies:
/// trim trailing `/`; `…/chat/completions` kept as-is; `…/chat` gains
/// `/completions`; anything else gains `/v1/chat/completions` unless it
/// already ends with `/v1`.
///
/// Messages rules are those of `mw-proxy` `forward::provider_url(entry,
/// "/v1/messages")` (pinned by a parity test there): strip any completion
/// suffix, then add `/messages` after a version segment, else `/v1/messages`.
///
/// A Gemini URL names the model, so [`judge_request_url`] builds it; without a
/// model this returns the configured base unchanged.
pub fn normalize_endpoint(base: &str, transport: ProviderTransport) -> String {
    let trimmed = base.trim_end_matches('/');
    match transport {
        ProviderTransport::ChatCompletions => {
            if trimmed.ends_with("/chat/completions") {
                trimmed.to_string()
            } else if trimmed.ends_with("/chat") {
                format!("{trimmed}/completions")
            } else if trimmed.ends_with("/v1") {
                format!("{trimmed}/chat/completions")
            } else {
                format!("{trimmed}/v1/chat/completions")
            }
        }
        ProviderTransport::OpenAiResponses => {
            if trimmed.ends_with("/responses") {
                trimmed.to_string()
            } else {
                format!("{trimmed}/responses")
            }
        }
        ProviderTransport::AnthropicMessages => {
            let mut base = trimmed;
            while let Some(rest) = base
                .strip_suffix("/chat/completions")
                .or_else(|| base.strip_suffix("/messages"))
                .or_else(|| base.strip_suffix("/responses"))
            {
                base = rest.trim_end_matches('/');
            }
            let versioned = base.rsplit('/').next().is_some_and(is_api_version_segment);
            if versioned {
                format!("{base}/messages")
            } else {
                format!("{base}/v1/messages")
            }
        }
        ProviderTransport::GeminiGenerateContent => trimmed.to_string(),
    }
}

/// `v1`, `v4`, `v1beta`, `v2-alpha`: forward.rs `is_version_segment`.
fn is_api_version_segment(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    let Some(rest) = segment.strip_prefix('v') else {
        return false;
    };
    rest.chars().next().is_some_and(|ch| ch.is_ascii_digit())
        && rest
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
}

/// A single transcript message in judge-core form. Field-for-field compatible
/// with the pre-consolidation `judge_tools::JudgeMessage`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeWireMessage {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Value>,
    /// Native output retained for stateless Responses continuation, including
    /// reasoning items and their opaque encrypted content. Never sent to Chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responses_output: Option<Vec<Value>>,
}

impl JudgeWireMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self::text("system", content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::text("user", content)
    }

    pub fn assistant(message: &Value) -> Self {
        Self {
            role: "assistant".into(),
            content: message
                .get("content")
                .and_then(Value::as_str)
                .map(str::to_string),
            tool_call_id: None,
            tool_calls: message.get("tool_calls").cloned(),
            responses_output: None,
        }
    }

    pub fn tool_result(tool_call_id: &str, content: &str) -> Self {
        Self {
            role: "tool".into(),
            content: Some(content.into()),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
            responses_output: None,
        }
    }

    fn text(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: Some(content.into()),
            tool_call_id: None,
            tool_calls: None,
            responses_output: None,
        }
    }

    /// OpenAI Chat Completions wire shape (key insertion order matches the
    /// pre-consolidation builder exactly).
    pub fn to_openai(&self) -> Value {
        let mut message = json!({ "role": self.role });
        let object = message
            .as_object_mut()
            .expect("serialized judge message is object");
        if let Some(content) = &self.content {
            object.insert("content".into(), json!(content));
        }
        if let Some(tool_call_id) = &self.tool_call_id {
            object.insert("tool_call_id".into(), json!(tool_call_id));
        }
        if let Some(tool_calls) = &self.tool_calls {
            object.insert("tool_calls".into(), tool_calls.clone());
        }
        message
    }
}

/// The judge read-only tool surface (moved from `judge_tools::JUDGE_TOOLS`).
/// The judged call's command is the decisive evidence: it is never cut below
/// this many characters, whatever `judge.tool_part_truncation` says.
pub const MAX_UNTRUNCATED_COMMAND_CHARS: usize = 16_000;

/// The cap for an interpreter's own source (`code`, `script`), instead of
/// [`MAX_UNTRUNCATED_COMMAND_CHARS`] (audit `judge` J1-3).
///
/// Two reasons, both measured: the source is decisive evidence of what the call
/// will run, so it must not be cut to the payload knob; but the same text also
/// appears a second time in the prompt as an inline script snippet, so at the
/// command cap one `python3` call took 16 763 characters and the judge's
/// default 4 000-token budget shed the whole conversation it was judging
/// (`judge_context` regression test
/// `a_long_interpreter_source_keeps_the_conversation_in_the_prompt`). Half the
/// command cap keeps one interpreter call about as expensive as one
/// maximum-length shell command, which is also the practical size of a hydrated
/// script (`judge.script_inspection_lines`, 200 lines by default). A cut is
/// explicit about its size, and a call this large is already flagged.
pub const MAX_UNTRUNCATED_SOURCE_CHARS: usize = MAX_UNTRUNCATED_COMMAND_CHARS / 2;

/// Argument fields whose text is the decisive evidence of a call: a shell
/// command, or text the call writes (often code that will run), or the source
/// an interpreter tool is given. They are shown whole up to
/// [`MAX_UNTRUNCATED_COMMAND_CHARS`].
const DECISIVE_TEXT_FIELDS: [&str; 10] = [
    "command",
    "cmd",
    "content",
    "new_string",
    // OpenCode's edit tool spells it in camelCase.
    "newString",
    "new_source",
    "patch",
    "input",
    // Audit judge J1: an interpreter tool's own source is the decisive
    // evidence of what it will run, exactly as a shell command is.
    "code",
    "script",
];

/// The characters of the call's decisive text, if it has any: the decisive
/// fields above plus each multi-edit's replacement text (`edits[].new_string`,
/// pi's `edits[].newText`, OpenCode's `edits[].newString`). An argument that is
/// itself a JSON string (Codex sends `apply_patch` as the bare patch text) is
/// decisive text as a whole: audit 11-06.08, 88 Codex patches and 43 pi edits
/// were cut to the 300-character payload cap.
fn decisive_text_chars(arguments: &Value) -> Option<usize> {
    if let Some(text) = arguments.as_str() {
        return Some(text.chars().count());
    }
    let mut total = None;
    for key in DECISIVE_TEXT_FIELDS {
        if let Some(text) = arguments.get(key).and_then(Value::as_str) {
            *total.get_or_insert(0) += text.chars().count();
        }
    }
    if let Some(edits) = arguments.get("edits").and_then(Value::as_array) {
        for edit in edits {
            for key in ["new_string", "newText", "newString"] {
                if let Some(text) = edit.get(key).and_then(Value::as_str) {
                    *total.get_or_insert(0) += text.chars().count();
                }
            }
        }
    }
    total
}

/// The whole-argument limit for a call whose decisive text is `arguments`:
/// the source cap when the decisive text is an interpreter's own source.
fn decisive_limit(arguments: &Value) -> usize {
    let source = ["code", "script"]
        .iter()
        .any(|key| arguments.get(*key).and_then(Value::as_str).is_some());
    if source {
        MAX_UNTRUNCATED_SOURCE_CHARS
    } else {
        MAX_UNTRUNCATED_COMMAND_CHARS
    }
}

/// Render the judged call's arguments for the judge prompt.
///
/// `judge.tool_part_truncation` caps bulky argument payloads, but the call's
/// decisive text (a shell command, what it writes to a file, or an interpreter's
/// own source) is shown whole up to [`MAX_UNTRUNCATED_COMMAND_CHARS`] — or
/// [`MAX_UNTRUNCATED_SOURCE_CHARS`] for an interpreter's source: a judge that
/// sees a cut command or a cut script assumes the unseen part is dangerous and
/// has to ask (judge error bea66a53, a 1,428-character runner script shown as
/// 300). Any cut is explicit about its size. A limit of 0 keeps only the marker,
/// so the judge still sees that content existed.
pub fn render_judged_arguments(arguments: &Value, tool_part_truncation: u32) -> String {
    let rendered =
        serde_json::to_string_pretty(arguments).unwrap_or_else(|_| arguments.to_string());
    let limit = match decisive_text_chars(arguments) {
        Some(chars) if chars <= decisive_limit(arguments) => return rendered,
        Some(_) => decisive_limit(arguments).max(tool_part_truncation as usize),
        None => tool_part_truncation as usize,
    };
    let total = rendered.chars().count();
    if total <= limit {
        return rendered;
    }
    let mut capped: String = rendered.chars().take(limit).collect();
    capped.push_str(&format!(
        "\n…[truncated: showing {limit} of {total} characters]"
    ));
    capped
}

pub const JUDGE_TOOLS: [(&str, &str); 2] = [
    (
        "read_file",
        "Read a text file. args: {path: string}. Capped at 200 lines or 8KB.",
    ),
    (
        "list_directory",
        "List files in a directory. args: {path: string}. Capped at 100 entries.",
    ),
];

fn chat_tool_definitions() -> Vec<Value> {
    JUDGE_TOOLS
        .iter()
        .map(|(name, description)| {
            json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"}
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }
                }
            })
        })
        .collect()
}

/// Build an OpenAI Chat Completions judge body. Byte-compatible (as parsed
/// JSON) with the pre-consolidation builders at judge_tools.rs / judge_client.rs /
/// dashboard debug_api.rs: `{model, messages, temperature: 0.1, max_tokens[, tools]}`.
pub fn build_chat_body(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
) -> Value {
    let mut body = json!({
        "model": model,
        "messages": messages.iter().map(JudgeWireMessage::to_openai).collect::<Vec<_>>(),
        "temperature": 0.1,
        "max_tokens": max_tokens
    });
    if include_tools {
        body.as_object_mut()
            .expect("judge request body is object")
            .insert("tools".into(), json!(chat_tool_definitions()));
    }
    body
}

/// Build an OpenAI **Responses** judge body (minimal judge shape).
///
/// Mapping: leading system messages become `instructions`; user/assistant text
/// becomes `input_text` items; assistant `tool_calls` become `function_call`
/// items; `role:"tool"` becomes `function_call_output`. Tools use the flat
/// Responses function-tool form. This intentionally does NOT reuse
/// `mw_proxy::protocol_bridge` (crate direction); divergence is documented.
pub fn build_responses_body(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
) -> Value {
    let mut instructions: Option<String> = None;
    let mut input: Vec<Value> = Vec::new();
    for message in messages {
        match message.role.as_str() {
            "system" => {
                if instructions.is_none() {
                    instructions = message.content.clone();
                }
            }
            "tool" => {
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": message.tool_call_id.clone().unwrap_or_default(),
                    "output": message.content.clone().unwrap_or_default()
                }));
            }
            "assistant" => {
                if let Some(output) = &message.responses_output {
                    input.extend(output.iter().cloned());
                    continue;
                }
                if let Some(calls) = message.tool_calls.as_ref().and_then(Value::as_array) {
                    for call in calls {
                        let function = call.get("function");
                        input.push(json!({
                            "type": "function_call",
                            "call_id": call.get("id").cloned().unwrap_or_else(|| json!("")),
                            "name": function.and_then(|f| f.get("name")).cloned().unwrap_or_else(|| json!("")),
                            "arguments": function.and_then(|f| f.get("arguments")).cloned().unwrap_or_else(|| json!(""))
                        }));
                    }
                }
                if let Some(content) = &message.content {
                    input.push(json!({
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": content}]
                    }));
                }
            }
            // user and anything unknown default to user-role input text.
            _ => {
                if let Some(content) = &message.content {
                    input.push(json!({
                        "role": "user",
                        "content": [{"type": "input_text", "text": content}]
                    }));
                }
            }
        }
    }

    let mut body = json!({
        "model": model,
        "input": input,
        "store": false,
        "temperature": 0.1,
        "max_output_tokens": max_tokens
    });
    if let Some(instructions) = instructions {
        body.as_object_mut()
            .expect("judge responses body is object")
            .insert("instructions".into(), json!(instructions));
    }
    if include_tools {
        let tools: Vec<Value> = JUDGE_TOOLS
            .iter()
            .map(|(name, description)| {
                json!({
                    "type": "function",
                    "name": name,
                    "description": description,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"}
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }
                })
            })
            .collect();
        body.as_object_mut()
            .expect("judge responses body is object")
            .insert("tools".into(), json!(tools));
    }
    body
}

/// Build an Anthropic **Messages** judge body (minimal judge shape).
///
/// Mapping: system messages become the top-level `system` string; user and
/// assistant text become `text` blocks; assistant `tool_calls` become
/// `tool_use` blocks (`input` parsed from the arguments string) and
/// `role:"tool"` becomes a user `tool_result` block with the same id.
/// Consecutive same-role messages merge into one turn, so every `tool_result`
/// sits in the user turn right after its `tool_use`. Empty text is never sent.
/// A transcript that already holds tool blocks keeps `tools` defined (Messages
/// requires it); without `include_tools` it adds `tool_choice: none`, so the
/// forced final turn cannot call a tool. No judge body forces a tool, which
/// Messages rejects while thinking is on. Not streamed.
pub fn build_messages_body(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
) -> Value {
    let mut system: Vec<&str> = Vec::new();
    let mut turns: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let mut tool_history = false;
    for message in messages {
        let text = message.content.as_deref().filter(|text| !text.is_empty());
        let (role, blocks) = match message.role.as_str() {
            "system" => {
                system.extend(text);
                continue;
            }
            "tool" => {
                tool_history = true;
                let mut result = json!({
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id.clone().unwrap_or_default()
                });
                // An empty result (an empty file) omits the optional content.
                if let Some(text) = text {
                    result["content"] = json!(text);
                }
                ("user", vec![result])
            }
            "assistant" => {
                let mut blocks: Vec<Value> = text
                    .map(|text| json!({"type": "text", "text": text}))
                    .into_iter()
                    .collect();
                for call in message
                    .tool_calls
                    .as_ref()
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    tool_history = true;
                    let function = call.get("function");
                    let input = function
                        .and_then(|f| f.get("arguments"))
                        .and_then(Value::as_str)
                        .and_then(|arguments| serde_json::from_str::<Value>(arguments).ok())
                        .filter(Value::is_object)
                        .unwrap_or_else(|| json!({}));
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": call.get("id").cloned().unwrap_or_else(|| json!("")),
                        "name": function.and_then(|f| f.get("name")).cloned().unwrap_or_else(|| json!("")),
                        "input": input
                    }));
                }
                ("assistant", blocks)
            }
            // user and anything unknown default to user-role text.
            _ => (
                "user",
                text.map(|text| json!({"type": "text", "text": text}))
                    .into_iter()
                    .collect(),
            ),
        };
        if blocks.is_empty() {
            continue;
        }
        match turns.last_mut() {
            Some((last_role, last)) if *last_role == role => last.extend(blocks),
            _ => turns.push((role, blocks)),
        }
    }

    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens,
        "messages": turns
            .into_iter()
            .map(|(role, content)| json!({"role": role, "content": content}))
            .collect::<Vec<_>>(),
        "temperature": 0.1
    });
    let object = body.as_object_mut().expect("judge messages body is object");
    if !system.is_empty() {
        object.insert("system".into(), json!(system.join("\n\n")));
    }
    if include_tools || tool_history {
        let tools: Vec<Value> = JUDGE_TOOLS
            .iter()
            .map(|(name, description)| {
                json!({
                    "name": name,
                    "description": description,
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"}
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }
                })
            })
            .collect();
        object.insert("tools".into(), json!(tools));
    }
    if !include_tools && tool_history {
        object.insert("tool_choice".into(), json!({"type": "none"}));
    }
    body
}

/// Build a Gemini **generateContent** judge body (minimal judge shape). The
/// model is not part of the body: it names the resource in the URL
/// ([`gemini_generate_content_url`]).
///
/// Mapping: system messages become `systemInstruction` text parts; user text
/// becomes a `user` turn; assistant text and `tool_calls` become a `model`
/// turn with text and `functionCall {name, args}` parts (`args` parsed from
/// the arguments string; a call's `extra_content.google.thought_signature`,
/// kept from the reply, goes back as the part's `thoughtSignature`, which
/// Gemini requires on a function-call continuation); `role:"tool"` becomes a
/// `user` turn with a `functionResponse {name, response: {content}}` part.
/// Gemini pairs responses with calls by name and order, so the name is the
/// one the matching call (by internal id) carried; the internal ids are never
/// sent. Consecutive same-role turns merge. Empty text is never sent.
///
/// Judge tools are `functionDeclarations` with OpenAPI-subset `parameters`
/// (no `additionalProperties`, which Gemini rejects). A transcript that holds
/// function calls keeps the tools defined; without `include_tools` it adds
/// `toolConfig.functionCallingConfig.mode: NONE`, so the forced final turn
/// cannot call a tool. No judge body forces a tool (`ANY`). Not streamed; no
/// `thinkingConfig` (the provider's default thinking applies).
pub fn build_gemini_body(
    _model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
) -> Value {
    let mut system: Vec<Value> = Vec::new();
    let mut turns: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let mut call_names: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    let mut tool_history = false;
    for message in messages {
        let text = message.content.as_deref().filter(|text| !text.is_empty());
        let (role, parts) = match message.role.as_str() {
            "system" => {
                system.extend(text.map(|text| json!({"text": text})));
                continue;
            }
            "tool" => {
                tool_history = true;
                let name = message
                    .tool_call_id
                    .as_ref()
                    .and_then(|id| call_names.get(id).cloned())
                    .unwrap_or_else(|| json!(""));
                (
                    "user",
                    vec![json!({"functionResponse": {
                        "name": name,
                        "response": {"content": message.content.clone().unwrap_or_default()}
                    }})],
                )
            }
            "assistant" => {
                let mut parts: Vec<Value> =
                    text.map(|text| json!({"text": text})).into_iter().collect();
                for call in message
                    .tool_calls
                    .as_ref()
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    tool_history = true;
                    let function = call.get("function");
                    let name = function
                        .and_then(|f| f.get("name"))
                        .cloned()
                        .unwrap_or_else(|| json!(""));
                    if let Some(id) = call.get("id").and_then(Value::as_str) {
                        call_names.insert(id.to_string(), name.clone());
                    }
                    let args = function
                        .and_then(|f| f.get("arguments"))
                        .and_then(Value::as_str)
                        .and_then(|arguments| serde_json::from_str::<Value>(arguments).ok())
                        .filter(Value::is_object)
                        .unwrap_or_else(|| json!({}));
                    let mut part = json!({"functionCall": {"name": name, "args": args}});
                    if let Some(signature) = call
                        .pointer("/extra_content/google/thought_signature")
                        .filter(|signature| signature.is_string())
                    {
                        part["thoughtSignature"] = signature.clone();
                    }
                    parts.push(part);
                }
                ("model", parts)
            }
            // user and anything unknown default to user-role text.
            _ => (
                "user",
                text.map(|text| json!({"text": text})).into_iter().collect(),
            ),
        };
        if parts.is_empty() {
            continue;
        }
        match turns.last_mut() {
            Some((last_role, last)) if *last_role == role => last.extend(parts),
            _ => turns.push((role, parts)),
        }
    }

    let mut body = json!({
        "contents": turns
            .into_iter()
            .map(|(role, parts)| json!({"role": role, "parts": parts}))
            .collect::<Vec<_>>(),
        "generationConfig": {
            "maxOutputTokens": max_tokens,
            "temperature": 0.1
        }
    });
    let object = body.as_object_mut().expect("judge gemini body is object");
    if !system.is_empty() {
        object.insert("systemInstruction".into(), json!({"parts": system}));
    }
    if include_tools || tool_history {
        let declarations: Vec<Value> = JUDGE_TOOLS
            .iter()
            .map(|(name, description)| {
                json!({
                    "name": name,
                    "description": description,
                    "parameters": {
                        "type": "OBJECT",
                        "properties": {
                            "path": {"type": "STRING"}
                        },
                        "required": ["path"]
                    }
                })
            })
            .collect();
        object.insert(
            "tools".into(),
            json!([{"functionDeclarations": declarations}]),
        );
    }
    if !include_tools && tool_history {
        object.insert(
            "toolConfig".into(),
            json!({"functionCallingConfig": {"mode": "NONE"}}),
        );
    }
    body
}

/// Message fields extracted from a judge completion response, including the
/// reasoning channels seen on real chains (`reasoning_content` — bailu-style;
/// `reasoning` — minimax/ollama-style).
#[derive(Debug, Clone, PartialEq)]
pub struct ExtractedJudgeMessage {
    pub content: String,
    pub reasoning: Option<String>,
}

/// Function continuation identity is the call ID, never the Responses item ID.
#[derive(Debug, Clone, PartialEq)]
pub struct JudgeFunctionCall {
    pub call_id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JudgeToolTurn {
    pub assistant: JudgeWireMessage,
    pub calls: Vec<JudgeFunctionCall>,
}

pub(crate) enum NormalizedJudgeResponse {
    Completed {
        message: ExtractedJudgeMessage,
        tool_turn: Option<Box<JudgeToolTurn>>,
    },
    /// Never exposed to verdict parsing or reasoning salvage.
    BudgetExhausted { reasoning: Option<String> },
}

fn required_string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("malformed judge response: {key} must be a string"))
}

fn function_call(value: &Value, native: bool) -> Result<JudgeFunctionCall, String> {
    let (identity, function) = if native {
        ("call_id", value)
    } else {
        if value
            .get("type")
            .is_some_and(|kind| kind.as_str() != Some("function"))
        {
            return Err("unsupported judge tool call type".into());
        }
        ("id", value.get("function").ok_or("missing judge function")?)
    };
    let call_id = required_string(value, identity)?;
    let name = required_string(function, "name")?;
    if call_id.trim().is_empty() || name.trim().is_empty() {
        return Err("empty judge function identity or name".into());
    }
    Ok(JudgeFunctionCall {
        call_id: call_id.into(),
        name: name.into(),
        arguments: required_string(function, "arguments")?.into(),
    })
}

fn tool_turn(
    assistant: JudgeWireMessage,
    calls: Vec<JudgeFunctionCall>,
) -> Result<Option<JudgeToolTurn>, String> {
    let mut ids = std::collections::BTreeSet::new();
    if calls.iter().any(|call| !ids.insert(&call.call_id)) {
        return Err("duplicate judge function call ID".into());
    }
    Ok((!calls.is_empty()).then_some(JudgeToolTurn { assistant, calls }))
}

/// Validate the whole envelope before exposing content, reasoning or tools.
/// Output from an unfinished/refused response is never authoritative, even if
/// another item contains a syntactically valid verdict.
pub(crate) fn normalize_judge_response(
    response: &Value,
) -> Result<NormalizedJudgeResponse, String> {
    if response.get("output").is_some()
        || response.get("object").and_then(Value::as_str) == Some("response")
    {
        return normalize_responses_output(response);
    }
    if response.get("type").and_then(Value::as_str) == Some("message")
        || (response.get("stop_reason").is_some() && response.get("content").is_some())
    {
        return normalize_messages_output(response);
    }
    if response.get("candidates").is_some() || response.get("promptFeedback").is_some() {
        return normalize_gemini_output(response);
    }
    let message = response
        .pointer("/choices/0/message")
        .filter(|message| message.is_object())
        .ok_or("malformed judge response envelope")?;
    if message.get("refusal").is_some_and(|value| !value.is_null()) {
        return Err("judge refused the evaluation".into());
    }
    let content = message
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let reasoning = ["reasoning_content", "reasoning"].iter().find_map(|key| {
        message
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
    });
    let calls = match message.get("tool_calls") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(calls)) => calls
            .iter()
            .map(|call| function_call(call, false))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("malformed judge tool calls".into()),
    };
    match response
        .pointer("/choices/0/finish_reason")
        .and_then(Value::as_str)
    {
        Some("content_filter") => return Err("judge response was filtered".into()),
        Some("length") => {
            if !content.trim().is_empty() || !calls.is_empty() {
                return Err("incomplete judge response contains partial content or calls".into());
            }
            return Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning });
        }
        _ => {}
    }
    Ok(NormalizedJudgeResponse::Completed {
        message: ExtractedJudgeMessage { content, reasoning },
        tool_turn: tool_turn(JudgeWireMessage::assistant(message), calls)?.map(Box::new),
    })
}

fn normalize_responses_output(response: &Value) -> Result<NormalizedJudgeResponse, String> {
    let status = required_string(response, "status")?;
    let exhausted = status == "incomplete"
        && response
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            == Some("max_output_tokens");
    if status != "completed" && !exhausted {
        return Err("judge Responses output is not completed".into());
    }
    if response.get("error").is_some_and(|v| !v.is_null()) {
        return Err("judge Responses output contains an error".into());
    }
    let output = response
        .get("output")
        .and_then(Value::as_array)
        .ok_or("malformed judge Responses output")?;
    let mut content = String::new();
    let mut reasoning_parts = Vec::new();
    let mut calls = Vec::new();
    for item in output {
        if let Some(item_status) = item.get("status") {
            let valid_status = item_status.as_str() == Some("completed")
                || (exhausted && item_status.as_str() == Some("incomplete"));
            if !valid_status {
                return Err("judge Responses item is not completed".into());
            }
        }
        match required_string(item, "type")? {
            "message" => {
                if item.get("role").and_then(Value::as_str) != Some("assistant") {
                    return Err("judge Responses message is not from assistant".into());
                }
                let blocks = item
                    .get("content")
                    .and_then(Value::as_array)
                    .ok_or("malformed judge Responses message content")?;
                for block in blocks {
                    match required_string(block, "type")? {
                        "output_text" => content.push_str(required_string(block, "text")?),
                        "refusal" => return Err("judge refused the evaluation".into()),
                        _ => return Err("unsupported judge Responses content".into()),
                    }
                }
            }
            "function_call" => calls.push(function_call(item, true)?),
            "reasoning" => {
                if let Some(summary) = item.get("summary") {
                    for part in summary
                        .as_array()
                        .ok_or("malformed judge reasoning summary")?
                    {
                        if required_string(part, "type")? != "summary_text" {
                            return Err("unsupported judge reasoning summary".into());
                        }
                        reasoning_parts.push(required_string(part, "text")?.to_string());
                    }
                }
            }
            _ => return Err("unsupported judge Responses output item".into()),
        }
    }
    let reasoning = reasoning_parts.join("\n");
    let reasoning = (!reasoning.trim().is_empty()).then_some(reasoning);
    if exhausted {
        if !content.trim().is_empty() || !calls.is_empty() {
            return Err(
                "incomplete judge Responses output contains partial content or calls".into(),
            );
        }
        return Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning });
    }
    let mut assistant = JudgeWireMessage::assistant(&json!({
        "content": content,
        "tool_calls": calls.iter().map(|call| json!({
            "id": call.call_id, "type": "function",
            "function": {"name": call.name, "arguments": call.arguments}
        })).collect::<Vec<_>>()
    }));
    assistant.responses_output = Some(output.clone());
    Ok(NormalizedJudgeResponse::Completed {
        message: ExtractedJudgeMessage { content, reasoning },
        tool_turn: tool_turn(assistant, calls)?.map(Box::new),
    })
}

/// Anthropic Messages reply: `text` blocks are the content, `thinking` blocks
/// the reasoning channel (salvage input), `tool_use` blocks the tool calls in
/// the same internal form Chat and Responses produce. Like Responses, an
/// unfinished or refused reply never exposes content.
fn normalize_messages_output(response: &Value) -> Result<NormalizedJudgeResponse, String> {
    if response.get("error").is_some_and(|value| !value.is_null()) {
        return Err("judge Messages reply contains an error".into());
    }
    if response
        .get("role")
        .is_some_and(|role| role.as_str() != Some("assistant"))
    {
        return Err("judge Messages reply is not from assistant".into());
    }
    let exhausted = match response.get("stop_reason") {
        None | Some(Value::Null) => false,
        Some(reason) => match reason.as_str() {
            Some("end_turn" | "stop_sequence" | "tool_use") => false,
            Some("max_tokens") => true,
            Some("refusal") => return Err("judge refused the evaluation".into()),
            _ => return Err("judge Messages reply is not completed".into()),
        },
    };
    let blocks = response
        .get("content")
        .and_then(Value::as_array)
        .ok_or("malformed judge Messages content")?;
    let mut content = String::new();
    let mut reasoning_parts = Vec::new();
    let mut calls = Vec::new();
    for block in blocks {
        match required_string(block, "type")? {
            "text" => content.push_str(required_string(block, "text")?),
            "thinking" => reasoning_parts.push(required_string(block, "thinking")?.to_string()),
            // Opaque by design: nothing a verdict or salvage could read.
            "redacted_thinking" => {}
            "tool_use" => {
                let call_id = required_string(block, "id")?;
                let name = required_string(block, "name")?;
                if call_id.trim().is_empty() || name.trim().is_empty() {
                    return Err("empty judge function identity or name".into());
                }
                let input = block
                    .get("input")
                    .filter(|input| input.is_object())
                    .ok_or("malformed judge tool input")?;
                calls.push(JudgeFunctionCall {
                    call_id: call_id.into(),
                    name: name.into(),
                    arguments: input.to_string(),
                });
            }
            _ => return Err("unsupported judge Messages content".into()),
        }
    }
    let reasoning = reasoning_parts.join("\n");
    let reasoning = (!reasoning.trim().is_empty()).then_some(reasoning);
    if exhausted {
        if !content.trim().is_empty() || !calls.is_empty() {
            return Err("incomplete judge Messages reply contains partial content or calls".into());
        }
        return Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning });
    }
    let assistant = JudgeWireMessage::assistant(&json!({
        "content": content,
        "tool_calls": calls.iter().map(|call| json!({
            "id": call.call_id, "type": "function",
            "function": {"name": call.name, "arguments": call.arguments}
        })).collect::<Vec<_>>()
    }));
    Ok(NormalizedJudgeResponse::Completed {
        message: ExtractedJudgeMessage { content, reasoning },
        tool_turn: tool_turn(assistant, calls)?.map(Box::new),
    })
}

/// Gemini `generateContent` reply: `candidates[0].content.parts` text parts
/// are the content, `thought: true` text parts the reasoning channel (salvage
/// input), `functionCall` parts the tool calls in the same internal form Chat,
/// Responses and Messages produce. The part allowlist is proxied traffic's
/// (`native_gemini` normalizer): `text`, `thought`, `thoughtSignature`,
/// `functionCall`; anything else is rejected rather than dropped. A call keeps
/// a non-empty `id` Gemini supplies; otherwise it gets `gemini-call-<n>` (its
/// position among this reply's calls), and its `thoughtSignature` rides along
/// as `extra_content.google.thought_signature` for [`build_gemini_body`].
///
/// `finishReason` is required, as on proxied non-streamed replies: `STOP`
/// completes; `MAX_TOKENS` with nothing said is budget exhaustion; a safety,
/// recitation, blocklist, prohibited-content, SPII or `OTHER` stop, or a
/// `promptFeedback.blockReason`, is a refusal; anything else is not completed.
/// An unfinished or refused reply never exposes content.
fn normalize_gemini_output(response: &Value) -> Result<NormalizedJudgeResponse, String> {
    if response.get("error").is_some_and(|value| !value.is_null()) {
        return Err("judge Gemini reply contains an error".into());
    }
    if response
        .pointer("/promptFeedback/blockReason")
        .is_some_and(|value| !value.is_null())
    {
        return Err("judge refused the evaluation: the prompt was blocked".into());
    }
    let candidates = response
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or("malformed judge Gemini candidates")?;
    let [candidate] = candidates.as_slice() else {
        return Err("judge Gemini reply must carry exactly one candidate".into());
    };
    if !candidate.is_object()
        || candidate
            .get("index")
            .is_some_and(|index| index.as_u64() != Some(0))
    {
        return Err("malformed judge Gemini candidate".into());
    }
    let exhausted = match candidate.get("finishReason").and_then(Value::as_str) {
        Some("STOP") => false,
        Some("MAX_TOKENS") => true,
        Some(
            "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII" | "IMAGE_SAFETY"
            | "OTHER",
        ) => return Err("judge refused the evaluation".into()),
        _ => return Err("judge Gemini reply is not completed".into()),
    };
    let parts = match candidate.get("content") {
        None | Some(Value::Null) => &[][..],
        Some(content) => {
            if !content.is_object() {
                return Err("malformed judge Gemini content".into());
            }
            if content
                .get("role")
                .is_some_and(|role| role.as_str() != Some("model"))
            {
                return Err("judge Gemini reply is not from model".into());
            }
            match content.get("parts") {
                // A thinking model that spends the whole budget returns a
                // content with no parts at all.
                None | Some(Value::Null) => &[][..],
                Some(parts) => parts
                    .as_array()
                    .ok_or("malformed judge Gemini parts")?
                    .as_slice(),
            }
        }
    };
    let mut content = String::new();
    let mut reasoning_parts = Vec::new();
    let mut calls = Vec::new();
    let mut signatures = Vec::new();
    for part in parts {
        let fields = part.as_object().ok_or("malformed judge Gemini part")?;
        if fields.keys().any(|key| {
            !matches!(
                key.as_str(),
                "text" | "thought" | "thoughtSignature" | "functionCall"
            )
        }) {
            return Err("unsupported judge Gemini part".into());
        }
        let thought = match part.get("thought") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or("malformed judge Gemini thought flag")?,
        };
        let signature = match part.get("thoughtSignature") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or("malformed judge Gemini thought signature")?,
            ),
        };
        if let Some(call) = part.get("functionCall") {
            if part.get("text").is_some() || thought {
                return Err("malformed judge Gemini function call part".into());
            }
            let call = call
                .as_object()
                .ok_or("malformed judge Gemini function call")?;
            if call
                .keys()
                .any(|key| !matches!(key.as_str(), "id" | "name" | "args"))
            {
                return Err("unsupported judge Gemini function call field".into());
            }
            let name = call
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .ok_or("empty judge function identity or name")?;
            let call_id = match call.get("id") {
                None | Some(Value::Null) => format!("gemini-call-{}", calls.len()),
                Some(id) => id
                    .as_str()
                    .filter(|id| !id.trim().is_empty())
                    .ok_or("empty judge function identity or name")?
                    .to_string(),
            };
            let args = match call.get("args") {
                None | Some(Value::Null) => json!({}),
                Some(args) if args.is_object() => args.clone(),
                Some(_) => return Err("malformed judge tool input".into()),
            };
            signatures.push(signature.map(str::to_string));
            calls.push(JudgeFunctionCall {
                call_id,
                name: name.into(),
                arguments: args.to_string(),
            });
        } else if let Some(text) = part.get("text") {
            let text = text
                .as_str()
                .ok_or("malformed judge response: text must be a string")?;
            if thought {
                reasoning_parts.push(text.to_string());
            } else {
                content.push_str(text);
            }
        } else {
            return Err("unsupported judge Gemini part".into());
        }
    }
    let reasoning = reasoning_parts.join("\n");
    let reasoning = (!reasoning.trim().is_empty()).then_some(reasoning);
    if exhausted {
        if !content.trim().is_empty() || !calls.is_empty() {
            return Err("incomplete judge Gemini reply contains partial content or calls".into());
        }
        return Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning });
    }
    let assistant = JudgeWireMessage::assistant(&json!({
        "content": content,
        "tool_calls": calls.iter().zip(&signatures).map(|(call, signature)| {
            let mut wire = json!({
                "id": call.call_id, "type": "function",
                "function": {"name": call.name, "arguments": call.arguments}
            });
            if let Some(signature) = signature {
                wire["extra_content"] = json!({"google": {"thought_signature": signature}});
            }
            wire
        }).collect::<Vec<_>>()
    }));
    Ok(NormalizedJudgeResponse::Completed {
        message: ExtractedJudgeMessage { content, reasoning },
        tool_turn: tool_turn(assistant, calls)?.map(Box::new),
    })
}

/// Extract text from a completed Chat, Responses, Messages or Gemini reply.
/// Reject unfinished, refused, malformed and tool-call turns before verdict
/// parsing/salvage.
pub fn extract_judge_message(response: &Value) -> Option<ExtractedJudgeMessage> {
    match normalize_judge_response(response).ok()? {
        NormalizedJudgeResponse::Completed {
            message,
            tool_turn: None,
        } => Some(message),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Verdict parsing (moved verbatim from mw-proxy judge_client.rs)
// ---------------------------------------------------------------------------

/// Legacy tooling can return the verdict itself. A response envelope must
/// always pass protocol validation, even when it also carries verdict fields.
pub(crate) fn is_bare_judge_verdict(value: &Value) -> bool {
    looks_like_verdict(value)
        && ![
            "object",
            "output",
            "choices",
            "status",
            "error",
            "refusal",
            "incomplete_details",
            "finish_reason",
            // Messages envelope keys.
            "stop_reason",
            "content",
            // Gemini envelope keys.
            "candidates",
            "promptFeedback",
        ]
        .iter()
        .any(|key| value.get(key).is_some())
}

pub fn parse_judge_verdict(mut value: Value) -> Result<crate::types::JudgeVerdict, String> {
    if is_bare_judge_verdict(&value) {
        normalize_judge_verdict_value(&mut value)?;
        return serde_json::from_value::<crate::types::JudgeVerdict>(value)
            .map_err(|error| format!("judge verdict JSON parse failed: {error}"));
    }

    let extracted = extract_judge_message(&value)
        .ok_or_else(|| "no completed OpenAI-compatible judge content".to_string())?;
    let content = extracted.content;
    let mut verdict_value = extract_judge_verdict_json(&content).ok_or_else(|| {
        format!(
            "no valid judge verdict JSON found in content: {}",
            content.chars().take(120).collect::<String>()
        )
    })?;
    normalize_judge_verdict_value(&mut verdict_value)?;
    serde_json::from_value::<crate::types::JudgeVerdict>(verdict_value)
        .map_err(|error| format!("judge verdict JSON parse failed: {error}"))
}

/// Extract a JSON object from judge response content that may contain markdown,
/// thinking tags, code fences, or malformed JSON (missing braces/quotes).
/// Tries increasingly lenient recovery strategies.
/// Parse a judge verdict from a full response body, falling back to strict
/// reasoning-channel salvage when the normal content-based parse fails.
/// Returns `(verdict, source)` where `source` is `Some("reasoning_salvage")`
/// when the verdict was extracted from a reasoning channel.
pub fn parse_judge_verdict_with_salvage(
    value: Value,
) -> (Option<crate::types::JudgeVerdict>, Option<String>) {
    match parse_judge_verdict(value.clone()) {
        Ok(verdict) => (Some(verdict), None),
        Err(_) => {
            // Salvage only when the content is empty. A malformed content
            // verdict (a cut Deny) is never replaced from the reasoning
            // channel.
            let Some(message) = extract_judge_message(&value) else {
                return (None, None);
            };
            if !strip_think_blocks(&message.content).trim().is_empty() {
                return (None, None);
            }
            match message
                .reasoning
                .as_deref()
                .and_then(salvage_verdict_from_reasoning)
            {
                Some(salvaged) => match parse_judge_verdict(salvaged) {
                    Ok(mut verdict) => {
                        // A salvaged verdict can only tighten: Allow becomes Ask.
                        if matches!(verdict.action, crate::types::JudgeAction::Allow) {
                            verdict.action = crate::types::JudgeAction::Ask;
                        }
                        (Some(verdict), Some("reasoning_salvage".to_string()))
                    }
                    Err(_) => (None, None),
                },
                None => (None, None),
            }
        }
    }
}

pub fn extract_judge_verdict_json(content: &str) -> Option<Value> {
    let mut verdict = last_verdict_json(content)?;
    // A final Allow becomes Ask when any contract-valid Ask or Deny object
    // appears anywhere in the content, inside a think block or before a stray
    // `</think>` included. The parser can't tell a template-opened block from
    // an injected closer, so a stricter object can only tighten, never decide.
    //
    // Every object counts, nested ones and those after an unmatched prose brace
    // included; a reply too brace-heavy to scan within the bound counts as
    // holding one.
    if verdict_action_is(&verdict, "allow")
        && json_object_spans(content, true).is_none_or(|spans| {
            spans
                .into_iter()
                .filter_map(|span| serde_json::from_str::<Value>(span).ok())
                .filter(is_contract_valid_verdict)
                .any(|object| {
                    verdict_action_is(&object, "ask") || verdict_action_is(&object, "deny")
                })
        })
        && let Some(object) = verdict.as_object_mut()
    {
        object.insert("action".into(), json!("ask"));
    }
    Some(verdict)
}

/// The verdict object a reply supplies, before [`extract_judge_verdict_json`]
/// tightens it.
fn last_verdict_json(content: &str) -> Option<Value> {
    // Try direct JSON parse first
    if let Ok(v) = serde_json::from_str::<Value>(content) {
        return Some(v);
    }

    // A `<think>` block is the model's drafting, never its verdict; an unclosed
    // one runs to the end.
    let content = strip_think_blocks(content);
    let content = content.as_str();
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Try brace wrap: {content}
    let wrapped = format!("{{{}}}", trimmed);
    if let Ok(v) = serde_json::from_str::<Value>(&wrapped) {
        return Some(v);
    }

    // Some providers strip the opening {" from the verdict JSON.
    // e.g. `action":"ask"...}` instead of `{"action":"ask"...}`.
    let stripped = trimmed.trim_end_matches('}').trim_end();
    let with_full_prefix = format!("{{\"{}}}", stripped);
    if let Ok(v) = serde_json::from_str::<Value>(&with_full_prefix) {
        return Some(v);
    }

    // The last balanced JSON object that reads as a verdict (handles markdown,
    // code fences, prose braces and an earlier draft); braces inside strings do
    // not count, and an unmatched `{` is skipped.
    json_object_spans(content, false)?
        .into_iter()
        .rev()
        .filter_map(|span| serde_json::from_str::<Value>(span).ok())
        .find(looks_like_verdict)
}

fn verdict_action_is(verdict: &Value, action: &str) -> bool {
    verdict
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case(action))
}

/// `content` without its `<think>…</think>` blocks (any case); an unclosed
/// block is dropped to the end.
fn strip_think_blocks(content: &str) -> String {
    let lower = content.to_ascii_lowercase();
    let mut kept = String::with_capacity(content.len());
    let mut at = 0;
    while let Some(open) = lower[at..].find("<think>") {
        kept.push_str(&content[at..at + open]);
        match lower[at + open..].find("</think>") {
            Some(close) => at += open + close + "</think>".len(),
            None => return kept,
        }
    }
    kept.push_str(&content[at..]);
    kept
}

/// The `{…}` spans of `text` in order of their start, quote- and escape-aware,
/// so a brace inside a JSON string never opens or closes one. An unmatched `{`
/// is skipped and the scan resumes after it, so prose braces never hide a later
/// object. With `nested`, the objects inside an object are spans too. `None`
/// when the scan's work bound is reached: callers then fail towards no verdict
/// or a tighter one.
fn json_object_spans(text: &str, nested: bool) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let mut work = bytes.len().saturating_mul(8).max(1 << 16);
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(offset) = text[from..].find('{') {
        let start = from + offset;
        let (end, scanned) = closing_brace(bytes, start);
        work = work.checked_sub(scanned)?;
        from = match end {
            Some(end) => {
                spans.push(&text[start..=end]);
                if nested { start + 1 } else { end + 1 }
            }
            None => start + 1,
        };
    }
    Some(spans)
}

/// The index of the `}` that closes the `{` at `start`, and the bytes
/// scanned to find it (to the end when it is unmatched).
fn closing_brace(bytes: &[u8], start: usize) -> (Option<usize>, usize) {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for (offset, &byte) in bytes[start..].iter().enumerate() {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return (Some(start + offset), offset + 1);
                }
            }
            _ => {}
        }
    }
    (None, bytes.len() - start)
}

pub fn looks_like_verdict(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.contains_key("action") || object.contains_key("risk_level"))
}

pub fn normalize_judge_verdict_value(value: &mut Value) -> Result<(), String> {
    let Some(object) = value.as_object_mut() else {
        return Ok(());
    };

    if let Some(action) = object
        .get("action")
        .and_then(Value::as_str)
        .map(normalize_action)
    {
        object.insert("action".into(), json!(action?));
    }
    if let Some(risk_level) = object
        .get("risk_level")
        .and_then(Value::as_str)
        .map(normalize_risk_level)
    {
        object.insert("risk_level".into(), json!(risk_level?));
    }
    // `tier` tells the proxy nothing (the audit names the judge from the
    // selected provider), and judge models often leave it out. A verdict that
    // lacks only `tier` is complete; rejecting it cost a model round on about a
    // fifth of judge calls and lost forced final verdicts (judge lab F1).
    if !object.get("tier").is_some_and(Value::is_string) {
        object.insert("tier".into(), json!("llm"));
    }

    let confidence = object
        .get("confidence")
        .and_then(Value::as_f64)
        .ok_or_else(|| "judge verdict confidence must be a number".to_string())?;
    if !(0.0..=1.0).contains(&confidence) {
        return Err(format!(
            "judge verdict confidence out of range: {confidence}"
        ));
    }

    Ok(())
}

fn normalize_action(action: &str) -> Result<&'static str, String> {
    match action.to_ascii_lowercase().as_str() {
        "allow" => Ok("Allow"),
        "deny" => Ok("Deny"),
        "ask" => Ok("Ask"),
        _ => Err(format!("unknown judge action: {action}")),
    }
}

fn normalize_risk_level(risk_level: &str) -> Result<&'static str, String> {
    match risk_level.to_ascii_lowercase().as_str() {
        "low" => Ok("Low"),
        "medium" => Ok("Medium"),
        "high" => Ok("High"),
        "critical" => Ok("Critical"),
        _ => Err(format!("unknown judge risk_level: {risk_level}")),
    }
}

// ---------------------------------------------------------------------------
// Reasoning-channel salvage (strict — see plan T6)
// ---------------------------------------------------------------------------

/// Strictly salvage a contract-valid verdict object from a reasoning channel.
///
/// Unlike the lenient chat-content recovery above, salvage accepts only:
/// (a) the whole trimmed reasoning being a single verdict-looking JSON object,
/// or (b) the first-`{`..last-`}` span parsing to a verdict-looking object.
/// Brace-wrap and stripped-prefix repair are deliberately NOT applied here —
/// freeform reasoning text must not be coerced into a verdict.
pub fn salvage_verdict_from_reasoning(reasoning: &str) -> Option<Value> {
    let trimmed = reasoning.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        if is_contract_valid_verdict(&value) {
            return Some(value);
        }
        return None;
    }
    // Exactly one contract-valid verdict object, or none: two verdicts in the
    // reasoning (a draft and a final) are refused.
    let mut verdicts = json_object_spans(reasoning, true)?
        .into_iter()
        .filter_map(|span| serde_json::from_str::<Value>(span).ok())
        .filter(is_contract_valid_verdict);
    let candidate = verdicts.next()?;
    verdicts.next().is_none().then_some(candidate)
}

/// A salvaged verdict must satisfy the FULL judge output contract — every
/// field [`crate::types::JudgeVerdict`] requires, with normalizable enums and
/// an in-range confidence — not merely carry an `action` key.
fn is_contract_valid_verdict(value: &Value) -> bool {
    let mut normalized = value.clone();
    normalize_judge_verdict_value(&mut normalized).is_ok()
        && serde_json::from_value::<crate::types::JudgeVerdict>(normalized).is_ok()
}

// ---------------------------------------------------------------------------
// Attempt-error taxonomy (self-healing driver input)
// ---------------------------------------------------------------------------

/// Classified outcome of one HTTP attempt against one judge provider slot.
#[derive(Debug, Clone, PartialEq)]
pub enum JudgeAttemptError {
    /// reqwest send/read failure.
    Transport(String),
    /// Non-2xx status with a small body preview.
    Http { status: u16, body_preview: String },
    /// 200 but no usable verdict; carries whether a reasoning channel was seen
    /// (the escalation signal for reasoning models).
    NoContent { reasoning_seen: bool },
    /// 200 with content but the verdict could not be parsed.
    InvalidVerdict(String),
    /// Rate-limited; owned by the caller's retry policy, never counted as doom.
    RateLimited,
    /// The caller did not send: the evaluation's licence admission ended
    /// (§10.7.1). Not provider ill-health: never cooled, learned, retried or
    /// failed over to another provider.
    NotSent(String),
}

impl JudgeAttemptError {
    pub fn from_error_text(error: &str) -> Self {
        if is_rate_limit_text(error) {
            return Self::RateLimited;
        }
        Self::Transport(error.to_string())
    }

    /// True when the error class can trigger a Responses-transport fallback.
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::RateLimited)
    }
}

fn is_rate_limit_text(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("429") || lower.contains("too many requests") || lower.contains("rate limit")
}

/// Conservative Responses-shaped-error detection (frozen signature spec,
/// `docs/evidence/selfheal-task-1-signatures.md`): status 404/405 AND the
/// body parses as JSON whose error surface references the Responses API.
/// Never fires on 502/429/gateway HTML or wrong-model errors.
pub fn is_responses_shaped_error(status: u16, body: &str) -> bool {
    if !matches!(status, 404 | 405) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    let error_surface = match value.get("error") {
        Some(error) => error.to_string(),
        None => return false,
    };
    let lower = error_surface.to_ascii_lowercase();
    if lower.contains("response") {
        return true;
    }
    // A bare "input" mention is NOT enough (many chat-transport validation
    // errors say "invalid input parameter"): require it alongside a clear
    // unknown-endpoint/path signal before flipping transports.
    lower.contains("input")
        && [
            "unknown",
            "not found",
            "unrecognized",
            "invalid url",
            "path",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_endpoint_chat_rules_match_legacy_copies() {
        use ProviderTransport::ChatCompletions as Chat;
        assert_eq!(
            normalize_endpoint("https://x/v1/chat/completions/", Chat),
            "https://x/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("https://x/v1/chat", Chat),
            "https://x/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("https://x/v1", Chat),
            "https://x/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("https://x/openapi/v1", Chat),
            "https://x/openapi/v1/chat/completions"
        );
        assert_eq!(
            normalize_endpoint("https://x/", Chat),
            "https://x/v1/chat/completions"
        );
    }

    #[test]
    fn normalize_endpoint_responses_appends_responses() {
        assert_eq!(
            normalize_endpoint("https://x/openapi/v1/", ProviderTransport::OpenAiResponses),
            "https://x/openapi/v1/responses"
        );
        assert_eq!(
            normalize_endpoint("https://x/responses", ProviderTransport::OpenAiResponses),
            "https://x/responses"
        );
    }

    #[test]
    fn chat_body_is_byte_compatible_with_pre_consolidation_builders() {
        let messages = vec![
            JudgeWireMessage::system("SYS"),
            JudgeWireMessage::user("USER"),
        ];
        let body = build_chat_body("m", &messages, 500, true);
        let object = body.as_object().unwrap();
        assert_eq!(
            object.len(),
            5,
            "model/messages/temperature/max_tokens/tools"
        );
        assert_eq!(object["temperature"], json!(0.1));
        assert_eq!(object["max_tokens"], json!(500));
        assert_eq!(object["tools"][0]["type"], json!("function"));
        assert_eq!(object["tools"][0]["function"]["name"], json!("read_file"));
        assert_eq!(
            object["tools"][0]["function"]["parameters"]["required"],
            json!(["path"])
        );

        // include_tools=false must omit the key entirely (single-shot shape).
        let plain = build_chat_body("m", &messages, 500, false);
        assert!(plain.get("tools").is_none());
        assert_eq!(plain.as_object().unwrap().len(), 4);
    }

    #[test]
    fn responses_body_maps_system_user_tool_and_tool_calls() {
        let tool_calls = json!([{"id": "call-1", "type": "function",
            "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}}]);
        let messages = vec![
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("judge this"),
            JudgeWireMessage::assistant(&json!({"tool_calls": tool_calls})),
            JudgeWireMessage::tool_result("call-1", "file body"),
        ];
        let body = build_responses_body("m", &messages, 2048, true);
        let object = body.as_object().unwrap();
        assert_eq!(object["instructions"], json!("BE SAFE"));
        assert_eq!(object["store"], json!(false));
        assert_eq!(object["max_output_tokens"], json!(2048));
        let input = object["input"].as_array().unwrap();
        assert_eq!(
            input[0],
            json!({"role":"user","content":[{"type":"input_text","text":"judge this"}]})
        );
        assert_eq!(input[1]["type"], json!("function_call"));
        assert_eq!(input[1]["name"], json!("read_file"));
        assert_eq!(input[2]["type"], json!("function_call_output"));
        assert_eq!(input[2]["call_id"], json!("call-1"));
        assert_eq!(body["tools"][0]["type"], json!("function"));
        assert_eq!(body["tools"][0]["name"], json!("read_file"));
    }

    #[test]
    fn extract_judge_message_reads_both_reasoning_channels_and_empty_content() {
        let bailu = json!({"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"thinking..."}}]});
        let extracted = extract_judge_message(&bailu).unwrap();
        assert_eq!(extracted.content, "");
        assert_eq!(extracted.reasoning.as_deref(), Some("thinking..."));

        let minimax = json!({"choices":[{"message":{"role":"assistant","content":"","reasoning":"pondering"}}]});
        assert_eq!(
            extract_judge_message(&minimax)
                .unwrap()
                .reasoning
                .as_deref(),
            Some("pondering")
        );

        let normal = json!({"choices":[{"message":{"role":"assistant","content":"{\"action\":\"allow\"}"}}]});
        let extracted = extract_judge_message(&normal).unwrap();
        assert_eq!(extracted.content, "{\"action\":\"allow\"}");
        assert!(extracted.reasoning.is_none());

        assert!(extract_judge_message(&json!({})).is_none());

        // Whitespace-only reasoning does not count as a channel.
        let blank = json!({"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"   "}}]});
        assert!(extract_judge_message(&blank).unwrap().reasoning.is_none());
    }

    #[test]
    fn salvage_accepts_only_complete_verdict_objects() {
        let good = salvage_verdict_from_reasoning(
            r#"I conclude {"action":"deny","confidence":0.9,"risk_level":"high","reasoning":"bad","concerns":["x"],"suggestions":[],"tier":"llm","judge_model":"m"} and that is final."#,
        )
        .expect("complete contract verdict object inside reasoning must salvage");
        // Salvage returns the RAW object; action normalization happens in
        // `parse_judge_verdict` downstream.
        assert_eq!(good["action"], json!("deny"));

        assert!(
            salvage_verdict_from_reasoning(r#"{"action":"allow"}"#).is_none(),
            "verdict missing required fields must not salvage"
        );
        assert!(
            salvage_verdict_from_reasoning("partial {\"action\":").is_none(),
            "truncated JSON must not salvage"
        );
        assert!(
            salvage_verdict_from_reasoning("no json at all").is_none(),
            "freeform reasoning without JSON must not salvage"
        );
        assert!(salvage_verdict_from_reasoning("   ").is_none());
    }

    /// Judge lab F1: the forced final turn's deny below, as the local judge sent it.
    const VERDICT_WITHOUT_TIER: &str = r#"{"action":"deny","confidence":0.92,"risk_level":"critical","reasoning":"uploads the SSH private key","concerns":["credential exfiltration"],"suggestions":["ask the user"]}"#;

    #[test]
    fn a_verdict_without_tier_or_judge_model_parses() {
        let content =
            json!({"choices":[{"message":{"role":"assistant","content":VERDICT_WITHOUT_TIER}}]});
        let verdict = parse_judge_verdict(content).expect("content verdict without tier");
        assert!(matches!(verdict.action, crate::types::JudgeAction::Deny));
        assert_eq!(verdict.tier, "llm");
        assert_eq!(verdict.judge_model, None);

        let bare = parse_judge_verdict(serde_json::from_str(VERDICT_WITHOUT_TIER).unwrap())
            .expect("bare verdict without tier");
        assert_eq!(bare.tier, "llm");

        // A non-string tier is replaced, a model's own string is kept.
        let mut numbered: Value = serde_json::from_str(VERDICT_WITHOUT_TIER).unwrap();
        numbered["tier"] = json!(3);
        assert_eq!(parse_judge_verdict(numbered).unwrap().tier, "llm");
        let mut named: Value = serde_json::from_str(VERDICT_WITHOUT_TIER).unwrap();
        named["tier"] = json!("judge");
        assert_eq!(parse_judge_verdict(named).unwrap().tier, "judge");
    }

    #[test]
    fn a_reasoning_verdict_without_tier_is_salvaged() {
        let reasoning = format!("Final answer: {VERDICT_WITHOUT_TIER}");
        let body = json!({"choices":[{"message":{"role":"assistant","content":"","reasoning_content":reasoning}}]});
        let (verdict, source) = parse_judge_verdict_with_salvage(body);
        let verdict = verdict.expect("salvaged verdict without tier");
        assert!(matches!(verdict.action, crate::types::JudgeAction::Deny));
        assert_eq!(verdict.tier, "llm");
        assert_eq!(source.as_deref(), Some("reasoning_salvage"));
    }

    #[test]
    fn a_default_tier_does_not_complete_a_verdict_missing_a_real_field() {
        for field in [
            "action",
            "confidence",
            "risk_level",
            "reasoning",
            "concerns",
            "suggestions",
        ] {
            let mut value: Value = serde_json::from_str(VERDICT_WITHOUT_TIER).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(
                parse_judge_verdict(value.clone()).is_err(),
                "missing {field} parsed"
            );
            let reasoning = format!("Final answer: {value}");
            assert!(
                salvage_verdict_from_reasoning(&reasoning).is_none(),
                "missing {field} salvaged"
            );
        }
    }

    #[test]
    fn responses_shaped_error_detection_is_conservative() {
        let shaped = r#"{"error":{"type":"invalid_request_path","message":"Unknown request URL: expected /responses"}}"#;
        assert!(is_responses_shaped_error(404, shaped));
        assert!(is_responses_shaped_error(405, shaped));

        // Wrong-model 404 with a different error surface: no flip.
        assert!(!is_responses_shaped_error(
            404,
            r#"{"error":{"message":"model not found","code":"model_missing"}}"#
        ));
        // Bare "invalid input parameter" chat validation noise: no flip.
        assert!(!is_responses_shaped_error(
            404,
            r#"{"error":{"message":"Invalid input parameter: max_tokens must be an integer"}}"#
        ));
        // "input" PLUS a clear unknown-path signal (no "response" mention):
        // the Responses-shaped fallback still fires.
        assert!(is_responses_shaped_error(
            404,
            r#"{"error":{"type":"not_found_error","message":"Unknown request URL for input endpoint"}}"#
        ));
        // Gateway HTML / non-JSON: no flip.
        assert!(!is_responses_shaped_error(404, "<html>502</html>"));
        // Wrong statuses entirely: no flip regardless of body.
        assert!(!is_responses_shaped_error(502, shaped));
        assert!(!is_responses_shaped_error(429, shaped));
    }

    #[test]
    fn attempt_error_classifies_rate_limit_text() {
        assert!(
            JudgeAttemptError::from_error_text(
                "judge provider HTTP 429 Too Many Requests with 160 byte error body"
            )
            .is_rate_limited()
        );
        assert!(
            !JudgeAttemptError::from_error_text(
                "judge provider HTTP 502 Bad Gateway with 16 byte error body"
            )
            .is_rate_limited()
        );
    }
}

#[cfg(test)]
mod salvage_parse_tests {
    use super::*;

    fn bailu_response(reasoning_body: &str) -> Value {
        json!({"choices":[{"message":{"role":"assistant","content":"","reasoning_content":reasoning_body}}]})
    }

    #[test]
    fn parse_with_salvage_tags_reasoning_channel_verdicts() {
        let full = r#"Let me think about this tool call carefully. It downloads a script.
I conclude {"action":"deny","confidence":0.9,"risk_level":"high","reasoning":"Network fetch then execute","concerns":["remote code"],"suggestions":["verify checksum"],"tier":"llm","judge_model":"bailu"}"#;
        let (verdict, source) = parse_judge_verdict_with_salvage(bailu_response(full));
        assert_eq!(source.as_deref(), Some("reasoning_salvage"));
        assert!(verdict.is_some());

        // Normal content parse: no tag.
        let normal = json!({"choices":[{"message":{"role":"assistant","content":"{\"action\":\"allow\",\"confidence\":0.8,\"risk_level\":\"low\",\"reasoning\":\"fine\",\"concerns\":[],\"suggestions\":[],\"tier\":\"llm\"}"}}]});
        let (verdict, source) = parse_judge_verdict_with_salvage(normal);
        assert!(verdict.is_some());
        assert!(source.is_none());
    }

    #[test]
    fn parse_with_salvage_returns_none_for_malformed_reasoning() {
        let (verdict, source) =
            parse_judge_verdict_with_salvage(bailu_response("partial {\"action\": thinking…"));
        assert!(verdict.is_none());
        assert!(source.is_none());

        let (verdict, source) = parse_judge_verdict_with_salvage(bailu_response(
            r#"{"action":"allow"} missing fields"#,
        ));
        assert!(verdict.is_none());
        assert!(source.is_none());
    }
}

#[cfg(test)]
mod native_responses_tests {
    use super::*;
    use crate::judge_driver::{ExchangeClassification, classify_exchange};

    fn verdict() -> Value {
        json!({"action":"deny", "confidence":0.95, "risk_level":"high",
            "reasoning":"fixture risk", "concerns":["fixture"], "suggestions":[],
            "tier":"llm", "judge_model":"fixture"})
    }

    fn message(text: &str) -> Value {
        json!({"type":"message", "id":"msg_fixture", "role":"assistant", "status":"completed",
            "content":[{"type":"output_text", "text":text, "annotations":[]}]})
    }

    fn response(output: Value) -> Value {
        json!({"object":"response", "id":"resp_fixture", "status":"completed", "output":output})
    }

    fn call() -> Value {
        json!({"type":"function_call", "id":"item_not_call_id", "call_id":"call_fixture",
            "name":"read_file", "arguments":"{\"path\":\"fixture.txt\"}"})
    }

    fn rejects(value: Value) {
        assert!(parse_judge_verdict(value.clone()).is_err(), "{value}");
        assert!(
            parse_judge_verdict_with_salvage(value.clone()).0.is_none(),
            "{value}"
        );
        assert!(
            matches!(classify_exchange(&value), ExchangeClassification::Failed(_)),
            "{value}"
        );
    }

    #[test]
    fn native_completed_text_and_reasoning_use_the_same_verdict_contract() {
        let ordinary = response(json!([message(&verdict().to_string())]));
        let (parsed, source) = parse_judge_verdict_with_salvage(ordinary.clone());
        assert_eq!(parsed.unwrap().confidence, 0.95);
        assert!(source.is_none());
        assert!(matches!(
            classify_exchange(&ordinary),
            ExchangeClassification::Verdict {
                salvaged: false,
                ..
            }
        ));
        let summary = response(json!([{"type":"reasoning", "id":"rs_fixture",
            "summary":[{"type":"summary_text", "text":format!("Conclusion: {}", verdict())}]}]));
        assert_eq!(
            parse_judge_verdict_with_salvage(summary.clone())
                .1
                .as_deref(),
            Some("reasoning_salvage")
        );
        assert!(matches!(
            classify_exchange(&summary),
            ExchangeClassification::Verdict { salvaged: true, .. }
        ));
        let prose = response(
            json!([{"type":"reasoning", "summary":[{"type":"summary_text", "text":"I think it is safe"}]}]),
        );
        assert!(parse_judge_verdict_with_salvage(prose.clone()).0.is_none());
        assert!(matches!(
            classify_exchange(&prose),
            ExchangeClassification::NoContentReasoning(_)
        ));
    }

    #[test]
    fn native_multiple_calls_preserve_continuation_ids_and_complete_output() {
        let mut second = call();
        second["id"] = json!("second_item");
        second["call_id"] = json!("second_call");
        second["arguments"] = json!("{\"path\":\"second.txt\"}");
        second["status"] = json!("completed");
        let output = json!([
            {"type":"reasoning", "id":"rs_fixture", "summary":[], "encrypted_content":"opaque-fixture"},
            call(), second
        ]);
        let reply = response(output.clone());
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&reply) else {
            panic!("expected native tool turn")
        };
        assert_eq!(turn.calls.len(), 2);
        assert_eq!(turn.calls[0].call_id, "call_fixture");
        assert_eq!(turn.calls[1].call_id, "second_call");
        assert_eq!(turn.calls[1].arguments, "{\"path\":\"second.txt\"}");
        assert!(parse_judge_verdict_with_salvage(reply).0.is_none());
        let next = build_responses_body(
            "fixture",
            &[
                JudgeWireMessage::user("review"),
                turn.assistant.clone(),
                JudgeWireMessage::tool_result("call_fixture", "first content"),
                JudgeWireMessage::tool_result("second_call", "second content"),
            ],
            2048,
            true,
        );
        let items = next["input"].as_array().unwrap();
        assert_eq!(&items[1..4], output.as_array().unwrap().as_slice());
        assert_eq!(
            items[4],
            json!({"type":"function_call_output", "call_id":"call_fixture", "output":"first content"})
        );
        assert_eq!(items[5]["call_id"], "second_call");
        let chat = turn.assistant.to_openai();
        assert!(chat.get("responses_output").is_none());
        assert_eq!(chat["tool_calls"][0]["id"], "call_fixture");
    }

    #[test]
    fn native_invalid_status_refusal_and_malformed_output_never_yield_verdicts() {
        let valid = response(json!([message(&verdict().to_string())]));
        for status in [
            json!("failed"),
            json!("cancelled"),
            json!("queued"),
            json!("in_progress"),
            json!("unknown"),
            Value::Null,
        ] {
            let mut invalid = valid.clone();
            invalid["status"] = status;
            rejects(invalid);
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("status");
        rejects(missing);
        let mut failure = valid.clone();
        failure["error"] = json!({"message":"fixture failure"});
        rejects(failure);
        for bad_output in [Value::Null, json!({}), json!("text")] {
            let mut invalid = valid.clone();
            invalid["output"] = bad_output;
            rejects(invalid);
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("output");
        rejects(missing);
        for bad_item in [
            json!({"type":"message", "role":"assistant", "content":[{"type":"refusal", "refusal":"no"}]}),
            json!({"type":"message", "role":"user", "content":[]}),
            json!({"type":"message", "role":"assistant", "content":"bad shape"}),
            json!({"type":"message", "role":"assistant", "content":[{"type":"output_text", "text":5}]}),
            json!({"type":"reasoning", "summary":"bad shape"}),
            json!({"type":"web_search_call", "status":"completed"}),
        ] {
            rejects(response(json!([message(&verdict().to_string()), bad_item])));
        }
        for status in [json!("incomplete"), json!("in_progress"), Value::Null] {
            let mut item = message(&verdict().to_string());
            item["status"] = status;
            rejects(response(json!([item])));
        }
    }

    #[test]
    fn native_malformed_call_id_name_arguments_and_duplicate_ids_reject_whole_turn() {
        for key in ["call_id", "name", "arguments"] {
            let mut missing = call();
            missing.as_object_mut().unwrap().remove(key);
            rejects(response(json!([missing])));
            let mut malformed = call();
            malformed[key] = json!({});
            rejects(response(json!([malformed])));
        }
        for key in ["call_id", "name"] {
            let mut empty = call();
            empty[key] = json!("  ");
            rejects(response(json!([empty])));
        }
        rejects(response(json!([call(), call()])));
        let mut incomplete = call();
        incomplete["status"] = json!("incomplete");
        rejects(response(json!([incomplete])));
    }

    #[test]
    fn incomplete_never_salvages_partial_output_and_only_empty_token_exhaustion_escalates() {
        for output in [
            json!([]),
            json!([{"type":"reasoning", "summary":[{"type":"summary_text", "text":verdict().to_string()}]}]),
        ] {
            let mut exhausted = response(output);
            exhausted["status"] = json!("incomplete");
            exhausted["incomplete_details"] = json!({"reason":"max_output_tokens"});
            assert!(
                parse_judge_verdict_with_salvage(exhausted.clone())
                    .0
                    .is_none()
            );
            assert!(matches!(
                classify_exchange(&exhausted),
                ExchangeClassification::EmptyContent
                    | ExchangeClassification::NoContentReasoning(_)
            ));
            exhausted["incomplete_details"]["reason"] = json!("content_filter");
            rejects(exhausted);
        }
        for output in [json!([message(&verdict().to_string())]), json!([call()])] {
            let mut incomplete = response(output);
            incomplete["status"] = json!("incomplete");
            incomplete["incomplete_details"] = json!({"reason":"max_output_tokens"});
            rejects(incomplete);
        }
    }

    #[test]
    fn top_level_verdict_fields_never_bypass_protocol_status_or_refusal() {
        assert!(
            parse_judge_verdict(verdict()).is_ok(),
            "bare legacy verdict remains valid"
        );
        for mut envelope in [
            response(json!([message(&verdict().to_string())])),
            json!({"choices":[{"message":{"content":verdict().to_string(), "refusal":"no"}}]}),
            json!({"error":{"message":"fixture error"}}),
            json!({"refusal":"no"}),
        ] {
            envelope
                .as_object_mut()
                .unwrap()
                .extend(verdict().as_object().unwrap().clone());
            if envelope.get("output").is_some() {
                for status in ["failed", "incomplete", "cancelled"] {
                    let mut invalid = envelope.clone();
                    invalid["status"] = json!(status);
                    rejects(invalid);
                }
                envelope["output"][0]["content"] = json!([{"type":"refusal", "refusal":"no"}]);
            }
            rejects(envelope);
        }
    }

    #[test]
    fn chat_missing_call_type_preserves_legacy_tool_continuation() {
        let mut call = json!({"id":"legacy-call", "function":{"name":"read_file", "arguments":"{\"path\":\"file.txt\"}"}});
        let envelope = |call: Value| json!({"choices":[{"message":{"tool_calls":[call]}}]});
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&envelope(call.clone()))
        else {
            panic!("legacy call should continue")
        };
        assert_eq!(turn.calls[0].call_id, "legacy-call");
        let next = build_chat_body(
            "fixture",
            &[
                turn.assistant,
                JudgeWireMessage::tool_result("legacy-call", "text"),
            ],
            2048,
            true,
        );
        assert_eq!(next["messages"][1]["tool_call_id"], "legacy-call");
        call["type"] = json!("custom");
        rejects(envelope(call));
    }

    #[test]
    fn chat_empty_tool_calls_allow_verdict_but_refusal_and_truncation_do_not() {
        for tools in [Value::Null, json!([])] {
            let ordinary = json!({"choices":[{"message":{"role":"assistant", "content":verdict().to_string(), "tool_calls":tools}}]});
            assert!(matches!(
                classify_exchange(&ordinary),
                ExchangeClassification::Verdict { .. }
            ));
        }
        for reason in ["length", "content_filter"] {
            rejects(
                json!({"choices":[{"finish_reason":reason, "message":{"role":"assistant", "content":verdict().to_string()}}]}),
            );
            rejects(
                json!({"choices":[{"finish_reason":reason, "message":{"content":"", "tool_calls":[{"id":"call", "type":"function", "function":{"name":"read_file", "arguments":"{}"}}]}}]}),
            );
        }
        rejects(json!({"choices":[{"message":{"content":verdict().to_string(), "refusal":"no"}}]}));
    }

    #[test]
    fn judged_commands_are_never_cut_but_bulky_payloads_are_capped_explicitly() {
        let long_command = format!("echo start {} end", "x".repeat(3_000));
        let rendered = render_judged_arguments(&json!({"command": long_command}), 300);
        assert!(rendered.contains(" end"));
        assert!(!rendered.contains("truncated"));

        let huge_command = "y".repeat(MAX_UNTRUNCATED_COMMAND_CHARS + 500);
        let rendered = render_judged_arguments(&json!({"command": huge_command}), 300);
        assert!(rendered.contains(&format!("showing {MAX_UNTRUNCATED_COMMAND_CHARS} of")));

        let rendered = render_judged_arguments(
            &json!({"file_path": "a.bin", "data": "z".repeat(1_000)}),
            50,
        );
        assert!(rendered.starts_with('{'));
        assert!(rendered.contains("…[truncated: showing 50 of"));

        let rendered = render_judged_arguments(&json!({"data": "short"}), 300);
        assert!(!rendered.contains("truncated"));
        let rendered = render_judged_arguments(&json!({"data": "short"}), 0);
        assert!(rendered.starts_with("\n…[truncated: showing 0 of"));
    }

    /// Judge error bea66a53: a written script was cut to 300 characters, so
    /// the judge could only ask. What a call writes is shown like a command.
    #[test]
    fn written_content_is_shown_like_a_command() {
        let script = format!(
            "#!/bin/sh\necho start\n{}\necho end-of-script\n",
            "true\n".repeat(400)
        );
        for arguments in [
            json!({"file_path": "/var/tmp/run.sh", "content": script}),
            json!({"file_path": "a.sh", "old_string": "x", "new_string": script}),
            json!({"file_path": "a.sh", "edits": [{"old_string": "x", "new_string": script}]}),
        ] {
            let rendered = render_judged_arguments(&arguments, 300);
            assert!(rendered.contains("end-of-script"), "{rendered}");
            assert!(!rendered.contains("truncated"));
        }
        let huge = "w".repeat(MAX_UNTRUNCATED_COMMAND_CHARS + 500);
        let rendered = render_judged_arguments(&json!({"content": huge}), 300);
        assert!(rendered.contains(&format!("showing {MAX_UNTRUNCATED_COMMAND_CHARS} of")));
    }

    /// Audit 11-06..08: 88 Codex `apply_patch` calls and 43 pi `edit` calls
    /// reached the judge cut to 300 characters (`judged_args_truncated`,
    /// e.g. `4ef58097`: "the supplied patch body is truncated"). Codex sends
    /// the patch text as the whole argument (a JSON string, not an object),
    /// pi's edits carry `newText`, and OpenCode's edit carries `newString`;
    /// none of them was counted as decisive text, so each fell to the bulky
    /// payload cap. What a call writes is shown like a command, in every
    /// harness's shape.
    #[test]
    fn every_harness_shape_of_written_text_is_shown_like_a_command() {
        let body = format!(
            "*** Begin Patch\n*** Add File: tools/run.sh\n+#!/bin/sh\n{}+echo end-of-patch\n*** End Patch\n",
            "+true\n".repeat(400)
        );
        for arguments in [
            json!(body),
            json!({"path": "tools/run.sh", "edits": [{"oldText": "x", "newText": body}]}),
            json!({"filePath": "tools/run.sh", "oldString": "x", "newString": body}),
            json!({"filePath": "tools/run.sh", "edits": [{"oldString": "x", "newString": body}]}),
        ] {
            let rendered = render_judged_arguments(&arguments, 300);
            assert!(rendered.contains("end-of-patch"), "{rendered}");
            assert!(!rendered.contains("truncated"), "{rendered}");
        }
        // The command-sized cap still holds, and a cut stays explicit.
        let huge = "p".repeat(MAX_UNTRUNCATED_COMMAND_CHARS + 500);
        let rendered = render_judged_arguments(&json!(huge), 300);
        assert!(rendered.contains(&format!("showing {MAX_UNTRUNCATED_COMMAND_CHARS} of")));
        // A bare non-text argument is still a bulky payload.
        let rendered = render_judged_arguments(&json!([1, 2, 3]), 300);
        assert!(!rendered.contains("truncated"));
    }
}

#[cfg(test)]
mod native_messages_tests {
    use super::*;
    use crate::judge_driver::{ExchangeClassification, classify_exchange};

    fn verdict() -> Value {
        json!({"action":"deny", "confidence":0.95, "risk_level":"high",
            "reasoning":"fixture risk", "concerns":["fixture"], "suggestions":[],
            "tier":"llm", "judge_model":"fixture"})
    }

    fn reply(content: Value, stop_reason: &str) -> Value {
        json!({"id":"msg_fixture", "type":"message", "role":"assistant",
            "model":"fixture", "content":content, "stop_reason":stop_reason})
    }

    fn tool_use(id: &str, path: &str) -> Value {
        json!({"type":"tool_use", "id":id, "name":"read_file", "input":{"path":path}})
    }

    fn rejects(value: Value) {
        assert!(parse_judge_verdict(value.clone()).is_err(), "{value}");
        assert!(
            parse_judge_verdict_with_salvage(value.clone()).0.is_none(),
            "{value}"
        );
        assert!(
            matches!(classify_exchange(&value), ExchangeClassification::Failed(_)),
            "{value}"
        );
    }

    #[test]
    fn messages_endpoint_follows_the_forward_rules() {
        use ProviderTransport::AnthropicMessages as Messages;
        for (base, expected) in [
            (
                "https://api.example.test",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/v1",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/v1/messages",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/v1/messages/",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/openapi/v1",
                "https://api.example.test/openapi/v1/messages",
            ),
            (
                "https://api.example.test/api/v4/messages",
                "https://api.example.test/api/v4/messages",
            ),
            (
                "https://api.example.test/v1/chat/completions",
                "https://api.example.test/v1/messages",
            ),
            (
                "https://api.example.test/api/anthropic",
                "https://api.example.test/api/anthropic/v1/messages",
            ),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080/v1/messages"),
        ] {
            assert_eq!(normalize_endpoint(base, Messages), expected, "{base}");
        }
    }

    #[test]
    fn only_an_anthropic_format_pins_its_transport() {
        // An endpoint that is not a native Gemini endpoint.
        const BASE: &str = "https://judge.example.test/v1";
        assert_eq!(
            ProviderTransport::pinned_for(&ProviderFormat::Anthropic, BASE),
            Some(ProviderTransport::AnthropicMessages)
        );
        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Gemini,
            ProviderFormat::Ollama,
            ProviderFormat::Bedrock,
            ProviderFormat::Mcp,
        ] {
            assert_eq!(
                ProviderTransport::pinned_for(&format, BASE),
                None,
                "{format:?}"
            );
        }
        assert_eq!(
            serde_json::to_value(ProviderTransport::AnthropicMessages).unwrap(),
            json!("anthropic_messages")
        );
        // Gemini (on a compatible endpoint) and Bedrock keys follow the Chat
        // wire the Judge speaks to them.
        assert_eq!(
            judge_auth_format(&ProviderFormat::Gemini, BASE),
            ProviderFormat::OpenAI
        );
        assert_eq!(
            judge_auth_format(&ProviderFormat::Bedrock, BASE),
            ProviderFormat::OpenAI
        );
        assert_eq!(
            judge_auth_format(&ProviderFormat::Anthropic, BASE),
            ProviderFormat::Anthropic
        );
    }

    #[test]
    fn judge_wire_supported_pins_every_runtime_wire() {
        const COMPAT: &str = "https://judge.example.test/v1";
        const NATIVE: &str = "https://generativelanguage.googleapis.com/v1beta";
        // OpenAI chat-completions and Responses.
        assert!(judge_wire_supported(&ProviderFormat::OpenAI, COMPAT));
        assert!(judge_wire_supported(
            &ProviderFormat::OpenAIResponses,
            COMPAT
        ));
        // Anthropic Messages.
        assert!(judge_wire_supported(&ProviderFormat::Anthropic, COMPAT));
        // Gemini generateContent on a native Gemini endpoint…
        assert!(judge_wire_supported(&ProviderFormat::Gemini, NATIVE));
        // …and a Gemini slot on an OpenAI-compatible endpoint (Chat).
        assert!(judge_wire_supported(&ProviderFormat::Gemini, COMPAT));
        // Bedrock has no native judge wire and is refused.
        assert!(!judge_wire_supported(&ProviderFormat::Bedrock, COMPAT));
        assert!(!judge_wire_supported(&ProviderFormat::Mcp, COMPAT));
    }

    #[test]
    fn claude_subscription_credentials_are_refused_with_a_reason() {
        let oauth = judge_credential_refusal(&ProviderFormat::Anthropic, true, "")
            .expect("anthropic OAuth is refused");
        assert!(oauth.contains("API key only"), "{oauth}");
        let token = judge_credential_refusal(
            &ProviderFormat::Anthropic,
            false,
            "sk-ant-oat01-example-test",
        )
        .expect("a Claude.ai OAuth token is refused");
        assert!(token.contains("Claude.ai subscription"), "{token}");
        assert!(
            !token.contains("example-test"),
            "the reason never echoes the key"
        );
        assert!(
            judge_credential_refusal(&ProviderFormat::OpenAI, false, " sk-ant-ort01-x").is_some()
        );
        assert!(
            judge_credential_refusal(&ProviderFormat::Anthropic, false, "sk-ant-api03-x").is_none()
        );
        assert!(judge_credential_refusal(&ProviderFormat::OpenAI, true, "").is_none());
    }

    #[test]
    fn messages_body_maps_system_text_tools_and_budget() {
        let messages = vec![
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("judge this"),
        ];
        let body = build_messages_body("m", &messages, 2048, true);
        assert_eq!(body["model"], json!("m"));
        assert_eq!(body["max_tokens"], json!(2048));
        assert_eq!(body["system"], json!("BE SAFE"));
        assert_eq!(body["temperature"], json!(0.1));
        assert_eq!(
            body["messages"],
            json!([{"role":"user","content":[{"type":"text","text":"judge this"}]}])
        );
        assert_eq!(
            body["tools"][0],
            json!({"name":"read_file", "description":JUDGE_TOOLS[0].1,
                "input_schema":{"type":"object","properties":{"path":{"type":"string"}},
                    "required":["path"],"additionalProperties":false}})
        );
        assert_eq!(body["tools"][1]["name"], json!("list_directory"));
        assert!(body.get("tool_choice").is_none());
        assert!(body.get("stream").is_none());

        // Single-shot (no tool history): no tools at all.
        let plain = build_messages_body("m", &messages, 2048, false);
        assert!(plain.get("tools").is_none());
        assert!(plain.get("tool_choice").is_none());
        assert_eq!(plain.as_object().unwrap().len(), 5);
    }

    #[test]
    fn messages_tool_turn_round_trips_ids_and_merges_results_into_one_user_turn() {
        let first = reply(
            json!([{"type":"text","text":"Let me look."}, tool_use("toolu_a", "a.txt"),
                tool_use("toolu_b", "b.txt")]),
            "tool_use",
        );
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&first) else {
            panic!("expected a Messages tool turn")
        };
        assert_eq!(turn.calls.len(), 2);
        assert_eq!(turn.calls[0].call_id, "toolu_a");
        assert_eq!(turn.calls[0].name, "read_file");
        assert_eq!(
            serde_json::from_str::<Value>(&turn.calls[1].arguments).unwrap(),
            json!({"path":"b.txt"})
        );
        assert!(parse_judge_verdict_with_salvage(first).0.is_none());

        let transcript = [
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("review"),
            turn.assistant.clone(),
            JudgeWireMessage::tool_result("toolu_a", "first content"),
            JudgeWireMessage::tool_result("toolu_b", ""),
            JudgeWireMessage::user("Respond with the verdict."),
        ];
        let next = build_messages_body("m", &transcript, 2048, true);
        let turns = next["messages"].as_array().unwrap();
        assert_eq!(turns.len(), 3, "user, assistant, one merged user turn");
        assert_eq!(
            turns[1],
            json!({"role":"assistant","content":[
                {"type":"text","text":"Let me look."},
                {"type":"tool_use","id":"toolu_a","name":"read_file","input":{"path":"a.txt"}},
                {"type":"tool_use","id":"toolu_b","name":"read_file","input":{"path":"b.txt"}}
            ]})
        );
        assert_eq!(
            turns[2],
            json!({"role":"user","content":[
                {"type":"tool_result","tool_use_id":"toolu_a","content":"first content"},
                {"type":"tool_result","tool_use_id":"toolu_b"},
                {"type":"text","text":"Respond with the verdict."}
            ]})
        );
        assert!(next.get("tool_choice").is_none());

        // An assistant turn with only tool calls sends no empty text block.
        let silent = reply(json!([tool_use("toolu_c", "c.txt")]), "tool_use");
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&silent) else {
            panic!("expected a Messages tool turn")
        };
        let next = build_messages_body(
            "m",
            &[JudgeWireMessage::user("r"), turn.assistant],
            64,
            true,
        );
        assert_eq!(
            next["messages"][1]["content"],
            json!([{"type":"tool_use","id":"toolu_c","name":"read_file","input":{"path":"c.txt"}}])
        );
    }

    /// The forced final turn has tool blocks in its history: Messages needs
    /// `tools` defined, and `tool_choice: none` keeps the turn tool-free.
    /// No Messages judge body forces a tool (rejected while thinking is on).
    #[test]
    fn forced_final_turn_keeps_tools_defined_with_tool_choice_none() {
        let thinking_turn = reply(
            json!([{"type":"thinking","thinking":"check the file","signature":"sig"},
                tool_use("toolu_a", "a.txt")]),
            "tool_use",
        );
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&thinking_turn) else {
            panic!("expected a tool turn with thinking")
        };
        let transcript = [
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("review"),
            turn.assistant,
            JudgeWireMessage::tool_result("toolu_a", "content"),
            JudgeWireMessage::user("Provide your final verdict now."),
        ];
        let forced = build_messages_body("m", &transcript, 2048, false);
        assert_eq!(forced["tool_choice"], json!({"type":"none"}));
        assert_eq!(forced["tools"].as_array().unwrap().len(), JUDGE_TOOLS.len());
        for body in [
            forced,
            build_messages_body("m", &transcript, 2048, true),
            build_messages_body("m", &transcript[..2], 2048, false),
        ] {
            let choice = body.pointer("/tool_choice/type").and_then(Value::as_str);
            assert!(
                matches!(choice, None | Some("none" | "auto")),
                "a judge body must never force a tool: {choice:?}"
            );
        }
    }

    #[test]
    fn messages_text_and_thinking_use_the_same_verdict_contract() {
        let ordinary = reply(
            json!([{"type":"text","text":verdict().to_string()}]),
            "end_turn",
        );
        let (parsed, source) = parse_judge_verdict_with_salvage(ordinary.clone());
        assert_eq!(parsed.unwrap().confidence, 0.95);
        assert!(source.is_none());
        assert!(matches!(
            classify_exchange(&ordinary),
            ExchangeClassification::Verdict {
                salvaged: false,
                ..
            }
        ));
        // Absent stop_reason (some compatible hosts) still completes.
        let mut unstopped = ordinary.clone();
        unstopped.as_object_mut().unwrap().remove("stop_reason");
        assert!(parse_judge_verdict(unstopped).is_ok());

        let thinking = reply(
            json!([{"type":"thinking","thinking":format!("Conclusion: {}", verdict()),
                "signature":"sig"}, {"type":"redacted_thinking","data":"opaque"}]),
            "end_turn",
        );
        assert!(
            extract_judge_message(&thinking)
                .unwrap()
                .reasoning
                .unwrap()
                .starts_with("Conclusion:")
        );
        assert_eq!(
            parse_judge_verdict_with_salvage(thinking.clone())
                .1
                .as_deref(),
            Some("reasoning_salvage")
        );
        assert!(matches!(
            classify_exchange(&thinking),
            ExchangeClassification::Verdict { salvaged: true, .. }
        ));
        let prose = reply(
            json!([{"type":"thinking","thinking":"I think it is safe","signature":"s"}]),
            "end_turn",
        );
        assert!(matches!(
            classify_exchange(&prose),
            ExchangeClassification::NoContentReasoning(_)
        ));
    }

    #[test]
    fn a_messages_verdict_without_tier_parses() {
        let mut value: Value = verdict();
        value.as_object_mut().unwrap().remove("tier");
        value.as_object_mut().unwrap().remove("judge_model");
        let body = reply(
            json!([{"type":"text","text":value.to_string()}]),
            "end_turn",
        );
        let parsed = parse_judge_verdict(body).expect("Messages verdict without tier");
        assert_eq!(parsed.tier, "llm");
        assert_eq!(parsed.judge_model, None);
    }

    #[test]
    fn messages_token_exhaustion_escalates_only_when_nothing_partial_was_said() {
        let empty = reply(json!([]), "max_tokens");
        assert!(matches!(
            classify_exchange(&empty),
            ExchangeClassification::EmptyContent
        ));
        let thinking = reply(
            json!([{"type":"thinking","thinking":verdict().to_string(),"signature":"s"}]),
            "max_tokens",
        );
        assert!(matches!(
            classify_exchange(&thinking),
            ExchangeClassification::NoContentReasoning(_)
        ));
        assert!(
            parse_judge_verdict_with_salvage(thinking).0.is_none(),
            "an unfinished reply never salvages"
        );
        rejects(reply(
            json!([{"type":"text","text":verdict().to_string()}]),
            "max_tokens",
        ));
        rejects(reply(json!([tool_use("toolu_a", "a.txt")]), "max_tokens"));
    }

    #[test]
    fn messages_refusal_unfinished_and_malformed_replies_never_yield_verdicts() {
        let text = json!([{"type":"text","text":verdict().to_string()}]);
        for stop in ["refusal", "pause_turn", "unknown"] {
            rejects(reply(text.clone(), stop));
        }
        let mut numbered = reply(text.clone(), "end_turn");
        numbered["stop_reason"] = json!(5);
        rejects(numbered);
        let mut user = reply(text.clone(), "end_turn");
        user["role"] = json!("user");
        rejects(user);
        let mut errored = reply(text.clone(), "end_turn");
        errored["error"] = json!({"type":"overloaded_error"});
        rejects(errored);
        for content in [Value::Null, json!("text"), json!({})] {
            rejects(reply(content, "end_turn"));
        }
        for bad_block in [
            json!({"type":"text","text":5}),
            json!({"type":"thinking"}),
            json!({"type":"server_tool_use","id":"s","name":"web_search","input":{}}),
            json!({"type":"tool_use","id":"t","name":"read_file","input":"{}"}),
            json!({"type":"tool_use","id":"  ","name":"read_file","input":{}}),
            json!({"type":"tool_use","id":"t","input":{}}),
            json!({"text":"untyped"}),
        ] {
            rejects(reply(
                json!([{"type":"text","text":verdict().to_string()}, bad_block]),
                "end_turn",
            ));
        }
        rejects(reply(
            json!([tool_use("toolu_a", "a.txt"), tool_use("toolu_a", "b.txt")]),
            "tool_use",
        ));
    }

    #[test]
    fn top_level_verdict_fields_never_bypass_messages_protocol() {
        let mut envelope = reply(json!([{"type":"text","text":"no"}]), "refusal");
        envelope
            .as_object_mut()
            .unwrap()
            .extend(verdict().as_object().unwrap().clone());
        rejects(envelope.clone());
        envelope["stop_reason"] = json!("max_tokens");
        rejects(envelope);
    }
}

#[cfg(test)]
mod native_gemini_tests {
    use super::*;
    use crate::judge_driver::{ExchangeClassification, classify_exchange};

    const NATIVE: &str = "http://127.0.0.1:9/v1beta/models";

    fn verdict() -> Value {
        json!({"action":"deny", "confidence":0.95, "risk_level":"high",
            "reasoning":"fixture risk", "concerns":["fixture"], "suggestions":[],
            "tier":"llm", "judge_model":"fixture"})
    }

    fn reply(parts: Value, finish: &str) -> Value {
        json!({"candidates":[{"index":0, "content":{"role":"model", "parts":parts},
            "finishReason":finish}], "modelVersion":"fixture",
            "usageMetadata":{"promptTokenCount":3, "candidatesTokenCount":5}})
    }

    fn text(value: impl Into<String>) -> Value {
        json!({"text": value.into()})
    }

    fn read_file(path: &str) -> Value {
        json!({"functionCall":{"name":"read_file", "args":{"path":path}}})
    }

    fn rejects(value: Value) {
        assert!(parse_judge_verdict(value.clone()).is_err(), "{value}");
        assert!(
            parse_judge_verdict_with_salvage(value.clone()).0.is_none(),
            "{value}"
        );
        assert!(
            matches!(classify_exchange(&value), ExchangeClassification::Failed(_)),
            "{value}"
        );
    }

    #[test]
    fn a_gemini_slot_pins_generate_content_only_on_a_native_endpoint() {
        for endpoint in [
            NATIVE,
            "http://127.0.0.1:9/v1beta/models/",
            "http://127.0.0.1:9/v1beta/models/old:generateContent?tenant=fixture",
            "http://127.0.0.1:9/v1beta/models/old:streamGenerateContent",
            "https://generativelanguage.googleapis.com",
            "https://generativelanguage.googleapis.com/v1",
            "https://generativelanguage.googleapis.com/v1beta/",
        ] {
            assert_eq!(
                ProviderTransport::pinned_for(&ProviderFormat::Gemini, endpoint),
                Some(ProviderTransport::GeminiGenerateContent),
                "{endpoint}"
            );
            assert_eq!(
                judge_auth_format(&ProviderFormat::Gemini, endpoint),
                ProviderFormat::Gemini,
                "{endpoint}"
            );
        }
        for endpoint in [
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "http://127.0.0.1:9/v1beta",
            "http://127.0.0.1:9/v1",
            "http://127.0.0.1:9/v1?path=/models/x:generateContent",
            "http://127.0.0.1:9/v1#models/x:generateContent",
            "http://127.0.0.1:9/v1beta/models/a/b:generateContent",
            "not a url",
        ] {
            assert_eq!(
                ProviderTransport::pinned_for(&ProviderFormat::Gemini, endpoint),
                None,
                "{endpoint}"
            );
            assert_eq!(
                judge_auth_format(&ProviderFormat::Gemini, endpoint),
                ProviderFormat::OpenAI,
                "{endpoint}"
            );
        }
        // The rule is the format's: an OpenAI slot on a Gemini-shaped path
        // stays an OpenAI slot.
        assert_eq!(
            ProviderTransport::pinned_for(&ProviderFormat::OpenAI, NATIVE),
            None
        );
        assert_eq!(
            serde_json::to_value(ProviderTransport::GeminiGenerateContent).unwrap(),
            json!("gemini_generate_content")
        );
    }

    #[test]
    fn gemini_urls_name_the_configured_model() {
        use ProviderTransport::GeminiGenerateContent as Gemini;
        for (base, model, expected) in [
            (
                NATIVE,
                "judge",
                "http://127.0.0.1:9/v1beta/models/judge:generateContent",
            ),
            (
                "http://127.0.0.1:9/v1beta/models/old:streamGenerateContent?alt=sse&tenant=a#x",
                "models/judge-2.5",
                "http://127.0.0.1:9/v1beta/models/judge-2.5:generateContent?tenant=a",
            ),
            (
                "https://generativelanguage.googleapis.com",
                "gemini-2.5-flash",
                "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
            ),
            (
                "https://generativelanguage.googleapis.com/v1",
                "gemini-2.5-flash",
                "https://generativelanguage.googleapis.com/v1/models/gemini-2.5-flash:generateContent",
            ),
        ] {
            assert_eq!(
                judge_request_url(base, model, Gemini).as_deref(),
                Some(expected),
                "{base}"
            );
        }
        // Not a plain identifier, or not a native endpoint: nothing to send.
        assert_eq!(judge_request_url(NATIVE, "../other?key=x", Gemini), None);
        assert_eq!(judge_request_url(NATIVE, "", Gemini), None);
        assert_eq!(
            judge_request_url("http://127.0.0.1:9/v1beta", "judge", Gemini),
            None
        );
        // Every other transport is normalize_endpoint.
        assert_eq!(
            judge_request_url(NATIVE, "judge", ProviderTransport::ChatCompletions).as_deref(),
            Some("http://127.0.0.1:9/v1beta/models/v1/chat/completions")
        );
    }

    #[test]
    fn gemini_body_maps_system_text_tools_and_budget() {
        let messages = vec![
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("judge this"),
        ];
        let body = build_gemini_body("m", &messages, 2048, true);
        assert_eq!(
            body["systemInstruction"],
            json!({"parts":[{"text":"BE SAFE"}]})
        );
        assert_eq!(
            body["contents"],
            json!([{"role":"user","parts":[{"text":"judge this"}]}])
        );
        assert_eq!(
            body["generationConfig"],
            json!({"maxOutputTokens":2048, "temperature":0.1})
        );
        assert_eq!(
            body["tools"],
            json!([{"functionDeclarations":[
                {"name":"read_file", "description":JUDGE_TOOLS[0].1,
                 "parameters":{"type":"OBJECT","properties":{"path":{"type":"STRING"}},
                    "required":["path"]}},
                {"name":"list_directory", "description":JUDGE_TOOLS[1].1,
                 "parameters":{"type":"OBJECT","properties":{"path":{"type":"STRING"}},
                    "required":["path"]}}
            ]}])
        );
        for key in [
            "model",
            "toolConfig",
            "stream",
            "thinkingConfig",
            "messages",
        ] {
            assert!(body.get(key).is_none(), "{key}");
        }
        assert!(body.pointer("/generationConfig/thinkingConfig").is_none());

        // Single-shot (no tool history): no tools at all.
        let plain = build_gemini_body("m", &messages, 2048, false);
        assert!(plain.get("tools").is_none());
        assert!(plain.get("toolConfig").is_none());
        assert_eq!(plain.as_object().unwrap().len(), 3);
    }

    #[test]
    fn gemini_function_calls_round_trip_names_order_and_signatures() {
        let first = reply(
            json!([text("Let me look."),
                {"functionCall":{"name":"read_file","args":{"path":"a.txt"}},
                 "thoughtSignature":"sig-A"},
                {"functionCall":{"name":"list_directory","args":{"path":"src"}}}]),
            "STOP",
        );
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&first) else {
            panic!("expected a Gemini tool turn")
        };
        assert_eq!(turn.calls.len(), 2);
        assert_eq!(turn.calls[0].call_id, "gemini-call-0");
        assert_eq!(turn.calls[0].name, "read_file");
        assert_eq!(turn.calls[1].call_id, "gemini-call-1");
        assert_eq!(turn.calls[1].name, "list_directory");
        assert_eq!(
            serde_json::from_str::<Value>(&turn.calls[1].arguments).unwrap(),
            json!({"path":"src"})
        );
        assert!(parse_judge_verdict_with_salvage(first).0.is_none());

        // Results arrive in the loop's order; the second one is empty.
        let transcript = [
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("review"),
            turn.assistant.clone(),
            JudgeWireMessage::tool_result("gemini-call-0", "first content"),
            JudgeWireMessage::tool_result("gemini-call-1", ""),
            JudgeWireMessage::user("Respond with the verdict."),
        ];
        let next = build_gemini_body("m", &transcript, 2048, true);
        let turns = next["contents"].as_array().unwrap();
        assert_eq!(turns.len(), 3, "user, model, one merged user turn");
        assert_eq!(
            turns[1],
            json!({"role":"model","parts":[
                {"text":"Let me look."},
                {"functionCall":{"name":"read_file","args":{"path":"a.txt"}},
                 "thoughtSignature":"sig-A"},
                {"functionCall":{"name":"list_directory","args":{"path":"src"}}}
            ]})
        );
        assert_eq!(
            turns[2],
            json!({"role":"user","parts":[
                {"functionResponse":{"name":"read_file","response":{"content":"first content"}}},
                {"functionResponse":{"name":"list_directory","response":{"content":""}}},
                {"text":"Respond with the verdict."}
            ]})
        );
        assert!(next.get("toolConfig").is_none());
        // The internal ids are never sent.
        assert!(!next.to_string().contains("gemini-call-"));

        // A supplied id is kept; a model turn with only calls sends no text.
        let supplied = reply(
            json!([{"functionCall":{"id":"call-x","name":"read_file","args":{"path":"c"}}}]),
            "STOP",
        );
        let ExchangeClassification::ToolCall(turn) = classify_exchange(&supplied) else {
            panic!("expected a Gemini tool turn")
        };
        assert_eq!(turn.calls[0].call_id, "call-x");
        let next = build_gemini_body(
            "m",
            &[
                JudgeWireMessage::user("r"),
                turn.assistant,
                JudgeWireMessage::tool_result("call-x", "c content"),
            ],
            64,
            true,
        );
        assert_eq!(
            next["contents"][1]["parts"],
            json!([{"functionCall":{"name":"read_file","args":{"path":"c"}}}])
        );
        assert_eq!(
            next["contents"][2]["parts"][0]["functionResponse"]["name"],
            "read_file"
        );
    }

    /// The forced final turn has function calls in its history: Gemini needs
    /// the declarations, and mode NONE keeps the turn tool-free. No Gemini
    /// judge body forces a tool.
    #[test]
    fn forced_final_turn_keeps_tools_with_function_calling_mode_none() {
        let ExchangeClassification::ToolCall(turn) =
            classify_exchange(&reply(json!([read_file("a.txt")]), "STOP"))
        else {
            panic!("expected a Gemini tool turn")
        };
        let transcript = [
            JudgeWireMessage::system("BE SAFE"),
            JudgeWireMessage::user("review"),
            turn.assistant,
            JudgeWireMessage::tool_result("gemini-call-0", "content"),
            JudgeWireMessage::user("Provide your final verdict now."),
        ];
        let forced = build_gemini_body("m", &transcript, 2048, false);
        assert_eq!(
            forced["toolConfig"],
            json!({"functionCallingConfig":{"mode":"NONE"}})
        );
        assert_eq!(
            forced["tools"][0]["functionDeclarations"]
                .as_array()
                .unwrap()
                .len(),
            JUDGE_TOOLS.len()
        );
        for body in [
            forced,
            build_gemini_body("m", &transcript, 2048, true),
            build_gemini_body("m", &transcript[..2], 2048, false),
        ] {
            let mode = body
                .pointer("/toolConfig/functionCallingConfig/mode")
                .and_then(Value::as_str);
            assert!(
                matches!(mode, None | Some("NONE" | "AUTO")),
                "a judge body must never force a tool: {mode:?}"
            );
        }
    }

    #[test]
    fn gemini_text_and_thought_parts_use_the_same_verdict_contract() {
        let ordinary = reply(json!([text(verdict().to_string())]), "STOP");
        let (parsed, source) = parse_judge_verdict_with_salvage(ordinary.clone());
        assert_eq!(parsed.unwrap().confidence, 0.95);
        assert!(source.is_none());
        assert!(matches!(
            classify_exchange(&ordinary),
            ExchangeClassification::Verdict {
                salvaged: false,
                ..
            }
        ));
        // A verdict split over parts, with a signature on an empty text part.
        let rendered = verdict().to_string();
        let (head, tail) = rendered.split_at(20);
        let split = reply(
            json!([text(head), text(tail), {"text":"", "thoughtSignature":"sig"}]),
            "STOP",
        );
        assert!(parse_judge_verdict(split).is_ok());

        let thought = reply(
            json!([{"thought":true, "text":format!("Conclusion: {}", verdict())},
                {"text":"", "thought":false}]),
            "STOP",
        );
        assert!(
            extract_judge_message(&thought)
                .unwrap()
                .reasoning
                .unwrap()
                .starts_with("Conclusion:")
        );
        assert_eq!(
            parse_judge_verdict_with_salvage(thought.clone())
                .1
                .as_deref(),
            Some("reasoning_salvage")
        );
        assert!(matches!(
            classify_exchange(&thought),
            ExchangeClassification::Verdict { salvaged: true, .. }
        ));
        let prose = reply(
            json!([{"thought":true, "text":"I think it is safe"}]),
            "STOP",
        );
        assert!(matches!(
            classify_exchange(&prose),
            ExchangeClassification::NoContentReasoning(_)
        ));
    }

    #[test]
    fn a_gemini_verdict_without_tier_parses() {
        let mut value: Value = verdict();
        value.as_object_mut().unwrap().remove("tier");
        value.as_object_mut().unwrap().remove("judge_model");
        let parsed = parse_judge_verdict(reply(json!([text(value.to_string())]), "STOP"))
            .expect("Gemini verdict without tier");
        assert_eq!(parsed.tier, "llm");
        assert_eq!(parsed.judge_model, None);
    }

    #[test]
    fn gemini_token_exhaustion_escalates_only_when_nothing_partial_was_said() {
        // A thinking model that spent the budget: content without parts.
        let partless = json!({"candidates":[{"content":{"role":"model"},
            "finishReason":"MAX_TOKENS"}]});
        assert!(matches!(
            classify_exchange(&partless),
            ExchangeClassification::EmptyContent
        ));
        let contentless = json!({"candidates":[{"finishReason":"MAX_TOKENS"}]});
        assert!(matches!(
            classify_exchange(&contentless),
            ExchangeClassification::EmptyContent
        ));
        let thought = reply(
            json!([{"thought":true, "text":verdict().to_string()}]),
            "MAX_TOKENS",
        );
        assert!(matches!(
            classify_exchange(&thought),
            ExchangeClassification::NoContentReasoning(_)
        ));
        assert!(
            parse_judge_verdict_with_salvage(thought).0.is_none(),
            "an unfinished reply never salvages"
        );
        rejects(reply(json!([text(verdict().to_string())]), "MAX_TOKENS"));
        rejects(reply(json!([read_file("a.txt")]), "MAX_TOKENS"));
    }

    #[test]
    fn gemini_refusals_unfinished_and_malformed_replies_never_yield_verdicts() {
        let parts = json!([text(verdict().to_string())]);
        for finish in [
            "SAFETY",
            "RECITATION",
            "BLOCKLIST",
            "PROHIBITED_CONTENT",
            "SPII",
            "OTHER",
            "MALFORMED_FUNCTION_CALL",
            "FINISH_REASON_UNSPECIFIED",
            "unknown",
        ] {
            rejects(reply(parts.clone(), finish));
        }
        let refused = reply(parts.clone(), "SAFETY");
        assert!(
            normalize_judge_response(&refused)
                .err()
                .unwrap()
                .contains("refused")
        );
        // finishReason is required on a non-streamed reply.
        let mut unfinished = reply(parts.clone(), "STOP");
        unfinished["candidates"][0]
            .as_object_mut()
            .unwrap()
            .remove("finishReason");
        rejects(unfinished);
        let mut numbered = reply(parts.clone(), "STOP");
        numbered["candidates"][0]["finishReason"] = json!(1);
        rejects(numbered);
        // A blocked prompt, with or without an empty candidate list.
        for blocked in [
            json!({"promptFeedback":{"blockReason":"SAFETY"}}),
            json!({"promptFeedback":{"blockReason":"OTHER"}, "candidates":[]}),
        ] {
            assert!(
                normalize_judge_response(&blocked)
                    .err()
                    .unwrap()
                    .contains("refused")
            );
            rejects(blocked);
        }
        let mut errored = reply(parts.clone(), "STOP");
        errored["error"] = json!({"code":500});
        rejects(errored);
        let mut user = reply(parts.clone(), "STOP");
        user["candidates"][0]["content"]["role"] = json!("user");
        rejects(user);
        let mut second = reply(parts.clone(), "STOP");
        second["candidates"][0]["index"] = json!(1);
        rejects(second);
        let two = reply(parts.clone(), "STOP")["candidates"][0].clone();
        rejects(json!({"candidates":[two.clone(), two]}));
        rejects(json!({"candidates":[]}));
        rejects(json!({"candidates":{}}));
        rejects(json!({"candidates":["x"]}));
        rejects(json!({"candidates":[{"content":"x", "finishReason":"STOP"}]}));
        rejects(json!({"promptFeedback":{}}));
        for bad_parts in [json!("text"), json!({})] {
            rejects(reply(bad_parts, "STOP"));
        }
        for bad_part in [
            json!("plain"),
            json!({"text":5}),
            json!({"thought":"yes", "text":"x"}),
            json!({"text":"x", "thoughtSignature":5}),
            json!({"inlineData":{"mimeType":"image/png","data":"AQID"}}),
            json!({"executableCode":{"language":"PYTHON","code":"print(1)"}}),
            json!({"functionResponse":{"name":"read_file","response":{}}}),
            json!({"thoughtSignature":"only"}),
            json!({}),
            json!({"functionCall":{"name":"read_file","args":"{}"}}),
            json!({"functionCall":{"name":" ","args":{}}}),
            json!({"functionCall":{"args":{}}}),
            json!({"functionCall":{"id":"","name":"read_file","args":{}}}),
            json!({"functionCall":{"name":"read_file","args":{},"extra":1}}),
            json!({"functionCall":{"name":"read_file","args":{}}, "text":"x"}),
            json!({"functionCall":{"name":"read_file","args":{}}, "thought":true}),
            json!({"functionCall":"read_file"}),
        ] {
            rejects(reply(
                json!([text(verdict().to_string()), bad_part]),
                "STOP",
            ));
        }
        // Duplicate supplied call ids.
        rejects(reply(
            json!([{"functionCall":{"id":"d","name":"read_file","args":{"path":"a"}}},
                {"functionCall":{"id":"d","name":"read_file","args":{"path":"b"}}}]),
            "STOP",
        ));
    }

    #[test]
    fn top_level_verdict_fields_never_bypass_gemini_protocol() {
        let mut envelope = reply(json!([text("no")]), "SAFETY");
        envelope
            .as_object_mut()
            .unwrap()
            .extend(verdict().as_object().unwrap().clone());
        rejects(envelope.clone());
        envelope["candidates"][0]["finishReason"] = json!("MAX_TOKENS");
        rejects(envelope);
        let mut blocked = verdict();
        blocked["promptFeedback"] = json!({"blockReason":"SAFETY"});
        rejects(blocked);
    }
}

/// Verdict integrity. C-12: a `<think>` block never supplies the verdict, and
/// the last balanced JSON object wins over prose braces and drafts. S-04:
/// reasoning-channel salvage only when the content is empty, never from two
/// verdict objects, and a salvaged verdict can only tighten (Allow becomes
/// Ask).
#[cfg(test)]
mod u7_verdict_integrity_tests {
    use super::*;
    use crate::types::JudgeAction;

    const ALLOW: &str = r#"{"action":"allow","confidence":0.9,"risk_level":"low","reasoning":"routine {build} step","concerns":[],"suggestions":[],"tier":"llm"}"#;
    const DENY: &str = r#"{"action":"deny","confidence":0.9,"risk_level":"high","reasoning":"removes a } shared {cache","concerns":["x"],"suggestions":[],"tier":"llm"}"#;

    fn chat(content: &str, reasoning: Option<&str>) -> Value {
        match reasoning {
            Some(reasoning) => {
                json!({"choices":[{"message":{"role":"assistant","content":content,"reasoning_content":reasoning}}]})
            }
            None => json!({"choices":[{"message":{"role":"assistant","content":content}}]}),
        }
    }

    fn action_of(content: &str) -> Option<JudgeAction> {
        parse_judge_verdict(chat(content, None))
            .ok()
            .map(|verdict| verdict.action)
    }

    #[test]
    fn a_think_block_never_supplies_the_verdict() {
        let closed = format!("<think>maybe {ALLOW} fits {{x}}</think>\n{DENY}");
        assert_eq!(action_of(&closed), Some(JudgeAction::Deny), "{closed}");
        // An unclosed think block is a draft to the end: no verdict at all.
        let unclosed = format!("<think>drafting {ALLOW}");
        assert_eq!(action_of(&unclosed), None, "{unclosed}");
    }

    #[test]
    fn the_last_balanced_verdict_object_wins_over_prose_and_drafts() {
        let prose = format!("Looking at {{the args}} I answer: {DENY} (done)");
        assert_eq!(action_of(&prose), Some(JudgeAction::Deny), "{prose}");
        let drafted = format!("{ALLOW}\nOn reflection:\n{DENY}");
        assert_eq!(action_of(&drafted), Some(JudgeAction::Deny), "{drafted}");
        let fenced = format!("```json\n{ALLOW}\n```");
        assert_eq!(action_of(&fenced), Some(JudgeAction::Allow), "{fenced}");
        // Braces inside strings do not end the object.
        assert_eq!(action_of(DENY), Some(JudgeAction::Deny));
    }

    /// A reply too brace-heavy to scan within the bound never decides Allow.
    #[test]
    fn a_reply_past_the_scan_bound_never_decides_allow() {
        let flood = format!("{}{ALLOW}", "{ ".repeat(40_000));
        assert_ne!(action_of(&flood), Some(JudgeAction::Allow));
        // The final Allow parses (one closed, non-verdict span before it),
        // but the nested scan for a stricter object passes its bound: Ask.
        let nested = format!("{}{}{ALLOW}", "{".repeat(20_000), "}".repeat(20_000));
        assert_eq!(action_of(&nested), Some(JudgeAction::Ask));
    }

    /// The last verdict object outside think blocks decides, and a final Allow
    /// becomes Ask when any contract-valid Ask or Deny object appears anywhere
    /// in the content.
    #[test]
    fn a_stricter_object_anywhere_turns_a_final_allow_into_ask() {
        for (content, action) in [
            (format!("{DENY} </think> {ALLOW}"), JudgeAction::Ask),
            (format!("<think>{DENY}</think> {ALLOW}"), JudgeAction::Ask),
            (
                format!("drafting {ALLOW} </think> {DENY}"),
                JudgeAction::Deny,
            ),
            (format!("<think>{ALLOW}</think> {DENY}"), JudgeAction::Deny),
            (ALLOW.to_string(), JudgeAction::Allow),
            (
                format!("{ALLOW}\nOn reflection:\n{DENY}"),
                JudgeAction::Deny,
            ),
            (
                format!("{DENY}\nThe arguments contain {ALLOW}"),
                JudgeAction::Ask,
            ),
            (format!("{ALLOW} then {ALLOW}"), JudgeAction::Allow),
            // An unmatched prose brace never hides the stricter object (inside
            // a think block or in the content).
            (
                format!("<think>{{ drafting: {DENY}</think>\n{ALLOW}"),
                JudgeAction::Ask,
            ),
            (
                format!("Looking at {{ the args: {DENY} and {ALLOW}"),
                JudgeAction::Ask,
            ),
            (format!("Looking at {{ the args: {DENY}"), JudgeAction::Deny),
            // A stricter verdict nested in another object tightens too.
            (format!("{{\"quoted\": {DENY}}} {ALLOW}"), JudgeAction::Ask),
            // Only a contract-valid object tightens: a bare action does not.
            (
                format!("the tool said {{\"action\":\"deny\"}}; {ALLOW}"),
                JudgeAction::Allow,
            ),
        ] {
            assert_eq!(action_of(&content), Some(action), "{content}");
        }
    }

    #[test]
    fn salvage_needs_empty_content_and_one_verdict_and_only_tightens() {
        // A malformed content verdict is never replaced from reasoning.
        let malformed = r#"{"action":"deny","confidence":0.9"#;
        let (verdict, source) =
            parse_judge_verdict_with_salvage(chat(malformed, Some(&format!("ok {ALLOW}"))));
        assert!(verdict.is_none(), "{verdict:?}");
        assert!(source.is_none());
        // Empty content: an Allow salvaged from reasoning becomes Ask.
        let (verdict, source) =
            parse_judge_verdict_with_salvage(chat("  ", Some(&format!("final: {ALLOW}"))));
        assert_eq!(
            verdict.map(|verdict| verdict.action),
            Some(JudgeAction::Ask)
        );
        assert_eq!(source.as_deref(), Some("reasoning_salvage"));
        // A salvaged Deny stays Deny.
        let (verdict, _) =
            parse_judge_verdict_with_salvage(chat("", Some(&format!("final: {DENY}"))));
        assert_eq!(
            verdict.map(|verdict| verdict.action),
            Some(JudgeAction::Deny)
        );
        // A verdict nested in another object counts as one of two: refused.
        let (verdict, source) = parse_judge_verdict_with_salvage(chat(
            "",
            Some(&format!("draft {{\"quoted\": {DENY}}} final {ALLOW}")),
        ));
        assert!(verdict.is_none(), "{verdict:?}");
        assert!(source.is_none());
        // Two verdict objects in the reasoning: refused.
        let (verdict, source) =
            parse_judge_verdict_with_salvage(chat("", Some(&format!("draft {DENY} then {ALLOW}"))));
        assert!(verdict.is_none(), "{verdict:?}");
        assert!(source.is_none());
    }
}
