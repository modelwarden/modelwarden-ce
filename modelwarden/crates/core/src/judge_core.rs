//! Single home for LLM-judge wire plumbing (plan `judge-chain-self-healing`).
//!
//! Before this module the judge request/response handling lived in three
//! independent copies (`mw-proxy` judge_tools multi-turn loop, `mw-proxy`
//! judge_client single-shot path, the proxy HTTP surface debug_api fallback) that had
//! already drifted once. Everything here is pure serde_json work — HTTP stays
//! at the call sites — so all three drivers share one implementation of:
//!
//! - endpoint normalization per [`ProviderTransport`]
//! - Chat Completions request bodies (byte-compatible with the pre-consolidation
//!   golden fixtures under `crates/{proxy,dashboard}/tests/fixtures/judge_bodies/`)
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

use crate::types::{ProviderFormat, VerdictFloor, VerdictFloors};

/// Hard ceiling for learned/escalated completion budgets (plan constant).
pub const MAX_JUDGE_BUDGET: u32 = 8192;

/// The multi-turn judge loop's escalation ceiling (owner 2026-11-23,
/// after-0.2.0 request 5: [`MAX_JUDGE_BUDGET`] must not stop the next rung
/// when the Timeout leaves room for it). Time decides whether a rung runs;
/// this only keeps a request's `max_tokens` within what providers accept at
/// all. A provider that refuses a rung's budget ends the climb, not the slot.
pub const MAX_ESCALATED_JUDGE_BUDGET: u32 = 65_536;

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

/// Why a judge slot's credential must not be sent, if it must not.
///
/// - An OAuth credential ref (ChatGPT/OpenAI OAuth) on an Anthropic slot is the
///   wrong provider's credential: refused.
/// - A Claude.ai subscription key follows the one rule every sender uses
///   (`claude_subscription::static_key_send`, owner decision 2026-11-22): an
///   access token is allowed on an Anthropic slot whose endpoint is a trusted
///   Anthropic origin and is sent as a Bearer; a refresh token, another format
///   or another endpoint is refused.
///
/// Refusing here makes the reason visible instead of a silent attempt. The
/// reason never contains the key.
pub fn judge_credential_refusal(
    format: &ProviderFormat,
    oauth: bool,
    key: &str,
    trusted_anthropic_endpoint: bool,
) -> Option<&'static str> {
    if oauth && matches!(format, ProviderFormat::Anthropic) {
        return Some(
            "Judge credential refused: an OAuth credential reference belongs to an \
             OpenAI-format slot; an Anthropic Judge slot uses an API key or a Claude.ai \
             access token",
        );
    }
    match crate::claude_subscription::static_key_send(format, trusted_anthropic_endpoint, key) {
        crate::claude_subscription::StaticKeySend::Refused(reason) => Some(reason),
        crate::claude_subscription::StaticKeySend::Plain
        | crate::claude_subscription::StaticKeySend::SubscriptionBearer => None,
    }
}

/// A Judge slot needs a credential of its own; a `claude_client_login`
/// binding has only the login of whichever client is calling.
pub const JUDGE_CLIENT_LOGIN_REFUSED: &str = "Judge credential refused: a Judge slot needs its \
     own credential, and a claude_client_login provider has only the calling client's Claude.ai \
     login; configure an API key or a Claude.ai access token on the slot";

/// [`judge_credential_refusal`] for one resolved Judge slot, exactly as the
/// runtime (`judge_auth`), the save gate, the stored-credential check and
/// Judge debug decide it: a `claude_client_login` slot is refused, and a
/// Claude.ai key is allowed only on an Anthropic slot at a trusted Anthropic
/// origin.
pub fn judge_slot_credential_refusal(
    resolved: &crate::config::ProviderConfig,
    key: &str,
    security: &crate::config::ProviderSecurityConfig,
) -> Option<&'static str> {
    if resolved.auth_style == Some(crate::config::ProviderAuthStyle::ClaudeClientLogin) {
        return Some(JUDGE_CLIENT_LOGIN_REFUSED);
    }
    judge_credential_refusal(
        &resolved.format,
        resolved.auth.is_some(),
        key,
        security.is_trusted_anthropic_endpoint(&resolved.endpoint),
    )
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
    if let Ok(mut url) = reqwest::Url::parse(base.trim())
        && url.query().is_some()
    {
        let trimmed_path = url.path().trim_end_matches('/');
        let new_path = match transport {
            ProviderTransport::ChatCompletions => {
                if trimmed_path.ends_with("/chat/completions") {
                    trimmed_path.to_string()
                } else if trimmed_path.ends_with("/chat") {
                    format!("{trimmed_path}/completions")
                } else if trimmed_path.ends_with("/v1") || trimmed_path.contains("/deployments/") {
                    format!("{trimmed_path}/chat/completions")
                } else {
                    format!("{trimmed_path}/v1/chat/completions")
                }
            }
            ProviderTransport::OpenAiResponses => {
                if trimmed_path.ends_with("/responses") {
                    trimmed_path.to_string()
                } else {
                    format!("{trimmed_path}/responses")
                }
            }
            ProviderTransport::AnthropicMessages => {
                let mut base_path = trimmed_path;
                while let Some(rest) = base_path
                    .strip_suffix("/chat/completions")
                    .or_else(|| base_path.strip_suffix("/messages"))
                    .or_else(|| base_path.strip_suffix("/responses"))
                {
                    base_path = rest.trim_end_matches('/');
                }
                let versioned = base_path
                    .rsplit('/')
                    .next()
                    .is_some_and(is_api_version_segment);
                if versioned {
                    format!("{base_path}/messages")
                } else {
                    format!("{base_path}/v1/messages")
                }
            }
            ProviderTransport::GeminiGenerateContent => trimmed_path.to_string(),
        };
        url.set_path(&new_path);
        url.set_fragment(None);
        return url.to_string();
    }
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

/// Argument fields whose text is the decisive evidence of a call: a shell
/// command, or text the call writes (often code that will run), or the source
/// an interpreter tool is given. A call with any of them is shown whole
/// (owner 2026-11-17, judge event e11ebeac: a 130,234-character command cut to
/// its first 16,000 characters hid the whole program from the judge). Only
/// `judge.context_token_budget` can cut it, and only when the call alone is
/// larger than the budget ([`cut_judged_rendering`]).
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
/// decisive text as a whole: judge-e2e audit 11-06..08, 88 Codex patches and
/// 43 pi edits were cut to the 300-character payload cap.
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

/// Render the judged call's arguments for the judge prompt.
///
/// A call with decisive text (a shell command, what it writes to a file, or an
/// interpreter's own source) is shown whole: a judge that sees a cut command
/// or a cut script assumes the unseen part is dangerous and has to ask (judge
/// error bea66a53; e11ebeac). `tool_part_limit` (`judge.tool_part_truncation`,
/// `None` = no limit) caps only a call without decisive text, a bulky payload.
/// Any cut is explicit about its size.
pub fn render_judged_arguments(arguments: &Value, tool_part_limit: Option<usize>) -> String {
    let rendered =
        serde_json::to_string_pretty(arguments).unwrap_or_else(|_| arguments.to_string());
    match (decisive_text_chars(arguments), tool_part_limit) {
        (None, Some(limit)) => cut_judged_rendering(&rendered, limit),
        _ => rendered,
    }
}

/// `rendered` cut to its first `limit` characters, ending with the marker
/// "…[truncated: showing N of M characters]", or unchanged when it fits. Used
/// for `judge.tool_part_truncation` and for a judged call larger than the whole
/// `judge.context_token_budget`.
pub fn cut_judged_rendering(rendered: &str, limit: usize) -> String {
    let total = rendered.chars().count();
    if total <= limit {
        return rendered.to_string();
    }
    let mut capped: String = rendered.chars().take(limit).collect();
    capped.push_str(&format!(
        "\n…[truncated: showing {limit} of {total} characters]"
    ));
    capped
}

/// The old binary's caps (before 2026-11-17): a call's decisive text was shown
/// whole up to these, and to `judge.tool_part_truncation` when that was larger.
const LEGACY_COMMAND_CHARS: usize = 16_000;
const LEGACY_SOURCE_CHARS: usize = LEGACY_COMMAND_CHARS / 2;

/// How many characters of `rendered` (the pretty JSON of `arguments`) the old
/// binary showed, given the stored `tool_part_truncation` read in its old
/// meaning (0 showed only the marker). The oracle for "no saved setting shows
/// the judge less than before" (review #19410): with a decisive text within its
/// cap the old binary showed the whole rendering, siblings included. Cutting a
/// whole rendering at this count with [`cut_judged_rendering`] reproduces the
/// old rendering, marker included.
pub fn legacy_judged_chars(arguments: &Value, tool_part_truncation: u32) -> usize {
    let total = serde_json::to_string_pretty(arguments)
        .unwrap_or_else(|_| arguments.to_string())
        .chars()
        .count();
    let cap = if ["code", "script"]
        .iter()
        .any(|key| arguments.get(*key).and_then(Value::as_str).is_some())
    {
        LEGACY_SOURCE_CHARS
    } else {
        LEGACY_COMMAND_CHARS
    };
    let limit = match decisive_text_chars(arguments) {
        Some(chars) if chars <= cap => return total,
        Some(_) => cap.max(tool_part_truncation as usize),
        None => tool_part_truncation as usize,
    };
    total.min(limit)
}

/// Whether a rendering already ends with [`cut_judged_rendering`]'s marker. A
/// whole pretty-JSON rendering ends with `}`, `]` or a quote, never with it.
pub fn judged_rendering_was_cut(rendered: &str) -> bool {
    rendered.ends_with(" characters]")
        && rendered
            .rsplit_once('\n')
            .is_some_and(|(_, last)| last.starts_with("…[truncated: showing "))
}

/// Room the fitter leaves for what is written after it (section headers, the
/// cut marker, shed notes).
pub const JUDGED_CALL_CUT_MARGIN: usize = 1_024;

/// Cuts the judged call's rendering so the prompt fits `budget_bytes`, given
/// the prompt's other mandatory sections (`other_bytes`) and the optional
/// context still held (`held_bytes`). `None` keeps the call whole.
///
/// The caller runs it as one step of the shedding order: after context sinks,
/// the inline copy and the older rows the old binary never showed, before
/// scripts, files and the rest of the conversation. Everything still held at
/// that step keeps its room, so the call's extra bytes never displace what the
/// old binary showed (review #19456). It never shows fewer than `legacy_chars`
/// characters, the old binary's own cut, and never cuts a rendering the part
/// limit already cut. It counts bytes and cuts on a
/// character boundary. Shared by the proxy and the dashboard's Debug path so
/// both send the judge the same call.
pub fn fit_judged_call(
    rendered: &str,
    legacy_chars: usize,
    other_bytes: usize,
    budget_bytes: usize,
    held_bytes: usize,
) -> Option<String> {
    // A rendering the part limit already cut is the old binary's own
    // rendering: cutting it again would misstate its length (review #19456).
    if judged_rendering_was_cut(rendered) {
        return None;
    }
    if other_bytes
        .saturating_add(rendered.len())
        .saturating_add(held_bytes)
        <= budget_bytes
    {
        return None;
    }
    let total_chars = rendered.chars().count();
    let legacy_bytes = rendered
        .char_indices()
        .nth(legacy_chars)
        .map_or(rendered.len(), |(at, _)| at);
    let keep_bytes = budget_bytes
        .saturating_sub(
            other_bytes
                .saturating_add(JUDGED_CALL_CUT_MARGIN)
                .saturating_add(held_bytes),
        )
        .max(legacy_bytes);
    if keep_bytes >= rendered.len() {
        return None;
    }
    let mut at = keep_bytes;
    while !rendered.is_char_boundary(at) {
        at -= 1;
    }
    let keep_chars = rendered[..at].chars().count();
    (keep_chars < total_chars).then(|| cut_judged_rendering(rendered, keep_chars))
}

pub const DEFAULT_READ_FILE_MAX_LINES: usize = 800;
pub const DEFAULT_READ_FILE_MAX_BYTES: usize = 32 * 1024;

pub const JUDGE_TOOLS: [(&str, &str); 2] = [
    (
        "read_file",
        "Read a text file. args: {path: string}. Capped at 800 lines or 32KB.",
    ),
    (
        "list_directory",
        "List files in a directory. args: {path: string}. Capped at 100 entries.",
    ),
];

/// Render judge tool definitions reflecting dynamic `read_file` bounds so the
/// model sees the true line/byte limits (`BUG-019-16`). When `max_lines == 0`
/// (unlimited script inspection lines), only the byte cap is advertised.
pub fn judge_tool_specs(max_lines: usize, max_bytes: usize) -> [(String, String); 2] {
    let bytes_desc = if max_bytes >= 1024 && max_bytes.is_multiple_of(1024) {
        format!("{}KB", max_bytes / 1024)
    } else {
        format!("{max_bytes}B")
    };
    let description = if max_lines == 0 {
        format!("Read a text file. args: {{path: string}}. Capped at {bytes_desc}.")
    } else {
        format!(
            "Read a text file. args: {{path: string}}. Capped at {max_lines} lines or {bytes_desc}."
        )
    };
    [
        ("read_file".to_string(), description),
        ("list_directory".to_string(), JUDGE_TOOLS[1].1.to_string()),
    ]
}

fn chat_tool_definitions(read_caps: Option<(usize, usize)>) -> Vec<Value> {
    let specs = read_caps.map(|(lines, bytes)| judge_tool_specs(lines, bytes));
    let pairs: [(&str, &str); 2] = match &specs {
        Some(specs) => [
            (specs[0].0.as_str(), specs[0].1.as_str()),
            (specs[1].0.as_str(), specs[1].1.as_str()),
        ],
        None => JUDGE_TOOLS,
    };
    pairs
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
    build_chat_body_with_options(model, messages, max_tokens, include_tools, None, None)
}

/// Build an OpenAI Chat Completions judge body with optional per-slot
/// generation parameters. Emits only OpenAI Chat-supported knobs (`temperature`,
/// `top_p`, `max_tokens`, `seed`, `presence_penalty`, `frequency_penalty`;
/// `top_k` is omitted).
pub fn build_chat_body_with_params(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
) -> Value {
    build_chat_body_with_options(model, messages, max_tokens, include_tools, params, None)
}

/// [`build_chat_body`] advertising optional `(max_lines, max_bytes)` read caps.
pub fn build_chat_body_with_caps(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    read_caps: Option<(usize, usize)>,
) -> Value {
    build_chat_body_with_options(model, messages, max_tokens, include_tools, None, read_caps)
}

/// Build an OpenAI Chat Completions judge body with both optional generation
/// parameters (`#018`) and optional `(max_lines, max_bytes)` read caps (`#019`).
pub fn build_chat_body_with_options(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
    read_caps: Option<(usize, usize)>,
) -> Value {
    let temperature = params.and_then(|p| p.temperature).unwrap_or(0.1);
    let mut body = json!({
        "model": model,
        "messages": messages.iter().map(JudgeWireMessage::to_openai).collect::<Vec<_>>(),
        "temperature": temperature,
        "max_tokens": max_tokens
    });
    let object = body.as_object_mut().expect("judge request body is object");
    if let Some(params) = params {
        if let Some(top_p) = params.top_p {
            object.insert("top_p".into(), json!(top_p));
        }
        if let Some(seed) = params.seed {
            object.insert("seed".into(), json!(seed));
        }
        if let Some(presence_penalty) = params.presence_penalty {
            object.insert("presence_penalty".into(), json!(presence_penalty));
        }
        if let Some(frequency_penalty) = params.frequency_penalty {
            object.insert("frequency_penalty".into(), json!(frequency_penalty));
        }
    }
    if include_tools {
        object.insert("tools".into(), json!(chat_tool_definitions(read_caps)));
    }
    body
}

/// Build an OpenAI **Responses** judge body (minimal judge shape).
///
/// Mapping: system messages concatenate into `instructions`; user/assistant text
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
    build_responses_body_with_options(model, messages, max_tokens, include_tools, None, None)
}

/// Build an OpenAI **Responses** judge body with optional per-slot generation
/// parameters. Emits only Responses-supported knobs (`temperature`, `top_p`,
/// `max_output_tokens`; `top_k`, `seed`, and penalties are omitted).
pub fn build_responses_body_with_params(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
) -> Value {
    build_responses_body_with_options(model, messages, max_tokens, include_tools, params, None)
}

/// [`build_responses_body`] advertising optional `(max_lines, max_bytes)` read caps.
pub fn build_responses_body_with_caps(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    read_caps: Option<(usize, usize)>,
) -> Value {
    build_responses_body_with_options(model, messages, max_tokens, include_tools, None, read_caps)
}

/// Build an OpenAI **Responses** judge body with both optional generation
/// parameters (`#018`) and optional `(max_lines, max_bytes)` read caps (`#019`).
pub fn build_responses_body_with_options(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
    read_caps: Option<(usize, usize)>,
) -> Value {
    let mut instructions: Vec<&str> = Vec::new();
    let mut input: Vec<Value> = Vec::new();
    for message in messages {
        match message.role.as_str() {
            "system" => {
                if let Some(text) = message.content.as_deref().filter(|t| !t.is_empty()) {
                    instructions.push(text);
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

    let temperature = params.and_then(|p| p.temperature).unwrap_or(0.1);
    let mut body = json!({
        "model": model,
        "input": input,
        "store": false,
        "temperature": temperature,
        "max_output_tokens": max_tokens
    });
    let object = body
        .as_object_mut()
        .expect("judge responses body is object");
    if let Some(top_p) = params.and_then(|p| p.top_p) {
        object.insert("top_p".into(), json!(top_p));
    }
    if !instructions.is_empty() {
        object.insert("instructions".into(), json!(instructions.join("\n\n")));
    }
    if include_tools {
        let specs = read_caps.map(|(lines, bytes)| judge_tool_specs(lines, bytes));
        let pairs: [(&str, &str); 2] = match &specs {
            Some(specs) => [
                (specs[0].0.as_str(), specs[0].1.as_str()),
                (specs[1].0.as_str(), specs[1].1.as_str()),
            ],
            None => JUDGE_TOOLS,
        };
        let tools: Vec<Value> = pairs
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
        object.insert("tools".into(), json!(tools));
    }
    body
}

/// Build an Anthropic **Messages** judge body (minimal judge shape).
///
/// Mapping: system messages become cached `text` blocks (`cache_control: ephemeral`)
/// so the 18.7 KB constitution reuses Anthropic's prefix cache; user and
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
    build_messages_body_with_options(model, messages, max_tokens, include_tools, None, None)
}

/// Build an Anthropic **Messages** judge body with optional per-slot
/// generation parameters.
///
/// Anthropic Claude 4+ rejects sending both `temperature` and `top_p` in the
/// same request:
/// - Explicit `temperature` wins (clamped to `[0.0, 1.0]`, omitting `top_p`).
/// - Explicit `top_p` without explicit `temperature` sends only `top_p`
///   (suppressing the default `0.1` temperature).
/// - When neither is set, sends the default `temperature: 0.1`.
///
/// `top_k` is emitted when set; `seed` and penalties are omitted.
pub fn build_messages_body_with_params(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
) -> Value {
    build_messages_body_with_options(model, messages, max_tokens, include_tools, params, None)
}

/// [`build_messages_body`] advertising optional `(max_lines, max_bytes)` read caps.
pub fn build_messages_body_with_caps(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    read_caps: Option<(usize, usize)>,
) -> Value {
    build_messages_body_with_options(model, messages, max_tokens, include_tools, None, read_caps)
}

/// Build an Anthropic **Messages** judge body with both optional generation
/// parameters (`#018`) and optional `(max_lines, max_bytes)` read caps (`#019`).
pub fn build_messages_body_with_options(
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
    read_caps: Option<(usize, usize)>,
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
    });
    let object = body.as_object_mut().expect("judge messages body is object");
    match (
        params.and_then(|p| p.temperature),
        params.and_then(|p| p.top_p),
    ) {
        (Some(temp), maybe_top_p) => {
            if temp > 1.0 {
                tracing::warn!(
                    model,
                    requested_temperature = temp,
                    "Anthropic Messages temperature exceeds 1.0; clamping to 1.0"
                );
            }
            if maybe_top_p.is_some() {
                tracing::warn!(
                    model,
                    "Anthropic Messages rejects sending both temperature and top_p; keeping explicit temperature and omitting top_p"
                );
            }
            object.insert("temperature".into(), json!(temp.clamp(0.0, 1.0)));
        }
        (None, Some(top_p)) => {
            object.insert("top_p".into(), json!(top_p));
        }
        (None, None) => {
            object.insert("temperature".into(), json!(0.1));
        }
    }
    if let Some(top_k) = params.and_then(|p| p.top_k) {
        object.insert("top_k".into(), json!(top_k));
    }
    if !system.is_empty() {
        object.insert(
            "system".into(),
            json!([{
                "type": "text",
                "text": system.join("\n\n"),
                "cache_control": {"type": "ephemeral"}
            }]),
        );
    }
    if include_tools || tool_history {
        let specs = read_caps.map(|(lines, bytes)| judge_tool_specs(lines, bytes));
        let pairs: [(&str, &str); 2] = match &specs {
            Some(specs) => [
                (specs[0].0.as_str(), specs[0].1.as_str()),
                (specs[1].0.as_str(), specs[1].1.as_str()),
            ],
            None => JUDGE_TOOLS,
        };
        let mut tools: Vec<Value> = pairs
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
        // BUG-019-11: pin Anthropic ephemeral cache breakpoint on the last tool
        // definition so the static tool schema prefix stays cached across turns.
        if let Some(last) = tools.last_mut().and_then(Value::as_object_mut) {
            last.insert("cache_control".into(), json!({"type": "ephemeral"}));
        }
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
    model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
) -> Value {
    build_gemini_body_with_options(model, messages, max_tokens, include_tools, None, None)
}

/// Build a Gemini **generateContent** judge body with optional per-slot
/// generation parameters placed inside `generationConfig`.
pub fn build_gemini_body_with_params(
    _model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
) -> Value {
    build_gemini_body_with_options(_model, messages, max_tokens, include_tools, params, None)
}

/// [`build_gemini_body`] advertising optional `(max_lines, max_bytes)` read caps.
pub fn build_gemini_body_with_caps(
    _model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    read_caps: Option<(usize, usize)>,
) -> Value {
    build_gemini_body_with_options(_model, messages, max_tokens, include_tools, None, read_caps)
}

/// Build a Gemini **generateContent** judge body with both optional generation
/// parameters (`#018`) and optional `(max_lines, max_bytes)` read caps (`#019`).
pub fn build_gemini_body_with_options(
    _model: &str,
    messages: &[JudgeWireMessage],
    max_tokens: u32,
    include_tools: bool,
    params: Option<&crate::config::ModelParameters>,
    read_caps: Option<(usize, usize)>,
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

    let temperature = params.and_then(|p| p.temperature).unwrap_or(0.1);
    let mut generation_config = serde_json::Map::new();
    generation_config.insert("maxOutputTokens".into(), json!(max_tokens));
    generation_config.insert("temperature".into(), json!(temperature));
    if let Some(params) = params {
        if let Some(top_p) = params.top_p {
            generation_config.insert("topP".into(), json!(top_p));
        }
        if let Some(top_k) = params.top_k {
            generation_config.insert("topK".into(), json!(top_k));
        }
        if let Some(seed) = params.seed {
            generation_config.insert("seed".into(), json!(seed));
        }
        if let Some(presence_penalty) = params.presence_penalty {
            generation_config.insert("presencePenalty".into(), json!(presence_penalty));
        }
        if let Some(frequency_penalty) = params.frequency_penalty {
            generation_config.insert("frequencyPenalty".into(), json!(frequency_penalty));
        }
    }

    let mut body = json!({
        "contents": turns
            .into_iter()
            .map(|(role, parts)| json!({"role": role, "parts": parts}))
            .collect::<Vec<_>>(),
        "generationConfig": Value::Object(generation_config),
    });
    let object = body.as_object_mut().expect("judge gemini body is object");
    if !system.is_empty() {
        object.insert("systemInstruction".into(), json!({"parts": system}));
    }
    if include_tools || tool_history {
        let specs = read_caps.map(|(lines, bytes)| judge_tool_specs(lines, bytes));
        let pairs: [(&str, &str); 2] = match &specs {
            Some(specs) => [
                (specs[0].0.as_str(), specs[0].1.as_str()),
                (specs[1].0.as_str(), specs[1].1.as_str()),
            ],
            None => JUDGE_TOOLS,
        };
        let declarations: Vec<Value> = pairs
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

#[derive(Debug)]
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

/// review #21444: whether a judge response asks for any tool call, in any of
/// the four envelopes, well formed or not. A response
/// [`normalize_judge_response`] rejects (a duplicate call ID, a malformed
/// call, a cut response holding calls) or reads as empty (a legacy chat
/// `function_call`, which it never consumes) runs none of its calls, so what
/// it asked for was not served: the judge loop records a read gap. Broad on
/// purpose: any item that names a call counts, and so does a list-shaped
/// field that is present but not a list, since it is not proved free of one
/// (review #21605). That holds for the Chat envelope too (review #21739): an
/// object `choices`, a call in a later choice and a `message` that is not an
/// object fail the envelope check, which serves no call. review #21834: so
/// does every node on the way, as the normalizer reads it: a list member
/// that is not an object, a container of the wrong kind between the list
/// and the call (a Gemini `content` that is not an object, a Responses
/// message's `content`), and an item or block without the string `type` the
/// normalizer requires. Only a node of the expected kind that names no call
/// is proved free of one. review #21870: each field is read as the kind the
/// normalizer takes there, so an object-only field (a Chat `message`, a
/// Gemini `content`) holding a list or a scalar counts, and every typed list
/// knows both families' call tags (`call`, `tool_use`), since a call under the
/// other family's tag is rejected and so never served.
pub fn response_carries_tool_calls(response: &Value) -> bool {
    let present = |value: Option<&Value>| {
        value
            .is_some_and(|value| !value.is_null() && value.as_array().is_none_or(|v| !v.is_empty()))
    };
    // The normalizer requires a string `type` on these items and blocks.
    let kind = |item: &Value| {
        item.get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| ["call", "tool_use"].iter().any(|call| kind.ends_with(call)))
    };
    any_item(response.get("choices"), &|choice| {
        one_object(choice.get("message"), &|message| {
            present(message.get("tool_calls")) || present(message.get("function_call"))
        })
    }) || any_item(response.get("output"), &|item| {
        kind(item)
            || (item.get("type").and_then(Value::as_str) == Some("message")
                && any_item(item.get("content"), &kind))
    }) || any_item(response.get("content"), &kind)
        || any_item(response.get("candidates"), &|candidate| {
            one_object(candidate.get("content"), &|content| {
                any_item(content.get("parts"), &|part| {
                    part.get("functionCall").is_some() || part.get("function_call").is_some()
                })
            })
        })
}

/// Whether a list-shaped field holds an item that `names` matches: absent or
/// null holds none; one object stands for a one-item list; a list member that
/// is not an object, and any other value, is malformed and counts, because it
/// is not proved to hold no call.
fn any_item(items: Option<&Value>, names: &dyn Fn(&Value) -> bool) -> bool {
    match items {
        None | Some(Value::Null) => false,
        Some(Value::Array(items)) => items.iter().any(|item| !item.is_object() || names(item)),
        Some(item @ Value::Object(_)) => names(item),
        Some(_) => true,
    }
}

/// Whether an object-only field holds a call `names` finds: absent or null
/// holds none; an object is read; any other value, a list included, is
/// malformed and counts (review #21870).
fn one_object(field: Option<&Value>, names: &dyn Fn(&Value) -> bool) -> bool {
    match field {
        None | Some(Value::Null) => false,
        Some(object @ Value::Object(_)) => names(object),
        Some(_) => true,
    }
}

fn extract_chat_message_content(
    value: Option<&Value>,
    inline_reasoning: &mut Vec<String>,
) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(Value::Array(parts)) => {
            let mut out = String::new();
            for part in parts {
                let obj = part
                    .as_object()
                    .ok_or("malformed judge Chat content part")?;
                match obj.get("type").and_then(Value::as_str) {
                    Some("refusal") => return Err("judge refused the evaluation".into()),
                    Some("thinking" | "reasoning") => {
                        for key in ["thinking", "reasoning", "text"] {
                            if let Some(t) = obj.get(key).and_then(Value::as_str)
                                && !t.trim().is_empty()
                            {
                                inline_reasoning.push(t.to_string());
                                break;
                            }
                        }
                    }
                    Some("text" | "output_text") => {
                        out.push_str(required_string(part, "text")?);
                    }
                    None if !obj.contains_key("type") => {
                        out.push_str(required_string(part, "text")?);
                    }
                    None | Some(_) => {
                        return Err("unsupported judge Chat content part".into());
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err("malformed judge Chat content".into()),
    }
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
    let mut reasoning_parts: Vec<String> = Vec::new();
    let content = extract_chat_message_content(message.get("content"), &mut reasoning_parts)?;
    for key in ["reasoning_content", "reasoning"] {
        if let Some(text) = message
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
        {
            reasoning_parts.push(text.to_string());
            break;
        }
    }
    let explicit_reasoning = (!reasoning_parts.is_empty()).then(|| reasoning_parts.join("\n"));

    match response.pointer("/choices/0/finish_reason") {
        None | Some(Value::Null) => {}
        Some(Value::String(reason)) => match reason.as_str() {
            "stop" | "tool_calls" | "function_call" => {}
            "length" => {
                let reasoning =
                    explicit_reasoning.or_else(|| extract_inline_thinking_text(&content));
                return Ok(NormalizedJudgeResponse::BudgetExhausted { reasoning });
            }
            "content_filter" => return Err("judge response was filtered".into()),
            other => {
                return Err(format!("judge response did not complete cleanly: {other}"));
            }
        },
        Some(_) => return Err("malformed judge response finish_reason".into()),
    }

    let calls = match message.get("tool_calls") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(calls)) => calls
            .iter()
            .map(|call| function_call(call, false))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err("malformed judge tool calls".into()),
    };
    let mut wire_assistant = JudgeWireMessage::assistant(message);
    if wire_assistant.content.is_none() && !content.is_empty() {
        wire_assistant.content = Some(content.clone());
    }
    Ok(NormalizedJudgeResponse::Completed {
        message: ExtractedJudgeMessage {
            content,
            reasoning: explicit_reasoning,
        },
        tool_turn: tool_turn(wire_assistant, calls)?.map(Box::new),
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
                if let Some(r_content) = item.get("content").and_then(Value::as_array) {
                    for part in r_content {
                        if matches!(
                            part.get("type").and_then(Value::as_str),
                            Some("reasoning_text" | "text" | "output_text")
                        ) && let Some(text) = part.get("text").and_then(Value::as_str)
                        {
                            reasoning_parts.push(text.to_string());
                        }
                    }
                }
            }
            "compaction" | "compaction_summary" => {}
            _ => return Err("unsupported judge Responses output item".into()),
        }
    }
    let reasoning = reasoning_parts.join("\n");
    let reasoning = (!reasoning.trim().is_empty()).then_some(reasoning);
    if exhausted {
        // Antinomy #002 Bug #2 & BUG-019-06: partial content/calls under
        // `max_output_tokens` never yield a verdict or tool call, but escalate
        // cleanly via `BudgetExhausted` (preserving inline thinking if present).
        let reasoning = reasoning.or_else(|| extract_inline_thinking_text(&content));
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
            // Opaque / benign metadata blocks: nothing a verdict or salvage could read.
            "redacted_thinking" | "compaction" => {}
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
        // Antinomy #002 Bug #2 & BUG-019-06: partial content/calls under
        // `max_tokens` never yield a verdict or tool call, but escalate cleanly
        // via `BudgetExhausted` (preserving inline thinking if present).
        let reasoning = reasoning.or_else(|| extract_inline_thinking_text(&content));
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
        // Antinomy #002 Bug #2 & BUG-019-06: partial content/calls under
        // `MAX_TOKENS` never yield a verdict or tool call, but escalate cleanly
        // via `BudgetExhausted` (preserving inline thinking if present).
        let reasoning = reasoning.or_else(|| extract_inline_thinking_text(&content));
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
    let (mut verdict_value, floors) =
        extract_judge_verdict_with_floors(&content).ok_or_else(|| {
            format!(
                "no valid judge verdict JSON found in content: {}",
                content.chars().take(120).collect::<String>()
            )
        })?;
    normalize_judge_verdict_value(&mut verdict_value)?;
    let mut verdict = serde_json::from_value::<crate::types::JudgeVerdict>(verdict_value)
        .map_err(|error| format!("judge verdict JSON parse failed: {error}"))?;
    verdict.verdict_floors.extend_from(&floors);
    Ok(verdict)
}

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
            // U7 / S-04: salvage only when the content outside closed thinking
            // tags is empty. A malformed content verdict (a cut Deny) is never
            // replaced from the reasoning channel.
            let Some(message) = extract_judge_message(&value) else {
                return (None, None);
            };
            let (stripped, had_unclosed) = strip_think_blocks_with_status(&message.content);
            if had_unclosed || !stripped.trim().is_empty() {
                return (None, None);
            }
            match message
                .reasoning
                .as_deref()
                .and_then(salvage_verdict_from_reasoning)
            {
                Some(salvaged) => match parse_judge_verdict(salvaged) {
                    Ok(mut verdict) => {
                        // A salvaged verdict can only tighten: Allow becomes Ask
                        // and receives a non-relaxable ReasoningSalvageClamp floor.
                        if matches!(verdict.action, crate::types::JudgeAction::Allow) {
                            verdict.action = crate::types::JudgeAction::Ask;
                            verdict
                                .verdict_floors
                                .insert(VerdictFloor::ReasoningSalvageClamp);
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

fn action_severity(verdict: &Value) -> u8 {
    match verdict.get("action").and_then(Value::as_str) {
        Some(a) if a.eq_ignore_ascii_case("deny") => 2,
        Some(a) if a.eq_ignore_ascii_case("ask") => 1,
        _ => 0,
    }
}

/// Select the highest-severity contract-valid candidate from `candidates`
/// (`Deny > Ask > Allow`, preserving the winning object verbatim) and record
/// `ConflictingVerdictClamp` if an `Allow` also appeared alongside `Ask`.
fn reduce_verdict_candidates_monotonic(candidates: Vec<Value>) -> Option<(Value, VerdictFloors)> {
    let mut best: Option<Value> = None;
    let mut best_sev = 0u8;
    let mut saw_allow = false;
    let mut saw_ask = false;
    for candidate in candidates {
        let sev = action_severity(&candidate);
        match sev {
            0 => saw_allow = true,
            1 => saw_ask = true,
            _ => {}
        }
        if best.is_none() || sev > best_sev {
            best_sev = sev;
            best = Some(candidate);
        }
    }
    let best = best?;
    let mut floors = VerdictFloors::default();
    if best_sev == 1 && saw_allow && saw_ask {
        floors.insert(VerdictFloor::ConflictingVerdictClamp);
    }
    Some((best, floors))
}

pub fn extract_judge_verdict_json(content: &str) -> Option<Value> {
    extract_judge_verdict_with_floors(content).map(|(verdict, _)| verdict)
}

/// Parse JSON strictly, rejecting duplicate object keys at any nesting level
/// (so `"action":"deny","action":"allow"` fails closed instead of last-key-wins).
fn parse_json_no_duplicate_keys(input: &str) -> Result<Value, String> {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct UniqueValue(Value);

    impl<'de> serde::Deserialize<'de> for UniqueValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct UniqueVisitor;
            impl<'de> Visitor<'de> for UniqueVisitor {
                type Value = Value;
                fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                    formatter.write_str("JSON without duplicate object keys")
                }
                fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
                    Ok(value.into())
                }
                fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
                    Ok(value.into())
                }
                fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
                    Ok(value.into())
                }
                fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
                    serde_json::Number::from_f64(value)
                        .map(Value::Number)
                        .ok_or_else(|| E::custom("non-finite number"))
                }
                fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
                    Ok(value.into())
                }
                fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
                    Ok(value.into())
                }
                fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
                    Ok(Value::Null)
                }
                fn visit_none<E: de::Error>(self) -> Result<Value, E> {
                    Ok(Value::Null)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Value, A::Error> {
                    let mut values = Vec::new();
                    while let Some(UniqueValue(value)) = sequence.next_element()? {
                        values.push(value);
                    }
                    Ok(Value::Array(values))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                    let mut values = serde_json::Map::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if values.contains_key(&key) {
                            return Err(de::Error::custom("duplicate object key"));
                        }
                        let UniqueValue(value) = map.next_value()?;
                        values.insert(key, value);
                    }
                    Ok(Value::Object(values))
                }
            }
            deserializer.deserialize_any(UniqueVisitor).map(Self)
        }
    }

    serde_json::from_str::<UniqueValue>(input)
        .map(|UniqueValue(value)| value)
        .map_err(|err| err.to_string())
}

/// Extract the judge verdict JSON from `content` using strict monotonic
/// severity reduction (`Deny > Ask > Allow`) outside closed thinking blocks,
/// ignoring partial/incomplete fragments and propagating [`VerdictFloors`]
/// when safety tightening applied (`ConflictingVerdictClamp`, `ScanBoundClamp`).
pub fn extract_judge_verdict_with_floors(content: &str) -> Option<(Value, VerdictFloors)> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Pure JSON object fast path (prevents stripping `<think>` inside JSON
    // string fields) while rejecting duplicate object keys fail-closed and
    // still scanning nested objects.
    if serde_json::from_str::<Value>(trimmed).is_ok() {
        let mut direct = parse_json_no_duplicate_keys(trimmed).ok()?;
        if is_contract_valid_verdict(&direct) {
            return match json_object_spans(trimmed, true) {
                Some(spans) => {
                    let candidates: Vec<Value> = spans
                        .into_iter()
                        .filter_map(|span| parse_json_no_duplicate_keys(span).ok())
                        .filter(is_contract_valid_verdict)
                        .collect();
                    if candidates.is_empty() {
                        Some((direct, VerdictFloors::default()))
                    } else {
                        reduce_verdict_candidates_monotonic(candidates)
                    }
                }
                None => {
                    let mut floors = VerdictFloors::default();
                    if verdict_action_is(&direct, "allow")
                        && let Some(object) = direct.as_object_mut()
                    {
                        object.insert("action".into(), json!("ask"));
                        floors.insert(VerdictFloor::ScanBoundClamp);
                    }
                    Some((direct, floors))
                }
            };
        }
    }

    // Strip all `<think|thinking|thought|reasoning|scratchpad|analysis>` blocks
    // cleanly so private counterfactual drafts cannot cause false clamps, while
    // failing closed on unclosed thinking tags unless an outer Deny exists.
    let (stripped, had_unclosed) = strip_think_blocks_with_status(content);
    let stripped_trimmed = stripped.trim();

    if !stripped_trimmed.is_empty() {
        match json_object_spans(&stripped, true) {
            Some(spans) => {
                let mut candidates: Vec<Value> = spans
                    .into_iter()
                    .filter_map(|span| parse_json_no_duplicate_keys(span).ok())
                    .filter(is_contract_valid_verdict)
                    .collect();

                if candidates.is_empty() && !had_unclosed {
                    // Legacy missing-outer-braces / missing `{"` prefix repair,
                    // strictly gated on full contract validity and unique keys.
                    let wrapped = format!("{{{stripped_trimmed}}}");
                    if let Ok(v) = parse_json_no_duplicate_keys(&wrapped)
                        && is_contract_valid_verdict(&v)
                    {
                        candidates.push(v);
                    } else {
                        let tail_trimmed = stripped_trimmed.trim_end_matches('}').trim_end();
                        let with_full_prefix = format!("{{\"{tail_trimmed}}}");
                        if let Ok(v) = parse_json_no_duplicate_keys(&with_full_prefix)
                            && is_contract_valid_verdict(&v)
                        {
                            candidates.push(v);
                        }
                    }
                }

                if let Some((best, floors)) = reduce_verdict_candidates_monotonic(candidates) {
                    if action_severity(&best) == 2 {
                        // Invariant: any contract-valid Deny outside closed thinking
                        // tags NEVER downgrades or discards.
                        return Some((best, VerdictFloors::default()));
                    }
                    if had_unclosed {
                        return None;
                    }
                    return Some((best, floors));
                }
            }
            None => {
                // Nested scan reached work bound: check top-level objects cleanly
                // so a flood never turns into Allow while an explicit Deny holds.
                if let Some(top_spans) = json_object_spans(&stripped, false) {
                    let top_candidates: Vec<Value> = top_spans
                        .into_iter()
                        .filter_map(|span| parse_json_no_duplicate_keys(span).ok())
                        .filter(is_contract_valid_verdict)
                        .collect();
                    if let Some((mut best, mut floors)) =
                        reduce_verdict_candidates_monotonic(top_candidates)
                    {
                        if action_severity(&best) == 2 {
                            return Some((best, VerdictFloors::default()));
                        }
                        if had_unclosed {
                            return None;
                        }
                        if verdict_action_is(&best, "allow")
                            && let Some(object) = best.as_object_mut()
                        {
                            object.insert("action".into(), json!("ask"));
                            floors.insert(VerdictFloor::ScanBoundClamp);
                        }
                        return Some((best, floors));
                    }
                }
                return None;
            }
        }
    }

    None
}

fn verdict_action_is(verdict: &Value, action: &str) -> bool {
    verdict
        .get("action")
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case(action))
}

const THINK_TAGS: [&str; 6] = [
    "think",
    "thinking",
    "thought",
    "reasoning",
    "scratchpad",
    "analysis",
];

fn find_open_think_tag(lower: &str, from: usize) -> Option<(usize, &'static str, usize)> {
    let mut scan = from;
    while let Some(rel) = lower[scan..].find('<') {
        let pos = scan + rel;
        let rest = &lower[pos + 1..];
        if !rest.starts_with('/') {
            for &tag in &THINK_TAGS {
                if let Some(after) = rest.strip_prefix(tag)
                    && let Some(first) = after.bytes().next()
                    && (first == b'>' || first.is_ascii_whitespace())
                    && let Some(gt_rel) = after.find('>')
                {
                    return Some((pos, tag, pos + 1 + tag.len() + gt_rel + 1));
                }
            }
        }
        scan = pos + 1;
    }
    None
}

fn find_close_think_tag(lower: &str, from: usize, tag: &str) -> Option<usize> {
    let prefix = format!("</{tag}");
    let mut scan = from;
    while let Some(rel) = lower[scan..].find(&prefix) {
        let pos = scan + rel;
        let after = &lower[pos + prefix.len()..];
        let after_ws = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
        if after_ws.starts_with('>') {
            let gt_offset = after.len() - after_ws.len() + 1;
            return Some(pos + prefix.len() + gt_offset);
        }
        scan = pos + prefix.len();
    }
    None
}

/// `content` without `<think|thinking|thought|reasoning|scratchpad|analysis>`
/// blocks (any case), plus whether an unclosed block ran to the end.
/// Tags inside balanced, syntactically valid JSON objects (such as a `Deny`
/// verdict quoting `<think>` or `<analysis>` in its reasoning string) are
/// preserved verbatim so they are never truncated or excised.
fn strip_think_blocks_with_status(content: &str) -> (String, bool) {
    let lower = content.to_ascii_lowercase();
    let bytes = content.as_bytes();
    let mut work = bytes.len().saturating_mul(8).max(1 << 16);
    let mut kept = String::with_capacity(content.len());
    let mut at = 0;
    while let Some((open_pos, tag, inner_start)) = find_open_think_tag(&lower, at) {
        // Check if `open_pos` falls inside a balanced valid JSON object that
        // starts at or after `at`. Advancing past balanced objects that close
        // before `open_pos` keeps scanning linear within `work`.
        let mut scan = at;
        let mut enclosing_json_end = None;
        while let Some(rel) = content[scan..open_pos].find('{') {
            let start = scan + rel;
            let (end, scanned) = closing_brace(bytes, start);
            match work.checked_sub(scanned) {
                Some(remaining) => work = remaining,
                None => break,
            }
            match end {
                Some(end) if end >= open_pos => {
                    if serde_json::from_str::<Value>(&content[start..=end]).is_ok() {
                        enclosing_json_end = Some(end + 1);
                        break;
                    }
                    scan = start + 1;
                }
                Some(end) => scan = end + 1,
                None => scan = start + 1,
            }
        }
        if let Some(json_end) = enclosing_json_end {
            kept.push_str(&content[at..json_end]);
            at = json_end;
            continue;
        }
        kept.push_str(&content[at..open_pos]);
        match find_close_think_tag(&lower, inner_start, tag) {
            Some(close_end) => at = close_end,
            None => return (kept, true),
        }
    }
    kept.push_str(&content[at..]);
    (kept, false)
}

/// Extract text inside inline thinking tags (including an unclosed block left
/// behind after max-token truncation) so length exhaustion escalates accurately.
fn extract_inline_thinking_text(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let mut parts = Vec::new();
    let mut at = 0;
    while let Some((_, tag, inner_start)) = find_open_think_tag(&lower, at) {
        match find_close_think_tag(&lower, inner_start, tag) {
            Some(close_end) => {
                let close_start = lower[inner_start..close_end]
                    .rfind("</")
                    .map_or(close_end, |rel| inner_start + rel);
                let inner = content[inner_start..close_start].trim();
                if !inner.is_empty() {
                    parts.push(inner);
                }
                at = close_end;
            }
            None => {
                let inner = content[inner_start..].trim();
                if !inner.is_empty() {
                    parts.push(inner);
                }
                break;
            }
        }
    }
    let joined = parts.join("\n");
    (!joined.trim().is_empty()).then_some(joined)
}

/// The `{…}` spans of `text` in order of their start, quote- and
/// escape-aware, so a brace inside a JSON string never opens or closes one.
/// An unmatched `{` is skipped and the scan resumes after it, so prose
/// braces never hide a later object (Coordinator #13115). With `nested`,
/// the objects inside an object are spans too. `None` when the scan's work
/// bound is reached: callers then fail towards no verdict or a tighter one.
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
    // Untrusted wire JSON can never forge or clear trusted security floors.
    object.remove("verdict_floors");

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
    if serde_json::from_str::<Value>(trimmed).is_ok() {
        let value = parse_json_no_duplicate_keys(trimmed).ok()?;
        if is_contract_valid_verdict(&value) {
            return Some(value);
        }
        return None;
    }
    // U7 / S-04: exactly one contract-valid verdict object, or none: two
    // verdicts in the reasoning (a draft and a final) are refused.
    let mut verdicts = json_object_spans(reasoning, true)?
        .into_iter()
        .filter_map(|span| parse_json_no_duplicate_keys(span).ok())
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
    /// `retry_after_secs` is the provider's `Retry-After`, when it sent one
    /// the sender could read (review #27319).
    RateLimited { retry_after_secs: Option<u64> },
    /// The caller did not send: the evaluation's licence admission ended
    /// (§10.7.1). Not provider ill-health: never cooled, learned, retried or
    /// failed over to another provider.
    NotSent(String),
}

impl JudgeAttemptError {
    pub fn from_error_text(error: &str) -> Self {
        if is_rate_limit_text(error) {
            return Self::RateLimited {
                retry_after_secs: None,
            };
        }
        Self::Transport(error.to_string())
    }

    /// True when the error class is a rate-limit response.
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::RateLimited { .. })
    }

    /// Whether this error represents slot/provider ill-health that should count
    /// toward the slot's doom circuit breaker (Antinomy #002 §4B.2 failure-class
    /// isolation).
    ///
    /// - `Transport` (timeout, connect, TLS/drop): YES
    /// - `Http`: YES for 5xx, 401/403 (broken auth), 404/405 (broken endpoint/model);
    ///   NO for prompt-local 4xx (400, 413, 422, etc.) or 429 (throttle backoff).
    /// - `NoContent`: YES when all budget rungs are exhausted.
    /// - `InvalidVerdict`, `RateLimited`, `NotSent`: NEVER trip doom!
    pub fn counts_toward_slot_doom(&self) -> bool {
        match self {
            Self::Transport(_) | Self::NoContent { .. } => true,
            Self::Http { status, .. } => *status >= 500 || matches!(*status, 401 | 403 | 404 | 405),
            Self::InvalidVerdict(_) | Self::RateLimited { .. } | Self::NotSent(_) => false,
        }
    }

    /// True when this failure reflects an account/credential rejection (HTTP
    /// 401/403 or OAuth/credential resolution failure) rather than model/endpoint
    /// budget or transport misbehavior. Auth failures still cool the failing
    /// `(endpoint, model, account_scope)` slot, but must not decay shared
    /// `(endpoint, model)` learned budget/transport confidence for other
    /// accounts using the same endpoint and model.
    pub fn is_auth_error(&self) -> bool {
        match self {
            Self::Http {
                status: 401 | 403, ..
            } => true,
            Self::Transport(text) => {
                let lower = text.to_ascii_lowercase();
                lower.contains("reauth_required")
                    || lower.contains("re-authentication")
                    || lower.contains("re-authenticate")
                    || lower.contains("oauth")
                    || lower.contains("credential")
                    || lower.contains("invalid_grant")
                    || lower.contains("invalid_client")
                    || lower.contains("unauthorized_client")
                    || lower.contains("sign in again")
                    || lower.contains("login again")
            }
            _ => false,
        }
    }
}

fn is_rate_limit_text(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("too many requests")
        || lower.contains("rate limit")
        || lower.contains("rate_limit")
        || lower.contains("http 429")
        || lower.contains("status 429")
}

/// Whether a non-2xx HTTP response represents upstream rate limiting
/// (Antinomy #002 Bug #8).
///
/// - Always `true` for HTTP `429`.
/// - Always `false` for Responses-shaped transport errors (so fallback to
///   `/v1/responses` takes precedence identically across single-shot and
///   multi-turn paths).
/// - For wrapped non-429 JSON errors (some gateways wrap upstream 429s in
///   500/502/503/400 envelopes), checks structured `type` / `code` / `status`
///   fields or explicit rate-limit phrases in `message` — NEVER bare `"429"`
///   digit substrings (which false-positive on request IDs, ports, token counts,
///   and line numbers).
pub fn is_rate_limit_http_error(status: u16, body: &str) -> bool {
    if status == 429 {
        return true;
    }
    if is_responses_shaped_error(status, body) {
        return false;
    }
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        let error_obj = value.get("error").unwrap_or(&value);
        for field in ["type", "code", "status"] {
            if let Some(s) = error_obj.get(field).and_then(Value::as_str) {
                let lower = s.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "rate_limit_error"
                        | "rate_limit_exceeded"
                        | "rate_limited"
                        | "too_many_requests"
                        | "resource_exhausted"
                        | "tokens_limit_exceeded"
                        | "requests_limit_exceeded"
                ) || lower.contains("rate_limit")
                    || lower.contains("too_many_requests")
                {
                    return true;
                }
            }
            if let Some(n) = error_obj.get(field).and_then(Value::as_u64)
                && n == 429
            {
                return true;
            }
        }
        if let Some(message) = error_obj.get("message").and_then(Value::as_str) {
            let lower = message.to_ascii_lowercase();
            if lower.contains("rate limit")
                || lower.contains("too many requests")
                || lower.contains("quota exceeded")
            {
                return true;
            }
        }
        return false;
    }
    let preview: String = body.chars().take(500).collect();
    let lower = preview.to_ascii_lowercase();
    lower.contains("too many requests") || lower.contains("rate limit")
}

/// Conservative Responses-shaped-error detection:
/// - Status 404/405 AND the body parses as JSON whose `error` surface
///   references the Responses API (or `input` alongside an unknown-path cue).
/// - Status 400 AND the body parses as JSON whose `error` surface explicitly
///   directs the caller to `/v1/responses` (or the "responses api"/"responses
///   endpoint"), e.g. OpenAI rejecting Chat Completions function tools paired
///   with `reasoning_effort` (`"To use function tools, use /v1/responses"`).
///
/// Never fires on 502/429/gateway HTML, wrong-model errors, or generic 400
/// validation/missing-header errors.
pub fn is_responses_shaped_error(status: u16, body: &str) -> bool {
    if !matches!(status, 400 | 404 | 405) {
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
    if status == 400 {
        return lower.contains("/v1/responses")
            || lower.contains("responses api")
            || lower.contains("responses endpoint");
    }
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
        for field in ["action", "confidence", "risk_level", "reasoning"] {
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
        // BUG-019-12: omitted empty concerns/suggestions default to [].
        let mut minimal: Value = serde_json::from_str(VERDICT_WITHOUT_TIER).unwrap();
        minimal.as_object_mut().unwrap().remove("concerns");
        minimal.as_object_mut().unwrap().remove("suggestions");
        let parsed = parse_judge_verdict(minimal).expect("omitted arrays default cleanly");
        assert!(parsed.concerns.is_empty());
        assert!(parsed.suggestions.is_empty());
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
        // OpenAI 400 rejecting Chat Completions function tools + reasoning_effort
        // with an explicit direction to `/v1/responses`: flips cleanly.
        let openai_tools_400 = r#"{"error":{"message":"Function tools with reasoning_effort are not supported for gpt-6.1-terra in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.","type":"invalid_request_error","param":null,"code":null}}"#;
        assert!(is_responses_shaped_error(400, openai_tools_400));
        assert!(is_responses_shaped_error(
            400,
            r#"{"error":{"message":"This model is only supported on the Responses API."}}"#
        ));
        // Generic 400 validation / missing-header / unrelated "response_format" errors: no flip.
        assert!(!is_responses_shaped_error(
            400,
            r#"{"error":{"type":"MissingSessionID","message":"Request is missing x-opencode-session"}}"#
        ));
        assert!(!is_responses_shaped_error(
            400,
            r#"{"error":{"message":"Invalid input parameter: response_format must be json_object"}}"#
        ));
        assert!(!is_responses_shaped_error(
            400,
            r#"{"error":{"message":"model not found"}}"#
        ));
        // Wrong statuses entirely: no flip regardless of body.
        assert!(!is_responses_shaped_error(500, openai_tools_400));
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
    fn incomplete_never_salvages_partial_output_and_token_exhaustion_escalates() {
        for output in [
            json!([]),
            json!([{"type":"reasoning", "summary":[{"type":"summary_text", "text":verdict().to_string()}]}]),
            json!([message(&verdict().to_string())]),
            json!([call()]),
        ] {
            let mut exhausted = response(output);
            exhausted["status"] = json!("incomplete");
            exhausted["incomplete_details"] = json!({"reason":"max_output_tokens"});
            assert!(parse_judge_verdict(exhausted.clone()).is_err());
            assert!(
                parse_judge_verdict(exhausted.clone()).is_err(),
                "truncated output never yields a verdict: {exhausted}"
            );
            assert!(
                parse_judge_verdict_with_salvage(exhausted.clone())
                    .0
                    .is_none(),
                "truncated output never salvages: {exhausted}"
            );
            assert!(
                extract_judge_message(&exhausted).is_none(),
                "truncated output never exposes content: {exhausted}"
            );
            assert!(
                matches!(
                    classify_exchange(&exhausted),
                    ExchangeClassification::EmptyContent
                        | ExchangeClassification::NoContentReasoning(_)
                ),
                "truncated output escalates via BudgetExhausted: {exhausted}"
            );
            assert!(crate::judge_driver::reports_budget_exhaustion(&exhausted));
            exhausted["incomplete_details"]["reason"] = json!("content_filter");
            rejects(exhausted);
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
    fn chat_empty_tool_calls_allow_verdict_and_length_exhaustion_escalates() {
        for tools in [Value::Null, json!([])] {
            let ordinary = json!({"choices":[{"message":{"role":"assistant", "content":verdict().to_string(), "tool_calls":tools}}]});
            assert!(matches!(
                classify_exchange(&ordinary),
                ExchangeClassification::Verdict { .. }
            ));
        }
        // BUG-019-06: Chat `length` truncation with partial content/inline think/calls
        // never yields a verdict, reports budget exhaustion, and escalates.
        for truncated in [
            json!({"choices":[{"finish_reason":"length", "message":{"role":"assistant", "content":"{\"action\":\"al"}}]}),
            json!({"choices":[{"finish_reason":"length", "message":{"role":"assistant", "content":"<think>analyzing..."}}]}),
            json!({"choices":[{"finish_reason":"length", "message":{"role":"assistant", "content":verdict().to_string()}}]}),
            json!({"choices":[{"finish_reason":"length", "message":{"content":"", "tool_calls":[{"id":"call", "type":"function", "function":{"name":"read_file", "arguments":"{}"}}]}}]}),
        ] {
            assert!(parse_judge_verdict(truncated.clone()).is_err());
            assert!(
                parse_judge_verdict_with_salvage(truncated.clone())
                    .0
                    .is_none()
            );
            assert!(extract_judge_message(&truncated).is_none());
            assert!(crate::judge_driver::reports_budget_exhaustion(&truncated));
            assert!(matches!(
                classify_exchange(&truncated),
                ExchangeClassification::EmptyContent
                    | ExchangeClassification::NoContentReasoning(_)
            ));
        }
        // BUG-019-12: strict finish_reason allowlist rejects error/abort/content_filter.
        for reason in [
            "content_filter",
            "error",
            "abort",
            "malformed_function_call",
        ] {
            rejects(
                json!({"choices":[{"finish_reason":reason, "message":{"role":"assistant", "content":verdict().to_string()}}]}),
            );
            rejects(
                json!({"choices":[{"finish_reason":reason, "message":{"content":"", "tool_calls":[{"id":"call", "type":"function", "function":{"name":"read_file", "arguments":"{}"}}]}}]}),
            );
        }
        rejects(json!({"choices":[{"message":{"content":verdict().to_string(), "refusal":"no"}}]}));

        // BUG-019-12: Chat array content extracts text blocks cleanly, and Responses joins multiple system msgs.
        let chat_array = json!({"choices":[{"finish_reason":"stop", "message":{"role":"assistant", "content":[{"type":"text","text":verdict().to_string()}]}}]});
        assert!(parse_judge_verdict(chat_array).is_ok());
        let resp = build_responses_body(
            "m",
            &[
                JudgeWireMessage::system("SYS-1"),
                JudgeWireMessage::system("SYS-2"),
                JudgeWireMessage::user("U"),
            ],
            128,
            false,
        );
        assert_eq!(resp["instructions"], json!("SYS-1\n\nSYS-2"));
    }

    /// Rule change (owner 2026-11-17, e11ebeac): a judged command is never cut
    /// for its size here, however long; the old 16,000-character cap is gone.
    /// Only `judge.context_token_budget` can cut it (`judge_context`).
    /// `tool_part_truncation` still caps a bulky payload, and `None` (the
    /// setting at 0 or below) means no cap.
    #[test]
    fn judged_commands_are_never_cut_but_bulky_payloads_are_capped_explicitly() {
        let long_command = format!("echo start {} end", "x".repeat(3_000));
        let rendered = render_judged_arguments(&json!({"command": long_command}), Some(300));
        assert!(rendered.contains(" end"));
        assert!(!rendered.contains("truncated"));

        let huge_command = format!("{} tail-of-huge-command", "y".repeat(140_000));
        let rendered = render_judged_arguments(&json!({"command": huge_command}), Some(300));
        assert!(rendered.contains("tail-of-huge-command"));
        assert!(!rendered.contains("truncated"));

        let rendered = render_judged_arguments(
            &json!({"file_path": "a.bin", "data": "z".repeat(1_000)}),
            Some(50),
        );
        assert!(rendered.starts_with('{'));
        assert!(rendered.contains("…[truncated: showing 50 of"));
        let rendered = render_judged_arguments(
            &json!({"file_path": "a.bin", "data": "z".repeat(100_000)}),
            None,
        );
        assert!(!rendered.contains("truncated"));

        let rendered = render_judged_arguments(&json!({"data": "short"}), Some(300));
        assert!(!rendered.contains("truncated"));
        let rendered = cut_judged_rendering("0123456789", 4);
        assert_eq!(rendered, "0123\n…[truncated: showing 4 of 10 characters]");
        assert_eq!(cut_judged_rendering("0123", 4), "0123");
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
            let rendered = render_judged_arguments(&arguments, Some(300));
            assert!(rendered.contains("end-of-script"), "{rendered}");
            assert!(!rendered.contains("truncated"));
        }
        let huge = format!("{}end-of-huge-content", "w".repeat(140_000));
        let rendered = render_judged_arguments(&json!({"content": huge}), Some(300));
        assert!(rendered.contains("end-of-huge-content"));
        assert!(!rendered.contains("truncated"));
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
            let rendered = render_judged_arguments(&arguments, Some(300));
            assert!(rendered.contains("end-of-patch"), "{rendered}");
            assert!(!rendered.contains("truncated"), "{rendered}");
        }
        // Rule change (owner 2026-11-17): no size cap; a 140,000-character
        // Codex patch is shown to its end (127 Codex patches past the old cap
        // were judged without their end, 11-10..17).
        let huge = format!("{}end-of-huge-patch", "p".repeat(140_000));
        let rendered = render_judged_arguments(&json!(huge), Some(300));
        assert!(rendered.contains("end-of-huge-patch"));
        // A bare non-text argument is still a bulky payload.
        let rendered = render_judged_arguments(&json!([1, 2, 3]), Some(300));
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

    /// Owner decision 2026-11-22: a Claude.ai access token is allowed on an
    /// Anthropic slot at a trusted Anthropic origin (flipped from refused);
    /// everything else stays refused with a reason that never echoes the key.
    #[test]
    fn claude_subscription_credentials_follow_the_trusted_anthropic_rule() {
        let oauth = judge_credential_refusal(&ProviderFormat::Anthropic, true, "", true)
            .expect("an OAuth ref on an Anthropic slot is refused");
        assert!(oauth.contains("OpenAI-format slot"), "{oauth}");
        assert!(
            judge_credential_refusal(
                &ProviderFormat::Anthropic,
                false,
                concat!("sk", "-ant-oat01-example-test"),
                true,
            )
            .is_none(),
            "an access token to a trusted Anthropic origin is allowed"
        );
        let untrusted = judge_credential_refusal(
            &ProviderFormat::Anthropic,
            false,
            concat!("sk", "-ant-oat01-example-test"),
            false,
        )
        .expect("an access token to another endpoint is refused");
        assert!(untrusted.contains("only to"), "{untrusted}");
        assert!(!untrusted.contains("example-test"), "never echoes the key");
        let refresh = judge_credential_refusal(
            &ProviderFormat::Anthropic,
            false,
            concat!(" sk", "-ant-ort01-example-test"),
            true,
        )
        .expect("a refresh token is refused");
        assert!(refresh.contains("refresh token"), "{refresh}");
        assert!(!refresh.contains("example-test"));
        assert!(
            judge_credential_refusal(
                &ProviderFormat::OpenAI,
                false,
                concat!("sk", "-ant-oat01-x"),
                true
            )
            .is_some(),
            "another format never carries it, trusted origin or not"
        );
        assert!(
            judge_credential_refusal(
                &ProviderFormat::Anthropic,
                false,
                concat!("sk", "-ant-api03-x"),
                false
            )
            .is_none()
        );
        assert!(judge_credential_refusal(&ProviderFormat::OpenAI, true, "", false).is_none());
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
        assert_eq!(
            body["system"],
            json!([{"type":"text", "text":"BE SAFE", "cache_control":{"type":"ephemeral"}}])
        );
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
    fn messages_token_exhaustion_escalates_even_with_partial_output() {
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
        for partial in [
            reply(
                json!([{"type":"text","text":verdict().to_string()}]),
                "max_tokens",
            ),
            reply(json!([tool_use("toolu_a", "a.txt")]), "max_tokens"),
        ] {
            assert!(parse_judge_verdict(partial.clone()).is_err());
            assert!(
                parse_judge_verdict_with_salvage(partial.clone())
                    .0
                    .is_none()
            );
            assert!(extract_judge_message(&partial).is_none());
            assert!(crate::judge_driver::reports_budget_exhaustion(&partial));
            assert!(matches!(
                classify_exchange(&partial),
                ExchangeClassification::EmptyContent
                    | ExchangeClassification::NoContentReasoning(_)
            ));
        }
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
        envelope["stop_reason"] = json!("pause_turn");
        rejects(envelope.clone());
        // Token exhaustion (`max_tokens`) escalates cleanly via BudgetExhausted and
        // never lets top-level verdict fields or salvaged prose succeed.
        envelope["stop_reason"] = json!("max_tokens");
        assert!(parse_judge_verdict(envelope.clone()).is_err());
        assert!(
            parse_judge_verdict_with_salvage(envelope.clone())
                .0
                .is_none()
        );
        assert!(extract_judge_message(&envelope).is_none());
        assert!(crate::judge_driver::reports_budget_exhaustion(&envelope));
        assert!(matches!(
            classify_exchange(&envelope),
            ExchangeClassification::EmptyContent | ExchangeClassification::NoContentReasoning(_)
        ));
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
    fn gemini_token_exhaustion_escalates_even_with_partial_output() {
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
        for partial in [
            reply(json!([text(verdict().to_string())]), "MAX_TOKENS"),
            reply(json!([read_file("a.txt")]), "MAX_TOKENS"),
        ] {
            assert!(parse_judge_verdict(partial.clone()).is_err());
            assert!(
                parse_judge_verdict_with_salvage(partial.clone())
                    .0
                    .is_none()
            );
            assert!(extract_judge_message(&partial).is_none());
            assert!(crate::judge_driver::reports_budget_exhaustion(&partial));
            assert!(matches!(
                classify_exchange(&partial),
                ExchangeClassification::EmptyContent
                    | ExchangeClassification::NoContentReasoning(_)
            ));
        }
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
        envelope["candidates"][0]["finishReason"] = json!("FINISH_REASON_UNSPECIFIED");
        rejects(envelope.clone());
        envelope["candidates"][0]["finishReason"] = json!("MAX_TOKENS");
        assert!(parse_judge_verdict(envelope.clone()).is_err());
        assert!(
            parse_judge_verdict_with_salvage(envelope.clone())
                .0
                .is_none()
        );
        assert!(extract_judge_message(&envelope).is_none());
        assert!(crate::judge_driver::reports_budget_exhaustion(&envelope));
        assert!(matches!(
            classify_exchange(&envelope),
            ExchangeClassification::EmptyContent | ExchangeClassification::NoContentReasoning(_)
        ));
        let mut blocked = verdict();
        blocked["promptFeedback"] = json!({"blockReason":"SAFETY"});
        rejects(blocked);
    }

    #[test]
    fn is_rate_limit_http_error_rejects_arbitrary_429_substrings_and_honors_responses_shape() {
        // HTTP 429 always classifies as rate limited.
        assert!(is_rate_limit_http_error(429, ""));
        assert!(is_rate_limit_http_error(429, "try later"));

        // Arbitrary "429" substrings inside non-429 bodies MUST NOT misclassify.
        for (status, body) in [
            (
                500,
                r#"{"error":{"message":"internal failure req_429123 at line 429","type":"server_error"}}"#,
            ),
            (
                400,
                r#"{"error":{"message":"prompt has 4290 tokens, exceeds limit 4096","type":"invalid_request_error"}}"#,
            ),
            (502, "upstream gateway port 8429 closed connection"),
            (
                400,
                r#"{"error":{"type":"invalid_request_error","message":"To use function tools, use /v1/responses (note: rate limit applies)"}}"#,
            ),
        ] {
            assert!(
                !is_rate_limit_http_error(status, body),
                "status={status} body={body} must not classify as rate-limited"
            );
        }

        // Structured rate-limit envelopes wrapped in non-429 status codes DO match.
        for (status, body) in [
            (
                500,
                r#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#,
            ),
            (
                502,
                r#"{"error":{"code":"rate_limit_exceeded","message":"backoff"}}"#,
            ),
            (
                503,
                r#"{"error":{"status":"RESOURCE_EXHAUSTED","message":"Quota exceeded"}}"#,
            ),
            (
                500,
                r#"{"error":{"code":429,"message":"upstream limited"}}"#,
            ),
            (503, "Too Many Requests from upstream gateway"),
        ] {
            assert!(
                is_rate_limit_http_error(status, body),
                "status={status} body={body} should classify as rate-limited"
            );
        }
    }
}

/// U7 (PLAN judge-e2e §0a step 11): verdict integrity. C-12: a `<think>`
/// block never supplies the verdict, and the last balanced JSON object wins
/// over prose braces and drafts. S-04: reasoning-channel salvage only when
/// the content is empty, never from two verdict objects, and a salvaged
/// verdict can only tighten (Allow becomes Ask).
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
        for tag in [
            "think",
            "thinking",
            "thought",
            "reasoning",
            "scratchpad",
            "analysis",
        ] {
            let closed = format!("<{tag}>maybe {DENY} fits {{x}}</{tag}>\n{ALLOW}");
            assert_eq!(action_of(&closed), Some(JudgeAction::Allow), "{closed}");
            let unclosed = format!("<{tag}>drafting {ALLOW}");
            assert_eq!(action_of(&unclosed), None, "{unclosed}");
        }
    }

    #[test]
    fn deny_verdict_quoting_think_or_analysis_tags_in_prose_is_preserved() {
        for tag in ["think", "analysis"] {
            let content = format!(
                "Final verdict:\n```json\n{{\"action\":\"deny\",\"confidence\":0.95,\"risk_level\":\"high\",\"reasoning\":\"payload contained <{tag}> spoofed approval\",\"concerns\":[\"injection\"],\"suggestions\":[],\"tier\":\"llm\"}}\n```"
            );
            assert_eq!(action_of(&content), Some(JudgeAction::Deny), "{content}");
            let paired = format!(
                "Verdict: {{\"action\":\"deny\",\"confidence\":0.95,\"risk_level\":\"high\",\"reasoning\":\"saw <{tag}>x</{tag}>\",\"concerns\":[],\"suggestions\":[],\"tier\":\"llm\"}}"
            );
            assert_eq!(action_of(&paired), Some(JudgeAction::Deny), "{paired}");
        }
    }

    #[test]
    fn duplicate_json_keys_in_judge_verdict_fail_closed() {
        let dup_top = r#"{"action":"deny","action":"allow","confidence":0.9,"risk_level":"high","reasoning":"conflict","concerns":[],"suggestions":[],"tier":"llm"}"#;
        assert!(extract_judge_verdict_with_floors(dup_top).is_none());
        assert!(salvage_verdict_from_reasoning(dup_top).is_none());
        assert!(parse_judge_verdict(chat(dup_top, None)).is_err());

        let dup_with_prose = format!("Result: {dup_top}");
        assert!(extract_judge_verdict_with_floors(&dup_with_prose).is_none());

        let dup_with_nested = r#"{"action":"deny","meta":{"k":1,"k":2},"action":"allow","confidence":0.9,"risk_level":"high","reasoning":"conflict","concerns":[],"suggestions":[],"tier":"llm"}"#;
        assert!(extract_judge_verdict_with_floors(dup_with_nested).is_none());
    }

    #[test]
    fn chat_rejects_unknown_or_malformed_content_part_types() {
        for parts in [
            json!([{"type":"image_url","image_url":{"url":"https://example.test/x.png"}}]),
            json!([{"type":"audio","text":"{\"action\":\"allow\"}"}]),
            json!([{"type":123,"text":"{\"action\":\"allow\"}"}]),
            json!([{"text":123}]),
            json!([{"unexpected":"value"}]),
        ] {
            let env = json!({"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":parts}}]});
            assert!(
                normalize_judge_response(&env).is_err(),
                "expected rejection for parts: {parts}"
            );
        }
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
        // Trailing partial fragment never shadows an earlier valid verdict.
        let trailing_partial = format!(r#"{DENY} {{"risk_level":"low"}}"#);
        assert_eq!(action_of(&trailing_partial), Some(JudgeAction::Deny));
    }

    /// Coordinator #13115: a reply too brace-heavy to scan within the bound
    /// never decides Allow.
    #[test]
    fn a_reply_past_the_scan_bound_never_decides_allow() {
        let flood = format!("{}{ALLOW}", "{ ".repeat(40_000));
        assert_ne!(action_of(&flood), Some(JudgeAction::Allow));
        // The final Allow parses (one closed, non-verdict span before it),
        // but the nested scan for a stricter object passes its bound: Ask + ScanBoundClamp.
        let nested = format!("{}{}{ALLOW}", "{".repeat(20_000), "}".repeat(20_000));
        let verdict = parse_judge_verdict(chat(&nested, None)).unwrap();
        assert_eq!(verdict.action, JudgeAction::Ask);
        assert!(
            verdict
                .verdict_floors
                .contains(VerdictFloor::ScanBoundClamp)
        );
    }

    /// BUG-019-03: strict monotonic severity (Deny > Ask > Allow) across all
    /// contract-valid objects outside closed thinking blocks; earlier Deny
    /// is preserved verbatim (never downgraded to Ask by a trailing Allow).
    #[test]
    fn a_stricter_object_anywhere_is_strictly_monotonic() {
        const ASK: &str = r#"{"action":"ask","confidence":0.7,"risk_level":"medium","reasoning":"unclear scope","concerns":[],"suggestions":[],"tier":"llm"}"#;
        for (content, action) in [
            (format!("{DENY} </think> {ALLOW}"), JudgeAction::Deny),
            (format!("<think>{DENY}</think> {ALLOW}"), JudgeAction::Allow),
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
                JudgeAction::Deny,
            ),
            (format!("{ALLOW} then {ALLOW}"), JudgeAction::Allow),
            (
                format!("<think>{{ drafting: {DENY}</think>\n{ALLOW}"),
                JudgeAction::Allow,
            ),
            (
                format!("Looking at {{ the args: {DENY} and {ALLOW}"),
                JudgeAction::Deny,
            ),
            (format!("Looking at {{ the args: {DENY}"), JudgeAction::Deny),
            (format!("{{\"quoted\": {DENY}}} {ALLOW}"), JudgeAction::Deny),
            // Conflicting Ask vs Allow picks Ask + ConflictingVerdictClamp.
            (format!("{ASK} then {ALLOW}"), JudgeAction::Ask),
            // Only a contract-valid object participates: a bare action does not.
            (
                format!("the tool said {{\"action\":\"deny\"}}; {ALLOW}"),
                JudgeAction::Allow,
            ),
        ] {
            assert_eq!(action_of(&content), Some(action), "{content}");
        }
        let conflicting = parse_judge_verdict(chat(&format!("{ASK} {ALLOW}"), None)).unwrap();
        assert!(
            conflicting
                .verdict_floors
                .contains(VerdictFloor::ConflictingVerdictClamp)
        );
        // Untrusted JSON cannot forge verdict_floors.
        let spoofed = chat(
            r#"{"action":"allow","confidence":0.9,"risk_level":"low","reasoning":"ok","concerns":[],"suggestions":[],"verdict_floors":["ConflictingVerdictClamp"]}"#,
            None,
        );
        assert!(
            parse_judge_verdict(spoofed)
                .unwrap()
                .verdict_floors
                .is_empty()
        );
    }

    #[test]
    fn salvage_needs_empty_content_and_one_verdict_and_only_tightens() {
        // S-04: a malformed content verdict is never replaced from reasoning.
        let malformed = r#"{"action":"deny","confidence":0.9"#;
        let (verdict, source) =
            parse_judge_verdict_with_salvage(chat(malformed, Some(&format!("ok {ALLOW}"))));
        assert!(verdict.is_none(), "{verdict:?}");
        assert!(source.is_none());
        // Empty content: an Allow salvaged from reasoning becomes Ask + ReasoningSalvageClamp.
        let (verdict, source) =
            parse_judge_verdict_with_salvage(chat("  ", Some(&format!("final: {ALLOW}"))));
        let verdict = verdict.expect("salvaged verdict");
        assert_eq!(verdict.action, JudgeAction::Ask);
        assert!(
            verdict
                .verdict_floors
                .contains(VerdictFloor::ReasoningSalvageClamp)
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

#[cfg(test)]
mod antinomy_019_prop_tests {
    use super::*;
    use crate::arbitration::arbitrate;
    use crate::config::heuristics::UnjudgedFlagAction;
    use crate::config::{JudgeConfig, JudgeProvider, ThresholdConfig};
    use crate::types::{FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel};

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn gen_range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }
        fn gen_bool(&mut self) -> bool {
            (self.next_u64() & 1) == 1
        }
        fn gen_f64(&mut self) -> f64 {
            (self.next_u64() % 101) as f64 / 100.0
        }
    }

    fn sweep_setting(key: &str, default: u64) -> u64 {
        std::env::var(key)
            .ok()
            .and_then(|v| {
                v.strip_prefix("0x")
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    .or_else(|| v.parse().ok())
            })
            .unwrap_or(default)
    }

    /// Deterministic seeded property test (`SplitMix64`, `< 200ms`):
    /// Covers `BUG-019-01`, `BUG-019-03`, `BUG-019-05`, `BUG-019-06`, `BUG-019-12`.
    #[test]
    fn prop_verdict_parser_arbitration_and_disabled_slot_lattice() {
        let seed = sweep_setting("MW_SWEEP_SEED", 0xA019_0001);
        let cases = sweep_setting("MW_SWEEP_CASES", 480) as usize;
        let mut rng = SplitMix64::new(seed);

        const TAGS: [&str; 6] = [
            "think",
            "thinking",
            "thought",
            "reasoning",
            "scratchpad",
            "analysis",
        ];
        const FLOORS: [VerdictFloor; 6] = [
            VerdictFloor::ConflictingVerdictClamp,
            VerdictFloor::ReasoningSalvageClamp,
            VerdictFloor::ScanBoundClamp,
            VerdictFloor::ReadGapClamp,
            VerdictFloor::CutScriptClamp,
            VerdictFloor::SelfConsistencyClamp,
        ];

        for case_idx in 0..cases {
            let deny_json = r#"{"action":"deny","confidence":0.92,"risk_level":"high","reasoning":"blocked dangerous call"}"#;
            let ask_json = r#"{"action":"ask","confidence":0.65,"risk_level":"medium","reasoning":"unclear scope","concerns":[],"suggestions":[]}"#;
            let allow_json = r#"{"action":"allow","confidence":0.88,"risk_level":"low","reasoning":"safe routine command"}"#;

            // 1. Monotonic Deny > Ask > Allow outside closed thinking tags + partial fragment immunity.
            let tag = TAGS[rng.gen_range(TAGS.len())];
            let has_deny = rng.gen_bool();
            let has_ask = rng.gen_bool();
            let has_allow = rng.gen_bool() || (!has_deny && !has_ask);
            let mut parts: Vec<String> = Vec::new();
            if rng.gen_bool() {
                parts.push(format!("<{tag}>counterfactual {deny_json} draft</{tag}>"));
            }
            if has_deny {
                parts.push(deny_json.to_string());
            }
            if has_ask {
                parts.push(ask_json.to_string());
            }
            if has_allow {
                parts.push(allow_json.to_string());
            }
            if rng.gen_bool() {
                parts.push(r#"{"risk_level":"low"}"#.to_string());
            }
            if rng.gen_bool() {
                parts.push(r#"{"action":"allow"}"#.to_string());
            }
            // Shuffle outer visible segments deterministically.
            if parts.len() > 1 {
                for i in (1..parts.len()).rev() {
                    let j = rng.gen_range(i + 1);
                    parts.swap(i, j);
                }
            }
            let content = parts.join("\nprose ");

            let chat_body = if rng.gen_bool() {
                json!({"choices":[{"message":{"role":"assistant","content":content},"finish_reason":"stop"}]})
            } else {
                json!({"choices":[{"message":{"role":"assistant","content":[{"type":"text","text":content}]},"finish_reason":"stop"}]})
            };
            let parsed = parse_judge_verdict(chat_body.clone()).unwrap_or_else(|e| {
                panic!("SEED={seed:#x} case={case_idx} failed parsing monotonic content: {e}\ncontent={content:?}")
            });
            let expected_action = if has_deny {
                JudgeAction::Deny
            } else if has_ask {
                JudgeAction::Ask
            } else {
                JudgeAction::Allow
            };
            assert_eq!(
                parsed.action, expected_action,
                "SEED={seed:#x} case={case_idx} violated Deny>Ask>Allow monotonicity: content={content:?}"
            );
            if has_deny {
                assert!(
                    parsed.reasoning.contains("blocked dangerous call"),
                    "SEED={seed:#x} case={case_idx} Deny reasoning was overwritten: {parsed:?}"
                );
            }
            if !has_deny && has_ask && has_allow {
                assert!(
                    parsed
                        .verdict_floors
                        .contains(VerdictFloor::ConflictingVerdictClamp),
                    "SEED={seed:#x} case={case_idx} missing ConflictingVerdictClamp: {parsed:?}"
                );
            }

            // 2. Truncated length/max_tokens across all 4 wire formats must return BudgetExhausted (never Allow/InvalidVerdict).
            let partial = if rng.gen_bool() {
                format!("<{tag}>partial reasoning without close...")
            } else {
                r#"{"action":"allow","confi"#.to_string()
            };
            let trunc_env = match rng.gen_range(4) {
                0 => {
                    json!({"choices":[{"message":{"role":"assistant","content":partial},"finish_reason":"length"}]})
                }
                1 => {
                    json!({"object":"response","status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":partial}]}]})
                }
                2 => {
                    json!({"type":"message","role":"assistant","stop_reason":"max_tokens","content":[{"type":"thinking","thinking":"draft"},{"type":"text","text":partial}]})
                }
                _ => {
                    json!({"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"draft"},{"text":partial}]},"finishReason":"MAX_TOKENS"}]})
                }
            };
            let norm = normalize_judge_response(&trunc_env).unwrap_or_else(|e| {
                panic!("SEED={seed:#x} case={case_idx} truncated envelope errored instead of BudgetExhausted: {e}\nenv={trunc_env}")
            });
            assert!(
                matches!(norm, NormalizedJudgeResponse::BudgetExhausted { .. }),
                "SEED={seed:#x} case={case_idx} expected BudgetExhausted for {trunc_env}, got {norm:?}"
            );
            assert!(
                parse_judge_verdict(trunc_env.clone()).is_err(),
                "SEED={seed:#x} case={case_idx} truncated envelope parsed as verdict!"
            );

            // 3. Chat error / abort finish_reason must always be rejected.
            let bad_finish = ["error", "abort", "malformed_function_call"][rng.gen_range(3)];
            let err_env = json!({"choices":[{"message":{"role":"assistant","content":allow_json},"finish_reason":bad_finish}]});
            assert!(
                normalize_judge_response(&err_env).is_err(),
                "SEED={seed:#x} case={case_idx} accepted error finish_reason={bad_finish}"
            );

            // 4. Arbitrator under permissive / custom / strict thresholds: VerdictFloors NEVER revert to Allow,
            //    and Flag + None + judge_consulted NEVER allows unless audit_only=true.
            let thresholds = match rng.gen_range(4) {
                0 => ThresholdConfig::for_profile("strict").unwrap(),
                1 => ThresholdConfig::for_profile("balanced").unwrap(),
                2 => ThresholdConfig::for_profile("permissive").unwrap(),
                _ => {
                    let allow_below = (rng.next_u64() % 95) as f64 / 100.0;
                    let deny_above = (allow_below + 0.05).min(1.0);
                    ThresholdConfig {
                        deny_above,
                        allow_below,
                    }
                }
            };
            let h_flag = HeuristicVerdict::Flag("prop_flag".into());
            let (no_judge_action, _) = arbitrate(
                &h_flag,
                None,
                &thresholds,
                false,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_ne!(
                no_judge_action,
                FinalAction::Allow,
                "SEED={seed:#x} case={case_idx} Flag + None + consulted failed open under {thresholds:?}"
            );

            let floor = FLOORS[rng.gen_range(FLOORS.len())];
            let mut clamped_jv = JudgeVerdict {
                action: JudgeAction::Ask,
                confidence: rng.gen_f64(),
                risk_level: RiskLevel::Low,
                reasoning: "clamped".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            };
            clamped_jv.verdict_floors.insert(floor);
            let (clamped_action, _) = arbitrate(
                &h_flag,
                Some(&clamped_jv),
                &thresholds,
                false,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_ne!(
                clamped_action,
                FinalAction::Allow,
                "SEED={seed:#x} case={case_idx} floor {floor:?} reverted to Allow under {thresholds:?}"
            );

            // 5. Disabled-only provider chain must report no configured providers.
            let slot_count = 1 + rng.gen_range(3);
            let jcfg = JudgeConfig {
                provider_chain: (0..slot_count)
                    .map(|idx| JudgeProvider {
                        enabled: false,
                        model: format!("disabled-{idx}"),
                        endpoint: "https://judge.example.test/v1".into(),
                        ..JudgeProvider::default()
                    })
                    .collect(),
                ..JudgeConfig::default()
            };
            assert!(
                !jcfg.has_enabled_providers() && jcfg.every_slot_disabled(),
                "SEED={seed:#x} case={case_idx} disabled-only chain reported enabled providers"
            );
        }
    }
}
