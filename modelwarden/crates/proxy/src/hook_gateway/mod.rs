//! Client-hook tool-call gate: `POST /v1/hooks/tool-call`.
//!
//! Hook-capable coding agents (Claude Code first) send each tool call to the
//! local proxy just before running it. The client's own model traffic never
//! passes through here and no upstream request is made; this endpoint only
//! evaluates the reported call through the standard safety pipeline.
//!
//! Admission follows `handlers/messages.rs` (kill switch, client key, session
//! denial limit) and evaluation follows the MCP gateway owner path
//! (`mcp_gateway/owner.rs`): allocation capture and permit, scoped credentials,
//! and the shared pipeline's `evaluate_with_context`. The pipeline records the
//! audit event itself, with provider `hook:{client}` and wire format
//! [`AUDIT_WIRE_LABEL`].
//!
//! The Free hook answers `none` when ModelWarden has no objection and `deny`
//! when it blocks the call. The client keeps its own permission checks on
//! `none`. An evaluation that requires confirmation folds to `deny`.
//! Evaluated denials can carry a `details` object with the heuristic rule,
//! Judge action and risk, bounded redacted audit reasoning, event id, and
//! its audit URL. Older clients can continue using the one-line `reason`.
//! `POST /v1/hooks/tool-outcome` authenticates and validates a compatibility
//! report, then answers `{"recorded":false}`.
//!
//! Codex's shell and patch inputs map to the proxy path's tool shapes for
//! equivalent evaluation and audit. Codex, OpenCode, pi, and ZCode deduplicate
//! an identically evaluated proxy call by session, call id, and call digest.
//! The note answers one hook. ZCode's `sess_<id>` is normalized to the bare
//! proxy session id. Vibe evaluates each hook call in full.
//!
//! `enabled=false` answers `none` without evaluation or audit. The hook's
//! end-to-end budget bounds its waits. Only selected Judge calls use the
//! shared one-slot Judge limiter. Model-request rate limits stay on model
//! requests.

use axum::{
    Json,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::SessionOutcome;
use mw_core::client_identity::{
    ClientIdentity, CwdSource, IdentitySource, deserialize_lenient_text, lenient_text,
};
use mw_core::config::ModelWardenConfig;
use mw_core::types::{FinalAction, ProviderFormat, ToolCall};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use uuid::Uuid;

use crate::allocations_runtime::AllocationFailure;
use crate::auth::{validate_anthropic_api_key, validate_api_key};
use crate::providers::{arguments_from_value, derived_call_id};
use crate::response::valid_native_session_id;
use crate::server::AppState;

/// Messages and characters kept from client-supplied conversation context.
const MAX_CONTEXT_MESSAGES: usize = 20;
const MAX_CONTEXT_MESSAGE_CHARS: usize = 4_000;

/// Client conversation context, bounded and redacted before the judge sees
/// it: user/assistant text messages only, the most recent
/// [`MAX_CONTEXT_MESSAGES`], each capped and passed through the same secret
/// redaction as file contents.
fn judge_context_messages(context: &Value, config: &ModelWardenConfig) -> Value {
    let messages = context["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    // Select the most recent valid messages first, so the cost of capping and
    // redaction is bounded by MAX_CONTEXT_MESSAGES whatever the body holds.
    let mut recent: Vec<(&str, String)> = messages
        .iter()
        .rev()
        .filter_map(|message| {
            let role = message.get("role")?.as_str()?;
            let content = message.get("content")?.as_str()?;
            (matches!(role, "user" | "assistant") && !content.trim().is_empty()).then(|| {
                (
                    role,
                    content.chars().take(MAX_CONTEXT_MESSAGE_CHARS).collect(),
                )
            })
        })
        .take(MAX_CONTEXT_MESSAGES)
        .collect();
    recent.reverse();
    let redacted = crate::judge_files::redact_all_for_judge(
        recent.iter().map(|(_, text)| text.as_str()),
        config,
    );
    let kept: Vec<Value> = recent
        .iter()
        .zip(redacted)
        // Rebuild every incoming message from these two fields only. In
        // particular, discard client-supplied `mw_restored` before H2 runs;
        // only UserMemory may mark words it actually restores.
        .map(|((role, _), content)| json!({"role": role, "content": content}))
        .collect();
    let mut out = json!({"messages": kept});
    if let Some(mark) = context.get(crate::judge_context::RECORDS_KEY) {
        out[crate::judge_context::RECORDS_KEY] = mark.clone();
    }
    // The plugin's declaration that its context carries the user's latest
    // requests: what lets the judge mark the newest request.
    if let Some(mark) = context.get(crate::judge_context::LATEST_REQUESTS_KEY) {
        out[crate::judge_context::LATEST_REQUESTS_KEY] = mark.clone();
    }
    out
}

mod dedupe;
#[cfg(test)]
mod free_outcome_tests;
#[cfg(test)]
mod lease_tests;
pub(crate) mod operator_audit;
pub(crate) mod session_modes;
pub(crate) mod session_stops;
mod surrogates;
#[cfg(test)]
mod tests;
pub(crate) mod user_memory;

pub(crate) use dedupe::note_proxy_evaluation;

/// Audit `wire_format` for evaluations that arrive through client hooks.
pub(crate) const AUDIT_WIRE_LABEL: &str = "hook";

const MAX_TOOL_NAME_BYTES: usize = 256;
const MAX_CLIENT_LABEL_BYTES: usize = 64;
const MAX_TOOL_USE_ID_BYTES: usize = 256;
const MAX_AGENT_ID_BYTES: usize = 128;
const MAX_REASON_CHARS: usize = 512;
/// The `client` label of the Codex plugin's hooks.
const CODEX_CLIENT: &str = "codex";
/// OpenCode's plugin (`tool.execute.before`): tool names and inputs are
/// OpenCode's own, as on the proxy path for its ModelWarden routes.
const OPENCODE_CLIENT: &str = "opencode";
/// Longest an OpenCode ask waits for the operator. OpenCode waits for its plugin
/// hooks without a timeout of its own; the plugin's deadline is 600 s, which covers
/// the evaluation budget (`HOOK_END_TO_END_BUDGET`, 240 s) plus this hold and its
/// 5 s grace.
/// pi's extension (`tool_call`): tool names and inputs are pi's own, as on the
/// proxy path for its ModelWarden routes.
const PI_CLIENT: &str = "pi";
#[cfg(test)]
const VIBE_CLIENT: &str = "vibe";
/// Longest a pi ask waits for the operator. pi waits for its extension's
/// handler without a timeout of its own (a 330 s handler ran to the end); the
/// extension's deadline is 600 s, which covers the evaluation budget
/// (`HOOK_END_TO_END_BUDGET`, 240 s) plus this hold and its 5 s grace.
/// Mistral Vibe's plugin (`pre_tool` hook): tool names and inputs are Vibe's own
/// model-facing names, as on the proxy path.
/// Longest a Vibe ask waits for the operator. Vibe's hook can only allow or
/// deny, so its ask is held here; its `hooks.toml` timeout is 600 s, which
/// covers the evaluation budget (`HOOK_END_TO_END_BUDGET`, 240 s) plus this
/// hold and its 5 s grace.
/// Antigravity's native plugin (`PreToolUse` hook): tool calls are canonicalized
/// to ModelWarden's standard shapes (`Bash`/`Read`/`Write`/`Edit`/`mcp__*`).
pub(crate) const ANTIGRAVITY_CLIENT: &str = "antigravity";
/// ZCode's plugin (PreToolUse + PermissionRequest): Claude Code's tool names
/// and input shapes, its own approval card for an `ask`.
const ZCODE_CLIENT: &str = "zcode";
/// ZCode's session id prefixes, removed in this order exactly as ZCode 3.14.3
/// removes them for the `x-session-id` header of its model requests.
const ZCODE_SESSION_PREFIXES: [&str; 2] = ["sess_", "subagent_agent_"];
/// Longest a Codex ask waits for the operator. The plugin's PreToolUse hook is
/// allowed 930 s and its own wall-clock deadline is at most 880 s; Codex lets a
/// call run when a hook times out, so the held approval (TTL and wait) must
/// resolve well inside that budget.
/// Lower-case Codex tool names that run a shell command. They are mapped to the
/// proxy path's `exec_command` semantics; an input without a command string is
/// denied rather than guessed at.
const CODEX_SHELL_TOOLS: &[&str] = &[
    "bash",
    "shell",
    "local_shell",
    "unified_exec",
    "exec_command",
    "functions.exec_command",
];
/// Judge reasoning kept in `details.reasoning`, ellipsis included.
const MAX_DETAIL_REASONING_CHARS: usize = 300;
const MAX_DETAIL_LABEL_BYTES: usize = 120;
/// Dashboard path of one audit event (`handlers/audit.rs` deep link).
const AUDIT_EVENT_URL_PREFIX: &str = "/admin/audit?event_id=";

const KILL_SWITCH_REASON: &str = crate::pipeline::capacity::KILL_SWITCH_DENY_REASON;
const SESSION_DROPPED_REASON: &str = "ModelWarden stopped this session after repeated denied tool calls; the owner can lift the stop in the local dashboard";
const ASK_FOLDED_REASON: &str = "ModelWarden policy requires confirmation for this tool call; the approval flow is off, so it is blocked";

#[derive(Debug, Deserialize)]
struct HookToolCallRequest {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    session_id: Value,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Value,
    /// The agent's working directory. Relative paths in the call are read
    /// from here when the judge inspects files.
    #[serde(default)]
    cwd: Option<String>,
    /// Display-only terminal identity fields: the subagent type, the
    /// client machine's host name and the project root (Claude Code's
    /// `CLAUDE_PROJECT_DIR`), as the client reported them. Read leniently: a
    /// value of another JSON type drops only that field and never fails the
    /// call. The subagent id is `agent_id` below.
    #[serde(default)]
    agent_type: Option<Value>,
    #[serde(default)]
    host: Option<Value>,
    #[serde(default)]
    project_dir: Option<Value>,
    /// The plugin's own version (`opencode/1.0.0`, `pi/1.6.7`), display only.
    /// Lenient like `host`: another JSON type drops the field.
    #[serde(default)]
    plugin_version: Option<Value>,
    /// The terminal's name as the client's harness reported it, and the wire
    /// label of its source (user04 terminal names). Display only and lenient
    /// like `host`.
    #[serde(default)]
    terminal_name: Option<Value>,
    #[serde(default)]
    terminal_name_source: Option<Value>,
    /// Recent conversation from the client's transcript, as
    /// `{"messages": [{"role", "content"}...]}`. Malformed context is ignored.
    #[serde(default)]
    context: Option<Value>,
    /// Claude Code's subagent id, when a subagent made the call. A
    /// PermissionRequest hold matches on it, and the terminal identity shows
    /// it. Another JSON type is dropped like the identity fields;
    /// a string that is not a short ASCII label fails the call.
    #[serde(default, deserialize_with = "deserialize_lenient_text")]
    #[allow(dead_code)] // Deserialized wire field retained for host plugin compatibility.
    agent_id: Option<String>,
    /// Client-agnostic marker set by a hook plugin when it could not map the
    /// tool name or its expected argument shape. Any marked call is strengthened
    /// to Flag so the judge always reviews it with full arguments (never
    /// silently allowed). Lenient: `true` or `1`.
    #[serde(default)]
    tool_unmapped: Option<Value>,
}

/// A validated hook request.
struct HookToolCall {
    client: String,
    session_id: String,
    tool_call: ToolCall,
    /// True when the client supplied `tool_use_id` (otherwise `call_id` is derived).
    explicit_tool_use_id: bool,
    /// True when the hook plugin reported an unmapped tool name or unexpected
    /// argument shape (`tool_unmapped: true`); forces judge review.
    tool_unmapped: bool,
    /// Provider format the call's tool names follow, for provider-aware authorization.
    source_format: ProviderFormat,
    mcp: Option<(String, String)>,
    root: crate::judge_files::JudgeClientRoot,
    /// Set for a Codex shell call without a `workdir` (H0): Codex hooks
    /// report the session's directory but not the call's own working
    /// directory, so the judge is told relative paths may point elsewhere.
    /// Hook-path only: on the API path a missing `workdir` means the session
    /// directory, which is exact.
    relative_caveat: Option<crate::judge_files::RelativePathCaveat>,
    /// The terminal (agent session) this call came from, as the client
    /// reported it. A display copy for the audit rows: never a
    /// verdict, judge or matching input.
    identity: Arc<ClientIdentity>,
    /// Request-shaped context (`{"messages": [...]}`) for the judge.
    context: Option<Value>,
    /// Set when the call's shape cannot be evaluated (a Codex shell tool without a
    /// command string): answered with this deny reason instead of an evaluation.
    forced_deny: Option<String>,
    /// Claude Code's subagent id, when a subagent made the call.
    #[allow(dead_code)]
    agent_id: Option<String>,
}

enum Verdict {
    None { notice: Option<&'static str> },
    Deny(String),
}

impl IntoResponse for Verdict {
    fn into_response(self) -> Response {
        let mut body = Map::new();
        match self {
            Verdict::None { notice } => {
                body.insert("decision".into(), json!("none"));
                if let Some(notice) = notice {
                    body.insert("notice".into(), json!(notice));
                }
            }
            Verdict::Deny(reason) => {
                body.insert("decision".into(), json!("deny"));
                body.insert("reason".into(), json!(bounded_reason(&reason)));
            }
        }
        (StatusCode::OK, Json(Value::Object(body))).into_response()
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error": {"message": message}}))).into_response()
}

/// Single-line, bounded reason text safe to show in a client dialog.
fn bounded_reason(reason: &str) -> String {
    let single_line: String = reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = single_line.trim();
    let mut bounded: String = trimmed.chars().take(MAX_REASON_CHARS).collect();
    if trimmed.chars().count() > MAX_REASON_CHARS {
        bounded.push('…');
    }
    bounded
}

fn is_label(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The one client-label rule: a short ASCII label (letters, digits, `-`,
/// `_`, `.`) of at most 64 bytes. Hook calls and the routed display header
/// `x-modelwarden-client` share it.
pub(crate) fn is_client_label(value: &str) -> bool {
    is_label(value, MAX_CLIENT_LABEL_BYTES)
}

/// The session a hook call is keyed by. ZCode's hooks report `sess_<id>`, but
/// its model requests carry the bare `<id>` as `x-session-id`, which the proxy
/// path takes as the session; a ZCode hook session is keyed the same way, so a
/// routed request and the hook calls of one ZCode session share the session's
/// audit trail, denial streak, holds and the digest dedupe. A prefix is removed
/// only when something remains. Every other client keeps its id unchanged.
pub(crate) fn client_session_id(client: &str, session_id: &str) -> String {
    if client != ZCODE_CLIENT {
        return session_id.to_string();
    }
    let mut id = session_id;
    for prefix in ZCODE_SESSION_PREFIXES {
        if let Some(rest) = id.strip_prefix(prefix)
            && !rest.is_empty()
        {
            id = rest;
        }
    }
    id.to_string()
}

/// Claude Code names MCP tools `mcp__<server>__<tool>`. Split on the first
/// `__` after the prefix; a name that does not parse keeps its raw identity.
fn mcp_parts(tool_name: &str) -> Option<(String, String)> {
    let rest = tool_name.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    (!server.is_empty() && !tool.is_empty()).then(|| (server.to_string(), tool.to_string()))
}

/// The terminal identity of a hook call: the client label, the
/// working directory and the optional subagent, host and project root
/// fields, exactly as reported and passed through the one sanitizer. The
/// session is the row's own `session_id`. Nothing is filled in from the proxy
/// side: a loopback peer does not prove the same machine, so `host` stays
/// absent unless sent. The judge root is built from the raw `cwd` separately
/// and never from this; the raw `project_dir` also bounds the judge's reads
/// (never a verdict input), when it is a usable ancestor of the cwd.
#[allow(clippy::too_many_arguments)]
fn hook_identity(
    client: &str,
    cwd: Option<&str>,
    agent_id: Option<&str>,
    agent_type: Option<&Value>,
    host: Option<&Value>,
    project_dir: Option<&Value>,
    plugin_version: Option<&Value>,
    terminal_name: (Option<&Value>, Option<&Value>),
) -> ClientIdentity {
    let mut identity = ClientIdentity::new(client, IdentitySource::Hook);
    if let Some(cwd) = cwd {
        identity.set_cwd(cwd, CwdSource::Reported);
    }
    if let Some(agent_id) = agent_id {
        identity.set_agent_id(agent_id);
    }
    if let Some(agent_type) = lenient_text(agent_type) {
        identity.set_agent_type(agent_type);
    }
    if let Some(host) = lenient_text(host) {
        identity.set_host(host);
    }
    if let Some(project_dir) = lenient_text(project_dir) {
        identity.set_project_dir(project_dir);
    }
    if let Some(version) = lenient_text(plugin_version) {
        identity.set_client_version(version);
    }
    let (name, source) = terminal_name;
    if let Some(name) = lenient_text(name) {
        identity.set_terminal_name(name, lenient_text(source));
    }
    identity
}

fn parse_request(body: &[u8]) -> Result<HookToolCall, &'static str> {
    let request: HookToolCallRequest =
        serde_json::from_slice(body).map_err(|_| "request body must be a JSON object")?;
    let session_id = valid_native_session_id(&request.session_id)
        .ok_or("session_id must be a non-empty ASCII token without whitespace")?
        .to_string();
    let tool_name = request
        .tool_name
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_TOOL_NAME_BYTES
                && !name.chars().any(char::is_control)
        })
        .ok_or("tool_name must be a non-empty name without control characters")?;
    let client = match request.client {
        Some(client) if is_client_label(&client) => client,
        Some(_) => return Err("client must be a short ASCII label"),
        None => "unknown".to_string(),
    };
    let session_id = client_session_id(&client, &session_id);
    let agent_id = match request.agent_id {
        Some(id) if is_label(&id, MAX_AGENT_ID_BYTES) => Some(id),
        Some(_) => return Err("agent_id must be a short ASCII identifier"),
        None => None,
    };
    let explicit_tool_use_id = request.tool_use_id.is_some();
    let tool_unmapped = request
        .tool_unmapped
        .as_ref()
        .is_some_and(|v| v.as_bool() == Some(true) || v.as_u64() == Some(1));
    let call_id = match request.tool_use_id {
        Some(id) if is_label(&id, MAX_TOOL_USE_ID_BYTES) => id,
        Some(_) => return Err("tool_use_id must be a short ASCII identifier"),
        None => derived_call_id(&ProviderFormat::Anthropic, 0, &tool_name),
    };
    let identity = Arc::new(hook_identity(
        &client,
        request.cwd.as_deref(),
        agent_id.as_deref(),
        request.agent_type.as_ref(),
        request.host.as_ref(),
        request.project_dir.as_ref(),
        request.plugin_version.as_ref(),
        (
            request.terminal_name.as_ref(),
            request.terminal_name_source.as_ref(),
        ),
    ));
    let is_codex = client == CODEX_CLIENT;
    let mut forced_deny = None;
    let (tool_name_for_call, arguments) = if is_codex {
        match map_codex_tool(&tool_name, &request.tool_input) {
            Ok(mapped) => mapped,
            Err(reason) => {
                forced_deny = Some(reason);
                (
                    tool_name.clone(),
                    match &request.tool_input {
                        Value::Null => arguments_from_value(None),
                        input => arguments_from_value(Some(input)),
                    },
                )
            }
        }
    } else {
        let arguments = match &request.tool_input {
            Value::Null => arguments_from_value(None),
            input => arguments_from_value(Some(input)),
        };
        (tool_name.clone(), arguments)
    };
    let mcp = mcp_parts(&tool_name);
    // The agent's own spelling travels beside the proxy's resolution, for a
    // remote wrapper's text-only guard; loopback reads the resolution only.
    // The raw project_dir, when usable, widens only the containment boundary;
    // the cwd remains the base relative paths are joined to.
    let root = crate::judge_files::JudgeClientRoot::reported(request.cwd.as_deref())
        .with_boundary(lenient_text(request.project_dir.as_ref()));
    let relative_caveat = (is_codex
        && forced_deny.is_none()
        && tool_name_for_call == "exec_command"
        && arguments.get("workdir").is_none()
        && matches!(
            root.local(),
            Some(crate::judge_files::JudgeClientRoot::Known(_))
        ))
    .then_some(crate::judge_files::RelativePathCaveat::CodexWorkdirUnreported);
    let context = request
        .context
        .filter(|context| context.get("messages").is_some_and(Value::is_array))
        .map(|context| {
            let mut kept = json!({"messages": context["messages"].clone()});
            // Records stay records only in the plugin's escaped context
            // (`judge_context::recent_messages_from_request` escapes the rest).
            if context.get("records").and_then(Value::as_str)
                == Some(crate::judge_context::RECORDS_ESCAPED)
            {
                kept[crate::judge_context::RECORDS_KEY] =
                    json!(crate::judge_context::RECORDS_ESCAPED);
            }
            // The plugin's own declaration that its context carries the user's
            // latest requests. It is what lets the judge mark the newest
            // request (judge_context::LATEST_REQUESTS_KEY); a plugin that
            // does not declare it gets no marker, rather than one pointing at
            // an old request (judge event 142f405c).
            if context.get("latest_requests").and_then(Value::as_str)
                == Some(crate::judge_context::LATEST_REQUESTS_YES)
            {
                kept[crate::judge_context::LATEST_REQUESTS_KEY] =
                    json!(crate::judge_context::LATEST_REQUESTS_YES);
            }
            kept
        });
    Ok(HookToolCall {
        root,
        relative_caveat,
        context,
        explicit_tool_use_id,
        tool_unmapped,
        forced_deny,
        identity,
        source_format: if is_codex {
            ProviderFormat::OpenAIResponses
        } else {
            ProviderFormat::Anthropic
        },
        tool_call: ToolCall {
            provider: format!("hook:{client}"),
            call_id,
            name: tool_name_for_call,
            arguments,
            index: Some(0),
        },
        client,
        session_id,
        mcp,
        agent_id,
    })
}

/// `POST /v1/hooks/tool-call` evaluates a reported tool call.
pub(crate) async fn handle_hook_tool_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = surrogates::replace_lone_surrogate_escapes(body);
    decide_hook_tool_call(State(state), headers, body).await
}

async fn decide_hook_tool_call(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The hook's end-to-end budget counts from here.
    let arrival = std::time::Instant::now();
    if state.kill_switch.is_active().await {
        return Verdict::Deny(KILL_SWITCH_REASON.into()).into_response();
    }
    {
        // Match publisher lock ordering and admit local keys with this config.
        let _writer = state.config_write_lock.lock().await;
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    let hook = match parse_request(&body) {
        Ok(hook) => hook,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    let mut config = state.config.read().await.clone();
    session_modes::effective_request_config(
        &state,
        Some(&hook.client),
        &hook.session_id,
        true,
        session_modes::ModePath::Hook,
        &mut config,
    );
    if !config.enabled {
        return Verdict::None { notice: None }.into_response();
    }
    let stopped = config.loop_prevention.drop_connection_on_denial_limit
        && state
            .session_denial_tracker
            .is_dropped(&hook.session_id, true);
    if stopped {
        return session_stops::plain_stop_response(&state, &config, &hook, None).await;
    }

    if let Some(reason) = &hook.forced_deny {
        return Verdict::Deny(reason.clone()).into_response();
    }

    // Exactly once: the proxy path evaluated this call while streaming it.
    // Codex, OpenCode, pi and ZCode all match the pair and the digest of the
    // evaluated name and arguments (`dedupe`): a call id alone can be replayed
    // by a later call with other arguments, and Codex's hook reports the shape
    // `map_codex_tool` produced, which is the shape the proxy path evaluated.
    // ZCode's session is keyed by its `x-session-id` form (`client_session_id`).
    // The note answers one hook and is gone either way.
    // Vibe is not listed: its hook session id is not the proxy path's session
    // key yet (`x-affinity`), so every Vibe hook call is evaluated in full.
    if hook.explicit_tool_use_id
        && matches!(
            hook.client.as_str(),
            CODEX_CLIENT | OPENCODE_CLIENT | PI_CLIENT | ZCODE_CLIENT
        )
    {
        // The proxy blocked the call and delivered the inert disarmed form; the
        // client's hook reports that form under the same call. Check the exact
        // shape first (it consumes the note on its own path), then keep the
        // digest rule for every other call.
        if is_delivered_disarm(&hook.tool_call)
            && dedupe::take_disarmed(
                &hook.session_id,
                &hook.tool_call.call_id,
                &hook.tool_call.name,
            )
        {
            dedupe::record_skip(&hook.client, &hook.session_id, &hook.tool_call.call_id);
            return Verdict::None { notice: None }.into_response();
        }
        // Always consume the one-use routed note for `(session_id, call_id)`
        // first so a review-required hook retires it (even when the forced
        // review denies), then skip only when the hook itself requires no
        // unmapped/unclassified review.
        let same_routed_call = dedupe::proxy_evaluated_same_call(
            &hook.session_id,
            &hook.tool_call.call_id,
            &hook.tool_call.name,
            &hook.tool_call.arguments,
        );
        if same_routed_call && unmapped_or_unclassified_reason(&hook).is_none() {
            dedupe::record_skip(&hook.client, &hook.session_id, &hook.tool_call.call_id);
            return Verdict::None { notice: None }.into_response();
        }
    }

    evaluate(&state, hook, arrival).await
}

/// Client-agnostic safety net for `/v1/hooks/tool-call`:
/// 1. Any hook call explicitly marked `tool_unmapped: true` is flagged for
///    judge review with its full arguments.
/// 2. A missing marker never means "known": any hook tool name ModelWarden's
///    heuristics/registry do not classify (or a shell wrapper whose command
///    argument is missing, blank, or carries conflicting command keys) is also
///    flagged for judge review across all clients.
fn unmapped_or_unclassified_reason(hook: &HookToolCall) -> Option<String> {
    if hook.tool_unmapped {
        return Some(
            "tool_unmapped: hook plugin could not map tool name or argument shape; requires judge review"
                .into(),
        );
    }
    let name = hook.tool_call.name.as_str();
    // Rely strictly on parsed `mcp__<server>__<tool>` identity, never on a
    // bare `mcp__` string prefix (malformed `mcp__x` must reach the judge).
    if hook.mcp.is_some() {
        return None;
    }
    if mw_core::wrapper_tools::WRAPPER_TOOLS
        .iter()
        .any(|tool| tool.eq_ignore_ascii_case(name))
    {
        let mut present_keys: Vec<&str> = Vec::new();
        if let Some(obj) = hook.tool_call.arguments.as_object() {
            for key in mw_core::wrapper_tools::command_arg_keys(name) {
                if obj.contains_key(key) && !present_keys.contains(&key) {
                    present_keys.push(key);
                }
            }
        }
        if present_keys.len() > 1 {
            return Some(format!(
                "unclassified_hook_tool: wrapper tool '{name}' arrived with conflicting command keys ({}); requires judge review",
                present_keys.join(", ")
            ));
        }
        if mw_core::wrapper_tools::extract_wrapped_command(name, &hook.tool_call.arguments)
            .is_none()
        {
            let empty_execute_code = name.eq_ignore_ascii_case("execute")
                && present_keys.as_slice() == ["code"]
                && hook
                    .tool_call
                    .arguments
                    .get("code")
                    .and_then(Value::as_str)
                    .is_some();
            if !empty_execute_code {
                return Some(format!(
                    "unclassified_hook_tool: wrapper tool '{name}' arrived without a non-empty recognized command argument; requires judge review"
                ));
            }
        }
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let classified = matches!(
        lower.as_str(),
        // File writers / editors covered by write_system_path, plugin_switch_off, transcript_write
        "write"
            | "write_file"
            | "write_to_file"
            | "edit"
            | "edit_file"
            | "multiedit"
            | "multi_edit"
            | "notebookedit"
            | "str_replace"
            | "str_replace_editor"
            | "patch"
            | "replace"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "update"
            | "apply_patch"
            | "applypatch"
            | "search_replace"
            // Read / search / web tools covered by read, web, and process-output rules
            | "read"
            | "read_file"
            | "view_file"
            | "grep"
            | "grep_search"
            | "glob"
            | "list_dir"
            | "find_by_name"
            | "webfetch"
            | "web_fetch"
            | "websearch"
            | "web_search"
            | "read_url_content"
            // Codex built-in web search/browse tool
            | "webrun"
            // Mistral Vibe read-only process stdout/stderr reader
            | "process_output"
            // Mistral Vibe TS execution tool covered by dedicated judge-tier `vibe_execution_surface` rule
            | "run_typescript"
            // Harness UI & lifecycle tools
            | "sendmessage"
            | "agent"
            | "subagenthandback"
            | "taskstop"
            | "todowrite"
            | "askuserquestion"
            | "clockcurr_time"
            | "clocksleep"
            | "request_user_input_async"
            | "send_message_to_user_async"
    );
    if classified {
        return None;
    }
    Some(format!(
        "unclassified_hook_tool: hook tool '{name}' is not in ModelWarden's classified heuristic vocabulary; requires judge review"
    ))
}

/// The exact shape `block.rs` delivers for a blocked shell call: a known shell
/// tool whose whole argument object is the one string the builder produced
/// (`cmd` for `exec_command`, else `command`). Any extra field, another tool,
/// or any other command is not this path.
fn is_delivered_disarm(tool_call: &mw_core::types::ToolCall) -> bool {
    let name = tool_call.name.as_str();
    if !crate::block::is_known_shell_tool(name) {
        return false;
    }
    let Some(arguments) = tool_call.arguments.as_object() else {
        return false;
    };
    if arguments.len() != 1 {
        return false;
    }
    let key = if name == "exec_command" {
        "cmd"
    } else {
        "command"
    };
    arguments
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(dedupe::is_disarmed_command)
}

/// Admission attempts before a call gives up because engine-changing
/// publications kept replacing the pipeline template while it waited.
const PIPELINE_ADMISSION_ATTEMPTS: usize = 3;

/// One request snapshot admitted under the config writer, together with the
/// pipeline template compiled for that same configuration and the session gate
/// this request unit holds until its evaluation ends.
struct Admitted {
    config: ModelWardenConfig,
    view: Option<crate::allocations_runtime::AllocationRequestView>,
    permit: Option<crate::allocations_runtime::AllocationEvaluationPermit>,
    credentials: Arc<mw_core::provider_credentials::PreparedProviderCredentials>,
    logging: Arc<mw_core::logging_runtime::PreparedLogging>,
    behavioral: Option<crate::pipeline::SharedBehavioralDetector>,
    context: Option<Value>,
    template: Arc<crate::pipeline::template::PipelineTemplate>,
    gate: tokio::sync::OwnedMutexGuard<()>,
    /// The session/global mode that shaped this call's enforcement.
    enforcement_mode: Option<session_modes::EnforcementMode>,
}

/// What an admitting hook waited for when its budget ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmissionWait {
    /// An earlier call of its session held the session gate.
    SessionGate,
    /// Other calls' evaluations held the saved-decisions (allocation) lock.
    SavedDecisions,
}

/// A hook whose admission wait outlasted its budget: denied without evaluation
/// and without an audit row, recorded once in the error store. It never
/// reaches the session denial streak.
fn admission_wait_timeout(
    state: &AppState,
    hook: &HookToolCall,
    trace_id: Uuid,
    wait: AdmissionWait,
) -> Response {
    use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
    let budget = state.hook_budget.budget;
    let (cause, fingerprint, reason) = match wait {
        AdmissionWait::SessionGate => (
            "an earlier call of its session still held the session gate",
            "hook_admission:session_wait_timeout",
            crate::pipeline::capacity::session_wait_reason(budget),
        ),
        AdmissionWait::SavedDecisions => (
            "the saved decisions stayed busy (a settings change or shutdown in progress)",
            "hook_admission:allocation_wait_timeout",
            format!(
                "[Judge deadline] Not evaluated within {} s: saved-decision settings are being changed; try again.",
                budget.as_secs()
            ),
        ),
    };
    {
        let mut store = state
            .error_store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::RateLimited,
                ErrorSeverity::Warning,
                format!(
                    "Hook call not evaluated within its {} s budget: {cause} (tool={})",
                    budget.as_secs(),
                    hook.tool_call.name
                ),
                String::new(),
            )
            .with_fingerprint(fingerprint)
            .with_metadata(json!({
                "trace_id": trace_id,
                "tool": hook.tool_call.name,
                "budget_ms": u64::try_from(budget.as_millis()).unwrap_or(u64::MAX),
                "terminal": false,
            })),
        );
    }
    Verdict::Deny(reason).into_response()
}

/// Test-only pause between releasing the writer and the allocation capture in
/// [`admit`]: a publication can land in exactly that gap.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct AdmissionPause {
    /// Pause the first attempt until `resume`.
    pub(crate) hold_first: bool,
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) resume: tokio::sync::Notify,
    /// Attempts that reached the allocation capture.
    pub(crate) attempts: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static ADMISSION_PAUSE: Arc<AdmissionPause>;
}

/// Capture the request snapshot under the config writer, then release the
/// writer before waiting for the allocation capture, the operation permit and
/// the session gate (lock order, operation, gate). An earlier call of the same
/// session holds the gate across its whole request unit, Judge call included;
/// a waiting call must not keep publications and admin reads
/// queued behind it, and its gate wait ends with the hook budget (arrival +
/// budget − R). After the waits, before anything is recorded, the kill switch
/// and the template generation are checked again: a publication that replaced
/// the template meanwhile makes the call admit again, so the evaluated engine
/// always matches the admitted configuration.
async fn admit(
    state: &AppState,
    hook: &HookToolCall,
    trace_id: Uuid,
    arrival: std::time::Instant,
) -> Result<Admitted, Response> {
    // Every wait below ends with the hook budget, counted once from arrival.
    let mut deadline = None;
    let mut saved_decisions_deadline = None;
    for attempt in 1..=PIPELINE_ADMISSION_ATTEMPTS {
        #[cfg(test)]
        lease_tests::setup(attempt, lease_tests::Setup::BeforeAttempt).await;
        let writer = {
            #[cfg(test)]
            {
                lease_tests::wait(
                    attempt,
                    lease_tests::Wait::ConfigWriter,
                    state.config_write_lock.lock(),
                )
                .await
            }
            #[cfg(not(test))]
            {
                state.config_write_lock.lock().await
            }
        };
        let mut config = {
            #[cfg(test)]
            {
                lease_tests::wait(attempt, lease_tests::Wait::ConfigRead, state.config.read())
                    .await
                    .clone()
            }
            #[cfg(not(test))]
            {
                state.config.read().await.clone()
            }
        };
        let enforcement_mode = session_modes::effective_request_config(
            state,
            Some(&hook.client),
            &hook.session_id,
            true,
            session_modes::ModePath::Hook,
            &mut config,
        );
        if !config.enabled {
            return Err(Verdict::None { notice: None }.into_response());
        }
        let deadline =
            *deadline.get_or_insert_with(|| state.hook_budget.admission_deadline(arrival, &config));
        let saved_decisions_deadline = *saved_decisions_deadline
            .get_or_insert_with(|| state.hook_budget.saved_decisions_deadline(arrival, &config));
        let credentials = state.provider_credentials.snapshot();
        let logging = state.component_logger.logging_state().snapshot();
        let behavioral = state.behavioral.snapshot();
        // Publishers swap the template inside the config write section, so
        // this pairs it with the admitted configuration.
        let template = state.pipeline_templates.current();
        drop(writer);
        // The allocation view is captured without the writer: the capture waits
        // for a publication or persistence holding the allocation runtime, and
        // before fix 2 for any other call's whole evaluation; holding the
        // writer meanwhile queued publications, approval decisions and every
        // call's key check behind it (20–54 s holds). No config guard is held
        // here. A publication that ran in between shows as a config identity
        // mismatch (`Unavailable`), or as a new template generation below;
        // either way the call admits again. Only that mismatch retries: a
        // stopped or unready runtime fails at once.
        #[cfg(test)]
        if let Ok(pause) = ADMISSION_PAUSE.try_with(Arc::clone) {
            pause
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if pause.hold_first && attempt == 1 {
                pause.reached.notify_one();
                pause.resume.notified().await;
            }
        }
        let Ok(capture) = tokio::time::timeout_at(saved_decisions_deadline, async {
            #[cfg(test)]
            {
                lease_tests::wait(
                    attempt,
                    lease_tests::Wait::AllocationCapture,
                    state.allocations_runtime.begin_request_capture(),
                )
                .await
            }
            #[cfg(not(test))]
            {
                state.allocations_runtime.begin_request_capture().await
            }
        })
        .await
        else {
            return Err(admission_wait_timeout(
                state,
                hook,
                trace_id,
                AdmissionWait::SavedDecisions,
            ));
        };
        let view = match capture.capture_view(&config.allocations) {
            Ok(view) => view,
            Err(mw_core::allocations::AllocationRuntimeError::Unavailable)
                if attempt < PIPELINE_ADMISSION_ATTEMPTS =>
            {
                continue;
            }
            Err(error_value) => {
                AllocationFailure::Admission(error_value).report(
                    Some(&state.error_store),
                    &hook.session_id,
                    trace_id,
                );
                return Err(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ModelWarden allocation admission is unavailable",
                ));
            }
        };
        drop(capture);
        #[cfg(test)]
        lease_tests::setup(attempt, lease_tests::Setup::CaptureReleased).await;
        let permit = match view.as_ref() {
            Some(view) => match tokio::time::timeout_at(saved_decisions_deadline, async {
                #[cfg(test)]
                {
                    lease_tests::wait(
                        attempt,
                        lease_tests::Wait::AllocationEvaluation,
                        view.begin_evaluation(),
                    )
                    .await
                }
                #[cfg(not(test))]
                {
                    view.begin_evaluation().await
                }
            })
            .await
            {
                Ok(Ok(permit)) => Some(permit),
                Ok(Err(error_value)) => {
                    AllocationFailure::Admission(error_value).report(
                        Some(&state.error_store),
                        &hook.session_id,
                        trace_id,
                    );
                    return Err(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ModelWarden allocation admission is unavailable",
                    ));
                }
                Err(_) => {
                    return Err(admission_wait_timeout(
                        state,
                        hook,
                        trace_id,
                        AdmissionWait::SavedDecisions,
                    ));
                }
            },
            None => None,
        };
        // Bounded and redacted before the session gate wait. The user's own
        // messages that left the client's window come back.
        let context = hook.context.as_ref().map(|context| {
            state.hook_user_memory.remember_and_restore(
                &hook.client,
                &hook.session_id,
                judge_context_messages(context, &config),
            )
        });
        let gate = template.session_gates().gate(&hook.session_id);
        let Ok(gate) = tokio::time::timeout_at(deadline, async {
            #[cfg(test)]
            {
                lease_tests::wait(attempt, lease_tests::Wait::SessionGate, gate.lock_owned()).await
            }
            #[cfg(not(test))]
            {
                gate.lock_owned().await
            }
        })
        .await
        else {
            drop(permit);
            return Err(admission_wait_timeout(
                state,
                hook,
                trace_id,
                AdmissionWait::SessionGate,
            ));
        };
        #[cfg(test)]
        lease_tests::setup(attempt, lease_tests::Setup::SessionAcquired).await;
        let killed = {
            #[cfg(test)]
            {
                lease_tests::wait(
                    attempt,
                    lease_tests::Wait::KillSwitch,
                    state.kill_switch.is_active(),
                )
                .await
            }
            #[cfg(not(test))]
            {
                state.kill_switch.is_active().await
            }
        };
        if killed {
            return Err(Verdict::Deny(KILL_SWITCH_REASON.into()).into_response());
        }
        if state.pipeline_templates.generation() == template.generation() {
            return Ok(Admitted {
                config,
                view,
                permit,
                credentials,
                logging,
                behavioral,
                context,
                template,
                gate,
                enforcement_mode,
            });
        }
        drop(gate);
        drop(permit);
    }
    Err(error(
        StatusCode::SERVICE_UNAVAILABLE,
        "ModelWarden configuration changed repeatedly while admitting this call; retry it",
    ))
}

async fn evaluate(state: &AppState, hook: HookToolCall, arrival: std::time::Instant) -> Response {
    let trace_id = Uuid::new_v4();
    // Dropping the request during admission releases its waits, guards and
    // allocation permits. Admission still rechecks kill and template generation.
    let Admitted {
        config,
        view,
        permit,
        credentials,
        logging,
        behavioral,
        context,
        template,
        gate,
        enforcement_mode,
    } = match admit(state, &hook, trace_id, arrival).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    // Each hook request uses the template's shared state. Its capacity policy
    // bounds any selected Judge slot wait using this request's arrival.
    #[cfg(test)]
    lease_tests::pipeline_entered();
    let mut pipeline =
        template.request_pipeline(behavioral, state.hook_budget.policy(arrival, &config));
    let mut allocations =
        pipeline.scope_allocations(view.as_ref().map(|view| view.snapshot()), permit, true);
    let mut scoped = allocations.scope_credentials(Some(credentials), Some(logging));
    scoped.set_behavioral_scope(Some(hook.session_id.clone()));
    // Claude Code tool calls come from Anthropic models: keep the Anthropic
    // source selector for provider-aware tool authorization, but record the
    // hook entry point in the audit wire format.
    scoped.set_upstream_context(&hook.source_format, &hook.client, "", "", "", None);
    scoped.set_audit_wire_label(AUDIT_WIRE_LABEL);
    // Every row of this call names the hook entry point, not the views' wire
    // type (a Codex patch's views are `openai_responses` for enforcement and
    // the judge). Audit/display only.
    scoped.set_audit_provider_label(Some(&hook.tool_call.provider));
    // The judge reads files from the agent's working directory, never the
    // proxy's own directory; the scope restores the previous root on drop.
    scoped.set_judge_client_root(hook.root.clone());
    scoped.set_judge_relative_caveat(hook.relative_caveat);
    // Display only: stamped on this request's audit rows. Set on
    // the scope, which started without one and drops it with the scope.
    scoped.set_client_identity(Some(Arc::clone(&hook.identity)));
    // The resolved session/global mode is stamped on this call's rows.
    scoped.set_enforcement_mode(enforcement_mode);
    if let Some((server, tool)) = &hook.mcp {
        scoped.set_mcp_tool_access_context(server, tool);
    }
    // Codex's freeform `apply_patch` is evaluated through the proxy path's
    // views: the call itself plus one view per file, combined
    // worst-of, so the hook and the proxy give the same verdict for the same
    // patch. A patch Codex's parser rejects is denied (structural removal).
    let patch_views = (hook.client == CODEX_CLIENT
        && hook.tool_call.name == crate::builtin_items::CODEX_PATCH_TOOL)
        .then(|| {
            hook.tool_call.arguments.as_str().map(|input| {
                crate::builtin_items::codex_patch_views(
                    hook.tool_call.index.unwrap_or(0),
                    &hook.tool_call.call_id,
                    input,
                )
            })
        })
        .flatten();
    let mut removal = None;
    // The deciding view's name: its audit row backs the verdict's details.
    let mut deciding_view = None;
    let evaluation = if let Some(views) = &patch_views {
        use crate::builtin_items::ItemDisposition;
        let key = (
            hook.tool_call.index.unwrap_or(0),
            hook.tool_call.call_id.clone(),
        );
        let mut directives = crate::pipeline::BuiltinDirectives::new();
        directives.insert(
            key.clone(),
            crate::pipeline::BuiltinDirective {
                strengthen: views.precheck.clone(),
                record: None,
                computer: None,
            },
        );
        let mut scope = scoped.scope_builtin_items(directives);
        let mut evaluations = Vec::with_capacity(views.calls.len());
        for call in &views.calls {
            evaluations.push(
                scope
                    .evaluate_with_context(
                        &trace_id.to_string(),
                        &hook.session_id,
                        call,
                        &config,
                        context.as_ref(),
                    )
                    .await,
            );
            if scope.allocation_failure().is_some() {
                break;
            }
        }
        if scope.allocation_failure().is_some() {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "ModelWarden allocation evaluation failed",
            );
        }
        let actions = evaluations
            .iter()
            .map(|evaluation| evaluation.final_action.clone())
            .collect::<Vec<_>>();
        let disposition = if actions.len() < views.calls.len() {
            ItemDisposition::Remove(crate::builtin_items::NOT_EVALUATED.into())
        } else {
            crate::builtin_items::item_disposition(&views.parsed, &actions)
        };
        scope.flush_builtin_audit(&key, Some(&disposition)).await;
        drop(scope);
        // The verdict is the item's; its details come from the deciding view.
        let deciding = match &disposition {
            ItemDisposition::Disarm(_) => evaluations
                .iter()
                .position(|evaluation| matches!(evaluation.final_action, FinalAction::Deny(_))),
            ItemDisposition::FoldAsk => evaluations
                .iter()
                .position(|evaluation| evaluation.final_action == FinalAction::Ask),
            ItemDisposition::Deliver | ItemDisposition::Remove(_) => None,
        };
        if matches!(disposition, ItemDisposition::Remove(_)) {
            removal = Some(crate::builtin_items::removal_notice(
                crate::builtin_items::CODEX_PATCH_TOOL,
            ));
        }
        let mut evaluation = evaluations.swap_remove(deciding.unwrap_or(0));
        deciding_view = Some(evaluation.tool_call.name.clone());
        // An approval names the call itself (the patch text), as the proxy
        // path registers it.
        evaluation.tool_call = hook.tool_call.clone();
        evaluation
    } else if let Some(unmapped_reason) = unmapped_or_unclassified_reason(&hook) {
        let key = (
            hook.tool_call.index.unwrap_or(0),
            hook.tool_call.call_id.clone(),
        );
        let mut directives = crate::pipeline::BuiltinDirectives::new();
        directives.insert(
            key.clone(),
            crate::pipeline::BuiltinDirective {
                strengthen: Some(mw_core::types::HeuristicVerdict::Flag(unmapped_reason)),
                record: None,
                computer: None,
            },
        );
        let mut scope = scoped.scope_builtin_items(directives);
        let evaluation = scope
            .evaluate_with_context(
                &trace_id.to_string(),
                &hook.session_id,
                &hook.tool_call,
                &config,
                context.as_ref(),
            )
            .await;
        if scope.allocation_failure().is_some() {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "ModelWarden allocation evaluation failed",
            );
        }
        scope.flush_builtin_audit(&key, None).await;
        drop(scope);
        evaluation
    } else {
        scoped
            .evaluate_with_context(
                &trace_id.to_string(),
                &hook.session_id,
                &hook.tool_call,
                &config,
                context.as_ref(),
            )
            .await
    };
    if scoped.allocation_failure().is_some() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "ModelWarden allocation evaluation failed",
        );
    }
    drop(scoped);
    drop(allocations);
    drop(pipeline);
    // Drop the session gate before publishing the tracker outcome and response.
    drop(gate);

    let final_action = match &removal {
        Some(notice) => FinalAction::Deny(notice.clone()),
        None => evaluation.final_action.clone(),
    };
    // Strike accounting and the stopped check in one step (plan
    // `session-stop-and-owner-review` C2): an operator's lift, or a parallel
    // call crossing the limit, during this evaluation is seen here. Capacity,
    // kill-switch and deadline outcomes neither strike nor reset the streak
    // (judge-concurrency), and a stopped session takes neither until an
    // operator lifts it.
    let outcome = if removal.is_none() && evaluation.is_denial_strike_neutral() {
        SessionOutcome::Neutral
    } else {
        match &final_action {
            FinalAction::Deny(_) => SessionOutcome::Denied,
            FinalAction::Allow => SessionOutcome::Allowed,
            FinalAction::Ask => SessionOutcome::Neutral,
        }
    };
    let turn_id = Uuid::new_v4().to_string();
    let max_denials = config.loop_prevention.max_denials_per_session;
    let drop_on_denial_limit = config.loop_prevention.drop_connection_on_denial_limit;
    let stopped = {
        // Prepare and commit the exact transition under the tracker shard.
        #[cfg(test)]
        lease_tests::boundary(lease_tests::Boundary::BeforeTrackerPrepare);
        let mut prepared = state.session_denial_tracker.prepare_stopped_or_record(
            &hook.session_id,
            Some(&turn_id),
            outcome,
            max_denials,
        );
        #[cfg(test)]
        lease_tests::tracker_prepared(&mut prepared);
        let already_stopped = prepared.commit();
        #[cfg(test)]
        lease_tests::boundary(lease_tests::Boundary::AdmissionFinishedBeforeTrackerDrop);
        // Release the tracker shard and candidate/displaced state before
        // producing the response or awaiting audit operations.
        drop(prepared);
        already_stopped && drop_on_denial_limit
    };
    if stopped && !matches!(final_action, FinalAction::Deny(_)) {
        let stored = stored_audit_event(
            state,
            trace_id,
            &hook.tool_call.call_id,
            deciding_view.as_deref(),
        );
        return session_stops::plain_stop_response(state, &config, &hook, stored.as_ref()).await;
    }
    let verdict = match final_action {
        FinalAction::Deny(reason) if stopped => session_stops::stopped_deny(reason),
        action => verdict_for(action),
    };
    if matches!(verdict, Verdict::None { .. }) {
        return verdict.into_response();
    }
    let stored = stored_audit_event(
        state,
        trace_id,
        &hook.tool_call.call_id,
        deciding_view.as_deref(),
    );
    let details = VerdictDetails::from_evaluation(&evaluation, stored.as_ref());

    verdict_response(verdict, Some(&details))
}

/// Codex tool names and inputs as the proxy path names them. Shell tools (`Bash`,
/// `shell`, `local_shell`, `unified_exec`, `exec_command`, any case) with a command
/// string become `exec_command {cmd, workdir?}`, the shell call the Responses wire
/// carries; a shell tool whose input has no command string (missing, an argv array,
/// a number) is `Err(reason)`, so the hook answers deny instead of evaluating a
/// shape it cannot read. `apply_patch {command}` carries the patch text, which the
/// proxy path holds as the custom tool's text input. MCP tools
/// (`mcp__server__tool`), `write_stdin` (evaluated by name and arguments, as the
/// proxy path sees the raw function call) and anything else keep their name and
/// arguments.
fn map_codex_tool(tool_name: &str, tool_input: &Value) -> Result<(String, Value), String> {
    let lowered = tool_name.to_ascii_lowercase();
    if CODEX_SHELL_TOOLS.contains(&lowered.as_str()) {
        let Some(command) = tool_input
            .get("command")
            .or_else(|| tool_input.get("cmd"))
            .and_then(Value::as_str)
        else {
            return Err(format!(
                "ModelWarden cannot read the command of this Codex {tool_name} call (it has no command string), so it is blocked"
            ));
        };
        let mut arguments = Map::new();
        arguments.insert("cmd".to_string(), Value::String(command.to_string()));
        if let Some(workdir) = tool_input.get("workdir").and_then(Value::as_str) {
            arguments.insert("workdir".to_string(), Value::String(workdir.to_string()));
        }
        return Ok(("exec_command".to_string(), Value::Object(arguments)));
    }
    if lowered == "apply_patch"
        && let Some(patch) = tool_input.get("command").and_then(Value::as_str)
    {
        return Ok(("apply_patch".to_string(), Value::String(patch.to_string())));
    }
    Ok((
        tool_name.to_string(),
        match tool_input {
            Value::Null => arguments_from_value(None),
            input => arguments_from_value(Some(input)),
        },
    ))
}

/// The audit event the pipeline just recorded for this evaluation, when audit
/// storage kept one (`audit.enabled` and the matching `log_*` switch). The store
/// returns events newest first, so a small window is enough.
/// The stored audit row of this evaluation. A call evaluated through several
/// views (a Codex patch) has one row per view under its `call_id`; `view`
/// names the deciding one.
fn stored_audit_event(
    state: &AppState,
    trace_id: Uuid,
    call_id: &str,
    view: Option<&str>,
) -> Option<mw_core::types::AuditEvent> {
    state
        .audit_store
        .get_events(0, 64)
        .into_iter()
        .find(|event| {
            event.trace_id == Some(trace_id)
                && event.call_id.as_deref() == Some(call_id)
                && view.is_none_or(|view| event.tool_name == view)
        })
}

/// Optional explanation attached to `ask` and `deny` verdicts.
#[derive(Debug, Clone, Default, PartialEq)]
struct VerdictDetails {
    heuristic: Option<String>,
    judge_action: Option<String>,
    judge_risk: Option<String>,
    reasoning: Option<String>,
    audit_event_id: Option<Uuid>,
}

/// A label restricted to `[A-Za-z0-9_.:-]`: every other character (spaces,
/// control characters, non-ASCII) becomes `_`, runs collapse, ends are trimmed
/// and the length is bounded. `None` when nothing is left.
fn detail_label(raw: &str) -> Option<String> {
    let mut out = String::new();
    for c in raw.chars() {
        let keep = c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-');
        let c = if keep { c } else { '_' };
        if c == '_' && out.ends_with('_') {
            continue;
        }
        out.push(c);
        if out.len() >= MAX_DETAIL_LABEL_BYTES {
            break;
        }
    }
    let label = out.trim_matches('_');
    (!label.is_empty()).then(|| label.to_string())
}

/// Single-line Judge reasoning, at most [`MAX_DETAIL_REASONING_CHARS`]
/// characters including the ellipsis. The text must already be redacted.
fn detail_reasoning(redacted: &str) -> Option<String> {
    let single_line: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= MAX_DETAIL_REASONING_CHARS {
        return Some(trimmed.to_string());
    }
    let mut bounded: String = trimmed
        .chars()
        .take(MAX_DETAIL_REASONING_CHARS - 1)
        .collect();
    bounded.push('…');
    Some(bounded)
}

impl VerdictDetails {
    /// Built from the evaluation and, when audit storage kept it, the stored
    /// audit event: the event's `judge_reasoning` is the audit's own redacted
    /// text. Without a stored event the verdict's reasoning goes through the
    /// same `redact_text` the audit formatter applies.
    fn from_evaluation(
        evaluation: &mw_core::types::Evaluation,
        stored: Option<&mw_core::types::AuditEvent>,
    ) -> Self {
        Self::from_parts(
            &evaluation.heuristic_verdict,
            evaluation.judge_verdict.as_ref(),
            stored,
        )
    }

    fn from_parts(
        heuristic: &mw_core::types::HeuristicVerdict,
        judge: Option<&mw_core::types::JudgeVerdict>,
        stored: Option<&mw_core::types::AuditEvent>,
    ) -> Self {
        let heuristic = match heuristic {
            mw_core::types::HeuristicVerdict::Allow => None,
            mw_core::types::HeuristicVerdict::Block(reason)
            | mw_core::types::HeuristicVerdict::Flag(reason) => detail_label(reason),
        };
        let judge_action =
            judge.and_then(|v| detail_label(&format!("{:?}", v.action).to_lowercase()));
        let judge_risk =
            judge.and_then(|v| detail_label(&format!("{:?}", v.risk_level).to_lowercase()));
        let reasoning = judge.and_then(|v| {
            let text = match stored.and_then(|event| event.judge_reasoning.as_deref()) {
                Some(stored_text) => stored_text.to_string(),
                None => mw_core::redaction::redact_text(&v.reasoning),
            };
            detail_reasoning(&text)
        });
        Self {
            heuristic,
            judge_action,
            judge_risk,
            reasoning,
            audit_event_id: stored.map(|event| event.event_id),
        }
    }

    fn to_json(&self) -> Option<Value> {
        let mut map = Map::new();
        if let Some(value) = &self.heuristic {
            map.insert("heuristic".into(), json!(value));
        }
        if let Some(value) = &self.judge_action {
            map.insert("judge_action".into(), json!(value));
        }
        if let Some(value) = &self.judge_risk {
            map.insert("judge_risk".into(), json!(value));
        }
        if let Some(value) = &self.reasoning {
            map.insert("reasoning".into(), json!(value));
        }
        if let Some(id) = self.audit_event_id {
            map.insert("audit_event_id".into(), json!(id.to_string()));
            map.insert(
                "audit_url".into(),
                json!(format!("{AUDIT_EVENT_URL_PREFIX}{id}")),
            );
        }
        (!map.is_empty()).then_some(Value::Object(map))
    }
}

/// Answer an evaluated denial with its bounded reason and optional details.
fn verdict_response(verdict: Verdict, details: Option<&VerdictDetails>) -> Response {
    let reason = match verdict {
        Verdict::Deny(reason) => reason,
        other => return other.into_response(),
    };
    let mut body = Map::new();
    body.insert("decision".into(), json!("deny"));
    body.insert("reason".into(), json!(bounded_reason(&reason)));
    if let Some(details) = details.and_then(VerdictDetails::to_json) {
        body.insert("details".into(), details);
    }
    (StatusCode::OK, Json(Value::Object(body))).into_response()
}

/// Map a pipeline action to the Free hook verdict, folding Ask into Deny.
fn verdict_for(action: FinalAction) -> Verdict {
    match action {
        FinalAction::Allow => Verdict::None { notice: None },
        FinalAction::Deny(reason) => Verdict::Deny(reason),
        FinalAction::Ask => Verdict::Deny(ASK_FOLDED_REASON.into()),
    }
}

// Judge concurrency S4: the shared slot, session gates and the hook budget.
#[cfg(test)]
mod concurrency_tests;
// user04 S3: the terminal identity on hook audit rows.
#[cfg(test)]
mod identity_tests;
// Look-back fix 2: the judge's boundary is the session's project folder.
#[cfg(test)]
mod root_boundary_tests;
// S6a: an OpenCode Code Mode `execute` always goes to the judge.
#[cfg(test)]
mod code_mode_tests;
// Mistral Vibe hooks evaluate every call without proxy-path dedupe.
#[cfg(test)]
mod antigravity_tests;
#[cfg(test)]
mod vibe_tests;

const MAX_FREE_OUTCOME_BODY_BYTES: usize = 16 * 1024;
const INVALID_FREE_OUTCOME_MESSAGE: &str = "Invalid hook outcome request";
const FREE_OUTCOME_TOO_LARGE_MESSAGE: &str = "Hook outcome request is too large";

#[derive(Deserialize)]
struct FreeHookOutcomeReport {
    session_id: String,
    outcome: String,
    client: Option<String>,
    tool_use_id: Option<String>,
    tool_name: Option<String>,
}

fn valid_free_hook_outcome_report(report: &FreeHookOutcomeReport) -> bool {
    valid_native_session_id(&Value::String(report.session_id.clone())).is_some()
        && matches!(report.outcome.as_str(), "ran" | "failed" | "denied")
        && report.client.as_deref().is_none_or(is_client_label)
        && report
            .tool_use_id
            .as_deref()
            .is_none_or(|id| is_label(id, MAX_TOOL_USE_ID_BYTES))
        && report.tool_name.as_deref().is_none_or(|name| {
            !name.is_empty()
                && name.len() <= MAX_TOOL_NAME_BYTES
                && !name.chars().any(char::is_control)
        })
}

fn free_outcome_content_length(headers: &HeaderMap) -> Result<(), StatusCode> {
    let values = headers.get_all(axum::http::header::CONTENT_LENGTH);
    if values.iter().any(|value| {
        let bytes = value.as_bytes();
        bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit)
    }) {
        return Err(StatusCode::BAD_REQUEST);
    }
    for value in values.iter() {
        let declared = value.as_bytes().iter().try_fold(0_u64, |length, &digit| {
            length.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
        });
        if declared.is_none_or(|length| length > MAX_FREE_OUTCOME_BODY_BYTES as u64) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    if values.iter().count() > 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn free_outcome_error(status: StatusCode) -> Response {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        error(
            StatusCode::PAYLOAD_TOO_LARGE,
            FREE_OUTCOME_TOO_LARGE_MESSAGE,
        )
    } else {
        error(StatusCode::BAD_REQUEST, INVALID_FREE_OUTCOME_MESSAGE)
    }
}

/// Authenticate and validate a bounded compatibility report without recording data.
pub(crate) async fn handle_hook_tool_outcome(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut request: Request,
) -> Response {
    {
        // Match the existing publisher and prepared-client-key lock order.
        let _writer = state.config_write_lock.lock().await;
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_api_key(&headers, &config, &client_key)
            && !validate_anthropic_api_key(&headers, &config, &client_key)
        {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    if let Err(status) = free_outcome_content_length(&headers) {
        return free_outcome_error(status);
    }
    DefaultBodyLimit::max(MAX_FREE_OUTCOME_BODY_BYTES).apply(&mut request);
    let body = match Bytes::from_request(request, &state).await {
        Ok(body) => body,
        Err(rejection) => return free_outcome_error(rejection.status()),
    };
    if std::str::from_utf8(&body).is_err() {
        return free_outcome_error(StatusCode::BAD_REQUEST);
    }
    let body = surrogates::replace_lone_surrogate_escapes(body);
    if body
        .iter()
        .copied()
        .find(|byte| !matches!(*byte, b' ' | b'\n' | b'\r' | b'\t'))
        != Some(b'{')
    {
        return free_outcome_error(StatusCode::BAD_REQUEST);
    }
    let report = match serde_json::from_slice::<FreeHookOutcomeReport>(&body) {
        Ok(report) => report,
        Err(_) => return free_outcome_error(StatusCode::BAD_REQUEST),
    };
    if !valid_free_hook_outcome_report(&report) {
        return free_outcome_error(StatusCode::BAD_REQUEST);
    }
    (StatusCode::OK, Json(json!({"recorded": false}))).into_response()
}
