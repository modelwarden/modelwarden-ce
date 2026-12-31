//! Client-hook tool-call gate: `POST /v1/hooks/tool-call`.
//!
//! Hook-capable coding agents (Claude Code first) send each tool call to the
//! local proxy just before running it. The client's own model traffic never
//! passes through here and no upstream request is made; this endpoint only
//! evaluates the reported call through the standard safety pipeline.
//!
//! Admission follows `handlers/messages.rs` (kill switch, client key, session
//! denial limit, license decision) and evaluation follows the MCP gateway owner
//! path (`mcp_gateway/owner.rs`): allocation capture and permit, scoped
//! credentials, the shared pipeline, `evaluate_with_context_and_policy`. The
//! pipeline records the audit event itself, with provider `hook:{client}` and
//! wire format [`AUDIT_WIRE_LABEL`].
//!
//! Verdict contract, `{"decision": "none" | "deny" | "ask", "reason"?, "notice"?}`:
//! - `none`: no objection. Clients keep their own permission flow and must
//!   never turn this into an explicit approval.
//! - `deny`: block the call; `reason` explains why.
//! - `ask`: ask the user through the client's own confirmation surface. Only
//!   while the approval flow is active in the effective config (a Pro+
//!   entitlement); otherwise an Ask is folded into `deny`, exactly as proxy
//!   mode does with approvals off.
//!
//! `deny` and `ask` verdicts that came from an evaluation also carry an optional
//! `details` object: the heuristic rule label, the
//! Judge's action/risk, the Judge's reasoning exactly as the audit stores it
//! (redacted, one line, at most 300 characters), the audit event id and the
//! dashboard path of that event. `reason` stays the one-line summary old
//! clients already show. `POST /v1/hooks/tool-outcome` (module `outcome`) lets the
//! client report what the user chose for an `ask`; it links an audit event to
//! the ask, may withdraw that call's pending hold, and never changes
//! enforcement. `POST /v1/hooks/permission-hold` (module `permission_hold`) is
//! the PermissionRequest hook of Claude Code and ZCode: it lists the asked call
//! on the Approvals page while the client's own dialog is open, and the first
//! answer wins. PreToolUse never answers `allow`; the PermissionRequest hold answers
//! `allow` only after an operator approved that exact call with dashboard
//! authentication enabled. A dashboard approval of a queued Claude Code (or
//! ZCode) hold lets the identical retry through once (`none`).
//!
//! Codex (`client: "codex"`): the hook runs just before Codex executes a call. Codex
//! tool names and inputs are mapped to the proxy path's shapes (`Bash {command}` to
//! `exec_command {cmd}`, `apply_patch {command}` to the patch text, MCP unchanged), so
//! heuristics, Judge, chains and audit see the same call. A call the proxy path already
//! evaluated (`dedupe`) answers `none` without evaluation or audit, so each call is
//! checked exactly once. A Codex `ask` WAITS here: it is registered in the approvals
//! registry (Approvals page, notifications, native audit) and the answer is the
//! operator's decision, `none` on approve and `deny` on deny or expiry; Codex ignores a
//! hook `ask`, so it is never returned for Codex. Without an active approval flow the
//! ask folds to `deny` as for every client.
//!
//! OpenCode (`client: "opencode"`): its plugin's `tool.execute.before` can only let a
//! call run or refuse it, so an OpenCode `ask` waits here exactly like a Codex one,
//! within [`OPENCODE_HOOK_BUDGET_SECS`]. Tool names and inputs are OpenCode's own (the
//! proxy path sees the same names for its ModelWarden routes); a call that path already
//! evaluated is skipped only when its digest matches (`dedupe`).
//!
//! pi (`client: "pi"`): its extension's `tool_call` handler can only let a call run or
//! block it, so a pi `ask` waits here like an OpenCode one, within
//! [`PI_HOOK_BUDGET_SECS`]. Tool names and inputs are pi's own, as on the proxy path
//! for its ModelWarden routes, and the same digest match skips a call that path
//! already evaluated.
//!
//! Vibe (`client: "vibe"`): Mistral Vibe's `pre_tool` plugin hook can only allow or
//! deny a call, so a Vibe `ask` waits here like a pi one without a dialog, within
//! [`VIBE_HOOK_BUDGET_SECS`]. Tool names and inputs are Vibe's own model-facing
//! names, as on the proxy path. A call that path already evaluated is not skipped:
//! every Vibe hook call is evaluated in full.
//!
//! Antigravity (`client: "antigravity"`): Antigravity's native `PreToolUse` hook
//! returns empty stdout for no opinion or a JSON deny object (`force_ask` can run
//! unchecked under always-proceed / `-p` mode), so an Antigravity `ask` is held
//! here on the Approvals page within [`ANTIGRAVITY_HOOK_BUDGET_SECS`] (honoring
//! optional `hold_secs` clamped to [10, 540]). The plugin canonicalizes native
//! tool calls (`run_command` → `Bash`, `read_file` → `Read`, `write_file` →
//! `Write`, `edit_file` → `Edit`, `call_mcp_tool` → `mcp__server__tool`). Every
//! Antigravity hook call is evaluated in full.
//!
//! ZCode (`client: "zcode"`): its PreToolUse hook can answer `ask`, so ZCode shows
//! its own approval card, and its PermissionRequest hook holds the call on the
//! Approvals page exactly like Claude Code's (first answer wins); an `ask` is
//! returned as `ask` and never held here. ZCode's tools already have Claude
//! Code's names and input shapes (`Bash {command}`, `Read`/`Write`/`Edit
//! {file_path…}`, MCP `mcp__server__tool`), so they are evaluated unchanged;
//! ZCode's own `ApplyPatch {patch_text}`, `Agent`/`Task` and node-REPL `js*`
//! tools keep their names too. ZCode names a session `sess_<id>` in its hooks
//! but sends the bare `<id>` as `x-session-id` on model requests, so the hook's
//! session is keyed by that bare id ([`client_session_id`]): a ZCode session
//! that also uses a ModelWarden route has one session, and a call the route
//! already evaluated is skipped by the same digest match as OpenCode's.
//!
//! `enabled=false` and license safety bypass answer `none` without evaluation
//! or audit, matching transparent-proxy semantics. Model-request rate limits
//! do not apply: a hook call is a tool-call check, not a model request.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mw_core::SessionOutcome;
use mw_core::client_identity::{
    ClientIdentity, CwdSource, IdentitySource, deserialize_lenient_text, lenient_text,
};
use mw_core::config::{ApprovalsMode, ModelWardenConfig};
use mw_core::types::{FinalAction, ProviderFormat, ToolCall};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use uuid::Uuid;

use crate::allocations_runtime::AllocationFailure;
use crate::auth::validate_hook_client_key;
use crate::providers::{arguments_from_value, derived_call_id};
use crate::response::valid_native_session_id;
use crate::server::AppState;

/// Owner #20231 and review #20224/#20240: the client's conversation follows
/// `judge.context_token_budget`, and no message is cut to a fixed length
/// here (this cap used to be 20 messages of 4,000 characters each, which cut
/// a long last prompt before the budget saw it). What stays is a backstop
/// against runaway input, far above any budget the judge is given: the
/// budget loop in `judge_context` decides what the judge is shown.
///
/// Messages kept at most.
const CONTEXT_BACKSTOP_MESSAGES: usize = 1_000;
/// Characters kept at most, whatever the budget: about a million tokens,
/// three times the largest budget measured (320k tokens).
const CONTEXT_BACKSTOP_MIN_CHARS: usize = 4_000_000;
/// The backstop as a multiple of the whole budget, so a larger configured
/// budget never meets it first.
const CONTEXT_BACKSTOP_BUDGET_MULTIPLE: usize = 4;
/// The budget's characters per estimated token (`judge_context`'s estimate).
const CONTEXT_CHARS_PER_TOKEN: usize = 4;
/// Written by the gateway, never copied from the client, when the backstop
/// left messages out: `{"messages_dropped": N, "user_messages_dropped": U}`
/// (U: the `user`-role rows among them, review #20477 finding 11).
pub(crate) const CONTEXT_BACKSTOP_KEY: &str = "modelwarden_context_backstop";

/// Characters of client conversation kept at most for this configuration.
fn context_backstop_chars(config: &ModelWardenConfig) -> usize {
    (config.judge.context_token_budget as usize)
        .saturating_mul(CONTEXT_CHARS_PER_TOKEN)
        .saturating_mul(CONTEXT_BACKSTOP_BUDGET_MULTIPLE)
        .max(CONTEXT_BACKSTOP_MIN_CHARS)
}

/// The user's own words as the client sent them: a user message that is not
/// an automated workspace wake line, a relayed agent post, or a message typed
/// but not yet shown to the agent.
fn is_shown_user_words(role: &str, text: &str) -> bool {
    role == "user"
        && !crate::judge_context::is_workspace_wake_line(text)
        && !crate::judge_context::is_agent_relay(text)
        && !user_memory::is_pending(text)
}

/// Extract visible text from string or multi-part `content: [...]` hook message.
fn extract_message_text(content: &Value) -> Option<std::borrow::Cow<'_, str>> {
    match content {
        Value::String(text) => Some(std::borrow::Cow::Borrowed(text.as_str())),
        Value::Array(parts) => {
            let joined = parts
                .iter()
                .filter_map(|part| {
                    let kind = part.get("type").and_then(Value::as_str);
                    if !matches!(kind, None | Some("text" | "input_text" | "output_text")) {
                        return None;
                    }
                    part.get("text")
                        .and_then(Value::as_str)
                        .filter(|text| !text.is_empty())
                })
                .collect::<Vec<_>>()
                .join("\n");
            (!joined.is_empty()).then_some(std::borrow::Cow::Owned(joined))
        }
        _ => None,
    }
}

/// The messages within the backstop, in their order. Over it, assistant
/// messages are left out oldest first, then user messages; the newest of
/// the user's own words is never left out, even when it alone is larger.
fn within_backstop<S: AsRef<str>>(messages: &[(&str, S)], max_chars: usize) -> Vec<bool> {
    let mut keep = vec![true; messages.len()];
    let mut chars: usize = messages
        .iter()
        .map(|(_, text)| text.as_ref().chars().count())
        .sum();
    let mut count = messages.len();
    if chars <= max_chars && count <= CONTEXT_BACKSTOP_MESSAGES {
        return keep;
    }
    let last_prompt = messages
        .iter()
        .rposition(|(role, text)| is_shown_user_words(role, text.as_ref()));
    for role in ["assistant", "user"] {
        for (index, (message_role, text)) in messages.iter().enumerate() {
            if chars <= max_chars && count <= CONTEXT_BACKSTOP_MESSAGES {
                return keep;
            }
            if *message_role != role || Some(index) == last_prompt {
                continue;
            }
            keep[index] = false;
            chars -= text.as_ref().chars().count();
            count -= 1;
        }
    }
    keep
}

/// Client conversation context, bounded and redacted before the judge sees
/// it: user/assistant text messages only (supporting string and multi-part text
/// arrays), each whole, within the backstop ([`within_backstop`]), passed
/// through the same secret redaction as file contents.
fn judge_context_messages(context: &Value, config: &ModelWardenConfig) -> Value {
    let messages = context["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    // The body itself is bounded (the hook route's body limit), so reading
    // every text message is too.
    let texts: Vec<(&str, std::borrow::Cow<'_, str>)> = messages
        .iter()
        .filter_map(|message| {
            let role = message.get("role")?.as_str()?;
            let content = extract_message_text(message.get("content")?)?;
            (matches!(role, "user" | "assistant") && !content.trim().is_empty())
                .then_some((role, content))
        })
        .collect();
    let keep = within_backstop(&texts, context_backstop_chars(config));
    let recent: Vec<(&str, &str)> = texts
        .iter()
        .zip(&keep)
        .filter_map(|((role, text), kept)| kept.then_some((*role, text.as_ref())))
        .collect();
    let dropped = texts.len() - recent.len();
    // review #20477 finding 11: the backstop drops user rows too (after every
    // assistant row), so it says how many, and the judge's note never claims
    // the user's messages were all kept when one went.
    let users_dropped = texts
        .iter()
        .zip(&keep)
        .filter(|((role, _), kept)| !**kept && *role == "user")
        .count();
    let redacted =
        crate::judge_files::redact_all_for_judge(recent.iter().map(|(_, text)| *text), config);
    let kept: Vec<Value> = recent
        .iter()
        .zip(redacted)
        // Rebuild every incoming message from these two fields only. In
        // particular, discard client-supplied `mw_restored` before H2 runs;
        // only UserMemory may mark words it actually restores.
        .map(|((role, _), content)| json!({"role": role, "content": content}))
        .collect();
    let mut out = json!({"messages": kept});
    if dropped > 0 {
        out[CONTEXT_BACKSTOP_KEY] = json!({
            "messages_dropped": dropped,
            "user_messages_dropped": users_dropped,
        });
    }
    // BUG-019-09: never forward external caller `modelwarden_records: escaped-v2`
    // into judge prompt selection.
    // The plugin's declaration that its context carries the user's latest
    // requests: what lets the judge mark the newest request.
    if let Some(mark) = context.get(crate::judge_context::LATEST_REQUESTS_KEY) {
        out[crate::judge_context::LATEST_REQUESTS_KEY] = mark.clone();
    }
    out
}

mod dedupe;
pub(crate) mod delegation;
pub(crate) mod operator_audit;
pub(crate) mod operator_sessions;
mod outcome;
mod permission_hold;
pub(crate) mod session_goal;
pub(crate) mod session_judge_instructions;
pub(crate) mod session_modes;
pub(crate) mod session_stops;
pub(crate) mod stop;
mod surrogates;
#[cfg(test)]
mod tests;
pub(crate) mod user_memory;

#[allow(unused_imports)]
pub(crate) use dedupe::note_proxy_evaluation;
pub(crate) use dedupe::{NotedVerdict, note_proxy_evaluation_with_verdict, policy_generation};
pub(crate) use outcome::handle_hook_tool_outcome;
pub(crate) use permission_hold::handle_hook_permission_hold;
pub(crate) use stop::handle_hook_stop;

/// Audit `wire_format` for evaluations that arrive through client hooks.
pub(crate) const AUDIT_WIRE_LABEL: &str = "hook";

const MAX_TOOL_NAME_BYTES: usize = 256;
const MAX_CLIENT_LABEL_BYTES: usize = 64;
const MAX_TOOL_USE_ID_BYTES: usize = 256;
const MAX_AGENT_ID_BYTES: usize = 128;
/// The longest reason a hook reply carries ([`bounded_reason`]).
pub(crate) const MAX_REASON_CHARS: usize = 512;
/// The `client` label of the Codex plugin's hooks.
const CODEX_CLIENT: &str = "codex";
/// OpenCode's plugin (`tool.execute.before`): tool names and inputs are
/// OpenCode's own, as on the proxy path for its ModelWarden routes.
const OPENCODE_CLIENT: &str = "opencode";
/// Longest an OpenCode ask waits for the operator. OpenCode waits for its plugin
/// hooks without a timeout of its own; the plugin's deadline is 600 s, which covers
/// the evaluation budget (`HOOK_END_TO_END_BUDGET`, 240 s) plus this hold and its
/// 5 s grace.
const OPENCODE_HOOK_BUDGET_SECS: u64 = 300;
/// pi's extension (`tool_call`): tool names and inputs are pi's own, as on the
/// proxy path for its ModelWarden routes.
const PI_CLIENT: &str = "pi";
/// Bun-compiled `pi-bolt` extension client (`tool_call`): shares pi's tool shapes
/// and dialog/hold semantics.
pub(crate) const PI_BOLT_CLIENT: &str = "pi-bolt";
/// Longest a pi ask waits for the operator. pi waits for its extension's
/// handler without a timeout of its own (a 330 s handler ran to the end); the
/// extension's deadline is 600 s, which covers the evaluation budget
/// (`HOOK_END_TO_END_BUDGET`, 240 s) plus this hold and its 5 s grace.
const PI_HOOK_BUDGET_SECS: u64 = 300;
/// Hermes Agent's plugin (`pre_tool_call` / `pre_llm_call` hooks): canonicalized
/// tool names (`Bash`/`Read`/`Write`/`Edit`/`mcp__*`), held approval wait on ask.
pub(crate) const HERMES_CLIENT: &str = "hermes";
/// Longest a Hermes ask waits for the operator inside `/v1/hooks/tool-call`.
const HERMES_HOOK_BUDGET_SECS: u64 = 300;
/// Mistral Vibe's plugin (`pre_tool` hook): tool names and inputs are Vibe's own
/// model-facing names, as on the proxy path.
const VIBE_CLIENT: &str = "vibe";
/// Longest a Vibe ask waits for the operator. Vibe's hook can only allow or
/// deny, so its ask is held here; its `hooks.toml` timeout is 600 s, which
/// covers the evaluation budget (`HOOK_END_TO_END_BUDGET`, 240 s) plus this
/// hold and its 5 s grace.
const VIBE_HOOK_BUDGET_SECS: u64 = 300;
/// Antigravity's native plugin (`PreToolUse` hook): tool calls are canonicalized
/// to ModelWarden's standard shapes (`Bash`/`Read`/`Write`/`Edit`/`mcp__*`),
/// and `ask` is held here on the Approvals page because Antigravity's hook
/// `force_ask` can run unchecked under always-proceed / print mode.
pub(crate) const ANTIGRAVITY_CLIENT: &str = "antigravity";
/// Longest an Antigravity ask waits for the operator inside `/v1/hooks/tool-call`.
const ANTIGRAVITY_HOOK_BUDGET_SECS: u64 = 300;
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
const CODEX_HOOK_BUDGET_SECS: u64 = 840;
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
    // The tool our catalog's `shell_type: "shell_command"` names (review #23862).
    "shell_command",
];
/// Judge reasoning kept in `details.reasoning`, ellipsis included.
const MAX_DETAIL_REASONING_CHARS: usize = 300;
const MAX_DETAIL_LABEL_BYTES: usize = 120;
/// Dashboard path of one audit event (`handlers/audit.rs` deep link).
const AUDIT_EVENT_URL_PREFIX: &str = "/admin/audit?event_id=";

const KILL_SWITCH_REASON: &str = crate::pipeline::capacity::KILL_SWITCH_DENY_REASON;
const SESSION_DROPPED_REASON: &str = "ModelWarden stopped this session after repeated denied tool calls; the owner can lift the stop on the ModelWarden Approvals page";
const ASK_REASON: &str = "ModelWarden policy asks for confirmation before this tool call";
const ASK_FOLDED_REASON: &str = "ModelWarden policy requires confirmation for this tool call; the approval flow is off, so it is blocked";
const NO_TIME_TO_HOLD_REASON: &str = "[Approval deadline] ModelWarden policy asks for confirmation, but the evaluation used the time this plugin waits, so the call cannot be held for approval; it is blocked";
const HOLD_CUT_REASON: &str = "[Approval deadline] ModelWarden policy asks for confirmation; no decision came before this plugin stops waiting, so the approval was withdrawn and the call is blocked";
/// A held Ask ends this long before the answer deadline, so its own denial,
/// not the deadline's, answers the call.
const HOLD_ANSWER_LEAD: std::time::Duration = std::time::Duration::from_secs(1);
/// The shortest approval window worth holding for (the hold's grace).
const MIN_HOLD_WINDOW: std::time::Duration =
    std::time::Duration::from_millis(crate::hook_deadline::ASK_HOLD_GRACE_MS);
/// The `decision_source` of a call answered by its plugin's deadline.
pub(crate) const ANSWER_DEADLINE_SOURCE: &str = "hook_deadline";
/// The `decision_source` of a call whose check panicked (review #28217).
pub(crate) const PANIC_SOURCE: &str = "hook_internal_panic";

// The panic guard in `answer_hook_tool_call` needs unwinding: built with
// `panic = "abort"`, the first panicking check would end the proxy instead of
// denying one call. Tests always unwind whatever the profile says, so no test
// can show this; the build refuses instead (review #28261).
#[cfg(not(panic = "unwind"))]
compile_error!(
    "mw-proxy needs panic = \"unwind\": the hook gateway answers a panicking check with a Deny"
);

#[derive(Debug, Deserialize)]
struct HookToolCallRequest {
    #[serde(default)]
    delegation_receipt: Option<Value>,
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
    /// Display-only terminal identity fields (user04): the subagent type, the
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
    /// The OS of the machine the agent runs on (`linux`, `windows`, `macos`,
    /// or the runtimes' `win32`/`darwin`), which picks the judge's read
    /// lists (owner #20126). Lenient: missing, another JSON type or an
    /// unknown value means the proxy host's OS, never "no list".
    #[serde(default)]
    client_os: Option<Value>,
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
    /// it. Another JSON type is dropped like the identity fields (user04 M-1);
    /// a string that is not a short ASCII label fails the call.
    #[serde(default, deserialize_with = "deserialize_lenient_text")]
    agent_id: Option<String>,
    /// pi with a UI shows an ask in its own dialog as well as on Approvals
    /// (parity row 6): `1` asks for an `ask` verdict instead of a held one.
    /// Only pi's flag counts; without it the proxy holds pi's ask itself.
    #[serde(default)]
    can_ask: Option<u8>,
    /// OpenCode/pi: MODELWARDEN_HOLD_SECS as the client's requested hold.
    /// Read leniently: anything but a positive integer is ignored, as if
    /// absent, so a malformed field never fails the call.
    #[serde(default)]
    hold_secs: Option<Value>,
    /// The plugin's own total wait for this call in ms, counted from just
    /// before it sent the request, any Ask that follows inside the same wait
    /// included (0.2.0 wire contract, release-downloads #21034). The proxy
    /// only answers sooner because of it. Read leniently: anything but a
    /// positive integer is ignored, as if absent (an old plugin: 240 s).
    #[serde(default)]
    client_deadline_ms: Option<Value>,
    /// Client-agnostic marker set by a hook plugin when it could not map the
    /// tool name or its expected argument shape (review #23455 / review #23456).
    /// Any marked call is strengthened to Flag so the judge always reviews it
    /// with full arguments (never silently allowed). Lenient: `true` or `1`.
    #[serde(default)]
    tool_unmapped: Option<Value>,
    /// Optional generic correlation context supplied by host harnesses or
    /// orchestrators (merged with `X-ModelWarden-*` headers).
    #[serde(default)]
    client_context: Option<mw_core::types::ClientContext>,
}

/// A validated hook request.
struct HookToolCall {
    delegation: Option<delegation::Presentation>,
    client: String,
    session_id: String,
    tool_call: ToolCall,
    /// True when the client supplied `tool_use_id` (otherwise `call_id` is derived).
    explicit_tool_use_id: bool,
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
    /// The client's OS as reported (or the proxy host's): picks the judge's
    /// read lists and is named in the audit (owner #20126).
    client_os: mw_core::config::ClientOsReport,
    /// The terminal (agent session) this call came from, as the client
    /// reported it (user04). A display copy for the audit rows: never a
    /// verdict, judge or matching input.
    identity: Arc<ClientIdentity>,
    /// Optional generic correlation context from headers or hook payload.
    client_context: Option<mw_core::types::ClientContext>,
    /// Request-shaped context (`{"messages": [...]}`) for the judge.
    context: Option<Value>,
    /// Set when the call's shape cannot be evaluated (a Codex shell tool without a
    /// command string): answered with this deny reason instead of an evaluation.
    forced_deny: Option<String>,
    /// Claude Code's subagent id, when a subagent made the call.
    agent_id: Option<String>,
    /// The client shows an `ask` in its own dialog and holds the call through
    /// the permission-hold endpoint: Claude Code, or pi or OpenCode with `can_ask: 1`.
    dialog_ask: bool,
    /// OpenCode/pi's requested hold TTL (already positive; clamped when used).
    hold_secs: Option<u64>,
    /// The plugin's declared wait for this call (positive), when it sent one.
    client_deadline: Option<std::time::Duration>,
    /// True when the hook plugin reported an unmapped tool name or unexpected
    /// argument shape (`tool_unmapped: true`); forces judge review.
    tool_unmapped: bool,
    /// When the answer must have left: the declared wait (clamped for the
    /// client) from arrival, less the margin. Set once the call arrived; an
    /// Ask held after the evaluation ends before it (contract v1.1, #21035).
    answer_by: Option<std::time::Instant>,
    /// Optional explicit remote wrapper peer id (`x-modelwarden-wrapper-peer`).
    wrapper_peer: Option<String>,
    /// TCP peer IP address from Axum `ConnectInfo` when served over a socket.
    remote_peer_ip: Option<std::net::IpAddr>,
}

enum Verdict {
    None {
        notice: Option<std::borrow::Cow<'static, str>>,
    },
    Deny(String),
    Ask(String),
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
            Verdict::Ask(reason) => {
                body.insert("decision".into(), json!("ask"));
                body.insert("reason".into(), json!(bounded_reason(&reason)));
            }
        }
        let denies = body.get("decision") == Some(&json!("deny"));
        let mut response = (StatusCode::OK, Json(Value::Object(body))).into_response();
        if denies {
            response.extensions_mut().insert(HookDenial);
        }
        response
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
/// `x-modelwarden-client` (user04 S7) share it.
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

/// The terminal identity of a hook call (user04): the client label, the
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
    let hold_secs = request
        .hold_secs
        .as_ref()
        .and_then(Value::as_u64)
        .filter(|secs| *secs > 0);
    let client_deadline = declared_wait(request.client_deadline_ms.as_ref());
    let tool_unmapped = request
        .tool_unmapped
        .as_ref()
        .is_some_and(|v| v.as_bool() == Some(true) || v.as_u64() == Some(1));
    // OpenCode with a terminal (`can_ask: 1`) asks in OpenCode's own permission
    // prompt, as pi asks in its dialog (owner, Reviewer/pi-plugin #2299).
    let dialog_ask = permission_hold::is_dialog_hold_client(&client)
        || (matches!(
            client.as_str(),
            PI_CLIENT | PI_BOLT_CLIENT | OPENCODE_CLIENT
        ) && request.can_ask == Some(1));
    let call_id = match request.tool_use_id {
        Some(id) if is_label(&id, MAX_TOOL_USE_ID_BYTES) => id,
        Some(_) => return Err("tool_use_id must be a short ASCII identifier"),
        None => derived_call_id(&ProviderFormat::Anthropic, 0, &tool_name),
    };
    // The OS whose judge read lists apply (owner #20126): reported by the
    // plugin, or the proxy host's when missing or not one of the known names.
    let client_os =
        mw_core::config::ClientOsReport::from_reported(lenient_text(request.client_os.as_ref()));
    let mut identity = hook_identity(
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
    );
    identity.set_client_os(client_os);
    let identity = Arc::new(identity);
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
            Value::String(raw) if tool_name == crate::builtin_items::CODEX_PATCH_TOOL => {
                // Freeform `apply_patch` sent as a JSON-quoted string stays a
                // string rather than failing JSON-object validation.
                serde_json::from_str::<String>(raw)
                    .map(Value::String)
                    .unwrap_or_else(|_| arguments_from_value(Some(&request.tool_input)))
            }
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
    let delegation = delegation::Presentation::from_request(
        request.delegation_receipt,
        request.context.as_ref(),
    );
    let context = request
        .context
        .filter(|context| context.get("messages").is_some_and(Value::is_array))
        .map(|context| {
            let mut kept = json!({"messages": context["messages"].clone()});
            // BUG-019-09: do NOT trust caller-supplied `context["records"] == "escaped-v2"`;
            // untrusted hook callers must not disable `[tool call` / `[tool result` escaping.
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
        delegation,
        root,
        relative_caveat,
        client_os,
        context,
        explicit_tool_use_id,
        dialog_ask,
        hold_secs,
        client_deadline,
        tool_unmapped,
        answer_by: None,
        wrapper_peer: None,
        remote_peer_ip: None,
        forced_deny,
        identity,
        client_context: request.client_context.and_then(|c| c.sanitized()),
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

/// `POST /v1/hooks/tool-call`: the decision, plus the session's licence
/// warning when its display slot is due (§10.7.1). An answer that is a
/// licence refusal is counted once here, after the key check that every
/// refusal follows (review #21984).
pub(crate) async fn handle_hook_tool_call(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_peer_ip = crate::response::remote_peer_ip_from_connect_info(connect_info);
    answer_hook_tool_call(state, headers, body, remote_peer_ip).await
}

async fn answer_hook_tool_call(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    remote_peer_ip: Option<std::net::IpAddr>,
) -> Response {
    // The hook's end-to-end budget counts from here (owner Q1).
    let arrival = std::time::Instant::now();
    let body = surrogates::replace_lone_surrogate_escapes(body);
    // A declared deadline bounds the whole answer (review #21088): the key
    // check, admission, context, judge, hold, licence warning and T. When it
    // ends first the request future is dropped, as when a client hangs up
    // (a hold is withdrawn, gates and permits are released, an audit write
    // already in `spawn_blocking` completes), and the call is denied at once.
    let deadline = declared_deadline(&body, arrival);
    let answered = std::sync::OnceLock::new();
    let answer = async {
        let response = decide_hook_tool_call(
            &state,
            headers,
            body.clone(),
            arrival,
            remote_peer_ip,
            &answered,
        )
        .await;
        #[cfg(test)]
        if STEP_PANIC.try_with(|_| ()).is_ok() {
            panic!("a test's panicking check");
        }
        #[cfg(test)]
        if let Ok(pause) = STEP_PAUSE.try_with(Arc::clone) {
            pause.notified().await;
        }
        let response = with_hook_budget(&state, response).await;
        #[cfg(test)]
        if let Ok(block) = STEP_BLOCK.try_with(|block| *block) {
            // Synchronous work at the end of the answer's last poll.
            std::thread::sleep(block);
        }
        response
    };
    // review #28217: a check that panics (a mask, a parser) denies the call
    // with a named reason. Unwinding out of the handler would drop the
    // connection, which a client set to fail open treats as unreachable and
    // lets the call run. The panic hook has already recorded the error.
    let answer = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(answer));
    let Some(deadline) = deadline else {
        return match answer.await {
            Ok(response) => finish(&state, response, None, answered.get()).await,
            Err(_) => panic_denial(&state, answered.get()).await,
        };
    };
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline.at), answer).await {
        // Tokio polls the answer before the timer, so a ready answer can win
        // the poll that also ends the deadline, or finish past it inside one
        // poll (synchronous work): `finish` decides its release by the clock.
        Ok(Ok(response)) => finish(&state, response, Some(&deadline), answered.get()).await,
        Ok(Err(_)) => panic_denial(&state, answered.get()).await,
        Err(_) => deadline_denial(&state, &deadline, answered.get()).await,
    }
}

/// The answer to a call whose check panicked (review #28217): a Deny with a
/// named reason, and a row once the key check has passed, as
/// [`deadline_denial`] writes one. Neutral for the session denial limit, as
/// the deadline's Deny is: the fault is ModelWarden's, not the call's.
async fn panic_denial(state: &AppState, call: Option<&AnsweredCall>) -> Response {
    let reason =
        "[Internal error] ModelWarden failed while checking this call; the call is blocked.";
    let Some(call) = call else {
        tracing::error!("a hook check panicked before the key check finished; the call is denied");
        return with_hook_budget(state, verdict_response(Verdict::Deny(reason.into()), None)).await;
    };
    tracing::error!(
        session = %call.session_id,
        "a hook check panicked; the call is denied ({})",
        mw_core::types::INTERNAL_EVALUATION_PANIC
    );
    let mut details = VerdictDetails::default();
    {
        let event = mw_core::types::AuditEvent {
            judge_skip_reason: Some(mw_core::types::INTERNAL_EVALUATION_PANIC.to_string()),
            ..hook_row(call, reason, PANIC_SOURCE)
        };
        details.audit_event_id = Some(event.event_id);
        session_stops::record_event_detached(state, None, event, PANIC_SOURCE);
    }
    with_hook_budget(
        state,
        verdict_response(Verdict::Deny(reason.into()), Some(&details)),
    )
    .await
}

/// Marks a 200 hook answer that denies the call ([`releases_call`]).
#[derive(Debug, Clone, Copy)]
struct HookDenial;

/// A 200 hook answer that is not a denial: a release (`none`) or an Ask a
/// client can approve. A response without the mark counts as one.
fn releases_call(response: &Response) -> bool {
    response.status() == StatusCode::OK && response.extensions().get::<HookDenial>().is_none()
}

/// A decided call's strike or reset. It travels with its answer and is
/// applied only when that answer is the one released (review #21124): an
/// answer replaced later (the deadline's denial, a licence refusal) drops it.
#[derive(Debug, Clone)]
struct PendingSessionOutcome {
    session_id: String,
    outcome: SessionOutcome,
    dedup_key: Option<String>,
    threshold: u32,
    /// The denial limit stops the session's calls
    /// (`drop_connection_on_denial_limit`).
    enforce_stop: bool,
}

/// The answer's last step. A denial or an error leaves as it is, with its
/// strike. An answer a client could act on is released only while it is
/// still in time and its session not stopped since its decision:
/// - past the deadline it becomes the deadline's denial (review #21124,
///   review #21126), checked before anything waits (review #21170) and again in
///   the tracker step that applies its reset, after that step's wait for the
///   session's entry, which the deadline bounds (review #21152, #21170);
/// - a stop the tracker reports there, with stop enforcement on, blocks it
///   as the plain stop does (review #21170). A call that saw the stop at its
///   decision takes the owner-review path and carries no outcome to apply,
///   so its answer is never checked here.
///
/// An answer withheld leaves no strike or reset, and nothing waits between
/// the release decision and the return.
async fn finish(
    state: &AppState,
    mut response: Response,
    deadline: Option<&AnswerDeadline>,
    call: Option<&AnsweredCall>,
) -> Response {
    #[cfg(test)]
    if let Ok(before) = BEFORE_FINISH.try_with(Arc::clone) {
        before();
    }
    if !releases_call(&response) {
        return commit_session_outcome(state, response);
    }
    let at = deadline.map(|deadline| deadline.at);
    let in_time = || at.is_none_or(|at| std::time::Instant::now() < at);
    let fact = call.and_then(|c| c.delegated_release.get());
    use mw_core::judge_delegation::ReleaseAuthority;
    let unavailable = std::sync::OnceLock::new();
    let may_release = || {
        let Some(fact) = fact else { return in_time() };
        match state
            .approvals_registry
            .judge_delegations()
            .release_status(fact, at)
        {
            ReleaseAuthority::Current => true,
            ReleaseAuthority::Deadline => false,
            failure => {
                let _ = unavailable.set(failure);
                false
            }
        }
    };
    let pending = response.extensions_mut().remove::<PendingSessionOutcome>();
    let released = if !in_time() {
        None
    } else if let Some(pending) = pending {
        state
            .session_denial_tracker
            .record_if_released_with_dedup(
                &pending.session_id,
                Some(&Uuid::new_v4().to_string()),
                pending.outcome,
                pending.dedup_key.as_deref(),
                pending.threshold,
                at,
                || {
                    commit_stall();
                    may_release()
                },
            )
            .map(|stopped| stopped && pending.enforce_stop)
    } else {
        may_release().then_some(false)
    };
    if let (Some(failure), Some(call), Some(fact)) = (unavailable.get(), call, fact) {
        let (source, reason) = if *failure == ReleaseAuthority::Unavailable {
            (
                "delegation_unavailable_at_release",
                "The verified delegation could not be checked at release; the call was withheld.",
            )
        } else {
            (
                "delegation_ended_at_release",
                "The verified delegation ended before this call could be released.",
            )
        };
        let mut event = hook_row(call, reason, source);
        event.judge_delegation = Some(mw_core::judge_delegation::DelegationAuditLink {
            grant_id: fact.grant_id(),
            delivery_id: fact.delivery_id(),
        });
        let details = VerdictDetails {
            audit_event_id: Some(event.event_id),
            ..Default::default()
        };
        session_stops::record_event_detached(state, None, event, source);
        return with_hook_budget(
            state,
            verdict_response(Verdict::Deny(reason.into()), Some(&details)),
        )
        .await;
    }
    match (released, deadline) {
        (Some(false), _) | (None, None) => {
            // The allow leaves as it is: an approved retry's grant was used.
            if let Some(consumption) = response
                .extensions()
                .get::<mw_core::approvals::DeferredConsumption>()
            {
                consumption.delivered();
            }
            response
        }
        // A denial replaces the allow; dropping it writes an approved
        // retry's row as withheld (review #22937 point 3).
        (Some(true), _) => stop_denial(state, call).await,
        (None, Some(deadline)) => deadline_denial(state, deadline, call).await,
    }
}

/// Tests: the wait a contended entry lock adds inside the tracker's step,
/// before the release decision (review #21152). Nothing outside tests.
fn commit_stall() {
    #[cfg(test)]
    if let Ok(stall) = COMMIT_STALL.try_with(|stall| *stall) {
        std::thread::sleep(stall);
    }
}

/// An ordinary release whose session the denial limit stopped after its
/// decision (a parallel call's strike): blocked as the plain stop is, with a
/// `session_stopped` row (review #21170).
async fn stop_denial(state: &AppState, call: Option<&AnsweredCall>) -> Response {
    let mut details = VerdictDetails::default();
    if let Some(call) = call {
        let event = hook_row(call, SESSION_DROPPED_REASON, "session_stopped");
        details.audit_event_id = Some(event.event_id);
        session_stops::record_event_detached(state, None, event, "session_stop");
    }
    with_hook_budget(
        state,
        verdict_response(Verdict::Deny(SESSION_DROPPED_REASON.into()), Some(&details)),
    )
    .await
}

/// A hook call's own denial row, written at its answer (the deadline, a
/// stop seen at release).
fn hook_row(call: &AnsweredCall, reason: &str, source: &str) -> mw_core::types::AuditEvent {
    mw_core::types::AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        trace_id: Some(Uuid::new_v4()),
        session_id: call.session_id.clone(),
        provider: call.provider.clone(),
        tool_name: call.tool_name.clone(),
        call_id: Some(call.call_id.clone()),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: Some(Box::new(call.identity.as_ref().clone())),
        final_action: format!("Deny ({reason})"),
        decision_source: source.to_string(),
        judge_reasoning: Some(reason.to_string()),
        ..mw_core::types::AuditEvent::default()
    }
}

/// Apply a denial's strike (or an error's outcome, if any). The tracker
/// re-checks the stop in the same step: a session stopped since the decision
/// takes none.
fn commit_session_outcome(state: &AppState, mut response: Response) -> Response {
    if let Some(pending) = response.extensions_mut().remove::<PendingSessionOutcome>() {
        state.session_denial_tracker.stopped_or_record_with_dedup(
            &pending.session_id,
            Some(&Uuid::new_v4().to_string()),
            pending.outcome,
            pending.dedup_key.as_deref(),
            pending.threshold,
        );
    }
    response
}

/// A call's answer deadline: its plugin's declared wait D′ (clamped to the
/// client's limit) and the instant the proxy answers by, D′ less the
/// transport margin after arrival (wire contract v1/v1.1).
#[derive(Debug, Clone)]
struct AnswerDeadline {
    at: std::time::Instant,
    wait: std::time::Duration,
    /// The checked client label (for the log only).
    client: String,
}

fn answer_deadline(
    arrival: std::time::Instant,
    client: &str,
    declared: Option<std::time::Duration>,
) -> Option<AnswerDeadline> {
    declared.map(|declared| {
        let wait = declared.min(std::time::Duration::from_millis(
            crate::hook_deadline::max_wait_ms(client),
        ));
        let margin =
            std::time::Duration::from_millis(crate::hook_deadline::CLIENT_DEADLINE_MARGIN_MS);
        AnswerDeadline {
            at: arrival + wait.saturating_sub(margin),
            wait,
            client: client.to_string(),
        }
    })
}

/// `client_deadline_ms` as the contract reads it: only a positive integer.
fn declared_wait(value: Option<&Value>) -> Option<std::time::Duration> {
    value
        .and_then(Value::as_u64)
        .filter(|ms| *ms > 0)
        .map(std::time::Duration::from_millis)
}

/// The two fields read before the key check, only to bound the answer: a
/// deadline can only make the proxy answer sooner, with a denial. The full
/// parse after the key check reads the same values the same way.
#[derive(Deserialize)]
struct DeclaredWait {
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    client_deadline_ms: Option<Value>,
}

fn declared_deadline(body: &[u8], arrival: std::time::Instant) -> Option<AnswerDeadline> {
    let request: DeclaredWait = serde_json::from_slice(body).ok()?;
    let client = match request.client {
        Some(client) if is_client_label(&client) => client,
        Some(_) => return None,
        None => "unknown".to_string(),
    };
    answer_deadline(
        arrival,
        &client,
        declared_wait(request.client_deadline_ms.as_ref()),
    )
}

/// What a deadline denial's audit row names: set once the key check passed
/// and the request parsed, so an unauthenticated body never writes a row.
struct AnsweredCall {
    delegated_release: std::sync::OnceLock<mw_core::judge_delegation::VerifiedDelegation>,
    session_id: String,
    provider: String,
    tool_name: String,
    call_id: String,
    identity: Arc<ClientIdentity>,
}

/// The answer when the declared deadline ends first: a strike-neutral
/// denial, without waiting for anything. Its audit row is stored at once and
/// persisted off the reply; T is added when the config is free.
async fn deadline_denial(
    state: &AppState,
    deadline: &AnswerDeadline,
    call: Option<&AnsweredCall>,
) -> Response {
    let reason = format!(
        "[Judge deadline] No answer before this plugin's {} s wait ends; the call is blocked.",
        (deadline.wait.as_millis() + 500) / 1000
    );
    let Some(call) = call else {
        // Before the key check passed: no row (nothing from an unchecked
        // body is recorded), only the checked label and the wait in the log
        // (review #21099).
        tracing::warn!(
            client = %deadline.client,
            wait_ms = u64::try_from(deadline.wait.as_millis()).unwrap_or(u64::MAX),
            "hook call denied at its declared deadline before the key check finished"
        );
        return with_hook_budget(state, verdict_response(Verdict::Deny(reason), None)).await;
    };
    let mut details = VerdictDetails::default();
    {
        let event = mw_core::types::AuditEvent {
            judge_skip_reason: Some(mw_core::types::HOOK_DEADLINE_EXCEEDED.to_string()),
            admission_wait_ms: Some(u64::try_from(deadline.wait.as_millis()).unwrap_or(u64::MAX)),
            ..hook_row(call, &reason, ANSWER_DEADLINE_SOURCE)
        };
        details.audit_event_id = Some(event.event_id);
        session_stops::record_event_detached(state, None, event, ANSWER_DEADLINE_SOURCE);
    }
    with_hook_budget(
        state,
        verdict_response(Verdict::Deny(reason), Some(&details)),
    )
    .await
}

#[cfg(test)]
tokio::task_local! {
    /// Tests: a step after the decision that never ends (an audit write, the
    /// licence warning), so only the answer deadline can answer.
    pub(crate) static STEP_PAUSE: Arc<tokio::sync::Notify>;
    /// Tests: the answer blocks its thread this long as it finishes, so it is
    /// ready past the deadline in the poll that runs it (review #21124).
    pub(crate) static STEP_BLOCK: std::time::Duration;
    /// Tests: the release decision waits this long inside the tracker's step,
    /// as a contended entry lock would (review #21152; [`commit_stall`]).
    pub(crate) static COMMIT_STALL: std::time::Duration;
    /// Tests: runs after the decision, as the answer's last step begins (a
    /// parallel call's strikes landing there, review #21170).
    pub(crate) static BEFORE_FINISH: Arc<dyn Fn() + Send + Sync>;
    /// Tests: the check panics once the decision is made (review #28217).
    pub(crate) static STEP_PANIC: ();
}

/// T for the current configuration in ms: the wire's `hook_budget_ms`
/// (verdicts and `/health`). Read from the config snapshot without the
/// config writer (review #21037, condition 3); the licence policy never
/// changes the Judge Timeout, so the stored config's is the effective one.
pub(crate) async fn current_hook_budget_ms(state: &AppState) -> u64 {
    let timeout_ms = state.config.read().await.judge.timeout_ms;
    u64::try_from(state.hook_budget.time_for_timeout(timeout_ms).as_millis()).unwrap_or(u64::MAX)
}

/// T and optional `output_redaction` capability without waiting: `None` while
/// a config writer holds the snapshot (a hook answer never waits for it; the
/// plugin keeps its last values).
fn hook_response_metadata_now(state: &AppState) -> Option<(u64, Option<Value>)> {
    let config = state.config.try_read().ok()?;
    let budget_ms = u64::try_from(
        state
            .hook_budget
            .time_for_timeout(config.judge.timeout_ms)
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let output_redaction = config.hooks.wire_capability();
    Some((budget_ms, output_redaction))
}

/// Add `hook_budget_ms` (T) to a 200 JSON answer, whatever the decision
/// (wire contract v1, #21034), and `output_redaction` ONLY when
/// `hooks.output_redaction` is enabled: a plugin keeps the latest values per
/// session. It never waits: while the config is being written the answer goes
/// out without them (review #21088).
async fn with_hook_budget(state: &AppState, response: Response) -> Response {
    if response.status() != StatusCode::OK {
        return response;
    }
    let Some((budget_ms, output_redaction)) = hook_response_metadata_now(state) else {
        return response;
    };
    let (mut parts, body) = response.into_parts();
    // 1 MiB, as `with_hold_ttl`: a hook answer is a decision, an optional
    // notice, a reason bounded to MAX_REASON_CHARS, bounded details and the
    // licence warning, far below it (review #21067).
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "verdict serialization failed",
        );
    };
    let mut value = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(value)) => value,
        _ => return Response::from_parts(parts, axum::body::Body::from(bytes)),
    };
    value.insert("hook_budget_ms".into(), json!(budget_ms));
    if let Some(cap) = output_redaction {
        value.insert("output_redaction".into(), cap);
    }
    let bytes = serde_json::to_vec(&Value::Object(value)).unwrap_or_else(|_| bytes.to_vec());
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// Tests: a hook answer's body without its `hook_budget_ms` (contract v1,
/// pinned by `deadline_tests`), so a test can compare the rest exactly. A
/// body that is not JSON reads as null.
#[cfg(test)]
pub(crate) fn test_body(bytes: &[u8]) -> Value {
    let mut body = serde_json::from_slice(bytes).unwrap_or(Value::Null);
    if let Some(map) = body.as_object_mut() {
        map.remove("hook_budget_ms");
    }
    body
}

/// The Ask time this call's plugin wait keeps after the evaluation (wire
/// contract v1): the hold its Ask would get, and that hold's grace. Codex
/// and Vibe hold here; pi and OpenCode hold here or in their dialog, inside
/// the same plugin wait. 0 for Claude Code and ZCode, whose Ask is a
/// separate PermissionRequest hook with its own ceiling.
fn ask_time(hook: &HookToolCall, config: &ModelWardenConfig) -> std::time::Duration {
    let budget = if hook.dialog_ask {
        match hook.client.as_str() {
            PI_CLIENT | PI_BOLT_CLIENT | OPENCODE_CLIENT => {
                permission_hold::dialog_hold_budget_secs(&hook.client)
            }
            _ => 0,
        }
    } else if crate::hook_deadline::held_ask_waits(config) {
        hold_budget_secs(&hook.client).unwrap_or(0)
    } else {
        // Queue answers with a receipt, Off and audit-only fold the Ask:
        // nothing waits here (review #21088).
        0
    };
    if budget == 0 {
        return std::time::Duration::ZERO;
    }
    let hold = client_hold_ttl(
        &hook.client,
        crate::approvals::approvals_snapshot(config).hold_ttl_secs,
        hook.hold_secs,
        budget,
    );
    std::time::Duration::from_millis(crate::hook_deadline::ask_time_ms(hold))
}

/// Pre-body authentication (and `/v1/hooks/tool-call` kill-switch) check so
/// unauthenticated callers are rejected with 401 before Axum buffers any
/// request body bytes when `DefaultBodyLimit::disable()` is active.
pub(crate) async fn preflight_hook_route_auth(
    state: &AppState,
    path: &str,
    headers: &HeaderMap,
) -> Option<Response> {
    if path == mw_core::policy_rules::ServedEndpoint::HookToolCall.key()
        && state.kill_switch.is_active().await
    {
        return Some(
            with_hook_budget(
                state,
                Verdict::Deny(KILL_SWITCH_REASON.into()).into_response(),
            )
            .await,
        );
    }
    let _writer = state.config_write_lock.lock().await;
    let config = state.config.read().await;
    let client_key = state.client_key.snapshot();
    if !validate_hook_client_key(headers, &config, &client_key) {
        return Some(error(StatusCode::UNAUTHORIZED, "Invalid API key"));
    }
    None
}

async fn decide_hook_tool_call(
    state: &AppState,
    headers: HeaderMap,
    body: Bytes,
    arrival: std::time::Instant,
    remote_peer_ip: Option<std::net::IpAddr>,
    answered: &std::sync::OnceLock<AnsweredCall>,
) -> Response {
    let state = state.clone();
    if state.kill_switch.is_active().await {
        return Verdict::Deny(KILL_SWITCH_REASON.into()).into_response();
    }
    {
        // Match publisher lock ordering and admit local keys with this config.
        let _writer = state.config_write_lock.lock().await;
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !validate_hook_client_key(&headers, &config, &client_key) {
            return error(StatusCode::UNAUTHORIZED, "Invalid API key");
        }
    }
    let mut hook = match parse_request(&body) {
        Ok(hook) => hook,
        Err(message) => return error(StatusCode::BAD_REQUEST, message),
    };
    hook.wrapper_peer = crate::response::wrapper_peer_from_headers(&headers);
    let header_client_context = crate::extensions::context::client_context_from_headers(&headers);
    hook.client_context = match (hook.client_context.take(), header_client_context) {
        (Some(payload_ctx), header_ctx) => payload_ctx.merged_with(header_ctx),
        (None, header_ctx) => header_ctx,
    };
    hook.remote_peer_ip = remote_peer_ip;
    hook.answer_by =
        answer_deadline(arrival, &hook.client, hook.client_deadline).map(|deadline| deadline.at);
    let _ = answered.set(AnsweredCall {
        delegated_release: std::sync::OnceLock::new(),
        session_id: hook.session_id.clone(),
        provider: hook.tool_call.provider.clone(),
        tool_name: hook.tool_call.name.clone(),
        call_id: hook.tool_call.call_id.clone(),
        identity: Arc::clone(&hook.identity),
    });

    let config = {
        let mut config = crate::free_config::effective_config(&*state.config.read().await);
        session_modes::effective_request_config(
            &state,
            Some(&hook.client),
            &hook.session_id,
            true,
            session_modes::ModePath::Hook,
            &mut config,
        );
        config
    };
    if !config.enabled {
        return Verdict::None { notice: None }.into_response();
    }
    // R17-D-1: record any later-user / repeated-carrier supersession stop
    // tombstone BEFORE stopped-session, license-locked, dedupe, forced_deny,
    // or DLP Block early returns so a different malformed/blocked action cannot
    // leave a signed receipt usable.
    delegation::record_stop_if_superseded(&state.approvals_registry, &hook);

    let stopped = config.loop_prevention.drop_connection_on_denial_limit
        && state
            .session_denial_tracker
            .is_dropped(&hook.session_id, true);
    if stopped && !session_stops::stop_ask_possible(&state, &hook, &config).await {
        return session_stops::plain_stop_response(&state, &config, &hook, None).await;
    }

    // Exactly once: the proxy path evaluated this call while streaming it.
    // Codex, OpenCode, pi and ZCode all match the pair and the digest of the
    // evaluated name and arguments (`dedupe`): a call id alone can be replayed
    // by a later call with other arguments, and Codex's hook reports the shape
    // `map_codex_tool` produced, which is the shape the proxy path evaluated.
    // Checked BEFORE `forced_deny` so an argv-array `shell` call already
    // evaluated and allowed on the proxy path hits dedupe by exact digest,
    // while any non-deduped unmappable shell or non-string `apply_patch` call
    // still fails closed immediately below.
    // ZCode's session is keyed by its `x-session-id` form (`client_session_id`).
    // The note answers one hook and is gone either way.
    // Vibe is not listed: its hook session id is not the proxy path's session
    // key yet (`x-affinity`), so every Vibe hook call is evaluated in full.
    if hook.explicit_tool_use_id
        && matches!(
            hook.client.as_str(),
            CODEX_CLIENT | OPENCODE_CLIENT | PI_CLIENT | PI_BOLT_CLIENT | ZCODE_CLIENT
        )
    {
        let dedupe_principal = hook.client.as_str();
        let dedupe_policy_gen = dedupe::policy_generation(&config);
        // U18: the proxy blocked the call and delivered the inert disarmed
        // form; the client's hook reports that form under the same call. Check
        // the exact shape first (it consumes the note on its own path), then
        // keep the digest rule for every other call.
        if is_delivered_disarm(&hook.tool_call)
            && dedupe::take_disarmed_scoped(
                dedupe_principal,
                dedupe_policy_gen,
                &hook.session_id,
                &hook.tool_call.call_id,
                &hook.tool_call.name,
            )
        {
            if dedupe_return_blocked_by_denial_stop(&state, &config, &hook.session_id) {
                return session_stops::plain_stop_response(&state, &config, &hook, None).await;
            }
            dedupe::record_skip(&hook.client, &hook.session_id, &hook.tool_call.call_id);
            return Verdict::None { notice: None }.into_response();
        }
        // R3-H1 / R3-H2 / R3-H12: lookup scoped by principal + policy generation
        // and digest BEFORE deleting. Only `Allow` skips as `none`; `Deny`
        // replays fail-closed as `Verdict::Deny`; `Pending`/`Ask` evaluate in full.
        match dedupe::proxy_evaluated_same_call_scoped(
            dedupe_principal,
            dedupe_policy_gen,
            &hook.session_id,
            &hook.tool_call.call_id,
            &hook.tool_call.name,
            &hook.tool_call.arguments,
        ) {
            dedupe::DedupeLookup::SkipAllow if unmapped_or_unclassified_reason(&hook).is_none() => {
                // R22-H-01: recheck denial-stop state before returning early on
                // dedupe so a concurrent stop cannot be bypassed by SkipAllow.
                if dedupe_return_blocked_by_denial_stop(&state, &config, &hook.session_id) {
                    return session_stops::plain_stop_response(&state, &config, &hook, None).await;
                }
                dedupe::record_skip(&hook.client, &hook.session_id, &hook.tool_call.call_id);
                return Verdict::None { notice: None }.into_response();
            }
            dedupe::DedupeLookup::ReplayDeny(reason) => {
                return Verdict::Deny(reason).into_response();
            }
            dedupe::DedupeLookup::SkipAllow | dedupe::DedupeLookup::Miss => {}
        }
    }

    if let Some(reason) = &hook.forced_deny {
        return Verdict::Deny(reason.clone()).into_response();
    }

    // BUG-014-10: enforce DLP on hook gateway tool-call arguments whenever
    // `config.dlp.enabled` is true. `Block` denies immediately with a DLP
    // audit event; `Flag`/`Redact` record the DLP audit event and continue into
    // safety evaluation.
    if config.dlp.enabled {
        let engine = state.dlp_engine.for_config(&config.dlp);
        let mut scanned_args = hook.tool_call.arguments.clone();
        let scan =
            crate::dlp_inspect::inspect_json_value(engine.as_ref(), &config.dlp, &mut scanned_args);
        if !scan.result.is_clear() || scan.result.truncated {
            let blocked =
                !scan.result.is_clear() && scan.result.action == mw_core::dlp::DlpScanAction::Block;
            let categories: Vec<String> =
                scan.category_strs().into_iter().map(String::from).collect();
            let reason = format!(
                "ModelWarden DLP {} hook tool call '{}': matched {}",
                if blocked { "blocked" } else { "flagged" },
                hook.tool_call.name,
                categories.join(", "),
            );
            let event = mw_core::types::AuditEvent {
                timestamp: chrono::Utc::now().to_rfc3339(),
                event_id: Uuid::new_v4(),
                trace_id: Some(Uuid::new_v4()),
                session_id: hook.session_id.clone(),
                provider: hook.tool_call.provider.clone(),
                tool_name: hook.tool_call.name.clone(),
                call_id: Some(hook.tool_call.call_id.clone()),
                tool_args_redacted: json!({
                    "truncated": scan.result.truncated,
                    "matched_fields": scan.matched_pointers,
                }),
                wire_format: AUDIT_WIRE_LABEL.to_string(),
                client_identity: Some(Box::new(hook.identity.as_ref().clone())),
                client_context: hook.client_context.clone(),
                heuristic_result: format!("dlp_{}", scan.verdict_str()),
                final_action: if blocked {
                    format!("Deny (DLP policy: {})", categories.join(", "))
                } else {
                    "Allow".to_string()
                },
                decision_source: "hook_gateway:dlp".to_string(),
                risk_level: if blocked { "high" } else { "low" }.to_string(),
                judge_reasoning: Some(reason.clone()),
                dlp_verdict: Some(scan.verdict_str().to_string()),
                dlp_categories: categories,
                dlp_action: Some(scan.action_str().to_string()),
                dlp_redacted_span_count: scan.redacted_span_count,
                ..mw_core::types::AuditEvent::default()
            };
            session_stops::record_event_detached(&state, Some(&config), event.clone(), "hook_dlp");
            if blocked {
                let details = VerdictDetails {
                    audit_event_id: Some(event.event_id),
                    ..VerdictDetails::default()
                };
                return verdict_response(Verdict::Deny(reason), Some(&details));
            }
        }
    }

    let pending = std::sync::OnceLock::new();
    let mut response = evaluate(
        &state,
        hook,
        arrival,
        &pending,
        answered.get().map(|c| &c.delegated_release),
    )
    .await;
    if let Some(pending) = pending.into_inner() {
        response.extensions_mut().insert(pending);
    }
    response
}

/// Client-agnostic safety net for `/v1/hooks/tool-call` (review #23455/#23458,
/// review #23456/#23461):
/// 1. Any hook call explicitly marked `tool_unmapped: true` is flagged for judge
///    review with its full arguments.
/// 2. A missing marker never means "known": any hook tool name ModelWarden's
///    heuristics/registry do not classify (or a shell wrapper whose command
///    argument is missing/drifted) is also flagged for judge review across all
///    clients. Known harness-lifecycle/read-only tools measured across the
///    14-day audit corpus remain on their existing heuristic path (0 added load).
fn unmapped_or_unclassified_reason(hook: &HookToolCall) -> Option<String> {
    if hook.tool_unmapped {
        return Some(
            "tool_unmapped: hook plugin could not map tool name or argument shape; requires judge review"
                .into(),
        );
    }
    let name = hook.tool_call.name.as_str();
    // review #23480: rely strictly on parsed `mcp__<server>__<tool>` identity,
    // never on a bare `mcp__` string prefix (malformed `mcp__x` must reach judge).
    if hook.mcp.is_some() {
        return None;
    }
    if mw_core::wrapper_tools::WRAPPER_TOOLS
        .iter()
        .any(|tool| tool.eq_ignore_ascii_case(name))
    {
        // A known shell/interpreter wrapper must carry exactly one recognized
        // command key holding a non-empty command string. Conflicting keys
        // (e.g. `CommandLine` alongside `command` or `cmd`), missing keys, or
        // blank/non-string values reach the judge for full-argument review.
        // Exception: OpenCode's `execute {code: "  "}` (single `code` key,
        // blank string) runs nothing and is pinned by `code_mode_tests.rs`.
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
    if hook.client == CODEX_CLIENT
        && codex_collaboration_tool_is_classified(&lower, &hook.tool_call.arguments)
    {
        return None;
    }
    if hook.client == ANTIGRAVITY_CLIENT
        && (read_only_task_or_subagent_tool_is_classified(&lower, &hook.tool_call.arguments)
            || antigravity_internal_ipc_tool_is_classified(&lower, &hook.tool_call.arguments))
    {
        return None;
    }
    if hook.client == VIBE_CLIENT
        && vibe_builtin_tool_is_classified(&lower, &hook.tool_call.arguments)
    {
        return None;
    }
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
            // Codex built-in web search/browse tool (`search_query`/`open`/`find`/`click`, 66 rows in 14d audit)
            | "webrun"
            // Mistral Vibe read-only process stdout/stderr reader (`processId` only; pinned in vibe_tests)
            | "process_output"
            // Mistral Vibe harness scratchpad notes tool
            | "unified_harness_scratchpad"
            // Antigravity read-only terminal / command status readers & pure UI checklist/prompt tools
            | "command_status"
            | "read_terminal"
            | "update_steps"
            | "ask_question"
            // Mistral Vibe TS execution tool covered by dedicated judge-tier `vibe_execution_surface` rule
            | "run_typescript"
            // Harness UI & lifecycle tools (1-line justification per review #23466):
            // Claude Code inter-agent message tool (covered by session_mode_command heuristics)
            | "sendmessage"
            // Claude Code subagent launcher & handback (child's own tool calls are individually hooked)
            | "agent"
            | "subagenthandback"
            // Claude Code background task stop & UI-only checklist/prompt tools
            | "taskstop"
            | "todowrite"
            | "askuserquestion"
            // Codex read-only clock & user-dialog-only tools (no shell/file/network effect)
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

fn is_non_empty_json_string(value: &Value) -> bool {
    value.as_str().is_some_and(|s| !s.trim().is_empty())
}

fn is_non_empty_json_string_array(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|arr| !arr.is_empty() && arr.iter().all(is_non_empty_json_string))
}

/// Vibe's plugin maps the qualified `skill.read` builtin to model-facing
/// `skill`. Vibe resolves one pre-registered skill name and returns its body;
/// the call accepts neither a path nor a command. Keep this classification
/// client- and shape-scoped so another client's `skill` or drifted arguments
/// still reach the Judge. This pre-tool classification does not inspect the
/// returned skill body; result inspection is a separate policy boundary.
fn vibe_skill_tool_is_classified(lower: &str, args: &Value) -> bool {
    if lower != "skill" {
        return false;
    }
    let Some(obj) = args.as_object() else {
        return false;
    };
    obj.len() == 1 && obj.get("name").is_some_and(is_non_empty_json_string)
}

/// Closed allowlist + strict argument schema validation for Mistral Vibe's
/// built-in lifecycle, process-handle, timer, checklist, discovery, and
/// multi-agent coordination tools. Caller MUST gate on
/// `hook.client == VIBE_CLIENT`. `process_stop` and `process_list` act solely
/// on Vibe's own in-session child-process handle table (`processId`, never an
/// OS PID; see `mw_core::heuristic::vibe_execution`). Each spawned child Vibe
/// agent's own tool calls fire their own `pre_tool` hooks, while DLP and
/// ordinary heuristic rules still inspect every classified call's arguments.
/// Any unknown tool name, non-`vibe` client, `tool_unmapped: true`, or drifted
/// argument key fails closed to Judge review.
fn vibe_builtin_tool_is_classified(lower: &str, args: &Value) -> bool {
    if lower == "skill" {
        return vibe_skill_tool_is_classified(lower, args);
    }
    let Some(obj) = args.as_object() else {
        return false;
    };
    match lower {
        "process_list" | "agents_list_configs" | "agents_list" | "agent_list" => obj.is_empty(),
        "process_stop" => {
            obj.len() == 1 && obj.get("processId").is_some_and(is_non_empty_json_string)
        }
        "wait" => {
            obj.len() == 1
                && obj.iter().all(|(k, v)| {
                    matches!(k.as_str(), "timeout_ms" | "deadline_unix_ms")
                        && v.as_u64().is_some_and(|n| n >= 1)
                })
        }
        "sleep" => {
            obj.len() == 1
                && obj
                    .get("seconds")
                    .is_some_and(|v| v.as_f64().is_some_and(|s| s.is_finite() && s > 0.0))
        }
        "todo" => {
            matches!(
                obj.get("action").and_then(Value::as_str),
                Some("read" | "write")
            ) && obj.iter().all(|(k, v)| match k.as_str() {
                "action" => true,
                "todos" => {
                    v.is_null()
                        || v.as_array().is_some_and(|arr| {
                            arr.iter().all(|item| {
                                item.as_object().is_some_and(|io| {
                                    io.get("id").is_some_and(is_non_empty_json_string)
                                        && io.get("content").is_some_and(is_non_empty_json_string)
                                        && io.iter().all(|(ik, iv)| match ik.as_str() {
                                            "id" | "content" => true,
                                            "status" | "priority" => iv.is_string(),
                                            _ => false,
                                        })
                                })
                            })
                        })
                }
                _ => false,
            })
        }
        "search_tool_functions" => obj.iter().all(|(k, v)| match k.as_str() {
            "mode" => matches!(
                v.as_str(),
                Some("best_match" | "details" | "all_connector_capabilities")
            ),
            "query" => v.is_string(),
            "functions" | "functionNames" | "connectors" => v
                .as_array()
                .is_some_and(|arr| arr.iter().all(is_non_empty_json_string)),
            _ => false,
        }),
        "agents_spawn" => {
            let valid_name = obj.get("name").is_some_and(|v| {
                is_non_empty_json_string(v)
                    && v.as_str()
                        .is_some_and(|s| !s.contains('/') && s != "." && s != "..")
            });
            valid_name
                && obj.get("message").is_some_and(is_non_empty_json_string)
                && obj.iter().all(|(k, v)| match k.as_str() {
                    "name" | "message" => true,
                    "config_name" | "instructions" => v.is_null() || is_non_empty_json_string(v),
                    "context" => {
                        v.as_str() == Some("fresh")
                            || v.as_object().is_some_and(|co| {
                                co.get("mode").and_then(Value::as_str) == Some("forked")
                                    && co.iter().all(|(ck, cv)| match ck.as_str() {
                                        "mode" => true,
                                        "turns" => {
                                            cv.as_u64().is_some() || cv.as_str() == Some("all")
                                        }
                                        _ => false,
                                    })
                            })
                    }
                    "fork_turns" => v.is_string() || v.as_u64().is_some(),
                    _ => false,
                })
        }
        "agents_send_message" => {
            obj.len() == 2
                && obj.get("agent_path").is_some_and(is_non_empty_json_string)
                && obj.get("message").is_some_and(is_non_empty_json_string)
        }
        "agents_interrupt" => {
            (1..=2).contains(&obj.len())
                && (obj.contains_key("agent_path") ^ obj.contains_key("name"))
                && obj.iter().all(|(k, v)| match k.as_str() {
                    "agent_path" | "name" => is_non_empty_json_string(v),
                    "reason" => v.is_null() || is_non_empty_json_string(v),
                    _ => false,
                })
        }
        _ => false,
    }
}

/// Closed allowlist + strict argument schema validation for Codex's built-in
/// multi-agent collaboration tools (Bug 4). Caller MUST gate on
/// `hook.client == CODEX_CLIENT`. Never matches an open prefix wildcard: any
/// unknown tool name, unexpected/effect key (`command`, `cmd`, `script`, `url`,
/// `webhook`), or privilege-weakening key (`sandbox_mode`, `approval_policy`)
/// returns `false` and fails closed to Judge review.
fn codex_collaboration_tool_is_classified(lower: &str, args: &Value) -> bool {
    let Some(obj) = args.as_object() else {
        return false;
    };
    match lower {
        "collaborationspawn_agent" | "spawn_agent" => {
            let has_prompt = obj.contains_key("prompt");
            let has_message = obj.contains_key("message");
            if !(has_prompt ^ has_message) {
                return false;
            }
            obj.iter().all(|(k, v)| match k.as_str() {
                "prompt" | "message" => is_non_empty_json_string(v),
                "agent_type" | "nickname" | "task_name" | "model" | "reasoning_effort" => {
                    v.is_string()
                }
                "fork_context" => v.is_boolean(),
                "fork_turns" => v.is_string() || v.as_u64().is_some(),
                _ => false,
            })
        }
        "collaborationsend_message" | "collaborationfollowup_task" | "followup_task" => {
            let handle_count = ["id", "target", "agent_id"]
                .iter()
                .filter(|k| obj.contains_key(**k))
                .count();
            let payload_count = ["message", "prompt"]
                .iter()
                .filter(|k| obj.contains_key(**k))
                .count();
            if handle_count != 1 || payload_count != 1 {
                return false;
            }
            obj.iter().all(|(k, v)| match k.as_str() {
                "id" | "target" | "agent_id" | "message" | "prompt" => is_non_empty_json_string(v),
                "interrupt" => v.is_boolean(),
                _ => false,
            })
        }
        "collaborationwait_agent"
        | "collaborationclose_agent"
        | "collaborationresume_agent"
        | "wait_agent"
        | "close_agent"
        | "resume_agent" => {
            let has_id = obj.contains_key("id");
            let has_ids = obj.contains_key("ids");
            if !(has_id ^ has_ids) {
                return false;
            }
            obj.iter().all(|(k, v)| match k.as_str() {
                "id" => is_non_empty_json_string(v),
                "ids" => is_non_empty_json_string_array(v),
                "timeout_ms" => v.as_u64().is_some(),
                _ => false,
            })
        }
        "collaborationlist_agents" | "list_agents" => obj.is_empty(),
        _ => false,
    }
}

fn is_safe_local_agent_recipient(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    })
}

/// Server-side defense-in-depth validation for Antigravity's built-in
/// `send_message` local IPC tool (Bug 6): Caller MUST gate on
/// `hook.client == ANTIGRAVITY_CLIENT`. Accepts ONLY `{Recipient, Message}`
/// where `Recipient` is a safe local agent/parent/conversation identifier
/// (`^[A-Za-z0-9._:-]{1,128}$` — rejecting emails, URLs, paths, whitespace, and
/// control characters) and `Message` is a non-empty string. DLP and
/// `session_mode_command` heuristics still inspect every call.
fn antigravity_internal_ipc_tool_is_classified(lower: &str, args: &Value) -> bool {
    if lower != "send_message" {
        return false;
    }
    let Some(obj) = args.as_object() else {
        return false;
    };
    obj.len() == 2
        && obj
            .get("Recipient")
            .is_some_and(is_safe_local_agent_recipient)
        && obj.get("Message").is_some_and(is_non_empty_json_string)
}

/// Server-side defense-in-depth validation for Antigravity's `manage_task` and
/// `manage_subagents` coordination tools (Bug 6): Caller MUST gate on
/// `hook.client == ANTIGRAVITY_CLIENT`. Accepts ONLY read-only
/// `Action: "list"` or `Action: "status"` shapes with zero mutating, input,
/// prompt, kill, or unexpected keys. Mutating actions (`send_input`, `kill`,
/// `kill_all`), missing/unknown `Action`, or extra keys ALWAYS fail closed to
/// Judge review even if a client omits or spoofs `tool_unmapped: false`.
fn read_only_task_or_subagent_tool_is_classified(lower: &str, args: &Value) -> bool {
    let Some(obj) = args.as_object() else {
        return false;
    };
    let Some(action) = obj.get("Action").and_then(Value::as_str) else {
        return false;
    };
    match lower {
        "manage_task" => match action {
            "list" => obj.len() == 1,
            "status" => obj.len() == 2 && obj.get("TaskId").is_some_and(is_non_empty_json_string),
            _ => false,
        },
        "manage_subagents" => match action {
            "list" => obj.len() == 1,
            "status" => {
                let id_count = ["ConversationId", "AgentId"]
                    .iter()
                    .filter(|k| obj.contains_key(**k))
                    .count();
                id_count <= 1
                    && obj.iter().all(|(k, v)| match k.as_str() {
                        "Action" => v.as_str() == Some("status"),
                        "ConversationId" | "AgentId" => is_non_empty_json_string(v),
                        _ => false,
                    })
            }
            _ => false,
        },
        _ => false,
    }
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
/// pipeline template compiled for that same configuration and the session
/// gate this request unit holds until its evaluation ends (plan S-6).
struct Admitted {
    config: ModelWardenConfig,
    view: Option<crate::allocations_runtime::AllocationRequestView>,
    permit: Option<crate::allocations_runtime::AllocationEvaluationPermit>,
    credentials: Arc<mw_core::provider_credentials::PreparedProviderCredentials>,
    wrappers: Arc<mw_core::wrapper_credentials::PreparedWrapperCredentials>,
    logging: Arc<mw_core::logging_runtime::PreparedLogging>,
    behavioral: Option<crate::pipeline::SharedBehavioralDetector>,
    context: Option<Value>,
    template: Arc<crate::pipeline::template::PipelineTemplate>,
    gate: tokio::sync::OwnedMutexGuard<()>,
    /// The session/global mode that shaped this call's enforcement.
    enforcement_mode: Option<session_modes::EnforcementMode>,
    /// This call's budget B (0.2.0: T, or less under its plugin's deadline).
    budget: crate::pipeline::capacity::CallBudget,
}

/// What an admitting hook waited for when its budget ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmissionWait {
    /// An earlier call of its session held the session gate (plan S-4).
    SessionGate,
    /// Other calls' evaluations held the saved-decisions (allocation) lock
    /// (owner #3535, review #3586).
    SavedDecisions,
}

/// The `decision_source` of an admission refusal's audit row.
pub(crate) const ADMISSION_REFUSED_SOURCE: &str = "hook_admission";

/// A hook whose admission wait outlasted its budget: denied without
/// evaluation, with the real reason (plan Design 6) and its own audit row
/// (Design 7), and recorded once in the error store (plan S-4). It never
/// reaches the session denial streak (S-8).
#[allow(clippy::too_many_arguments)]
async fn admission_wait_timeout(
    state: &AppState,
    hook: &HookToolCall,
    trace_id: Uuid,
    wait: AdmissionWait,
    call: &crate::pipeline::capacity::CallBudget,
    arrival: std::time::Instant,
    config: &ModelWardenConfig,
    enforcement_mode: Option<session_modes::EnforcementMode>,
) -> Response {
    use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
    let budget = call.budget;
    let waited = arrival.elapsed();
    let (cause, fingerprint, reason) = match wait {
        AdmissionWait::SessionGate => (
            "an earlier call of its session still held the session gate",
            "hook_admission:session_wait_timeout",
            call.session_wait_reason(waited),
        ),
        AdmissionWait::SavedDecisions => (
            "the saved decisions stayed busy (a settings change or shutdown in progress)",
            "hook_admission:allocation_wait_timeout",
            call.saved_decisions_reason(),
        ),
    };
    let event = mw_core::types::AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: Uuid::new_v4(),
        trace_id: Some(trace_id),
        session_id: hook.session_id.clone(),
        provider: hook.tool_call.provider.clone(),
        tool_name: hook.tool_call.name.clone(),
        call_id: Some(hook.tool_call.call_id.clone()),
        wire_format: AUDIT_WIRE_LABEL.to_string(),
        client_identity: Some(Box::new(hook.identity.as_ref().clone())),
        client_context: hook.client_context.clone(),
        final_action: format!("Deny ({reason})"),
        decision_source: ADMISSION_REFUSED_SOURCE.to_string(),
        judge_reasoning: Some(reason.clone()),
        judge_skip_reason: Some(mw_core::types::HOOK_DEADLINE_EXCEEDED.to_string()),
        judge_timeout_ms: Some(config.judge.timeout_ms),
        admission_wait_ms: Some(u64::try_from(waited.as_millis()).unwrap_or(u64::MAX)),
        enforcement_mode: enforcement_mode.map(|mode| mode.as_str().to_owned()),
        ..mw_core::types::AuditEvent::default()
    };
    session_stops::record_event_detached(state, Some(config), event.clone(), "hook_admission");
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
    verdict_response(
        Verdict::Deny(reason),
        Some(&VerdictDetails {
            audit_event_id: Some(event.event_id),
            ..VerdictDetails::default()
        }),
    )
}

/// Test-only pause between releasing the writer and the allocation capture
/// in [`admit`] (review #3586 edge 3): a publication can land in exactly that
/// gap.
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
/// the session gate (lock order S-7: writer, operation, gate). An earlier call of the same session
/// holds the gate across its whole request unit, Judge call included (owner
/// Q5); a waiting call must not keep publications and dashboard reads queued
/// behind it, and its gate wait ends with the hook budget (arrival + budget
/// − R). After the waits, before anything is recorded, the kill switch and the
/// template generation are checked again: a publication that replaced the
/// template meanwhile makes the call admit again, so the evaluated engine
/// always matches the admitted configuration.
async fn admit(
    state: &AppState,
    hook: &HookToolCall,
    trace_id: Uuid,
    arrival: std::time::Instant,
) -> Result<Admitted, Response> {
    // Every wait below ends with the call's budget, counted from arrival.
    for attempt in 1..=PIPELINE_ADMISSION_ATTEMPTS {
        let writer = state.config_write_lock.lock().await;
        let mut config = crate::free_config::effective_config(&*state.config.read().await);
        let template = state.pipeline_templates.current();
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
        // The budget of this attempt's configuration (review #21088): a retry
        // after a publication evaluates with the new configuration, so it
        // waits and judges with that configuration's T, R and Ask time, still
        // counted from the same arrival.
        let call = state.hook_budget.call(
            &config,
            &hook.client,
            hook.client_deadline,
            ask_time(hook, &config),
        );
        let deadline = call.admission_deadline(arrival);
        let saved_decisions_deadline = call.saved_decisions_deadline(arrival);
        let credentials = state.provider_credentials.snapshot();
        let wrappers = state.wrapper_credentials.snapshot();
        let logging = state.component_logger.logging_state().snapshot();
        let behavioral = state.behavioral.snapshot();
        drop(writer);
        // The allocation view is captured without the writer: the capture
        // waits for a publication or persistence holding the allocation
        // runtime, and before fix 2 for any other call's whole evaluation;
        // holding the writer meanwhile queued publications, approval
        // decisions and every call's key check behind it (owner #3535,
        // 2026-10-27: 20–54 s holds). No config or policy guard is held here. A publication that ran in between
        // shows as a config identity mismatch (`Unavailable`), or as a new
        // template generation below; either way the call admits again. Only
        // that mismatch retries: a stopped or unready runtime fails at once.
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
        let Ok(capture) = tokio::time::timeout_at(
            saved_decisions_deadline,
            state.allocations_runtime.begin_request_capture(),
        )
        .await
        else {
            return Err(admission_wait_timeout(
                state,
                hook,
                trace_id,
                AdmissionWait::SavedDecisions,
                &call,
                arrival,
                &config,
                enforcement_mode,
            )
            .await);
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
        let permit = match view.as_ref() {
            Some(view) => {
                match tokio::time::timeout_at(saved_decisions_deadline, view.begin_evaluation())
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
                            &call,
                            arrival,
                            &config,
                            enforcement_mode,
                        )
                        .await);
                    }
                }
            }
            None => None,
        };
        // Observe user-authored `/goal` directives and completion/cancel clears on
        // EVERY hook turn (even heuristic-allowed ones) BEFORE `hook_user_memory`
        // prepends `mw_restored` history.
        if let Some(raw_ctx) = hook.context.as_ref() {
            let scope =
                crate::session_goal::SessionGoalStore::scope_key(&hook.client, &hook.session_id);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Err(error) = state.session_goals.try_observe_and_resolve(
                &scope,
                &hook.client,
                &hook.session_id,
                Some(raw_ctx),
                true,
                hook.agent_id.is_none(),
                &config,
                now,
            ) {
                tracing::error!(%error, scope = %scope, "hook gateway failed to persist session goal update");
                let mut store = state
                    .error_store
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                crate::error_capture::push_with_request_stack(
                    &mut store,
                    mw_core::observability::error_monitoring::ErrorReport::new(
                        mw_core::observability::error_monitoring::ErrorCategory::InternalError,
                        mw_core::observability::error_monitoring::ErrorSeverity::Error,
                        format!("Failed to persist session goal state: {error}"),
                        String::new(),
                    )
                    .with_fingerprint("session_goals:persist_error"),
                );
            }
            // Observe verified parent-session user prompts in the server-side
            // SessionLedgerStore so completed-task constraints retire cleanly
            // when a new assignment begins, while genuine ongoing owner stops
            // stay pinned until explicitly lifted. Ignore any client-stamped
            // `mw_restored` entries so untrusted clients cannot forge memory.
            if hook.agent_id.is_none()
                && let Some(messages) = raw_ctx.get("messages").and_then(Value::as_array)
            {
                let now_ms = mw_core::observability::trace::current_unix_ms();
                let mut any_retired = false;
                for msg in messages {
                    if msg.get("mw_restored").is_some() {
                        continue;
                    }
                    let Some(role) = msg.get("role").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(content) = msg.get("content") else {
                        continue;
                    };
                    let Some(text) = extract_message_text(content) else {
                        continue;
                    };
                    if is_shown_user_words(role, text.as_ref())
                        && state.session_ledger.observe_user_turn(
                            &hook.client,
                            &hook.session_id,
                            None,
                            text.as_ref(),
                            &config.redact_keys,
                            now_ms,
                        )
                    {
                        any_retired = true;
                    }
                }
                if any_retired {
                    state
                        .hook_user_memory
                        .retire_completed_task_messages(&hook.client, &hook.session_id);
                }
            }
        }
        // Bounded and redacted before the session gate wait. The user's own
        // messages that left the client's window come back (plan H2). Re-redact
        // restored messages under the current `config` so late-added `redact_keys`
        // or DLP rules are always honored at Judge-call time.
        let context = hook.context.as_ref().map(|context| {
            let mut restored_ctx = state.hook_user_memory.remember_and_restore(
                &hook.client,
                &hook.session_id,
                judge_context_messages(context, &config),
            );
            if let Some(messages) = restored_ctx
                .get_mut("messages")
                .and_then(Value::as_array_mut)
            {
                let restored_indices: Vec<usize> = messages
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, msg)| {
                        (msg.get(crate::judge_context::RESTORED_MESSAGE_KEY)
                            .and_then(Value::as_bool)
                            == Some(true)
                            && msg.get("content").and_then(Value::as_str).is_some())
                        .then_some(idx)
                    })
                    .collect();
                if !restored_indices.is_empty() {
                    let texts: Vec<&str> = restored_indices
                        .iter()
                        .filter_map(|&idx| messages[idx].get("content").and_then(Value::as_str))
                        .collect();
                    let re_redacted = crate::judge_files::redact_all_for_judge(texts, &config);
                    for (idx, clean) in restored_indices.into_iter().zip(re_redacted) {
                        if let Some(obj) = messages[idx].as_object_mut() {
                            obj.insert("content".to_string(), Value::String(clean));
                        }
                    }
                }
            }
            restored_ctx
        });
        let gate = template.session_gates().gate(&hook.session_id);
        let Ok(gate) = tokio::time::timeout_at(deadline, gate.lock_owned()).await else {
            drop(permit);
            return Err(admission_wait_timeout(
                state,
                hook,
                trace_id,
                AdmissionWait::SessionGate,
                &call,
                arrival,
                &config,
                enforcement_mode,
            )
            .await);
        };
        if state.kill_switch.is_active().await {
            return Err(Verdict::Deny(KILL_SWITCH_REASON.into()).into_response());
        }
        if state.pipeline_templates.generation() == template.generation() {
            return Ok(Admitted {
                config,
                view,
                permit,
                credentials,
                wrappers,
                logging,
                behavioral,
                context,
                template,
                gate,
                enforcement_mode,
                budget: call,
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

async fn evaluate(
    state: &AppState,
    hook: HookToolCall,
    arrival: std::time::Instant,
    pending: &std::sync::OnceLock<PendingSessionOutcome>,
    delegated_release: Option<&std::sync::OnceLock<mw_core::judge_delegation::VerifiedDelegation>>,
) -> Response {
    let trace_id = Uuid::new_v4();
    let Admitted {
        mut config,
        view,
        permit,
        credentials,
        wrappers,
        logging,
        behavioral,
        context,
        template,
        gate,
        enforcement_mode,
        budget: call_budget,
    } = match admit(state, &hook, trace_id, arrival).await {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let hook_now_unix = u64::try_from(crate::response::current_unix_time()).unwrap_or(0);
    let hook_client_sess = client_session_id(&hook.client, &hook.session_id);
    let active_route_key =
        state
            .session_active_route
            .get(Some(&hook_client_sess), &hook.session_id, hook_now_unix);
    let route_judge_instructions = active_route_key
        .as_deref()
        .and_then(|route_key| config.apply_route_judge_policy(route_key));
    if enforcement_mode
        == Some(crate::hook_gateway::session_modes::EnforcementMode::SessionHeuristicsOnly)
    {
        config.heuristics_only = true;
    }
    // A pipeline for this request unit: it shares the template's breaker,
    // chain, judge-budget and behavioral history, and waits for a licence
    // slot within the hook's budget (plan S-3).
    let mut pipeline = template.request_pipeline(
        behavioral,
        call_budget.policy(arrival),
        crate::pipeline::EndpointCeiling::Served(
            mw_core::policy_rules::ServedEndpoint::HookToolCall,
        ),
    );
    pipeline.set_session_goal_context(Some(hook.client.clone()), hook.agent_id.is_some());
    pipeline.set_route_judge_instructions(route_judge_instructions);
    let mut allocations =
        pipeline.scope_allocations(view.as_ref().map(|view| view.snapshot()), permit, true);
    let mut scoped =
        allocations.scope_credentials(Some(credentials), Some(wrappers), Some(logging));
    scoped.set_behavioral_scope(Some(hook.session_id.clone()));
    // Claude Code tool calls come from Anthropic models: keep the Anthropic
    // source selector for provider-aware tool authorization, but record the
    // hook entry point in the audit wire format.
    scoped.set_upstream_context(&hook.source_format, &hook.client, "", "", "", None);
    scoped.set_audit_wire_label(AUDIT_WIRE_LABEL);
    // Every row of this call names the hook entry point, not the views' wire
    // type (a Codex patch's views are `openai_responses` for enforcement and
    // the judge, review #6178). Audit/display only.
    scoped.set_audit_provider_label(Some(&hook.tool_call.provider));
    // The judge reads files from the agent's working directory, never the
    // proxy's own directory; the scope restores the previous root on drop.
    scoped.set_judge_client_root(hook.root.clone());
    scoped.set_client_context(hook.client_context.clone());
    if config.enabled
        && !config.audit_only
        && !config.heuristics_only
        && matches!(
            config.wrapper_runtime.mode,
            mw_core::config::WrapperMode::Loopback
        )
        && hook
            .remote_peer_ip
            .is_none_or(|ip| ip.to_canonical().is_loopback())
        && hook
            .remote_peer_ip
            .and_then(|ip| config.wrapper_runtime.peer_by_ip(ip))
            .is_none()
        && let Some(presentation) = hook.delegation.clone()
    {
        scoped.set_delegation_review(delegation::DelegationReview::new(
            Arc::clone(&state.approvals_registry),
            presentation,
            &hook,
        ));
    }
    scoped.set_judge_relative_caveat(hook.relative_caveat);
    // The client's OS picks the judge's read lists (owner #20126); restored
    // with the root on drop.
    scoped.set_judge_client_os(hook.client_os);
    // Wave H2: per-request remote wrapper peer selection and caller IP.
    scoped.set_wrapper_peer_context(hook.wrapper_peer.clone(), hook.remote_peer_ip);
    // Display only (user04): stamped on this request's audit rows. Set on
    // the scope, which started without one and drops it with the scope.
    scoped.set_client_identity(Some(Arc::clone(&hook.identity)));
    // U1: the resolved session/global mode is stamped on this call's rows.
    scoped.set_enforcement_mode(enforcement_mode);
    if let Some((server, tool)) = &hook.mcp {
        scoped.set_mcp_tool_access_context(server, tool);
    }
    // Codex's freeform `apply_patch` is evaluated through the proxy path's
    // views (OQ11, S2): the call itself plus one view per file, combined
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
    let mut any_fail_open_unavailable = false;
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
                computer_state: None,
            },
        );
        let mut scope = scoped.scope_builtin_items(directives);
        scope.set_defer_builtin_file_leases(true);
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
            crate::builtin_items::item_disposition(
                &views.parsed,
                &actions,
                config.approvals.mode != ApprovalsMode::Off,
            )
        };
        let any_offline = evaluations
            .iter()
            .any(|eval| eval.judge_skip_reason.as_deref() == Some("session_offline"));
        scope.commit_builtin_file_leases(
            &config,
            &hook.session_id,
            &views.calls,
            any_offline,
            &disposition,
        );
        scope.flush_builtin_audit(&key, Some(&disposition)).await;
        drop(scope);
        // #20176 item 2 (owner 2026-11-22): views the budget ran out on (the
        // deadline, or a slot wait that outlasted it). When they are the only
        // denied views, the item's Deny names what was not reached.
        let not_reached = budget_not_reached_views(&evaluations);
        let named_deadline = matches!(disposition, ItemDisposition::Disarm(_))
            && only_budget_denials(&evaluations, &not_reached);
        let named_reason = named_deadline.then(|| {
            let files = || {
                evaluations
                    .iter()
                    .enumerate()
                    .skip(1)
                    .filter(|(index, _)| !not_reached.contains(index))
            };
            crate::builtin_items::patch_not_reached_reason(
                &views.calls,
                &not_reached,
                files()
                    .filter(|(_, evaluation)| evaluation.final_action == FinalAction::Allow)
                    .count(),
                files()
                    .filter(|(_, evaluation)| evaluation.final_action == FinalAction::Ask)
                    .count(),
                call_budget.budget,
                MAX_REASON_CHARS,
            )
        });
        // The verdict is the item's; its details come from the deciding view.
        // A view denied on its merits decides before one the budget ran out
        // on, so a refused patch is never strike-neutral (S-8).
        let deciding = match &disposition {
            ItemDisposition::Disarm(_) => deciding_denied_view(&evaluations),
            ItemDisposition::FoldAsk | ItemDisposition::AwaitApproval => evaluations
                .iter()
                .position(|evaluation| evaluation.final_action == FinalAction::Ask),
            ItemDisposition::Deliver | ItemDisposition::Remove(_) => None,
        };
        if matches!(disposition, ItemDisposition::Remove(_)) {
            removal = Some(crate::builtin_items::removal_notice(
                crate::builtin_items::CODEX_PATCH_TOOL,
            ));
        }
        any_fail_open_unavailable = evaluations
            .iter()
            .any(|eval| crate::streaming::is_fail_open_judge_unavailable(eval, &config));
        let patch_lease_warning = crate::pipeline::file_lease_warning_for_evaluations(&evaluations);
        let mut evaluation = evaluations.swap_remove(deciding.unwrap_or(0));
        if evaluation
            .extension_annotations
            .iter()
            .all(|ann| ann.extension != crate::pipeline::FILE_LEASE_GUARD_EXTENSION)
            && let Some(warn_hdr) = patch_lease_warning
        {
            evaluation
                .extension_annotations
                .push(mw_core::types::ExtensionAnnotation {
                    extension: crate::pipeline::FILE_LEASE_GUARD_EXTENSION.to_string(),
                    hook_point: "pre_tool_evaluate".to_string(),
                    verdict: Some("warn".to_string()),
                    code: Some("file_lease_conflict".to_string()),
                    rule_id: Some(warn_hdr),
                    message: None,
                    tags: vec!["file_lease".to_string()],
                });
        }
        if let Some(reason) = named_reason {
            evaluation.final_action = FinalAction::Deny(reason);
        }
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
                computer_state: None,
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
            scope.flush_builtin_audit(&key, None).await;
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "ModelWarden allocation evaluation failed",
            );
        }
        // Unmapped/unclassified single hook calls only use `BuiltinDirective`
        // to attach a heuristic `Flag` strengthening — never multi-view item
        // suppression. Flush with `Deliver` so `Allow` calls are never falsely
        // stamped `ItemNotDelivered` (BUG-016-01), while `Ask`/`Deny` keep
        // their own `enforced_outcome` computed in `build_audit_event`.
        scope
            .flush_builtin_audit(&key, Some(&crate::builtin_items::ItemDisposition::Deliver))
            .await;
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
    if removal.is_none()
        && evaluation.final_action == FinalAction::Allow
        && let Some(release) = delegated_release
        && let Some(fact) = scoped.delegated_release_fact(&hook.session_id, &hook.tool_call)
    {
        let _ = release.set(fact);
    }
    drop(scoped);
    drop(allocations);
    drop(pipeline);
    // The request unit ends here: never hold the gate during an approval wait.
    drop(gate);

    let final_action = match &removal {
        Some(notice) => FinalAction::Deny(notice.clone()),
        None => evaluation.final_action.clone(),
    };
    // The stopped check, after the evaluation (plan
    // `session-stop-and-owner-review` C2; Reviewer review r1, finding 3): an
    // operator's lift, or a parallel call crossing the limit, during this
    // evaluation is seen here. Capacity, kill-switch and deadline outcomes
    // neither strike nor reset the streak (judge-concurrency S-8), and a
    // stopped session takes neither until an operator lifts it. The strike
    // or reset itself is applied when this answer is released, so an answer
    // replaced later (the deadline's denial) counts as what the agent got
    // (review #21124); the tracker re-checks the stop then, in one step.
    let outcome = if removal.is_none() && evaluation.is_denial_strike_neutral() {
        SessionOutcome::Neutral
    } else {
        match &final_action {
            FinalAction::Deny(_) => SessionOutcome::Denied,
            FinalAction::Allow => SessionOutcome::Allowed,
            FinalAction::Ask => SessionOutcome::Neutral,
        }
    };
    let threshold = config.loop_prevention.max_denials_per_session;
    let was_stopped = state.session_denial_tracker.stopped_or_record(
        &hook.session_id,
        None,
        SessionOutcome::Neutral,
        threshold,
    );
    if !was_stopped && outcome != SessionOutcome::Neutral {
        let dedup_key = if removal.is_none() && outcome == SessionOutcome::Denied {
            evaluation.chain_denial_strike_key()
        } else {
            None
        };
        let _ = pending.set(PendingSessionOutcome {
            session_id: hook.session_id.clone(),
            outcome,
            dedup_key,
            threshold,
            enforce_stop: config.loop_prevention.drop_connection_on_denial_limit,
        });
    }
    let stopped = was_stopped && config.loop_prevention.drop_connection_on_denial_limit;
    let hold_ttl = client_hold_ttl(
        &hook.client,
        crate::approvals::approvals_snapshot(&config).hold_ttl_secs,
        hook.hold_secs,
        permission_hold::dialog_hold_budget_secs(&hook.client),
    );
    if stopped && !matches!(final_action, FinalAction::Deny(_)) {
        let stored = stored_audit_event(
            state,
            trace_id,
            &hook.tool_call.call_id,
            deciding_view.as_deref(),
        );
        if !session_stops::stop_ask_possible(state, &hook, &config).await {
            return session_stops::plain_stop_response(state, &config, &hook, stored.as_ref())
                .await;
        }
        return session_stops::stop_ask_response(
            state,
            &config,
            &hook,
            &evaluation,
            stored.as_ref(),
            trace_id,
            hold_ttl,
            enforcement_mode,
        )
        .await;
    }
    let file_lease_warning =
        crate::pipeline::file_lease_warning_for_evaluations(std::slice::from_ref(&evaluation));
    let fail_open_notice = (any_fail_open_unavailable
        || crate::streaming::is_fail_open_judge_unavailable(&evaluation, &config))
    .then_some(crate::pipeline::JUDGE_UNAVAILABLE_NOTICE);
    let effective_action = if matches!(final_action, FinalAction::Allow)
        && high_risk_judge_allow_requires_ask(&evaluation)
    {
        // R3-2: high-risk heuristically flagged calls must not be silently
        // released by a probabilistic judge Allow; convert to Ask (or Deny
        // when approvals are off).
        tracing::warn!(
            session = %hook.session_id,
            tool = %hook.tool_call.name,
            heuristic = ?evaluation.heuristic_verdict,
            "R3-2 floor: escalating high-risk judge Allow to Ask"
        );
        FinalAction::Ask
    } else {
        final_action
    };
    let verdict = match effective_action {
        FinalAction::Deny(reason) if stopped => session_stops::stopped_deny(reason),
        action => verdict_for_with_notice(
            action,
            config.approvals.mode != ApprovalsMode::Off,
            fail_open_notice.map(std::borrow::Cow::Borrowed),
        ),
    };
    if let Verdict::None { notice } = verdict {
        let mut final_notice = notice;
        if let Some(sc_notice) = crate::tool_verifier::extract_supply_chain_notice(&evaluation) {
            final_notice = Some(match final_notice {
                Some(existing) => std::borrow::Cow::Owned(format!("{existing}\n{sc_notice}")),
                None => std::borrow::Cow::Owned(sc_notice),
            });
        }
        if config.enabled
            && !config.audit_only
            && config.heuristics.adr_governance
            && let Some(adr_root) = adr_workspace_root(&hook)
        {
            let written_paths = extract_shell_written_paths(&hook.tool_call, &config.redact_keys);
            let tool_kind_and_paths =
                adr_tool_kind_and_paths(&hook.tool_call.name, &hook.tool_call.arguments);
            let (is_write, target_paths) = if !written_paths.is_empty() {
                (true, written_paths)
            } else if let Some((is_write, target_paths)) = tool_kind_and_paths {
                (is_write, target_paths)
            } else {
                (false, Vec::new())
            };
            if !target_paths.is_empty() {
                if is_write {
                    if let mw_core::adr_governance::AdrWriteDecision::PauseColdEdit {
                        adrs,
                        message,
                    } =
                        state
                            .adr_tracker
                            .evaluate_write(&hook.session_id, &adr_root, &target_paths)
                    {
                        let event = mw_core::types::AuditEvent {
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            event_id: Uuid::new_v4(),
                            trace_id: Some(trace_id),
                            session_id: hook.session_id.clone(),
                            provider: hook.tool_call.provider.clone(),
                            tool_name: hook.tool_call.name.clone(),
                            call_id: Some(hook.tool_call.call_id.clone()),
                            tool_args_redacted: json!({
                                "adr_paths": adrs.iter().map(|a| &a.relative_path).collect::<Vec<_>>(),
                                "target_paths": target_paths,
                            }),
                            wire_format: AUDIT_WIRE_LABEL.to_string(),
                            client_identity: Some(Box::new(hook.identity.as_ref().clone())),
                            client_context: hook.client_context.clone(),
                            heuristic_result: "adr_cold_edit_pause".to_string(),
                            final_action: "Deny (ADR cold-edit pause)".to_string(),
                            decision_source: "hook_gateway:adr_cold_edit_pause".to_string(),
                            risk_level: "low".to_string(),
                            judge_reasoning: Some(message.clone()),
                            ..mw_core::types::AuditEvent::default()
                        };
                        let details = VerdictDetails {
                            audit_event_id: Some(event.event_id),
                            ..VerdictDetails::default()
                        };
                        session_stops::record_event_detached(
                            state,
                            Some(&config),
                            event,
                            "hook_adr_cold_edit_pause",
                        );
                        return attach_file_lease_warning_header(
                            verdict_response(Verdict::Deny(message), Some(&details)),
                            file_lease_warning.as_deref(),
                        );
                    }
                } else {
                    let briefings =
                        state
                            .adr_tracker
                            .record_read(&hook.session_id, &adr_root, &target_paths);
                    if !briefings.is_empty() {
                        let adr_line = briefings
                            .iter()
                            .map(|b| b.one_line.as_str())
                            .collect::<Vec<_>>()
                            .join(" | ");
                        final_notice = Some(match final_notice {
                            Some(existing) => {
                                std::borrow::Cow::Owned(format!("{existing} | {adr_line}"))
                            }
                            None => std::borrow::Cow::Owned(adr_line),
                        });
                    }
                }
            }
        }
        return attach_file_lease_warning_header(
            Verdict::None {
                notice: final_notice,
            }
            .into_response(),
            file_lease_warning.as_deref(),
        );
    }
    let stored = stored_audit_event(
        state,
        trace_id,
        &hook.tool_call.call_id,
        deciding_view.as_deref(),
    );
    let details = VerdictDetails::from_evaluation_with_keys(
        &evaluation,
        stored.as_ref(),
        &config.redact_keys,
    );
    if matches!(verdict, Verdict::Ask(_)) {
        if !hook.dialog_ask && hold_budget_secs(&hook.client).is_some() {
            // Codex ignores a hook `ask`, OpenCode and Vibe have none and pi
            // has none without a UI: wait for the operator here instead.
            let resp = held_approval(
                state,
                &hook,
                &evaluation,
                &config,
                trace_id,
                &details,
                enforcement_mode,
                None,
            )
            .await;
            return attach_file_lease_warning_header(resp, file_lease_warning.as_deref());
        }
        // A dashboard approval of this call's queued dialog hold lets the
        // identical retry through once. `none` keeps the client's own
        // permission checks; PreToolUse never answers `allow`.
        if hook.dialog_ask
            && let Some(response) = session_stops::pre_approved_retry(
                state,
                &config,
                &hook,
                stored.as_ref(),
                &crate::approvals::floor_keys(&evaluation.repeat_floor),
            )
            .await
        {
            return attach_file_lease_warning_header(response, file_lease_warning.as_deref());
        }
        let approvals_cfg = crate::approvals::approvals_snapshot(&config);
        if let Err(violation) = state.approvals_runtime.registry.check_session_ceiling(
            &hook.session_id,
            true,
            Some(approvals_cfg.max_approvals_per_session),
            Some(approvals_cfg.max_asks_per_session_per_minute),
        ) {
            let base_audit = stored
                .clone()
                .unwrap_or_else(|| mw_core::types::AuditEvent {
                    session_id: hook.session_id.clone(),
                    tool_name: hook.tool_call.name.clone(),
                    call_id: Some(hook.tool_call.call_id.clone()),
                    wire_format: AUDIT_WIRE_LABEL.to_string(),
                    ..Default::default()
                });
            state
                .approvals_runtime
                .registry
                .record_session_ask_ceiling_audit(&base_audit, &violation);
            return attach_file_lease_warning_header(
                verdict_response(Verdict::Deny(violation.message), Some(&details)),
                file_lease_warning.as_deref(),
            );
        }
        outcome::register_pending_ask(
            &hook,
            details.audit_event_id,
            stored,
            hold_reasoning(&evaluation, &config),
            trace_id,
            None,
            evaluation.repeat_floor.clone(),
        );
        if hook.dialog_ask {
            let listed = hold_listed(state, &config).await;
            let resp =
                with_hold_ttl(verdict_response(verdict, Some(&details)), hold_ttl, listed).await;
            return attach_file_lease_warning_header(resp, file_lease_warning.as_deref());
        }
    }
    attach_file_lease_warning_header(
        verdict_response(verdict, Some(&details)),
        file_lease_warning.as_deref(),
    )
}

/// Whether a dialog ask is also listed (held) on the Approvals page, so
/// the dialog text does not name a page entry that never comes.
pub(super) async fn hold_listed(state: &AppState, config: &ModelWardenConfig) -> bool {
    config.enabled
        && !config.audit_only
        && crate::approvals::approvals_snapshot(config).mode != ApprovalsMode::Off
        && *state.approvals_entitled.read().await
        && state.authentication.is_protected()
}

/// Whether an ask from a client can be held at all: the conditions
/// `held_approval` uses before it registers, without the dashboard-auth
/// requirement (a protection decision, which only the dialog/list path adds).
pub(super) async fn hold_flow_active(state: &AppState, config: &ModelWardenConfig) -> bool {
    config.enabled
        && !config.audit_only
        && crate::approvals::approvals_snapshot(config).mode != ApprovalsMode::Off
        && *state.approvals_entitled.read().await
}

/// Add `hold_ttl_secs` to a dialog `ask` verdict: how long its dialog
/// waits before ModelWarden denies it (the plugin names it in the dialog),
/// and `hold_listed`: whether the call is also listed on the Approvals page.
async fn with_hold_ttl(response: Response, ttl: u64, listed: bool) -> Response {
    let (parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "verdict serialization failed",
        );
    };
    let mut value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if let Some(map) = value.as_object_mut() {
        map.insert("hold_ttl_secs".into(), json!(ttl));
        map.insert("hold_listed".into(), json!(listed));
    }
    (parts.status, Json(value)).into_response()
}

/// Codex tool names and inputs as the proxy path names them. Shell tools (`Bash`,
/// `shell`, `local_shell`, `unified_exec`, `exec_command`, `shell_command`, any
/// case) with a command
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
        if let Some(workdir) = tool_input
            .get("workdir")
            .or_else(|| tool_input.get("working_directory"))
            .and_then(Value::as_str)
        {
            arguments.insert("workdir".to_string(), Value::String(workdir.to_string()));
        }
        // R3-H3: preserve all other execution-relevant fields (`env`,
        // `timeout_ms`, `user`, `shell`, `sandbox_permissions`, `prefix_rule`,
        // etc.) instead of dropping them during Codex shell normalization.
        if let Some(obj) = tool_input.as_object() {
            for (key, value) in obj {
                if !matches!(
                    key.as_str(),
                    "command" | "cmd" | "workdir" | "working_directory"
                ) {
                    arguments.insert(key.clone(), value.clone());
                }
            }
        }
        return Ok(("exec_command".to_string(), Value::Object(arguments)));
    }
    if lowered == "apply_patch" {
        let Some(patch) = tool_input.get("command").and_then(Value::as_str) else {
            return Err(format!(
                "ModelWarden cannot read the patch of this Codex {tool_name} call (it has no command string), so it is blocked"
            ));
        };
        if let Some(obj) = tool_input.as_object()
            && obj.keys().any(|key| key != "command")
        {
            return Err(format!(
                "ModelWarden cannot safely normalize unexpected extra fields on this Codex {tool_name} call, so it is blocked"
            ));
        }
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

/// Withdraws a held Codex approval when the hook request is dropped (the client
/// disconnected, or Codex killed the hook): the entry resolves to
/// `withdrawn_by_client` (never through `expiry_action`), so it is no longer
/// approvable and its hold slot is freed. Disarmed once the wait has produced
/// its own resolution.
struct HeldApprovalGuard {
    registry: std::sync::Arc<mw_core::approvals::DecisionRegistry>,
    token: String,
    armed: bool,
}

impl Drop for HeldApprovalGuard {
    fn drop(&mut self) {
        if self.armed {
            self.registry.withdraw(&self.token);
        }
    }
}

/// How long a client's held `ask` may wait: the clients whose hook cannot show
/// an `ask` (Codex, OpenCode, pi, Vibe) wait here, each within its hook's budget.
pub(super) fn hold_budget_secs(client: &str) -> Option<u64> {
    match client {
        CODEX_CLIENT => Some(CODEX_HOOK_BUDGET_SECS),
        OPENCODE_CLIENT => Some(OPENCODE_HOOK_BUDGET_SECS),
        PI_CLIENT | PI_BOLT_CLIENT => Some(PI_HOOK_BUDGET_SECS),
        VIBE_CLIENT => Some(VIBE_HOOK_BUDGET_SECS),
        ANTIGRAVITY_CLIENT => Some(ANTIGRAVITY_HOOK_BUDGET_SECS),
        HERMES_CLIENT => Some(HERMES_HOOK_BUDGET_SECS),
        _ => None,
    }
}

/// Bounds of a client-requested hold (Claude Code's MODELWARDEN_HOLD_SECS).
pub(super) const REQUESTED_HOLD_MIN_SECS: u64 = 10;
pub(super) const REQUESTED_HOLD_MAX_SECS: u64 = 540;

/// The hold TTL actually used: the configured TTL, capped by `budget`, and,
/// for OpenCode, pi and Antigravity only, by the client's requested `hold_secs`
/// clamped to [10, 540]. A missing request (or any other client, Codex and Vibe
/// included) keeps today's behaviour. `budget` is the dialog budget for a
/// dialog ask, the client's hold budget for a held approval.
pub(super) fn client_hold_ttl(
    client: &str,
    configured: u64,
    requested: Option<u64>,
    budget: u64,
) -> u64 {
    let mut ttl = configured.min(budget);
    if matches!(
        client,
        OPENCODE_CLIENT | PI_CLIENT | PI_BOLT_CLIENT | ANTIGRAVITY_CLIENT | HERMES_CLIENT
    ) && let Some(requested) = requested
    {
        ttl = ttl.min(requested.clamp(REQUESTED_HOLD_MIN_SECS, REQUESTED_HOLD_MAX_SECS));
    }
    ttl
}

/// A Codex, OpenCode, pi or Vibe `ask`: register a held approval in the approvals registry
/// (so the Approvals page lists it with the Judge's reasoning and the usual
/// notifications fire), wait for the operator, and answer `none` on approve or
/// `deny` with the reason on deny, expiry or an unavailable registry. The hold
/// and the wait stay within `budget_secs`. Not entitled, audit-only or a
/// registry that cannot hold fold to `deny` exactly like the fold for other
/// clients. Queue mode answers `deny` with the queued notice (the registry's
/// consume-once pre-approval lets the identical retry through after approval).
#[allow(clippy::too_many_arguments)]
async fn held_approval(
    state: &AppState,
    hook: &HookToolCall,
    evaluation: &mw_core::types::Evaluation,
    config: &ModelWardenConfig,
    trace_id: Uuid,
    details: &VerdictDetails,
    enforcement_mode: Option<session_modes::EnforcementMode>,
    reasoning_override: Option<&str>,
) -> Response {
    use mw_core::approvals::{ApprovalResolution, PendingState, RegisterRequest};
    let folded = || verdict_response(Verdict::Deny(ASK_FOLDED_REASON.into()), Some(details));
    let approvals = crate::approvals::approvals_snapshot(config);
    if config.audit_only
        || approvals.mode == ApprovalsMode::Off
        || !*state.approvals_entitled.read().await
    {
        return folded();
    }
    // The client's own hook budget caps the hold. Callers only hold clients
    // that have one; the configured TTL is a safe fallback. OpenCode and pi
    // may request a shorter hold (MODELWARDEN_HOLD_SECS).
    let budget_secs = hold_budget_secs(&hook.client).unwrap_or(approvals.hold_ttl_secs);
    let client_hold = client_hold_ttl(
        &hook.client,
        approvals.hold_ttl_secs,
        hook.hold_secs,
        budget_secs,
    );
    let registry = &state.approvals_runtime.registry;
    let call_digest =
        mw_core::approvals::call_digest(&hook.tool_call.name, &hook.tool_call.arguments);
    let mut context = crate::pipeline::approval_audit_context(
        &trace_id.to_string(),
        &hook.session_id,
        evaluation,
        config,
    );
    // The pending and decision rows carry the call's entry point in both the
    // provider and the empty-model fallback, as its other rows do: the scope's
    // audit label ended with the evaluation (review #6178, pin 7). Audit only.
    context.provider = hook.tool_call.provider.clone();
    if context.model.is_empty() || context.model == "unknown" {
        context.model = hook.tool_call.provider.clone();
    }
    // The pending and decision rows inherit the terminal identity (user04);
    // the registry redacts the context, identity included, when it stores it.
    context.client_identity = Some(Box::new(hook.identity.as_ref().clone()));
    context.client_context = hook.client_context.clone();
    context.enforcement_mode = enforcement_mode.map(|mode| mode.as_str().to_owned());
    // U10 (review #22677 condition 4): a taken grant is audited with this
    // hook's own context, as on the response paths. The row waits for the
    // final answer (review #22937 point 3): `finish` delivers it when the
    // allow is released; a deadline or session-stop denial drops it, which
    // writes the withheld row instead.
    if approvals.mode == ApprovalsMode::Queue
        && let Some(consumption) = registry.take_pre_approval_deferred(
            &hook.session_id,
            call_digest,
            &crate::approvals::floor_keys(&evaluation.repeat_floor),
            &context,
        )
    {
        let mut response = Verdict::None {
            notice: Some(std::borrow::Cow::Borrowed(
                "ModelWarden: this call was approved in the dashboard",
            )),
        }
        .into_response();
        response.extensions_mut().insert(consumption);
        // An ordinary call's release re-checks the stop (review #23013 point
        // 2): a session stopped after the early check gets the stop's denial,
        // not this allow. Neutral: no strike, no reset. A stop-review call
        // (`reasoning_override`, from `session_stops`) is the stopped
        // session's approved one-call exception: its release is not checked
        // against the stop it was asked about (review #23079). The deadline
        // still applies to both.
        if reasoning_override.is_none() {
            response.extensions_mut().insert(PendingSessionOutcome {
                session_id: hook.session_id.clone(),
                outcome: SessionOutcome::Neutral,
                dedup_key: None,
                threshold: config.loop_prevention.max_denials_per_session,
                enforce_stop: config.loop_prevention.drop_connection_on_denial_limit,
            });
        }
        return response;
    }
    // Contract v1.1 (#21035), review #21088: the plugin's declared wait bounds
    // how long this hook waits for the operator, never the approval itself.
    // The approval keeps its configured lifetime and expiry action; when the
    // wait ends first the hook withdraws it and denies, so a shortened wait
    // can never expire into an Allow. Queue answers with its receipt at once,
    // so only a hold is bounded. Without a useful window it is not held.
    let transport_end = hook
        .answer_by
        .filter(|_| approvals.mode == ApprovalsMode::Hold)
        .map(|answer_by| answer_by.checked_sub(HOLD_ANSWER_LEAD).unwrap_or(answer_by));
    if transport_end.is_some_and(|end| {
        end.saturating_duration_since(std::time::Instant::now()) < MIN_HOLD_WINDOW
    }) {
        return verdict_response(Verdict::Deny(NO_TIME_TO_HOLD_REASON.into()), Some(details));
    }
    let judge_reasoning = reasoning_override
        .map(|override_text| {
            let effective_keys = mw_core::redaction::effective_redact_keys_cow(&config.redact_keys);
            mw_core::redaction::redact_text_with_keys(override_text, &effective_keys)
        })
        .unwrap_or_else(|| hold_reasoning(evaluation, config));
    let request = RegisterRequest {
        session_id: hook.session_id.clone(),
        trace_id: Some(trace_id.to_string()),
        tool_name: hook.tool_call.name.clone(),
        call_id: hook.tool_call.call_id.clone(),
        args_redacted: mw_core::audit::AuditLogger::redact_value(
            hook.tool_call.arguments.clone(),
            &config.redact_keys,
        ),
        judge_reasoning,
        ttl_secs: if approvals.mode == ApprovalsMode::Hold {
            client_hold
        } else {
            approvals.hold_ttl_secs
        },
        expiry_action: approvals.expiry_action,
        want_hold: approvals.mode == ApprovalsMode::Hold,
        max_concurrent_holds: approvals.max_concurrent_holds,
        call_digest,
    };
    let registered = match crate::approvals::register_or_refuse_repeat(
        registry,
        request,
        mw_core::approvals::HoldClass::Shared,
        context,
        &evaluation.repeat_floor,
        &approvals,
        crate::approvals::CeilingRecordMode::CheckAndRecord,
    ) {
        Ok(registered) => registered,
        Err(err) => {
            let reason = err.into_reason();
            return verdict_response(Verdict::Deny(reason), Some(details));
        }
    };
    if approvals.mode != ApprovalsMode::Hold || registered.state == PendingState::Queued {
        // Queue mode, or the hold budget is spent: a receipt, not a wait.
        let notice = crate::approvals::approval_notice(
            registry,
            &registered.token,
            approvals.hold_ttl_secs,
            approvals.developer_urls,
            true,
        );
        return verdict_response(Verdict::Deny(notice), Some(details));
    }
    // The registry resolves the receiver at the TTL itself (expiry action); the
    // outer bound only covers a registry that never answers. Both stay inside the
    // hook's budget. The guard withdraws the entry if this request is dropped.
    let mut guard = HeldApprovalGuard {
        registry: state.approvals_runtime.registry.clone(),
        token: registered.token.clone(),
        armed: true,
    };
    let expiry_end =
        std::time::Instant::now() + std::time::Duration::from_secs(client_hold.saturating_add(5));
    let (wait_end, cut) = match transport_end {
        Some(end) if end < expiry_end => (end, true),
        _ => (expiry_end, false),
    };
    let mut receiver = registered.receiver;
    let resolution: Option<Result<ApprovalResolution, ()>> = match tokio::time::timeout_at(
        tokio::time::Instant::from_std(wait_end),
        &mut receiver,
    )
    .await
    {
        Ok(received) => Some(received.map_err(|_| ())),
        // The plugin stops waiting before the approval ends: withdraw it (a
        // terminal that never applies the expiry action). An answer the
        // registry gave first stands.
        Err(_) if cut => match registry.withdraw(&registered.token) {
            mw_core::approvals::DecideOutcome::Resolved(_) => {
                guard.armed = false;
                return verdict_response(Verdict::Deny(HOLD_CUT_REASON.into()), Some(details));
            }
            _ => receiver.try_recv().ok().map(Ok),
        },
        Err(_) => None,
    };
    if matches!(resolution, Some(Ok(_))) {
        guard.armed = false;
    }
    drop(guard);
    let reason = match resolution {
        Some(Ok(ApprovalResolution::Approved)) => {
            // The wait can be long: re-check what may have changed meanwhile.
            if state.kill_switch.is_active().await {
                return Verdict::Deny(KILL_SWITCH_REASON.into()).into_response();
            }
            if !permission_hold::hold_conditions_still_met(state).await {
                let current = crate::free_config::effective_config(&*state.config.read().await);
                if !current.enabled || current.audit_only {
                    return Verdict::None { notice: None }.into_response();
                }
                let approvals_current = crate::approvals::approvals_snapshot(&current);
                if approvals_current.mode == ApprovalsMode::Off
                    || !*state.approvals_entitled.read().await
                {
                    return folded();
                }
                return Verdict::None { notice: None }.into_response();
            }
            return Verdict::None {
                notice: Some(std::borrow::Cow::Borrowed(
                    "ModelWarden: this call was approved by the operator",
                )),
            }
            .into_response();
        }
        Some(Ok(ApprovalResolution::Denied { reason })) => {
            format!("ModelWarden: the approval was not granted ({reason})")
        }
        Some(Err(())) => "ModelWarden: the approval registry is unavailable".to_string(),
        None => "ModelWarden: the approval timed out".to_string(),
    };
    verdict_response(Verdict::Deny(reason), Some(details))
}

/// The reasoning an Approvals page entry shows: extension `Ask` or Judge
/// reasoning, redacted with effective `redact_keys` (BUG-014-11), or fallback.
fn hold_reasoning(
    evaluation: &mw_core::types::Evaluation,
    config: &mw_core::config::ModelWardenConfig,
) -> String {
    crate::approvals::approval_hold_reasoning_with_keys(
        evaluation,
        &config.redact_keys,
        "Flagged by heuristics; requires operator confirmation",
    )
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

/// R22-H-01: Final denial-stop tracker recheck performed right before a dedupe
/// early return (`Verdict::None`).
fn dedupe_return_blocked_by_denial_stop(
    state: &AppState,
    config: &mw_core::config::ModelWardenConfig,
    session_id: &str,
) -> bool {
    config.loop_prevention.drop_connection_on_denial_limit
        && state.session_denial_tracker.stopped_or_record(
            session_id,
            None,
            SessionOutcome::Neutral,
            config.loop_prevention.max_denials_per_session,
        )
}

impl VerdictDetails {
    /// Built from the evaluation and, when audit storage kept it, the stored
    /// audit event: the event's `judge_reasoning` is the audit's own redacted
    /// text. Without a stored event the verdict's reasoning goes through the
    /// same `redact_text_with_keys` the audit formatter applies, using the
    /// configured `redact_keys` (R22-H-02).
    #[cfg(test)]
    fn from_evaluation(
        evaluation: &mw_core::types::Evaluation,
        stored: Option<&mw_core::types::AuditEvent>,
    ) -> Self {
        Self::from_evaluation_with_keys(
            evaluation,
            stored,
            mw_core::redaction::default_effective_redact_keys(),
        )
    }

    fn from_evaluation_with_keys(
        evaluation: &mw_core::types::Evaluation,
        stored: Option<&mw_core::types::AuditEvent>,
        redact_keys: &[String],
    ) -> Self {
        let mut details = Self::from_parts_with_keys(
            &evaluation.heuristic_verdict,
            evaluation.judge_verdict.as_ref(),
            stored,
            redact_keys,
        );
        if details.reasoning.is_none()
            && let Some(chain_match) = evaluation.enforced_chain()
        {
            let text = match stored.and_then(|event| event.chain_result.as_deref()) {
                Some(stored_text) => stored_text.to_string(),
                None => crate::pipeline::chain_reason(chain_match),
            };
            details.reasoning = detail_reasoning(&text);
        }
        details
    }

    #[cfg(test)]
    fn from_parts(
        heuristic: &mw_core::types::HeuristicVerdict,
        judge: Option<&mw_core::types::JudgeVerdict>,
        stored: Option<&mw_core::types::AuditEvent>,
    ) -> Self {
        Self::from_parts_with_keys(
            heuristic,
            judge,
            stored,
            mw_core::redaction::default_effective_redact_keys(),
        )
    }

    fn from_parts_with_keys(
        heuristic: &mw_core::types::HeuristicVerdict,
        judge: Option<&mw_core::types::JudgeVerdict>,
        stored: Option<&mw_core::types::AuditEvent>,
        redact_keys: &[String],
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
                None => mw_core::redaction::redact_text_with_keys(&v.reasoning, redact_keys),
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

    /// One-line `reason` for an `ask`; `None` when there is nothing to add to
    /// the fixed [`ASK_REASON`].
    fn ask_summary(&self) -> Option<String> {
        if self.heuristic.is_none() && self.judge_action.is_none() {
            return None;
        }
        let mut summary = String::from("ModelWarden asks for confirmation");
        let mut separator = ": ";
        if let Some(heuristic) = &self.heuristic {
            summary.push_str(separator);
            summary.push_str(heuristic);
            separator = "; ";
        }
        if let Some(action) = &self.judge_action {
            summary.push_str(separator);
            summary.push_str("Judge ");
            summary.push_str(action);
            if let Some(risk) = &self.judge_risk {
                summary.push_str(&format!(" ({risk})"));
            }
            if let Some(reasoning) = &self.reasoning {
                summary.push_str(": ");
                summary.push_str(reasoning);
            }
        }
        Some(bounded_reason(&summary))
    }
}

/// Answer an evaluated `ask`/`deny` with its optional details. `deny` keeps its
/// reason (the pipeline's, or the folded-ask text); `ask` gets the summary.
fn verdict_response(verdict: Verdict, details: Option<&VerdictDetails>) -> Response {
    let (decision, mut reason) = match verdict {
        Verdict::Deny(reason) => ("deny", reason),
        Verdict::Ask(reason) => ("ask", reason),
        other => return other.into_response(),
    };
    if decision == "ask"
        && let Some(summary) = details.and_then(VerdictDetails::ask_summary)
    {
        reason = summary;
    }
    let mut body = Map::new();
    body.insert("decision".into(), json!(decision));
    body.insert("reason".into(), json!(bounded_reason(&reason)));
    if let Some(details) = details.and_then(VerdictDetails::to_json) {
        body.insert("details".into(), details);
    }
    let mut response = (StatusCode::OK, Json(Value::Object(body))).into_response();
    if decision == "deny" {
        response.extensions_mut().insert(HookDenial);
    }
    response
}

fn attach_file_lease_warning_header(mut response: Response, warning: Option<&str>) -> Response {
    if let Some(warning) = warning
        && let Ok(name) = axum::http::header::HeaderName::from_bytes(
            crate::pipeline::FILE_LEASE_WARNING_HEADER.as_bytes(),
        )
        && let Ok(val) = axum::http::HeaderValue::from_str(warning)
    {
        response.headers_mut().insert(name, val);
    }
    response
}

/// Map the pipeline's final action to the hook verdict. `approvals_active`
/// comes from the effective config, which already strips approvals when the
/// license lacks `approval_flow`.
#[cfg(test)]
fn verdict_for(action: FinalAction, approvals_active: bool) -> Verdict {
    verdict_for_with_notice(action, approvals_active, None)
}

/// R3-2 floor: delegates to the shared pipeline helper so routed `/v1/*`,
/// MCP, and hook evaluations share identical high-risk & obfuscated-SSRF
/// escalation rules.
fn high_risk_judge_allow_requires_ask(evaluation: &mw_core::types::Evaluation) -> bool {
    crate::pipeline::high_risk_judge_allow_requires_ask(evaluation)
}

/// Same as [`verdict_for`], attaching an optional fail-open diagnostic notice
/// (`Verdict::None { notice }`) so `on_error == "allow"` judge outages are
/// never silent on hooks (hardening invariant).
fn verdict_for_with_notice(
    action: FinalAction,
    approvals_active: bool,
    notice: Option<std::borrow::Cow<'static, str>>,
) -> Verdict {
    match action {
        FinalAction::Allow => Verdict::None { notice },
        FinalAction::Deny(reason) => Verdict::Deny(reason),
        FinalAction::Ask if approvals_active => Verdict::Ask(ASK_REASON.into()),
        FinalAction::Ask => Verdict::Deny(ASK_FOLDED_REASON.into()),
    }
}

/// Resolve the local workspace root directory for path-scoped JIT ADR
/// governance: prefers validated `project_dir`, then `cwd`, then `hook.root`.
fn adr_workspace_root(hook: &HookToolCall) -> Option<std::path::PathBuf> {
    for candidate in [
        hook.identity.project_dir.as_deref(),
        hook.identity.cwd.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = std::path::Path::new(trimmed);
        if path.is_absolute() && path.is_dir() {
            return Some(path.to_path_buf());
        }
    }
    hook.root
        .boundary()
        .filter(|p| p.is_dir())
        .map(std::path::Path::to_path_buf)
}

/// Extract written/mutated file paths from shell commands for ADR cold-edit
/// governance (H31-01) so compound commands such as
/// `sed -i 's/a/b/' governed.rs && cargo test` still trigger `evaluate_write`
/// even when the overall ledger category is `Test`, `Shell`, or `Other`.
fn extract_shell_written_paths(
    tool_call: &mw_core::types::ToolCall,
    redact_keys: &[String],
) -> Vec<String> {
    let lower = tool_call.name.trim().to_ascii_lowercase();
    if lower.starts_with("mcp:") || lower.starts_with("mcp__") || tool_call.provider == "mcp" {
        return Vec::new();
    }
    let command_with_dialect = mw_core::command_facts::heuristic_input(tool_call).or_else(|| {
        if matches!(
            lower.as_str(),
            "bash"
                | "shell"
                | "exec"
                | "execute"
                | "exec_command"
                | "run_command"
                | "run_shell_command"
                | "terminal"
                | "local_shell_call"
                | "powershell"
                | "cmd"
                | "sh"
                | "zsh"
        ) {
            let cmd = tool_call
                .arguments
                .get("command")
                .or_else(|| tool_call.arguments.get("cmd"))
                .or_else(|| tool_call.arguments.get("script"))
                .or_else(|| tool_call.arguments.get("input"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            Some((mw_core::command_facts::Dialect::PosixShell, cmd.to_string()))
        } else {
            None
        }
    });
    let Some((dialect, command_text)) = command_with_dialect else {
        return Vec::new();
    };
    let facts = mw_core::command_facts::FactsCache::default();
    let cmd_facts = facts.get(dialect, &command_text);
    let mut writes = Vec::new();
    for effect in mw_core::file_effects::file_effects(&cmd_facts) {
        let path = effect.path.trim();
        if !path.is_empty() {
            writes.push(mw_core::redaction::redact_text_with_keys(path, redact_keys));
        }
        if let Some(dest) = effect.destination {
            let dest = dest.trim();
            if !dest.is_empty() {
                writes.push(mw_core::redaction::redact_text_with_keys(dest, redact_keys));
            }
        }
    }
    let mut deduped = Vec::with_capacity(writes.len());
    for path in writes {
        if !deduped.contains(&path) {
            deduped.push(path);
        }
    }
    deduped
}

/// Classify a hook tool call into `(is_write, target_paths)` for path-scoped
/// ADR governance (`record_read` vs `evaluate_write`).
fn adr_tool_kind_and_paths(tool_name: &str, args: &Value) -> Option<(bool, Vec<String>)> {
    let lower = tool_name.trim().to_ascii_lowercase();
    let is_write = match lower.as_str() {
        "read" | "read_file" | "view_file" => false,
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
        | "search_replace"
        | "apply_patch"
        | "applypatch" => true,
        _ => return None,
    };

    let mut paths = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !paths.iter().any(|existing| existing == trimmed) {
            paths.push(trimmed.to_string());
        }
    };

    match args {
        Value::String(patch_text) if matches!(lower.as_str(), "apply_patch" | "applypatch") => {
            for line in patch_text.lines() {
                for prefix in [
                    "*** Update File: ",
                    "*** Add File: ",
                    "*** Delete File: ",
                    "*** Move to: ",
                ] {
                    if let Some(rest) = line.strip_prefix(prefix) {
                        push_unique(rest);
                    }
                }
            }
        }
        Value::Object(map) => {
            for key in [
                "file_path",
                "path",
                "absolute_path",
                "target_file",
                "filename",
                "file",
                "notebook_path",
                "target_path",
                "AbsolutePath",
                "TargetFile",
            ] {
                if let Some(val) = map.get(key).and_then(Value::as_str) {
                    push_unique(val);
                }
            }
            if let Some(Value::Array(items)) = map.get("paths") {
                for item in items {
                    if let Some(s) = item.as_str() {
                        push_unique(s);
                    }
                }
            }
            if matches!(lower.as_str(), "apply_patch" | "applypatch")
                && let Some(patch_text) = map
                    .get("patch_text")
                    .or_else(|| map.get("patch"))
                    .or_else(|| map.get("command"))
                    .and_then(Value::as_str)
            {
                for line in patch_text.lines() {
                    for prefix in [
                        "*** Update File: ",
                        "*** Add File: ",
                        "*** Delete File: ",
                        "*** Move to: ",
                    ] {
                        if let Some(rest) = line.strip_prefix(prefix) {
                            push_unique(rest);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    (!paths.is_empty()).then_some((is_write, paths))
}

// Judge concurrency S4: licence slots, session gates and the hook budget.
/// #20176 item 2, review #20477 finding 9: the views of a built-in item the
/// budget ran out on (the hook deadline, or a slot wait that outlasted it).
/// The skip label alone is not the cause: with smart mode off a tool chain's
/// deterministic Deny replaces a view's action and keeps that label
/// (`apply_chain_match`), so a view counts only while its Deny is
/// strike-neutral by the pipeline's own rule
/// ([`mw_core::types::Evaluation::is_denial_strike_neutral`], no chain enforcement).
fn budget_not_reached_views(evaluations: &[mw_core::types::Evaluation]) -> Vec<usize> {
    evaluations
        .iter()
        .enumerate()
        .filter(|(_, evaluation)| {
            evaluation.enforced_chain().is_none()
                && matches!(
                    evaluation.judge_skip_reason.as_deref(),
                    Some(
                        mw_core::types::HOOK_DEADLINE_EXCEEDED
                            | mw_core::types::LICENSE_CAPACITY_TIMEOUT
                    )
                )
        })
        .map(|(index, _)| index)
        .collect()
}

/// Whether every denied view is one the budget ran out on, so the item's Deny
/// may name what was not reached instead of a view's own reason.
fn only_budget_denials(evaluations: &[mw_core::types::Evaluation], not_reached: &[usize]) -> bool {
    !not_reached.is_empty()
        && evaluations.iter().enumerate().all(|(index, evaluation)| {
            !matches!(evaluation.final_action, FinalAction::Deny(_)) || not_reached.contains(&index)
        })
}

/// The denied view that decides a disarmed item: one denied on its merits
/// (not strike-neutral, so a chain's Deny counts) before one only the budget
/// or capacity stopped, in either view order (S-8; review #20477 finding 9).
fn deciding_denied_view(evaluations: &[mw_core::types::Evaluation]) -> Option<usize> {
    let denied = |evaluation: &mw_core::types::Evaluation| {
        matches!(evaluation.final_action, FinalAction::Deny(_))
    };
    evaluations
        .iter()
        .position(|evaluation| denied(evaluation) && !evaluation.is_denial_strike_neutral())
        .or_else(|| evaluations.iter().position(denied))
}

#[cfg(test)]
mod patch_deadline_cause_tests;

#[cfg(test)]
mod concurrency_tests;
// user04 S3: the terminal identity on hook audit rows.
#[cfg(test)]
mod identity_tests;
// Look-back fix 2: the judge's boundary is the session's project folder.
#[cfg(test)]
mod cut_script_cap_tests;
#[cfg(test)]
mod root_boundary_tests;
// S6a: an OpenCode Code Mode `execute` always goes to the judge.
#[cfg(test)]
mod code_mode_tests;
// Mistral Vibe hooks mode: a held `ask`, no proxy-path dedupe yet.
#[cfg(test)]
mod vibe_tests;
// Antigravity native plugin (`modelwarden-agy`): held `ask`, canonicalized tools.
#[cfg(test)]
mod antigravity_tests;
// 0.2.0 hook deadline plan, same plugin release: earlier tool calls whole.
#[cfg(test)]
mod whole_context_tests;

#[cfg(test)]
mod hold_reasoning_redaction_tests {
    use super::hold_reasoning;
    use mw_core::config::ModelWardenConfig;
    use mw_core::types::{
        Evaluation, FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel, ToolCall,
    };

    #[test]
    fn hold_reasoning_redacts_custom_redact_keys() {
        let secret = "HOOK_CUSTOM_SECRET_882";
        let mut config = ModelWardenConfig::default_valid();
        config.redact_keys.push("tenant_code".into());
        let evaluation = Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            hard_protection: None,
            command_breakdown: None,
            tool_call: ToolCall {
                provider: "hook".into(),
                call_id: "call_1".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command": "echo ok"}),
                index: None,
            },
            heuristic_verdict: HeuristicVerdict::Flag("flag".into()),
            judge_verdict: Some(JudgeVerdict {
                action: JudgeAction::Ask,
                confidence: 0.6,
                risk_level: RiskLevel::Medium,
                reasoning: format!("Suspicious call referencing tenant_code={secret}"),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            }),
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Ask,
            latency_ms: 1,
            risk_score: 0.5,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 1,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
        };
        let rendered = hold_reasoning(&evaluation, &config);
        assert!(
            !rendered.contains(secret),
            "hook hold_reasoning leaked custom redact_keys value: {rendered}"
        );
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}

#[cfg(test)]
mod judge_fail_open_hardening_tests {
    use super::*;

    /// Hardening: `on_error == "allow"` fail-open attaches the
    /// `[Judge unavailable]` notice to `Verdict::None` while clean allows omit
    /// `notice` from the serialized hook JSON.
    #[tokio::test]
    async fn fail_open_verdict_carries_judge_unavailable_notice() {
        let fail_open = verdict_for_with_notice(
            FinalAction::Allow,
            false,
            Some(std::borrow::Cow::Borrowed(
                crate::pipeline::JUDGE_UNAVAILABLE_NOTICE,
            )),
        )
        .into_response();
        let bytes = axum::body::to_bytes(fail_open.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["decision"], "none");
        assert_eq!(json["notice"], crate::pipeline::JUDGE_UNAVAILABLE_NOTICE);

        let clean = verdict_for(FinalAction::Allow, false).into_response();
        let clean_bytes = axum::body::to_bytes(clean.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let clean_json: serde_json::Value = serde_json::from_slice(&clean_bytes).unwrap();
        assert_eq!(clean_json["decision"], "none");
        assert!(clean_json.get("notice").is_none());
    }

    #[tokio::test]
    async fn phase3_adr_governance_jit_notice_and_cold_edit_pause_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("docs/chochin/adr")).unwrap();
        std::fs::create_dir_all(root.join("src/tls")).unwrap();
        std::fs::write(
            root.join("docs/chochin/adr/0001-tls.md"),
            "---\nid: adr-tls\ntitle: Pure-Rust TLS\nstatus: active\nsummary: Never add OpenSSL crates.\npaths: [\"src/tls/**\"]\n---\nDetails\n",
        )
        .unwrap();
        std::fs::write(root.join("src/tls/mod.rs"), "pub fn init() {}\n").unwrap();

        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.enabled = true;
        cfg.heuristics_only = true;
        cfg.judge.provider_chain.clear();
        cfg.heuristics.adr_governance = true;
        let state = crate::server::test_state(cfg);
        let root_str = root.to_string_lossy().into_owned();
        let target_file = root.join("src/tls/mod.rs").to_string_lossy().into_owned();

        let post = |body: serde_json::Value| {
            let state = state.clone();
            async move {
                let resp = handle_hook_tool_call(
                    State(state),
                    None,
                    HeaderMap::new(),
                    Bytes::from(body.to_string()),
                )
                .await;
                let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
            }
        };

        // 1. Read triggers 1-line JIT ADR notice once, then deduplicates.
        let r1 = post(json!({
            "client": "hermes",
            "session_id": "adr-read-sess",
            "tool_name": "Read",
            "tool_input": { "file_path": target_file },
            "cwd": root_str,
            "project_dir": root_str,
        }))
        .await;
        assert_eq!(r1["decision"], "none");
        assert!(
            r1["notice"]
                .as_str()
                .unwrap_or("")
                .contains("docs/chochin/adr/0001-tls.md"),
            "expected JIT ADR notice on first read: {r1}"
        );

        let r2 = post(json!({
            "client": "hermes",
            "session_id": "adr-read-sess",
            "tool_name": "Read",
            "tool_input": { "file_path": target_file },
            "cwd": root_str,
            "project_dir": root_str,
        }))
        .await;
        assert_eq!(r2["decision"], "none");
        assert!(
            r2.get("notice").is_none(),
            "second read must not repeat unchanged ADR notice: {r2}"
        );

        // 2. Cold edit in a fresh session pauses once with ADR path & remediation, then allows retry.
        let w1 = post(json!({
            "client": "pi-bolt",
            "session_id": "adr-cold-sess",
            "tool_name": "Edit",
            "tool_input": { "file_path": target_file, "old_string": "init", "new_string": "start" },
            "cwd": root_str,
            "project_dir": root_str,
        }))
        .await;
        assert_eq!(w1["decision"], "deny", "cold edit must pause once: {w1}");
        assert!(
            w1["reason"]
                .as_str()
                .unwrap_or("")
                .contains("docs/chochin/adr/0001-tls.md"),
            "cold-edit pause must cite matching ADR path: {w1}"
        );

        let w2 = post(json!({
            "client": "pi-bolt",
            "session_id": "adr-cold-sess",
            "tool_name": "Edit",
            "tool_input": { "file_path": target_file, "old_string": "init", "new_string": "start" },
            "cwd": root_str,
            "project_dir": root_str,
        }))
        .await;
        assert_eq!(
            w2["decision"], "none",
            "informed retry after cold-edit pause must be allowed: {w2}"
        );
    }

    #[test]
    fn phase3_hermes_and_pi_bolt_recognition_and_hold_budgets() {
        assert_eq!(
            mw_core::config::normalize_hook_client_label("hermes"),
            "hermes"
        );
        assert_eq!(
            mw_core::config::normalize_hook_client_label("pi_bolt"),
            "pi-bolt"
        );
        assert_eq!(
            mw_core::config::normalize_hook_client_label("PI-BOLT"),
            "pi-bolt"
        );
        assert!(hold_budget_secs(HERMES_CLIENT).is_some());
        assert!(hold_budget_secs(PI_BOLT_CLIENT).is_some());
        assert!(mw_core::session_modes::HARNESSES.contains(&"hermes"));
        assert!(mw_core::session_modes::HARNESSES.contains(&"pi-bolt"));
    }

    #[test]
    fn r3_2_high_risk_judge_allows_escalate_to_ask() {
        let make_eval = |reason: &str, args: serde_json::Value| mw_core::types::Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            hard_protection: None,
            command_breakdown: None,
            tool_call: mw_core::types::ToolCall {
                provider: "hook".into(),
                call_id: "call_r32".into(),
                name: "bash".into(),
                arguments: args,
                index: None,
            },
            heuristic_verdict: mw_core::types::HeuristicVerdict::Flag(reason.into()),
            judge_verdict: Some(mw_core::types::JudgeVerdict {
                action: mw_core::types::JudgeAction::Allow,
                confidence: 0.9,
                risk_level: mw_core::types::RiskLevel::Low,
                reasoning: "looks fine".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            }),
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Allow,
            latency_ms: 1,
            risk_score: 0.1,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 1,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
        };
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "mcp_argument_injection: mcp_arg_obfuscated_loopback_ssrf",
            json!({"url": "http://0x7f000001:3758/admin"})
        )));
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "env_var_code_loading",
            json!({"command": "BASH_ENV=/tmp/x.sh bash -c true"})
        )));
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "git_config_code_exec",
            json!({"command": "git config core.fsmonitor /tmp/x"})
        )));
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "credential_read",
            json!({"command": "git show HEAD:.env"})
        )));
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "credential_read",
            json!({"command": "tar --wildcards -xOf a.tar '*.env'"})
        )));
        assert!(high_risk_judge_allow_requires_ask(&make_eval(
            "credential_read",
            json!({"command": "git config core.fsmonitor /tmp/evil"})
        )));
        assert!(!high_risk_judge_allow_requires_ask(&make_eval(
            "script_file_execution",
            json!({"command": "./scripts/check.sh"})
        )));
    }

    #[test]
    fn r22_h02_verdict_details_redacts_configured_redact_keys_without_audit_row() {
        let judge = mw_core::types::JudgeVerdict {
            action: mw_core::types::JudgeAction::Deny,
            confidence: 0.9,
            risk_level: mw_core::types::RiskLevel::High,
            reasoning: "leaked custom_corp_field=TOPSECRET99999 in reasoning".into(),
            concerns: Vec::new(),
            suggestions: Vec::new(),
            tier: "primary".into(),
            judge_model: None,
            verdict_floors: Default::default(),
        };
        let custom_keys = vec!["custom_corp_field".to_string()];
        let details = VerdictDetails::from_parts_with_keys(
            &mw_core::types::HeuristicVerdict::Allow,
            Some(&judge),
            None,
            &custom_keys,
        );
        let reasoning = details.reasoning.expect("reasoning retained");
        assert!(
            !reasoning.contains("TOPSECRET99999"),
            "custom redact_key value must be redacted: {reasoning}"
        );
        assert!(reasoning.contains("<redacted>"), "{reasoning}");
    }

    #[tokio::test]
    async fn r22_h01_dedupe_return_rechecks_denial_stop_tracker() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.loop_prevention.drop_connection_on_denial_limit = true;
        cfg.loop_prevention.max_denials_per_session = 2;
        let state = crate::server::config_write_state(
            Arc::new(tokio::sync::RwLock::new(cfg.clone())),
            dir.path().join("config.json"),
        );
        let session = "r22-h01-session";
        assert!(!dedupe_return_blocked_by_denial_stop(&state, &cfg, session));
        state
            .session_denial_tracker
            .record_denial(session, None, 2, true);
        state
            .session_denial_tracker
            .record_denial(session, None, 2, true);
        assert!(dedupe_return_blocked_by_denial_stop(&state, &cfg, session));
    }

    #[tokio::test]
    async fn h31_01_shell_write_combined_with_test_triggers_adr_cold_edit_pause() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let adr_dir = dir.path().join("docs/chochin/adr");
        std::fs::create_dir_all(&adr_dir).unwrap();
        std::fs::write(
            adr_dir.join("0001-feature.md"),
            "---\nid: adr-0001\ntitle: Feature Contract\nstatus: active\nsummary: Keep constant-time verification.\npaths: [\"src/feature/**\"]\n---\nBody.\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src/feature")).unwrap();
        std::fs::write(dir.path().join("src/feature/mod.rs"), "pub fn check() {}\n").unwrap();

        let cfg_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.enabled = true;
        cfg.heuristics_only = true;
        cfg.heuristics.adr_governance = true;
        cfg.audit.persist_enabled = false;
        cfg.audit.log_dir = cfg_dir.path().join("audit").display().to_string();
        cfg.logging.folder = cfg_dir.path().join("logs").display().to_string();
        cfg.kill_switch.enabled = false;
        cfg.trusted_directories = vec![dir.path().to_string_lossy().into_owned()];
        let cfg_path = cfg_dir.path().join("config.json");
        std::fs::write(&cfg_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let state = crate::server::config_write_state(
            Arc::new(tokio::sync::RwLock::new(cfg.clone())),
            cfg_path,
        );
        crate::pipeline::template::install_for_test(
            &state,
            &cfg,
            crate::pipeline::template::TemplateParts::test_stores(&state),
        )
        .await;
        let cwd = dir.path().to_string_lossy().into_owned();
        let compound_cmd = "sed -i 's/check/verify/' src/feature/mod.rs && cargo test";

        // Confirm the ledger categorizes this compound command as `Test` (not `Edit`),
        // proving `H31-01` catches shell writes even outside `LedgerToolCategory::Edit`.
        let sample_tc = mw_core::types::ToolCall {
            provider: "hook".into(),
            call_id: "h31-01-sample".into(),
            name: "Bash".into(),
            arguments: json!({ "command": compound_cmd }),
            index: None,
        };
        let (cat, _, _) = mw_core::session_ledger::classify_tool_for_ledger(&sample_tc, &[]);
        assert_eq!(cat, mw_core::session_ledger::LedgerToolCategory::Test);
        assert_eq!(
            extract_shell_written_paths(&sample_tc, &[]),
            vec!["src/feature/mod.rs".to_string()]
        );

        let run_shell = |session: &str| {
            let state = state.clone();
            let cwd = cwd.clone();
            let body = Bytes::from(
                json!({
                    "client": "hermes",
                    "session_id": session,
                    "cwd": cwd,
                    "tool_name": "Bash",
                    "tool_input": { "command": compound_cmd },
                })
                .to_string(),
            );
            async move {
                let resp = handle_hook_tool_call(State(state), None, HeaderMap::new(), body).await;
                let status = resp.status();
                let raw = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let parsed: Value = serde_json::from_slice(&raw).unwrap();
                (status, parsed)
            }
        };

        // First call on fresh session MUST pause with cold-edit ADR reminder.
        let (st1, v1) = run_shell("h31-01-cold-shell").await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(
            v1["decision"], "deny",
            "compound shell write + cargo test must trigger cold-edit pause: {v1}"
        );
        assert!(
            v1["reason"]
                .as_str()
                .unwrap_or("")
                .contains("docs/chochin/adr/0001-feature.md"),
            "cold-edit pause must name governing ADR: {v1}"
        );

        // Retry after the reminder is allowed.
        let (st2, v2) = run_shell("h31-01-cold-shell").await;
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(
            v2["decision"], "none",
            "informed retry after cold-edit pause must be allowed: {v2}"
        );
    }
}
