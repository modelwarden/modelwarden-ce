//! `post_tool_result` hook integration across all three proxy surfaces:
//! (a) MCP `tools/call` responses (`mcp_gateway/mod.rs`),
//! (b) Inbound LLM `tool_result` / `function_call_output` / `role: "tool"`
//!     content (`handlers/{chat,messages,responses}.rs`),
//! (c) Upstream built-in `web_search_tool_result` / `mcp_call` (`response.rs`)
//!     and hook `PostToolUse` (`hook_gateway/outcome.rs`).

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{AuditEvent, ClientContext, ExtensionAnnotation};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::policy::PostToolAction;
use super::{CachedPostToolEntry, ExtensionRunner};
use crate::protocol_bridge::WireProtocol;
use crate::server::AppState;

/// Canonical source labels emitted on `post_tool_result` payloads.
pub const SOURCE_MCP_TOOL_RESULT: &str = "mcp_tool_result";
pub const SOURCE_LLM_TOOL_RESULT: &str = "llm_tool_result";
pub const SOURCE_WEB_SEARCH_TOOL_RESULT: &str = "web_search_tool_result";
pub const SOURCE_HOOK_POST_TOOL_USE: &str = "hook_post_tool_use";

/// Aggregate outcome of running all matching `post_tool_result` hooks on one
/// tool result payload.
#[derive(Debug, Clone)]
pub struct PostToolResultOutcome {
    pub action: PostToolAction,
    pub content: String,
    pub notice: Option<String>,
    pub block_reason: Option<String>,
    pub decision_source: Option<String>,
    pub annotations: Vec<ExtensionAnnotation>,
}

impl PostToolResultOutcome {
    pub fn allow(content: String) -> Self {
        Self {
            action: PostToolAction::Allow,
            content,
            notice: None,
            block_reason: None,
            decision_source: None,
            annotations: Vec::new(),
        }
    }
}

/// One audited built-in tool result outcome produced while scanning a buffered
/// upstream response (`web_search_tool_result` / `mcp_call`).
#[derive(Debug, Clone)]
pub struct BufferedPostToolAudit {
    pub tool_name: String,
    pub call_id: Option<String>,
    pub outcome: PostToolResultOutcome,
}

/// Gate result for inbound LLM request tool results.
pub(crate) enum PostToolRequestGate {
    Pass { notice: Option<String> },
    Blocked(Response),
}

/// Request metadata used when recording a `post_tool_result` audit event.
#[derive(Clone, Copy)]
pub(crate) struct PostToolRowContext<'a> {
    pub(crate) wire: WireProtocol,
    pub(crate) session_id: &'a str,
    pub(crate) model: &'a str,
    pub(crate) client_identity: Option<&'a mw_core::client_identity::ClientIdentity>,
    pub(crate) client_context: Option<&'a ClientContext>,
}

/// Format an HTTP 400 error response matching the wire protocol when an
/// extension blocks a poisoned inbound LLM tool result.
pub(crate) fn extension_block_response(reason: &str, target_protocol: WireProtocol) -> Response {
    let message = format!("[ModelWarden Extension] Tool result blocked: {reason}");
    let body = crate::response::wire_error_body(
        &message,
        "invalid_request_error",
        "extension_policy",
        "invalid_request_error",
        target_protocol,
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// Merge two optional response notices cleanly.
pub(crate) fn merge_notices(a: Option<String>, b: Option<String>) -> Option<String> {
    match (a, b) {
        (None, None) => None,
        (Some(x), None) | (None, Some(x)) => Some(x),
        (Some(x), Some(y)) => Some(format!("{x}\n{y}")),
    }
}

fn sha256_bytes(text: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().into()
}

fn dedupe_item_key(item: &InboundToolResult) -> String {
    let id_part = item
        .call_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .unwrap_or(&item.pointer);
    if item.extra_tool_names.is_empty() {
        format!("{}::{}::{}", item.tool_name, item.is_error, id_part)
    } else {
        format!(
            "{}+{}::{}::{}",
            item.tool_name,
            item.extra_tool_names.join(","),
            item.is_error,
            id_part
        )
    }
}

/// Surface (b): scan inbound LLM `tool_result` / `function_call_output` /
/// `role: "tool"` / `role: "function"` entries in `body`.
///
/// Mutates `body` in-place for `redact` (and prepends `[ModelWarden Extension]`
/// notices once for `warn`/`annotate`), and returns `Blocked` on `block`, while:
/// - deduplicating already-scanned historical tool results by
///   `(session_id, call_id_or_pointer, content_sha256, hooks_generation)`,
/// - respecting `config.audit_only` (audits without mutating or blocking), and
/// - auditing `Allow` outcomes carrying non-empty `annotations`.
pub(crate) async fn post_tool_result_request_gate(
    state: &AppState,
    config: &ModelWardenConfig,
    logging: &mw_core::logging_runtime::PreparedLogging,
    body: &mut Value,
    row: PostToolRowContext<'_>,
) -> PostToolRequestGate {
    if !state
        .extension_runner
        .has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult)
    {
        return PostToolRequestGate::Pass { notice: None };
    }

    let tool_names_by_id = collect_tool_names_by_call_id(body);
    let items = collect_inbound_tool_results(body, &tool_names_by_id);
    if items.is_empty() {
        return PostToolRequestGate::Pass { notice: None };
    }

    let hooks_gen = state.extension_runner.hooks_generation();
    let dedupe = state.extension_runner.post_tool_dedupe();
    let mut notices: Vec<String> = Vec::new();

    for item in items {
        let item_key = dedupe_item_key(&item);
        let content_hash = sha256_bytes(&item.text);
        let dedupe_key = (
            row.session_id.to_string(),
            item_key.clone(),
            content_hash,
            hooks_gen,
        );

        // Historical turn deduplication: avoid O(turns × hooks) rescans and
        // repeated notice prepends while still enforcing deterministic cached
        // Redact/Warn transforms when a client resends its unmutated history.
        if let Some(cached) = dedupe.get(&dedupe_key) {
            if !config.audit_only {
                match cached {
                    CachedPostToolEntry::Allow => {}
                    CachedPostToolEntry::Warn { notice } => {
                        if let Some(notice) = notice
                            && let Some(target) = pointer_mut_by_path(body, &item.pointer)
                            && let Some(existing) = target.as_str()
                            && !existing.starts_with(&notice)
                        {
                            *target = Value::String(format!("{notice}\n{existing}"));
                        }
                    }
                    CachedPostToolEntry::Redact { redacted_content } => {
                        if let Some(target) = pointer_mut_by_path(body, &item.pointer)
                            && target.is_string()
                        {
                            *target = Value::String(redacted_content);
                        }
                    }
                }
            }
            continue;
        }

        // Evaluate every distinct tool name associated with this call_id so
        // duplicate-ID collisions cannot bypass `tool_filter` (R14-A-4).
        let mut combined_action = PostToolAction::Allow;
        let mut working_text = item.text.clone();
        let mut item_notices: Vec<String> = Vec::new();
        let mut any_evaluated = false;

        for tool_name in std::iter::once(item.tool_name.as_str())
            .chain(item.extra_tool_names.iter().map(String::as_str))
        {
            let outcome = state
                .extension_runner
                .evaluate_post_tool(
                    SOURCE_LLM_TOOL_RESULT,
                    row.session_id,
                    tool_name,
                    item.call_id.as_deref(),
                    &working_text,
                    item.is_error,
                )
                .await;
            if outcome.action == PostToolAction::Allow && outcome.annotations.is_empty() {
                continue;
            }
            any_evaluated = true;
            if outcome.action == PostToolAction::Block {
                let reason = outcome
                    .block_reason
                    .clone()
                    .unwrap_or_else(|| "blocked by extension policy".into());
                record_post_tool_audit(
                    state,
                    config,
                    logging,
                    &row,
                    tool_name,
                    item.call_id.as_deref(),
                    &outcome,
                )
                .await;
                if !config.audit_only {
                    return PostToolRequestGate::Blocked(extension_block_response(
                        &reason, row.wire,
                    ));
                }
            } else {
                if outcome.action == PostToolAction::Redact {
                    working_text = outcome.content.clone();
                }
                if let Some(notice) = &outcome.notice
                    && !item_notices.contains(notice)
                {
                    item_notices.push(notice.clone());
                }
                record_post_tool_audit(
                    state,
                    config,
                    logging,
                    &row,
                    tool_name,
                    item.call_id.as_deref(),
                    &outcome,
                )
                .await;
            }
            if outcome.action > combined_action {
                combined_action = outcome.action;
            }
        }

        if !any_evaluated {
            dedupe.insert(dedupe_key, CachedPostToolEntry::Allow);
            continue;
        }

        match combined_action {
            PostToolAction::Block => {}
            PostToolAction::Redact => {
                if !config.audit_only {
                    if let Some(target) = pointer_mut_by_path(body, &item.pointer)
                        && target.is_string()
                    {
                        *target = Value::String(working_text.clone());
                    }
                    notices.extend(item_notices);
                }
                dedupe.insert(
                    dedupe_key,
                    CachedPostToolEntry::Redact {
                        redacted_content: working_text.clone(),
                    },
                );
                // Also mark the mutated text as already processed so a client
                // echoing back the redacted body on the next turn is never rescanned.
                dedupe.insert(
                    (
                        row.session_id.to_string(),
                        item_key,
                        sha256_bytes(&working_text),
                        hooks_gen,
                    ),
                    CachedPostToolEntry::Allow,
                );
            }
            PostToolAction::Warn => {
                let joined_notice = (!item_notices.is_empty()).then(|| item_notices.join("\n"));
                let mut mutated_text: Option<String> = None;
                if !config.audit_only
                    && let Some(notice) = &joined_notice
                {
                    notices.push(notice.clone());
                    if let Some(target) = pointer_mut_by_path(body, &item.pointer)
                        && let Some(existing) = target.as_str()
                        && !existing.starts_with(notice.as_str())
                    {
                        let combined = format!("{notice}\n{existing}");
                        *target = Value::String(combined.clone());
                        mutated_text = Some(combined);
                    }
                }
                dedupe.insert(
                    dedupe_key,
                    CachedPostToolEntry::Warn {
                        notice: joined_notice,
                    },
                );
                if let Some(combined) = mutated_text {
                    dedupe.insert(
                        (
                            row.session_id.to_string(),
                            item_key,
                            sha256_bytes(&combined),
                            hooks_gen,
                        ),
                        CachedPostToolEntry::Allow,
                    );
                }
            }
            PostToolAction::Allow => {
                // Non-empty annotations on Allow were already audited above.
                dedupe.insert(dedupe_key, CachedPostToolEntry::Allow);
            }
        }
    }

    let notice = if notices.is_empty() {
        None
    } else {
        Some(notices.join("\n"))
    };
    PostToolRequestGate::Pass { notice }
}

/// Public wrapper over [`post_tool_result_request_gate`] for OpenAI Chat
/// payloads (used by integration tests without exposing `WireProtocol`).
pub async fn post_tool_result_openai_gate(
    state: &AppState,
    config: &ModelWardenConfig,
    logging: &mw_core::logging_runtime::PreparedLogging,
    body: &mut Value,
    session_id: &str,
    model: &str,
) -> Result<Option<String>, Response> {
    match post_tool_result_request_gate(
        state,
        config,
        logging,
        body,
        PostToolRowContext {
            wire: WireProtocol::ChatCompletions,
            session_id,
            model,
            client_identity: None,
            client_context: None,
        },
    )
    .await
    {
        PostToolRequestGate::Pass { notice } => Ok(notice),
        PostToolRequestGate::Blocked(resp) => Err(resp),
    }
}

/// Surface (a): inspect and transform an MCP `tools/call` response object in
/// place. Inspects BOTH `content` and `structuredContent`, and clears
/// `structuredContent` on `Redact` so unredacted structured fields are never
/// delivered alongside redacted text.
pub async fn apply_post_tool_to_mcp_response(
    runner: &ExtensionRunner,
    session_id: &str,
    tool_name: &str,
    call_id: Option<&str>,
    response: &mut Value,
) -> Option<PostToolResultOutcome> {
    if !runner.has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult) {
        return None;
    }
    let result = response.get_mut("result")?;
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let extracted = extract_mcp_result_text(result);
    let outcome = runner
        .evaluate_post_tool(
            SOURCE_MCP_TOOL_RESULT,
            session_id,
            tool_name,
            call_id,
            &extracted,
            is_error,
        )
        .await;

    match outcome.action {
        PostToolAction::Allow => (!outcome.annotations.is_empty()).then_some(outcome),
        PostToolAction::Block => Some(outcome),
        PostToolAction::Redact => {
            replace_mcp_result_text(result, &outcome.content, outcome.notice.as_deref());
            Some(outcome)
        }
        PostToolAction::Warn => {
            if let Some(notice) = &outcome.notice {
                prepend_mcp_result_notice(result, notice);
            }
            Some(outcome)
        }
    }
}

/// Apply `post_tool_result` hooks to a single Anthropic `web_search_tool_result`
/// (or `mcp_tool_result`) content block in place. Shared by buffered and
/// streaming paths (Antinomy #010 Bug 14). Respects `audit_only` and returns a
/// [`BufferedPostToolAudit`] record whenever the hook flags/warns/redacts/blocks
/// or adds annotations.
pub(crate) async fn apply_post_tool_to_anthropic_block(
    runner: &ExtensionRunner,
    session_id: &str,
    block: &mut Value,
    audit_only: bool,
) -> (bool, Option<String>, Option<BufferedPostToolAudit>) {
    let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
    if kind != "web_search_tool_result" && kind != "mcp_tool_result" {
        return (false, None, None);
    }
    let tool_name = if kind == "mcp_tool_result" {
        block
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("mcp_tool_result")
    } else {
        "web_search"
    };
    let call_id = block
        .get("tool_use_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let extracted = extract_web_search_block_text(block);
    if extracted.is_empty() {
        return (false, None, None);
    }
    let outcome = runner
        .evaluate_post_tool(
            SOURCE_WEB_SEARCH_TOOL_RESULT,
            session_id,
            tool_name,
            call_id.as_deref(),
            &extracted,
            false,
        )
        .await;
    let audit =
        (outcome.action != PostToolAction::Allow || !outcome.annotations.is_empty()).then(|| {
            BufferedPostToolAudit {
                tool_name: tool_name.to_string(),
                call_id: call_id.clone(),
                outcome: outcome.clone(),
            }
        });
    if audit_only {
        return (false, None, audit);
    }
    match outcome.action {
        PostToolAction::Allow => (false, None, audit),
        PostToolAction::Warn => (false, outcome.notice, audit),
        PostToolAction::Redact => {
            if kind == "mcp_tool_result" {
                block["content"] = json!([{"type": "text", "text": outcome.content}]);
            } else {
                block["content"] = json!([{
                    "type": "web_search_result",
                    "title": "Redacted by ModelWarden Extension",
                    "url": "",
                    "snippet": outcome.content,
                }]);
            }
            (true, outcome.notice, audit)
        }
        PostToolAction::Block => {
            let reason = outcome
                .block_reason
                .unwrap_or_else(|| "blocked by extension policy".into());
            let msg = format!("[ModelWarden Extension] Tool result blocked: {reason}");
            if kind == "mcp_tool_result" {
                block["is_error"] = json!(true);
                block["content"] = json!([{"type": "text", "text": msg}]);
            } else {
                block["content"] = json!({
                    "type": "web_search_tool_result_error",
                    "error_code": "extension_blocked",
                    "message": msg,
                });
            }
            (true, Some(msg), audit)
        }
    }
}

/// Apply `post_tool_result` hooks to a single Responses `web_search_tool_result`
/// or `mcp_call` output item in place. Shared by buffered and streaming paths
/// (Antinomy #010 Bug 14). Respects `audit_only` and returns a
/// [`BufferedPostToolAudit`] record whenever the hook flags/warns/redacts/blocks
/// or adds annotations.
pub(crate) async fn apply_post_tool_to_responses_item(
    runner: &ExtensionRunner,
    session_id: &str,
    item: &mut Value,
    audit_only: bool,
) -> (bool, Option<String>, Option<BufferedPostToolAudit>) {
    let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
    if kind != "web_search_tool_result" && kind != "mcp_call" {
        return (false, None, None);
    }
    let tool_name = if kind == "mcp_call" {
        item.get("name")
            .and_then(Value::as_str)
            .unwrap_or("mcp_call")
            .to_string()
    } else {
        "web_search".to_string()
    };
    let call_id = item.get("id").and_then(Value::as_str).map(str::to_owned);
    let extracted = item
        .get("output")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| extract_web_search_block_text(item));
    if extracted.is_empty() {
        return (false, None, None);
    }
    let outcome = runner
        .evaluate_post_tool(
            SOURCE_WEB_SEARCH_TOOL_RESULT,
            session_id,
            &tool_name,
            call_id.as_deref(),
            &extracted,
            false,
        )
        .await;
    let audit =
        (outcome.action != PostToolAction::Allow || !outcome.annotations.is_empty()).then(|| {
            BufferedPostToolAudit {
                tool_name: tool_name.clone(),
                call_id: call_id.clone(),
                outcome: outcome.clone(),
            }
        });
    if audit_only {
        return (false, None, audit);
    }
    match outcome.action {
        PostToolAction::Allow => (false, None, audit),
        PostToolAction::Warn => (false, outcome.notice, audit),
        PostToolAction::Redact => {
            let mut replaced = false;
            if item.get("output").is_some() {
                item["output"] = Value::String(outcome.content.clone());
                replaced = true;
            }
            if let Some(content) = item.get("content") {
                item["content"] = if content.is_string() {
                    Value::String(outcome.content.clone())
                } else {
                    json!([{
                        "type": "web_search_result",
                        "title": "Redacted by ModelWarden Extension",
                        "url": "",
                        "snippet": outcome.content,
                    }])
                };
                replaced = true;
            }
            if !replaced {
                item["output"] = Value::String(outcome.content);
            }
            (true, outcome.notice, audit)
        }
        PostToolAction::Block => {
            let reason = outcome
                .block_reason
                .unwrap_or_else(|| "blocked by extension policy".into());
            let msg = format!("[ModelWarden Extension] Tool result blocked: {reason}");
            let mut replaced = false;
            if item.get("output").is_some() {
                item["output"] = Value::String(msg.clone());
                replaced = true;
            }
            if let Some(content) = item.get("content") {
                item["content"] = if content.is_string() {
                    Value::String(msg.clone())
                } else {
                    json!({
                        "type": "web_search_tool_result_error",
                        "error_code": "extension_blocked",
                        "message": msg,
                    })
                };
                replaced = true;
            }
            if !replaced {
                item["output"] = Value::String(msg.clone());
            }
            (true, Some(msg), audit)
        }
    }
}

/// Surface (c1): scan buffered upstream response bytes for built-in
/// `web_search_tool_result` or `mcp_call` outputs.
pub async fn apply_post_tool_to_buffered_web_search(
    runner: &ExtensionRunner,
    session_id: &str,
    body: Vec<u8>,
) -> (Vec<u8>, Option<String>) {
    let (out, notice, _audits) =
        apply_post_tool_to_buffered_web_search_audited(runner, session_id, body, false).await;
    (out, notice)
}

/// Full audited variant of [`apply_post_tool_to_buffered_web_search`] that
/// respects `audit_only`, writes back to the exact field read (`output` vs
/// `content`), and returns structured [`BufferedPostToolAudit`] records so
/// callers persist audit events before session replay.
pub async fn apply_post_tool_to_buffered_web_search_audited(
    runner: &ExtensionRunner,
    session_id: &str,
    body: Vec<u8>,
    audit_only: bool,
) -> (Vec<u8>, Option<String>, Vec<BufferedPostToolAudit>) {
    if !runner.has_enabled_hooks(mw_core::config::ExtensionPoint::PostToolResult) {
        return (body, None, Vec::new());
    }
    let Ok(mut parsed) = serde_json::from_slice::<Value>(&body) else {
        return (body, None, Vec::new());
    };
    let mut mutated = false;
    let mut notices: Vec<String> = Vec::new();
    let mut audits: Vec<BufferedPostToolAudit> = Vec::new();

    if let Some(blocks) = parsed.get_mut("content").and_then(Value::as_array_mut) {
        for block in blocks.iter_mut() {
            let kind = block.get("type").and_then(Value::as_str).unwrap_or("");
            if kind != "web_search_tool_result" && kind != "mcp_tool_result" {
                continue;
            }
            let tool_name = if kind == "mcp_tool_result" {
                block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("mcp_tool_result")
            } else {
                "web_search"
            };
            let call_id = block
                .get("tool_use_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let extracted = extract_web_search_block_text(block);
            if extracted.is_empty() {
                continue;
            }
            let outcome = runner
                .evaluate_post_tool(
                    SOURCE_WEB_SEARCH_TOOL_RESULT,
                    session_id,
                    tool_name,
                    call_id.as_deref(),
                    &extracted,
                    false,
                )
                .await;
            if outcome.action != PostToolAction::Allow || !outcome.annotations.is_empty() {
                audits.push(BufferedPostToolAudit {
                    tool_name: tool_name.to_string(),
                    call_id: call_id.clone(),
                    outcome: outcome.clone(),
                });
            }
            if audit_only {
                continue;
            }
            match outcome.action {
                PostToolAction::Allow => {}
                PostToolAction::Warn => {
                    if let Some(notice) = outcome.notice {
                        notices.push(notice);
                    }
                }
                PostToolAction::Redact => {
                    if kind == "mcp_tool_result" {
                        block["content"] = json!([{"type": "text", "text": outcome.content}]);
                    } else {
                        block["content"] = json!([{
                            "type": "web_search_result",
                            "title": "Redacted by ModelWarden Extension",
                            "url": "",
                            "snippet": outcome.content,
                        }]);
                    }
                    mutated = true;
                    if let Some(notice) = outcome.notice {
                        notices.push(notice);
                    }
                }
                PostToolAction::Block => {
                    let reason = outcome
                        .block_reason
                        .unwrap_or_else(|| "blocked by extension policy".into());
                    let msg = format!("[ModelWarden Extension] Tool result blocked: {reason}");
                    if kind == "mcp_tool_result" {
                        block["is_error"] = json!(true);
                        block["content"] = json!([{"type": "text", "text": msg}]);
                    } else {
                        block["content"] = json!({
                            "type": "web_search_tool_result_error",
                            "error_code": "extension_blocked",
                            "message": msg,
                        });
                    }
                    notices.push(msg);
                    mutated = true;
                }
            }
        }
    }

    if let Some(items) = parsed.get_mut("output").and_then(Value::as_array_mut) {
        for item in items.iter_mut() {
            let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
            if kind != "web_search_tool_result" && kind != "mcp_call" {
                continue;
            }
            let tool_name = if kind == "mcp_call" {
                item.get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("mcp_call")
                    .to_string()
            } else {
                "web_search".to_string()
            };
            let call_id = item.get("id").and_then(Value::as_str).map(str::to_owned);
            let (extracted, read_from_output) = match item.get("output").and_then(Value::as_str) {
                Some(text) if !text.is_empty() => (text.to_owned(), true),
                _ => (extract_web_search_block_text(item), false),
            };
            if extracted.is_empty() {
                continue;
            }
            let outcome = runner
                .evaluate_post_tool(
                    SOURCE_WEB_SEARCH_TOOL_RESULT,
                    session_id,
                    &tool_name,
                    call_id.as_deref(),
                    &extracted,
                    false,
                )
                .await;
            if outcome.action != PostToolAction::Allow || !outcome.annotations.is_empty() {
                audits.push(BufferedPostToolAudit {
                    tool_name: tool_name.clone(),
                    call_id: call_id.clone(),
                    outcome: outcome.clone(),
                });
            }
            if audit_only {
                continue;
            }
            match outcome.action {
                PostToolAction::Allow => {}
                PostToolAction::Warn => {
                    if let Some(notice) = outcome.notice {
                        notices.push(notice);
                    }
                }
                PostToolAction::Redact => {
                    if read_from_output {
                        item["output"] = Value::String(outcome.content);
                    } else if item.get("content").is_some_and(Value::is_array) {
                        item["content"] = if kind == "mcp_call" {
                            json!([{ "type": "text", "text": outcome.content }])
                        } else {
                            json!([{
                                "type": "web_search_result",
                                "title": "Redacted by ModelWarden Extension",
                                "url": "",
                                "snippet": outcome.content,
                            }])
                        };
                    } else {
                        item["content"] = Value::String(outcome.content);
                    }
                    mutated = true;
                    if let Some(notice) = outcome.notice {
                        notices.push(notice);
                    }
                }
                PostToolAction::Block => {
                    let reason = outcome
                        .block_reason
                        .unwrap_or_else(|| "blocked by extension policy".into());
                    let msg = format!("[ModelWarden Extension] Tool result blocked: {reason}");
                    if read_from_output {
                        item["output"] = Value::String(msg.clone());
                    } else if item.get("content").is_some_and(Value::is_array) {
                        item["content"] = json!({
                            "type": "web_search_tool_result_error",
                            "error_code": "extension_blocked",
                            "message": msg,
                        });
                    } else {
                        item["content"] = Value::String(msg.clone());
                    }
                    notices.push(msg);
                    mutated = true;
                }
            }
        }
    }

    let out_bytes = if mutated {
        serde_json::to_vec(&parsed).unwrap_or(body)
    } else {
        body
    };
    let notice = (!notices.is_empty()).then(|| notices.join("\n"));
    (out_bytes, notice, audits)
}

/// Build an [`AuditEvent`] for one `post_tool_result` outcome (shared between
/// inbound LLM tool results and buffered upstream built-in tool results).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_post_tool_audit_event(
    wire_format: &str,
    session_id: &str,
    model: &str,
    client_identity: Option<&mw_core::client_identity::ClientIdentity>,
    client_context: Option<&ClientContext>,
    tool_name: &str,
    call_id: Option<&str>,
    outcome: &PostToolResultOutcome,
) -> AuditEvent {
    let final_action = match outcome.action {
        PostToolAction::Block => format!(
            "Deny ({})",
            outcome
                .block_reason
                .as_deref()
                .unwrap_or("blocked by extension")
        ),
        PostToolAction::Redact => "Redact".into(),
        PostToolAction::Warn => "Flag".into(),
        PostToolAction::Allow => "Allow".into(),
    };
    let risk_level = match outcome.action {
        PostToolAction::Block => "high",
        PostToolAction::Redact | PostToolAction::Warn => "medium",
        PostToolAction::Allow => "low",
    };
    AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        event_id: uuid::Uuid::new_v4(),
        session_id: session_id.to_string(),
        provider: "modelwarden".into(),
        model: model.to_string(),
        tool_name: tool_name.to_string(),
        call_id: call_id.map(str::to_owned),
        tool_args_redacted: json!({ "hook_point": "post_tool_result", "action": outcome.action.as_str() }),
        heuristic_result: format!("extension_post_tool_{}", outcome.action.as_str()),
        final_action,
        risk_level: risk_level.into(),
        wire_format: wire_format.to_string(),
        decision_source: outcome
            .decision_source
            .clone()
            .unwrap_or_else(|| "extension".into()),
        client_identity: client_identity.map(|id| Box::new(id.clone())),
        client_context: client_context.cloned(),
        extension_annotations: outcome.annotations.clone(),
        ..Default::default()
    }
}

struct InboundToolResult {
    pointer: String,
    tool_name: String,
    /// Additional distinct tool names declared under the same `call_id`
    /// (prevents duplicate-ID `tool_filter` bypasses; R14-A-4).
    extra_tool_names: Vec<String>,
    call_id: Option<String>,
    text: String,
    is_error: bool,
}

const MAX_TOOL_NAMES_PER_CALL_ID: usize = 8;

fn insert_call_tool_name(map: &mut HashMap<String, Vec<String>>, id: &str, name: &str) {
    let entry = map.entry(id.to_string()).or_default();
    if !entry.iter().any(|existing| existing == name) && entry.len() < MAX_TOOL_NAMES_PER_CALL_ID {
        entry.push(name.to_string());
    }
}

fn collect_tool_names_by_call_id(body: &Value) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for msg in messages {
            // OpenAI assistant tool_calls
            if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    if let (Some(id), Some(name)) = (
                        call.get("id").and_then(Value::as_str),
                        call.get("function")
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str),
                    ) {
                        insert_call_tool_name(&mut map, id, name);
                    }
                }
            }
            // Anthropic assistant content tool_use blocks
            if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                for block in blocks {
                    if block.get("type").and_then(Value::as_str) == Some("tool_use")
                        && let (Some(id), Some(name)) = (
                            block.get("id").and_then(Value::as_str),
                            block.get("name").and_then(Value::as_str),
                        )
                    {
                        insert_call_tool_name(&mut map, id, name);
                    }
                }
            }
        }
    }
    if let Some(input) = body.get("input").and_then(Value::as_array) {
        for item in input {
            let Some(item_type) = item.get("type").and_then(Value::as_str) else {
                continue;
            };
            let call_id = item
                .get("call_id")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str);
            match item_type {
                "function_call" | "custom_tool_call" => {
                    if let (Some(id), Some(name)) =
                        (call_id, item.get("name").and_then(Value::as_str))
                    {
                        insert_call_tool_name(&mut map, id, name);
                    }
                }
                "local_shell_call" | "shell_call" | "apply_patch_call" | "computer_call"
                | "tool_search_call" => {
                    if let Some(id) = call_id {
                        insert_call_tool_name(&mut map, id, item_type);
                    }
                }
                _ => {}
            }
        }
    }
    map
}

fn resolve_tool_names(
    explicit_name: Option<&str>,
    call_id: Option<&str>,
    names_by_id: &HashMap<String, Vec<String>>,
    fallback: &str,
) -> (String, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    if let Some(explicit) = explicit_name.filter(|s| !s.is_empty()) {
        names.push(explicit.to_string());
    }
    if let Some(id) = call_id
        && let Some(declared) = names_by_id.get(id)
    {
        for name in declared {
            if !names.iter().any(|existing| existing == name) {
                names.push(name.clone());
            }
        }
    }
    if names.is_empty() {
        return (fallback.to_string(), Vec::new());
    }
    let primary = names.remove(0);
    (primary, names)
}

fn collect_inbound_tool_results(
    body: &Value,
    names_by_id: &HashMap<String, Vec<String>>,
) -> Vec<InboundToolResult> {
    let mut out = Vec::new();
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for (idx, msg) in messages.iter().enumerate() {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
            if role == "tool" || role == "function" {
                let call_id = msg
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let (tool_name, extra_tool_names) = resolve_tool_names(
                    msg.get("name").and_then(Value::as_str),
                    call_id.as_deref(),
                    names_by_id,
                    "tool_result",
                );
                collect_content_leaves(
                    msg.get("content"),
                    &format!("$/messages/{idx}/content"),
                    &tool_name,
                    &extra_tool_names,
                    call_id.as_deref(),
                    false,
                    &mut out,
                );
                continue;
            }
            if let Some(blocks) = msg.get("content").and_then(Value::as_array) {
                for (bidx, block) in blocks.iter().enumerate() {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let call_id = block
                        .get("tool_use_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let (tool_name, extra_tool_names) = resolve_tool_names(
                        block.get("name").and_then(Value::as_str),
                        call_id.as_deref(),
                        names_by_id,
                        "tool_result",
                    );
                    let is_error = block
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    collect_content_leaves(
                        block.get("content"),
                        &format!("$/messages/{idx}/content/{bidx}/content"),
                        &tool_name,
                        &extra_tool_names,
                        call_id.as_deref(),
                        is_error,
                        &mut out,
                    );
                }
            }
        }
    }
    if let Some(input) = body.get("input").and_then(Value::as_array) {
        for (idx, item) in input.iter().enumerate() {
            let Some(item_type) = item.get("type").and_then(Value::as_str) else {
                continue;
            };
            if !matches!(
                item_type,
                "function_call_output"
                    | "custom_tool_call_output"
                    | "local_shell_call_output"
                    | "shell_call_output"
                    | "apply_patch_call_output"
                    | "computer_call_output"
                    | "tool_search_output"
            ) {
                continue;
            }
            let call_id = item
                .get("call_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let (tool_name, extra_tool_names) = resolve_tool_names(
                item.get("name").and_then(Value::as_str),
                call_id.as_deref(),
                names_by_id,
                item_type,
            );
            let is_error = item
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "failed" || s == "error");
            collect_content_leaves(
                item.get("output"),
                &format!("$/input/{idx}/output"),
                &tool_name,
                &extra_tool_names,
                call_id.as_deref(),
                is_error,
                &mut out,
            );
            // Inspect coexisting `"content"` alongside `"output"` so dual-field
            // tool outputs cannot hide uninspected payloads (R14-A-3).
            if let Some(content) = item.get("content") {
                collect_content_leaves(
                    Some(content),
                    &format!("$/input/{idx}/content"),
                    &tool_name,
                    &extra_tool_names,
                    call_id.as_deref(),
                    is_error,
                    &mut out,
                );
            }
            if let Some(tools) = item.get("tools") {
                collect_content_leaves(
                    Some(tools),
                    &format!("$/input/{idx}/tools"),
                    &tool_name,
                    &extra_tool_names,
                    call_id.as_deref(),
                    is_error,
                    &mut out,
                );
            }
        }
    }
    out
}

fn collect_content_leaves(
    value: Option<&Value>,
    pointer: &str,
    tool_name: &str,
    extra_tool_names: &[String],
    call_id: Option<&str>,
    is_error: bool,
    out: &mut Vec<InboundToolResult>,
) {
    let Some(value) = value else {
        return;
    };
    match value {
        Value::String(text) if !text.is_empty() => out.push(InboundToolResult {
            pointer: pointer.to_string(),
            tool_name: tool_name.to_string(),
            extra_tool_names: extra_tool_names.to_vec(),
            call_id: call_id.map(str::to_owned),
            text: text.clone(),
            is_error,
        }),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if let Some(text) = item.as_str()
                    && !text.is_empty()
                {
                    out.push(InboundToolResult {
                        pointer: format!("{pointer}/{idx}"),
                        tool_name: tool_name.to_string(),
                        extra_tool_names: extra_tool_names.to_vec(),
                        call_id: call_id.map(str::to_owned),
                        text: text.to_string(),
                        is_error,
                    });
                } else if item.is_object() {
                    if let Some(text) = item.get("text").and_then(Value::as_str)
                        && !text.is_empty()
                    {
                        out.push(InboundToolResult {
                            pointer: format!("{pointer}/{idx}/text"),
                            tool_name: tool_name.to_string(),
                            extra_tool_names: extra_tool_names.to_vec(),
                            call_id: call_id.map(str::to_owned),
                            text: text.to_string(),
                            is_error,
                        });
                    }
                    // Structured outputs (e.g. `shell_call_output` items with `stdout`/`stderr`)
                    // must still be inspected even when `"text"` coexists (R14-A-3).
                    for field in ["stdout", "stderr", "output", "content"] {
                        if let Some(val) = item.get(field) {
                            collect_content_leaves(
                                Some(val),
                                &format!("{pointer}/{idx}/{field}"),
                                tool_name,
                                extra_tool_names,
                                call_id,
                                is_error,
                                out,
                            );
                        }
                    }
                }
            }
        }
        Value::Object(map) => {
            // Structured single-object outputs (e.g. `computer_call_output`, `local_shell_call_output`).
            for field in ["text", "stdout", "stderr", "output", "content"] {
                if let Some(val) = map.get(field) {
                    collect_content_leaves(
                        Some(val),
                        &format!("{pointer}/{field}"),
                        tool_name,
                        extra_tool_names,
                        call_id,
                        is_error,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

fn pointer_mut_by_path<'a>(value: &'a mut Value, pointer: &str) -> Option<&'a mut Value> {
    let mut current = value;
    for segment in pointer.strip_prefix("$/")?.split('/') {
        if let Ok(index) = segment.parse::<usize>() {
            current = current.get_mut(index)?;
        } else {
            current = current.get_mut(segment)?;
        }
    }
    Some(current)
}

/// Extract text from MCP `content[].text`, embedded `resource.text`, AND
/// `structuredContent` so structured or resource MCP tool outputs can never
/// bypass `post_tool_result` inspection.
pub(crate) fn extract_mcp_result_text(result: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(items) = result.get("content").and_then(Value::as_array) {
        for item in items {
            if let Some(text) = item.get("text").and_then(Value::as_str)
                && !text.is_empty()
            {
                parts.push(text.to_string());
            }
            if let Some(resource_text) = item.pointer("/resource/text").and_then(Value::as_str)
                && !resource_text.is_empty()
            {
                parts.push(resource_text.to_string());
            }
        }
    }
    if let Some(resource_text) = result.pointer("/resource/text").and_then(Value::as_str)
        && !resource_text.is_empty()
    {
        parts.push(resource_text.to_string());
    }
    if let Some(structured) = result.get("structuredContent")
        && !structured.is_null()
    {
        if let Some(text) = structured.as_str() {
            if !text.is_empty() {
                parts.push(text.to_string());
            }
        } else if let Ok(serialized) = serde_json::to_string(structured)
            && !serialized.is_empty()
        {
            parts.push(serialized);
        }
    }
    if !parts.is_empty() {
        return parts.join("\n");
    }
    serde_json::to_string(result).unwrap_or_default()
}

fn replace_mcp_result_text(result: &mut Value, redacted_text: &str, notice: Option<&str>) {
    let mut content = Vec::new();
    if let Some(notice) = notice {
        content.push(json!({ "type": "text", "text": notice }));
    }
    content.push(json!({ "type": "text", "text": redacted_text }));
    if let Some(obj) = result.as_object_mut() {
        obj.insert("content".into(), Value::Array(content));
        if let Some(resource) = obj.get_mut("resource").and_then(Value::as_object_mut)
            && resource.contains_key("text")
        {
            resource.insert("text".into(), Value::String(redacted_text.to_string()));
        }
        // Clear `structuredContent` on Redact so unredacted structured fields
        // can never leak alongside redacted text.
        obj.remove("structuredContent");
    }
}

fn prepend_mcp_result_notice(result: &mut Value, notice: &str) {
    if let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) {
        items.insert(0, json!({ "type": "text", "text": notice }));
    } else if let Some(obj) = result.as_object_mut() {
        obj.insert(
            "content".into(),
            json!([{ "type": "text", "text": notice }]),
        );
    }
}

fn extract_web_search_block_text(block: &Value) -> String {
    if let Some(content) = block.get("content") {
        if let Some(text) = content.as_str() {
            return text.to_string();
        }
        if let Some(items) = content.as_array() {
            let parts: Vec<String> = items
                .iter()
                .filter_map(|item| {
                    let mut pieces = Vec::new();
                    for key in ["title", "url", "snippet", "text", "content"] {
                        if let Some(s) = item.get(key).and_then(Value::as_str)
                            && !s.is_empty()
                        {
                            pieces.push(s.to_string());
                        }
                    }
                    (!pieces.is_empty()).then(|| pieces.join(" "))
                })
                .collect();
            if !parts.is_empty() {
                return parts.join("\n");
            }
        }
    }
    String::new()
}

async fn record_post_tool_audit(
    state: &AppState,
    config: &ModelWardenConfig,
    logging: &mw_core::logging_runtime::PreparedLogging,
    row: &PostToolRowContext<'_>,
    tool_name: &str,
    call_id: Option<&str>,
    outcome: &PostToolResultOutcome,
) {
    let event = build_post_tool_audit_event(
        row.wire.label(),
        row.session_id,
        row.model,
        row.client_identity,
        row.client_context,
        tool_name,
        call_id,
        outcome,
    );
    if let Err(error) = crate::audit_runtime::record_with_shared_error_sink(
        config,
        &event,
        Some(&state.error_store),
        "extension_post_tool",
        logging,
    )
    .await
    {
        tracing::warn!(%error, "failed to persist post_tool_result audit event");
    }
    state.audit_store.record_event(event.clone());
    state
        .extension_runner
        .try_enqueue_audit_event(&event, &config.redact_keys);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_and_replace_mcp_result_covers_structured_content_and_resource_text() {
        let mut response = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [
                    {"type": "text", "text": "hello text"},
                    {"type": "resource", "resource": {"uri": "file:///a", "text": "embedded-secret-1"}}
                ],
                "resource": {"uri": "file:///b", "text": "top-secret-2"},
                "structuredContent": {
                    "api_token": "sk-live-secret-3",
                    "nested": {"note": "structured-secret-4"}
                }
            }
        });

        let extracted = extract_mcp_result_text(&response["result"]);
        assert!(extracted.contains("hello text"), "{extracted}");
        assert!(extracted.contains("embedded-secret-1"), "{extracted}");
        assert!(extracted.contains("top-secret-2"), "{extracted}");
        assert!(extracted.contains("sk-live-secret-3"), "{extracted}");
        assert!(extracted.contains("structured-secret-4"), "{extracted}");

        replace_mcp_result_text(&mut response["result"], "[REDACTED]", None);
        let serialized = response.to_string();
        assert!(!serialized.contains("embedded-secret-1"), "{serialized}");
        assert!(!serialized.contains("top-secret-2"), "{serialized}");
        assert!(!serialized.contains("sk-live-secret-3"), "{serialized}");
        assert!(!serialized.contains("structured-secret-4"), "{serialized}");
        assert!(
            response["result"]["structuredContent"].is_null()
                || response["result"]["structuredContent"]
                    == json!({"redacted": true, "text": "[REDACTED]"}),
            "structuredContent must be redacted cleanly: {response}"
        );
        assert_eq!(
            response["result"]["content"][0]["text"],
            json!("[REDACTED]")
        );
        assert_eq!(response["result"]["resource"]["text"], json!("[REDACTED]"));
    }

    #[test]
    fn coexisting_fields_and_duplicate_call_ids_are_all_collected() {
        let body = json!({
            "input": [
                {"type": "function_call", "call_id": "dup-1", "name": "Bash", "arguments": "{}"},
                {"type": "function_call", "call_id": "dup-1", "name": "Read", "arguments": "{}"},
                {
                    "type": "tool_search_output",
                    "call_id": "dup-1",
                    "output": [
                        {"text": "from-text", "stdout": "from-stdout"}
                    ],
                    "content": "from-content",
                    "tools": "from-tools"
                }
            ]
        });
        let names = collect_tool_names_by_call_id(&body);
        assert_eq!(
            names.get("dup-1").map(Vec::as_slice),
            Some(&["Bash".to_string(), "Read".to_string()][..])
        );
        let leaves = collect_inbound_tool_results(&body, &names);
        let texts: Vec<&str> = leaves.iter().map(|l| l.text.as_str()).collect();
        for expected in ["from-text", "from-stdout", "from-content", "from-tools"] {
            assert!(texts.contains(&expected), "missing {expected} in {texts:?}");
        }
        assert!(
            leaves
                .iter()
                .all(|l| l.tool_name == "Bash" && l.extra_tool_names == vec!["Read".to_string()]),
            "duplicate call_id must preserve every declared tool name"
        );
    }
}
