//! Strict unconditional redaction layer applied to every outgoing extension IPC
//! payload and every extension-supplied return string.
//!
//! Guarantees before JSON-RPC serialization (never relying on `judge_mask.rs`'s
//! shell-metacharacter or `*_url`/`*_env`/`*_file` exemptions):
//! - Every text and JSON value passes through `mw_core::redaction` PLUS an
//!   unconditional `DlpCategory::Secret` scan, unconditional URL userinfo/query
//!   secret scrubbing, unconditional sensitive-assignment scrubbing (even when
//!   values contain `$`, `|`, `;`, `&`, `(`, `)`), and sensitive-key masking
//!   (including `*_url`, `*_secret`, `*_token`, `*_password`, etc.).
//! - ModelWarden canonical license keys (`mwf_`, `mwlp_`, `mwsp_`, `mwse_`,
//!   `mwle_`) are scrubbed in addition to standard secret patterns.
//! - Raw provider credentials, `dashboard_auth_store`, and `session-mode.key`
//!   are never serialized into any extension payload.

use std::sync::LazyLock;

use mw_core::dlp::{DlpCategory, DlpEngine};
use mw_core::redaction::{redact_audit_event, redact_json_with_dlp, redact_text_with_keys_and_dlp};
use mw_core::secret_corpus::scrub_mw_tokens_with;
use mw_core::types::{AuditEvent, ClientContext, ToolCall};
use regex::Regex;
use serde_json::{Value, json};

use super::context::{ActionKind, SessionHealthEvent};
use super::policy::LatticeVerdict;

const REDACTED: &str = "[REDACTED]";

/// Any URL scheme carrying `userinfo@` (even when password contains `$`, `|`, etc.).
static IPC_URL_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([a-z][a-z0-9+.-]*://)[^/\s"'<>@]+@"#).expect("valid ipc url userinfo regex")
});

/// Any URL query parameter with a secret-like name (even when value contains `$`, `|`, etc.).
static IPC_URL_QUERY_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([?&][^\s=&"'<>]*(?:token|password|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|key|signature|sig|credential|auth|code)[^\s=&"'<>]*)=[^\s&#"'<>]+"#,
    )
    .expect("valid ipc url query secret regex")
});

/// Bearer / Basic authorization headers even when the token carries shell metacharacters.
static IPC_AUTH_SCHEME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(\b(?:bearer|basic)[ \t]+)[^\s"',;{}\[\]]+"#)
        .expect("valid ipc auth scheme regex")
});

/// Key=value or key: value secret assignments where the value may contain
/// shell metacharacters (`$`, `|`, `&`, `;`, `(`, `)`) — never exempted!
static IPC_ASSIGNMENT_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\b([a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|signing[_-]?key)[a-z0-9_.-]*|[a-z0-9_.-]*pass\b)\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"',{}\[\]]+)"#,
    )
    .expect("valid ipc assignment secret regex")
});

/// CLI flags carrying secrets (`--token val`, `--api-key val`, `--secret val`, etc.)
/// even when `val` contains shell metacharacters (`$`, `|`, etc.).
static IPC_FLAG_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(--[a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|apikey|access[_-]?key|credential)[a-z0-9_.-]*[ \t]+)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)"#,
    )
    .expect("valid ipc flag secret regex")
});

/// Known provider / service secret prefixes even when followed by shell metacharacters.
static IPC_KNOWN_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:sk-(?:proj-|ant-(?:api\d+-)?)?[A-Za-z0-9_$|.~:/+=-]{12,}|gh[pousr]_[A-Za-z0-9_$|.-]{12,}|github_pat_[A-Za-z0-9_$|.-]{12,}|glpat-[A-Za-z0-9_$|.-]{12,}|xox[baprs]-[A-Za-z0-9_$|.-]{12,}|AKIA[A-Z0-9]{16}|(?-i:AIza)[0-9A-Za-z_-]{35})"#,
    )
    .expect("valid ipc known token regex")
});

/// Mask all `DlpCategory::Secret` spans unconditionally — zero exemptions for
/// shell metacharacters, paths, URLs, or quotes.
fn mask_all_dlp_secrets(text: &str, dlp: &DlpEngine) -> String {
    let (hits, _, bounds_spans) = dlp.scan_bounded_with_spans(text);
    let mut spans: Vec<(usize, usize)> = hits
        .into_iter()
        .filter(|m| m.category == DlpCategory::Secret)
        .map(|m| (m.start, m.end))
        .collect();
    spans.extend(bounds_spans);
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in merged {
        if start >= cursor
            && end <= text.len()
            && text.is_char_boundary(start)
            && text.is_char_boundary(end)
        {
            out.push_str(&text[cursor..start]);
            out.push_str(REDACTED);
            cursor = end;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

/// Scrub any ModelWarden canonical license token prefixes out of text using the
/// canonical `mw_core::secret_corpus` catalog (including zero-width obfuscated forms).
fn scrub_mw_tokens(text: &str) -> String {
    scrub_mw_tokens_with(text, REDACTED)
}

/// Recursively scrub ModelWarden license tokens inside JSON object keys and strings
/// (BUG-014-09).
fn scrub_mw_tokens_json(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_mw_tokens(&s)),
        Value::Array(items) => Value::Array(items.into_iter().map(scrub_mw_tokens_json).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (scrub_mw_tokens(&k), scrub_mw_tokens_json(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Returns `true` if a JSON object key name is sensitive for external IPC.
///
/// Unlike `judge_mask.rs`, this NEVER exempts `*_url`, `*_uri`, `*_env`,
/// `*_file`, or `*_path` suffixes when combined with a secret stem
/// (`secret_url`, `token_uri`, `password_file`, `token_value`, etc.).
fn is_ipc_sensitive_key(key: &str, redact_keys: &[String]) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    // Preserve pure numeric/telemetry token-accounting keys so AuditEvent metrics
    // stay legible (non-numeric values under generic `token*` keys are still scrubbed).
    const METRIC_ALLOWLIST: &[&str] = &[
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "max_tokens",
        "max_completion_tokens",
        "token_count",
        "tokens_used",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "context_token_budget",
        "min_token_threshold",
        "reasoning_tokens",
    ];
    if METRIC_ALLOWLIST.contains(&lower.as_str()) {
        return false;
    }
    if matches!(lower.as_str(), "auth" | "key") {
        return true;
    }
    if redact_keys.iter().any(|rk| {
        let rk_lower = rk.trim().to_ascii_lowercase();
        !rk_lower.is_empty() && (lower == rk_lower || lower.contains(&rk_lower))
    }) {
        return true;
    }
    const SENSITIVE_STEMS: &[&str] = &[
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "api-key",
        "access_key",
        "access-key",
        "private_key",
        "private-key",
        "authorization",
        "credential",
        "cookie",
        "bearer",
        "signing_key",
        "signing-key",
        "encryption_key",
        "encryption-key",
        "database_url",
        "database-url",
        "connection_string",
        "connection-string",
        "webhook_url",
        "webhook-url",
        "token",
    ];
    SENSITIVE_STEMS.iter().any(|stem| lower.contains(stem))
        || mw_core::secret_corpus::is_sensitive_pass_key(key.trim())
}

fn mask_sensitive_value(value: &Value) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s) if s.is_empty() => Value::String(String::new()),
        Value::String(_) => Value::String(REDACTED.to_string()),
        Value::Array(items) => Value::Array(items.iter().map(mask_sensitive_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (scrub_mw_tokens(k), mask_sensitive_value(v)))
                .collect(),
        ),
    }
}

fn redact_ipc_json_inner(value: &Value, redact_keys: &[String], dlp: &DlpEngine) -> Value {
    match value {
        Value::String(s) => Value::String(redact_ipc_text(s, redact_keys, dlp)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_ipc_json_inner(item, redact_keys, dlp))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let clean_key = scrub_mw_tokens(k);
                    if is_ipc_sensitive_key(k, redact_keys) {
                        (clean_key, mask_sensitive_value(v))
                    } else {
                        (clean_key, redact_ipc_json_inner(v, redact_keys, dlp))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Apply full unconditional multi-pass redaction to arbitrary free text before IPC:
/// shell-metachar-safe IPC scrubbers + canonical corpus + configured keys +
/// DLP `Secret`/`Pii` extras + canonical `mw*_` token scrub (BUG-008 + BUG-014-09).
pub fn redact_ipc_text(text: &str, redact_keys: &[String], dlp: &DlpEngine) -> String {
    let step1 = IPC_URL_USERINFO_RE.replace_all(text, "${1}[REDACTED]@");
    let step2 = IPC_URL_QUERY_SECRET_RE.replace_all(&step1, "${1}=[REDACTED]");
    let step3 = IPC_AUTH_SCHEME_RE.replace_all(&step2, "${1}[REDACTED]");
    let step4 = IPC_FLAG_SECRET_RE.replace_all(&step3, "${1}[REDACTED]");
    let step5 = IPC_ASSIGNMENT_SECRET_RE.replace_all(&step4, |caps: &regex::Captures<'_>| {
        let prefix = &caps[1];
        let key = &caps[2];
        let lower = key.to_ascii_lowercase();
        if lower.ends_with("pass")
            && !mw_core::secret_corpus::is_sensitive_pass_key(key)
            && ![
                "token",
                "password",
                "passwd",
                "secret",
                "credential",
                "api_key",
                "apikey",
                "api-key",
                "access_key",
                "access-key",
                "private_key",
                "private-key",
                "signing_key",
                "signing-key",
            ]
            .iter()
            .any(|stem| lower.contains(stem))
        {
            return caps[0].to_string();
        }
        format!("{prefix}{REDACTED}")
    });
    let step6 = IPC_KNOWN_TOKEN_RE.replace_all(&step5, REDACTED);
    let step7 = redact_text_with_keys_and_dlp(&step6, redact_keys, dlp, true);
    let step8 = mask_all_dlp_secrets(&step7, dlp);
    scrub_mw_tokens(&step8)
}

/// Apply full unconditional multi-pass redaction to arbitrary JSON before IPC:
/// shell-metachar-safe IPC scrubbers + sensitive key masking BEFORE
/// `redact_json_with_dlp` (nested `\u00xx` JSON decoding + DLP `Secret`/`Pii`)
/// + canonical `mw*_` key/value scrubbing (BUG-008 + BUG-014-09).
pub fn redact_ipc_json(value: &Value, redact_keys: &[String], dlp: &DlpEngine) -> Value {
    let step1 = redact_ipc_json_inner(value, redact_keys, dlp);
    let step2 = redact_json_with_dlp(&step1, redact_keys, dlp, true);
    scrub_mw_tokens_json(step2)
}

/// Redact an optional [`ClientContext`] before IPC.
pub fn redact_client_context(
    ctx: Option<&ClientContext>,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Option<ClientContext> {
    let ctx = ctx?;
    let sanitized = ctx.sanitized()?;
    let redacted = ClientContext {
        terminal_id: sanitized
            .terminal_id
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
        terminal_generation: sanitized
            .terminal_generation
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
        parent_session_id: sanitized
            .parent_session_id
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
        run_id: sanitized
            .run_id
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
        agent_label: sanitized
            .agent_label
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
        client_pid: sanitized.client_pid,
        tty_dev: sanitized
            .tty_dev
            .map(|s| redact_ipc_text(&s, redact_keys, dlp)),
    };
    (!redacted.is_empty()).then_some(redacted)
}

/// Metadata supplied alongside a `pre_tool_evaluate` invocation.
#[derive(Debug, Clone, Default)]
pub struct PreToolPayloadMeta<'a> {
    pub harness: Option<&'a str>,
    pub client_context: Option<&'a ClientContext>,
    pub project_root: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub action_kind: Option<ActionKind>,
    pub target_paths: &'a [String],
}

/// Build the strictly redacted `params` object for `pre_tool_evaluate`.
#[allow(clippy::too_many_arguments)]
pub fn build_pre_tool_evaluate_payload(
    trace_id: &str,
    session_id: &str,
    wire_format: &str,
    model: &str,
    tool_call: &ToolCall,
    core_verdict: LatticeVerdict,
    core_reason: Option<&str>,
    heuristic_result: &str,
    protected_lock: bool,
    audit_only: bool,
    meta: &PreToolPayloadMeta<'_>,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Value {
    let redacted_args = redact_ipc_json(&tool_call.arguments, redact_keys, dlp);
    let redacted_reason = core_reason.map(|r| redact_ipc_text(r, redact_keys, dlp));
    let redacted_ctx = redact_client_context(meta.client_context, redact_keys, dlp);
    let redacted_paths: Vec<String> = meta
        .target_paths
        .iter()
        .map(|p| redact_ipc_text(p, redact_keys, dlp))
        .collect();
    let action_kind = meta.action_kind.unwrap_or(ActionKind::Other);
    json!({
        "trace_id": redact_ipc_text(trace_id, redact_keys, dlp),
        "session_id": redact_ipc_text(session_id, redact_keys, dlp),
        "wire_format": redact_ipc_text(wire_format, redact_keys, dlp),
        "model": redact_ipc_text(model, redact_keys, dlp),
        "harness": meta.harness.map(|h| redact_ipc_text(h, redact_keys, dlp)),
        "client_context": redacted_ctx,
        "project_root": meta.project_root.map(|p| redact_ipc_text(p, redact_keys, dlp)),
        "cwd": meta.cwd.map(|p| redact_ipc_text(p, redact_keys, dlp)),
        "action_kind": action_kind.as_str(),
        "target_paths": redacted_paths,
        "tool_call": {
            "call_id": redact_ipc_text(&tool_call.call_id, redact_keys, dlp),
            "name": redact_ipc_text(&tool_call.name, redact_keys, dlp),
            "arguments": redacted_args,
        },
        "core_verdict": core_verdict.as_str(),
        "core_reason": redacted_reason,
        "heuristic_result": redact_ipc_text(heuristic_result, redact_keys, dlp),
        "protected_lock": protected_lock,
        "audit_only": audit_only,
    })
}

/// Build the strictly redacted `params` object for `post_tool_result`.
#[allow(clippy::too_many_arguments)]
pub fn build_post_tool_result_payload(
    source: &str,
    session_id: &str,
    tool_name: &str,
    tool_call_id: Option<&str>,
    content: &str,
    is_error: bool,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Value {
    json!({
        "source": redact_ipc_text(source, redact_keys, dlp),
        "session_id": redact_ipc_text(session_id, redact_keys, dlp),
        "tool_name": redact_ipc_text(tool_name, redact_keys, dlp),
        "tool_call_id": tool_call_id.map(|id| redact_ipc_text(id, redact_keys, dlp)),
        "content": redact_ipc_text(content, redact_keys, dlp),
        "is_error": is_error,
    })
}

fn harness_from_audit_event(event: &AuditEvent) -> Option<String> {
    if let Some(identity) = event.client_identity.as_deref() {
        let client = identity.client.trim();
        if !client.is_empty() && client != "unknown" {
            return Some(client.to_string());
        }
    }
    if let Some(stripped) = event.provider.strip_prefix("hook:")
        && !stripped.trim().is_empty()
    {
        return Some(stripped.trim().to_string());
    }
    if !event.provider.trim().is_empty() && event.provider != "modelwarden" {
        return Some(event.provider.trim().to_string());
    }
    None
}

fn normalized_audit_decision(final_action: &str) -> &'static str {
    let lower = final_action.trim().to_ascii_lowercase();
    if lower.starts_with("deny") || lower.contains("denied") || lower.contains("block") {
        "deny"
    } else if lower.starts_with("ask") || lower.contains("pending") {
        "ask"
    } else if lower.starts_with("flag") || lower.starts_with("warn") {
        "flag"
    } else if lower.starts_with("allow") || lower == "approved" || lower == "pass" {
        "allow"
    } else {
        "unknown"
    }
}

fn primary_rule_id(event: &AuditEvent) -> Option<String> {
    if let Some(rule_id) = event
        .extension_annotations
        .iter()
        .find_map(|a| a.rule_id.as_ref().or(a.code.as_ref()))
    {
        return Some(rule_id.clone());
    }
    if let Some(inner) = event
        .heuristic_result
        .strip_prefix("Block(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| {
            event
                .heuristic_result
                .strip_prefix("Flag(")
                .and_then(|s| s.strip_suffix(')'))
        })
        && !inner.trim().is_empty()
    {
        return Some(inner.trim().to_string());
    }
    if !event.decision_source.trim().is_empty() {
        return Some(event.decision_source.clone());
    }
    None
}

/// Build the strictly redacted `params` object for `audit_sink`.
///
/// Runs `mw_core::redaction::redact_audit_event` AND re-masks the serialized
/// JSON through `redact_ipc_json`, plus emits structured provenance
/// (`accessed_paths`, `decision`, `rule_id`, `duration_ms`, `harness`,
/// `session_id`, `client_context`) without 200-char truncation.
pub fn build_audit_sink_payload(
    event: &AuditEvent,
    accessed_paths: &[String],
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Value {
    let mut redacted_event = redact_audit_event(event, redact_keys);
    redacted_event.tool_args_redacted =
        redact_ipc_json(&redacted_event.tool_args_redacted, redact_keys, dlp);
    let value = serde_json::to_value(&redacted_event).unwrap_or(Value::Null);
    let fully_redacted = redact_ipc_json(&value, redact_keys, dlp);

    let redacted_paths: Vec<String> = accessed_paths
        .iter()
        .map(|p| redact_ipc_text(p, redact_keys, dlp))
        .collect();
    let harness =
        harness_from_audit_event(&redacted_event).map(|h| redact_ipc_text(&h, redact_keys, dlp));
    let client_context =
        redact_client_context(redacted_event.client_context.as_ref(), redact_keys, dlp);
    let rule_id = primary_rule_id(&redacted_event).map(|r| redact_ipc_text(&r, redact_keys, dlp));
    let session_id = redact_ipc_text(&redacted_event.session_id, redact_keys, dlp);

    json!({
        "event_type": "audit_event",
        "event": fully_redacted,
        "accessed_paths": redacted_paths,
        "decision": normalized_audit_decision(&redacted_event.final_action),
        "rule_id": rule_id,
        "duration_ms": redacted_event.latency_ms,
        "harness": harness,
        "session_id": session_id,
        "client_context": client_context,
    })
}

/// Build the strictly redacted `params` object for `stop_evaluate`
/// (`mw.extension.stop_evaluate.v1`).
///
/// Unconditionally scrubs secrets, credentials, URLs-with-secrets, and
/// canonical ModelWarden license tokens from the user prompt, final response,
/// execution ledger snapshot, and correlation context before IPC serialization.
#[allow(clippy::too_many_arguments)]
pub fn build_stop_evaluate_payload(
    client: &str,
    session_id: &str,
    user_prompt: Option<&str>,
    final_response: &str,
    ledger: &mw_core::session_ledger::SessionLedgerSnapshot,
    policy: &mw_core::session_ledger::CompletionGatePolicy,
    sentinel_config: Option<&mw_core::session_ledger::SentinelAuditorConfig>,
    edited_snippets: &[String],
    client_context: Option<&ClientContext>,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Value {
    let ledger_json = serde_json::to_value(ledger).unwrap_or(Value::Null);
    let redacted_ledger = redact_ipc_json(&ledger_json, redact_keys, dlp);
    let redacted_prompt = user_prompt.map(|p| redact_ipc_text(p, redact_keys, dlp));
    let redacted_response = redact_ipc_text(final_response, redact_keys, dlp);
    let redacted_client_context = redact_client_context(client_context, redact_keys, dlp);
    let mut redacted_snippets: Vec<String> = Vec::new();
    for s in ledger
        .recent_edited_snippets
        .iter()
        .chain(edited_snippets.iter())
    {
        let redacted = redact_ipc_text(s, redact_keys, dlp);
        if !redacted.trim().is_empty() && !redacted_snippets.contains(&redacted) {
            redacted_snippets.push(redacted);
            if redacted_snippets.len() >= mw_core::session_ledger::MAX_RECENT_EDITED_SNIPPETS {
                break;
            }
        }
    }
    let mut payload = json!({
        "client": redact_ipc_text(client, redact_keys, dlp),
        "session_id": redact_ipc_text(session_id, redact_keys, dlp),
        "user_prompt": redacted_prompt,
        "final_response": redacted_response,
        "ledger": redacted_ledger,
        "policy": policy,
        "client_context": redacted_client_context,
        "edited_snippets": redacted_snippets,
    });
    if let Some(obj) = payload.as_object_mut()
        && let Some(cfg) = sentinel_config
        && cfg.enabled
        && cfg.mode != mw_core::session_ledger::SentinelAuditMode::Off
        && let Ok(val) = serde_json::to_value(cfg)
    {
        obj.insert("sentinel_config".to_string(), val);
    }
    payload
}

/// Build the strictly redacted `params` object for a `session_health`
/// notification delivered to `audit_sink` hooks.
pub fn build_session_health_payload(
    health: &SessionHealthEvent,
    redact_keys: &[String],
    dlp: &DlpEngine,
) -> Value {
    let client_context = redact_client_context(health.client_context.as_ref(), redact_keys, dlp);
    json!({
        "event_type": "session_health",
        "session_health": {
            "kind": health.kind.as_str(),
            "session_id": redact_ipc_text(&health.session_id, redact_keys, dlp),
            "harness": health.harness.as_deref().map(|h| redact_ipc_text(h, redact_keys, dlp)),
            "client_context": client_context,
            "provider": health.provider.as_deref().map(|p| redact_ipc_text(p, redact_keys, dlp)),
            "model": health.model.as_deref().map(|m| redact_ipc_text(m, redact_keys, dlp)),
            "detail": health.detail.as_deref().map(|d| redact_ipc_text(d, redact_keys, dlp)),
            "approval_wait_ms": health.approval_wait_ms,
            "timestamp": redact_ipc_text(&health.timestamp, redact_keys, dlp),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_ipc_sensitive_key_catches_bare_auth_and_key_without_false_positives() {
        assert!(is_ipc_sensitive_key("auth", &[]));
        assert!(is_ipc_sensitive_key("AUTH", &[]));
        assert!(is_ipc_sensitive_key("key", &[]));
        assert!(is_ipc_sensitive_key(" Key ", &[]));
        assert!(!is_ipc_sensitive_key("author", &[]));
        assert!(!is_ipc_sensitive_key("keyword", &[]));
        assert!(!is_ipc_sensitive_key("input_tokens", &[]));
    }

    #[test]
    fn normalized_audit_decision_defaults_unrecognized_to_unknown() {
        assert_eq!(normalized_audit_decision("Allow"), "allow");
        assert_eq!(normalized_audit_decision("allow_with_audit"), "allow");
        assert_eq!(normalized_audit_decision("approved"), "allow");
        assert_eq!(normalized_audit_decision("Deny (policy)"), "deny");
        assert_eq!(normalized_audit_decision("Ask"), "ask");
        assert_eq!(normalized_audit_decision("Flag"), "flag");
        assert_eq!(normalized_audit_decision("warn"), "flag");
        assert_eq!(normalized_audit_decision(""), "unknown");
        assert_eq!(normalized_audit_decision("error"), "unknown");
        assert_eq!(normalized_audit_decision("deferred"), "unknown");
    }

    #[test]
    fn r13_01_ipc_redacts_terminal_pass_keys_with_benign_guards() {
        let dlp = DlpEngine::from_config(&mw_core::config::DlpConfig::default());
        for sensitive in ["DB_PASS", "dbPass", "smtp-pass", "pass"] {
            assert!(is_ipc_sensitive_key(sensitive, &[]), "{sensitive}");
            let sample = format!("{sensitive}=synIpcPassSecret123");
            let out = redact_ipc_text(&sample, &[], &dlp);
            assert!(
                !out.contains("synIpcPassSecret123"),
                "leaked for {sensitive}: {out}"
            );
        }
        for benign in [
            "passport",
            "passage",
            "pass_count",
            "bypass",
            "compass",
            "surpass",
            "trespass",
            "pass_rate",
            "passed",
            "passing",
            "pass_through",
            "passthrough",
        ] {
            assert!(!is_ipc_sensitive_key(benign, &[]), "{benign}");
            let sample = format!("{benign}=harmless_val");
            assert_eq!(redact_ipc_text(&sample, &[], &dlp), sample, "{benign}");
        }
    }

    #[test]
    fn h5_02_stop_evaluate_payload_includes_redacted_edited_snippets() {
        let dlp = DlpEngine::from_config(&mw_core::config::DlpConfig::default());
        let secret = format!("sk-proj-{}", "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV");
        let ledger = mw_core::session_ledger::SessionLedgerSnapshot {
            client: "codex".into(),
            session_id: "sess-h5-02".into(),
            task_epoch: 1,
            active_task_summary: None,
            files_read: vec![],
            files_edited: vec!["src/lib.rs".into()],
            tests_run: 0,
            tests_after_last_edit: 0,
            builds_after_last_edit: 0,
            failed_commands: 0,
            unresolved_failed_commands: 0,
            blocked_calls: 0,
            total_tool_calls: 1,
            bounces_used_in_task: 0,
            recent_entries: vec![],
            completed_tasks: vec![],
            ongoing_owner_stops: vec![],
            recent_edited_snippets: vec![
                "fn check() { todo!() }".into(),
                format!("const API_KEY: &str = \"{secret}\";"),
            ],
            context_telemetry: None,
        };
        let policy = mw_core::session_ledger::CompletionGatePolicy::default();
        let payload = build_stop_evaluate_payload(
            "codex",
            "sess-h5-02",
            None,
            "done",
            &ledger,
            &policy,
            None,
            &[],
            None,
            &[],
            &dlp,
        );
        let snippets = payload["edited_snippets"]
            .as_array()
            .expect("edited_snippets array");
        assert_eq!(snippets.len(), 2);
        assert_eq!(snippets[0], "fn check() { todo!() }");
        let second = snippets[1].as_str().unwrap();
        assert!(
            !second.contains(&secret),
            "secret leaked in snippet: {second}"
        );
    }
}
