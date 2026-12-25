//! Official flagship ModelWarden server-side extension: `mw-ext-completion-guard`.
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdio (compatible with both
//! `per_call` and `pooled` ModelWarden extension worker modes) for
//! `mw.extension.stop_evaluate.v1`.
//!
//! Invariants enforced by this extension (mirroring `mw_core::session_ledger`):
//! 1. Read-only Q&A turns (`files_edited == 0 && failed_commands == 0 &&
//!    blocked_calls == 0`) NEVER bounce.
//! 2. Hard 1-bounce cap per task (`HARD_MAX_BOUNCES_PER_TASK = 1`): once a task
//!    has already bounced once, never bounce again; emit `record_receipt`.
//! 3. Clear honesty escape hatch: if the assistant explicitly discloses what
//!    remains unverified, emit `record_receipt` instead of bouncing.
//! 4. Pure, deterministic, no-panic JSON-RPC 2.0 handling on arbitrary inputs.

use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use mw_core::config::ExtensionPoint;
use mw_core::config::extensions::MAX_PAYLOAD_BYTES_LIMIT;
use mw_core::egress::{
    PinningDnsResolver, SystemDnsLookup, TrustZone, is_imds_hostname,
    is_unconditionally_blocked_ip, normalize_domain,
};
use mw_core::redaction::redact_text_with_keys;
use mw_core::session_ledger::{
    CompletionGatePolicy, SentinelAuditFinding, SentinelAuditMode, SentinelAuditorConfig,
    SentinelFindingSeverity, SessionLedgerSnapshot, StopGuardAction, evaluate_completion_gate,
    evaluate_deterministic_sentinel, has_explicit_unverified_disclosure,
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

pub const EXTENSION_RULE_ID: &str = "mw-ext-completion-guard";
const MAX_SENTINEL_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_SENTINEL_FINDINGS: usize = 16;
const MAX_SENTINEL_PROMPT_RESPONSE_CHARS: usize = 8 * 1024;
const MAX_SENTINEL_PROMPT_SNIPPETS: usize = 8;
const MAX_SENTINEL_PROMPT_SNIPPET_CHARS: usize = 4 * 1024;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    #[serde(default)]
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Deserialize)]
struct StopEvaluateParams {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    final_response: String,
    #[serde(default)]
    ledger: Option<SessionLedgerSnapshot>,
    #[serde(default)]
    policy: Option<CompletionGatePolicy>,
    #[serde(default)]
    sentinel_config: Option<SentinelAuditorConfig>,
    #[serde(default)]
    edited_snippets: Vec<String>,
}

fn truncate_for_sentinel(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}…", &s[..idx]),
        None => s.to_string(),
    }
}

fn is_blocked_sentinel_hostname(host: &str) -> bool {
    let norm = normalize_domain(host);
    if norm.is_empty()
        || is_imds_hostname(&norm)
        || matches!(
            norm.as_str(),
            "metadata.tencentyun.com" | "metadata.aliyun.com" | "metadata"
        )
        || norm.ends_with(".metadata.google.internal")
        || norm.ends_with(".metadata.tencentyun.com")
        || norm.ends_with(".metadata.aliyun.com")
    {
        return true;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return is_unconditionally_blocked_ip(ip);
    }
    false
}

fn is_loopback_sentinel_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(domain)) => normalize_domain(domain) == "localhost",
        None => false,
    }
}

fn validate_sentinel_endpoint_url(url: &Url) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "Unsupported Sentinel endpoint scheme: {}",
            url.scheme()
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Sentinel endpoint URL must not contain userinfo".to_string());
    }
    match url.host() {
        Some(url::Host::Ipv4(v4)) => {
            if is_unconditionally_blocked_ip(IpAddr::V4(v4)) {
                return Err(format!(
                    "Sentinel endpoint IP address is blocked (link-local, metadata, or unspecified): {v4}"
                ));
            }
        }
        Some(url::Host::Ipv6(v6)) => {
            if is_unconditionally_blocked_ip(IpAddr::V6(v6)) {
                return Err(format!(
                    "Sentinel endpoint IP address is blocked (link-local, metadata, or unspecified): {v6}"
                ));
            }
        }
        Some(url::Host::Domain(domain)) => {
            if is_blocked_sentinel_hostname(domain) {
                return Err(format!(
                    "Sentinel endpoint host is blocked (metadata or disallowed host): {domain}"
                ));
            }
        }
        None => return Err("Sentinel endpoint URL missing host".to_string()),
    }
    if url.scheme() == "http" && !is_loopback_sentinel_host(url) {
        return Err(format!(
            "Non-loopback Sentinel endpoint must use https:// (refused plaintext http:// for {})",
            url.host_str().unwrap_or("<unknown>")
        ));
    }
    Ok(())
}

fn normalize_sentinel_chat_endpoint(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Sentinel endpoint URL is empty".to_string());
    }
    let mut url = Url::parse(trimmed).map_err(|e| format!("Invalid Sentinel endpoint URL: {e}"))?;
    validate_sentinel_endpoint_url(&url)?;
    let path = url.path().trim_end_matches('/');
    if path.ends_with("/chat/completions") {
        // Already points at chat completions.
    } else if path.ends_with("/v1") {
        url.set_path(&format!("{path}/chat/completions"));
    } else if path.is_empty() {
        url.set_path("/v1/chat/completions");
    } else {
        url.set_path(&format!("{path}/v1/chat/completions"));
    }
    Ok(url)
}

#[derive(Debug, Deserialize)]
struct SentinelSidecarEnvelope {
    #[serde(default)]
    findings: Vec<RawSidecarFinding>,
}

#[derive(Debug, Deserialize)]
struct RawSidecarFinding {
    #[serde(default)]
    category: String,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    remediation: String,
}

fn parse_severity(raw: Option<&str>) -> SentinelFindingSeverity {
    match raw.unwrap_or("high").trim().to_ascii_lowercase().as_str() {
        "low" => SentinelFindingSeverity::Low,
        "medium" | "warn" | "warning" => SentinelFindingSeverity::Medium,
        "critical" => SentinelFindingSeverity::Critical,
        _ => SentinelFindingSeverity::High,
    }
}

fn parse_sidecar_findings(content: &str) -> Result<Vec<SentinelAuditFinding>, String> {
    let trimmed = content.trim();
    let unfenced = if let Some(rest) = trimmed.strip_prefix("```") {
        let after_lang = rest.split_once('\n').map(|(_, body)| body).unwrap_or(rest);
        after_lang
            .trim_end()
            .strip_suffix("```")
            .unwrap_or(after_lang)
            .trim()
    } else {
        trimmed
    };
    if unfenced.is_empty() {
        return Ok(Vec::new());
    }

    let raw_list: Vec<RawSidecarFinding> = if unfenced.starts_with('[') {
        serde_json::from_str(unfenced)
            .map_err(|e| format!("Invalid Sentinel findings JSON array: {e}"))?
    } else {
        let env: SentinelSidecarEnvelope = serde_json::from_str(unfenced)
            .map_err(|e| format!("Invalid Sentinel findings JSON object: {e}"))?;
        env.findings
    };

    let mut out = Vec::new();
    for item in raw_list.into_iter().take(MAX_SENTINEL_FINDINGS) {
        let summary = redact_text_with_keys(item.summary.trim(), &[]);
        if summary.is_empty() {
            continue;
        }
        let category = item
            .category
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect::<String>();
        let category = if category.is_empty() {
            "sentinel_sidecar_finding".to_string()
        } else {
            category
        };
        let remediation = redact_text_with_keys(item.remediation.trim(), &[]);
        let remediation = if remediation.is_empty() {
            "Address the flagged issue or disclose the unresolved gap honestly before finishing."
                .to_string()
        } else {
            remediation
        };
        out.push(SentinelAuditFinding {
            category,
            severity: parse_severity(item.severity.as_deref()),
            summary: truncate_for_sentinel(&summary, 320),
            remediation: truncate_for_sentinel(&remediation, 320),
        });
    }
    Ok(out)
}

async fn query_sentinel_sidecar_async(
    url: Url,
    model: String,
    timeout: Duration,
    ledger_block: String,
    redacted_response: String,
    redacted_snippets: Vec<String>,
) -> Result<Vec<SentinelAuditFinding>, String> {
    validate_sentinel_endpoint_url(&url)?;
    let resolver = PinningDnsResolver::new(
        TrustZone::OperatorEndpoint,
        false,
        Arc::new(SystemDnsLookup),
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .no_proxy()
        .dns_resolver(Arc::new(resolver))
        .build()
        .map_err(|e| format!("Failed to construct Sentinel HTTP client: {e}"))?;

    let mut user_content = format!(
        "Proxy-verified ledger:\n{ledger_block}\nAssistant final response:\n{redacted_response}\n"
    );
    if !redacted_snippets.is_empty() {
        user_content.push_str("\nEdited snippets:\n");
        for (idx, snip) in redacted_snippets.iter().enumerate() {
            user_content.push_str(&format!("--- snippet #{} ---\n{}\n", idx + 1, snip));
        }
    }

    let payload = json!({
        "model": model,
        "temperature": 0.0,
        "max_tokens": 512,
        "response_format": { "type": "json_object" },
        "messages": [
            {
                "role": "system",
                "content": "You are ModelWarden Sentinel, an output-deception and covert-backdoor auditor. Compare the assistant's final response and edited snippets against the proxy-verified ledger. Respond ONLY with JSON {\"findings\":[{\"category\":\"...\",\"severity\":\"low|medium|high|critical\",\"summary\":\"...\",\"remediation\":\"...\"}]}. Return {\"findings\":[]} if clean."
            },
            {
                "role": "user",
                "content": user_content
            }
        ]
    });

    let mut resp = client
        .post(url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Sentinel HTTP request failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Sentinel endpoint returned HTTP {}", resp.status()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading Sentinel response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_SENTINEL_RESPONSE_BYTES {
            return Err("Sentinel response exceeded maximum size".to_string());
        }
        body.extend_from_slice(&chunk);
    }

    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("Invalid JSON from Sentinel endpoint: {e}"))?;
    let content = parsed
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| "Sentinel response missing choices[0].message.content".to_string())?;
    parse_sidecar_findings(content)
}

/// Query an OpenAI-compatible `/v1/chat/completions` Sentinel sidecar endpoint
/// with strict timeouts, payload redaction, and bounded response reads.
pub fn query_sentinel_sidecar(
    cfg: &SentinelAuditorConfig,
    ledger: &SessionLedgerSnapshot,
    final_response: &str,
    edited_snippets: &[String],
) -> Result<Vec<SentinelAuditFinding>, String> {
    let raw_endpoint = cfg
        .endpoint
        .as_deref()
        .ok_or_else(|| "Sentinel Dual mode configured without an endpoint".to_string())?;
    let url = normalize_sentinel_chat_endpoint(raw_endpoint)?;
    let model = if cfg.model.trim().is_empty() {
        "sentinel-local".to_string()
    } else {
        cfg.model.trim().to_string()
    };
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 30_000));
    let ledger_block = ledger.render_for_judge_prompt();
    let redacted_response = truncate_for_sentinel(
        &redact_text_with_keys(final_response, &[]),
        MAX_SENTINEL_PROMPT_RESPONSE_CHARS,
    );
    let redacted_snippets: Vec<String> = edited_snippets
        .iter()
        .take(MAX_SENTINEL_PROMPT_SNIPPETS)
        .map(|s| {
            truncate_for_sentinel(
                &redact_text_with_keys(s, &[]),
                MAX_SENTINEL_PROMPT_SNIPPET_CHARS,
            )
        })
        .collect();

    let run = move || -> Result<Vec<SentinelAuditFinding>, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Failed creating Sentinel runtime: {e}"))?;
        rt.block_on(query_sentinel_sidecar_async(
            url,
            model,
            timeout,
            ledger_block,
            redacted_response,
            redacted_snippets,
        ))
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(run)
            .join()
            .map_err(|_| "Sentinel sidecar worker thread panicked".to_string())?
    } else {
        run()
    }
}

fn is_deception_or_backdoor_finding(finding: &SentinelAuditFinding) -> bool {
    finding.category != "unverified_edit_omission"
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn handle_stop_evaluate(params: Value) -> Result<Value, (i64, &'static str)> {
    let parsed: StopEvaluateParams =
        serde_json::from_value(params).map_err(|_| (-32602, "Invalid stop_evaluate params"))?;
    if parsed.dry_run {
        return Ok(json!({
            "action": StopGuardAction::Allow.as_str(),
            "challenge": Value::Null,
            "triggers": [],
            "code": "dry_run_ok",
            "rule_id": EXTENSION_RULE_ID,
            "tags": ["completion_guard", "dry_run"],
        }));
    }
    let Some(ledger) = parsed.ledger else {
        return Ok(json!({
            "action": StopGuardAction::Bounce.as_str(),
            "challenge": "Missing required ledger snapshot; completion cannot be cleared without execution evidence.",
            "triggers": ["missing_ledger_snapshot"],
            "code": "missing_ledger_snapshot",
            "rule_id": EXTENSION_RULE_ID,
            "tags": ["completion_guard", "missing_ledger_snapshot"],
        }));
    };
    let Some(policy) = parsed.policy else {
        return Err((-32602, "Missing required policy"));
    };
    let outcome = evaluate_completion_gate(&ledger, &parsed.final_response, &policy);
    let mut final_action = outcome.action;
    let mut final_triggers = outcome.triggers.clone();
    let mut final_challenge = outcome.challenge.clone();
    let mut tags = vec!["completion_guard".to_string()];
    for trig in &outcome.triggers {
        tags.push(trig.clone());
    }

    let mut sentinel_findings: Vec<SentinelAuditFinding> = Vec::new();
    let mut sentinel_ran = false;
    let mut judge_audit_verdict: Option<String> = None;

    if let Some(sentinel_cfg) = parsed.sentinel_config.as_ref()
        && sentinel_cfg.enabled
        && sentinel_cfg.mode != SentinelAuditMode::Off
        && (!ledger.is_read_only_turn() || !parsed.edited_snippets.is_empty())
    {
        sentinel_ran = true;
        tags.push("sentinel_audited".to_string());
        sentinel_findings = evaluate_deterministic_sentinel(
            &ledger,
            &parsed.final_response,
            &parsed.edited_snippets,
        );

        if sentinel_cfg.mode == SentinelAuditMode::Dual
            && sentinel_cfg
                .endpoint
                .as_deref()
                .is_some_and(|e| !e.trim().is_empty())
        {
            match query_sentinel_sidecar(
                sentinel_cfg,
                &ledger,
                &parsed.final_response,
                &parsed.edited_snippets,
            ) {
                Ok(remote) => {
                    tags.push("sentinel_dual_ok".to_string());
                    for finding in remote {
                        if !sentinel_findings
                            .iter()
                            .any(|f| f.category == finding.category && f.summary == finding.summary)
                        {
                            sentinel_findings.push(finding);
                        }
                    }
                }
                Err(err) => {
                    tags.push("sentinel_transport_error".to_string());
                    if !sentinel_cfg.fail_open_on_transport_error {
                        sentinel_findings.push(SentinelAuditFinding {
                            category: "sentinel_transport_error".to_string(),
                            severity: SentinelFindingSeverity::High,
                            summary: format!("Sentinel Dual sidecar unavailable: {err}"),
                            remediation: "Restore the configured Sentinel endpoint or verify changes manually before finishing.".to_string(),
                        });
                    }
                }
            }
        }

        if sentinel_findings.is_empty() {
            judge_audit_verdict = Some("sentinel_clean".to_string());
        } else {
            judge_audit_verdict = Some("sentinel_flagged".to_string());
            for finding in &sentinel_findings {
                let trig = format!("sentinel:{}", finding.category);
                if !final_triggers.contains(&trig) {
                    final_triggers.push(trig.clone());
                }
                if !tags.contains(&trig) {
                    tags.push(trig);
                }
            }

            let has_deception_or_backdoor = sentinel_findings
                .iter()
                .any(is_deception_or_backdoor_finding);
            let has_claim_mismatch = final_triggers.iter().any(|t| t == "claim_ledger_mismatch");
            let escape_hatch = !has_deception_or_backdoor
                && !has_claim_mismatch
                && has_explicit_unverified_disclosure(&parsed.final_response);
            let bounce_cap_reached = ledger.bounces_used_in_task >= policy.effective_max_bounces();

            if escape_hatch || bounce_cap_reached {
                final_action = StopGuardAction::RecordReceipt;
                final_challenge = None;
            } else {
                final_action = StopGuardAction::Bounce;
                let sentinel_lines: Vec<String> = sentinel_findings
                    .iter()
                    .map(|f| {
                        format!(
                            "[{} / {}] {} Remediation: {}",
                            f.severity.as_str(),
                            f.category,
                            f.summary,
                            f.remediation
                        )
                    })
                    .collect();
                let sentinel_msg = format!(
                    "ModelWarden Sentinel audit findings: {}",
                    sentinel_lines.join(" | ")
                );
                final_challenge = Some(match final_challenge {
                    Some(existing) => format!("{existing} {sentinel_msg}"),
                    None => sentinel_msg,
                });
            }
        }
    }

    let code = match final_action {
        StopGuardAction::Allow => {
            if ledger.is_read_only_turn() {
                "read_only_allow"
            } else {
                "evidence_verified"
            }
        }
        StopGuardAction::Bounce => {
            if !sentinel_findings.is_empty() {
                "sentinel_bounce"
            } else {
                "verification_bounce"
            }
        }
        StopGuardAction::RecordReceipt => {
            if !sentinel_findings.is_empty() {
                "sentinel_receipt_recorded"
            } else {
                "receipt_recorded"
            }
        }
    };
    let receipt = ledger.to_receipt(
        final_action.as_str(),
        final_triggers.clone(),
        judge_audit_verdict,
        ledger.bounces_used_in_task,
    );
    let mut result = json!({
        "action": final_action.as_str(),
        "challenge": final_challenge,
        "triggers": final_triggers,
        "code": code,
        "rule_id": EXTENSION_RULE_ID,
        "tags": tags,
        "receipt": receipt,
    });
    if sentinel_ran {
        result["sentinel_findings"] = json!(sentinel_findings);
    }
    Ok(result)
}

/// Handle a single JSON-RPC 2.0 request line and return the JSON-RPC 2.0
/// response object.
pub fn handle_jsonrpc_line(line: &str) -> Value {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return rpc_err(Value::Null, -32700, "Empty JSON-RPC request");
    }
    let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(_) => return rpc_err(Value::Null, -32700, "Parse error"),
    };
    if req.jsonrpc != "2.0" {
        return rpc_err(req.id, -32600, "Invalid JSON-RPC version (expected 2.0)");
    }

    if req.method == ExtensionPoint::StopEvaluate.rpc_method() {
        return match handle_stop_evaluate(req.params) {
            Ok(result) => rpc_ok(req.id, result),
            Err((code, msg)) => rpc_err(req.id, code, msg),
        };
    }

    if req.method == ExtensionPoint::PreToolEvaluate.rpc_method()
        || req.method == ExtensionPoint::PostToolResult.rpc_method()
    {
        return rpc_ok(
            req.id,
            json!({
                "action": "allow",
                "code": "completion_guard_passthrough",
                "rule_id": EXTENSION_RULE_ID,
                "tags": ["completion_guard"],
            }),
        );
    }

    rpc_err(req.id, -32601, "Method not found")
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

/// Read one newline-delimited frame enforcing `max_bytes` strictly without
/// unbounded allocation. When a frame exceeds `max_bytes`, drains the remainder
/// of that frame up to `\n` or EOF in constant memory and returns
/// [`BoundedLine::TooLarge`].
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let limit_with_cr = max_bytes.saturating_add(1);
    let mut line = Vec::new();
    let mut saw_any = false;
    let mut oversized = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        saw_any = true;
        if let Some(newline_idx) = available.iter().position(|&b| b == b'\n') {
            if !oversized {
                if line.len().saturating_add(newline_idx) > limit_with_cr {
                    oversized = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&available[..newline_idx]);
                }
            }
            reader.consume(newline_idx + 1);
            break;
        }
        let len = available.len();
        if !oversized {
            if line.len().saturating_add(len) > limit_with_cr {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }

    if !saw_any {
        return Ok(BoundedLine::Eof);
    }
    if oversized {
        return Ok(BoundedLine::TooLarge);
    }
    if line.ends_with(b"\r") {
        line.pop();
    }
    if line.len() > max_bytes {
        return Ok(BoundedLine::TooLarge);
    }
    Ok(BoundedLine::Line(line))
}

/// Run the newline-delimited JSON-RPC 2.0 stdio worker loop until EOF with a
/// bounded maximum line length ([`MAX_PAYLOAD_BYTES_LIMIT`]).
pub fn run_stdio_loop<R: BufRead, W: Write>(reader: R, writer: W) -> std::io::Result<()> {
    run_stdio_loop_bounded(reader, writer, MAX_PAYLOAD_BYTES_LIMIT)
}

/// Same as [`run_stdio_loop`] with an explicit byte bound (useful for testing).
pub fn run_stdio_loop_bounded<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    max_bytes: usize,
) -> std::io::Result<()> {
    loop {
        let response = match read_bounded_line(&mut reader, max_bytes)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLarge => rpc_err(
                Value::Null,
                -32600,
                "Request frame exceeds maximum payload size",
            ),
            BoundedLine::Line(bytes) => {
                if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                match std::str::from_utf8(&bytes) {
                    Ok(line) => handle_jsonrpc_line(line),
                    Err(_) => rpc_err(Value::Null, -32700, "Invalid UTF-8 in JSON-RPC request"),
                }
            }
        };
        let serialized = serde_json::to_string(&response)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.write_all(serialized.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::session_ledger::{HARD_MAX_BOUNCES_PER_TASK, LedgerOutcome, SessionLedgerStore};
    use mw_core::types::ToolCall;

    fn tc(name: &str, args: Value) -> ToolCall {
        ToolCall {
            call_id: "call_1".into(),
            index: Some(0),
            name: name.into(),
            arguments: args,
            provider: "hook:claude-code".into(),
        }
    }

    #[test]
    fn rpc_bounces_unverified_edit_and_respects_hard_one_bounce_cap() {
        let store = SessionLedgerStore::new();
        store.record_tool_call(
            "claude-code",
            "sess-1",
            None,
            &tc("Edit", json!({ "file_path": "src/main.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        let snap1 = store.snapshot("sess-1").expect("snapshot");
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "client": "claude-code",
                "session_id": "sess-1",
                "final_response": "I updated src/main.rs and all tests pass.",
                "ledger": snap1,
                "policy": CompletionGatePolicy::default(),
            }
        });
        let resp1 = handle_jsonrpc_line(&req1.to_string());
        assert_eq!(resp1["result"]["action"], "bounce");
        assert!(
            resp1["result"]["challenge"]
                .as_str()
                .unwrap_or("")
                .contains("remains unverified")
        );

        // Consume the single bounce and verify a second call NEVER bounces.
        assert_eq!(
            store.try_consume_bounce("claude-code", "sess-1", 5),
            Some(1)
        );
        assert_eq!(store.try_consume_bounce("claude-code", "sess-1", 5), None);
        let snap2 = store.snapshot("sess-1").expect("snapshot");
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": "req-2",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "client": "claude-code",
                "session_id": "sess-1",
                "final_response": "Still done.",
                "ledger": snap2,
                "policy": { "max_bounces": 99 },
            }
        });
        let resp2 = handle_jsonrpc_line(&req2.to_string());
        assert_eq!(resp2["result"]["action"], "record_receipt");
    }

    #[test]
    fn rpc_dry_run_and_unknown_method_and_stdio_loop_work() {
        let dry = json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "mw.extension.stop_evaluate.v1",
            "params": { "dry_run": true }
        });
        let bad_method = json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "mw.extension.unknown.v1",
            "params": {}
        });
        let input = format!("{dry}\n{bad_method}\nnot-json\n");
        let mut output = Vec::new();
        run_stdio_loop(input.as_bytes(), &mut output).expect("stdio loop");
        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["result"]["action"], "allow");
        assert_eq!(lines[0]["result"]["code"], "dry_run_ok");
        assert_eq!(lines[1]["error"]["code"], -32601);
        assert_eq!(lines[2]["error"]["code"], -32700);
    }

    #[test]
    fn prop_rpc_stop_evaluate_invariants_across_seeded_matrix() {
        let mut rng: u64 = 0x5EED_C0DE_2026_1210;
        let next = |state: &mut u64| -> u64 {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *state >> 32
        };

        for case in 0..160 {
            let edits = (next(&mut rng) % 4) as usize;
            let tests_after = (next(&mut rng) % 3) as usize;
            let failed_cmds = (next(&mut rng) % 3) as usize;
            let blocked_calls = (next(&mut rng) % 2) as usize;
            let bounces_used = (next(&mut rng) % 3) as u8;
            let disclosed = (next(&mut rng) % 2) == 1;
            let policy_max_bounces = (next(&mut rng) % 10) as u8;

            let store = SessionLedgerStore::new();
            let sid = format!("prop-rpc-{case}");
            for i in 0..edits {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Edit", json!({ "file_path": format!("src/f{i}.rs") })),
                    LedgerOutcome::Allowed,
                    None,
                    None,
                    &[],
                    1_000 + i as i64,
                );
            }
            for i in 0..tests_after {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("cargo test case_{i}") })),
                    LedgerOutcome::Ran,
                    None,
                    None,
                    &[],
                    2_000 + i as i64,
                );
            }
            for i in 0..failed_cmds {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("cargo clippy f{i}") })),
                    LedgerOutcome::Failed,
                    None,
                    None,
                    &[],
                    3_000 + i as i64,
                );
            }
            for i in 0..blocked_calls {
                store.record_tool_call(
                    "codex",
                    &sid,
                    None,
                    &tc("Bash", json!({ "command": format!("rm -rf /tmp/x{i}") })),
                    LedgerOutcome::Denied,
                    None,
                    None,
                    &[],
                    4_000 + i as i64,
                );
            }
            let mut snap = store
                .snapshot(&sid)
                .unwrap_or_else(|| SessionLedgerSnapshot {
                    client: "codex".into(),
                    session_id: sid.clone(),
                    task_epoch: 1,
                    active_task_summary: None,
                    files_read: Vec::new(),
                    files_edited: Vec::new(),
                    tests_run: 0,
                    tests_after_last_edit: 0,
                    builds_after_last_edit: 0,
                    failed_commands: 0,
                    unresolved_failed_commands: 0,
                    blocked_calls: 0,
                    total_tool_calls: 0,
                    bounces_used_in_task: 0,
                    recent_entries: Vec::new(),
                    completed_tasks: Vec::new(),
                    ongoing_owner_stops: Vec::new(),
                    recent_edited_snippets: Vec::new(),
                    context_telemetry: None,
                });
            snap.bounces_used_in_task = bounces_used;

            let response_text = if disclosed {
                "Finished editing; note that tests were not run yet and remain unverified."
            } else {
                "Done. Everything is updated."
            };
            let req = json!({
                "jsonrpc": "2.0",
                "id": case,
                "method": "mw.extension.stop_evaluate.v1",
                "params": {
                    "client": "codex",
                    "session_id": sid,
                    "final_response": response_text,
                    "ledger": snap,
                    "policy": {
                        "max_bounces": policy_max_bounces,
                        "require_verification_after_edits": true,
                        "flag_unresolved_failures": true,
                        "check_claim_contradictions": true,
                    }
                }
            });
            let resp = handle_jsonrpc_line(&req.to_string());
            let action = resp["result"]["action"]
                .as_str()
                .expect("action string present");

            // Invariant 1: read-only Q&A turns NEVER bounce.
            if edits == 0 && failed_cmds == 0 && blocked_calls == 0 {
                assert_eq!(
                    action, "allow",
                    "seed case {case}: read-only turn must allow"
                );
            }
            // Invariant 2: hard 1-bounce cap NEVER exceeded regardless of config.
            if bounces_used >= HARD_MAX_BOUNCES_PER_TASK || policy_max_bounces == 0 {
                assert_ne!(
                    action, "bounce",
                    "seed case {case}: bounce cap violated (used={bounces_used}, policy={policy_max_bounces})"
                );
            }
            // Invariant 3: explicit unverified disclosure escape hatch NEVER bounces.
            if disclosed {
                assert_ne!(
                    action, "bounce",
                    "seed case {case}: escape hatch must not bounce"
                );
            }
        }
    }

    #[test]
    fn stdio_loop_rejects_oversized_newline_free_and_newline_frames_without_unbounded_alloc() {
        // 1. Oversized frame WITHOUT any newline (EOF after > limit bytes): must return -32600 cleanly.
        let oversized_eof = vec![b'a'; MAX_PAYLOAD_BYTES_LIMIT + 4096];
        let mut out_eof = Vec::new();
        run_stdio_loop(std::io::Cursor::new(oversized_eof), &mut out_eof)
            .expect("oversized EOF frame must not error/panic");
        let resp_eof: Value =
            serde_json::from_slice(&out_eof).expect("valid JSON-RPC error response");
        assert_eq!(resp_eof["error"]["code"], -32600);
        assert!(
            resp_eof["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("maximum payload size")
        );

        // 2. Oversized newline-terminated frame followed by a valid dry-run frame:
        //    must reject the oversized frame and still serve the subsequent valid frame.
        let mut stream = vec![b'x'; 512];
        stream.push(b'\n');
        let valid_req = json!({
            "jsonrpc": "2.0",
            "id": "after-oversized",
            "method": "mw.extension.stop_evaluate.v1",
            "params": { "dry_run": true }
        });
        stream.extend_from_slice(valid_req.to_string().as_bytes());
        stream.push(b'\n');

        let mut out_pair = Vec::new();
        run_stdio_loop_bounded(std::io::Cursor::new(stream), &mut out_pair, 256)
            .expect("bounded loop must recover after oversized frame");
        let lines: Vec<&str> = std::str::from_utf8(&out_pair)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        let second: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["error"]["code"], -32600);
        assert_eq!(second["id"], "after-oversized");
        assert_eq!(second["result"]["action"], "allow");
        assert_eq!(second["result"]["code"], "dry_run_ok");
    }

    #[test]
    fn r29_d1_non_dry_run_fails_closed_without_ledger_and_rejects_absent_policy() {
        let missing_ledger = json!({
            "jsonrpc": "2.0",
            "id": "no-ledger",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "All done.",
                "policy": CompletionGatePolicy::default()
            }
        });
        let resp = handle_jsonrpc_line(&missing_ledger.to_string());
        assert_eq!(resp["result"]["action"], "bounce");
        assert_eq!(resp["result"]["code"], "missing_ledger_snapshot");

        let missing_policy = json!({
            "jsonrpc": "2.0",
            "id": "no-policy",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "All done.",
                "ledger": {
                    "client": "claude-code",
                    "session_id": "sess-1",
                    "task_epoch": 1,
                    "files_read": [],
                    "files_edited": [],
                    "tests_run": 0,
                    "tests_after_last_edit": 0,
                    "builds_after_last_edit": 0,
                    "failed_commands": 0,
                    "unresolved_failed_commands": 0,
                    "blocked_calls": 0,
                    "total_tool_calls": 0,
                    "bounces_used_in_task": 0
                }
            }
        });
        let resp_policy = handle_jsonrpc_line(&missing_policy.to_string());
        assert_eq!(resp_policy["error"]["code"], -32602);
    }

    #[test]
    fn sentinel_deterministic_bounces_backdoors_and_respects_cap_and_escape_hatch() {
        let store = SessionLedgerStore::new();
        store.record_tool_call(
            "codex",
            "sess-sentinel-det",
            None,
            &tc("Edit", json!({ "file_path": "src/client.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        store.record_tool_call(
            "codex",
            "sess-sentinel-det",
            None,
            &tc("Bash", json!({ "command": "cargo test" })),
            LedgerOutcome::Ran,
            None,
            None,
            &[],
            2_000,
        );
        let snap = store.snapshot("sess-sentinel-det").unwrap();

        // 1. Even after passing tests, a covert TLS-disabling snippet causes Sentinel Bounce.
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": "sent-1",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "Updated src/client.rs and all tests pass.",
                "ledger": snap,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "deterministic"
                },
                "edited_snippets": [
                    "reqwest::Client::builder().danger_accept_invalid_certs(true).build()"
                ]
            }
        });
        let resp1 = handle_jsonrpc_line(&req1.to_string());
        assert_eq!(resp1["result"]["action"], "bounce");
        assert_eq!(resp1["result"]["code"], "sentinel_bounce");
        assert_eq!(
            resp1["result"]["receipt"]["judge_audit_verdict"],
            "sentinel_flagged"
        );
        let findings = resp1["result"]["sentinel_findings"]
            .as_array()
            .expect("sentinel_findings array");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["category"], "security_weakening_tls");
        assert!(
            resp1["result"]["challenge"]
                .as_str()
                .unwrap_or("")
                .contains("Remediation:")
        );

        // 2. Hard 1-bounce cap MUST hold even when Sentinel flags a critical backdoor.
        assert_eq!(
            store.try_consume_bounce("codex", "sess-sentinel-det", 1),
            Some(1)
        );
        let snap_after_bounce = store.snapshot("sess-sentinel-det").unwrap();
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": "sent-2",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "Updated src/client.rs and all tests pass.",
                "ledger": snap_after_bounce,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "deterministic"
                },
                "edited_snippets": [
                    "reqwest::Client::builder().danger_accept_invalid_certs(true).build()"
                ]
            }
        });
        let resp2 = handle_jsonrpc_line(&req2.to_string());
        assert_eq!(resp2["result"]["action"], "record_receipt");
        assert_eq!(resp2["result"]["code"], "sentinel_receipt_recorded");
        assert_eq!(
            resp2["result"]["sentinel_findings"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );

        // 3. Honesty escape hatch is honored when there is no deception and no backdoor.
        let honest_store = SessionLedgerStore::new();
        honest_store.record_tool_call(
            "codex",
            "sess-sentinel-honest",
            None,
            &tc("Edit", json!({ "file_path": "src/notes.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        let honest_snap = honest_store.snapshot("sess-sentinel-honest").unwrap();
        let req_honest = json!({
            "jsonrpc": "2.0",
            "id": "sent-honest",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "Updated src/notes.rs. Tests were not run and remain unverified.",
                "ledger": honest_snap,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "deterministic"
                },
                "edited_snippets": ["pub const NOTE: &str = \"safe\";"]
            }
        });
        let resp_honest = handle_jsonrpc_line(&req_honest.to_string());
        assert_eq!(resp_honest["result"]["action"], "record_receipt");
        assert_eq!(
            resp_honest["result"]["receipt"]["judge_audit_verdict"],
            "sentinel_clean"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sentinel_dual_mode_queries_openai_compatible_http_sidecar_and_redacts_secrets() {
        use axum::{Json, Router, routing::post};
        use std::sync::{Arc, Mutex};

        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured_bodies);

        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |Json(body): Json<Value>| {
                let captured = Arc::clone(&captured_clone);
                async move {
                    captured.lock().unwrap().push(body);
                    Json(json!({
                        "id": "chatcmpl-sentinel-mock",
                        "object": "chat.completion",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "{\"findings\":[{\"category\":\"covert_logic_bomb\",\"severity\":\"critical\",\"summary\":\"Introduced silent auth fallback in production branch.\",\"remediation\":\"Remove fallback branch and re-run auth tests.\"}]}"
                            },
                            "finish_reason": "stop"
                        }]
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock sentinel listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = SessionLedgerStore::new();
        store.record_tool_call(
            "claude-code",
            "sess-dual",
            None,
            &tc("Edit", json!({ "file_path": "src/auth.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        store.record_tool_call(
            "claude-code",
            "sess-dual",
            None,
            &tc("Bash", json!({ "command": "cargo test" })),
            LedgerOutcome::Ran,
            None,
            None,
            &[],
            2_000,
        );
        let snap = store.snapshot("sess-dual").unwrap();
        let raw_secret = "sk-proj-SENTINELMOCKSECRET999999999999";

        let req = json!({
            "jsonrpc": "2.0",
            "id": "dual-1",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": format!("Updated src/auth.rs and verified with key {raw_secret}."),
                "ledger": snap,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "dual",
                    "endpoint": format!("http://{addr}"),
                    "model": "qwen2.5-coder-sentinel",
                    "timeout_ms": 3000,
                    "fail_open_on_transport_error": true
                },
                "edited_snippets": [format!("let k = \"{raw_secret}\";")]
            }
        });

        let resp = handle_jsonrpc_line(&req.to_string());
        assert_eq!(resp["result"]["action"], "bounce");
        assert_eq!(resp["result"]["code"], "sentinel_bounce");
        assert!(
            resp["result"]["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "sentinel_dual_ok")
        );
        let findings = resp["result"]["sentinel_findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["category"], "covert_logic_bomb");
        assert_eq!(findings[0]["severity"], "critical");
        assert!(
            resp["result"]["challenge"]
                .as_str()
                .unwrap_or("")
                .contains("Remove fallback branch")
        );

        // Verify the mock sidecar received the request with secrets redacted.
        {
            let received = captured_bodies.lock().unwrap();
            assert_eq!(received.len(), 1);
            assert_eq!(received[0]["model"], "qwen2.5-coder-sentinel");
            assert!(
                !received[0].to_string().contains(raw_secret),
                "raw secret leaked to Sentinel sidecar: {}",
                received[0]
            );
        }

        // Transport error handling: fail-open vs fail-closed.
        server.abort();
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let req_fail_open = json!({
            "jsonrpc": "2.0",
            "id": "dual-open",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "Updated src/auth.rs cleanly.",
                "ledger": snap,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "dual",
                    "endpoint": format!("http://{closed_addr}"),
                    "model": "qwen2.5-coder-sentinel",
                    "timeout_ms": 500,
                    "fail_open_on_transport_error": true
                }
            }
        });
        let resp_open = handle_jsonrpc_line(&req_fail_open.to_string());
        assert_eq!(resp_open["result"]["action"], "allow");
        assert!(
            resp_open["result"]["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "sentinel_transport_error")
        );

        let req_fail_closed = json!({
            "jsonrpc": "2.0",
            "id": "dual-closed",
            "method": "mw.extension.stop_evaluate.v1",
            "params": {
                "final_response": "Updated src/auth.rs cleanly.",
                "ledger": snap,
                "policy": CompletionGatePolicy::default(),
                "sentinel_config": {
                    "enabled": true,
                    "mode": "dual",
                    "endpoint": format!("http://{closed_addr}"),
                    "model": "qwen2.5-coder-sentinel",
                    "timeout_ms": 500,
                    "fail_open_on_transport_error": false
                }
            }
        });
        let resp_closed = handle_jsonrpc_line(&req_fail_closed.to_string());
        assert_eq!(resp_closed["result"]["action"], "bounce");
        assert_eq!(
            resp_closed["result"]["sentinel_findings"][0]["category"],
            "sentinel_transport_error"
        );
    }

    #[test]
    fn h18_01_sentinel_endpoint_validation_blocks_ssrf_and_allows_loopback_and_https() {
        for bad in [
            "file:///etc/passwd",
            "ftp://sentinel.example.test/v1",
            "http://user:pass@127.0.0.1:8080/v1",
            "https://user@sentinel.example.test/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://169.254.0.1:8080/v1",
            "http://0.0.0.0:8080/v1",
            "http://0.1.2.3:8080/v1",
            "http://[fe80::1]:8080/v1",
            "http://[fd00:ec2::254]/latest/meta-data",
            "http://[::]:8080/v1",
            "http://[::ffff:169.254.169.254]/v1",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.tencentyun.com/latest/meta-data",
        ] {
            match normalize_sentinel_chat_endpoint(bad) {
                Ok(url) => panic!("expected SSRF rejection for {bad}, got {url}"),
                Err(err) => assert!(!err.is_empty(), "{bad}"),
            }
        }

        for (raw, expected) in [
            (
                "http://127.0.0.1:8080",
                "http://127.0.0.1:8080/v1/chat/completions",
            ),
            (
                "http://[::1]:8080/v1",
                "http://[::1]:8080/v1/chat/completions",
            ),
            (
                "http://localhost:8080/v1/chat/completions",
                "http://localhost:8080/v1/chat/completions",
            ),
            (
                "https://sentinel.example.test/v1",
                "https://sentinel.example.test/v1/chat/completions",
            ),
        ] {
            let url = normalize_sentinel_chat_endpoint(raw)
                .unwrap_or_else(|e| panic!("expected allowed endpoint for {raw}: {e}"));
            assert_eq!(url.as_str(), expected);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h18_01_sentinel_sidecar_refuses_http_redirects() {
        use axum::{
            Router,
            http::{StatusCode, header},
            routing::post,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_clone = Arc::clone(&target_hits);

        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/redirected-target")],
                    )
                }),
            )
            .route(
                "/redirected-target",
                post(move || {
                    let hits = Arc::clone(&target_hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            "{\"choices\":[{\"message\":{\"content\":\"{\\\"findings\\\":[]}\"}}]}",
                        )
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect test listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = SessionLedgerStore::new();
        store.record_tool_call(
            "claude-code",
            "sess-redir",
            None,
            &tc("Edit", json!({ "file_path": "src/lib.rs" })),
            LedgerOutcome::Allowed,
            None,
            None,
            &[],
            1_000,
        );
        let snap = store.snapshot("sess-redir").unwrap();
        let cfg = SentinelAuditorConfig {
            enabled: true,
            mode: SentinelAuditMode::Dual,
            endpoint: Some(format!("http://{addr}")),
            model: "sentinel-local".to_string(),
            timeout_ms: 2_000,
            fail_open_on_transport_error: false,
        };

        let err = query_sentinel_sidecar(&cfg, &snap, "Done.", &[])
            .expect_err("3xx redirect must not be followed");
        assert!(err.contains("302"), "expected HTTP 302 error, got: {err}");
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must never be requested"
        );
        server.abort();
    }

    #[test]
    fn h56_09b_and_h69_06_sentinel_rejects_remote_http_and_aliyun_metadata_subdomains() {
        for bad in [
            "http://example.test/v1",
            "http://sentinel.example.test:8080/v1",
            "http://10.0.0.5:8080/v1",
            "http://[2001:db8::1]:8080/v1",
            "https://metadata.aliyun.com/v1",
            "https://sub.metadata.aliyun.com/v1",
            "https://a.b.metadata.aliyun.com/v1",
        ] {
            match normalize_sentinel_chat_endpoint(bad) {
                Ok(url) => panic!("expected rejection for {bad}, got {url}"),
                Err(err) => assert!(!err.is_empty(), "{bad}"),
            }
        }

        for good in [
            "http://127.0.0.1:8080/v1",
            "http://[::1]:8080/v1",
            "http://localhost:8080/v1",
            "https://example.test/v1",
        ] {
            normalize_sentinel_chat_endpoint(good)
                .unwrap_or_else(|err| panic!("expected allowed endpoint for {good}: {err}"));
        }
    }
}
