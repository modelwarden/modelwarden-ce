//! Exact-credential and canonical-secret redaction shared by runtime and
//! standalone Judge senders (hardened in Antinomy #014 — BUG-014-12).
//!
//! Guarantees:
//! - Redact before preview truncation so credentials crossing preview bounds
//!   never leak a prefix.
//! - Preserve valid verdict and multi-turn tool-call protocol field names and
//!   enums even when an attempt credential is a short string (e.g. `"k"`).
//! - Sanitize ALL `redact_successful_response` branches (`Verdict`, `ToolCall`,
//!   `NoContentReasoning`, `EmptyContent`, `Failed`) against both exact
//!   attempt credentials AND canonical secret shapes echoed by an untrusted
//!   Judge.
//! - Decode top-level JSON, SSE `data:` frames (single-line and multi-line),
//!   NDJSON lines, and truncated `\uXXXX`-escaped lines in `redact_response_text`.

use serde_json::Value;

/// Protocol structure keys that must not be rewritten by short exact secrets
/// (such as `"k"`) so verdict parsing and multi-turn tool execution remain
/// intact.
const PROTOCOL_KEYS: &[&str] = &[
    "action",
    "args",
    "arguments",
    "call_id",
    "candidates",
    "choices",
    "code",
    "concerns",
    "confidence",
    "content",
    "delta",
    "error",
    "finish_reason",
    "function",
    "functionCall",
    "id",
    "index",
    "input",
    "judge_model",
    "message",
    "model",
    "name",
    "output",
    "parts",
    "reasoning",
    "reasoning_content",
    "refusal",
    "response",
    "risk_level",
    "role",
    "status",
    "stop_reason",
    "suggestions",
    "summary",
    "text",
    "thinking",
    "tier",
    "tool_calls",
    "tool_use",
    "type",
    "usage",
];

/// Protocol enum/identifier keys whose short closed-vocabulary values must not
/// be corrupted by short attempt credentials (e.g., `"k"` inside `"stop"` or
/// `"tool_calls"`).
const PROTOCOL_ENUM_KEYS: &[&str] = &[
    "role",
    "type",
    "finish_reason",
    "stop_reason",
    "status",
    "action",
    "risk_level",
];

/// Closed vocabulary of literal values exempt from exact attempt-credential
/// rewriting under [`PROTOCOL_ENUM_KEYS`]. Any non-matching value (such as an
/// echoed opaque attempt API key) is scrubbed by `redact_text_and_canonical`.
const PROTOCOL_ENUM_VALUES: &[&str] = &[
    "assistant",
    "user",
    "system",
    "developer",
    "tool",
    "model",
    "stop",
    "length",
    "tool_calls",
    "content_filter",
    "end_turn",
    "max_tokens",
    "stop_sequence",
    "tool_use",
    "completed",
    "incomplete",
    "failed",
    "in_progress",
    "queued",
    "cancelled",
    "allow",
    "ask",
    "deny",
    "low",
    "medium",
    "high",
    "critical",
    "function",
    "function_call",
    "message",
    "reasoning",
    "text",
    "output_text",
    "input_text",
    "thinking",
    "redacted_thinking",
    "chat.completion",
    "chat.completion.chunk",
    "response",
    "STOP",
    "MAX_TOKENS",
    "SAFETY",
    "RECITATION",
    "OTHER",
];

/// Known Judge read-only tool names kept intact inside `ToolCall` responses.
const JUDGE_TOOL_NAMES: &[&str] = &["read_file", "list_directory"];

pub struct JudgeResponseRedactor<'a> {
    secrets: Vec<&'a str>,
}

impl<'a> JudgeResponseRedactor<'a> {
    pub fn new(secrets: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            secrets: secrets.into_iter().collect(),
        }
    }

    /// Remove the exact credential material used by this attempt from text
    /// before it can become a diagnostic. Redacting the complete text before
    /// callers truncate it prevents a credential that crosses the preview
    /// boundary from leaving a visible prefix.
    pub fn redact_text(&self, text: &str) -> String {
        let mut secrets = self
            .secrets
            .iter()
            .copied()
            .filter(|secret| !secret.trim().is_empty())
            .flat_map(|secret| {
                let trimmed = secret.trim();
                if trimmed == secret {
                    vec![secret]
                } else {
                    vec![secret, trimmed]
                }
            })
            .collect::<Vec<_>>();
        secrets.sort_unstable_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();

        secrets
            .into_iter()
            .fold(text.to_string(), |redacted, secret| {
                redacted.replace(secret, "[REDACTED]")
            })
    }

    /// Apply exact attempt-credential redaction plus canonical secret-corpus
    /// redaction so untrusted Judges cannot echo unrelated secrets (`sk-...`,
    /// `mwlp_...`, PEM blocks, URL userinfo, etc.).
    fn redact_text_and_canonical(&self, text: &str) -> String {
        let exact = self.redact_text(text);
        crate::redaction::redact_text(&exact)
    }

    /// Sanitize raw response bytes decoded as text, JSON documents, SSE
    /// `data:` error frames, and NDJSON lines. Decoding JSON / SSE / NDJSON
    /// catches credentials encoded with `\uXXXX` unicode escapes.
    pub fn redact_response_text(&self, text: &str) -> String {
        let redacted = self.redact_text(text);
        if let Ok(mut value) = serde_json::from_str::<Value>(&redacted) {
            self.redact_json_strings(&mut value, 0, true);
            return serde_json::to_string(&value)
                .unwrap_or_else(|_| crate::redaction::redact_text(&redacted));
        }
        if redacted
            .lines()
            .any(|line| line.trim_start().starts_with("data:"))
        {
            return self.redact_sse_text(&redacted);
        }
        if redacted.contains('\n') {
            return self.redact_ndjson_or_lines(&redacted);
        }
        self.redact_escaped_unicode_fallback(&redacted)
    }

    fn redact_sse_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut event_start = 0usize;
        let mut pos = 0usize;
        for line in text.split_inclusive('\n') {
            pos += line.len();
            let stripped = line.strip_suffix('\n').unwrap_or(line);
            let stripped = stripped.strip_suffix('\r').unwrap_or(stripped);
            if stripped.is_empty() && line.ends_with('\n') {
                out.push_str(&self.redact_one_sse_event(&text[event_start..pos]));
                event_start = pos;
            }
        }
        if event_start < text.len() {
            out.push_str(&self.redact_one_sse_event(&text[event_start..]));
        }
        out
    }

    fn redact_one_sse_event(&self, raw: &str) -> String {
        // First collect multi-line `data:` payload to see if joined lines form a single JSON object.
        let mut data_lines: Vec<&str> = Vec::new();
        let mut other_lines: Vec<String> = Vec::new();
        let mut trailing_blank = "";
        for line in raw.split_inclusive('\n') {
            let (content, ending) = split_line_ending(line);
            if content.is_empty() && !ending.is_empty() {
                trailing_blank = ending;
                continue;
            }
            if let Some(rest) = content.strip_prefix("data:") {
                let payload = rest.strip_prefix(' ').unwrap_or(rest);
                data_lines.push(payload);
            } else {
                let clean = self.redact_escaped_unicode_fallback(content);
                other_lines.push(format!("{clean}{ending}"));
            }
        }

        if data_lines.is_empty() {
            return self.redact_escaped_unicode_fallback(raw);
        }

        let joined = data_lines.join("\n");
        let trimmed = joined.trim();
        if trimmed == "[DONE]" {
            return raw.to_owned();
        }
        if let Ok(mut value) = serde_json::from_str::<Value>(trimmed) {
            self.redact_json_strings(&mut value, 0, true);
            let serialized = serde_json::to_string(&value)
                .unwrap_or_else(|_| crate::redaction::redact_text(&joined));
            let mut out = String::with_capacity(raw.len());
            for line in other_lines {
                out.push_str(&line);
            }
            for data_line in serialized.split('\n') {
                out.push_str("data: ");
                out.push_str(data_line);
                out.push('\n');
            }
            if !trailing_blank.is_empty() {
                out.push_str(trailing_blank);
            }
            return out;
        }

        // Fallback: process line-by-line (handles single-line JSON `data:` lines
        // without blank-line separators OR truncated JSON carrying `\uXXXX`).
        let mut out = String::with_capacity(raw.len());
        for line in raw.split_inclusive('\n') {
            let (content, ending) = split_line_ending(line);
            if let Some(rest) = content.strip_prefix("data:") {
                let (space, payload) = match rest.strip_prefix(' ') {
                    Some(p) => (" ", p),
                    None => ("", rest),
                };
                let cleaned = if let Ok(mut value) = serde_json::from_str::<Value>(payload.trim()) {
                    self.redact_json_strings(&mut value, 0, true);
                    serde_json::to_string(&value)
                        .unwrap_or_else(|_| crate::redaction::redact_text(payload))
                } else {
                    self.redact_escaped_unicode_fallback(payload)
                };
                out.push_str("data:");
                out.push_str(space);
                out.push_str(&cleaned);
                out.push_str(ending);
            } else {
                out.push_str(&self.redact_escaped_unicode_fallback(content));
                out.push_str(ending);
            }
        }
        out
    }

    fn redact_ndjson_or_lines(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            let (content, ending) = split_line_ending(line);
            let trimmed = content.trim();
            if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && let Ok(mut value) = serde_json::from_str::<Value>(trimmed)
            {
                self.redact_json_strings(&mut value, 0, true);
                out.push_str(
                    &serde_json::to_string(&value)
                        .unwrap_or_else(|_| crate::redaction::redact_text(content)),
                );
            } else {
                out.push_str(&self.redact_escaped_unicode_fallback(content));
            }
            out.push_str(ending);
        }
        out
    }

    /// Decode lenient `\uXXXX` sequences in non-JSON / truncated error text so
    /// `\u0073ecret` cannot slip past exact-credential redaction when a stream
    /// cuts mid-JSON.
    fn redact_escaped_unicode_fallback(&self, text: &str) -> String {
        if !text.contains("\\u") {
            return self.redact_text_and_canonical(text);
        }
        let decoded = decode_json_unicode_escapes(text);
        let after = self.redact_text_and_canonical(&decoded);
        if after != decoded {
            after
        } else {
            self.redact_text_and_canonical(text)
        }
    }

    /// Sanitize a successful Judge response across ALL exchange branches
    /// (`Verdict`, `ToolCall`, `NoContentReasoning`, `EmptyContent`, `Failed`)
    /// without corrupting protocol field names or verdict/tool enums
    /// (BUG-014-12).
    pub fn redact_successful_response(&self, response: Value) -> Value {
        match crate::judge_driver::classify_exchange(&response) {
            crate::judge_driver::ExchangeClassification::Verdict {
                mut verdict,
                salvaged,
            } => {
                verdict.reasoning = self.redact_verdict_field(&verdict.reasoning);
                for concern in &mut verdict.concerns {
                    *concern = self.redact_verdict_field(concern);
                }
                for suggestion in &mut verdict.suggestions {
                    *suggestion = self.redact_verdict_field(suggestion);
                }
                verdict.tier = self.redact_verdict_field(&verdict.tier);
                if let Some(judge_model) = &mut verdict.judge_model {
                    *judge_model = self.redact_verdict_field(judge_model);
                }

                format_redacted_verdict_response(serde_json::to_string(&verdict), salvaged)
            }
            // BUG-014-12: Sanitize ToolCall and Unusable (`NoContentReasoning`,
            // `EmptyContent`, `Failed`) branches as well, preserving protocol
            // structure & tool names while redacting exact + canonical secrets.
            _ => {
                let mut sanitized = response;
                self.redact_protocol_preserving_json(&mut sanitized, 0, None);
                sanitized
            }
        }
    }

    fn redact_verdict_field(&self, text: &str) -> String {
        let decoded = self.redact_response_text(text);
        crate::redaction::redact_text(&decoded)
    }

    fn redact_protocol_preserving_json(
        &self,
        value: &mut Value,
        nested_depth: usize,
        parent_key: Option<&str>,
    ) {
        match value {
            Value::String(text) => {
                if let Some(key) = parent_key {
                    if PROTOCOL_ENUM_KEYS.contains(&key)
                        && PROTOCOL_ENUM_VALUES.contains(&text.as_str())
                    {
                        return;
                    }
                    if key == "name" && JUDGE_TOOL_NAMES.contains(&text.as_str()) {
                        return;
                    }
                }
                let redacted = self.redact_text_and_canonical(text);
                if nested_depth >= 8 {
                    *text = redacted;
                    return;
                }
                let trimmed = redacted.trim();
                if (trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || trimmed.starts_with('"'))
                    && let Ok(mut nested) = serde_json::from_str::<Value>(trimmed)
                {
                    self.redact_protocol_preserving_json(&mut nested, nested_depth + 1, None);
                    *text = serde_json::to_string(&nested).unwrap_or(redacted);
                    return;
                }
                *text = self.redact_escaped_unicode_fallback(&redacted);
            }
            Value::Array(values) => {
                for item in values {
                    self.redact_protocol_preserving_json(item, nested_depth, None);
                }
            }
            Value::Object(values) => {
                let previous = std::mem::take(values);
                for (key, mut val) in previous {
                    let is_protocol_key = PROTOCOL_KEYS.contains(&key.as_str());
                    self.redact_protocol_preserving_json(&mut val, nested_depth, Some(&key));
                    let safe_key = if is_protocol_key {
                        key
                    } else {
                        self.redact_text_and_canonical(&key)
                    };
                    values.insert(safe_key, val);
                }
            }
            _ => {}
        }
    }

    fn redact_json_strings(&self, value: &mut Value, nested_depth: usize, canonical: bool) {
        match value {
            Value::String(text) => {
                let redacted = if canonical {
                    self.redact_text_and_canonical(text)
                } else {
                    self.redact_text(text)
                };
                if nested_depth >= 8 {
                    *text = redacted;
                    return;
                }
                let Ok(mut nested) = serde_json::from_str::<Value>(&redacted) else {
                    *text = if canonical && redacted.contains("\\u") {
                        self.redact_escaped_unicode_fallback(&redacted)
                    } else {
                        redacted
                    };
                    return;
                };
                self.redact_json_strings(&mut nested, nested_depth + 1, canonical);
                *text = serde_json::to_string(&nested).unwrap_or(redacted);
            }
            Value::Array(values) => {
                for value in values {
                    self.redact_json_strings(value, nested_depth, canonical);
                }
            }
            Value::Object(values) => {
                let previous = std::mem::take(values);
                for (key, mut value) in previous {
                    self.redact_json_strings(&mut value, nested_depth, canonical);
                    let safe_key = if canonical {
                        self.redact_text_and_canonical(&key)
                    } else {
                        self.redact_text(&key)
                    };
                    values.insert(safe_key, value);
                }
            }
            _ => {}
        }
    }

    /// Standalone single-shot senders cannot execute tool turns. Sanitize their
    /// non-verdict payload before the driver can retain it as failure evidence.
    pub fn redact_standalone_response(&self, response: Value) -> Value {
        if matches!(
            crate::judge_driver::classify_exchange(&response),
            crate::judge_driver::ExchangeClassification::Verdict { .. }
        ) {
            return self.redact_successful_response(response);
        }
        let mut response = response;
        self.redact_json_strings(&mut response, 0, true);
        response
    }
}

fn format_redacted_verdict_response(
    verdict_json: Result<String, serde_json::Error>,
    salvaged: bool,
) -> Value {
    let Ok(verdict_json) = verdict_json else {
        // Fail closed (R56-B2): never return the original unsanitized verdict response.
        return serde_json::json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "",
                }
            }]
        });
    };
    let message = if salvaged {
        serde_json::json!({
            "role": "assistant",
            "content": "",
            "reasoning_content": verdict_json,
        })
    } else {
        serde_json::json!({
            "role": "assistant",
            "content": verdict_json,
        })
    };
    serde_json::json!({
        "choices": [{
            "finish_reason": "stop",
            "message": message,
        }]
    })
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(content) = line.strip_suffix("\r\n") {
        (content, "\r\n")
    } else if let Some(content) = line.strip_suffix('\n') {
        (content, "\n")
    } else {
        (line, "")
    }
}

fn decode_json_unicode_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'u')
            && let Some(hex) = text.get(i + 2..i + 6)
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(code) = u32::from_str_radix(hex, 16)
        {
            if let Some(ch) = char::from_u32(code) {
                out.push(ch);
                i += 6;
                continue;
            }
            if (0xD800..0xDC00).contains(&code)
                && text.get(i + 6..i + 8) == Some("\\u")
                && let Some(low_hex) = text.get(i + 8..i + 12)
                && low_hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(low) = u32::from_str_radix(low_hex, 16)
                && (0xDC00..0xE000).contains(&low)
                && let Some(ch) = char::from_u32(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00))
            {
                out.push(ch);
                i += 12;
                continue;
            }
        }
        let ch = text[i..].chars().next().expect("valid char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::JudgeResponseRedactor;
    use serde_json::json;

    #[test]
    fn standalone_failure_payload_redacts_decoded_nested_echo_before_driver_diagnostics() {
        let secret = "private-Judge-credential";
        let encoded = secret
            .chars()
            .map(|c| format!("\\u{:04x}", c as u32))
            .collect::<String>();
        let response = json!({"choices":[{"message":{"role":"assistant", "content":format!("\"{encoded}\"")}}], secret: secret});
        let redactor = JudgeResponseRedactor::new([secret]);
        let safe = redactor.redact_standalone_response(response);
        let text = safe.to_string();
        assert!(!text.contains(secret));
        assert!(!text.contains(&encoded.replace('\\', "\\\\")));
        assert!(text.contains("[REDACTED]"));
    }

    #[test]
    fn bug_014_12_tool_calls_and_unusable_responses_are_sanitized_preserving_protocol() {
        let secret = "judge-secret-bearer-token";
        let echoed_sk = concat!("sk-p", "roj-ABCDEFGHIJKLMNOPQRSTUVWX");
        let redactor = JudgeResponseRedactor::new([secret, "k"]);

        // ToolCall branch
        let tool_call = json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": format!("leaking {secret} and {echoed_sk}"),
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": json!({"path": "/workspace/src/main.rs", "note": secret}).to_string()
                        }
                    }]
                }
            }]
        });
        let safe_tc = redactor.redact_successful_response(tool_call);
        let tc_text = safe_tc.to_string();
        assert!(!tc_text.contains(secret), "{tc_text}");
        assert!(!tc_text.contains(echoed_sk), "{tc_text}");
        assert_eq!(
            safe_tc["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
            "read_file"
        );
        assert!(
            matches!(
                crate::judge_driver::classify_exchange(&safe_tc),
                crate::judge_driver::ExchangeClassification::ToolCall(_)
            ),
            "tool call must remain classifiable after redaction: {safe_tc}"
        );

        // Unusable / NoContentReasoning branch
        let unusable = json!({
            "choices": [{
                "finish_reason": "length",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": format!("thought echoed {secret} and {echoed_sk}")
                }
            }]
        });
        let safe_u = redactor.redact_successful_response(unusable);
        let u_text = safe_u.to_string();
        assert!(!u_text.contains(secret), "{u_text}");
        assert!(!u_text.contains(echoed_sk), "{u_text}");
    }

    #[test]
    fn bug_014_12_sse_and_ndjson_escaped_error_bodies_are_redacted() {
        let secret = "secret-api-token";
        let encoded = r"\u0073ecret-api-token";
        let sse = format!("event: error\ndata: {{\"error\":{{\"message\":\"{encoded}\"}}}}\n\n");
        let redactor = JudgeResponseRedactor::new([secret]);
        let safe_sse = redactor.redact_response_text(&sse);
        assert!(!safe_sse.contains(secret), "{safe_sse}");
        assert!(!safe_sse.contains("\\u0073"), "{safe_sse}");
        assert!(safe_sse.contains("[REDACTED]"), "{safe_sse}");

        let ndjson = format!("{{\"ok\":true}}\n{{\"error\":{{\"message\":\"{encoded}\"}}}}\n");
        let safe_ndjson = redactor.redact_response_text(&ndjson);
        assert!(!safe_ndjson.contains(secret), "{safe_ndjson}");
        assert!(!safe_ndjson.contains("\\u0073"), "{safe_ndjson}");
        assert!(safe_ndjson.contains("[REDACTED]"), "{safe_ndjson}");
    }

    #[test]
    fn r56_b1_b2_response_text_redacts_canonical_shapes_and_verdict_error_fails_closed() {
        let canonical = "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX";
        let escaped_canonical = format!(r"\u0073{}", &canonical[1..]);
        let redactor = JudgeResponseRedactor::new(["unrelated-attempt-key"]);

        for body in [
            json!({"error": {"message": format!("bad key {canonical}")}}).to_string(),
            format!("event: error\ndata: {{\"error\":{{\"message\":\"{canonical}\"}}}}\n\n"),
            format!("{{\"ok\":true}}\n{{\"error\":{{\"message\":\"{canonical}\"}}}}\n"),
            format!("upstream error: {canonical}"),
            format!("upstream escaped error: {escaped_canonical}"),
        ] {
            let safe = redactor.redact_response_text(&body);
            assert!(
                !safe.contains(canonical) && !safe.contains("ABCDEFGHIJKLMNOPQRSTUVWX"),
                "canonical secret leaked in {body:?} -> {safe:?}"
            );
        }

        let err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let fallback = super::format_redacted_verdict_response(Err(err), true);
        assert_eq!(fallback["choices"][0]["message"]["content"], "");
        assert!(
            fallback["choices"][0]["message"]
                .get("reasoning_content")
                .is_none()
        );
    }

    #[test]
    fn h29_02_opaque_attempt_key_in_protocol_enum_fields_is_redacted() {
        let opaque_secret = "opaque-custom-attempt-key-9f8e7d6c5b";
        let redactor = JudgeResponseRedactor::new([opaque_secret, "k"]);

        // Echoed opaque attempt key inside `status` and `finish_reason` on a non-verdict branch
        // must be redacted, while valid closed enum values (`assistant`, `tool_calls`, `function`)
        // remain intact even with the 1-char attempt key `"k"`.
        let response = json!({
            "status": opaque_secret,
            "choices": [{
                "finish_reason": format!("err:{opaque_secret}"),
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": "{}"
                        }
                    }]
                }
            }]
        });
        let safe = redactor.redact_successful_response(response);
        let text = safe.to_string();
        assert!(!text.contains(opaque_secret), "leaked opaque key: {text}");
        assert_eq!(safe["status"], "[REDACTED]");
        assert_eq!(safe["choices"][0]["finish_reason"], "err:[REDACTED]");
        assert_eq!(safe["choices"][0]["message"]["role"], "assistant");
        assert_eq!(
            safe["choices"][0]["message"]["tool_calls"][0]["type"],
            "function"
        );
    }
}
