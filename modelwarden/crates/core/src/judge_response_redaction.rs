//! Exact-credential redaction shared by runtime and standalone Judge senders.
//! Redact before preview truncation and preserve valid verdict protocol fields.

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

    /// Sanitize both raw response bytes decoded as text and JSON string
    /// values. The second pass catches credentials represented with JSON
    /// unicode escapes, which are not byte-equal until JSON decoding.
    pub fn redact_response_text(&self, text: &str) -> String {
        let redacted = self.redact_text(text);
        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&redacted) else {
            return redacted;
        };
        self.redact_json_strings(&mut value, 0);
        serde_json::to_string(&value).unwrap_or(redacted)
    }

    /// Sanitize a successful response without applying credential replacement
    /// to protocol field names or verdict enums. A short credential such as
    /// `k` can occur inside `risk_level`; replacing it in the raw JSON would
    /// turn a valid verdict into a parse failure.
    ///
    /// Only a response already classified as a verdict is reconstructed.
    /// Tool turns and unusable/prose responses remain private to the attempt
    /// driver and are returned unchanged for their existing classification.
    pub fn redact_successful_response(&self, response: serde_json::Value) -> serde_json::Value {
        let crate::judge_driver::ExchangeClassification::Verdict {
            mut verdict,
            salvaged,
        } = crate::judge_driver::classify_exchange(&response)
        else {
            return response;
        };

        verdict.reasoning = self.redact_response_text(&verdict.reasoning);
        for concern in &mut verdict.concerns {
            *concern = self.redact_response_text(concern);
        }
        for suggestion in &mut verdict.suggestions {
            *suggestion = self.redact_response_text(suggestion);
        }
        verdict.tier = self.redact_response_text(&verdict.tier);
        if let Some(judge_model) = &mut verdict.judge_model {
            *judge_model = self.redact_response_text(judge_model);
        }

        let Ok(verdict_json) = serde_json::to_string(&verdict) else {
            return response;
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

    fn redact_json_strings(&self, value: &mut serde_json::Value, nested_depth: usize) {
        match value {
            serde_json::Value::String(text) => {
                let redacted = self.redact_text(text);
                if nested_depth >= 8 {
                    *text = redacted;
                    return;
                }
                let Ok(mut nested) = serde_json::from_str::<serde_json::Value>(&redacted) else {
                    *text = redacted;
                    return;
                };
                self.redact_json_strings(&mut nested, nested_depth + 1);
                *text = serde_json::to_string(&nested).unwrap_or(redacted);
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    self.redact_json_strings(value, nested_depth);
                }
            }
            serde_json::Value::Object(values) => {
                let previous = std::mem::take(values);
                for (key, mut value) in previous {
                    self.redact_json_strings(&mut value, nested_depth);
                    values.insert(self.redact_text(&key), value);
                }
            }
            _ => {}
        }
    }
    /// Standalone single-shot senders cannot execute tool turns. Sanitize their
    /// non-verdict payload before the driver can retain it as failure evidence.
    pub fn redact_standalone_response(&self, response: serde_json::Value) -> serde_json::Value {
        if matches!(
            crate::judge_driver::classify_exchange(&response),
            crate::judge_driver::ExchangeClassification::Verdict { .. }
        ) {
            return self.redact_successful_response(response);
        }
        let mut response = response;
        self.redact_json_strings(&mut response, 0);
        response
    }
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
}
