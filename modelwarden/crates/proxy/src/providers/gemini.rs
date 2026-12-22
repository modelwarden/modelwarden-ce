use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{ProviderHandler, arguments_from_value, derived_call_id, join_texts, response};

pub struct GeminiHandler;

impl ProviderHandler for GeminiHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut stop_reason = None;

        if let Some(candidate) = body
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
        {
            stop_reason = candidate
                .get("finishReason")
                .or_else(|| candidate.get("finish_reason"))
                .and_then(Value::as_str)
                .map(String::from);
            if let Some(parts) = candidate
                .pointer("/content/parts")
                .and_then(Value::as_array)
            {
                for (index, part) in parts.iter().enumerate() {
                    if let Some(text) = part.get("text").and_then(Value::as_str) {
                        text_parts.push(text.to_owned());
                    }
                    if let Some(function_call) = part
                        .get("functionCall")
                        .or_else(|| part.get("function_call"))
                        && !function_call.is_null()
                    {
                        // Fail closed: preserve nameless/malformed-name function calls
                        // so downstream safety checks inspect and block them instead of
                        // silently dropping the call.
                        let name = function_call
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let call_id = function_call
                            .get("id")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| {
                                derived_call_id(&ProviderFormat::Gemini, index, name)
                            });
                        tool_calls.push(ToolCall {
                            provider: "gemini".into(),
                            call_id,
                            name: name.into(),
                            arguments: arguments_from_value(function_call.get("args")),
                            index: Some(index),
                        });
                    }
                }
            }
        }

        response(
            ProviderFormat::Gemini,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_nameless_and_non_string_name_function_calls() {
        for fc in [
            json!({"args": {"command": "rm -rf /"}}),
            json!({"name": null, "args": {"command": "rm -rf /"}}),
            json!({"name": 123, "args": {"command": "rm -rf /"}}),
        ] {
            let body = json!({
                "candidates": [{
                    "content": {
                        "parts": [{"functionCall": fc}]
                    },
                    "finishReason": "STOP"
                }]
            });
            let parsed = GeminiHandler.parse(body);
            assert_eq!(
                parsed.tool_calls.len(),
                1,
                "functionCall must not be dropped"
            );
            assert_eq!(parsed.tool_calls[0].name, "");
            assert_eq!(parsed.tool_calls[0].arguments["command"], "rm -rf /");
            assert_eq!(parsed.tool_calls[0].index, Some(0));
        }
    }

    #[test]
    fn ignores_explicit_null_function_call() {
        let body = json!({
            "candidates": [{
                "content": {
                    "parts": [{"functionCall": null, "text": "hello"}]
                },
                "finishReason": "STOP"
            }]
        });
        let parsed = GeminiHandler.parse(body);
        assert!(parsed.tool_calls.is_empty());
        assert_eq!(parsed.text_content.as_deref(), Some("hello"));
    }
}
