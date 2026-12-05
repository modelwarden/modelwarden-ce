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
                        && let Some(name) = function_call.get("name").and_then(Value::as_str)
                    {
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
