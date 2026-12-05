use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{ProviderHandler, arguments_from_value, derived_call_id, join_texts, response};

pub struct OllamaHandler;

impl ProviderHandler for OllamaHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();

        if let Some(content) = body.pointer("/message/content").and_then(Value::as_str) {
            text_parts.push(content.to_owned());
        }

        if let Some(calls) = body
            .pointer("/message/tool_calls")
            .and_then(Value::as_array)
        {
            for (index, call) in calls.iter().enumerate() {
                if let Some(function) = call.get("function")
                    && let Some(name) = function.get("name").and_then(Value::as_str)
                {
                    let call_id = call
                        .get("id")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| derived_call_id(&ProviderFormat::Ollama, index, name));
                    tool_calls.push(ToolCall {
                        provider: "ollama".into(),
                        call_id,
                        name: name.into(),
                        arguments: arguments_from_value(function.get("arguments")),
                        index: Some(index),
                    });
                }
            }
        }

        let stop_reason = body
            .get("done_reason")
            .or_else(|| body.get("finish_reason"))
            .and_then(Value::as_str)
            .map(String::from);

        response(
            ProviderFormat::Ollama,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}
