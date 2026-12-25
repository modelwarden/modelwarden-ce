use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{ProviderHandler, arguments_from_value, derived_call_id, join_texts, response};

pub struct AnthropicHandler;

impl ProviderHandler for AnthropicHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();

        if let Some(blocks) = body.get("content").and_then(Value::as_array) {
            for (index, block) in blocks.iter().enumerate() {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(text) = block.get("text").and_then(Value::as_str) {
                            text_parts.push(text.to_owned());
                        }
                    }
                    Some("tool_use" | "server_tool_use" | "mcp_tool_use") => {
                        // Fail closed: preserve nameless/malformed-name tool calls so
                        // downstream safety checks inspect and block them instead of
                        // silently dropping the call.
                        let name = block.get("name").and_then(Value::as_str).unwrap_or("");
                        let call_id = block
                            .get("id")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| {
                                derived_call_id(&ProviderFormat::Anthropic, index, name)
                            });
                        tool_calls.push(ToolCall {
                            provider: "anthropic".into(),
                            call_id,
                            name: name.into(),
                            arguments: arguments_from_value(block.get("input")),
                            index: Some(index),
                        });
                    }
                    _ => {}
                }
            }
        }

        response(
            ProviderFormat::Anthropic,
            body.clone(),
            tool_calls,
            join_texts(text_parts),
            body.get("stop_reason")
                .and_then(Value::as_str)
                .map(String::from),
        )
    }
}
