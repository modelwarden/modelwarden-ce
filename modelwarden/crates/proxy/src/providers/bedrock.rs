use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{ProviderHandler, arguments_from_value, derived_call_id, join_texts, response};

pub struct BedrockHandler;

impl ProviderHandler for BedrockHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let blocks = content_blocks(&body);
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();

        for (index, block) in blocks.iter().enumerate() {
            if let Some(text) = block.get("text").and_then(Value::as_str) {
                text_parts.push(text.to_owned());
            }
            if let Some(tool_use) = block
                .get("toolUse")
                .or_else(|| block.get("tool_use"))
                .filter(|v| !v.is_null())
            {
                // Fail closed: preserve nameless/malformed-name tool calls so
                // downstream safety checks inspect and block them instead of
                // silently dropping the call.
                let name = tool_use.get("name").and_then(Value::as_str).unwrap_or("");
                let call_id = tool_use
                    .get("toolUseId")
                    .or_else(|| tool_use.get("tool_use_id"))
                    .or_else(|| tool_use.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| derived_call_id(&ProviderFormat::Bedrock, index, name));
                tool_calls.push(ToolCall {
                    provider: "bedrock".into(),
                    call_id,
                    name: name.into(),
                    arguments: arguments_from_value(tool_use.get("input")),
                    index: Some(index),
                });
            }
        }

        let stop_reason = body
            .get("stopReason")
            .or_else(|| body.get("stop_reason"))
            .and_then(Value::as_str)
            .map(String::from);

        response(
            ProviderFormat::Bedrock,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}

fn content_blocks(body: &Value) -> Vec<Value> {
    body.pointer("/output/message/content")
        .or_else(|| body.get("content"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
