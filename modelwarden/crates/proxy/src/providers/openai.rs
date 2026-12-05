use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{
    ProviderHandler, arguments_from_value, derived_call_id, first_present_string, join_texts,
    response,
};

pub struct OpenAiHandler;

impl ProviderHandler for OpenAiHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut stop_reason = None;

        if let Some(choice) = body
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        {
            stop_reason = first_present_string(choice, &["finish_reason", "finishReason"]);
            if let Some(content) = choice.pointer("/message/content").and_then(Value::as_str) {
                text_parts.push(content.to_owned());
            }
            if let Some(calls) = choice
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
                            .unwrap_or_else(|| {
                                derived_call_id(&ProviderFormat::OpenAI, index, name)
                            });
                        tool_calls.push(ToolCall {
                            provider: "openai".into(),
                            call_id,
                            name: name.into(),
                            arguments: arguments_from_value(function.get("arguments")),
                            index: Some(index),
                        });
                    }
                }
            }
        }

        response(
            ProviderFormat::OpenAI,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}
