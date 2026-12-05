use mw_core::types::{ProviderFormat, ProviderResponse, ToolCall};
use serde_json::{Value, json};

pub mod anthropic;
pub mod bedrock;
pub mod gemini;
pub mod mcp;
pub mod ollama;
pub mod openai;
pub mod responses;

pub const OPENAI_PARSER_VERSION: &str = "openai-v1";
pub const ANTHROPIC_PARSER_VERSION: &str = "anthropic-v1";
pub const GEMINI_PARSER_VERSION: &str = "gemini-v1";
pub const BEDROCK_PARSER_VERSION: &str = "bedrock-v1";
pub const OLLAMA_PARSER_VERSION: &str = "ollama-v1";
pub const MCP_PARSER_VERSION: &str = "mcp-v1";

pub trait ProviderHandler {
    fn parse(&self, body: Value) -> ProviderResponse;
}

pub(crate) fn provider_name(format: &ProviderFormat) -> &'static str {
    match format {
        ProviderFormat::OpenAI => "openai",
        ProviderFormat::OpenAIResponses => "openai_responses",
        ProviderFormat::Anthropic => "anthropic",
        ProviderFormat::Gemini => "gemini",
        ProviderFormat::Bedrock => "bedrock",
        ProviderFormat::Ollama => "ollama",
        ProviderFormat::Mcp => "mcp",
    }
}

pub(crate) fn response(
    format: ProviderFormat,
    body: Value,
    tool_calls: Vec<ToolCall>,
    text_content: Option<String>,
    stop_reason: Option<String>,
) -> ProviderResponse {
    ProviderResponse {
        format,
        body,
        tool_calls,
        text_content,
        stop_reason,
        model: String::new(),
    }
}

pub(crate) fn derived_call_id(format: &ProviderFormat, index: usize, name: &str) -> String {
    format!("{}:{index}:{name}", provider_name(format))
}

pub(crate) fn parse_json_arguments(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|error| {
        json!({
            "_raw_arguments": raw,
            "_parse_error": error.to_string()
        })
    })
}

pub(crate) fn string_field(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(String::from)
}

pub(crate) fn first_present_string(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| string_field(value, key))
}

pub(crate) fn join_texts(texts: Vec<String>) -> Option<String> {
    let joined = texts
        .into_iter()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    (!joined.is_empty()).then_some(joined)
}

#[allow(dead_code)]
pub(crate) fn value_or_empty_object(value: Option<&Value>) -> Value {
    value.cloned().unwrap_or_else(|| json!({}))
}

pub(crate) fn arguments_from_value(value: Option<&Value>) -> Value {
    match value {
        Some(Value::String(raw)) => parse_json_arguments(raw),
        Some(other) => other.clone(),
        None => json!({}),
    }
}
