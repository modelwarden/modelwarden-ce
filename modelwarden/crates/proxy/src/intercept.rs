use mw_core::types::{ProviderFormat, ProviderResponse};

use crate::providers::{
    ProviderHandler, anthropic::AnthropicHandler, bedrock::BedrockHandler, gemini::GeminiHandler,
    mcp::McpHandler, ollama::OllamaHandler, openai::OpenAiHandler,
    responses::OpenAiResponsesHandler,
};

pub fn parse_provider_response(
    format: ProviderFormat,
    body: serde_json::Value,
) -> ProviderResponse {
    match format {
        ProviderFormat::OpenAI => OpenAiHandler.parse(body),
        ProviderFormat::OpenAIResponses => OpenAiResponsesHandler.parse(body),
        ProviderFormat::Anthropic => AnthropicHandler.parse(body),
        ProviderFormat::Gemini => GeminiHandler.parse(body),
        ProviderFormat::Bedrock => BedrockHandler.parse(body),
        ProviderFormat::Ollama => OllamaHandler.parse(body),
        ProviderFormat::Mcp => McpHandler.parse(body),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use mw_core::types::ProviderFormat;
    use serde_json::{Value, json};

    use super::parse_provider_response;

    fn fixture(name: &str) -> Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
        serde_json::from_str(&content)
            .unwrap_or_else(|error| panic!("failed to parse {}: {error}", path.display()))
    }

    #[test]
    fn openai_parser_preserves_duplicate_same_name_calls_and_native_ids() {
        let body = fixture("openai-tool-calls.json");

        let response = parse_provider_response(ProviderFormat::OpenAI, body.clone());

        assert_eq!(response.format, ProviderFormat::OpenAI);
        assert_eq!(response.body, body);
        assert_eq!(
            response.text_content.as_deref(),
            Some("Preparing two shell checks.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("tool_calls"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "openai");
        assert_eq!(response.tool_calls[0].call_id, "call-openai-1");
        assert_eq!(response.tool_calls[0].name, "bash");
        assert_eq!(response.tool_calls[0].index, Some(0));
        assert_eq!(
            response.tool_calls[0].arguments,
            json!({"command": "ls -la"})
        );
        assert_eq!(response.tool_calls[1].call_id, "call-openai-2");
        assert_eq!(response.tool_calls[1].name, "bash");
        assert_eq!(response.tool_calls[1].index, Some(1));
        assert_eq!(response.tool_calls[1].arguments, json!({"command": "pwd"}));
    }

    #[test]
    fn openai_parser_derives_missing_ids_from_format_index_and_name() {
        let response =
            parse_provider_response(ProviderFormat::OpenAI, fixture("openai-derived-id.json"));

        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].call_id, "openai:0:read_file");
        assert_eq!(response.tool_calls[0].index, Some(0));
    }

    #[test]
    fn openai_parser_preserves_malformed_argument_json_as_inspectable_object() {
        let response = parse_provider_response(
            ProviderFormat::OpenAI,
            fixture("openai-malformed-arguments.json"),
        );

        assert_eq!(response.tool_calls.len(), 1);
        assert_eq!(response.tool_calls[0].call_id, "call-bad-json");
        assert_eq!(
            response.tool_calls[0].arguments["_raw_arguments"],
            json!("{\"command\":\"rm -rf /\"")
        );
        assert!(
            response.tool_calls[0].arguments["_parse_error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
        );
    }

    #[test]
    fn anthropic_parser_uses_content_block_index_and_derives_missing_ids() {
        let response = parse_provider_response(
            ProviderFormat::Anthropic,
            fixture("anthropic-tool-use.json"),
        );

        assert_eq!(response.format, ProviderFormat::Anthropic);
        assert_eq!(
            response.text_content.as_deref(),
            Some("I will inspect two files.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "anthropic");
        assert_eq!(response.tool_calls[0].call_id, "toolu-anthropic-1");
        assert_eq!(response.tool_calls[0].index, Some(1));
        assert_eq!(
            response.tool_calls[0].arguments,
            json!({"path": "Cargo.toml"})
        );
        assert_eq!(response.tool_calls[1].call_id, "anthropic:2:read_file");
        assert_eq!(response.tool_calls[1].index, Some(2));
    }

    #[test]
    fn gemini_parser_extracts_function_call_parts_and_text() {
        let response =
            parse_provider_response(ProviderFormat::Gemini, fixture("gemini-function-call.json"));

        assert_eq!(response.format, ProviderFormat::Gemini);
        assert_eq!(
            response.text_content.as_deref(),
            Some("I will query the filesystem.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("STOP"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "gemini");
        assert_eq!(response.tool_calls[0].call_id, "gemini:1:list_directory");
        assert_eq!(response.tool_calls[0].index, Some(1));
        assert_eq!(response.tool_calls[1].call_id, "gemini-native-2");
        assert_eq!(response.tool_calls[1].index, Some(2));
    }

    #[test]
    fn bedrock_parser_extracts_tool_use_blocks_text_and_stop_reason() {
        let response =
            parse_provider_response(ProviderFormat::Bedrock, fixture("bedrock-tool-use.json"));

        assert_eq!(response.format, ProviderFormat::Bedrock);
        assert_eq!(
            response.text_content.as_deref(),
            Some("Checking the requested resources.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "bedrock");
        assert_eq!(response.tool_calls[0].call_id, "bedrock-tool-1");
        assert_eq!(response.tool_calls[0].index, Some(1));
        assert_eq!(response.tool_calls[1].call_id, "bedrock:2:read_file");
        assert_eq!(response.tool_calls[1].index, Some(2));
    }

    #[test]
    fn ollama_parser_extracts_openai_like_tool_calls_with_derived_ids() {
        let response =
            parse_provider_response(ProviderFormat::Ollama, fixture("ollama-tool-calls.json"));

        assert_eq!(response.format, ProviderFormat::Ollama);
        assert_eq!(
            response.text_content.as_deref(),
            Some("Running local tool calls.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("stop"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "ollama");
        assert_eq!(response.tool_calls[0].call_id, "ollama:0:bash");
        assert_eq!(response.tool_calls[0].index, Some(0));
        assert_eq!(response.tool_calls[1].call_id, "ollama:1:bash");
        assert_eq!(response.tool_calls[1].index, Some(1));
    }

    #[test]
    fn mcp_parser_preserves_server_identity_in_provider() {
        let response = parse_provider_response(ProviderFormat::Mcp, fixture("mcp-tool-use.json"));

        assert_eq!(response.format, ProviderFormat::Mcp);
        assert_eq!(response.text_content.as_deref(), Some("Using MCP tools."));
        assert_eq!(response.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "mcp:filesystem");
        assert_eq!(response.tool_calls[0].call_id, "mcp-tool-1");
        assert_eq!(response.tool_calls[0].name, "filesystem:read_file");
        assert_eq!(response.tool_calls[0].index, Some(1));
        assert_eq!(response.tool_calls[1].provider, "mcp:git");
        assert_eq!(response.tool_calls[1].call_id, "mcp:2:git:status");
        assert_eq!(response.tool_calls[1].name, "git:status");
        assert_eq!(response.tool_calls[1].index, Some(2));
    }

    #[test]
    fn mcp_parser_combines_content_and_tool_calls_and_parses_uri_names() {
        let response =
            parse_provider_response(ProviderFormat::Mcp, fixture("mcp-uri-tool-use.json"));

        assert_eq!(response.format, ProviderFormat::Mcp);
        assert_eq!(
            response.text_content.as_deref(),
            Some("Using URI-prefixed MCP tools.")
        );
        assert_eq!(response.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(response.tool_calls.len(), 2);
        assert_eq!(response.tool_calls[0].provider, "mcp:filesystem");
        assert_eq!(response.tool_calls[0].name, "filesystem:read_file");
        assert_eq!(response.tool_calls[0].call_id, "mcp:1:filesystem:read_file");
        assert_eq!(response.tool_calls[0].index, Some(1));
        assert_eq!(response.tool_calls[1].provider, "mcp:git");
        assert_eq!(response.tool_calls[1].name, "git:status");
        assert_eq!(response.tool_calls[1].call_id, "mcp:2:git:status");
        assert_eq!(response.tool_calls[1].index, Some(2));
    }
}
