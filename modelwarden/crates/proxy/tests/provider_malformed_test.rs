use mw_proxy::providers::ProviderHandler;
use mw_proxy::providers::anthropic::AnthropicHandler;
use mw_proxy::providers::bedrock::BedrockHandler;
use mw_proxy::providers::gemini::GeminiHandler;
use mw_proxy::providers::mcp::McpHandler;
use serde_json::{Value, json};

const MALFORMED_ARGS: &str = "{malformed";

#[test]
fn anthropic_preserves_malformed_args() {
    let response = AnthropicHandler.parse(json!({
        "content": [
            {
                "type": "tool_use",
                "id": "toolu_1",
                "name": "read_file",
                "input": MALFORMED_ARGS
            }
        ]
    }));

    assert_malformed_arguments(&response.tool_calls[0].arguments);
}

#[test]
fn gemini_preserves_malformed_args() {
    let response = GeminiHandler.parse(json!({
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "functionCall": {
                                "name": "read_file",
                                "args": MALFORMED_ARGS
                            }
                        }
                    ]
                }
            }
        ]
    }));

    assert_malformed_arguments(&response.tool_calls[0].arguments);
}

#[test]
fn bedrock_preserves_malformed_args() {
    let response = BedrockHandler.parse(json!({
        "output": {
            "message": {
                "content": [
                    {
                        "toolUse": {
                            "toolUseId": "tooluse_1",
                            "name": "read_file",
                            "input": MALFORMED_ARGS
                        }
                    }
                ]
            }
        }
    }));

    assert_malformed_arguments(&response.tool_calls[0].arguments);
}

#[test]
fn mcp_provider_has_prefix() {
    let response = McpHandler.parse(json!({
        "server": "filesystem",
        "content": [
            {
                "type": "tool_use",
                "id": "mcp_1",
                "name": "read_file",
                "arguments": { "path": "Cargo.toml" }
            }
        ]
    }));

    assert_eq!(response.tool_calls[0].provider, "mcp:filesystem");
}

fn assert_malformed_arguments(arguments: &Value) {
    assert_eq!(
        arguments.get("_raw_arguments"),
        Some(&json!(MALFORMED_ARGS))
    );
    assert!(
        arguments
            .get("_parse_error")
            .and_then(Value::as_str)
            .is_some(),
        "malformed arguments should preserve the parse error, got {arguments:?}"
    );
}
