use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{ProviderHandler, arguments_from_value, derived_call_id, join_texts, response};

pub struct McpHandler;

impl ProviderHandler for McpHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let default_server = body.get("server").and_then(Value::as_str).map(String::from);
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();

        for (index, block) in content_blocks(&body).iter().enumerate() {
            if let Some(text) = block.get("text").and_then(Value::as_str) {
                text_parts.push(text.to_owned());
            }
            if is_tool_block(block)
                && let Some(raw_name) = block.get("name").and_then(Value::as_str)
            {
                let name_parts = parse_mcp_name(raw_name);
                let server = block
                    .get("server")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .or_else(|| name_parts.as_ref().map(|parts| parts.server.clone()))
                    .or_else(|| default_server.clone())
                    .unwrap_or_else(|| "mcp".into());
                let tool_name = name_parts
                    .as_ref()
                    .map(|parts| parts.tool.as_str())
                    .unwrap_or(raw_name);
                let name = mcp_tool_name(&server, tool_name);
                let call_id = block
                    .get("id")
                    .or_else(|| block.get("toolUseId"))
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| derived_call_id(&ProviderFormat::Mcp, index, &name));
                tool_calls.push(ToolCall {
                    provider: format!("mcp:{server}"),
                    call_id,
                    name,
                    arguments: arguments_from_value(
                        block.get("arguments").or_else(|| block.get("input")),
                    ),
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
            ProviderFormat::Mcp,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}

fn content_blocks(body: &Value) -> Vec<Value> {
    let mut blocks = body
        .get("content")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(tool_calls) = body.get("tool_calls").and_then(Value::as_array) {
        blocks.extend(tool_calls.iter().cloned());
    }
    blocks
}

fn is_tool_block(block: &Value) -> bool {
    block.get("type").and_then(Value::as_str) == Some("tool_use") || block.get("name").is_some()
}

struct McpNameParts {
    server: String,
    tool: String,
}

fn parse_mcp_name(name: &str) -> Option<McpNameParts> {
    if let Some(rest) = name.strip_prefix("mcp://") {
        let (server, tool) = rest.split_once('/')?;
        return Some(McpNameParts {
            server: server.to_owned(),
            tool: tool.to_owned(),
        });
    }

    let (server, tool) = name.split_once(':')?;
    Some(McpNameParts {
        server: server.to_owned(),
        tool: tool.to_owned(),
    })
}

/// Qualified MCP tool name (`{server}:{raw}`), keeping names that already
/// carry a qualifier and the default-server convention (`server == "mcp"`
/// means the name is already bare). Shared with the stdio gateway's
/// synthesized ToolCalls so audit records match HTTP-path MCP parsing.
pub(crate) fn mcp_tool_name(server: &str, raw_name: &str) -> String {
    if raw_name.contains(':') || server == "mcp" {
        raw_name.into()
    } else {
        format!("{server}:{raw_name}")
    }
}
