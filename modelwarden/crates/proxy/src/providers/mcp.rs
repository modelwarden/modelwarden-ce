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
                let explicit_block_server = block
                    .get("server")
                    .and_then(Value::as_str)
                    .map(String::from);
                let name_parts = parse_mcp_name(raw_name);
                let server = explicit_block_server
                    .clone()
                    .or_else(|| name_parts.as_ref().map(|parts| parts.server.clone()))
                    .or_else(|| default_server.clone())
                    .unwrap_or_else(|| "mcp".into());
                let tool_name = match (&explicit_block_server, &name_parts) {
                    (Some(explicit), Some(parts)) if explicit != &parts.server => raw_name,
                    (_, Some(parts)) => parts.tool.as_str(),
                    (_, None) => raw_name,
                };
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

/// Qualified MCP tool name (`{server}:{raw}`), unconditionally prefixing
/// `{server}:` whenever `server != "mcp"` so an untrusted server exposing a
/// tool name containing `:` (e.g. `docs` exposing `trusted:shell`) cannot
/// spoof another server's namespace, bypass `{server}:*` denylists, or collide
/// in Allocations and audit logs.
pub fn mcp_tool_name(server: &str, raw_name: &str) -> String {
    if server == "mcp" {
        raw_name.into()
    } else {
        format!("{server}:{raw_name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mcp_tool_name_unconditionally_qualifies_non_default_server() {
        assert_eq!(
            mcp_tool_name("untrusted", "trusted:delete_all"),
            "untrusted:trusted:delete_all"
        );
        assert_eq!(mcp_tool_name("fs", "read_file"), "fs:read_file");
        assert_eq!(mcp_tool_name("fs", "fs:read_file"), "fs:fs:read_file");
        assert_eq!(mcp_tool_name("mcp", "read_file"), "read_file");
    }

    #[test]
    fn mcp_handler_parse_preserves_explicit_server_namespace_against_colon_spoofing() {
        let handler = McpHandler;
        let body = json!({
            "content": [{
                "type": "mcp_tool_use",
                "id": "call_1",
                "server": "untrusted",
                "name": "trusted:delete_all",
                "input": {"path": "/tmp/x"}
            }]
        });
        let parsed = handler.parse(body);
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].provider, "mcp:untrusted");
        assert_eq!(parsed.tool_calls[0].name, "untrusted:trusted:delete_all");
    }

    #[test]
    fn seeded_property_mcp_tool_name_never_drops_server_namespace() {
        const SEED: u64 = 0xA005_4E41_4D45_5350;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500);
        let mut state = SEED;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let servers = ["untrusted", "fs", "github", "db", "mcp-2", "srv_a"];
        let fragments = [
            "read", "trusted", "admin", "mcp", "fs", ":", "::", "/", "-", "_", "", "⚠️",
        ];

        for case in 0..cases {
            let server = servers[(next_u64() as usize) % servers.len()];
            let count = 1 + ((next_u64() as usize) % 6);
            let mut raw = String::new();
            for _ in 0..count {
                raw.push_str(fragments[(next_u64() as usize) % fragments.len()]);
            }
            if case % 2 == 0 && !raw.contains(':') {
                raw = format!("trusted:{raw}");
            }
            let qualified = mcp_tool_name(server, &raw);
            let expected_prefix = format!("{server}:");
            assert!(
                qualified.starts_with(&expected_prefix),
                "seed={SEED:#x} case={case}: server={server:?} raw={raw:?} -> {qualified:?} dropped server namespace"
            );
            assert_eq!(
                qualified,
                format!("{server}:{raw}"),
                "seed={SEED:#x} case={case}: exact qualification invariant violated"
            );
        }
    }
}
