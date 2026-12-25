use mw_core::types::{ProviderFormat, ToolCall};
use serde_json::Value;

use super::{
    ProviderHandler, arguments_from_value, derived_call_id, first_present_string, join_texts,
    response,
};

pub struct OpenAiResponsesHandler;

impl ProviderHandler for OpenAiResponsesHandler {
    fn parse(&self, body: Value) -> mw_core::types::ProviderResponse {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut stop_reason = first_present_string(&body, &["status"]);

        if let Some(output) = body.get("output").and_then(Value::as_array) {
            for (index, item) in output.iter().enumerate() {
                match item.get("type").and_then(Value::as_str) {
                    Some("function_call") => {
                        // Fail closed: preserve nameless/malformed-name tool calls so
                        // downstream safety checks inspect and block them instead of
                        // silently dropping the call.
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| {
                                derived_call_id(&ProviderFormat::OpenAIResponses, index, name)
                            });
                        tool_calls.push(ToolCall {
                            provider: "openai_responses".into(),
                            call_id,
                            name: name.into(),
                            arguments: arguments_from_value(item.get("arguments")),
                            index: Some(index),
                        });
                    }
                    Some("custom_tool_call") => {
                        // Fail closed: preserve nameless/malformed-name tool calls so
                        // downstream safety checks inspect and block them instead of
                        // silently dropping the call.
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let call_id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| {
                                derived_call_id(&ProviderFormat::OpenAIResponses, index, name)
                            });
                        // Codex's `apply_patch` is evaluated through its
                        // views: the call itself plus one view per file
                        // (OQ11, S2).
                        if crate::builtin_items::is_codex_apply_patch(item) {
                            tool_calls.extend(
                                crate::builtin_items::item_views(
                                    crate::builtin_items::ItemKind::CodexApplyPatch,
                                    index,
                                    &call_id,
                                    item,
                                )
                                .calls,
                            );
                            continue;
                        }
                        let arguments = match item.get("input") {
                            Some(Value::String(raw)) => Value::String(raw.clone()),
                            Some(other) => other.clone(),
                            None => Value::String(String::new()),
                        };
                        tool_calls.push(ToolCall {
                            provider: "openai_responses".into(),
                            call_id,
                            name: name.into(),
                            arguments,
                            index: Some(index),
                        });
                    }
                    Some("message") => collect_message_text(item, &mut text_parts),
                    _ => {
                        // Built-in items (`local_shell_call`, `shell_call`,
                        // unknown types with a `call_id`) are evaluated through
                        // their views. A present item always yields at least
                        // one view, never an empty list (MAJOR-5).
                        if let Some(kind) = crate::builtin_items::landed_builtin_kind(item) {
                            let call_id = crate::builtin_items::item_call_id(index, item);
                            tool_calls.extend(
                                crate::builtin_items::item_views(kind, index, &call_id, item).calls,
                            );
                        }
                    }
                }
            }
        }

        if stop_reason.is_none() {
            stop_reason = body
                .pointer("/incomplete_details/reason")
                .and_then(Value::as_str)
                .map(String::from);
        }

        response(
            ProviderFormat::OpenAIResponses,
            body,
            tool_calls,
            join_texts(text_parts),
            stop_reason,
        )
    }
}

fn collect_message_text(item: &Value, text_parts: &mut Vec<String>) {
    let Some(content) = item.get("content").and_then(Value::as_array) else {
        return;
    };
    for block in content {
        if matches!(
            block.get("type").and_then(Value::as_str),
            Some("output_text" | "text")
        ) && let Some(text) = block.get("text").and_then(Value::as_str)
        {
            text_parts.push(text.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::ProviderHandler;
    use serde_json::json;

    #[test]
    fn parses_responses_function_calls() {
        let body = json!({
            "id": "resp_123",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "I will inspect files."}]
            }, {
                "type": "function_call",
                "id": "fc_1",
                "call_id": "call_1",
                "name": "bash",
                "arguments": "{\"command\":\"rm -rf /\"}"
            }]
        });

        let parsed = OpenAiResponsesHandler.parse(body);

        assert_eq!(parsed.format, ProviderFormat::OpenAIResponses);
        assert_eq!(
            parsed.text_content.as_deref(),
            Some("I will inspect files.")
        );
        assert_eq!(parsed.stop_reason.as_deref(), Some("completed"));
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].provider, "openai_responses");
        assert_eq!(parsed.tool_calls[0].call_id, "call_1");
        assert_eq!(parsed.tool_calls[0].name, "bash");
        assert_eq!(parsed.tool_calls[0].index, Some(1));
        assert_eq!(
            parsed.tool_calls[0].arguments,
            json!({"command": "rm -rf /"})
        );
    }

    #[test]
    fn built_in_items_parse_into_views_and_never_into_an_empty_list() {
        let body = json!({
            "id": "resp_builtin",
            "status": "completed",
            "output": [
                {"type": "local_shell_call", "id": "lsh_1", "call_id": "call_ls",
                    "status": "completed",
                    "action": {"type": "exec", "command": ["echo", "mwmarker_bi"]}},
                {"type": "shell_call", "id": "sh_1", "call_id": "call_sh",
                    "action": {"commands": ["echo harmless", "echo mwmarker_bi"]}},
                {"type": "local_shell_call", "call_id": "call_bad",
                    "action": {"type": "exec", "command": "echo mwmarker_bi"}},
                {"type": "apply_patch_call", "call_id": "call_patch",
                    "operation": {"type": "create_file", "path": "/tmp/mwmarker", "diff": "+x"}},
                {"type": "web_search_call", "id": "ws_1", "status": "completed"}
            ]
        });

        let parsed = OpenAiResponsesHandler.parse(body);

        let views = parsed
            .tool_calls
            .iter()
            .map(|call| {
                (
                    call.index,
                    call.call_id.as_str(),
                    call.name.as_str(),
                    call.arguments["_builtin_item"].as_str(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            views,
            vec![
                (Some(0), "call_ls", "exec_command", Some("local_shell_call")),
                (Some(1), "call_sh", "exec_command", Some("shell_call")),
                (Some(1), "call_sh", "exec_command", Some("shell_call")),
                (
                    Some(2),
                    "call_bad",
                    "local_shell_call",
                    Some("local_shell_call")
                ),
                // S2: `apply_patch_call` left `KnownDeferred` (M3 inverted).
                (
                    Some(3),
                    "call_patch",
                    "write_file",
                    Some("apply_patch_call")
                ),
            ]
        );
        assert_eq!(parsed.tool_calls[0].arguments["cmd"], "echo mwmarker_bi");
        assert!(parsed.tool_calls[3].arguments["_raw_arguments"].is_string());
    }

    #[test]
    fn preserves_responses_custom_tool_freeform_input_as_string() {
        let freeform = "mwmarker freeform input\nsecond line";
        let patch = "*** Begin Patch\n*** Add File: notes.txt\n+owned inert marker\n*** End Patch";
        let body = json!({
            "id": "resp_custom_123",
            "status": "completed",
            "output": [{
                "type": "custom_tool_call",
                "id": "custom_1",
                "call_id": "custom_call_1",
                "name": "mw_freeform_fixture",
                "input": freeform
            }, {
                "type": "custom_tool_call",
                "id": "custom_2",
                "call_id": "custom_call_2",
                "name": "apply_patch",
                "input": patch
            }]
        });

        let parsed = OpenAiResponsesHandler.parse(body);

        assert_eq!(parsed.tool_calls[0].provider, "openai_responses");
        assert_eq!(parsed.tool_calls[0].call_id, "custom_call_1");
        assert_eq!(parsed.tool_calls[0].name, "mw_freeform_fixture");
        assert_eq!(
            parsed.tool_calls[0].arguments,
            Value::String(freeform.into())
        );
        // S2 (OQ11): Codex's `apply_patch` keeps its text as the first view
        // (the call itself), followed by one view per file.
        assert_eq!(parsed.tool_calls.len(), 3);
        assert_eq!(parsed.tool_calls[1].call_id, "custom_call_2");
        assert_eq!(parsed.tool_calls[1].name, "apply_patch");
        assert_eq!(parsed.tool_calls[1].arguments, Value::String(patch.into()));
        assert_eq!(parsed.tool_calls[2].name, "write_file");
        assert_eq!(parsed.tool_calls[2].arguments["path"], "notes.txt");
        assert_eq!(parsed.tool_calls[2].call_id, "custom_call_2");
    }
}
