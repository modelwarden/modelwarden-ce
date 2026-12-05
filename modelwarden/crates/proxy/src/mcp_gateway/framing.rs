//! Newline-delimited JSON-RPC framing for the MCP stdio gateway.
//!
//! Pure byte/line → dispatch-table translation, unit-testable without any I/O.
//! Framing invariants:
//!
//! - one JSON-RPC message per line (`BufReader::lines` upstream);
//! - batch arrays tolerated: a single-element array is unwrapped
//!   defensively, multi-element arrays are framed element-by-element
//!   (responses are collected into a batch response by the caller);
//! - notifications (no `id`) are passed through to the child;
//! - non-JSON lines are never fatal — the caller skips them with a warning;
//! - nothing in this module ever panics on malformed input.

use serde_json::{Value, json};

/// JSON-RPC 2.0 error codes used by the gateway.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INTERNAL_ERROR: i64 = -32603;

/// Default MCP protocol version advertised when the client does not send
/// one in `initialize`.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Framed dispatch entry for one client line.
#[derive(Debug, Clone, PartialEq)]
pub enum FramedLine {
    /// Request expecting a response (`id` present).
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    /// Notification (no `id`) — passed through to the child.
    Notification { method: String, params: Value },
    /// Non-JSON / structurally unusable line — skipped with a warning.
    Skip,
    /// Structurally invalid but id-bearing input that deserves an error
    /// response (e.g. empty batch, invalid id type).
    Error {
        id: Option<Value>,
        code: i64,
        message: String,
    },
}

/// Frame one client line into 0..n dispatch entries. Multi-element batch
/// arrays fan out into one entry per element; everything else yields
/// exactly one entry (possibly [`FramedLine::Skip`]).
pub fn frame_line(line: &str) -> Vec<FramedLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return vec![FramedLine::Skip];
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Array(items)) => {
            if items.is_empty() {
                vec![FramedLine::Error {
                    id: None,
                    code: INVALID_REQUEST,
                    message: "empty batch array".into(),
                }]
            } else {
                items.into_iter().flat_map(frame_value).collect()
            }
        }
        Ok(value) => frame_value(value),
        Err(_) => vec![FramedLine::Skip],
    }
}

fn frame_value(value: Value) -> Vec<FramedLine> {
    let Some(object) = value.as_object() else {
        return vec![FramedLine::Skip];
    };
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        // Response-shaped or method-less objects have nothing for the
        // gateway to do; skipping keeps the session alive.
        return vec![FramedLine::Skip];
    };
    let params = object.get("params").cloned().unwrap_or_else(|| json!({}));
    match object.get("id") {
        None | Some(Value::Null) => vec![FramedLine::Notification {
            method: method.to_string(),
            params,
        }],
        Some(id) if is_valid_id(id) => vec![FramedLine::Request {
            id: id.clone(),
            method: method.to_string(),
            params,
        }],
        Some(id) => vec![FramedLine::Error {
            id: Some(id.clone()),
            code: INVALID_REQUEST,
            message: "invalid JSON-RPC id type".into(),
        }],
    }
}

/// JSON-RPC ids must be strings, numbers, or (for notifications) null.
fn is_valid_id(id: &Value) -> bool {
    id.is_string() || id.is_number()
}

/// Honest `initialize` response: the gateway only serves the tools surface
/// (gated by ModelWarden) — no resources, prompts, sampling, or logging
/// capabilities are advertised. The client's requested `protocolVersion` is
/// echoed when present (the gateway is version-agnostic line JSON-RPC for
/// the frozen method surface).
pub fn initialize_response(
    id: &Value,
    requested_version: Option<&str>,
    server_name: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "protocolVersion": requested_version.unwrap_or(DEFAULT_PROTOCOL_VERSION),
            "capabilities": {
                "tools": {"listChanged": false}
            },
            "serverInfo": {
                "name": format!("modelwarden-mcp-gateway/{server_name}"),
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

/// Block semantics for a denied/asked tool call (deny-on-ask MVP): a normal
/// JSON-RPC *result* carrying `isError: true`, never a held conversation
/// and never a fabricated success.
pub fn blocked_tool_result(reason: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": format!("Blocked by ModelWarden: {reason}")}],
        "isError": true
    })
}

/// JSON-RPC error response object.
pub fn error_response(id: Option<&Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.cloned().unwrap_or(Value::Null),
        "error": {"code": code, "message": message}
    })
}

/// Method-not-found response for `$`-prefixed and otherwise unknown
/// methods (the MVP method surface is frozen: initialize, tools/list,
/// tools/call + notifications).
pub fn method_not_found_response(id: &Value, method: &str) -> Value {
    error_response(
        Some(id),
        METHOD_NOT_FOUND,
        &format!("method not supported by ModelWarden MCP gateway: {method}"),
    )
}

/// Wrap a child response (or an error payload) with the CLIENT's request id.
pub fn with_id(mut response: Value, id: &Value) -> Value {
    if let Some(object) = response.as_object_mut() {
        object.insert("jsonrpc".into(), json!("2.0"));
        object.insert("id".into(), id.clone());
    }
    response
}

/// Child-side failures rebuilt as a JSON-RPC error for the client.
pub fn child_error_response(id: &Value, message: &str) -> Value {
    error_response(Some(id), INTERNAL_ERROR, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_request_with_id_and_params() {
        let line = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{"x":1}}}"#;
        assert_eq!(
            frame_line(line),
            vec![FramedLine::Request {
                id: json!(7),
                method: "tools/call".into(),
                params: json!({"name": "echo", "arguments": {"x": 1}}),
            }]
        );
    }

    #[test]
    fn frames_string_ids() {
        let line = r#"{"jsonrpc":"2.0","id":"abc","method":"tools/list"}"#;
        match frame_line(line).as_slice() {
            [FramedLine::Request { id, .. }] => assert_eq!(id, &json!("abc")),
            other => panic!("expected request, got {other:?}"),
        }
    }

    #[test]
    fn frames_notification_without_id() {
        let line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(
            frame_line(line),
            vec![FramedLine::Notification {
                method: "notifications/initialized".into(),
                params: json!({}),
            }]
        );
    }

    #[test]
    fn null_id_is_treated_as_notification() {
        let line = r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#;
        assert!(matches!(
            frame_line(line).as_slice(),
            [FramedLine::Notification { .. }]
        ));
    }

    #[test]
    fn single_element_batch_is_unwrapped_defensively() {
        let line = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#;
        assert!(matches!(
            frame_line(line).as_slice(),
            [FramedLine::Request { id, method, .. }]
                if id == &json!(1) && method == "tools/list"
        ));
    }

    #[test]
    fn multi_element_batch_fans_out_element_by_element() {
        let line = r#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#;
        let framed = frame_line(line);
        assert_eq!(framed.len(), 2);
        assert!(matches!(framed[0], FramedLine::Notification { .. }));
        assert!(matches!(framed[1], FramedLine::Request { .. }));
    }

    #[test]
    fn empty_batch_array_is_an_invalid_request_error() {
        let framed = frame_line("[]");
        assert!(matches!(
            framed.as_slice(),
            [FramedLine::Error {
                id: None,
                code,
                ..
            }] if *code == INVALID_REQUEST
        ));
    }

    #[test]
    fn non_json_lines_are_skipped_never_fatal() {
        assert_eq!(frame_line("this is not json"), vec![FramedLine::Skip]);
        assert_eq!(frame_line("{broken"), vec![FramedLine::Skip]);
        assert_eq!(frame_line(""), vec![FramedLine::Skip]);
        assert_eq!(frame_line("   "), vec![FramedLine::Skip]);
    }

    #[test]
    fn methodless_objects_are_skipped() {
        // A response-shaped object arriving on the client side has no method.
        assert_eq!(
            frame_line(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
            vec![FramedLine::Skip]
        );
    }

    #[test]
    fn non_scalar_ids_get_invalid_request_error() {
        let line = r#"{"jsonrpc":"2.0","id":{"bad":true},"method":"tools/list"}"#;
        assert!(matches!(
            frame_line(line).as_slice(),
            [FramedLine::Error {
                id: Some(_),
                code: INVALID_REQUEST,
                ..
            }]
        ));
    }

    #[test]
    fn missing_params_defaults_to_empty_object() {
        let framed = frame_line(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#);
        assert!(matches!(
            framed.as_slice(),
            [FramedLine::Request { params, .. }] if params == &json!({})
        ));
    }

    #[test]
    fn initialize_response_declares_only_tools_and_echoes_version() {
        let response = initialize_response(&json!(1), Some("2025-06-18"), "fs");
        assert_eq!(response["id"], json!(1));
        assert_eq!(response["result"]["protocolVersion"], "2025-06-18");
        let capabilities = &response["result"]["capabilities"];
        assert!(capabilities.get("tools").is_some());
        assert!(capabilities.get("resources").is_none());
        assert!(capabilities.get("prompts").is_none());
        assert!(capabilities.get("sampling").is_none());
        assert!(
            response["result"]["serverInfo"]["name"]
                .as_str()
                .unwrap()
                .starts_with("modelwarden-mcp-gateway/")
        );
    }

    #[test]
    fn initialize_response_defaults_protocol_version() {
        let response = initialize_response(&json!(1), None, "fs");
        assert_eq!(
            response["result"]["protocolVersion"],
            DEFAULT_PROTOCOL_VERSION
        );
    }

    #[test]
    fn blocked_tool_result_carries_is_error_and_prefix() {
        let result = blocked_tool_result("rm_rf_root");
        assert_eq!(result["isError"], json!(true));
        assert_eq!(
            result["content"][0]["text"],
            json!("Blocked by ModelWarden: rm_rf_root")
        );
        assert_eq!(result["content"][0]["type"], json!("text"));
    }

    #[test]
    fn error_responses_use_null_id_when_absent() {
        let response = error_response(None, PARSE_ERROR, "bad");
        assert_eq!(response["id"], Value::Null);
        assert_eq!(response["error"]["code"], json!(PARSE_ERROR));
    }

    #[test]
    fn method_not_found_mentions_method() {
        let response = method_not_found_response(&json!("id-1"), "$/cancel");
        assert_eq!(response["id"], json!("id-1"));
        assert_eq!(response["error"]["code"], json!(METHOD_NOT_FOUND));
        assert!(
            response["error"]["message"]
                .as_str()
                .unwrap()
                .contains("$/cancel")
        );
    }

    #[test]
    fn with_id_rewrites_envelope_preserving_payload() {
        let child = json!({"jsonrpc":"2.0","id":99,"result":{"tools":[]}});
        let rewritten = with_id(child, &json!("client-1"));
        assert_eq!(rewritten["id"], json!("client-1"));
        assert!(rewritten["result"]["tools"].is_array());
    }

    #[test]
    fn child_error_response_uses_internal_error_code() {
        let response = child_error_response(&json!(5), "child timed out");
        assert_eq!(response["error"]["code"], json!(INTERNAL_ERROR));
        assert_eq!(response["id"], json!(5));
    }
}
