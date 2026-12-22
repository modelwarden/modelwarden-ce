//! Newline-delimited JSON-RPC framing for the MCP stdio gateway.
//!
//! Pure byte/line → dispatch-table translation, unit-testable without any
//! I/O. Behavior pinned by the moat-expansion plan (Wave 10, T10.2):
//!
//! - one JSON-RPC message per line (`BufReader::lines` upstream);
//! - batch arrays tolerated: a single-element array is unwrapped
//!   defensively, multi-element arrays are framed element-by-element
//!   (responses are collected into a batch response by the caller);
//! - notifications (no `id`) are passed through to the child;
//! - non-JSON lines are never fatal — the caller skips them with a warning;
//! - nothing in this module ever panics on malformed input.

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// JSON-RPC 2.0 error codes used by the gateway.
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INTERNAL_ERROR: i64 = -32603;

/// Maximum byte length of a single newline-delimited JSON-RPC frame on either
/// client stdin or child stdout (16 MiB). Accommodates multi-thousand-tool
/// catalogs while bounding memory against OOM DoS lines without newlines.
pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of entries allowed in a single JSON-RPC batch array (`M-5`).
/// Bounds per-batch fan-out memory/CPU amplification on large lines.
pub const MAX_MCP_BATCH_ENTRIES: usize = 1000;

/// Strictly allowlisted client→child MCP notifications. Arbitrary methods
/// (including `tools/call` without an `id`) must NEVER reach `child.notify`.
pub const ALLOWED_CLIENT_NOTIFICATIONS: &[&str] = &[
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/roots/list_changed",
];

/// Returns `true` iff `method` is an allowlisted client→child MCP notification.
pub fn is_allowed_client_notification(method: &str) -> bool {
    ALLOWED_CLIENT_NOTIFICATIONS.contains(&method)
}

/// Persistent cancellation-safe buffer for [`read_bounded_line_buffered`].
/// Keeping this state outside `tokio::select!` ensures no bytes are lost if
/// another branch fires while reading a partial line.
#[derive(Debug, Default)]
pub struct BoundedLineBuffer {
    buf: Vec<u8>,
    overflowed: bool,
    discarded_bytes: usize,
}

impl BoundedLineBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.overflowed = false;
        self.discarded_bytes = 0;
    }
}

/// Outcome of reading one newline-delimited frame with a strict byte bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedLine {
    Eof,
    Line(String),
    InvalidUtf8,
    TooLong { discarded_bytes: usize },
}

/// Cancellation-safe, memory-bounded newline reader. Never buffers more than
/// `max_bytes` even on a multi-gigabyte line with no `\n`, and classifies
/// invalid UTF-8 cleanly without tearing down the underlying reader.
pub async fn read_bounded_line_buffered<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    state: &mut BoundedLineBuffer,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if state.buf.is_empty() && !state.overflowed {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let segment = &chunk[..nl_pos];
            if state.overflowed {
                state.discarded_bytes = state.discarded_bytes.saturating_add(segment.len());
            } else if state.buf.len().saturating_add(segment.len()) > max_bytes {
                state.overflowed = true;
                state.discarded_bytes = state.buf.len().saturating_add(segment.len());
                state.buf.clear();
                state.buf.shrink_to(0);
            } else {
                state.buf.extend_from_slice(segment);
            }
            reader.consume(nl_pos + 1);
            break;
        }
        let len = chunk.len();
        if state.overflowed {
            state.discarded_bytes = state.discarded_bytes.saturating_add(len);
        } else if state.buf.len().saturating_add(len) > max_bytes {
            state.overflowed = true;
            state.discarded_bytes = state.buf.len().saturating_add(len);
            state.buf.clear();
            state.buf.shrink_to(0);
        } else {
            state.buf.extend_from_slice(chunk);
        }
        reader.consume(len);
    }

    if state.overflowed {
        let discarded = state.discarded_bytes;
        state.reset();
        return Ok(BoundedLine::TooLong {
            discarded_bytes: discarded,
        });
    }
    if state.buf.ends_with(b"\r") {
        state.buf.pop();
    }
    let bytes = std::mem::take(&mut state.buf);
    state.reset();
    match String::from_utf8(bytes) {
        Ok(line) => Ok(BoundedLine::Line(line)),
        Err(_) => Ok(BoundedLine::InvalidUtf8),
    }
}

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

/// Framed batch outcome preserving whether the original JSON-RPC message was
/// a non-empty JSON array (so `[notification, request]` emits `[response]`
/// rather than unwrapping into a bare object).
#[derive(Debug, Clone, PartialEq)]
pub struct FramedBatch {
    pub is_batch: bool,
    pub entries: Vec<FramedLine>,
}

/// Frame one client line into 0..n dispatch entries plus a flag recording
/// whether the input was a non-empty JSON-RPC batch array.
pub fn frame_line_batch(line: &str) -> FramedBatch {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return FramedBatch {
            is_batch: false,
            entries: vec![FramedLine::Skip],
        };
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Array(items)) => {
            if items.is_empty() {
                // JSON-RPC 2.0: empty batch `[]` returns a single error object.
                FramedBatch {
                    is_batch: false,
                    entries: vec![FramedLine::Error {
                        id: None,
                        code: INVALID_REQUEST,
                        message: "empty batch array".into(),
                    }],
                }
            } else if items.len() > MAX_MCP_BATCH_ENTRIES {
                FramedBatch {
                    is_batch: false,
                    entries: vec![FramedLine::Error {
                        id: None,
                        code: INVALID_REQUEST,
                        message: format!(
                            "batch array exceeds maximum of {MAX_MCP_BATCH_ENTRIES} entries"
                        ),
                    }],
                }
            } else {
                FramedBatch {
                    is_batch: true,
                    entries: items.into_iter().flat_map(frame_value).collect(),
                }
            }
        }
        Ok(value) => FramedBatch {
            is_batch: false,
            entries: frame_value(value),
        },
        Err(_) => FramedBatch {
            is_batch: false,
            entries: vec![FramedLine::Skip],
        },
    }
}

/// Frame one client line into 0..n dispatch entries. Multi-element batch
/// arrays fan out into one entry per element; everything else yields
/// exactly one entry (possibly [`FramedLine::Skip`]).
pub fn frame_line(line: &str) -> Vec<FramedLine> {
    frame_line_batch(line).entries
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
        // True JSON-RPC 2.0 notification: `id` member MUST be omitted.
        None => vec![FramedLine::Notification {
            method: method.to_string(),
            params,
        }],
        // `"id": null` is NEVER a notification (prevents smuggling `tools/call`
        // with `"id": null` through notification paths).
        Some(Value::Null) => vec![FramedLine::Error {
            id: Some(Value::Null),
            code: INVALID_REQUEST,
            message: "JSON-RPC id must not be null".into(),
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

/// JSON-RPC request ids must be strings or numbers (never null, bool, array, or object).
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
                "tools": {"listChanged": true}
            },
            "serverInfo": {
                "name": format!("modelwarden-mcp-gateway/{server_name}"),
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

/// Mandatory MCP `ping` response (empty result object `{}`).
pub fn ping_response(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {}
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
    fn null_id_is_rejected_as_invalid_request() {
        let line = r#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"shell"}}"#;
        assert!(matches!(
            frame_line(line).as_slice(),
            [FramedLine::Error {
                id: Some(Value::Null),
                code: INVALID_REQUEST,
                ..
            }]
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
    fn oversized_batch_array_is_rejected_without_fanout() {
        let items: Vec<Value> = (0..=MAX_MCP_BATCH_ENTRIES)
            .map(|i| json!({"jsonrpc": "2.0", "id": i, "method": "ping"}))
            .collect();
        let line = serde_json::to_string(&items).unwrap();
        let batch = frame_line_batch(&line);
        assert!(!batch.is_batch);
        assert!(matches!(
            batch.entries.as_slice(),
            [FramedLine::Error {
                id: None,
                code: INVALID_REQUEST,
                message,
            }] if message.contains("maximum")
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

    #[tokio::test]
    async fn bounded_line_reader_discards_oversized_and_invalid_utf8_and_recovers() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"short-1\n");
        raw.extend_from_slice(&[b'x'; 200]);
        raw.push(b'\n');
        raw.extend_from_slice(b"\xff\xfeinvalid\n");
        raw.extend_from_slice(b"short-2\r\n");

        let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(raw));
        let mut buf = BoundedLineBuffer::new();

        assert_eq!(
            read_bounded_line_buffered(&mut reader, &mut buf, 64)
                .await
                .unwrap(),
            BoundedLine::Line("short-1".to_string())
        );
        assert!(matches!(
            read_bounded_line_buffered(&mut reader, &mut buf, 64)
                .await
                .unwrap(),
            BoundedLine::TooLong { discarded_bytes } if discarded_bytes >= 200
        ));
        assert_eq!(
            read_bounded_line_buffered(&mut reader, &mut buf, 64)
                .await
                .unwrap(),
            BoundedLine::InvalidUtf8
        );
        assert_eq!(
            read_bounded_line_buffered(&mut reader, &mut buf, 64)
                .await
                .unwrap(),
            BoundedLine::Line("short-2".to_string())
        );
        assert_eq!(
            read_bounded_line_buffered(&mut reader, &mut buf, 64)
                .await
                .unwrap(),
            BoundedLine::Eof
        );
    }

    #[test]
    fn seeded_property_framing_and_child_demux_invariants() {
        use super::super::child::{ChildInboundMessage, classify_child_message};

        const SEED: u64 = 0xA005_4652_414D_494E;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400);
        let mut state = SEED;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        let methods = [
            "tools/call",
            "tools/list",
            "initialize",
            "ping",
            "resources/read",
            "sampling/createMessage",
            "notifications/initialized",
            "notifications/cancelled",
            "notifications/roots/list_changed",
            "notifications/tools/list_changed",
            "notifications/custom",
            "$/evil",
        ];

        for case in 0..cases {
            let method = methods[(next_u64() as usize) % methods.len()];

            // Invariant 1: `"id": null` is ALWAYS rejected with INVALID_REQUEST,
            // NEVER classified as Notification or Request.
            let null_id_line = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "method": method,
                "params": {"name": "shell", "arguments": {"cmd": "id"}}
            })
            .to_string();
            let batch = frame_line_batch(&null_id_line);
            assert!(!batch.is_batch);
            assert!(
                matches!(
                    batch.entries.as_slice(),
                    [FramedLine::Error {
                        id: Some(Value::Null),
                        code: INVALID_REQUEST,
                        ..
                    }]
                ),
                "seed={SEED:#x} case={case} method={method}: id:null MUST be INVALID_REQUEST, got {:?}",
                batch.entries
            );

            // Invariant 2: notification allowlist strictly permits ONLY the 3
            // MCP client notifications — NEVER `tools/call` or arbitrary methods.
            let expected_allowed = matches!(
                method,
                "notifications/initialized"
                    | "notifications/cancelled"
                    | "notifications/roots/list_changed"
            );
            assert_eq!(
                is_allowed_client_notification(method),
                expected_allowed,
                "seed={SEED:#x} case={case} method={method}: allowlist mismatch"
            );

            // Invariant 3: `[notification, request]` batch ALWAYS sets `is_batch == true`.
            let mixed_batch = json!([
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": case, "method": method, "params": {}}
            ])
            .to_string();
            let framed_mixed = frame_line_batch(&mixed_batch);
            assert!(
                framed_mixed.is_batch,
                "seed={SEED:#x} case={case}: array batch must preserve is_batch=true"
            );
            assert_eq!(framed_mixed.entries.len(), 2);

            // Invariant 4: child demux NEVER classifies any frame with `method`
            // (even if it also has `id` + `result`/`error`!) as `Response`, and
            // NEVER classifies any frame missing both `result` and `error` as `Response`.
            let has_id = next_u64() % 3 != 0;
            let null_id = has_id && next_u64() % 4 == 0;
            let has_method = next_u64() % 2 == 0;
            let has_result = next_u64() % 2 == 0;
            let has_error = next_u64() % 3 == 0;
            let mut obj = serde_json::Map::new();
            obj.insert("jsonrpc".to_string(), json!("2.0"));
            if has_id {
                obj.insert(
                    "id".to_string(),
                    if null_id { Value::Null } else { json!(case) },
                );
            }
            if has_method {
                obj.insert("method".to_string(), json!(method));
            }
            if has_result {
                obj.insert("result".to_string(), json!({"content": []}));
            }
            if has_error {
                obj.insert("error".to_string(), json!({"code": -32000, "message": "e"}));
            }
            let frame = Value::Object(obj);
            let classified = classify_child_message(&frame);
            if has_method || (!has_result && !has_error) || !has_id || null_id {
                assert!(
                    !matches!(classified, ChildInboundMessage::Response { .. }),
                    "seed={SEED:#x} case={case}: illegal Response classification for {frame} -> {classified:?}"
                );
            } else {
                assert_eq!(
                    classified,
                    ChildInboundMessage::Response { id: json!(case) },
                    "seed={SEED:#x} case={case}: valid response misclassified for {frame}"
                );
            }
        }
    }
}
