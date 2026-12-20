//! A stream that ends while a tool call is still open: the call is evaluated, its
//! bytes are unchanged, and its audit row says so
//! (`delivery: salvaged_at_stream_end`). Complete calls are never stamped.
//!
//! Boundary: a loopback fake upstream, the real `provider_response` driver and the
//! client-bound body on one side; the audit store and trace store on the other. The
//! `delivery` key is read from the serialized audit event so these tests compile (and
//! the stamp assertions fail) against a tree without the field.
//!
//! Mutation checks (each must fail the named tests and no others):
//! - delete `self.salvaging_at_stream_end = true` in `StreamPipeline::finish_with_context`:
//!   every `truncated_*` test and `deny_on_a_call_that_never_completed_*` fails, the
//!   `complete_*`, item-completed and benign controls pass;
//! - stamp unconditionally (drop the `!partial.item_done` term, or stamp in `finalize_one`
//!   whatever the stream state): every `complete_*` control fails, and removing only the
//!   `item_done` term fails the item-completed tests.

use super::*;

use serde_json::json;
use tokio::io::AsyncWriteExt;

const MARKER: &str = "mw-salvage-marker";
const MARKER_ROW: &str = "mw_salvage_probe";

struct Stores {
    errors: Arc<std::sync::Mutex<ErrorStore>>,
    traces: Arc<RwLock<TraceStore>>,
    replays: Arc<RwLock<SessionReplayStore>>,
    audit: Arc<InMemoryAuditStore>,
}

impl Stores {
    fn new() -> Self {
        Self {
            errors: Arc::new(std::sync::Mutex::new(ErrorStore::new())),
            traces: Arc::new(RwLock::new(TraceStore::new())),
            replays: Arc::new(RwLock::new(SessionReplayStore::new())),
            audit: Arc::new(InMemoryAuditStore::new(32)),
        }
    }
}

fn test_config() -> (ModelWardenConfig, tempfile::TempDir) {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let signing_key_path = dir.path().join("audit-chain-signing-key");
    mw_core::sensitive_file::write_sensitive_file_sync(&signing_key_path, &[7u8; 32]).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.persist_enabled = false;
    config.audit.log_dir = dir.path().join("audit-log").to_string_lossy().into_owned();
    config.audit_chain.signing_key_path = signing_key_path.to_string_lossy().into_owned();
    config.wrapper_runtime.workspace_root = "/tmp/modelwarden-salvaged-call-test".into();
    config.heuristic_patterns = vec![json!({
        "name": MARKER_ROW,
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert marker for the salvaged-call tests.",
        "enabled": "true",
        "allowed_dirs": null
    })];
    (config, dir)
}

fn entry(format: ProviderFormat) -> mw_core::types::ProviderEntry {
    mw_core::types::ProviderEntry {
        auth_style: None,
        transport_inferred: false,
        api_keys: Vec::new(),
        context_window: None,
        context_window_source: None,
        name: "salvaged-call-provider".into(),
        endpoint: "http://127.0.0.1/unused".into(),
        api_key: String::new(),
        auth: None,
        format,
        priority: 1,
        model: "salvaged-call-model".into(),
        chatgpt_subscription: false,
        claude_subscription_endpoint: false,
        account_ref: None,
        time_schedule: None,
        thinking_profile: None,
        transparent_forward: false,
        thinking_wire: None,
        output_limit: None,
        native_thinking_budgets: false,
        thinking_rounding: Default::default(),
        post_quantum_key_exchange: None,
        session_header: None,
        parameter_overrides: None,
    }
}

/// Serve `body`, then end the response cleanly (the proxy sees an ordinary EOF).
async fn clean_eof_upstream(body: Vec<u8>) -> reqwest::Response {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            super::tests::read_fixture_request_headers(&mut stream)
                .await
                .expect("raw SSE fixture request headers");
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.ok();
            stream.write_all(&body).await.ok();
            stream.flush().await.ok();
        }
    });
    reqwest::Client::new()
        .get(format!("http://{address}"))
        .send()
        .await
        .unwrap()
}

/// Serve `body`, then break the chunked framing so the proxy's read fails.
async fn broken_upstream(body: Vec<u8>) -> reqwest::Response {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            super::tests::read_fixture_request_headers(&mut stream)
                .await
                .expect("raw SSE fixture request headers");
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .ok();
            stream
                .write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .ok();
            stream.write_all(&body).await.ok();
            stream.write_all(b"\r\nzz\r\nbroken\r\n").await.ok();
            stream.flush().await.ok();
        }
    });
    reqwest::Client::new()
        .get(format!("http://{address}"))
        .send()
        .await
        .unwrap()
}

struct Outcome {
    /// Everything the client received before the body ended or errored.
    client_bytes: String,
    /// True when the client body ended with an error rather than cleanly.
    client_error: bool,
    /// Audit events as serialized JSON, oldest first.
    events: Vec<Value>,
    trace_tool_calls: Option<u32>,
}

async fn drive(format: ProviderFormat, upstream: reqwest::Response) -> Outcome {
    let (config, _dir) = test_config();
    let entry = entry(format);
    let request_body = json!({"model": "salvaged-call-model", "messages": [], "stream": true});
    let stores = Stores::new();
    let trace_id = Uuid::new_v4();
    let pipeline = crate::pipeline::template::template_for_test(
        &config,
        crate::pipeline::template::TemplateParts {
            audit_store: Some(stores.audit.clone()),
            trace_store: Some(stores.traces.clone()),
            ..Default::default()
        },
    );
    let wrapper: Arc<dyn WrapperClient + Send + Sync> = Arc::new(LoopbackWrapper::with_config(
        WrapperConfig::for_workspace("/tmp/modelwarden-salvaged-call-test"),
    ));
    let context = ProviderResponseContext {
        context_fit: None,
        allocation_view: None,
        health_outcome: None,
        parser_format: entry.format.clone(),
        leakage: None,
        behavioral_detector: None,
        response: ForwardedResponse {
            status: 200,
            headers: upstream.headers().clone(),
            body: ForwardedBody::Stream(upstream),
            prefix_bytes: None,
            opening_error: None,
            precollected_bridged_sse: None,
        },
        entry: &entry,
        config: &config,
        request_body: Some(&request_body),
        dlp_notice: None,
        route_canonical: Some("salvaged-call-route".into()),
        route_key: Some("salvaged-call-route".into()),
        session_id: "salvaged-call-session".into(),
        trace_id,
        pipeline,
        wrapper,
        judge_concurrency: JudgeConcurrencyLimiter::default(),
        audit_store: stores.audit.clone(),
        observability_store: None,
        trace_store: Some(stores.traces.clone()),
        session_replay_store: Some(stores.replays.clone()),
        error_store: Some(stores.errors.clone()),
        total_blocks: None,
        approvals_runtime: None,
        provider_credentials: None,
        wrapper_credentials: None,
        logging_snapshot: None,
        approvals_kill_switch: None,
        approvals_entitled: None,
        session_denial_tracker: None,
        session_is_explicit: true,
        judge_client_root: None,
        client_identity: None,
        client_context: None,
        wrapper_peer: Default::default(),
        approval_scope: Default::default(),
        enforcement_mode: None,
        served_endpoint: mw_core::policy_rules::ServedEndpoint::ChatCompletions,
    };
    let response = provider_response(context).await;
    let mut body = response.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let mut client_error = false;
    while let Some(frame) = body.next().await {
        match frame {
            Ok(data) => bytes.extend_from_slice(&data),
            Err(_) => {
                client_error = true;
                break;
            }
        }
    }
    let events = stores
        .audit
        .events()
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    let trace_tool_calls = stores
        .traces
        .read()
        .await
        .get(trace_id)
        .map(|t| t.tool_call_count);
    Outcome {
        client_bytes: String::from_utf8_lossy(&bytes).into_owned(),
        client_error,
        events,
        trace_tool_calls,
    }
}

fn sse(event: &str, value: Value) -> Vec<u8> {
    format!("event: {event}\ndata: {value}\n\n").into_bytes()
}

fn data_only(value: Value) -> Vec<u8> {
    format!("data: {value}\n\n").into_bytes()
}

fn cat(parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.into_iter().flatten().collect()
}

// ---- Responses -----------------------------------------------------------------

fn responses_head(call_id: &str) -> Vec<Vec<u8>> {
    vec![
        sse(
            "response.created",
            json!({"type":"response.created","response":{"id":"resp_1","status":"in_progress"}}),
        ),
        sse(
            "response.output_item.added",
            json!({"type":"response.output_item.added","output_index":0,
                   "item":{"type":"function_call","id":"fc_1","call_id":call_id,
                           "name":"exec_command","arguments":""}}),
        ),
    ]
}

fn responses_delta(partial: &str) -> Vec<u8> {
    sse(
        "response.function_call_arguments.delta",
        json!({"type":"response.function_call_arguments.delta","output_index":0,
               "item_id":"fc_1","delta":partial}),
    )
}

fn responses_item(call_id: &str, arguments: &str) -> Value {
    json!({"type":"function_call","id":"fc_1","call_id":call_id,
           "name":"exec_command","arguments":arguments})
}

/// `function_call_arguments.done`: the arguments are complete, the item is not.
fn responses_arguments_done(arguments: &str) -> Vec<u8> {
    sse(
        "response.function_call_arguments.done",
        json!({"type":"response.function_call_arguments.done","output_index":0,
               "item_id":"fc_1","arguments":arguments}),
    )
}

/// The call's own completion frame.
fn responses_item_done(call_id: &str, arguments: &str) -> Vec<u8> {
    sse(
        "response.output_item.done",
        json!({"type":"response.output_item.done","output_index":0,
               "item":responses_item(call_id, arguments)}),
    )
}

/// The terminal event with its snapshot.
fn responses_completed(call_id: &str, arguments: &str) -> Vec<u8> {
    sse(
        "response.completed",
        json!({"type":"response.completed",
               "response":{"id":"resp_1","status":"completed",
                           "output":[responses_item(call_id, arguments)],
                           "usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}),
    )
}

/// Every frame that closes a call and the response.
fn responses_tail(call_id: &str, arguments: &str) -> Vec<Vec<u8>> {
    vec![
        responses_arguments_done(arguments),
        responses_item_done(call_id, arguments),
        responses_completed(call_id, arguments),
    ]
}

fn delivery_of(event: &Value) -> Option<&str> {
    event.get("delivery").and_then(Value::as_str)
}

fn exec_events(outcome: &Outcome) -> Vec<&Value> {
    outcome
        .events
        .iter()
        .filter(|event| event["tool_name"] == "exec_command" || event["tool_name"] == "bash")
        .collect()
}

/// T-A: the stream ends mid-arguments without an authoritative terminal marker.
/// Antinomy #010 Bug 8: the incomplete pending call fails closed (disarmed,
/// never released raw as Allow), the stream reports `response.incomplete`
/// (`stream_truncated`), and its audit row is stamped `salvaged_at_stream_end`.
#[tokio::test]
async fn truncated_responses_call_is_stamped_and_its_bytes_are_unchanged() {
    let mut parts = responses_head("call_trunc");
    parts.push(responses_delta("{\"cmd\":\"echo hel"));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;

    // Client bytes: disarmed fail-closed stub + honest `response.incomplete`,
    // never `response.completed` and never the raw incomplete arguments.
    assert!(!outcome.client_bytes.contains("echo hel"));
    assert!(!outcome.client_bytes.contains("response.completed"));
    assert!(outcome.client_bytes.contains("response.incomplete"));
    assert!(outcome.client_bytes.contains("BLOCKED by ModelWarden"));
    assert!(!outcome.client_error);

    // Audit: evaluated, blocked/disarmed, and stamped `salvaged_at_stream_end`.
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(
        rows[0]["final_action"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .starts_with("deny"),
        "{}",
        rows[0]["final_action"]
    );
    assert!(
        rows[0]["tool_args_redacted"]
            .to_string()
            .contains("_parse_error")
    );
    assert_eq!(delivery_of(rows[0]), Some("salvaged_at_stream_end"));
    // Trace: tool_call_count keeps its meaning (the evaluated call is counted).
    assert_eq!(outcome.trace_tool_calls, Some(1));
}

/// T-B: negative control. The same call, completed, is never stamped, and the
/// client receives its completion.
#[tokio::test]
async fn complete_responses_call_is_not_stamped() {
    let mut parts = responses_head("call_done");
    parts.push(responses_delta("{\"cmd\":\"echo hello\"}"));
    parts.extend(responses_tail("call_done", "{\"cmd\":\"echo hello\"}"));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;

    assert!(outcome.client_bytes.contains("response.completed"));
    assert!(outcome.client_bytes.contains("response.output_item.done"));
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(delivery_of(rows[0]).is_none(), "{}", rows[0]);
    assert!(rows[0].get("delivery").is_none(), "old form is unchanged");
    assert_eq!(outcome.trace_tool_calls, Some(1));
}

/// L1 (Reviewer P1, 2026-11-29; review #22826): a complete call read from the
/// upstream response whose own command carries ModelWarden's block notice is
/// marked `block_notice_in_response` (its own field, not a `delivery` value);
/// bytes and verdict are as for any complete call.
#[tokio::test]
async fn a_block_notice_in_the_upstream_response_is_marked() {
    let stub = crate::block::format_disarmed_command("approval expired");
    let arguments = json!({"cmd": stub}).to_string();
    let mut parts = responses_head("call_stub");
    parts.push(responses_delta(&arguments));
    parts.extend(responses_tail("call_stub", &arguments));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;

    assert!(outcome.client_bytes.contains("response.completed"));
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert_eq!(rows[0]["block_notice_in_response"], true, "{}", rows[0]);
    assert_eq!(delivery_of(rows[0]), None);
    assert!(
        rows[0]["final_action"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .starts_with("allow"),
        "audit only: {}",
        rows[0]["final_action"]
    );
}

fn is_deny(row: &Value) -> bool {
    row["final_action"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .starts_with("deny")
}

/// T-C (a): a Deny is kept and still stamped when the call was still open: its
/// arguments finished (`arguments.done`) but the item never completed and the terminal
/// event never arrived (Responses finalizes calls only at the terminal).
#[tokio::test]
async fn deny_on_a_call_that_never_completed_is_kept_and_stamped() {
    let arguments = format!("{{\"cmd\":\"echo {MARKER}\"}}");
    let mut parts = responses_head("call_deny");
    parts.push(responses_delta(&arguments));
    parts.push(responses_arguments_done(&arguments));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;

    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(is_deny(rows[0]), "{}", rows[0]["final_action"]);
    assert!(rows[0]["heuristic_result"].to_string().contains(MARKER_ROW));
    assert_eq!(delivery_of(rows[0]), Some("salvaged_at_stream_end"));
    // The client gets the blocked replacement, never the original marker command,
    // and no completion of the response.
    assert!(
        outcome.client_bytes.contains("BLOCKED by ModelWarden"),
        "{}",
        outcome.client_bytes
    );
    assert!(
        !outcome.client_bytes.contains(MARKER),
        "the denied command must not reach the client"
    );
    assert!(!outcome.client_bytes.contains("response.completed"));
}

/// T-C (b): the call's own `output_item.done` arrived and only `response.completed`
/// is missing. The call did complete, so its Deny is kept and NOT stamped.
#[tokio::test]
async fn deny_on_a_call_whose_item_completed_is_kept_and_not_stamped() {
    let arguments = format!("{{\"cmd\":\"echo {MARKER}\"}}");
    let mut parts = responses_head("call_deny_item");
    parts.push(responses_delta(&arguments));
    parts.push(responses_arguments_done(&arguments));
    parts.push(responses_item_done("call_deny_item", &arguments));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(is_deny(rows[0]), "{}", rows[0]["final_action"]);
    assert!(delivery_of(rows[0]).is_none(), "{}", rows[0]);
    assert!(!outcome.client_bytes.contains("response.completed"));

    // The same Deny on a fully completed stream carries no stamp either.
    let mut parts = responses_head("call_deny_done");
    parts.push(responses_delta(&arguments));
    parts.extend(responses_tail("call_deny_done", &arguments));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(is_deny(rows[0]));
    assert!(delivery_of(rows[0]).is_none());
}

/// A benign call whose `output_item.done` arrived before the stream was cut is
/// Allowed and not stamped (the client received a completed item).
#[tokio::test]
async fn benign_call_with_item_done_but_no_terminal_event_is_not_stamped() {
    let arguments = "{\"cmd\":\"echo hello\"}";
    let mut parts = responses_head("call_item_done");
    parts.push(responses_delta(arguments));
    parts.push(responses_arguments_done(arguments));
    parts.push(responses_item_done("call_item_done", arguments));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert!(!is_deny(rows[0]));
    assert!(delivery_of(rows[0]).is_none(), "{}", rows[0]);
    assert!(outcome.client_bytes.contains("response.output_item.done"));
    assert!(!outcome.client_bytes.contains("response.completed"));
}

// ---- Chat Completions ------------------------------------------------------------

fn chat_tool_chunk(arguments: &str, finish: Option<&str>) -> Vec<u8> {
    data_only(json!({"choices":[{"index":0,
        "delta":{"tool_calls":[{"index":0,"id":"call_chat","type":"function",
                                "function":{"name":"bash","arguments":arguments}}]},
        "finish_reason":finish}]}))
}

/// T-D (Chat): no `finish_reason`, no `[DONE]`: stamped. With them: not stamped.
#[tokio::test]
async fn chat_call_is_stamped_only_when_the_stream_ended_first() {
    let truncated = drive(
        ProviderFormat::OpenAI,
        clean_eof_upstream(chat_tool_chunk("{\"command\":\"echo hel", None)).await,
    )
    .await;
    let rows = exec_events(&truncated);
    assert_eq!(rows.len(), 1, "{:?}", truncated.events);
    assert_eq!(delivery_of(rows[0]), Some("salvaged_at_stream_end"));
    assert!(
        !truncated
            .client_bytes
            .contains("finish_reason\":\"tool_calls")
    );

    let complete = drive(
        ProviderFormat::OpenAI,
        clean_eof_upstream(cat(vec![
            chat_tool_chunk("{\"command\":\"echo hello\"}", None),
            data_only(json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})),
            b"data: [DONE]\n\n".to_vec(),
        ]))
        .await,
    )
    .await;
    let rows = exec_events(&complete);
    assert_eq!(rows.len(), 1, "{:?}", complete.events);
    assert!(delivery_of(rows[0]).is_none(), "{}", rows[0]);
}

// ---- Anthropic -------------------------------------------------------------------

fn anthropic_head() -> Vec<Vec<u8>> {
    vec![
        sse(
            "message_start",
            json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant",
                   "content":[],"model":"m","usage":{"input_tokens":1,"output_tokens":0}}}),
        ),
        sse(
            "content_block_start",
            json!({"type":"content_block_start","index":0,
                   "content_block":{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}}),
        ),
    ]
}

fn anthropic_delta(partial: &str) -> Vec<u8> {
    sse(
        "content_block_delta",
        json!({"type":"content_block_delta","index":0,
               "delta":{"type":"input_json_delta","partial_json":partial}}),
    )
}

/// T-D (Anthropic): a block cut before `content_block_stop` is stamped; a stopped
/// block is not.
#[tokio::test]
async fn anthropic_call_is_stamped_only_when_the_stream_ended_first() {
    let mut parts = anthropic_head();
    parts.push(anthropic_delta("{\"command\":\"echo hel"));
    let truncated = drive(
        ProviderFormat::Anthropic,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;
    let rows = exec_events(&truncated);
    assert_eq!(rows.len(), 1, "{:?}", truncated.events);
    assert_eq!(delivery_of(rows[0]), Some("salvaged_at_stream_end"));
    assert!(!truncated.client_bytes.contains("echo hel"));
    assert!(truncated.client_bytes.contains("BLOCKED by ModelWarden"));
    assert!(!truncated.client_bytes.contains("message_stop"));

    let mut parts = anthropic_head();
    parts.push(anthropic_delta("{\"command\":\"echo hello\"}"));
    parts.push(sse(
        "content_block_stop",
        json!({"type":"content_block_stop","index":0}),
    ));
    parts.push(sse(
        "message_delta",
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":1}}),
    ));
    parts.push(sse("message_stop", json!({"type":"message_stop"})));
    let complete = drive(
        ProviderFormat::Anthropic,
        clean_eof_upstream(cat(parts)).await,
    )
    .await;
    let rows = exec_events(&complete);
    assert_eq!(rows.len(), 1, "{:?}", complete.events);
    assert!(delivery_of(rows[0]).is_none(), "{}", rows[0]);
}

// ---- Read error ------------------------------------------------------------------

/// T-D (read error): the connection breaks mid-call. The call is still evaluated
/// and audited and is stamped; its frames are not sent to the client (they never
/// were on this path).
#[tokio::test]
async fn read_error_mid_call_stamps_the_row_and_sends_no_tool_frames() {
    let mut parts = responses_head("call_broken");
    parts.push(responses_delta("{\"cmd\":\"echo hel"));
    let outcome = drive(
        ProviderFormat::OpenAIResponses,
        broken_upstream(cat(parts)).await,
    )
    .await;

    assert!(outcome.client_error, "the read failure reaches the client");
    assert!(!outcome.client_bytes.contains("call_broken"));
    let rows = exec_events(&outcome);
    assert_eq!(rows.len(), 1, "{:?}", outcome.events);
    assert_eq!(delivery_of(rows[0]), Some("salvaged_at_stream_end"));
}
