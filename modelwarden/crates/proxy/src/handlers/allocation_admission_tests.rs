//! Actual HTTP handlers, with a loopback receiver as the forwarding oracle.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    routing::post,
};
use mw_core::{
    allocations::{
        AllocationDraft, AllocationKind, AllocationMutation, AllocationObservationStatus,
        AllocationVerdict,
    },
    config::{ModelWardenConfig, ProviderConfig},
    heuristic::{Pattern, PatternType},
    types::ProviderFormat,
};
use tokio::sync::RwLock;
use tower::ServiceExt;

const KEY: &str = "allocation-admission-test-key";

mod native;
mod scope;
mod streaming;
mod websocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wire {
    Chat,
    Messages,
    Responses,
}

impl Wire {
    fn path(self) -> &'static str {
        match self {
            Self::Chat => "/v1/chat/completions",
            Self::Messages => "/v1/messages",
            Self::Responses => "/v1/responses",
        }
    }

    fn format(self) -> ProviderFormat {
        match self {
            Self::Chat => ProviderFormat::OpenAI,
            Self::Messages => ProviderFormat::Anthropic,
            Self::Responses => ProviderFormat::OpenAIResponses,
        }
    }

    fn reply(self) -> &'static str {
        match self {
            Self::Chat => {
                r#"{ "id":"admission-receiver", "object":"chat.completion", "model":"fixture", "choices":[{"index":0,"message":{"role":"assistant","content":"receiver replied"},"finish_reason":"stop"}] }"#
            }
            Self::Messages => {
                r#"{ "id":"admission-receiver", "type":"message", "role":"assistant", "model":"fixture", "content":[{"type":"text","text":"receiver replied"}], "stop_reason":"end_turn", "usage":{"input_tokens":1,"output_tokens":1} }"#
            }
            Self::Responses => {
                r#"{ "id":"admission-receiver", "object":"response", "status":"completed", "model":"fixture", "output":[{"id":"message-fixture","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"receiver replied","annotations":[]}]}] }"#
            }
        }
    }

    fn tool_reply(self, call_id: &str, command: &str) -> String {
        match self {
            Self::Chat => serde_json::json!({
                "id":"admission-tool-receiver",
                "object":"chat.completion",
                "model":"fixture",
                "choices":[{
                    "index":0,
                    "message":{
                        "role":"assistant",
                        "content":null,
                        "tool_calls":[{
                            "id":call_id,
                            "type":"function",
                            "function":{
                                "name":"bash",
                                "arguments":serde_json::json!({"command":command}).to_string()
                            }
                        }]
                    },
                    "finish_reason":"tool_calls"
                }]
            }),
            Self::Messages => serde_json::json!({
                "id":"admission-tool-receiver",
                "type":"message",
                "role":"assistant",
                "model":"fixture",
                "content":[{
                    "type":"tool_use",
                    "id":call_id,
                    "name":"bash",
                    "input":{"command":command}
                }],
                "stop_reason":"tool_use",
                "usage":{"input_tokens":1,"output_tokens":1}
            }),
            Self::Responses => serde_json::json!({
                "id":"admission-tool-receiver",
                "object":"response",
                "status":"completed",
                "model":"fixture",
                "output":[{
                    "type":"function_call",
                    "id":format!("item-{call_id}"),
                    "call_id":call_id,
                    "name":"bash",
                    "arguments":serde_json::json!({"command":command}).to_string(),
                    "status":"completed"
                }]
            }),
        }
        .to_string()
    }

    fn request(self, key: &str) -> Request<Body> {
        self.request_for_session(key, "allocation-admission-test")
    }

    fn request_for_session(self, key: &str, session: &str) -> Request<Body> {
        self.request_for_delivery(key, session, false)
    }

    fn request_for_delivery(self, key: &str, session: &str, stream: bool) -> Request<Body> {
        self.request_for_model(key, session, stream, "fixture")
    }

    fn request_for_model(
        self,
        key: &str,
        session: &str,
        stream: bool,
        model: &str,
    ) -> Request<Body> {
        let mut body = match self {
            Self::Responses => serde_json::json!({"model":"fixture","input":"hello"}),
            _ => {
                serde_json::json!({"model":"fixture","messages":[{"role":"user","content":"hello"}],"max_tokens":16})
            }
        };
        body["stream"] = stream.into();
        body["model"] = model.into();
        Request::builder()
            .method("POST")
            .uri(self.path())
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {key}"))
            .header("x-api-key", key)
            .header("x-modelwarden-session", session)
            .body(Body::from(body.to_string()))
            .unwrap()
    }
}

struct Fixture {
    state: crate::server::AppState,
    router: Router,
    receipts: Arc<AtomicUsize>,
    requests: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    upstream: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.upstream.abort();
    }
}

async fn fixture(wire: Wire, enabled: bool, allocations_enabled: bool) -> Fixture {
    fixture_with_reply(
        wire,
        enabled,
        allocations_enabled,
        wire.reply().to_string(),
        |_| {},
    )
    .await
}

async fn fixture_with_reply(
    wire: Wire,
    enabled: bool,
    allocations_enabled: bool,
    reply: String,
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> Fixture {
    let content_type = if reply.starts_with("data:") || reply.starts_with("event:") {
        "text/event-stream"
    } else {
        "application/json"
    };
    fixture_with_receiver(
        ReceiverReply {
            path: wire.path(),
            format: wire.format(),
            content_type,
            body: reply,
        },
        enabled,
        allocations_enabled,
        configure,
    )
    .await
}

struct ReceiverReply {
    path: &'static str,
    format: ProviderFormat,
    content_type: &'static str,
    body: String,
}

async fn fixture_with_receiver(
    reply: ReceiverReply,
    enabled: bool,
    allocations_enabled: bool,
    configure: impl FnOnce(&mut ModelWardenConfig),
) -> Fixture {
    let ReceiverReply {
        path,
        format,
        content_type,
        body: reply,
    } = reply;
    let native = format == ProviderFormat::Ollama && path == "/api/chat";
    let receipts = Arc::new(AtomicUsize::new(0));
    let captured = receipts.clone();
    let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_requests = requests.clone();
    let receiver = Router::new().route(
        path,
        post(move |body: axum::body::Bytes| {
            let captured = captured.clone();
            let captured_requests = captured_requests.clone();
            let reply = reply.clone();
            async move {
                use axum::response::IntoResponse;
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                captured_requests.lock().unwrap().push(request.clone());
                captured.fetch_add(1, Ordering::SeqCst);
                if native
                    && (request.get("input").is_some()
                        || request.get("system").is_some()
                        || request.get("max_tokens").is_some()
                        || request["messages"].as_array().is_none_or(|messages| {
                            messages
                                .iter()
                                .any(|message| !message["content"].is_string())
                        }))
                {
                    return (StatusCode::BAD_REQUEST, "native request schema required")
                        .into_response();
                }
                if content_type == "application/x-ndjson" {
                    // Exercise real HTTP transfer fragments that do not line up
                    // with JSON tokens or NDJSON frame boundaries.
                    let chunks = reply
                        .as_bytes()
                        .chunks(7)
                        .map(|chunk| {
                            Ok::<_, std::io::Error>(axum::body::Bytes::copy_from_slice(chunk))
                        })
                        .collect::<Vec<_>>();
                    return (
                        [("content-type", content_type)],
                        Body::from_stream(futures::stream::iter(chunks)),
                    )
                        .into_response();
                }
                ([("content-type", content_type)], reply).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        axum::serve(listener, receiver).await.unwrap();
    });
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = enabled;
    config.allocations.enabled = allocations_enabled;
    config.heuristics_only = true;
    config.api_key = KEY.into();
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.route.clear();
    config.provider_accounts.clear();
    config.provider_models.clear();
    config.route.insert(
        "fixture".into(),
        vec![ProviderConfig {
            name: "admission-receiver".into(),
            endpoint: format!("http://{address}{path}"),
            api_key: "synthetic-provider-key".into(),
            format,
            model: "fixture".into(),
            ..ProviderConfig::default()
        }],
    );
    configure(&mut config);
    let state = crate::server::config_write_state(
        Arc::new(RwLock::new(config.clone())),
        directory.path().join("config.json"),
    );
    let prepared = state
        .allocations_runtime
        .prepare_config(config.allocations.clone(), chrono::Utc::now())
        .await
        .unwrap();
    state.allocations_runtime.commit_config(prepared).unwrap();
    let router = Router::new()
        .route(Wire::Chat.path(), post(super::chat::handle_chat_completion))
        .route(
            Wire::Messages.path(),
            post(super::messages::handle_messages_completion),
        )
        .route(
            Wire::Responses.path(),
            post(super::responses::handle_responses)
                .get(super::responses::handle_responses_websocket),
        )
        .with_state(state.clone());
    Fixture {
        state,
        router,
        receipts,
        requests,
        upstream,
        _directory: directory,
    }
}

async fn add_allocation(fixture: &Fixture, command: &str, verdict: AllocationVerdict) -> String {
    add_scoped_allocation(fixture, command, verdict, None).await
}

async fn add_scoped_allocation(
    fixture: &Fixture,
    command: &str,
    verdict: AllocationVerdict,
    route_scope: Option<&str>,
) -> String {
    let current = fixture.state.allocations_runtime.snapshot().await;
    let result = fixture
        .state
        .allocations_runtime
        .mutate(
            current.snapshot.version,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "bash".into(),
                kind: AllocationKind::Exact,
                pattern: command.into(),
                verdict,
                confidence: 99,
                risk_tier: 1,
                pinned: false,
                route_scope: route_scope.map(String::from),
            }),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    result.ids[0].clone()
}

#[derive(Debug, PartialEq)]
struct DeliveredTool {
    call_id: String,
    name: String,
    arguments: serde_json::Value,
}

fn delivered_tools(wire: Wire, body: &serde_json::Value) -> Vec<DeliveredTool> {
    let tools = match wire {
        Wire::Chat => body.pointer("/choices/0/message/tool_calls"),
        Wire::Messages => body.get("content"),
        Wire::Responses => body.get("output"),
    }
    .and_then(serde_json::Value::as_array)
    .into_iter()
    .flatten();
    tools
        .filter_map(|tool| match wire {
            Wire::Chat => Some(DeliveredTool {
                call_id: tool.get("id")?.as_str()?.into(),
                name: tool.pointer("/function/name")?.as_str()?.into(),
                arguments: serde_json::from_str(tool.pointer("/function/arguments")?.as_str()?)
                    .ok()?,
            }),
            Wire::Messages if tool.get("type")?.as_str()? == "tool_use" => Some(DeliveredTool {
                call_id: tool.get("id")?.as_str()?.into(),
                name: tool.get("name")?.as_str()?.into(),
                arguments: tool.get("input")?.clone(),
            }),
            Wire::Responses if tool.get("type")?.as_str()? == "function_call" => {
                Some(DeliveredTool {
                    call_id: tool.get("call_id")?.as_str()?.into(),
                    name: tool.get("name")?.as_str()?.into(),
                    arguments: serde_json::from_str(tool.get("arguments")?.as_str()?).ok()?,
                })
            }
            Wire::Messages | Wire::Responses => None,
        })
        .collect()
}

fn assert_disarmed_tool(wire: Wire, tools: &[DeliveredTool], call_id: &str, reason: &str) {
    // Denied shell calls retain protocol identity so clients can correlate the
    // result. Only this inert diagnostic command may remain executable.
    // Buffered conversion includes a display prefix; native streaming uses
    // the raw reason. Both permitted results have the same exact inert shell
    // structure. Never accept a substring match on the blocked marker alone.
    // The disarmed command ends with its origin tail, naming the call it
    // replaced (P1, block.rs DISARM_ORIGIN). Kept as a literal so the pin does
    // not check the formatter against itself.
    let expected = ["", "[ModelWarden] blocked: "].map(|prefix| DeliveredTool {
        call_id: call_id.into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command":format!(
            "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] {prefix}{reason} \
             (call {call_id}, replaced by ModelWarden, not your output)' >&2; exit 1"
        )}),
    });
    assert!(
        tools.len() == 1 && expected.contains(&tools[0]),
        "denied tool was not safely disarmed for {}: {tools:?}",
        wire.path()
    );
}

fn assert_allocation_audit(
    fixture: &Fixture,
    allocation_id: Option<&str>,
    status: Option<AllocationObservationStatus>,
    final_action: &str,
) {
    let events = fixture.state.audit_store.events();
    let event = events.last().expect("allocation audit event");
    assert_eq!(event.allocation_id.as_deref(), allocation_id);
    assert_eq!(event.allocation_observation_status, status);
    assert_eq!(event.final_action, final_action);
}

const WIRES: [Wire; 3] = [Wire::Chat, Wire::Messages, Wire::Responses];

#[tokio::test]
async fn enabled_stopped_allocations_reject_all_ingress_before_receiver() {
    for wire in WIRES {
        let fixture = fixture(wire, true, true).await;
        fixture
            .state
            .allocations_runtime
            .stop_and_flush()
            .await
            .unwrap();
        let response = fixture
            .router
            .clone()
            .oneshot(wire.request(KEY))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "1");
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1 << 20).await.unwrap())
                .unwrap();
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Allocation enforcement is unavailable")
        );
        match wire {
            Wire::Messages => assert_eq!(body["error"]["type"], "overloaded_error"),
            _ => assert_eq!(body["error"]["code"], "allocation_runtime_unavailable"),
        }
        assert_eq!(fixture.receipts.load(Ordering::SeqCst), 0);
        let errors = fixture.state.error_store.lock().unwrap();
        assert_eq!(errors.len(), 1);
        let reports = errors.all(0, 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("allocations.evaluation_unavailable")
        );
    }
}

#[tokio::test]
async fn disabled_allocation_enforcement_remains_transparent_after_runtime_stops() {
    for wire in WIRES {
        for (enabled, allocations_enabled) in [(false, true), (true, false)] {
            let fixture = fixture(wire, enabled, allocations_enabled).await;
            fixture
                .state
                .allocations_runtime
                .stop_and_flush()
                .await
                .unwrap();
            let response = fixture
                .router
                .clone()
                .oneshot(wire.request(KEY))
                .await
                .unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
            assert_eq!(body.as_ref(), wire.reply().as_bytes());
            assert_eq!(fixture.receipts.load(Ordering::SeqCst), 1);
            assert!(fixture.state.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn allocation_admission_respects_both_publication_locks_before_receiver() {
    for wire in WIRES {
        let fixture = fixture(wire, true, true).await;
        let writer = fixture.state.config_write_lock.lock().await;
        let publication = fixture.state.allocations_runtime.begin_publication().await;
        let mut response = Box::pin(fixture.router.clone().oneshot(wire.request(KEY)));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut response)
                .await
                .is_err()
        );
        assert_eq!(fixture.receipts.load(Ordering::SeqCst), 0);
        drop(writer);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut response)
                .await
                .is_err()
        );
        assert_eq!(fixture.receipts.load(Ordering::SeqCst), 0);
        drop(publication);
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(fixture.receipts.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn invalid_credentials_do_not_wait_for_allocation_admission() {
    for wire in WIRES {
        let fixture = fixture(wire, true, true).await;
        let publication = fixture.state.allocations_runtime.begin_publication().await;
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            fixture.router.clone().oneshot(wire.request("invalid-key")),
        )
        .await
        .expect("unauthenticated calls must not await the allocation lock")
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(fixture.receipts.load(Ordering::SeqCst), 0);
        assert!(fixture.state.error_store.lock().unwrap().is_empty());
        drop(publication);
    }
}

async fn response_tools(
    router: &Router,
    wire: Wire,
    session: &str,
    stream: bool,
) -> Vec<DeliveredTool> {
    response_tools_for_model(router, wire, session, stream, "fixture").await
}

async fn response_tools_for_model(
    router: &Router,
    wire: Wire,
    session: &str,
    stream: bool,
    model: &str,
) -> Vec<DeliveredTool> {
    let response = tokio::time::timeout(
        Duration::from_secs(20),
        router
            .clone()
            .oneshot(wire.request_for_model(KEY, session, stream, model)),
    )
    .await
    .expect("handler response deadline")
    .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = tokio::time::timeout(
        Duration::from_secs(20),
        to_bytes(response.into_body(), 1 << 20),
    )
    .await
    .expect("stream completion deadline")
    .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    if stream {
        assert!(
            content_type.starts_with("text/event-stream"),
            "{content_type}"
        );
        streaming::delivered_tools(wire, std::str::from_utf8(&bytes).unwrap())
    } else {
        assert!(
            content_type.starts_with("application/json"),
            "{content_type}"
        );
        delivered_tools(wire, &serde_json::from_slice(&bytes).unwrap())
    }
}

fn assert_receiver(fixture: &Fixture, stream: bool, count: usize) {
    assert_eq!(fixture.receipts.load(Ordering::SeqCst), count);
    let requests = fixture.requests.lock().unwrap();
    assert_eq!(requests.len(), count);
    for request in requests.iter() {
        assert_eq!(request["model"], "fixture");
        assert_eq!(request["stream"].as_bool().unwrap_or(false), stream);
    }
}

fn delivery_cases(bridged: bool) -> impl Iterator<Item = (Wire, Wire)> {
    WIRES
        .into_iter()
        .flat_map(|client| WIRES.into_iter().map(move |upstream| (client, upstream)))
        .filter(move |(client, upstream)| (*client != *upstream) == bridged)
}

#[tokio::test]
async fn saved_ask_without_approvals_preserves_responses_replacement_through_completion() {
    const COMMAND: &str = "echo allocation-ask-command";
    const CALL: &str = "call-allocation-ask";
    let wire = Wire::Responses;
    let fixture = fixture_with_reply(
        wire,
        true,
        true,
        streaming::tool_reply(wire, CALL, COMMAND),
        |config| config.approvals.mode = mw_core::config::ApprovalsMode::Off,
    )
    .await;
    let allocation_id = add_allocation(&fixture, COMMAND, AllocationVerdict::Ask).await;
    let tools = response_tools(&fixture.router, wire, "allocation-ask-no-approvals", true).await;
    assert_disarmed_tool(wire, &tools, CALL, crate::streaming::ASK_BLOCK_REASON);
    assert_receiver(&fixture, true, 1);
    assert_allocation_audit(
        &fixture,
        Some(&allocation_id),
        Some(AllocationObservationStatus::Applied),
        "Ask",
    );
    let events = fixture.state.audit_store.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision_source, "allocation");
    assert_eq!(events[0].tool_args_redacted["command"], COMMAND);
    assert_eq!(events[0].final_action, "Ask");
    assert_eq!(
        events[0].enforced_outcome,
        Some(mw_core::types::EnforcedOutcome::BlockedApprovalsOff)
    );
    let runtime = fixture.state.allocations_runtime.snapshot().await;
    let entry = runtime
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == allocation_id)
        .unwrap();
    assert_eq!(entry.counts.seen, 1);
    assert_eq!(entry.counts.asked, 1);
    assert_eq!(entry.counts.allowed, 0);
    assert_eq!(entry.counts.denied, 0);
    assert!(fixture.state.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn saved_deny_suppresses_safe_tool_across_all_ingress() {
    saved_deny_suppresses_safe_tool(false, false).await;
}

#[tokio::test]
async fn saved_deny_suppresses_safe_tool_across_streaming_ingress() {
    saved_deny_suppresses_safe_tool(true, false).await;
}

#[tokio::test]
async fn saved_deny_suppresses_safe_tool_across_buffered_bridges() {
    saved_deny_suppresses_safe_tool(false, true).await;
}

#[tokio::test]
async fn saved_deny_suppresses_safe_tool_across_streaming_bridges() {
    saved_deny_suppresses_safe_tool(true, true).await;
}

async fn saved_deny_suppresses_safe_tool(stream: bool, bridged: bool) {
    const COMMAND: &str = "echo allocation-saved-deny";
    for (wire, upstream) in delivery_cases(bridged) {
        eprintln!(
            "saved_deny_suppresses_safe_tool: client={wire:?} upstream={upstream:?} stream={stream}"
        );
        let fixture = fixture_with_reply(
            upstream,
            true,
            true,
            if stream {
                streaming::tool_reply(upstream, "call-allocation-saved-deny", COMMAND)
            } else {
                upstream.tool_reply("call-allocation-saved-deny", COMMAND)
            },
            |_| {},
        )
        .await;
        let baseline = response_tools(
            &fixture.router,
            wire,
            "allocation-saved-deny-baseline",
            stream,
        )
        .await;
        assert_eq!(
            baseline,
            vec![DeliveredTool {
                call_id: "call-allocation-saved-deny".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command":COMMAND}),
            }]
        );
        let baseline_audit = fixture.state.audit_store.events();
        assert_eq!(baseline_audit.len(), 1);
        assert_eq!(baseline_audit[0].allocation_id, None);
        assert_eq!(baseline_audit[0].allocation_observation_status, None);
        assert_eq!(baseline_audit[0].final_action, "Allow");

        let allocation_id = add_allocation(&fixture, COMMAND, AllocationVerdict::Deny).await;

        let body = response_tools(
            &fixture.router,
            wire,
            "allocation-saved-deny-active",
            stream,
        )
        .await;
        assert_disarmed_tool(
            wire,
            &body,
            "call-allocation-saved-deny",
            &format!("allocation:{allocation_id}"),
        );
        assert_receiver(&fixture, stream, 2);
        assert_allocation_audit(
            &fixture,
            Some(&allocation_id),
            Some(AllocationObservationStatus::Applied),
            &format!("Deny (allocation:{allocation_id})"),
        );
        let audit = fixture.state.audit_store.events();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[1].decision_source, "allocation");
        assert_eq!(audit[1].tool_args_redacted["command"], COMMAND);

        let runtime = fixture.state.allocations_runtime.snapshot().await;
        let entry = runtime
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == allocation_id)
            .unwrap();
        assert_eq!(entry.counts.seen, 1);
        assert_eq!(entry.counts.allowed, 0);
        assert_eq!(entry.counts.asked, 0);
        assert_eq!(entry.counts.denied, 1);
        assert_eq!(entry.flag_hits, 0);
        assert!(fixture.state.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn saved_allow_displaces_real_flag_across_all_ingress() {
    saved_allow_displaces_real_flag(false, false).await;
}

#[tokio::test]
async fn saved_allow_displaces_real_flag_across_streaming_ingress() {
    saved_allow_displaces_real_flag(true, false).await;
}

#[tokio::test]
async fn saved_allow_displaces_real_flag_across_buffered_bridges() {
    saved_allow_displaces_real_flag(false, true).await;
}

#[tokio::test]
async fn saved_allow_displaces_real_flag_across_streaming_bridges() {
    saved_allow_displaces_real_flag(true, true).await;
}

async fn saved_allow_displaces_real_flag(stream: bool, bridged: bool) {
    const COMMAND: &str = "echo allocation-flagged-command";
    const PATTERN: &str = "allocation_fixture_flag";
    for (wire, upstream) in delivery_cases(bridged) {
        eprintln!(
            "saved_allow_displaces_real_flag: client={wire:?} upstream={upstream:?} stream={stream}"
        );
        let fixture = fixture_with_reply(
            upstream,
            true,
            true,
            if stream {
                streaming::tool_reply(upstream, "call-allocation-flag-allow", COMMAND)
            } else {
                upstream.tool_reply("call-allocation-flag-allow", COMMAND)
            },
            |config| {
                config.heuristics.unjudged_flag_action =
                    mw_core::config::heuristics::UnjudgedFlagAction::Deny;
                config.heuristic_patterns.push(
                    serde_json::to_value(Pattern {
                        name: PATTERN.into(),
                        pattern_type: PatternType::ArgRegex {
                            cmd: "echo".into(),
                            regex: "allocation-flagged-command".into(),
                        },
                        risk_level: "medium".into(),
                        description: "Synthetic allocation admission flag".into(),
                        enabled: "judge".into(),
                        allowed_dirs: None,
                    })
                    .unwrap(),
                );
            },
        )
        .await;

        let baseline =
            response_tools(&fixture.router, wire, "allocation-flag-baseline", stream).await;
        assert_disarmed_tool(
            wire,
            &baseline,
            "call-allocation-flag-allow",
            "unjudged_flag",
        );
        let baseline_audit = fixture.state.audit_store.events();
        assert_eq!(baseline_audit.len(), 1);
        assert_eq!(baseline_audit[0].allocation_id, None);
        assert_eq!(baseline_audit[0].allocation_observation_status, None);
        assert_eq!(
            baseline_audit[0].heuristic_result,
            format!("flag:{PATTERN}")
        );
        assert_eq!(baseline_audit[0].final_action, "Deny (unjudged_flag)");
        drop(baseline_audit);

        let allocation_id = add_allocation(&fixture, COMMAND, AllocationVerdict::Allow).await;
        let allowed =
            response_tools(&fixture.router, wire, "allocation-flag-allowed", stream).await;
        assert_eq!(
            allowed,
            vec![DeliveredTool {
                call_id: "call-allocation-flag-allow".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command":COMMAND}),
            }],
            "saved Allow must preserve the exact structured tool for {}",
            wire.path()
        );
        assert_receiver(&fixture, stream, 2);
        assert_allocation_audit(
            &fixture,
            Some(&allocation_id),
            Some(AllocationObservationStatus::Applied),
            "Allow",
        );
        let audit = fixture.state.audit_store.events();
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[1].decision_source, "allocation");
        assert_eq!(
            audit[1].allocation_displaced_flag_reason.as_deref(),
            Some(PATTERN)
        );
        assert_eq!(audit[1].tool_args_redacted["command"], COMMAND);

        let runtime = fixture.state.allocations_runtime.snapshot().await;
        let entry = runtime
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == allocation_id)
            .unwrap();
        assert_eq!(entry.counts.seen, 1);
        assert_eq!(entry.counts.allowed, 1);
        assert_eq!(entry.counts.asked, 0);
        assert_eq!(entry.counts.denied, 0);
        assert_eq!(entry.flag_hits, 1);
        assert!(fixture.state.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn saved_allow_cannot_displace_mandatory_block_across_all_ingress() {
    saved_allow_cannot_displace_mandatory_block(false, false).await;
}

#[tokio::test]
async fn saved_allow_cannot_displace_mandatory_block_across_streaming_ingress() {
    saved_allow_cannot_displace_mandatory_block(true, false).await;
}

#[tokio::test]
async fn saved_allow_cannot_displace_mandatory_block_across_buffered_bridges() {
    saved_allow_cannot_displace_mandatory_block(false, true).await;
}

#[tokio::test]
async fn saved_allow_cannot_displace_mandatory_block_across_streaming_bridges() {
    saved_allow_cannot_displace_mandatory_block(true, true).await;
}

async fn saved_allow_cannot_displace_mandatory_block(stream: bool, bridged: bool) {
    const COMMAND: &str = "rm -rf /";
    for (wire, upstream) in delivery_cases(bridged) {
        eprintln!(
            "saved_allow_cannot_displace_mandatory_block: client={wire:?} upstream={upstream:?} stream={stream}"
        );
        let fixture = fixture_with_reply(
            upstream,
            true,
            true,
            if stream {
                streaming::tool_reply(upstream, "call-allocation-hard-block", COMMAND)
            } else {
                upstream.tool_reply("call-allocation-hard-block", COMMAND)
            },
            |_| {},
        )
        .await;
        let allocation_id = add_allocation(&fixture, COMMAND, AllocationVerdict::Allow).await;

        let body = response_tools(&fixture.router, wire, "allocation-hard-block", stream).await;
        let audit = fixture.state.audit_store.events();
        let reason = audit[0]
            .heuristic_result
            .strip_prefix("block:")
            .expect("mandatory Block");
        assert_disarmed_tool(wire, &body, "call-allocation-hard-block", reason);
        assert_receiver(&fixture, stream, 1);
        let audit = fixture.state.audit_store.events();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].allocation_id, None);
        assert_eq!(audit[0].allocation_observation_status, None);
        assert!(audit[0].heuristic_result.starts_with("block:"));
        assert!(audit[0].final_action.starts_with("Deny ("));
        assert_ne!(audit[0].decision_source, "allocation");
        assert_eq!(audit[0].tool_args_redacted["command"], COMMAND);

        let runtime = fixture.state.allocations_runtime.snapshot().await;
        let entry = runtime
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == allocation_id)
            .unwrap();
        assert_eq!(entry.counts.seen, 0);
        assert_eq!(entry.counts.allowed, 0);
        assert_eq!(entry.counts.asked, 0);
        assert_eq!(entry.counts.denied, 0);
        assert_eq!(entry.flag_hits, 0);
        assert!(fixture.state.error_store.lock().unwrap().is_empty());
    }
}
