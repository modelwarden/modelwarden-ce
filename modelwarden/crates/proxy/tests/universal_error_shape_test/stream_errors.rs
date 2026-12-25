//! I052 Responses-SSE diagnostics: bridged stream errors must not copy
//! provider-controlled payload text into diagnostic projections. Native
//! Responses paths retain their intentional raw passthrough behavior.

use super::*;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::State,
    http::header,
    response::Response,
    routing::post,
};
use futures::{StreamExt, stream};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const SSE_PROVIDER: &str = "i052-sse-provider";
const SSE_CONFIGURED_MODEL: &str = "upstream-model";
const SSE_URL_CANARY: &str = "https://i052-sse-echo.invalid/private?q=i052-sse-secret";
const SSE_HOST_CANARY: &str = "i052-sse-echo.invalid";
const SSE_BODY_CANARY: &str = "i052-sse-arbitrary-body-opaque-7f4c";
const SSE_STATUS_CANARY: &str = "i052-sse-status-opaque-91ad";

#[derive(Clone)]
struct ResponsesSsePeer {
    body: Arc<String>,
    calls: Arc<AtomicUsize>,
}

async fn responses_sse_upstream(
    State(state): State<ResponsesSsePeer>,
    Json(_body): Json<Value>,
) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from((*state.body).clone()))
        .expect("Responses SSE fixture response")
}

async fn spawn_responses_sse_upstream(body: String) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind Responses SSE fixture");
    let addr = listener
        .local_addr()
        .expect("Responses SSE fixture address");
    let calls = Arc::new(AtomicUsize::new(0));
    let state = ResponsesSsePeer {
        body: Arc::new(body),
        calls: calls.clone(),
    };
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/responses", post(responses_sse_upstream))
                .with_state(state),
        )
        .await
        .expect("Responses SSE fixture server");
    });
    (format!("http://{addr}"), calls)
}

#[derive(Clone)]
struct ChunkedSsePeer {
    chunks: Arc<Vec<Vec<u8>>>,
    calls: Arc<AtomicUsize>,
}

async fn chunked_sse_upstream(
    State(state): State<ChunkedSsePeer>,
    Json(_body): Json<Value>,
) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    let chunks = state.chunks.as_ref().clone();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream::iter(chunks.into_iter().map(
            |chunk| Ok::<Bytes, std::io::Error>(Bytes::from(chunk)),
        ))))
        .expect("chunked SSE fixture response")
}

async fn spawn_chunked_sse_upstream(
    path: &'static str,
    body: String,
) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind chunked SSE fixture");
    let addr = listener.local_addr().expect("chunked SSE fixture address");
    let calls = Arc::new(AtomicUsize::new(0));
    let bytes = body.into_bytes();
    let first = bytes.len() / 3;
    let second = first.saturating_mul(2);
    let chunks = vec![
        bytes[..first].to_vec(),
        bytes[first..second].to_vec(),
        bytes[second..].to_vec(),
    ];
    let state = ChunkedSsePeer {
        chunks: Arc::new(chunks),
        calls: calls.clone(),
    };
    let router = Router::new()
        .route(path, post(chunked_sse_upstream))
        .with_state(state);
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("chunked SSE fixture server");
    });
    (format!("http://{addr}"), calls)
}

#[derive(Clone, Copy)]
enum SseDiagnosticSource {
    ExplicitError,
    UnknownCompletedStatus,
}

impl SseDiagnosticSource {
    fn label(self) -> &'static str {
        match self {
            Self::ExplicitError => "explicit-error",
            Self::UnknownCompletedStatus => "unknown-completed-status",
        }
    }

    fn body(self) -> String {
        match self {
            Self::ExplicitError => format!(
                "event: error\ndata: {}\n\n",
                json!({
                    "type": "error",
                    "message": format!(
                        "upstream rejected request at {SSE_URL_CANARY}: {SSE_BODY_CANARY}"
                    )
                })
            ),
            Self::UnknownCompletedStatus => format!(
                "event: response.completed\ndata: {}\n\n",
                json!({
                    "type": "response.completed",
                    "response": {"status": SSE_STATUS_CANARY}
                })
            ),
        }
    }
}

#[derive(Clone, Copy)]
enum CrossProtocolSseSource {
    Responses,
    Chat,
    Messages,
}

impl CrossProtocolSseSource {
    const ALL: [Self; 3] = [Self::Responses, Self::Chat, Self::Messages];

    fn label(self) -> &'static str {
        match self {
            Self::Responses => "responses",
            Self::Chat => "chat",
            Self::Messages => "messages",
        }
    }

    fn provider_format(self) -> &'static str {
        match self {
            Self::Responses => "openai_responses",
            Self::Chat => "openai",
            Self::Messages => "anthropic",
        }
    }

    fn upstream_path(self) -> &'static str {
        match self {
            Self::Responses => "/v1/responses",
            Self::Chat => "/v1/chat/completions",
            Self::Messages => "/v1/messages",
        }
    }

    fn target_path(self) -> &'static str {
        match self {
            Self::Responses => "/v1/chat/completions",
            Self::Chat => "/v1/messages",
            Self::Messages => "/v1/responses",
        }
    }

    fn error_body(self) -> String {
        let message = format!(
            "upstream {} error at {SSE_URL_CANARY}: {SSE_BODY_CANARY}",
            self.label()
        );
        match self {
            Self::Responses => format!(
                ": i052-sse-prefix\n\nevent: error\ndata: {}\n\n",
                json!({"type": "error", "message": message})
            ),
            Self::Chat => format!(
                ": i052-sse-prefix\n\nevent: error\ndata: {}\n\n",
                json!({"error": {"message": message}, "type": "error"})
            ),
            Self::Messages => format!(
                ": i052-sse-prefix\n\nevent: error\ndata: {}\n\n",
                json!({"type": "error", "error": {"type": "api_error", "message": message}})
            ),
        }
    }

    fn incomplete_body(self) -> String {
        match self {
            Self::Responses => format!(
                "event: response.completed\ndata: {}\n\n",
                json!({
                    "type": "response.completed",
                    "response": {
                        "id": "resp-i052-incomplete",
                        "object": "response",
                        "status": "incomplete",
                        "model": SSE_CONFIGURED_MODEL,
                        "incomplete_details": {"reason": "max_tokens"},
                        "output": []
                    }
                })
            ),
            Self::Chat => format!(
                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({
                    "id": "chatcmpl-i052-filter",
                    "object": "chat.completion.chunk",
                    "model": SSE_CONFIGURED_MODEL,
                    "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": null}]
                }),
                json!({
                    "id": "chatcmpl-i052-filter",
                    "object": "chat.completion.chunk",
                    "model": SSE_CONFIGURED_MODEL,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}]
                })
            ),
            Self::Messages => format!(
                "event: message_start\ndata: {}\n\nevent: message_delta\ndata: {}\n\nevent: message_stop\ndata: {}\n\n",
                json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-i052-max",
                        "type": "message",
                        "role": "assistant",
                        "model": SSE_CONFIGURED_MODEL,
                        "content": [],
                        "stop_reason": null,
                        "usage": {"input_tokens": 1, "output_tokens": 0}
                    }
                }),
                json!({
                    "type": "message_delta",
                    "delta": {"stop_reason": "max_tokens"},
                    "usage": {"output_tokens": 1}
                }),
                json!({"type": "message_stop"})
            ),
        }
    }
}

fn responses_incomplete_body(reason: &str, text: &str) -> String {
    format!(
        "event: response.output_text.delta\ndata: {}\n\nevent: response.incomplete\ndata: {}\n\n",
        json!({
            "type": "response.output_text.delta",
            "output_index": 0,
            "content_index": 0,
            "delta": text,
        }),
        json!({
            "type": "response.incomplete",
            "response": {
                "id": "resp-i052-incomplete-event",
                "object": "response",
                "status": "incomplete",
                "model": SSE_CONFIGURED_MODEL,
                "incomplete_details": {"reason": reason},
            }
        })
    )
}

fn assert_no_sse_canaries(text: &str, context: &str) {
    for canary in [
        SSE_URL_CANARY,
        SSE_HOST_CANARY,
        SSE_BODY_CANARY,
        SSE_STATUS_CANARY,
    ] {
        assert!(
            !text.contains(canary),
            "{context} exposed upstream SSE canary {canary:?}: {text}"
        );
    }
}

async fn native_operator_json(proxy_url: &str, path: &str) -> Value {
    use sha2::Digest;

    let bearer = format!("{:x}", sha2::Sha256::digest(b"mw-secret"));
    let response = client()
        .get(format!("{proxy_url}{path}"))
        .bearer_auth(bearer)
        .send()
        .await
        .expect("request native operator diagnostic");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    response
        .json()
        .await
        .expect("native operator response JSON")
}

async fn native_error_groups(proxy_url: &str) -> Vec<Value> {
    native_operator_json(proxy_url, "/admin/api/v1/errors?severity=all").await["groups"]
        .as_array()
        .cloned()
        .expect("native Errors must expose diagnostic groups")
}

async fn assert_native_error_detail(proxy_url: &str, group: &Value, context: &str) {
    let id = group["id"].as_str().expect("error group has an ID");
    let detail = native_operator_json(proxy_url, &format!("/admin/api/v1/errors/{id}")).await;
    assert_eq!(detail["group"]["id"], group["id"], "{context}");
    assert_eq!(detail["group"]["metadata"], group["metadata"], "{context}");
    assert_eq!(detail["total_occurrences"], 1, "{context}: {detail}");
    assert_eq!(
        detail["occurrences"].as_array().map(Vec::len),
        Some(1),
        "{context}: {detail}"
    );
    assert_no_sse_canaries(&detail.to_string(), context);
}

async fn assert_no_tool_audit(proxy_url: &str, context: &str) {
    let audit = native_operator_json(proxy_url, "/admin/api/v1/audit?limit=50").await;
    assert_eq!(
        audit["events"].as_array().map(Vec::len),
        Some(0),
        "{context} must not invent tool Audit entries: {audit}"
    );
}

fn sse_bridge_config(
    route: &str,
    endpoint: &str,
    enabled: bool,
    root: &std::path::Path,
) -> ModelWardenConfig {
    let audit_dir = root.join("audit");
    let logging_dir = root.join("component-logs");
    mw_core::sensitive_file::create_private_directory(&audit_dir)
        .expect("create SSE audit directory");
    mw_core::sensitive_file::create_private_directory(&logging_dir)
        .expect("create SSE component-log directory");
    let mut config = build_config(
        route,
        single_provider_route(SSE_PROVIDER),
        &[(SSE_PROVIDER, endpoint, "openai_responses")],
    );
    config.enabled = enabled;
    config.audit.enabled = true;
    config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
    config.logging.folder = logging_dir.to_string_lossy().into_owned();
    config.upstream_retry.enabled = false;
    config
}

fn cross_protocol_sse_config(
    route: &str,
    endpoint: &str,
    source: CrossProtocolSseSource,
    root: &std::path::Path,
) -> ModelWardenConfig {
    let audit_dir = root.join("audit");
    let logging_dir = root.join("component-logs");
    mw_core::sensitive_file::create_private_directory(&audit_dir)
        .expect("create cross-protocol SSE audit directory");
    mw_core::sensitive_file::create_private_directory(&logging_dir)
        .expect("create cross-protocol SSE component-log directory");
    let mut config = build_config(
        route,
        single_provider_route(SSE_PROVIDER),
        &[(SSE_PROVIDER, endpoint, source.provider_format())],
    );
    config.enabled = true;
    config.audit.enabled = true;
    config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
    config.logging.folder = logging_dir.to_string_lossy().into_owned();
    config.upstream_retry.enabled = false;
    config
}

async fn collect_stream_response(proxy_url: &str, path: &str, body: Value) -> (u16, String, usize) {
    let response = authenticated(client(), proxy_url, path)
        .json(&body)
        .send()
        .await
        .expect("send mounted SSE request");
    let status = response.status().as_u16();
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    let mut errors = 0;
    while let Some(item) = stream.next().await {
        match item {
            Ok(bytes) => body.extend_from_slice(&bytes),
            Err(_) => errors += 1,
        }
    }
    (status, String::from_utf8_lossy(&body).into_owned(), errors)
}

fn stream_request(path: &'static str, model: &str) -> Value {
    let mut body = match path {
        "/v1/chat/completions" => chat_request(model),
        "/v1/responses" => responses_request(model),
        _ => unreachable!("SSE diagnostics use mounted Chat and Responses paths"),
    };
    body.as_object_mut()
        .expect("SSE request fixture must be an object")
        .insert("stream".into(), json!(true));
    body
}

#[tokio::test]
async fn i052_bridged_responses_sse_errors_scrub_diagnostics() {
    for enabled in [true, false] {
        for source in [
            SseDiagnosticSource::ExplicitError,
            SseDiagnosticSource::UnknownCompletedStatus,
        ] {
            let root = mw_core::sensitive_file::private_test_tempdir()
                .expect("create isolated SSE fixture TempDir");
            let (upstream, calls) = spawn_responses_sse_upstream(source.body()).await;
            let route = format!("i052-sse-bridge-{enabled}-{}", source.label());
            let config = sse_bridge_config(&route, &upstream, enabled, root.path());
            let proxy_url = spawn_proxy(config).await;
            let (status, client_body, stream_errors) = collect_stream_response(
                &proxy_url,
                "/v1/chat/completions",
                stream_request("/v1/chat/completions", &route),
            )
            .await;

            assert_eq!(status, 200, "bridged SSE error response status");
            assert!(
                stream_errors >= 1,
                "bridged SSE error must terminate the client stream: body={client_body:?}"
            );
            assert_no_sse_canaries(&client_body, "bridged client stream");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "one bridged SSE request must reach the fake Responses peer"
            );

            let groups = native_error_groups(&proxy_url).await;
            assert_eq!(
                groups.len(),
                1,
                "one bridged SSE Error expected: {groups:?}"
            );
            let group = &groups[0];
            assert_eq!(group["severity"], "Error");
            assert_eq!(group["count"], 1);
            assert_eq!(group["metadata"]["provider"], SSE_PROVIDER);
            assert_eq!(group["metadata"]["provider_model"], SSE_CONFIGURED_MODEL);
            assert_eq!(group["metadata"]["route_model"], route);
            assert_no_sse_canaries(&group.to_string(), "bridged ErrorStore projection");

            assert_native_error_detail(&proxy_url, group, "bridged stream error detail").await;
        }
    }
}

#[tokio::test]
async fn i052_buffered_bridged_responses_error_is_not_synthetic_success() {
    let root = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated buffered bridge TempDir");
    let (upstream, calls) =
        spawn_responses_sse_upstream(SseDiagnosticSource::ExplicitError.body()).await;
    let route = "i052-sse-buffered-bridge-error";
    let config = sse_bridge_config(route, &upstream, true, root.path());
    let proxy_url = spawn_proxy(config).await;
    let mut request = chat_request(route);
    request
        .as_object_mut()
        .expect("Chat request fixture must be an object")
        .insert("stream".into(), json!(false));
    let response = authenticated(client(), &proxy_url, "/v1/chat/completions")
        .json(&request)
        .send()
        .await
        .expect("send buffered bridged Responses error request");
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response
        .text()
        .await
        .expect("read buffered bridged Responses error body");

    assert!(
        !status.is_success(),
        "upstream SSE error became success: {status} {body}"
    );
    assert_eq!(content_type.as_deref(), Some("application/json"));
    let parsed: Value = serde_json::from_str(&body)
        .expect("buffered bridged Responses error must be a JSON error envelope");
    assert!(
        parsed.get("error").is_some(),
        "expected error envelope: {body}"
    );
    assert_no_sse_canaries(&body, "buffered bridged client error");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let groups = native_error_groups(&proxy_url).await;
    let operational: Vec<_> = groups
        .iter()
        .filter(|group| group["severity"] == "Error")
        .collect();
    assert_eq!(
        operational.len(),
        1,
        "one buffered bridge Error expected: {groups:?}"
    );
    let group = operational[0];
    assert_eq!(group["count"], 1);
    assert_eq!(group["metadata"]["provider"], SSE_PROVIDER);
    assert_eq!(group["metadata"]["provider_model"], SSE_CONFIGURED_MODEL);
    assert_eq!(group["metadata"]["route_model"], route);
    assert_no_sse_canaries(&group.to_string(), "buffered bridged ErrorStore projection");

    assert_native_error_detail(&proxy_url, group, "buffered bridged error detail").await;
}

#[tokio::test]
async fn i052_buffered_bridged_in_band_errors_are_terminal_across_source_protocols() {
    // Each source uses its own endpoint and provider format, while the client
    // speaks the next protocol. The error frame is split across three peer
    // chunks and ends at EOF, so the regression covers incremental buffering
    // rather than a single preassembled response.
    for source in CrossProtocolSseSource::ALL {
        let root = mw_core::sensitive_file::private_test_tempdir()
            .expect("create cross-protocol SSE TempDir");
        let (upstream, calls) =
            spawn_chunked_sse_upstream(source.upstream_path(), source.error_body()).await;
        let route = format!("i052-sse-cross-error-{}", source.label());
        let config = cross_protocol_sse_config(&route, &upstream, source, root.path());
        let proxy_url = spawn_proxy(config).await;
        let request = i052_context_request(source.target_path(), &route, false);
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;

        assert_envelope(source.target_path(), &probe, 503, &bridge_cell(), None);
        assert_no_sse_canaries(
            &probe.body,
            &format!("buffered {}-source client error", source.label()),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let groups = native_error_groups(&proxy_url).await;
        assert_eq!(groups.len(), 1, "one bridged Error expected: {groups:?}");
        let group = &groups[0];
        assert_eq!(group["category"], "UpstreamError");
        assert_eq!(group["severity"], "Error");
        assert_eq!(group["count"], 1);
        assert_eq!(group["metadata"]["provider"], SSE_PROVIDER);
        assert_eq!(group["metadata"]["provider_model"], SSE_CONFIGURED_MODEL);
        assert_eq!(group["metadata"]["route_model"], route);
        assert_no_sse_canaries(
            &group.to_string(),
            &format!("buffered {}-source ErrorStore projection", source.label()),
        );

        let context = format!("buffered {}-source failure", source.label());
        let correlation = group["metadata"]["trace_id"]
            .as_str()
            .expect("native diagnostic correlation ID");
        assert!(uuid::Uuid::parse_str(correlation).is_ok(), "{context}");
        assert_native_error_detail(&proxy_url, group, &context).await;
        assert_no_tool_audit(&proxy_url, &context).await;
    }
}

#[tokio::test]
async fn i052_buffered_bridged_error_control_with_safety_disabled() {
    let root = mw_core::sensitive_file::private_test_tempdir()
        .expect("create buffered bridge control TempDir");
    let (upstream, calls) = spawn_chunked_sse_upstream(
        "/v1/responses",
        CrossProtocolSseSource::Responses.error_body(),
    )
    .await;
    let route = "i052-sse-cross-error-control-disabled";
    let mut config = cross_protocol_sse_config(
        route,
        &upstream,
        CrossProtocolSseSource::Responses,
        root.path(),
    );
    config.enabled = false;
    let proxy_url = spawn_proxy(config).await;
    let request = i052_context_request(
        CrossProtocolSseSource::Responses.target_path(),
        route,
        false,
    );
    let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;

    assert_envelope(
        CrossProtocolSseSource::Responses.target_path(),
        &probe,
        503,
        &bridge_cell(),
        None,
    );
    assert_no_sse_canaries(&probe.body, "disabled client error");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let groups = native_error_groups(&proxy_url).await;
    assert_eq!(
        groups.len(),
        1,
        "disabled must retain one safe Error: {groups:?}"
    );
    let group = &groups[0];
    assert_eq!(group["category"], "UpstreamError");
    assert_eq!(group["severity"], "Error");
    assert_eq!(group["count"], 1);
    assert_eq!(group["metadata"]["provider"], SSE_PROVIDER);
    assert_eq!(group["metadata"]["provider_model"], SSE_CONFIGURED_MODEL);
    assert_eq!(group["metadata"]["route_model"], route);
    assert_no_sse_canaries(&group.to_string(), "disabled ErrorStore projection");
    assert_native_error_detail(&proxy_url, group, "disabled error detail").await;
    assert_no_tool_audit(&proxy_url, "disabled buffered bridge").await;
}

#[tokio::test]
async fn i052_buffered_bridged_incomplete_controls_remain_non_operational() {
    // A provider's ordinary max-token/content-filter completion is a valid
    // response outcome. It must not be promoted to the operational in-band
    // error path merely because the response was buffered and bridged.
    for source in CrossProtocolSseSource::ALL {
        let root = mw_core::sensitive_file::private_test_tempdir()
            .expect("create incomplete cross-protocol SSE TempDir");
        let (upstream, calls) =
            spawn_chunked_sse_upstream(source.upstream_path(), source.incomplete_body()).await;
        let route = format!("i052-sse-cross-incomplete-{}", source.label());
        let config = cross_protocol_sse_config(&route, &upstream, source, root.path());
        let proxy_url = spawn_proxy(config).await;
        let request = i052_context_request(source.target_path(), &route, false);
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;

        assert_eq!(
            probe.status,
            StatusCode::OK,
            "{}: {}",
            source.label(),
            probe.body
        );
        assert_eq!(probe.content_type.as_deref(), Some("application/json"));
        let parsed: Value = serde_json::from_str(&probe.body)
            .expect("bridged incomplete outcome must remain a JSON success");
        assert!(
            parsed.get("error").is_none(),
            "{} incomplete outcome became a client error: {}",
            source.label(),
            probe.body
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let groups = native_error_groups(&proxy_url).await;
        assert_no_operational_errors(
            &groups,
            &format!("buffered {}-source incomplete outcome", source.label()),
        );
        assert_no_sse_canaries(
            &groups.iter().map(Value::to_string).collect::<String>(),
            &format!(
                "buffered {}-source incomplete ErrorStore projection",
                source.label()
            ),
        );
    }
}

#[tokio::test]
async fn i052_responses_incomplete_events_preserve_content_without_operational_error() {
    // `response.incomplete` is a terminal, non-error outcome. Exercise both
    // documented reasons and a future reason so the bridge does not silently
    // turn a newly introduced provider reason into a failure or lose content.
    for reason in ["max_output_tokens", "content_filter", "future_i052_reason"] {
        let root = mw_core::sensitive_file::private_test_tempdir()
            .expect("create Responses incomplete-event TempDir");
        let text = format!("partial content for {reason}");
        let (upstream, calls) =
            spawn_chunked_sse_upstream("/v1/responses", responses_incomplete_body(reason, &text))
                .await;
        let route = format!("i052-sse-response-incomplete-{reason}");
        let config = cross_protocol_sse_config(
            &route,
            &upstream,
            CrossProtocolSseSource::Responses,
            root.path(),
        );
        let proxy_url = spawn_proxy(config).await;
        let request = i052_context_request(
            CrossProtocolSseSource::Responses.target_path(),
            &route,
            false,
        );
        let probe = Probe::capture(post_failure(&proxy_url, &request).await).await;

        assert_eq!(probe.status, StatusCode::OK, "{reason}: {}", probe.body);
        assert_eq!(probe.content_type.as_deref(), Some("application/json"));
        let parsed: Value = serde_json::from_str(&probe.body)
            .expect("Responses incomplete event must become JSON Chat output");
        assert_eq!(
            parsed
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str),
            Some(text.as_str()),
            "{reason} incomplete event must preserve response content: {}",
            probe.body
        );
        assert!(
            parsed.get("error").is_none(),
            "{reason} incomplete event became a client error: {}",
            probe.body
        );
        // Commit 373a960d1 (Wave 7, R19-M3; initial mapping in cf2189950):
        // unknown `incomplete_details.reason` values fail closed to `"incomplete"`
        // rather than misreporting benign `"length"`.
        assert_eq!(
            parsed["choices"][0]["finish_reason"],
            match reason {
                "content_filter" => "content_filter",
                "max_output_tokens" => "length",
                _ => "incomplete",
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let groups = native_error_groups(&proxy_url).await;
        assert_no_operational_errors(&groups, &format!("Responses incomplete reason {reason}"));
        assert_no_sse_canaries(
            &groups.iter().map(Value::to_string).collect::<String>(),
            &format!("Responses incomplete reason {reason} diagnostics"),
        );
    }
}

#[tokio::test]
async fn i052_incremental_responses_incomplete_keeps_content_and_finish_reason() {
    for reason in ["max_output_tokens", "content_filter", "future_i052_reason"] {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let text = format!("incremental partial content for {reason}");
        let (upstream, calls) =
            spawn_chunked_sse_upstream("/v1/responses", responses_incomplete_body(reason, &text))
                .await;
        let route = format!("i052-sse-incremental-incomplete-{reason}");
        let config = cross_protocol_sse_config(
            &route,
            &upstream,
            CrossProtocolSseSource::Responses,
            root.path(),
        );
        let proxy_url = spawn_proxy(config).await;
        let (status, body, errors) = collect_stream_response(
            &proxy_url,
            "/v1/chat/completions",
            stream_request("/v1/chat/completions", &route),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(errors, 0, "{reason}: {body}");
        assert!(
            body.contains(&text),
            "{reason}: incomplete text was lost: {body}"
        );
        assert_eq!(body.matches("data: [DONE]").count(), 1);
        let finish: Vec<Value> = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .filter_map(|data| serde_json::from_str::<Value>(data).ok())
            .filter_map(|event| {
                event
                    .pointer("/choices/0/finish_reason")
                    .filter(|v| !v.is_null())
                    .cloned()
            })
            .collect();
        // Commit 373a960d1 (Wave 7, R19-M3; initial mapping in cf2189950):
        // unknown `incomplete_details.reason` values fail closed to `"incomplete"`.
        assert_eq!(
            finish,
            vec![json!(match reason {
                "content_filter" => "content_filter",
                "max_output_tokens" => "length",
                _ => "incomplete",
            })]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_no_operational_errors(&native_error_groups(&proxy_url).await, reason);
    }
}

#[tokio::test]
async fn i052_native_responses_sse_error_passthrough_preserves_raw_payload() {
    let root = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated native SSE TempDir");
    let (upstream, calls) =
        spawn_responses_sse_upstream(SseDiagnosticSource::ExplicitError.body()).await;
    let route = "i052-sse-native-stream";
    let config = sse_bridge_config(route, &upstream, true, root.path());
    let proxy_url = spawn_proxy(config).await;
    let (status, client_body, stream_errors) = collect_stream_response(
        &proxy_url,
        "/v1/responses",
        stream_request("/v1/responses", route),
    )
    .await;

    assert_eq!(status, 200);
    assert_eq!(
        stream_errors, 0,
        "native Responses passthrough must remain readable"
    );
    assert!(client_body.contains(SSE_URL_CANARY));
    assert!(client_body.contains(SSE_BODY_CANARY));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let groups = native_error_groups(&proxy_url).await;
    assert_eq!(
        groups.len(),
        1,
        "one native stream Error expected: {groups:?}"
    );
    let group = &groups[0];
    assert_eq!(group["category"], "UpstreamError");
    assert_eq!(group["severity"], "Error");
    assert_eq!(group["count"], 1);
    assert_eq!(group["metadata"]["classification"], "responses_error");
    assert_eq!(group["metadata"]["provider"], SSE_PROVIDER);
    assert_eq!(group["metadata"]["provider_model"], SSE_CONFIGURED_MODEL);
    assert_eq!(group["metadata"]["route_model"], route);
    assert_no_sse_canaries(&group.to_string(), "native stream ErrorStore projection");
    assert_native_error_detail(&proxy_url, group, "native stream error detail").await;
}

#[tokio::test]
async fn i052_native_responses_buffered_error_payload_passthrough_preserves_raw_body() {
    const BUFFERED_BODY: &str =
        r#"{"error":{"message":"i052-sse-buffered-opaque"},"type":"provider_error"}"#;
    let root = mw_core::sensitive_file::private_test_tempdir()
        .expect("create isolated buffered SSE TempDir");
    let (upstream, calls) = spawn_counting_upstream(UpstreamBehavior {
        status: StatusCode::OK,
        raw_body: Some(BUFFERED_BODY),
    })
    .await;
    let route = "i052-sse-native-buffered";
    let config = sse_bridge_config(route, &upstream, true, root.path());
    let proxy_url = spawn_proxy(config).await;
    let mut request = responses_request(route);
    request
        .as_object_mut()
        .expect("Responses request fixture must be an object")
        .insert("stream".into(), json!(false));
    let response = authenticated(client(), &proxy_url, "/v1/responses")
        .json(&request)
        .send()
        .await
        .expect("send native buffered Responses request");
    assert_eq!(response.status().as_u16(), 200);
    let body = response.text().await.expect("read native buffered body");
    assert_eq!(body, BUFFERED_BODY);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let groups = native_error_groups(&proxy_url).await;
    assert!(
        groups.iter().all(|group| group["severity"] != "Error"),
        "native buffered payload must not become a bridge Error: {groups:?}"
    );
}

/// I052 slice A: an OpenRouter-style in-band context-limit chunk on a native
/// Chat stream reaches the client byte for byte and is recorded like the
/// buffered context 400 (one non-terminal Warning, no upstream text); any other
/// in-band failure keeps the terminal Error.
#[tokio::test]
async fn i052_native_chat_in_band_context_overflow_is_a_validation_warning() {
    const CONTEXT_FRAME: &str = r#"{"id":"gen-1","object":"chat.completion.chunk","created":1,"model":"upstream-model","provider":"P","error":{"code":400,"message":"This endpoint's maximum context length is 128000 tokens. However, you requested about 140000 tokens.","metadata":{"error_type":"context_length_exceeded"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}"#;
    const RATE_LIMIT_FRAME: &str = r#"{"id":"gen-2","object":"chat.completion.chunk","created":1,"model":"upstream-model","provider":"P","error":{"code":429,"message":"Rate limit exceeded","metadata":{"error_type":"rate_limit_exceeded"}},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}"#;
    let cases = [
        (
            "context",
            CONTEXT_FRAME,
            "Warning",
            format!("upstream_validation:context_overflow:{SSE_PROVIDER}"),
        ),
        (
            "rate-limit",
            RATE_LIMIT_FRAME,
            "Error",
            format!("upstream_stream_terminal:chat_error:{SSE_PROVIDER}:{SSE_CONFIGURED_MODEL}"),
        ),
    ];
    for (label, frame, severity, fingerprint) in cases {
        let root = mw_core::sensitive_file::private_test_tempdir()
            .expect("create isolated native Chat SSE TempDir");
        let first = json!({
            "id": "gen-0",
            "object": "chat.completion.chunk",
            "created": 1,
            "model": SSE_CONFIGURED_MODEL,
            "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": null}]
        });
        let upstream_body = format!("data: {first}\n\ndata: {frame}\n\ndata: [DONE]\n\n");
        let (upstream, calls) =
            spawn_chunked_sse_upstream("/v1/chat/completions", upstream_body.clone()).await;
        let route = format!("i052-native-chat-{label}");
        // A Chat provider called on its own Chat path is native passthrough.
        let config =
            cross_protocol_sse_config(&route, &upstream, CrossProtocolSseSource::Chat, root.path());
        let proxy_url = spawn_proxy(config).await;
        let (status, client_body, stream_errors) = collect_stream_response(
            &proxy_url,
            "/v1/chat/completions",
            stream_request("/v1/chat/completions", &route),
        )
        .await;

        assert_eq!(status, 200, "{label}");
        assert_eq!(stream_errors, 0, "{label}");
        assert_eq!(client_body, upstream_body, "{label}: client bytes");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{label}");
        let groups = native_error_groups(&proxy_url).await;
        assert_eq!(groups.len(), 1, "{label}: {groups:?}");
        let group = &groups[0];
        assert_eq!(group["category"], "UpstreamError", "{label}");
        assert_eq!(group["severity"], severity, "{label}");
        assert_eq!(group["fingerprint"], fingerprint.as_str(), "{label}");
        assert_eq!(group["count"], 1, "{label}");
        assert_eq!(group["metadata"]["provider"], SSE_PROVIDER, "{label}");
        assert_eq!(group["metadata"]["route_model"], route.as_str(), "{label}");
        if label == "context" {
            assert_eq!(group["metadata"]["classification"], "context_overflow");
            assert_eq!(group["metadata"]["terminal"], false);
        }
        let projected = group.to_string();
        assert!(
            !projected.contains("maximum context length") && !projected.contains("Rate limit"),
            "{label}: upstream text must not be stored: {projected}"
        );
    }
}

#[tokio::test]
async fn i052_error_and_incomplete_share_native_diagnostics() {
    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let (error_upstream, error_calls) = spawn_chunked_sse_upstream(
        "/v1/responses",
        CrossProtocolSseSource::Responses.error_body(),
    )
    .await;
    let (incomplete_upstream, incomplete_calls) = spawn_chunked_sse_upstream(
        "/v1/responses",
        responses_incomplete_body("content_filter", "safe partial content"),
    )
    .await;
    let error_route = "i052-native-pair-error";
    let incomplete_route = "i052-native-pair-incomplete";
    let mut config = cross_protocol_sse_config(
        error_route,
        &error_upstream,
        CrossProtocolSseSource::Responses,
        root.path(),
    );
    let additional = build_config(
        incomplete_route,
        single_provider_route("i052-sse-incomplete-provider"),
        &[(
            "i052-sse-incomplete-provider",
            &incomplete_upstream,
            "openai_responses",
        )],
    );
    config
        .provider_accounts
        .extend(additional.provider_accounts);
    config.provider_models.extend(additional.provider_models);
    config.route.extend(additional.route);
    let proxy_url = spawn_proxy(config).await;

    let target = CrossProtocolSseSource::Responses.target_path();
    let failure = i052_context_request(target, error_route, false);
    let failed = Probe::capture(post_failure(&proxy_url, &failure).await).await;
    assert_envelope(target, &failed, 503, &bridge_cell(), None);
    assert_no_sse_canaries(&failed.body, "paired native error response");

    let incomplete = i052_context_request(target, incomplete_route, false);
    let partial = Probe::capture(post_failure(&proxy_url, &incomplete).await).await;
    assert_eq!(partial.status, StatusCode::OK);
    assert_eq!(partial.content_type.as_deref(), Some("application/json"));
    let message: Value = serde_json::from_str(&partial.body).expect("native incomplete JSON");
    assert!(message.get("error").is_none());
    assert_eq!(
        message["choices"][0]["message"]["content"],
        "safe partial content"
    );
    assert_eq!(message["choices"][0]["finish_reason"], "content_filter");

    assert_eq!(error_calls.load(Ordering::SeqCst), 1);
    assert_eq!(incomplete_calls.load(Ordering::SeqCst), 1);
    let groups = native_error_groups(&proxy_url).await;
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group["severity"], "Error");
    assert_eq!(group["count"], 1);
    assert_eq!(group["metadata"]["route_model"], error_route);
    assert_no_sse_canaries(&group.to_string(), "paired native ErrorStore summary");
    assert_native_error_detail(&proxy_url, group, "paired native error detail").await;
    assert_no_tool_audit(&proxy_url, "paired native SSE requests").await;
}
