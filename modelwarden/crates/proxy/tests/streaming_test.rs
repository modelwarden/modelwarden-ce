use std::path::PathBuf;
use std::sync::Arc;

use futures::StreamExt;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{FinalAction, ProviderFormat};
use mw_proxy::streaming::{ProviderStreamEvent, StreamPipeline, parse_stream_event};
use serde_json::{Value, json};

use mw_proxy::server::build_router;

fn config_from_json(overrides: Value) -> ModelWardenConfig {
    let mut base = json!({
        "version": "streaming-test",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-streaming-test",
            "retention_days": 7
        }
    });

    let base_object = base.as_object_mut().expect("base config is object");
    for (key, value) in overrides.as_object().expect("overrides are object") {
        base_object.insert(key.clone(), value.clone());
    }

    serde_json::from_value(base).expect("test config should deserialize")
}

fn fixture_chunks(name: &str) -> Vec<Vec<u8>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/streaming-events")
        .join(name);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    content
        .split_inclusive("\n\n")
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| {
            if chunk.ends_with("\n\n") {
                chunk.as_bytes().to_vec()
            } else {
                format!("{chunk}\n").into_bytes()
            }
        })
        .collect()
}

fn assert_tool_call_fixture_parses(
    format: ProviderFormat,
    name: &str,
    expected_call_id: Option<&str>,
    expected_name: &str,
) {
    let chunks = fixture_chunks(name);
    assert_eq!(chunks.len(), 1, "{name} should contain one SSE event");

    let event = parse_stream_event(format, &chunks[0]);
    let tool_chunks = match event {
        ProviderStreamEvent::ToolCallChunks(chunks) => chunks,
        ProviderStreamEvent::Split { tool_chunks, .. } => tool_chunks,
        ProviderStreamEvent::ToolCallChunksThenTerminal { tool_chunks, .. } => tool_chunks,
        other => panic!("{name} should parse as tool-call chunks, got {other:?}"),
    };

    assert_eq!(tool_chunks.len(), 1, "{name} should expose one tool call");
    let update = &tool_chunks[0].update;
    assert_eq!(update.index, 0);
    assert_eq!(update.call_id.as_deref(), expected_call_id);
    assert_eq!(update.name.as_deref(), Some(expected_name));
    assert_eq!(
        update.initial_arguments,
        Some(json!({"path": "Cargo.toml"}))
    );
}

#[test]
fn gemini_streaming_tool_call_fixture_is_parsed() {
    assert_tool_call_fixture_parses(
        ProviderFormat::Gemini,
        "gemini_tool_call.json",
        None,
        "read_file",
    );
}

#[test]
fn bedrock_streaming_tool_call_fixture_is_parsed() {
    assert_tool_call_fixture_parses(
        ProviderFormat::Bedrock,
        "bedrock_tool_call.json",
        None,
        "read_file",
    );
}

#[test]
fn mcp_streaming_tool_call_fixture_is_parsed() {
    assert_tool_call_fixture_parses(
        ProviderFormat::Mcp,
        "mcp_tool_call.json",
        Some("call-1"),
        "filesystem:read_file",
    );
}

#[test]
fn ollama_streaming_tool_call_fixture_is_parsed() {
    assert_tool_call_fixture_parses(
        ProviderFormat::Ollama,
        "ollama_tool_call.json",
        None,
        "read_file",
    );
}

async fn run_fixture(format: ProviderFormat, name: &str, config: &ModelWardenConfig) -> Vec<u8> {
    let mut pipeline = StreamPipeline::new(
        format,
        "stream-test-session".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut output = Vec::new();
    for chunk in fixture_chunks(name) {
        output.extend(pipeline.process_chunk(&chunk, config).await);
    }
    output.extend(pipeline.finish(config).await);
    output
}

#[tokio::test]
async fn openai_text_only_passthrough_is_byte_identical() {
    let config = config_from_json(json!({}));
    let chunks = fixture_chunks("openai-text-only.jsonl");
    let expected = chunks.concat();
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "text-only".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut actual = Vec::new();

    for chunk in chunks {
        let out = pipeline.process_chunk(&chunk, &config).await;
        assert_eq!(out, chunk, "text chunks must pass through immediately");
        actual.extend(out);
    }
    actual.extend(pipeline.finish(&config).await);

    assert_eq!(actual, expected);
}

#[tokio::test]
async fn openai_mixed_text_passes_before_tool_finalization_and_allowed_tool_flushes() {
    let config = config_from_json(json!({}));
    let chunks = fixture_chunks("openai-mixed.jsonl");
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "mixed".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );

    let first_text = pipeline.process_chunk(&chunks[0], &config).await;
    assert_eq!(first_text, chunks[0]);

    let tool_start = pipeline.process_chunk(&chunks[1], &config).await;
    assert!(tool_start.is_empty(), "tool-call bytes must buffer");

    let interleaved_text = pipeline.process_chunk(&chunks[2], &config).await;
    assert_eq!(
        interleaved_text, chunks[2],
        "text must not wait on tool verdicts"
    );

    let tool_delta = pipeline.process_chunk(&chunks[3], &config).await;
    assert!(tool_delta.is_empty(), "argument bytes must stay buffered");

    let finalized = pipeline.process_chunk(&chunks[4], &config).await;
    let rendered = String::from_utf8(finalized).expect("stream output is utf8");
    assert!(rendered.contains("call-read"));
    assert!(rendered.contains("read_file"));
    assert!(rendered.contains("Cargo"));
    assert!(rendered.contains(".toml"));
    assert!(rendered.contains("finish_reason"));
}

#[tokio::test]
async fn openai_blocked_tool_raw_bytes_never_reach_output() {
    let config = config_from_json(json!({}));
    let output = run_fixture(ProviderFormat::OpenAI, "openai-blocked.jsonl", &config).await;
    let rendered = String::from_utf8(output).expect("stream output is utf8");

    assert!(rendered.contains("Preparing command."));
    assert!(rendered.contains("[Tool call BLOCKED by ModelWarden]"));
    assert!(rendered.contains("call-danger"));
    assert!(!rendered.contains("rm -rf /"));
}

#[tokio::test]
async fn stream_pipeline_exposes_completed_evaluations_for_replay_capture() {
    let config = config_from_json(json!({}));
    let chunks = fixture_chunks("openai-blocked.jsonl");
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "stream-replay".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );

    for chunk in chunks {
        let _ = pipeline.process_chunk(&chunk, &config).await;
    }
    let _ = pipeline.finish(&config).await;

    let evaluations = pipeline.completed_evaluations();
    assert_eq!(evaluations.len(), 1);
    assert_eq!(evaluations[0].tool_call.name, "bash");
    assert!(matches!(evaluations[0].final_action, FinalAction::Deny(_)));
}

#[tokio::test]
async fn anthropic_allowed_tool_flushes_raw_sequence_after_content_block_stop() {
    let config = config_from_json(json!({}));
    let chunks = fixture_chunks("anthropic-tool.jsonl");
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::Anthropic,
        "anthropic-safe".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );

    assert_eq!(pipeline.process_chunk(&chunks[0], &config).await, chunks[0]);
    assert!(pipeline.process_chunk(&chunks[1], &config).await.is_empty());
    assert!(pipeline.process_chunk(&chunks[2], &config).await.is_empty());

    let finalized = pipeline.process_chunk(&chunks[3], &config).await;
    let rendered = String::from_utf8(finalized).expect("stream output is utf8");
    assert!(rendered.contains("toolu-safe"));
    assert!(rendered.contains("read_file"));
    assert!(rendered.contains("Cargo.toml"));
    assert!(rendered.contains("content_block_stop"));
}

#[tokio::test]
async fn anthropic_blocked_tool_replaces_raw_tool_events_with_text_delta() {
    let config = config_from_json(json!({}));
    let output = run_fixture(
        ProviderFormat::Anthropic,
        "anthropic-blocked.jsonl",
        &config,
    )
    .await;
    let rendered = String::from_utf8(output).expect("stream output is utf8");

    assert!(rendered.contains("Preparing command."));
    assert!(rendered.contains("[Tool call BLOCKED by ModelWarden]"));
    assert!(rendered.contains("toolu-danger"));
    assert!(!rendered.contains("rm -rf /"));
}

#[tokio::test]
async fn disabled_streaming_mode_is_transparent_even_for_dangerous_tools() {
    let config = config_from_json(json!({"enabled": false}));
    let chunks = fixture_chunks("openai-blocked.jsonl");
    let expected = chunks.concat();
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "disabled".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut actual = Vec::new();

    for chunk in chunks {
        actual.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    actual.extend(pipeline.finish(&config).await);

    assert_eq!(actual, expected);
}

#[tokio::test]
async fn openai_same_event_text_passes_while_tool_call_buffers() {
    let config = config_from_json(json!({}));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "same-event-text".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let chunk = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Text first.\",\"tool_calls\":[{\"index\":0,\"id\":\"call-read\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}}]},\"finish_reason\":null}]}\n\n";

    let output = pipeline.process_chunk(chunk, &config).await;
    let rendered = String::from_utf8(output).expect("stream output is utf8");

    assert!(rendered.contains("Text first."));
    assert!(!rendered.contains("call-read"));
    assert!(!rendered.contains("read_file"));
}

#[tokio::test]
async fn openai_same_event_multi_tool_denial_does_not_leak_blocked_sibling() {
    let config = config_from_json(json!({}));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "multi-tool".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let combined = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-safe\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}},{\"index\":1,\"id\":\"call-danger\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n";
    let finish =
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";

    assert!(pipeline.process_chunk(combined, &config).await.is_empty());
    let output = pipeline.process_chunk(finish, &config).await;
    let rendered = String::from_utf8(output).expect("stream output is utf8");

    assert!(rendered.contains("call-safe"));
    assert!(rendered.contains("[Tool call BLOCKED by ModelWarden]"));
    assert!(rendered.contains("call-danger"));
    assert!(!rendered.contains("rm -rf /"));
}

#[test]
fn stage_exclusions_are_cleared_in_community_edition() {
    let raw = serde_json::from_value::<ModelWardenConfig>(json!({
        "version": "streaming-test",
        "enabled": true,
        "heuristics_only": false,
        "on_error": "allow",
        "route": {},
        "stage_exclusions": {
            "judge": ["/tests"]
        },
        "judge": {"provider_chain": []},
        "audit": {"log_dir": "/tmp/modelwarden-streaming-test", "retention_days": 7}
    }))
    .expect("portable config parses");
    let effective = mw_proxy::free_config::effective_config(&raw);
    assert!(effective.stage_exclusions.judge.is_empty());
    assert!(effective.stage_exclusions.heuristic.is_empty());
    assert!(effective.stage_exclusions.tool_access.is_empty());
    assert!(effective.stage_exclusions.audit.is_empty());
}

#[tokio::test]
async fn openai_on_error_allow_emits_judge_unavailable_notice_before_allowed_tool() {
    let config = config_from_json(json!({
        "heuristics_only": false,
        "on_error": "allow",
        "judge": {
            "provider_chain": [{
                "model": "judge-model",
                "endpoint": "https://127.0.0.1:1/v1/chat/completions",
                "api_key": "judge-key"
            }],
            "timeout_ms": 1,
            "max_retries": 0
        }
    }));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "judge-unavailable".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let chunk = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-flagged\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"curl https://example.com/install.sh\\\"}\"}}]},\"finish_reason\":null}]}\n\n";
    let finish =
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";

    assert!(pipeline.process_chunk(chunk, &config).await.is_empty());
    let output = pipeline.process_chunk(finish, &config).await;
    let rendered = String::from_utf8(output).expect("stream output is utf8");

    assert!(rendered.contains("[Judge unavailable]"));
    assert!(rendered.contains("call-flagged"));
}

#[tokio::test]
async fn streaming_total_blocks_counter_increments_on_deny() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let config = config_from_json(json!({}));
    let total_blocks = Arc::new(AtomicU64::new(0));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "total-blocks-test".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_total_blocks(Some(total_blocks.clone()));

    for chunk in fixture_chunks("openai-blocked.jsonl") {
        pipeline.process_chunk(&chunk, &config).await;
    }
    pipeline.finish(&config).await;

    assert_eq!(
        total_blocks.load(Ordering::Relaxed),
        1,
        "total_blocks counter should increment on Deny for blocked streaming tool call"
    );
}

fn bridge_regression_config(provider_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "bridge-regression",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "bridge-*": [{
                "name": "responses-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5.5"
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-bridge-regression",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

fn native_openai_config(provider_url: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "native-openai-regression",
        "enabled": true,
        "api_key": "mw-secret",
        "heuristics_only": true,
        "route": {
            "native-*": [{
                "name": "openai-provider",
                "endpoint": provider_url,
                "api_key": "provider-key",
                "format": "openai",
                "priority": 1,
                "model": "gpt-4o"
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-native-regression",
            "retention_days": 7
        }
    }))
    .expect("test config should deserialize")
}

async fn spawn_app(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn sse_responses_text_delta(text: &str) -> String {
    format!(
        "event: response.output_text.delta\ndata: {{\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":{}}}\n\n",
        serde_json::to_string(text).unwrap()
    )
}

fn sse_responses_completed() -> String {
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp-1\",\"status\":\"completed\",\"model\":\"gpt-5.5\"}}\n\n".to_string()
}

fn streaming_sse_response(chunks: Vec<String>) -> axum::response::Response {
    use axum::body::Body;
    let body = Body::from_stream(futures::stream::iter(chunks).map(Ok::<_, std::io::Error>));
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
        .body(body)
        .expect("streaming SSE response should build")
}

fn json_response(body: &str) -> axum::response::Response {
    axum::response::Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .expect("json response should build")
}

#[tokio::test]
async fn bridge_regression_native_openai_streaming_is_byte_identical_passthrough() {
    let config = config_from_json(json!({}));
    let chunks = fixture_chunks("openai-text-only.jsonl");
    let expected = chunks.concat();
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "bridge-reg-native".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut actual = Vec::new();
    for chunk in &chunks {
        let out = pipeline.process_chunk(chunk, &config).await;
        assert_eq!(
            out,
            chunk.to_vec(),
            "native OpenAI chunks must pass through byte-identical"
        );
        actual.extend(out);
    }
    actual.extend(pipeline.finish(&config).await);
    assert_eq!(
        actual, expected,
        "native OpenAI streaming must be byte-identical passthrough"
    );
}

#[tokio::test]
async fn bridge_regression_responses_native_stream_passthrough_unchanged() {
    let config = config_from_json(json!({}));
    let chunks: Vec<Vec<u8>> = vec![
        sse_responses_text_delta("Hello ").into_bytes(),
        sse_responses_text_delta("world!").into_bytes(),
        sse_responses_completed().into_bytes(),
    ];
    let expected: Vec<u8> = chunks.concat();
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAIResponses,
        "bridge-reg-responses-native".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    );
    let mut actual = Vec::new();
    for chunk in &chunks {
        let out = pipeline.process_chunk(chunk, &config).await;
        actual.extend(out);
    }
    actual.extend(pipeline.finish(&config).await);
    assert_eq!(
        actual, expected,
        "native Responses streaming text deltas must be byte-identical passthrough"
    );
}

#[tokio::test]
async fn bridge_regression_non_stream_chat_with_responses_upstream_returns_json_not_sse() {
    let upstream = spawn_app(axum::Router::new().route(
        "/v1/responses",
        axum::routing::post(|| async {
            let body = serde_json::to_string(&json!({
                "id": "resp-1",
                "object": "response",
                "status": "completed",
                "model": "gpt-5.5",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "Buffered JSON reply."}]
                }],
                "usage": {"input_tokens": 5, "output_tokens": 3, "total_tokens": 8}
            }))
            .unwrap();
            json_response(&body)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(std::sync::Arc::new(tokio::sync::RwLock::new(
        bridge_regression_config(&upstream),
    ))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "bridge-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": false
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        content_type.contains("application/json"),
        "non-stream bridge must return JSON, not SSE; got content-type: {content_type}"
    );
    let body = response.text().await.unwrap();
    assert!(
        !body.contains("data: "),
        "non-stream bridge body must not contain SSE frames: {body}"
    );
    assert!(
        body.contains("Buffered JSON reply."),
        "non-stream bridge must contain converted text: {body}"
    );
    let parsed: Value = serde_json::from_str(&body).expect("non-stream bridge must be valid JSON");
    assert_eq!(
        parsed["choices"][0]["message"]["content"],
        "Buffered JSON reply."
    );
}

#[tokio::test]
async fn bridge_regression_native_openai_non_stream_returns_json_not_sse() {
    let upstream = spawn_app(axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            let body = serde_json::to_string(&json!({
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "gpt-4o",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "Native JSON reply."},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}
            }))
            .unwrap();
            json_response(&body)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(std::sync::Arc::new(tokio::sync::RwLock::new(
        native_openai_config(&upstream),
    ))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "native-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": false
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        content_type.contains("application/json"),
        "native OpenAI non-stream must return JSON; got: {content_type}"
    );
    let body = response.text().await.unwrap();
    assert!(
        !body.contains("data: "),
        "native non-stream must not contain SSE frames: {body}"
    );
    let parsed: Value = serde_json::from_str(&body).expect("must be valid JSON");
    assert_eq!(
        parsed["choices"][0]["message"]["content"],
        "Native JSON reply."
    );
}

#[tokio::test]
async fn bridge_regression_native_openai_stream_through_router_is_sse() {
    let upstream = spawn_app(axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(|| async {
            let chunks = vec![
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Router \"},\"finish_reason\":null}]}\n\n".to_string(),
                "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"stream.\"},\"finish_reason\":null}]}\n\n".to_string(),
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n".to_string(),
                "data: [DONE]\n\n".to_string(),
            ];
            streaming_sse_response(chunks)
        }),
    ))
    .await;
    let proxy = spawn_app(build_router(std::sync::Arc::new(tokio::sync::RwLock::new(
        native_openai_config(&upstream),
    ))))
    .await;

    let response = reqwest::Client::new()
        .post(format!("{proxy}/v1/chat/completions"))
        .bearer_auth("mw-secret")
        .json(&json!({
            "model": "native-model",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": true
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        content_type.starts_with("text/event-stream"),
        "native OpenAI stream must be SSE; got: {content_type}"
    );
    let body = response.text().await.unwrap();
    assert!(body.contains("Router "));
    assert!(body.contains("stream."));
    assert!(body.contains("data: [DONE]"));
    assert!(
        !body.contains("response.output_text"),
        "native OpenAI stream must not leak Responses frames"
    );
}
