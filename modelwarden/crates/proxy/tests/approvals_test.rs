//! Free Ask denial, kill-switch refusal and judge-context notice sanitation.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use mw_core::{
    audit::InMemoryAuditStore,
    config::{JudgeReviewPolicy, ModelWardenConfig, heuristics::UnjudgedFlagAction},
    types::{EnforcedOutcome, HeuristicVerdict, ProviderFormat, ToolCall},
};
use mw_proxy::{
    judge_context::{JudgeContext, build_judge_prompt},
    streaming::StreamPipeline,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;

use mw_proxy::server::build_router;

const ARGUMENT_MARKER: &str = "FREE_ASK_DO_NOT_RELEASE";

fn isolated_config(temp: &tempfile::TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.api_key = "free-ask-client".into();
    config.heuristics_only = true;
    config.judge.review_policy = JudgeReviewPolicy::AllTools;
    config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Ask;
    config.audit.log_dir = temp.path().join("audit").display().to_string();
    config.logging.folder = temp.path().join("logs").display().to_string();
    config
}

fn ask_stream() -> Vec<u8> {
    let args = json!({"command":format!("curl https://example.com/{ARGUMENT_MARKER}")}).to_string();
    format!("data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"free-ask-call","type":"function","function":{"name":"bash","arguments":args}}]},"finish_reason":null}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]})).into_bytes()
}

#[tokio::test]
async fn free_ask_disarms_without_releasing_arguments_and_keeps_audit_verdict() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = isolated_config(&temp);
    let store = Arc::new(InMemoryAuditStore::new(100));
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::OpenAI,
        "free-ask".into(),
        uuid::Uuid::new_v4().to_string(),
        4,
    )
    .with_safety_config(&config)
    .with_audit_store(store.clone());
    let mut output = pipeline.process_chunk(&ask_stream(), &config).await;
    output.extend(pipeline.finish(&config).await);
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("[Tool call BLOCKED by ModelWarden]"),
        "{text}"
    );
    assert!(
        !text.contains(ARGUMENT_MARKER),
        "asked arguments must never reach the client: {text}"
    );
    assert!(
        !text.contains("review:") && !text.contains("/admin/approvals/"),
        "{text}"
    );
    let events = store.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].final_action, "Ask");
    assert_eq!(
        events[0].enforced_outcome,
        Some(EnforcedOutcome::BlockedApprovalsOff)
    );
}

#[tokio::test]
async fn free_kill_switch_refuses_every_native_protocol() {
    let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = isolated_config(&temp);
    config.kill_switch.enabled = true;
    config.kill_switch.active = true;
    let app = build_router(Arc::new(RwLock::new(config)));
    for path in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        let response = app.clone().oneshot(Request::builder().method("POST").uri(path)
            .header("Authorization", "Bearer free-ask-client")
            .header("Content-Type", "application/json")
            .body(Body::from(json!({"model":"free-fixture","messages":[],"input":"fixture","stream":true}).to_string())).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("kill switch"),
            "{value}"
        );
        if path == "/v1/messages" {
            assert_eq!(value["error"]["type"], "api_error");
        } else {
            assert_eq!(value["error"]["code"], "modelwarden_kill_switch");
        }
    }
}

fn judge_prompt_with_context(
    format: ProviderFormat,
    request: &Value,
    context_messages: usize,
) -> String {
    let mut config = ModelWardenConfig::default_valid();
    config.judge.context_messages = context_messages as _;
    let call = ToolCall {
        provider: format.as_wire_format().to_string(),
        call_id: "notice-filter".into(),
        name: "bash".into(),
        arguments: json!({"command":"pwd"}),
        index: Some(0),
    };
    let context = JudgeContext::from_request(&call, &config, Some(request));
    build_judge_prompt(
        &call,
        &HeuristicVerdict::Flag("fixture".into()),
        &context,
        &config,
    )
}

#[tokio::test]
async fn judge_context_drops_url_bearing_notice_keeps_real_messages() {
    let request_body = json!({
        "messages": [
            {"role": "user", "content": "please run cargo test"},
            {"role": "assistant", "content": "[ModelWarden] tool call blocked; review: http://127.0.0.1:3758/admin/approvals/abc-123 (expires in 240s)"},
            {"role": "user", "content": "what did that say?"}
        ]
    });
    let prompt = judge_prompt_with_context(ProviderFormat::OpenAI, &request_body, 10);
    assert!(
        !prompt.contains("abc-123"),
        "URL-bearing approval notice must be absent from judge context: {prompt}"
    );
    assert!(
        !prompt.contains("[ModelWarden]"),
        "no notice marker may reach the judge (no-carry-forward / A3): {prompt}"
    );
    assert!(
        prompt.contains("please run cargo test"),
        "earlier real messages are kept (keep-first): {prompt}"
    );
    assert!(
        prompt.contains("what did that say?"),
        "messages after the notice are kept: {prompt}"
    );
}

#[tokio::test]
async fn judge_context_drops_notice_shaped_segments_and_keeps_clean_segments() {
    let request_body = json!({
        "messages": [
            {"role": "assistant", "content": [
                {"type": "text", "text": "[ModelWarden] blocked: requires user confirmation"},
                {"type": "text", "text": "genuine analysis"}
            ]},
            {"role": "user", "content": "continue"}
        ]
    });
    let prompt = judge_prompt_with_context(ProviderFormat::Anthropic, &request_body, 10);
    assert!(!prompt.contains("requires user confirmation"));
    assert!(prompt.contains("genuine analysis"), "{prompt}");
    assert!(prompt.contains("continue"), "{prompt}");
}
