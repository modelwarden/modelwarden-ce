//! Wire-level acceptance coverage for the ChatGPT subscription Judge path.
//!
//! The outer test starts an isolated child with a temporary OAuth store.  The
//! child seeds a synthetic ChatGPT subscription credential and talks only to
//! loopback HTTP fixtures.  This keeps the credential resolver, Judge request
//! preparation, actual HTTP path, headers, effort override, SSE completion
//! checks, and verdict parser in one bounded test without touching a real
//! provider or the user's OAuth store.

use std::collections::VecDeque;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::Response;
use axum::routing::post;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, ToolCall};
use mw_proxy::judge_client::call_judge;
use mw_proxy::judge_context::{ConversationMessage, JudgeContext};
use mw_proxy::judge_tools::run_judge_loop;
use mw_proxy::provider_auth::{
    CHATGPT_CLIENT_ID, CHATGPT_TOKEN_URL, OpenAiOAuthCredential,
    save_openai_oauth_credential_to_path,
};
use mw_proxy::wrapper_client::{LoopbackWrapper, WrapperConfig};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const CHILD_MODE: &str = "MODELWARDEN_JUDGE_SUBSCRIPTION_WIRE_CHILD";
const OAUTH_CREDENTIAL_REF: &str = "synthetic-judge-subscription-wire";
const ACCESS_TOKEN: &str = "synthetic-chatgpt-subscription-token";
const ACCOUNT_ID: &str = "synthetic-chatgpt-account";

#[derive(Debug, Clone)]
struct CapturedRequest {
    path: String,
    authorization: Option<String>,
    account_id: Option<String>,
    compatibility: bool,
    accept_sse: bool,
    originator: Option<String>,
    body: Value,
}

#[derive(Clone)]
struct WireState {
    replies: Arc<Mutex<VecDeque<WireReply>>>,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

#[derive(Clone)]
struct WireReply {
    status: StatusCode,
    content_type: &'static str,
    body: String,
}

struct WireFixture {
    endpoint: String,
    state: WireState,
    task: tokio::task::JoinHandle<()>,
}

async fn wire_handler(
    State(state): State<WireState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body = serde_json::from_slice::<Value>(&body)
        .unwrap_or_else(|error| json!({"fixture_parse_error": error.to_string()}));
    state.requests.lock().unwrap().push(CapturedRequest {
        path: uri.path().to_owned(),
        authorization: headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        account_id: headers
            .get("chatgpt-account-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        compatibility: headers.get("openai-beta").is_some(),
        accept_sse: headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("text/event-stream")),
        originator: headers
            .get("originator")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        body,
    });

    let reply = state
        .replies
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or_else(|| WireReply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            content_type: "application/json",
            body: json!({"error": "unexpected synthetic Judge request"}).to_string(),
        });
    Response::builder()
        .status(reply.status)
        .header(header::CONTENT_TYPE, reply.content_type)
        .body(axum::body::Body::from(reply.body))
        .expect("synthetic wire response should build")
}

async fn spawn_wire(replies: Vec<WireReply>) -> WireFixture {
    let state = WireState {
        replies: Arc::new(Mutex::new(replies.into_iter().collect())),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task_state = state.clone();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/{*path}", post(wire_handler))
                .with_state(task_state),
        )
        .await
        .expect("synthetic wire server should run");
    });
    WireFixture {
        endpoint: format!("http://{address}"),
        state,
        task,
    }
}

async fn stop_wire(fixture: WireFixture) {
    fixture.task.abort();
    fixture
        .task
        .await
        .expect_err("aborted synthetic wire server should be joined");
}

fn verdict_text(model: &str) -> String {
    json!({
        "action": "allow",
        "confidence": 0.94,
        "risk_level": "low",
        "reasoning": "synthetic subscription wire fixture",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": model
    })
    .to_string()
}

fn responses_final(model: &str) -> Value {
    json!({
        "id": format!("resp-{model}"),
        "object": "response",
        "status": "completed",
        "output": [{
            "type": "message",
            "id": "msg-synthetic",
            "role": "assistant",
            "status": "completed",
            "content": [{
                "type": "output_text",
                "annotations": [],
                "text": verdict_text(model)
            }]
        }]
    })
}

fn responses_tool_call() -> Value {
    json!({
        "id": "resp-tool-call",
        "object": "response",
        "status": "completed",
        "output": [{
            "type": "function_call",
            "id": "fc-item-1",
            "call_id": "fc-call-1",
            "name": "read_file",
            "arguments": "{\"path\":\"src/lib.rs\"}",
            "status": "completed"
        }]
    })
}

fn sse_reply(response: Value) -> WireReply {
    WireReply {
        status: StatusCode::OK,
        content_type: "text/event-stream",
        body: format!(
            "event: response.completed\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"type": "response.completed", "response": response})
        ),
    }
}

fn sse_reply_with_items_before_empty_terminal(response: Value) -> WireReply {
    let output = response["output"].as_array().unwrap();
    let mut wire = String::new();
    for (index, item) in output.iter().enumerate() {
        wire.push_str(&format!(
            "event: response.output_item.done\ndata: {}\n\n",
            json!({
                "type": "response.output_item.done", "output_index": index, "item": item
            })
        ));
    }
    let mut terminal = response;
    terminal["output"] = json!([]);
    wire.push_str(&sse_reply(terminal).body);
    WireReply {
        status: StatusCode::OK,
        content_type: "text/event-stream",
        body: wire,
    }
}

fn json_reply(response: Value) -> WireReply {
    WireReply {
        status: StatusCode::OK,
        content_type: "application/json",
        body: response.to_string(),
    }
}

fn missing_completion_reply() -> WireReply {
    WireReply {
        status: StatusCode::OK,
        content_type: "text/event-stream",
        body: format!(
            "event: response.output_text.delta\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "type": "response.output_text.delta",
                "delta": "partial but not authoritative"
            })
        ),
    }
}

fn failed_completion_reply() -> WireReply {
    WireReply {
        status: StatusCode::OK,
        content_type: "text/event-stream",
        body: format!(
            "event: response.failed\ndata: {}\n\n",
            json!({
                "type": "response.failed",
                "response": {"status": "failed"}
            })
        ),
    }
}

fn tool_call() -> ToolCall {
    ToolCall {
        provider: "synthetic-provider".into(),
        call_id: "synthetic-subscription-call".into(),
        name: "bash".into(),
        arguments: json!({"command": "printf 'synthetic'"}),
        index: Some(0),
    }
}

fn context() -> JudgeContext {
    JudgeContext {
        recent_messages: vec![ConversationMessage {
            role: "user".into(),
            content: "Review this synthetic command safely.".into(),
            user_request: true,
            user_words: true,
        }],
        mark_newest_request: true,
        referenced_files: Vec::new(),
        referenced_scripts: Vec::new(),
        context_sinks: Vec::new(),
        chain_evidence: None,
        working_directory_note: None,
        session_file_notes: Vec::new(),
        not_shown: Vec::new(),
        ..JudgeContext::empty(&mw_core::config::ModelWardenConfig::default_valid())
    }
}

fn base_config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.audit.enabled = false;
    config.judge.max_retries = 0;
    config.judge.retry_on_rate_limit = false;
    config.judge.timeout_ms = 5_000;
    config
}

fn subscription_config(endpoint: &str, model: &str, effort: Option<&str>) -> ModelWardenConfig {
    let origin = endpoint
        .strip_suffix("/backend-api")
        .expect("subscription fixture endpoint must end in /backend-api");
    let slot = effort.map_or_else(
        || json!({"provider_ref": "synthetic-judge-model"}),
        |value| json!({"provider_ref": "synthetic-judge-model", "reasoning_effort": value}),
    );
    serde_json::from_value(json!({
        "version": "judge-subscription-wire-test",
        "enabled": true,
        "heuristics_only": false,
        "provider_security": {
            "chatgpt_trusted_proxy_origins": [origin]
        },
        "provider_accounts": {
            "synthetic-judge-account": {
                "auth": {
                    "type": "openai_oauth",
                    "credential_ref": OAUTH_CREDENTIAL_REF
                },
                "transports": {
                    "responses": {
                        "endpoint": endpoint,
                        "format": "openai_responses",
                        "auth_style": "bearer"
                    }
                }
            }
        },
        "provider_models": {
            "synthetic-judge-model": {
                "account_ref": "synthetic-judge-account",
                "transport_ref": "responses",
                "model": model
            }
        },
        "judge": {
            "provider_chain": [slot],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": false
        },
        "audit": {
            "enabled": false,
            "log_dir": "/tmp/modelwarden-judge-subscription-wire-test",
            "retention_days": 7
        }
    }))
    .expect("synthetic subscription config should deserialize")
}

fn ordinary_config(endpoint: &str, model: &str, format: &str, effort: &str) -> ModelWardenConfig {
    if format == "openai_responses" {
        return serde_json::from_value(json!({
            "version": "judge-subscription-wire-test",
            "enabled": true,
            "heuristics_only": false,
            "provider_accounts": {
                "ordinary-judge-account": {
                    "api_key": "synthetic-ordinary-key",
                    "transports": {
                        "responses": {
                            "endpoint": endpoint,
                            "format": "openai_responses",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "provider_models": {
                "ordinary-judge-model": {
                    "account_ref": "ordinary-judge-account",
                    "transport_ref": "responses",
                    "model": model
                }
            },
            "judge": {
                "provider_chain": [{
                    "provider_ref": "ordinary-judge-model",
                    "reasoning_effort": effort
                }],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false,
                "self_consistency": false
            },
            "audit": {
                "enabled": false,
                "log_dir": "/tmp/modelwarden-judge-subscription-wire-test",
                "retention_days": 7
            }
        }))
        .expect("ordinary Responses config should deserialize");
    }
    let mut config = base_config();
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "model": model,
            "endpoint": endpoint,
            "api_key": "synthetic-ordinary-key",
            "format": format,
            "reasoning_effort": effort
        }))
        .expect("ordinary Judge slot should deserialize"),
    ];
    config
}

async fn write_subscription_credential(store_dir: &Path) {
    mw_core::sensitive_file::create_private_directory(store_dir)
        .expect("subscription OAuth store should be private");
    let openai_dir = store_dir.join("openai");
    mw_core::sensitive_file::create_private_directory(&openai_dir)
        .expect("subscription OpenAI OAuth directory should be private");
    let path = store_dir
        .join("openai")
        .join(format!("{OAUTH_CREDENTIAL_REF}.json"));
    save_openai_oauth_credential_to_path(
        &path,
        &OpenAiOAuthCredential {
            access_token: ACCESS_TOKEN.into(),
            refresh_token: "synthetic-refresh-token".into(),
            token_url: CHATGPT_TOKEN_URL.into(),
            client_id: CHATGPT_CLIENT_ID.into(),
            client_secret: String::new(),
            expires_at: Some(4_102_444_800),
            refreshed_at: None,
            token_type: "Bearer".into(),
            scopes: vec!["openid".into()],
            account_label: "synthetic ChatGPT Plus".into(),
            workspace_id: ACCOUNT_ID.into(),
            plan_type: "plus".into(),
            account_email: "synthetic@example.invalid".into(),
            account_is_fedramp: false,
        },
    )
    .await
    .expect("synthetic OAuth credential should be written");
}

fn assert_subscription_headers(request: &CapturedRequest) {
    assert_eq!(
        request.authorization.as_deref(),
        Some("Bearer synthetic-chatgpt-subscription-token")
    );
    assert_eq!(request.account_id.as_deref(), Some(ACCOUNT_ID));
    assert!(
        request.compatibility,
        "OpenAI-Beta compatibility header missing"
    );
    assert!(request.accept_sse, "subscription request must accept SSE");
    assert_eq!(request.originator.as_deref(), Some("codex_cli_rs"));
}

fn assert_subscription_body(
    request: &CapturedRequest,
    model: &str,
    effort: Option<&str>,
    constitution: &str,
) {
    assert_eq!(request.path, "/backend-api/codex/responses");
    assert_eq!(request.body["model"], model);
    assert_eq!(request.body["stream"], true);
    assert_eq!(request.body["store"], false);
    assert!(request.body.get("temperature").is_none());
    assert_eq!(request.body["instructions"], constitution);
    assert_eq!(
        request.body["include"],
        json!(["reasoning.encrypted_content"])
    );
    assert_eq!(
        request.body.pointer("/reasoning/summary"),
        Some(&json!("auto"))
    );
    assert_eq!(
        request
            .body
            .pointer("/reasoning/effort")
            .and_then(Value::as_str),
        effort
    );
}

async fn run_wire_acceptance_child(store_dir: &Path) {
    write_subscription_credential(store_dir).await;

    // The first three responses prove the single-shot subscription path at
    // xhigh, max, and provider-default effort. The final two prove that SSE
    // without a completed terminal and an explicit failed terminal never
    // become a verdict.
    let fixture = spawn_wire(vec![
        sse_reply(responses_final("gpt-5.6-luna-xhigh")),
        sse_reply(responses_final("gpt-5.6-luna-max")),
        sse_reply_with_items_before_empty_terminal(responses_final("gpt-5.6-luna-default")),
        missing_completion_reply(),
        failed_completion_reply(),
    ])
    .await;
    let endpoint = format!("{}/backend-api", fixture.endpoint);
    let constitution = mw_core::judge_constitution::build_constitution(&base_config().judge);
    let heuristic = HeuristicVerdict::Flag("synthetic-risk".into());

    let xhigh_config = subscription_config(&endpoint, "gpt-5.6-luna-xhigh", Some("xhigh"));
    let xhigh_verdict = call_judge(&tool_call(), &heuristic, &context(), &xhigh_config).await;
    assert_eq!(
        xhigh_verdict.as_ref().map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    let max_config = subscription_config(&endpoint, "gpt-5.6-luna-max", Some("max"));
    let max_verdict = call_judge(&tool_call(), &heuristic, &context(), &max_config).await;
    assert_eq!(
        max_verdict.as_ref().map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    let default_config = subscription_config(&endpoint, "gpt-5.6-luna-default", None);
    let default_verdict = call_judge(&tool_call(), &heuristic, &context(), &default_config).await;
    assert_eq!(
        default_verdict
            .as_ref()
            .map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    assert!(
        call_judge(
            &tool_call(),
            &heuristic,
            &context(),
            &subscription_config(&endpoint, "gpt-5.6-luna-missing", None),
        )
        .await
        .is_none()
    );
    assert!(
        call_judge(
            &tool_call(),
            &heuristic,
            &context(),
            &subscription_config(&endpoint, "gpt-5.6-luna-failed", None),
        )
        .await
        .is_none()
    );

    let requests = fixture.state.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 5);
    assert_subscription_headers(&requests[0]);
    assert_subscription_headers(&requests[1]);
    assert_subscription_headers(&requests[2]);
    assert_subscription_headers(&requests[3]);
    assert_subscription_headers(&requests[4]);
    assert_subscription_body(
        &requests[0],
        "gpt-5.6-luna-xhigh",
        Some("xhigh"),
        &constitution,
    );
    assert_subscription_body(&requests[1], "gpt-5.6-luna-max", Some("max"), &constitution);
    assert_subscription_body(&requests[2], "gpt-5.6-luna-default", None, &constitution);

    stop_wire(fixture).await;

    // A separate fixture keeps the tool-loop queue and the single-shot queue
    // independent. Its two Responses turns exercise conversion of a native
    // function_call, execution through the read-only wrapper, and the final
    // parsed Allow verdict on the same subscription URL and headers.
    let tool_fixture = spawn_wire(vec![
        sse_reply(responses_tool_call()),
        sse_reply(responses_final("gpt-5.6-luna-tool")),
    ])
    .await;
    let tool_endpoint = format!("{}/backend-api", tool_fixture.endpoint);
    let tool_config = subscription_config(&tool_endpoint, "gpt-5.6-luna-tool", Some("xhigh"));
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let wrapper = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.path()))
        .with_file("src/lib.rs", "pub fn safe() {}\n");
    let tool_verdict =
        run_judge_loop(&tool_call(), &heuristic, &context(), &tool_config, &wrapper).await;
    assert_eq!(
        tool_verdict.as_ref().map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    let tool_requests = tool_fixture.state.requests.lock().unwrap().clone();
    assert_eq!(tool_requests.len(), 2);
    for request in &tool_requests {
        assert_subscription_headers(request);
        assert!(request.body.get("temperature").is_none());
        assert_eq!(request.path, "/backend-api/codex/responses");
        assert_eq!(request.body["stream"], true);
        assert_eq!(request.body["store"], false);
        assert_eq!(request.body["reasoning"]["effort"], "xhigh");
        assert!(request.body["tools"].is_array());
    }
    assert!(
        tool_requests[1].body["input"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["type"] == "function_call_output"
                    && item["call_id"] == "fc-call-1"
                    && item["output"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("pub fn safe")
            })
    );
    stop_wire(tool_fixture).await;

    // Ordinary providers retain their existing protocol shapes while the
    // subscription adapter is active: Chat uses top-level effort and generic
    // Responses uses nested effort without subscription SSE defaults.
    let ordinary_fixture = spawn_wire(vec![
        json_reply(json!({
            "choices": [{"message": {"content": verdict_text("ordinary-chat")}}]
        })),
        json_reply(responses_final("ordinary-responses")),
    ])
    .await;
    let chat_config = ordinary_config(
        &format!("{}/v1", ordinary_fixture.endpoint),
        "ordinary-chat",
        "openai",
        "xhigh",
    );
    let responses_config = ordinary_config(
        &format!("{}/v1", ordinary_fixture.endpoint),
        "ordinary-responses",
        "openai_responses",
        "max",
    );
    let chat_verdict = call_judge(&tool_call(), &heuristic, &context(), &chat_config).await;
    let responses_verdict =
        call_judge(&tool_call(), &heuristic, &context(), &responses_config).await;
    assert_eq!(
        chat_verdict.as_ref().map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    assert_eq!(
        responses_verdict
            .as_ref()
            .map(|verdict| verdict.action.clone()),
        Some(mw_core::types::JudgeAction::Allow)
    );
    let ordinary_requests = ordinary_fixture.state.requests.lock().unwrap().clone();
    assert_eq!(ordinary_requests.len(), 2);
    assert_eq!(ordinary_requests[0].path, "/v1/chat/completions");
    assert_eq!(ordinary_requests[0].body["reasoning_effort"], "xhigh");
    assert!(ordinary_requests[0].body.get("input").is_none());
    assert_eq!(ordinary_requests[1].path, "/v1/responses");
    assert_eq!(ordinary_requests[1].body["reasoning"]["effort"], "max");
    assert!(ordinary_requests[1].body.get("reasoning_effort").is_none());
    assert!(ordinary_requests[1].body.get("stream").is_none());
    stop_wire(ordinary_fixture).await;
}

fn run_oauth_child(test_name: &str) {
    let store_dir = mw_core::sensitive_file::private_test_tempdir()
        .expect("temporary OAuth store should be created");
    let output = Command::new(std::env::current_exe().expect("test executable path"))
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_MODE, "run")
        .env("MODELWARDEN_OAUTH_STORE_DIR", store_dir.path())
        .output()
        .expect("isolated Judge child should run");
    assert!(
        output.status.success(),
        "isolated Judge child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn chatgpt_subscription_judge_wire_acceptance() {
    if std::env::var_os(CHILD_MODE).is_some() {
        let store_dir = std::env::var_os("MODELWARDEN_OAUTH_STORE_DIR")
            .expect("isolated child must receive an OAuth store directory");
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_wire_acceptance_child(Path::new(&store_dir)),
        )
        .await
        .expect("synthetic wire acceptance must finish within 30 seconds");
        return;
    }
    run_oauth_child("chatgpt_subscription_judge_wire_acceptance");
}
