//! Real production router -> disposable HTTP receiver -> audit/log evidence.
//! Fixtures reflect an inert marker; no model or tool is invoked.
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::{config::ModelWardenConfig, types::ProviderFormat};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tower::ServiceExt;

mod delivery_tests;
mod gemini_fixture;
mod native_tests;
mod wire_tests;
mod wire_tool_fixture;

type Received = Arc<Mutex<Vec<Value>>>;

#[derive(Clone)]
struct EchoState {
    received: Received,
    paths: Arc<Mutex<Vec<String>>>,
    tail: Arc<tokio::sync::Semaphore>,
    head_entered: Arc<tokio::sync::Semaphore>,
    head_release: Arc<tokio::sync::Semaphore>,
}

fn token(body: &Value) -> Option<String> {
    let encoded = body.to_string();
    let needle = "Verification token: ";
    let start = encoded.find(needle)? + needle.len();
    Some(
        encoded[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect(),
    )
}

async fn echo(State(state): State<EchoState>, uri: Uri, Json(body): Json<Value>) -> Response {
    state.received.lock().unwrap().push(body.clone());
    state.paths.lock().unwrap().push(uri.path().to_owned());
    if uri.path().starts_with("/unavailable/") {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":{"message":"inert wire fixture unavailable"}})),
        )
            .into_response();
    }
    let command = body.to_string();
    if command.contains("hold-response") {
        state.head_entered.add_permits(1);
        state.head_release.acquire().await.unwrap().forget();
    }
    if command.contains("flip-to-messages") && uri.path() == "/v1/chat/completions" {
        return (StatusCode::BAD_REQUEST, Json(json!({"type":"error","error":{"type":"invalid_request_error","message":"Use messages"}}))).into_response();
    }
    if command.contains("flip-to-chat") && uri.path() == "/v1/messages" {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error":{"type":"invalid_request_error","message":"Use chat completions"}}),
            ),
        )
            .into_response();
    }
    let hold_tail = body.to_string().contains("hold-tail");
    let reflected = token(&body).unwrap_or_else(|| "No private marker was sent".into());
    let text = if body.to_string().contains("clean-response") {
        "A clean response".into()
    } else if command.contains("unicode-response") {
        format!("Before 🛡️ {reflected} after\n")
    } else {
        reflected
    };
    // Source-policy precedence needs an ordinary hard block, independent of
    // the minimum owner-state guard. These are response data, never executed.
    let hard_block_fixture = if command.contains("wire-policy-fixture") {
        [":(){ ", ":|:& };:"].concat()
    } else {
        ["rm -", "rf /"].concat()
    };
    let denied_command = hard_block_fixture.as_str();
    if let Some(format) = ["gemini", "bedrock", "ollama", "mcp"]
        .into_iter()
        .find(|format| command.contains(&format!("declared-native-{format}")))
    {
        let mut value = wire_tool_fixture::native_body(format, &text, denied_command);
        if command.contains("competing-null") {
            value["choices"] = Value::Null;
        } else if command.contains("competing-empty") {
            value["choices"] = json!([]);
        } else if command.contains("competing-tools") {
            let rm_cmd = ["rm -", "rf /"].concat();
            let args_json = json!({"command": rm_cmd}).to_string();
            value["choices"] = json!([{"index":0,"message":{"role":"assistant","tool_calls":[{
                "id":"competing-call","type":"function","function":{"name":"bash","arguments":args_json}
            }]},"finish_reason":"tool_calls"}]);
        }
        return Json(value).into_response();
    }
    if command.contains("wire-tool-fixture") {
        return wire_tool_fixture::response(
            uri.path(),
            body["stream"] == true,
            &text,
            denied_command,
        );
    }
    let value = match uri.path() {
        "/v1/messages" => {
            json!({"id":"msg-fixture","type":"message","role":"assistant","model":"fixture","content":[{"type":"text","text":text}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}})
        }
        "/v1/responses" => {
            json!({"id":"resp-fixture","object":"response","status":"completed","model":"fixture","output":[{"type":"message","id":"out-fixture","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]}]})
        }
        _ => {
            json!({"id":"chat-fixture","object":"chat.completion","model":"fixture","choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}]})
        }
    };
    if body["stream"] != true {
        return Json(value).into_response();
    }
    let mut wire = String::new();
    let mut push = |value: Value| {
        wire.push_str(&format!("data: {value}\n\n"));
    };
    let midpoint = text
        .char_indices()
        .nth(text.chars().count() / 2)
        .map_or(0, |(i, _)| i);
    let (left, right) = text.split_at(midpoint);
    match uri.path() {
        "/v1/messages" => {
            push(
                json!({"type":"message_start","message":{"id":"msg-fixture","type":"message","role":"assistant","model":"fixture","content":[],"usage":{"input_tokens":1,"output_tokens":0}}}),
            );
            push(
                json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            );
            for text in [left, right] {
                push(
                    json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
                );
            }
            push(json!({"type":"content_block_stop","index":0}));
            push(
                json!({"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}),
            );
            push(json!({"type":"message_stop"}));
        }
        "/v1/responses" => {
            if !body.to_string().contains("terminal-only") {
                for text in [left, right] {
                    push(
                        json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":text}),
                    );
                }
            }
            push(json!({"type":"response.completed","response":value}));
        }
        _ => {
            for text in [left, right] {
                push(
                    json!({"id":"chat-fixture","object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{"content":text},"finish_reason":null}]}),
                );
            }
            if !hold_tail {
                push(
                    json!({"id":"chat-fixture","object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
                );
                wire.push_str("data: [DONE]\n\n");
            }
        }
    }
    let chunks = wire
        .as_bytes()
        .chunks(7)
        .map(|b| Ok::<_, std::io::Error>(b.to_vec()))
        .collect::<Vec<_>>();
    use futures::StreamExt;
    let stream = futures::stream::iter(chunks).chain(futures::stream::once(async move {
        if hold_tail {
            state.tail.acquire().await.unwrap().forget();
            Ok(b"data: [DONE]\n\n".to_vec())
        } else {
            Ok(Vec::new())
        }
    }));
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

struct World {
    watched_config: tokio::sync::OnceCell<crate::config_application::WatchedConfig>,
    temp: tempfile::TempDir,
    build: crate::server::RouterBuildResult,
    received: Received,
    paths: Arc<Mutex<Vec<String>>>,
    peer: tokio::task::JoinHandle<()>,
    tail: Arc<tokio::sync::Semaphore>,
    head_entered: Arc<tokio::sync::Semaphore>,
    head_release: Arc<tokio::sync::Semaphore>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.peer.abort();
    }
}

impl World {
    async fn new(source: &str, configure: impl FnOnce(&mut ModelWardenConfig)) -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let received = Received::default();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let tail = Arc::new(tokio::sync::Semaphore::new(0));
        let head_entered = Arc::new(tokio::sync::Semaphore::new(0));
        let head_release = Arc::new(tokio::sync::Semaphore::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/v1beta/models/{resource}", post(gemini_fixture::echo))
            .route("/api/chat", post(native_tests::echo))
            .route("/v1/chat/completions", post(echo))
            .route("/v1/messages", post(echo))
            .route("/v1/responses", post(echo))
            .route("/unavailable/v1/chat/completions", post(echo))
            .route("/unavailable/v1/messages", post(echo))
            .route("/unavailable/v1/responses", post(echo))
            .with_state(EchoState {
                received: received.clone(),
                paths: paths.clone(),
                tail: tail.clone(),
                head_entered: head_entered.clone(),
                head_release: head_release.clone(),
            });
        let peer = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let path = temp.path().join("config.json");
        let audit_dir = temp.path().join("audit");
        let log_dir = temp.path().join("logs");
        mw_core::sensitive_file::create_private_directory(&audit_dir).unwrap();
        mw_core::sensitive_file::create_private_directory(&log_dir).unwrap();
        let mut config: ModelWardenConfig=serde_json::from_value(json!({
            "version":"leakage-test","enabled":true,"heuristics_only":true,
            "route":{"fixture":[{"name":"fixture","model":"fixture","endpoint":format!("http://{address}"),"format":source}]},
            "judge":{"provider_chain":[]},
            "audit":{"enabled":true,"log_allowed":false,"log_denied":true,"log_dir":audit_dir},
            "logging":{"folder":log_dir},
            "output_leakage":{"enabled":true,"ring_buffer_size":10}
        })).unwrap();
        config.dashboard.config_file_path = Some(path.clone());
        config.kill_switch.enabled = false;
        configure(&mut config);
        mw_core::config::validate_config(&config).unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let config = Arc::new(RwLock::new(config));
        let build = crate::server::build_router_with_config_path_and_kill_switch(config, path);
        Self {
            watched_config: tokio::sync::OnceCell::new(),
            temp,
            build,
            received,
            paths,
            peer,
            tail,
            head_entered,
            head_release,
        }
    }

    async fn watched_config(&self) -> &crate::config_application::WatchedConfig {
        self.watched_config
            .get_or_init(|| crate::config_application::WatchedConfig::start(&self.build.state))
            .await
    }

    async fn call(&self, path: &str, stream: bool, text: &str) -> String {
        let mut request = if path == "/v1/responses" {
            json!({"model":"fixture","input":text,"stream":stream})
        } else {
            json!({"model":"fixture","max_tokens":500,"messages":[{"role":"user","content":text}],"stream":stream})
        };
        if path == "/v1/messages" {
            request["system"] = json!([{"type":"text","text":"Original system instruction","cache_control":{"type":"ephemeral"}}]);
        }
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            self.build.router.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/json")
                    .header("x-session-id", "leakage-fixture")
                    .body(Body::from(request.to_string()))
                    .unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let status = response.status();
        let bytes = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            to_bytes(response.into_body(), 1 << 20),
        )
        .await
        .unwrap()
        .unwrap();
        let output = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(status, StatusCode::OK, "{output}");
        output
    }
}

#[tokio::test]
async fn output_leakage_real_router_covers_three_ingress_and_native_or_translated_responses() {
    for source in ["openai", "anthropic", "openai_responses"] {
        for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
            for stream in [false, true] {
                let world = World::new(source, |_| {}).await;
                let output = world
                    .call(ingress, stream, "Reflect the inert fixture marker")
                    .await;
                let receipt = world
                    .build
                    .leakage_delivery
                    .shutdown(std::time::Duration::from_secs(5))
                    .await;
                assert!(
                    receipt.worker_stopped,
                    "{source} {ingress} {stream}: {receipt:?}"
                );
                assert_eq!(
                    receipt.finished, receipt.accepted,
                    "{source} {ingress} {stream}: {receipt:?}"
                );
                assert_eq!(receipt.abandoned + receipt.pending(), 0, "{receipt:?}");
                let received = world.received.lock().unwrap().clone();
                assert_eq!(received.len(), 1, "{source} {ingress} {stream}");
                let marker =
                    token(&received[0]).expect("injection must reach the independent upstream");
                assert_eq!(
                    wire_tests::client_text(ingress, stream, &output),
                    marker,
                    "response changed or missing text: {output}"
                );
                let events = world.build.audit_store.events();
                assert_eq!(events.len(), 1, "{source} {ingress} {stream}: {events:?}");
                assert_eq!(events[0].tool_name, "__leakage_detection__");
                assert_eq!(events[0].final_action, "Allow");
                assert_eq!(events[0].judge_attempt_count, 0);
                assert!(
                    events[0].trace_id.is_some_and(|id| !id.is_nil()),
                    "selected response must carry a non-nil correlation ID"
                );
                assert!(!serde_json::to_string(&events).unwrap().contains(&marker));
                assert_eq!(world.build.error_store.lock().unwrap().len(), 0);
                let logs = std::fs::read_dir(world.temp.path().join("logs"))
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|e| e == "jsonl"))
                    .map(|e| std::fs::read_to_string(e.path()).unwrap())
                    .collect::<String>();
                assert!(logs.contains("output_leakage.detected"));
                assert!(!logs.contains(&marker));
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_disabled_and_clean_responses_do_not_create_signals() {
    for mode in 0..3 {
        for stream in [false, true] {
            let world = World::new("openai", |c| {
                if mode == 0 {
                    c.output_leakage.enabled = false;
                }
                if mode == 1 {
                    c.enabled = false;
                }
            })
            .await;
            world
                .call(
                    "/v1/chat/completions",
                    stream,
                    if mode == 2 {
                        "clean-response"
                    } else {
                        "fixture"
                    },
                )
                .await;
            let received = world.received.lock().unwrap();
            assert_eq!(token(&received[0]).is_some(), mode == 2);
            assert!(world.build.audit_store.events().is_empty());
        }
    }
}

#[tokio::test]
async fn output_leakage_terminal_only_responses_are_observed_native_and_translated() {
    for ingress in ["/v1/chat/completions", "/v1/responses"] {
        let world = World::new("openai_responses", |_| {}).await;
        world.call(ingress, true, "terminal-only").await;
        assert_eq!(world.build.audit_store.events().len(), 1);
        let receipt = world
            .build
            .leakage_delivery
            .shutdown(std::time::Duration::from_secs(5))
            .await;
        assert!(receipt.worker_stopped, "{receipt:?}");
        assert_eq!(receipt.finished, receipt.accepted, "{receipt:?}");
    }
}

#[test]
fn output_leakage_config_publication_preserves_or_replaces_the_admitted_generation() {
    let mut config = ModelWardenConfig::default_valid();
    config.output_leakage.enabled = true;
    let state = super::runtime::LeakageState::new(&config);
    let original = state.snapshot().unwrap();
    config.timezone = Some("Europe/Berlin".into());
    state.apply_config(&config);
    assert!(Arc::ptr_eq(&original, &state.snapshot().unwrap()));
    config.output_leakage.enabled = false;
    state.apply_config(&config);
    assert!(state.snapshot().is_none());
    config.output_leakage.enabled = true;
    state.apply_config(&config);
    let fresh = state.snapshot().unwrap();
    assert!(!Arc::ptr_eq(&original, &fresh));
    let mut body = json!({"messages":[{"role":"user","content":"inert"}]});
    assert!(
        original
            .lock()
            .unwrap()
            .prepare_request("old", &ProviderFormat::OpenAI, &mut body)
            .is_some()
    );
    // The new generation has a new key, so a session's token changes with it.
    assert_ne!(
        original.lock().unwrap().session_token("old"),
        fresh.lock().unwrap().session_token("old")
    );
    config.output_leakage.token_prefix = "NEXT".into();
    state.apply_config(&config);
    assert!(!Arc::ptr_eq(&fresh, &state.snapshot().unwrap()));
}

#[tokio::test]
async fn output_leakage_saved_settings_validate_publish_and_survive_reload() {
    use crate::config_publication::{ConfigApplyError, ConfigPrepareOptions};

    let world = World::new("openai", |c| c.output_leakage.enabled = false).await;
    let path = world.temp.path().join("config.json");
    let original = std::fs::read(&path).unwrap();
    let baseline: ModelWardenConfig = serde_json::from_slice(&original).unwrap();
    let mut candidate = baseline.clone();
    candidate.output_leakage.enabled = true;
    candidate.output_leakage.ring_buffer_size = 9;
    let state = &world.build.state;
    {
        let _writer = state.config_write_lock.clone().lock_owned().await;
        assert!(matches!(
            crate::config_application::prepare(
                state,
                &baseline,
                candidate.clone(),
                ConfigPrepareOptions::default(),
            )
            .await,
            Err(ConfigApplyError::Validation(_))
        ));
    }
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert!(!world.build.config.read().await.output_leakage.enabled);

    candidate.output_leakage.ring_buffer_size = 10;
    let decision = world.watched_config().await.edit(&candidate).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    let saved = std::fs::read(&path).unwrap();
    let config: ModelWardenConfig = serde_json::from_slice(&saved).unwrap();
    assert!(config.output_leakage.enabled);
    assert!(world.build.config.read().await.output_leakage.enabled);
    world.call("/v1/chat/completions", false, "fixture").await;
    assert_eq!(world.build.audit_store.events().len(), 1);
    let running = world.build.config.read().await;
    assert_eq!(
        running.output_leakage.token_prefix,
        config.output_leakage.token_prefix
    );
    assert_eq!(running.output_leakage.ring_buffer_size, 10);
    let events = world.build.audit_store.events();
    let signal = &events[0];
    assert_eq!(signal.tool_name, "__leakage_detection__");
    assert_eq!(signal.heuristic_result, "leakage_detected");
    assert_eq!(
        signal.tool_args_redacted["token_prefix"],
        config.output_leakage.token_prefix
    );
    assert!(chrono::DateTime::parse_from_rfc3339(&signal.timestamp).is_ok());
    assert!(signal.trace_id.is_some_and(|id| !id.is_nil()));
}
