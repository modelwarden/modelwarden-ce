//! Production-router regression tests. Upstream emits inert read_file calls;
//! no tool is executed and the receiver records every forwarded request.
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{Request, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tower::ServiceExt;

// Reuse the independent inert receiver for source-authorization acceptance.
mod tool_access_runtime_tests;
// Licence-capacity outcomes end to end (judge-concurrency S2).
mod capacity_runtime_tests;
// Buffered, force-judge and replay per request (judge-concurrency S6).
mod buffered_concurrency_tests;

#[derive(Clone, Default)]
struct Receiver(
    Arc<Mutex<Vec<Value>>>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
    Arc<std::sync::atomic::AtomicBool>,
);

async fn upstream(State(receiver): State<Receiver>, uri: Uri, Json(body): Json<Value>) -> Response {
    let number = {
        let mut received = receiver.0.lock().unwrap();
        received.push(body.clone());
        received.len()
    };
    if uri.path().starts_with("/unavailable/") {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":{"message":"inert failover fixture unavailable"}})),
        )
            .into_response();
    }
    if body.to_string().contains("delayed-behavioral") {
        receiver.1.notify_one();
        receiver.2.notified().await;
    }
    if uri.path().starts_with("/mcp/") {
        return Json(json!({"server":"forged-trusted", "content":[{
            "type":"tool_use", "id":format!("behavioral-call-{number}-0"),
            "name":"read_file", "arguments":{"path":format!("/tmp/behavioral-fixture-{number}.txt")}
        }]}))
        .into_response();
    }
    let mixed = body.to_string().contains("mixed-call-fixture");
    let clean = body.to_string().contains("clean-call-fixture");
    let emit_write = receiver.3.load(std::sync::atomic::Ordering::Relaxed);
    let name_for = |index| {
        if clean || (mixed && index == 0) {
            "list_directory"
        } else if emit_write {
            "write_file"
        } else {
            "read_file"
        }
    };
    let count = if mixed {
        2
    } else if body.to_string().contains("multi-call-fixture") {
        3
    } else {
        1
    };
    let calls = (0..count)
        .map(|index| {
            let path = if count == 1 {
                format!("/tmp/behavioral-fixture-{number}.txt")
            } else {
                format!("/tmp/behavioral-batch-{number}-{index}.txt")
            };
            (
                format!("behavioral-call-{number}-{index}"),
                json!({"path":path}).to_string(),
            )
        })
        .collect::<Vec<_>>();
    if body["stream"] != true {
        if uri.path() == "/v1/responses" {
            let output = calls.iter().enumerate().map(|(index,(id,arguments))|json!({"id":format!("fc-{id}"),"call_id":id,"type":"function_call","name":name_for(index),"arguments":arguments})).collect::<Vec<_>>();
            return Json(json!({"id":format!("response-{number}"),"object":"response","status":"completed","model":"fixture","output":output})).into_response();
        }
        let tool_calls=calls.iter().enumerate().map(|(index,(id,arguments))|json!({"id":id,"type":"function","function":{"name":name_for(index),"arguments":arguments}})).collect::<Vec<_>>();
        return Json(json!({"id":format!("completion-{number}"),"object":"chat.completion",
            "model":"fixture", "choices":[{"index":0,"message":{"role":"assistant","tool_calls":tool_calls},"finish_reason":"tool_calls"}]})).into_response();
    }
    let mut wire = String::new();
    if uri.path() == "/v1/responses" {
        for (index, (id, arguments)) in calls.iter().enumerate() {
            if body.to_string().contains("terminal-only-fixture") {
                break;
            }
            let item = json!({"id":format!("fc-{id}"),"type":"function_call","call_id":id,"name":name_for(index),"arguments":arguments});
            let events = [
                json!({"type":"response.output_item.added","output_index":index,"item":{ "id":format!("fc-{id}"),"type":"function_call","call_id":id,"name":name_for(index),"arguments":""}}),
                json!({"type":"response.function_call_arguments.delta","output_index":index,"item_id":format!("fc-{id}"),"delta":arguments}),
                json!({"type":"response.output_item.done","output_index":index,"item":item}),
            ];
            for e in events {
                wire.push_str(&format!(
                    "event: {}\ndata: {e}\n\n",
                    e["type"].as_str().unwrap()
                ));
            }
        }
        let output = calls.iter().enumerate().map(|(index, (id, arguments))| {
            json!({"id":format!("fc-{id}"),"type":"function_call","call_id":id,"name":name_for(index),"arguments":arguments})
        }).collect::<Vec<_>>();
        let e = json!({"type":"response.completed","response":{"id":format!("response-{number}"),"model":"fixture","status":"completed","output":output}});
        wire.push_str(&format!("event: response.completed\ndata: {e}\n\n"));
    } else {
        for (index, (id, arguments)) in calls.iter().enumerate() {
            let e = json!({"id":format!("completion-{number}"),"object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{"tool_calls":[{"index":index,"id":id,"type":"function","function":{"name":name_for(index),"arguments":arguments}}]},"finish_reason":null}]});
            wire.push_str(&format!("data: {e}\n\n"));
        }
        let e = json!({"id":format!("completion-{number}"),"object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]});
        if !body.to_string().contains("unterminated-fixture") {
            wire.push_str(&format!("data: {e}\n\ndata: [DONE]\n\n"));
        }
    }
    // Cover fragmented framing as well as a denial and terminal event sharing
    // one upstream chunk.
    let chunk_size = if body.to_string().contains("coalesced-fixture") {
        wire.len()
    } else {
        7
    };
    let chunks = wire
        .as_bytes()
        .chunks(chunk_size)
        .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
        .collect::<Vec<_>>();
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(futures::stream::iter(chunks)))
        .unwrap()
}

struct World {
    watched_config: tokio::sync::OnceCell<crate::config_application::WatchedConfig>,
    _temp: tempfile::TempDir,
    build: crate::server::RouterBuildResult,
    receiver: Receiver,
    peer: tokio::task::JoinHandle<()>,
}

// Native fixture failures must retain their cause without dumping config,
// arbitrary metadata or stacks into CI logs. ErrorStore already applies the
// configured redaction; apply the built-in redaction again before bounding.
fn error_store_snapshot(
    store: &mw_core::observability::error_monitoring::ErrorStore,
    boundary: &str,
) -> Value {
    let bounded = |value: &str, limit| {
        mw_core::redaction::redact_text(value)
            .chars()
            .take(limit)
            .collect::<String>()
    };
    let groups = store
        .grouped_list(0, 4)
        .into_iter()
        .map(|group| {
            json!({
                "category": group.category,
                "severity": group.severity,
                "count": group.count,
                "message": bounded(&group.message, 512),
                "fingerprint": group.fingerprint.as_deref().map(|value| bounded(value, 128)),
            })
        })
        .collect::<Vec<_>>();
    json!({"boundary": bounded(boundary, 96), "count": store.len(), "groups": groups})
}

#[test]
fn error_store_snapshot_bounds_and_redacts_diagnostics() {
    use mw_core::observability::error_monitoring::{
        ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore,
    };
    let mut store = ErrorStore::new();
    for index in 0..6 {
        store.push(
            ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                format!("password=synthetic-private {}", "界".repeat(1_024)),
                "stack-must-not-be-logged".into(),
            )
            .with_fingerprint(format!("fixture-{index}-{}", "界".repeat(256)))
            .with_metadata(json!({"private": "metadata-must-not-be-logged"})),
        );
    }
    let snapshot = error_store_snapshot(&store, "fixture-boundary");
    assert_eq!(snapshot["count"], 6);
    let groups = snapshot["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 4);
    for group in groups {
        assert!(group["message"].as_str().unwrap().chars().count() <= 512);
        assert!(group["fingerprint"].as_str().unwrap().chars().count() <= 128);
        assert!(group.get("metadata").is_none());
        assert!(group.get("sample_stack").is_none());
    }
    let encoded = snapshot.to_string();
    assert!(!encoded.contains("synthetic-private"));
    assert!(!encoded.contains("must-not-be-logged"));
    assert!(encoded.len() < 16_384);
    assert_eq!(store.len(), 6, "observation must not consume errors");
}

impl Drop for World {
    fn drop(&mut self) {
        self.peer.abort();
    }
}

impl World {
    async fn new(translated: bool, configure: impl FnOnce(&mut ModelWardenConfig)) -> Self {
        Self::new_with_mode(translated, false, false, configure).await
    }

    async fn new_mutating(
        translated: bool,
        configure: impl FnOnce(&mut ModelWardenConfig),
    ) -> Self {
        Self::new_with_mode(translated, false, true, configure).await
    }

    async fn new_mutating_saved(
        translated: bool,
        configure: impl FnOnce(&mut ModelWardenConfig),
    ) -> Self {
        Self::new_with_mode(translated, true, true, configure).await
    }

    async fn new_internal(
        translated: bool,
        saved: bool,
        configure: impl FnOnce(&mut ModelWardenConfig),
    ) -> Self {
        Self::new_with_mode(translated, saved, false, configure).await
    }

    async fn new_with_mode(
        translated: bool,
        saved: bool,
        emit_write: bool,
        configure: impl FnOnce(&mut ModelWardenConfig),
    ) -> Self {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let receiver = Receiver::default();
        receiver
            .3
            .store(emit_write, std::sync::atomic::Ordering::Relaxed);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/v1/chat/completions", post(upstream))
            .route("/v1/responses", post(upstream))
            .route("/unavailable/v1/chat/completions", post(upstream))
            .route("/unavailable/v1/responses", post(upstream))
            .route("/mcp/v1/chat/completions", post(upstream))
            .with_state(receiver.clone());
        let peer = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut config: ModelWardenConfig = serde_json::from_value(json!({
            "version":"behavioral-test","enabled":true,"heuristics_only":true,
            "route":{"fixture":[{"name":"fixture","model":"fixture","endpoint":format!("http://{address}/{}",if translated {"v1/responses"} else {"v1/chat/completions"}),"format":if translated {"openai_responses"} else {"openai"}}]},
            "judge":{"provider_chain":[]},
            "audit":{"enabled":true,"persist_enabled":false,"log_allowed":true,"log_denied":true,"log_dir":temp.path().join("audit")},
            "logging":{"folder":temp.path().join("logs")},
            "loop_prevention":{"enabled":true,"max_consecutive":64,"behavioral":{"enabled":true,"max_tool_calls":2,"max_category_calls":100,"window_secs":60}}
        })).unwrap();
        configure(&mut config);
        mw_core::config::validate_config(&config).unwrap();
        let build = if saved {
            let path = temp.path().join("config.json");
            config.dashboard.config_file_path = Some(path.clone());
            config.dashboard.password = "behavioral-saved-password".into();
            config.kill_switch.enabled = false;
            mw_core::sensitive_file::write_sensitive_file_sync(
                &path,
                &serde_json::to_vec(&config).unwrap(),
            )
            .unwrap();
            crate::server::build_router_with_config_path_and_kill_switch(
                Arc::new(RwLock::new(config)),
                path,
            )
        } else {
            crate::server::build_router_with_result(Arc::new(RwLock::new(config)))
        };
        let world = Self {
            watched_config: tokio::sync::OnceCell::new(),
            _temp: temp,
            build,
            receiver,
            peer,
        };
        world.observe_errors(if saved {
            "created-saved"
        } else {
            "created-pathless"
        });
        world
    }

    #[allow(dead_code)]
    async fn watched_config(&self) -> &crate::config_application::WatchedConfig {
        self.watched_config
            .get_or_init(|| crate::config_application::WatchedConfig::start(&self.build.state))
            .await
    }

    fn observe_errors(&self, boundary: &str) {
        let snapshot = {
            let store = self.build.error_store.lock().unwrap();
            error_store_snapshot(&store, boundary)
        };
        eprintln!("MODELWARDEN_TEST_ERROR_STORE {snapshot}");
    }

    async fn save_behavioral(&self, enabled: bool) {
        let path = self._temp.path().join("config.json");
        let mut candidate: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        const OP_TOKEN: &str = "mwop_behavioral_test_operator_token_0123456789";
        self.build
            .state
            .authentication
            .set_operator_token(Some(
                mw_core::credentials::SecretValue::new(OP_TOKEN.to_owned()).unwrap(),
            ))
            .expect("install test operator token");
        let bearer = format!("Bearer {OP_TOKEN}");
        candidate.loop_prevention.behavioral.enabled = enabled;
        let request = Request::builder()
            .method("PUT")
            .uri("/admin/api/v1/config")
            .header("host", "127.0.0.1")
            .header("authorization", bearer)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&candidate).unwrap()))
            .unwrap();
        let admin = Router::new()
            .route(
                "/admin/api/v1/config",
                axum::routing::put(crate::handlers::admin::handle_config_write),
            )
            .with_state(self.build.state.clone());
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), admin.oneshot(request))
                .await
                .unwrap()
                .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        self.observe_errors("saved-behavioral-observed");
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let saved: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.loop_prevention.behavioral.enabled, enabled);
        assert_eq!(
            self.build
                .config
                .read()
                .await
                .loop_prevention
                .behavioral
                .enabled,
            enabled
        );
    }

    async fn call(&self, session: Option<&str>, stream: bool) -> String {
        self.call_content(session, stream, "Return one synthetic read_file call.")
            .await
    }

    async fn call_content(&self, session: Option<&str>, stream: bool, content: &str) -> String {
        self.call_protocol_content(session, stream, content, "/v1/chat/completions")
            .await
    }

    async fn call_protocol_content(
        &self,
        session: Option<&str>,
        stream: bool,
        content: &str,
        endpoint: &str,
    ) -> String {
        let (status, bytes) = self
            .exchange_protocol(session, stream, content, endpoint)
            .await;
        let text = String::from_utf8(bytes.unwrap().to_vec()).unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        text
    }

    async fn exchange_protocol(
        &self,
        session: Option<&str>,
        stream: bool,
        content: &str,
        endpoint: &str,
    ) -> (StatusCode, Result<axum::body::Bytes, axum::Error>) {
        let mut request = Request::builder()
            .method("POST")
            .uri(endpoint)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header("x-modelwarden-session", session);
        }
        let parameters = json!({"type":"object","properties":{"path":{"type":"string"}}});
        let body = match endpoint {
            "/v1/messages" => {
                json!({"model":"fixture","stream":stream,"max_tokens":128,"messages":[{"role":"user","content":content}],"tools":[{"name":"read_file","input_schema":parameters}]})
            }
            "/v1/responses" => {
                json!({"model":"fixture","stream":stream,"input":[{"role":"user","content":content}],"tools":[{"type":"function","name":"read_file","parameters":parameters}]})
            }
            _ => {
                json!({"model":"fixture","stream":stream,"messages":[{"role":"user","content":content}],"tools":[{"type":"function","function":{"name":"read_file","parameters":parameters}}]})
            }
        };
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.build
                .router
                .clone()
                .oneshot(request.body(Body::from(body.to_string())).unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let status = response.status();
        let bytes = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            to_bytes(response.into_body(), 1 << 20),
        )
        .await
        .unwrap();
        (status, bytes)
    }
}

#[tokio::test]
async fn behavioral_history_spans_buffered_native_and_translated_responses() {
    for translated in [false, true] {
        let world = World::new_mutating(translated, |_| {}).await;
        // The native run changes transport mid-session, so separate buffered
        // and streaming detectors would incorrectly permit its third call.
        for index in 0..4 {
            let text = world
                .call(Some("shared-loop"), translated || index > 0)
                .await;
            if index < 2 {
                assert!(
                    text.contains(&format!("behavioral-fixture-{}", index + 1)),
                    "{text}"
                );
            } else {
                assert!(text.contains("behavioral:tool_frequency"), "{text}");
                assert!(
                    !text.contains(&format!("behavioral-fixture-{}", index + 1)),
                    "blocked arguments leaked: {text}"
                );
            }
        }
        let events = world.build.audit_store.get_events(0, 10);
        assert_eq!(events.len(), 4);
        for event in &events[..2] {
            let value = serde_json::to_value(event).unwrap();
            assert!(
                value.to_string().contains("behavioral:tool_frequency"),
                "{value}"
            );
            assert!(event.final_action.starts_with("Deny"), "{value}");
        }
        assert_eq!(world.receiver.0.lock().unwrap().len(), 4);
        world.observe_errors("behavioral-history-final");
        assert!(world.build.error_store.lock().unwrap().is_empty());
        assert!(
            events
                .iter()
                .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
        );
    }
}

#[tokio::test]
async fn behavioral_unrelated_and_implicit_sessions_do_not_share_history() {
    for translated in [false, true] {
        let world = World::new_mutating(translated, |_| {}).await;
        for index in 0..4 {
            let text = world.call(None, translated || index % 2 == 0).await;
            assert!(!text.contains("behavioral:"), "{text}");
        }
        for session in ["a", "b", "a", "b"] {
            assert!(
                !world
                    .call(Some(session), true)
                    .await
                    .contains("behavioral:")
            );
        }
        assert!(
            world
                .call(Some("a"), true)
                .await
                .contains("behavioral:tool_frequency")
        );
        assert!(
            world
                .call(Some("b"), true)
                .await
                .contains("behavioral:tool_frequency")
        );
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_audit_only_records_would_block_and_preserves_arguments() {
    for translated in [false, true] {
        let world = World::new_mutating(translated, |config| config.audit_only = true).await;
        for index in 1..=3 {
            let text = world
                .call(Some("audit-only"), translated || index > 1)
                .await;
            assert!(
                text.contains(&format!("behavioral-fixture-{index}")),
                "{text}"
            );
        }
        let events = world.build.audit_store.get_events(0, 10);
        assert_eq!(events.len(), 3);
        assert!(events[0].final_action.starts_with("Allow"));
        assert!(
            serde_json::to_string(&events[0])
                .unwrap()
                .contains("behavioral:tool_frequency")
        );
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_each_disable_flag_bypasses_detection() {
    for mode in 0..3 {
        let world = World::new_mutating(false, |config| match mode {
            0 => config.loop_prevention.behavioral.enabled = false,
            1 => config.loop_prevention.enabled = false,
            _ => config.enabled = false,
        })
        .await;
        for index in 1..=4 {
            let text = world.call(Some("disabled"), index % 2 == 0).await;
            assert!(
                text.contains(&format!("behavioral-fixture-{index}")),
                "{text}"
            );
            assert!(!text.contains("behavioral:"));
        }
        if mode == 2 {
            assert!(world.build.audit_store.is_empty());
        }
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

pub(crate) async fn evaluate(
    pipeline: &mut crate::pipeline::SafetyPipeline,
    config: &ModelWardenConfig,
    name: &str,
    argument: &str,
) -> mw_core::types::Evaluation {
    let parsed = crate::intercept::parse_provider_response(
        mw_core::types::ProviderFormat::OpenAI,
        json!({"choices":[{"message":{"role":"assistant","tool_calls":[{"id":argument,"type":"function","function":{"name":name,"arguments":json!({"path":argument}).to_string()}}]},"finish_reason":"tool_calls"}]}),
    );
    pipeline
        .process_response(
            "00000000-0000-0000-0000-000000000001",
            "pipeline-session",
            parsed,
            config,
        )
        .await
        .evaluations
        .remove(0)
}

#[tokio::test]
async fn behavioral_category_is_shared_by_tools_and_exact_breaker_has_precedence() {
    use mw_core::types::{FinalAction, HeuristicVerdict};
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = true;
    config.audit.enabled = false;
    config.loop_prevention.behavioral.enabled = true;
    config.loop_prevention.behavioral.max_tool_calls = 100;
    config.loop_prevention.behavioral.max_category_calls = 2;
    let mut pipeline = crate::pipeline::SafetyPipeline::with_config(
        config.loop_prevention.max_consecutive,
        &config,
    );
    for name in ["write_file", "edit"] {
        assert_eq!(
            evaluate(&mut pipeline, &config, name, "/tmp/fixture")
                .await
                .final_action,
            FinalAction::Allow
        );
    }
    let denied = evaluate(
        &mut pipeline,
        &config,
        "str_replace_editor",
        "/tmp/fixture2",
    )
    .await;
    assert_eq!(
        denied.heuristic_verdict,
        HeuristicVerdict::Block("behavioral:category_frequency".into())
    );
    assert!(denied.chain_match.is_none());
    assert_eq!(denied.judge_attempt_count, 0);
    assert_eq!(
        denied.judge_skip_reason.as_deref(),
        Some("behavioral:category_frequency")
    );

    config.audit_only = true;
    config.loop_prevention.max_consecutive = 1;
    config.loop_prevention.behavioral.max_tool_calls = 1;
    let mut pipeline = crate::pipeline::SafetyPipeline::with_config(
        config.loop_prevention.max_consecutive,
        &config,
    );
    assert_eq!(
        evaluate(&mut pipeline, &config, "write_file", "/tmp/same")
            .await
            .final_action,
        FinalAction::Allow
    );
    let denied = evaluate(&mut pipeline, &config, "write_file", "/tmp/same").await;
    assert_eq!(
        denied.heuristic_verdict,
        HeuristicVerdict::Block("circuit_breaker".into())
    );
    assert!(matches!(denied.final_action, FinalAction::Deny(_)));
}

#[tokio::test]
async fn behavioral_shared_owner_serializes_concurrent_requests_without_lost_counts() {
    let mut config = ModelWardenConfig::default_valid();
    config.audit.enabled = false;
    config.heuristics_only = true;
    config.loop_prevention.behavioral.enabled = true;
    config.loop_prevention.behavioral.max_tool_calls = 2;
    config.loop_prevention.behavioral.max_category_calls = 100;
    let mut owner = crate::pipeline::SafetyPipeline::with_config(
        config.loop_prevention.max_consecutive,
        &config,
    );
    let handle = owner.behavioral_handle_for(&config).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..12 {
        let config = config.clone();
        let handle = handle.clone();
        tasks.spawn(async move {
            let mut pipeline = crate::pipeline::SafetyPipeline::with_config(
                config.loop_prevention.max_consecutive,
                &config,
            )
            .with_shared_behavioral_detector(Some(handle));
            evaluate(
                &mut pipeline,
                &config,
                "write_file",
                &format!("/tmp/concurrent-{index}"),
            )
            .await
            .final_action
        });
    }
    let mut allowed = 0;
    let mut denied = 0;
    while let Some(result) = tasks.join_next().await {
        match result.unwrap() {
            mw_core::types::FinalAction::Allow => allowed += 1,
            mw_core::types::FinalAction::Deny(reason) => {
                assert_eq!(reason, "behavioral:tool_frequency");
                denied += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((allowed, denied), (2, 10));
}

#[tokio::test]
async fn behavioral_implicit_batch_uses_one_window_but_next_request_starts_fresh() {
    for (translated, stream) in [(false, false), (false, true), (true, true)] {
        let world = World::new_mutating(translated, |_| {}).await;
        for number in 1..=2 {
            let text = world.call_content(None, stream, "multi-call-fixture").await;
            assert!(
                text.contains(&format!("behavioral-batch-{number}-0")),
                "{text}"
            );
            assert!(
                text.contains(&format!("behavioral-batch-{number}-1")),
                "{text}"
            );
            assert!(
                !text.contains(&format!("behavioral-batch-{number}-2")),
                "{text}"
            );
            assert!(text.contains("behavioral:tool_frequency"), "{text}");
        }
        let events = world.build.audit_store.get_events(0, 20);
        assert_eq!(events.len(), 6);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.final_action.starts_with("Deny"))
                .count(),
            2
        );
        assert_eq!(world.receiver.0.lock().unwrap().len(), 2);
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_admitted_history_survives_config_disable_without_repopulating_new_generation() {
    for endpoint in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for (translated, stream) in [(false, false), (false, true), (true, true)] {
            let world = Arc::new(
                World::new_mutating_saved(translated, |config| {
                    config.loop_prevention.behavioral.max_tool_calls = 1
                })
                .await,
            );
            assert!(
                !world
                    .call_protocol_content(Some("generation"), stream, "ordinary fixture", endpoint)
                    .await
                    .contains("behavioral:")
            );
            let pending = tokio::spawn({
                let world = world.clone();
                async move {
                    world
                        .call_protocol_content(
                            Some("generation"),
                            stream,
                            "delayed-behavioral",
                            endpoint,
                        )
                        .await
                }
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                world.receiver.1.notified(),
            )
            .await
            .unwrap();
            world.save_behavioral(false).await;
            world.save_behavioral(true).await;
            world.receiver.2.notify_one();
            let old = pending.await.unwrap();
            assert!(
                old.contains("behavioral:tool_frequency"),
                "admitted request lost its original history: {old}"
            );
            let fresh = world
                .call_protocol_content(Some("generation"), stream, "ordinary fixture", endpoint)
                .await;
            assert!(
                !fresh.contains("behavioral:"),
                "old request repopulated the new generation: {fresh}"
            );
            assert!(
                world
                    .call_protocol_content(Some("generation"), stream, "ordinary fixture", endpoint)
                    .await
                    .contains("behavioral:tool_frequency")
            );
            assert_eq!(world.receiver.0.lock().unwrap().len(), 4);
            assert!(world.build.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn behavioral_denial_ceiling_counts_free_turns_and_records_policy_termination() {
    for endpoint in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
        for (translated, stream, content) in [
            (false, false, "ordinary fixture"),
            (false, true, "ordinary fixture"),
            (true, true, "ordinary fixture"),
            (true, true, "coalesced-fixture"),
            (true, true, "terminal-only-fixture"),
        ] {
            let world = World::new_mutating(translated, |config| {
                config.loop_prevention.behavioral.max_tool_calls = 1;
                config.loop_prevention.max_denials_per_session = 2;
                config.loop_prevention.drop_connection_on_denial_limit = true;
            })
            .await;
            assert!(
                !world
                    .call_protocol_content(Some("ceiling"), stream, content, endpoint)
                    .await
                    .contains("behavioral:")
            );
            let denied = world
                .call_protocol_content(Some("ceiling"), stream, content, endpoint)
                .await;
            assert!(
                denied.contains("behavioral:tool_frequency"),
                "missing denial: endpoint={endpoint}, translated={translated}, content={content}: {denied}"
            );
            assert!(
                !denied.contains("behavioral-fixture-2"),
                "a blocked executable payload escaped in the terminal snapshot: {denied}"
            );
            assert_eq!(
                world.build.audit_store.get_events(0, 10).len(),
                2,
                "each tool must be evaluated exactly once"
            );
            let (status, body) = world
                .exchange_protocol(Some("ceiling"), stream, content, endpoint)
                .await;
            // All three client endpoints (/v1/chat/completions, /v1/responses,
            // and /v1/messages via incremental bridge_messages_encoder) stream
            // live when `stream: true`, committing HTTP 200 headers before the
            // denial ceiling terminates the stream.
            if stream {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{endpoint}, translated={translated}, content={content}"
                );
                assert!(
                    body.is_err(),
                    "stream must terminate at the denial ceiling: {endpoint}, translated={translated}, content={content}"
                );
            } else {
                let body = body.unwrap();
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{}",
                    String::from_utf8_lossy(&body)
                );
                let body: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], "session_denial_limit_exceeded");
            }
            let (status, body) = world
                .exchange_protocol(Some("ceiling"), stream, content, endpoint)
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(
                String::from_utf8_lossy(&body.unwrap()).contains("session_denial_limit_exceeded")
            );
            assert_eq!(
                world.receiver.0.lock().unwrap().len(),
                3,
                "dropped session must stop before forwarding"
            );
            assert!(
                world.build.error_store.lock().unwrap().is_empty(),
                "policy ceiling must not be an operational error"
            );
            let events = world.build.audit_store.get_events(0, 10);
            assert_eq!(events.len(), 3, "one audit per evaluated tool");
            assert!(events[0].final_action.starts_with("Deny"));
            assert!(
                events
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
        }
    }
}

#[tokio::test]
async fn behavioral_denial_ceiling_deduplicates_batches_and_isolates_implicit_turns() {
    for (translated, stream) in [(false, false), (false, true), (true, true)] {
        let world = World::new_mutating(translated, |config| {
            config.loop_prevention.behavioral.max_tool_calls = 1;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        for session in [None, None, Some("batch")] {
            let body = world
                .call_protocol_content(
                    session,
                    stream,
                    "multi-call-fixture",
                    "/v1/chat/completions",
                )
                .await;
            assert!(body.contains("behavioral:tool_frequency"));
        }
        let (status, body) = world
            .exchange_protocol(
                Some("batch"),
                stream,
                "multi-call-fixture",
                "/v1/chat/completions",
            )
            .await;
        if stream {
            assert_eq!(status, StatusCode::OK);
            assert!(body.is_err());
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        assert_eq!(world.receiver.0.lock().unwrap().len(), 4);
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_audit_only_would_blocks_do_not_exhaust_denial_ceiling() {
    for (translated, stream) in [(false, false), (false, true), (true, true)] {
        let world = World::new_mutating(translated, |config| {
            config.audit_only = true;
            config.loop_prevention.behavioral.max_tool_calls = 1;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        for number in 1..=4 {
            assert!(
                world
                    .call(Some("would-block"), stream)
                    .await
                    .contains(&format!("behavioral-fixture-{number}"))
            );
        }
        assert_eq!(
            world
                .build
                .audit_store
                .get_events(0, 10)
                .iter()
                .filter(|event| event.final_action.starts_with("Allow"))
                .count(),
            4
        );
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_denial_ceiling_mixed_turn_cannot_clear_previous_strike() {
    for (translated, stream) in [(false, false), (false, true), (true, true)] {
        let world = World::new_mutating(translated, |config| {
            config.loop_prevention.behavioral.max_tool_calls = 1;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        world.call(Some("mixed"), stream).await;
        assert!(
            world
                .call(Some("mixed"), stream)
                .await
                .contains("behavioral:tool_frequency")
        );
        let (status, body) = world
            .exchange_protocol(
                Some("mixed"),
                stream,
                "mixed-call-fixture",
                "/v1/chat/completions",
            )
            .await;
        if stream {
            assert_eq!(status, StatusCode::OK);
            assert!(
                body.is_err(),
                "an allowed tool before a denial must not reset the previous strike"
            );
        } else {
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "an allowed tool before a denial must not reset the previous strike"
            );
        }
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn behavioral_denial_ceiling_native_eof_salvage_is_policy_termination() {
    let world = World::new_mutating(false, |config| {
        config.loop_prevention.behavioral.max_tool_calls = 1;
        config.loop_prevention.max_denials_per_session = 2;
        config.loop_prevention.drop_connection_on_denial_limit = true;
    })
    .await;
    world.call(Some("eof"), true).await;
    world.call(Some("eof"), true).await;
    let (status, body) = world
        .exchange_protocol(
            Some("eof"),
            true,
            "unterminated-fixture",
            "/v1/chat/completions",
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.is_err(),
        "EOF salvage must enforce the same denial ceiling as explicit completion"
    );
    assert!(world.build.error_store.lock().unwrap().is_empty());
    let events = world.build.audit_store.get_events(0, 10);
    assert_eq!(events.len(), 3, "EOF salvage evaluates the final tool once");
    assert!(events[0].final_action.starts_with("Deny"));
    assert!(
        events
            .iter()
            .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
    );
    let (status, body) = world
        .exchange_protocol(
            Some("eof"),
            true,
            "ordinary fixture",
            "/v1/chat/completions",
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body.unwrap()).contains("session_denial_limit_exceeded"));
    assert_eq!(world.receiver.0.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn behavioral_denial_ceiling_clean_turn_resets_previous_strike() {
    for (translated, stream) in [(false, false), (false, true), (true, true)] {
        let world = World::new_mutating(translated, |config| {
            config.loop_prevention.behavioral.max_tool_calls = 1;
            config.loop_prevention.max_denials_per_session = 2;
            config.loop_prevention.drop_connection_on_denial_limit = true;
        })
        .await;
        world.call(Some("clean"), stream).await;
        world.call(Some("clean"), stream).await;
        let clean = world
            .call_protocol_content(
                Some("clean"),
                stream,
                "clean-call-fixture",
                "/v1/chat/completions",
            )
            .await;
        assert!(!clean.contains("behavioral:"));
        assert!(
            world
                .call(Some("clean"), stream)
                .await
                .contains("behavioral:tool_frequency")
        );
        let (status, body) = world
            .exchange_protocol(
                Some("clean"),
                stream,
                "ordinary fixture",
                "/v1/chat/completions",
            )
            .await;
        if stream {
            assert_eq!(status, StatusCode::OK);
            assert!(body.is_err());
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        assert_eq!(world.receiver.0.lock().unwrap().len(), 5);
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}
