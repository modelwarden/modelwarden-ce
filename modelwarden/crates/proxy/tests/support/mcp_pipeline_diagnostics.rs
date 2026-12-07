use super::{
    Gateway, WAIT, World, activate_free, diagnostic_page, legacy_password_hash, private_write,
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use mw_core::config::{JudgeProvider, JudgeReviewPolicy};
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

const JUDGE_KEY: &str = "private-judge-token-canary";
const JUDGE_UNAVAILABLE_DENIAL: &str =
    "Deny ([Judge unavailable] Judge unavailable for flagged call: policy:all_tools_review)";

#[derive(Clone, Default)]
struct Receipts(Arc<Mutex<Vec<(String, Value, String)>>>);

async fn peer(
    State(receipts): State<Receipts>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let path = uri.path().to_owned();
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    receipts
        .0
        .lock()
        .unwrap()
        .push((path.clone(), body, authorization));
    if path.starts_with("/good") {
        let verdict = json!({"action":"allow","confidence":0.99,"risk_level":"low","reasoning":"fixture approved","concerns":[],"suggestions":[],"tier":"llm"});
        Json(json!({"choices":[{"message":{"role":"assistant","content":verdict.to_string()}}]}))
            .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"private-peer-body-canary"})),
        )
            .into_response()
    }
}

struct Peer {
    url: String,
    receipts: Receipts,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn new() -> Self {
        let receipts = Receipts::default();
        let router = Router::new()
            .route("/bad/v1/chat/completions", post(peer))
            .route("/good/v1/chat/completions", post(peer))
            .with_state(receipts.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            url,
            receipts,
            task,
        }
    }
    fn slot(&self, route: &str) -> JudgeProvider {
        JudgeProvider {
            model: format!("fixture-{route}"),
            endpoint: format!("{}/{route}/v1/chat/completions", self.url),
            api_key: JUDGE_KEY.into(),
            ..Default::default()
        }
    }
    async fn finish(mut self) {
        self.task.abort();
        let _ = tokio::time::timeout(WAIT, &mut self.task).await.unwrap();
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn captured_methods<'a>(rows: &'a [Value], method: &str) -> Vec<&'a Value> {
    rows.iter()
        .filter(|row| row["request"]["method"].as_str() == Some(method))
        .collect()
}

fn pipeline_world() -> World {
    let mut world = World::new(true, true);
    world.config.audit.enabled = true;
    world.config.audit.log_allowed = true;
    world.config.audit.log_denied = true;
    // Baseline Evidence requires its configured signing identity.
    private_write(
        Path::new(&world.config.audit_chain.signing_key_path),
        &[41u8; 32],
    );
    world.config.dashboard.password = "synthetic-pipeline-admin".into();
    world.config.dashboard.config_file_path = Some(world.path.clone());
    world.config.judge.review_policy = JudgeReviewPolicy::AllTools;
    world.config.judge.max_retries = 0;
    world.config.judge.retry_on_rate_limit = false;
    world.config.judge.timeout_ms = 1000;
    world
}

fn audit_events(built: &mw_proxy::server::RouterBuildResult) -> Vec<Value> {
    let records: Vec<Value> = built
        .audit_store
        .events()
        .into_iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    assert!(
        !records.is_empty(),
        "live owner audit must contain the evaluated call"
    );
    assert!(
        records.iter().any(|event| event["wire_format"] == "mcp"),
        "live MCP wire format is required"
    );
    records
        .into_iter()
        .filter(|event| event["wire_format"] == "mcp")
        .collect()
}

async fn check_errors(
    world: &World,
    built: &mw_proxy::server::RouterBuildResult,
    expected: Option<&str>,
) {
    let bearer = legacy_password_hash(&world.config);
    let errors = diagnostic_page(&built.router, &bearer, "/admin/api/v1/errors").await;
    let store = built.error_store.lock().unwrap();
    let reports = store.all(0, 100);
    let pipeline: Vec<_> = reports
        .iter()
        .filter(|r| {
            r.fingerprint
                .as_deref()
                .is_some_and(|f| f.starts_with("mcp.pipeline."))
        })
        .collect();
    assert_eq!(pipeline.len(), usize::from(expected.is_some()));
    if let Some(fingerprint) = expected {
        assert_eq!(pipeline[0].fingerprint.as_deref(), Some(fingerprint));
        assert!(errors.contains(fingerprint));
        assert_eq!(
            pipeline[0].severity,
            mw_core::observability::ErrorSeverity::Error
        );
        assert_eq!(
            pipeline[0].metadata.as_ref().unwrap(),
            &json!({"component":"mcp_gateway","phase":"runtime"})
        );
    }
    for canary in [
        JUDGE_KEY,
        "private-peer-body-canary",
        "judge-source-coordinate-canary",
    ] {
        assert!(!serde_json::to_string(&pipeline).unwrap().contains(canary));
        assert!(!errors.contains(canary));
    }
}

#[tokio::test]
async fn standalone_judge_terminal_failure_and_recovery_match_child_and_audit_truth() {
    for recovered in [false, true] {
        for on_error in ["allow", "deny"] {
            let peer = Peer::new().await;
            let mut world = pipeline_world();
            world.config.heuristics_only = false;
            world.config.on_error = on_error.into();
            world.config.judge.provider_chain = vec![peer.slot("bad")];
            if recovered {
                world.config.judge.provider_chain.push(peer.slot("good"));
            }
            activate_free(&mut world).await;
            let saved = std::fs::read(&world.path).unwrap();
            let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
                Arc::new(tokio::sync::RwLock::new(world.config.clone())),
                world.path.clone(),
            );
            let mut gateway = Gateway::spawn(&world, false);
            let response = gateway
                .request(
                    1,
                    "tools/call",
                    json!({"name":"echo","arguments":{"message":"fixture"}}),
                )
                .await;
            let denied = !recovered && on_error == "deny";
            assert_eq!(response["result"]["isError"], denied);
            gateway.finish().await;
            assert_eq!(std::fs::read(&world.path).unwrap(), saved);
            let receipts = peer.receipts.0.lock().unwrap().clone();
            assert!(
                receipts.iter().any(|(path, _, _)| path.starts_with("/bad")),
                "judge must really be invoked"
            );
            assert_eq!(
                receipts
                    .iter()
                    .any(|(path, _, _)| path.starts_with("/good")),
                recovered
            );
            assert!(
                receipts
                    .iter()
                    .all(|(_, _, auth)| auth == &format!("Bearer {JUDGE_KEY}"))
            );
            let captures = world.capture("A");
            assert_eq!(
                captures
                    .iter()
                    .any(|row| row["request"]["method"] == "tools/call"),
                !denied
            );
            let audits = audit_events(&built);
            assert_eq!(audits.len(), 1);
            assert_eq!(
                audits[0]["final_action"],
                if denied {
                    JUDGE_UNAVAILABLE_DENIAL
                } else {
                    "Allow"
                }
            );
            assert_eq!(!audits[0]["judge_result"].is_null(), recovered);
            check_errors(
                &world,
                &built,
                (!recovered).then_some("mcp.pipeline.judge_unavailable"),
            )
            .await;
            peer.finish().await;
        }
    }
}

#[tokio::test]
async fn missing_standalone_judge_source_is_an_operational_error_without_outbound_auth() {
    let peer = Peer::new().await;
    let mut world = pipeline_world();
    world.config.heuristics_only = false;
    world.config.on_error = "deny".into();
    let source = world.dir.path().join("judge-source-coordinate-canary");
    world.config.provider_accounts.insert("private-judge-account".into(),serde_json::from_value(json!({
        "api_key_ref":{"kind":"file","path":source},
        "transports":{"chat":{"endpoint":format!("{}/good/v1",peer.url),"format":"openai","auth_style":"bearer"}}
    })).unwrap());
    world.config.provider_models.insert(
        "private-judge-model".into(),
        serde_json::from_value(
            json!({"account_ref":"private-judge-account","transport_ref":"chat","model":"fixture"}),
        )
        .unwrap(),
    );
    world.config.judge.provider_chain = vec![JudgeProvider {
        provider_ref: Some("private-judge-model".into()),
        ..Default::default()
    }];
    activate_free(&mut world).await;
    let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
        Arc::new(tokio::sync::RwLock::new(world.config.clone())),
        world.path.clone(),
    );
    let mut gateway = Gateway::spawn(&world, false);
    assert!(
        gateway
            .request(1, "tools/call", json!({"name":"echo","arguments":{}}))
            .await["result"]["isError"]
            == true
    );
    gateway.finish().await;
    assert!(peer.receipts.0.lock().unwrap().is_empty());
    let captured = world.capture("A");
    assert!(
        captured_methods(&captured, "tools/call").is_empty(),
        "denied tools/call must never reach the child"
    );
    assert_eq!(
        captured_methods(&captured, "tools/list").len(),
        1,
        "only the single proactive tools/list scan may contact the child"
    );
    assert_eq!(captured.len(), 1);
    assert_eq!(
        audit_events(&built)[0]["final_action"],
        JUDGE_UNAVAILABLE_DENIAL
    );
    check_errors(&world, &built, Some("mcp.pipeline.judge_unavailable")).await;
    peer.finish().await;
}

#[tokio::test]
async fn standalone_audit_failure_is_visible_without_changing_the_allowed_child_result() {
    let mut world = pipeline_world();
    let blocked = world.dir.path().join("audit-storage-is-file");
    private_write(&blocked, b"owned fixture");
    world.config.audit.log_dir = blocked.to_string_lossy().into_owned();
    activate_free(&mut world).await;
    let built = mw_proxy::server::build_router_with_config_path_and_kill_switch(
        Arc::new(tokio::sync::RwLock::new(world.config.clone())),
        world.path.clone(),
    );
    let mut gateway = Gateway::spawn(&world, false);
    assert!(
        gateway
            .request(1, "tools/call", json!({"name":"echo","arguments":{}}))
            .await["result"]["isError"]
            == false
    );
    gateway.finish().await;
    let captured = world.capture("A");
    assert_eq!(captured_methods(&captured, "tools/call").len(), 1);
    assert_eq!(captured_methods(&captured, "tools/list").len(), 1);
    assert_eq!(captured.len(), 2);
    assert_eq!(std::fs::read(&blocked).unwrap(), b"owned fixture");
    check_errors(&world, &built, Some("mcp.pipeline.audit_persistence")).await;
}
