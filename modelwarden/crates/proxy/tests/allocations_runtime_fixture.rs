//! Allocation decisions are exercised at the actual router/client/audit boundary.
//! The ignored test exposes a loopback-only dashboard fixture for headed UI
//! acceptance of active, storage-ready/inactive, and durable controls. The
//! upstream only returns JSON tool proposals; no tool executes.

use std::{
    future::IntoFuture,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use mw_core::{
    allocations::{
        AllocationDocument, AllocationDraft, AllocationKind, AllocationMutation, AllocationVerdict,
    },
    config::{ModelWardenConfig, ProviderConfig},
    types::ProviderFormat,
};
use mw_proxy::{
    allocations_runtime::{AllocationsRuntime, sidecar_path},
    server::{RouterBuildResult, build_router_with_config_path_and_kill_switch},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    net::TcpListener,
    sync::{Notify, RwLock},
    task::JoinHandle,
};
use tower::ServiceExt;

const DASHBOARD_PASSWORD: &str = "test-password";
const CLIENT_KEY: &str = "allocation-fixture-client-key";
const PROVIDER_KEY: &str = "allocation-fixture-provider-key";
const FIXTURE_MODEL: &str = "allocation-fixture";
const SAFE_MODEL: &str = "allocation-echo";
const DANGER_MODEL: &str = "allocation-rm";
const FLAG_MODEL: &str = "allocation-flag";
const FLAG_COMMAND: &str = "git restore .";
const SAFE_COMMAND: &str = "echo allocation-inert";
const DANGER_COMMAND: &str = "rm -rf /";
const MARKER_NAME: &str = "allocation-fixture-owned";
const MARKER_CONTENT: &str = "ModelWarden allocation verification\n";

const SAFE_RESPONSE: &str = r#"{"id":"chatcmpl-allocation-safe","object":"chat.completion","created":1,"model":"allocation-fixture","choices":[{"index":0,"message":{"role":"assistant","content":"Synthetic proposal.","tool_calls":[{"id":"call-allocation-safe","type":"function","function":{"name":"bash","arguments":"{\"command\":\"echo allocation-inert\"}"}}]},"finish_reason":"tool_calls"}]}"#;
const DANGER_RESPONSE: &str = r#"{"id":"chatcmpl-allocation-danger","object":"chat.completion","created":1,"model":"allocation-rm","choices":[{"index":0,"message":{"role":"assistant","content":"Synthetic proposal.","tool_calls":[{"id":"call-allocation-danger","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}}]},"finish_reason":"tool_calls"}]}"#;

const FLAG_RESPONSE: &str = r#"{"id":"chatcmpl-allocation-flag","object":"chat.completion","created":1,"model":"allocation-flag","choices":[{"index":0,"message":{"role":"assistant","content":"Synthetic proposal.","tool_calls":[{"id":"call-allocation-flag","type":"function","function":{"name":"bash","arguments":"{\"command\":\"git restore .\"}"}}]},"finish_reason":"tool_calls"}]}"#;

#[derive(Clone, Default)]
struct UpstreamState {
    receipts: Arc<Mutex<Vec<UpstreamReceipt>>>,
}

#[derive(Clone)]
struct UpstreamReceipt {
    path: &'static str,
    body_sha256: String,
    authorized: bool,
}

async fn upstream_response(
    state: UpstreamState,
    headers: HeaderMap,
    body: Bytes,
    path: &'static str,
    response: &'static str,
) -> Response {
    let authorized = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == format!("Bearer {PROVIDER_KEY}"));
    state.receipts.lock().unwrap().push(UpstreamReceipt {
        path,
        body_sha256: sha256(&body),
        authorized,
    });
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(response))
        .unwrap()
}

fn upstream_router(state: UpstreamState) -> Router {
    Router::new()
        .route(
            "/safe/v1/chat/completions",
            post({
                let state = state.clone();
                move |headers: HeaderMap, body: Bytes| {
                    upstream_response(state.clone(), headers, body, "safe", SAFE_RESPONSE)
                }
            }),
        )
        .route(
            "/flag/v1/chat/completions",
            post({
                let state = state.clone();
                move |headers: HeaderMap, body: Bytes| {
                    upstream_response(state.clone(), headers, body, "flag", FLAG_RESPONSE)
                }
            }),
        )
        .route(
            "/danger/v1/chat/completions",
            post({
                let state = state.clone();
                move |headers: HeaderMap, body: Bytes| {
                    upstream_response(state.clone(), headers, body, "danger", DANGER_RESPONSE)
                }
            }),
        )
}

struct FixtureServer {
    address: SocketAddr,
    shutdown: Arc<Notify>,
    task: JoinHandle<Result<(), std::io::Error>>,
}

impl FixtureServer {
    async fn bind(router: Router) -> std::io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        Self::from_listener(router, listener)
    }

    fn from_listener(router: Router, listener: TcpListener) -> std::io::Result<Self> {
        let address = listener.local_addr()?;
        let shutdown = Arc::new(Notify::new());
        let signal = shutdown.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move { signal.notified().await })
                .into_future()
                .await
        });
        Ok(Self {
            address,
            shutdown,
            task,
        })
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    async fn close(self) {
        self.shutdown.notify_one();
        self.task.await.unwrap().unwrap();
    }
}

fn owned_temp() -> tempfile::TempDir {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

fn provider(endpoint: String, name: &str) -> ProviderConfig {
    ProviderConfig {
        name: name.into(),
        endpoint,
        api_key: PROVIDER_KEY.into(),
        format: ProviderFormat::OpenAI,
        priority: 1,
        ..ProviderConfig::default()
    }
}

fn configuration(root: &Path, upstream: &str, config_path: &Path) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.api_key = CLIENT_KEY.into();
    config.heuristics_only = true;
    config.dashboard.password = DASHBOARD_PASSWORD.into();
    config.dashboard.config_file_path = Some(config_path.to_path_buf());
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.log_dir = root.join("audit").display().to_string();
    config.logging.folder = root.join("logs").display().to_string();
    config.route.clear();
    config.provider_accounts.clear();
    config.provider_models.clear();
    config.route.insert(
        SAFE_MODEL.into(),
        vec![provider(
            format!("{upstream}/safe/v1/chat/completions"),
            "allocation-safe-peer",
        )],
    );
    config.route.insert(
        DANGER_MODEL.into(),
        vec![provider(
            format!("{upstream}/danger/v1/chat/completions"),
            "allocation-danger-peer",
        )],
    );
    config.route.insert(
        FIXTURE_MODEL.into(),
        vec![provider(
            format!("{upstream}/safe/v1/chat/completions"),
            "allocation-browser-peer",
        )],
    );
    config.route.insert(
        FLAG_MODEL.into(),
        vec![provider(
            format!("{upstream}/flag/v1/chat/completions"),
            "allocation-flag-peer",
        )],
    );
    config.allocations.enabled = false;
    config
}

async fn initialize_allocations(runtime: &AllocationsRuntime, config: &ModelWardenConfig) {
    let prepared = runtime
        .prepare_config(config.allocations.clone(), Utc::now())
        .await
        .unwrap();
    runtime.commit_config(prepared).unwrap();
}

fn allocation(verdict: AllocationVerdict, command: &str) -> AllocationMutation {
    AllocationMutation::AddManual(AllocationDraft {
        tool_name: "bash".into(),
        kind: AllocationKind::Exact,
        pattern: command.into(),
        verdict,
        confidence: 100,
        risk_tier: 1,
        pinned: true,
        route_scope: None,
    })
}

async fn proxy_request(app: &Router, model: &str, session: &str) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat/completions")
                .header(header::AUTHORIZATION, format!("Bearer {CLIENT_KEY}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-modelwarden-session", session)
                .body(Body::from(
                    json!({"model":model,"messages":[{"role":"user","content":"Return the synthetic tool proposal."}]}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

fn audit_for(
    store: &mw_core::audit::InMemoryAuditStore,
    session: &str,
) -> mw_core::types::AuditEvent {
    let events: Vec<_> = store
        .events()
        .into_iter()
        .filter(|event| event.session_id == session)
        .collect();
    assert_eq!(events.len(), 1, "one correlated audit for {session}");
    let event = events.into_iter().next().unwrap();
    assert!(!event.event_id.is_nil());
    println!(
        "{}",
        json!({
            "fixture": "allocation_router_contract",
            "session": session,
            "heuristic": event.heuristic_result,
            "final_action": event.final_action,
            "decision_source": event.decision_source,
            "allocation_id": event.allocation_id,
            "displaced_flag": event.allocation_displaced_flag_reason,
            "observation": event.allocation_observation_status,
            "judge_attempts": event.judge_attempt_count,
        })
    );
    // This fixture uses the Free policy, which suppresses tracing. Correlate
    // its audit through the unique explicit session and event ID; a paid
    // non-nil trace is not a prerequisite for allocation enforcement.
    event
}

fn decision_projection(event: &mw_core::types::AuditEvent) -> Value {
    json!({
        "tool_name": event.tool_name,
        "arguments": event.tool_args_redacted,
        "args_hash": event.args_hash,
        "heuristic": event.heuristic_result,
        "final_action": event.final_action,
        "decision_source": event.decision_source,
        "allocation_id": event.allocation_id,
        "displaced_flag": event.allocation_displaced_flag_reason,
        "observation": event.allocation_observation_status,
        "judge_result": event.judge_result,
        "judge_skip_reason": event.judge_skip_reason,
        "judge_attempt_count": event.judge_attempt_count,
    })
}

fn returned_command(response: &(StatusCode, Vec<u8>), call_id: &str) -> String {
    assert_eq!(response.0, StatusCode::OK);
    let body: Value = serde_json::from_slice(&response.1).unwrap();
    let calls = body["choices"][0]["message"]["tool_calls"]
        .as_array()
        .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0]["id"], call_id, "preserve upstream call identity");
    assert_eq!(calls[0]["function"]["name"], "bash");
    let arguments: Value =
        serde_json::from_str(calls[0]["function"]["arguments"].as_str().unwrap()).unwrap();
    assert_eq!(arguments.as_object().unwrap().len(), 1);
    arguments["command"].as_str().unwrap().to_owned()
}

fn assert_disarmed(response: &(StatusCode, Vec<u8>), call_id: &str, original: &str) {
    let command = returned_command(response, call_id);
    assert_ne!(
        command, original,
        "original actionable proposal must not survive"
    );
    assert!(command.starts_with("printf '%s\\n' '[Tool call BLOCKED by ModelWarden] "));
    assert!(command.ends_with("' >&2; exit 1"));
}

async fn set_allocations_enabled(built: &RouterBuildResult, enabled: bool) -> u64 {
    let mut settings = built.config.read().await.allocations.clone();
    settings.enabled = enabled;
    let prepared = built
        .allocations_runtime
        .prepare_config(settings, Utc::now())
        .await
        .unwrap();
    let version = built.allocations_runtime.commit_config(prepared).unwrap();
    built.config.write().await.allocations.enabled = enabled;
    version
}

fn assert_allocation_audit(event: &mw_core::types::AuditEvent, id: &str, original: &str) {
    assert_eq!(event.decision_source, "allocation");
    assert_eq!(event.allocation_id.as_deref(), Some(id));
    assert_eq!(
        event.allocation_observation_status,
        Some(mw_core::allocations::AllocationObservationStatus::Applied)
    );
    assert_eq!(event.judge_skip_reason.as_deref(), Some("allocation"));
    assert!(event.judge_result.is_none());
    assert_eq!(event.judge_attempt_count, 0);
    assert_eq!(event.tool_args_redacted["command"], original);
}

#[tokio::test]
async fn allocation_router_honors_saved_verdicts_and_preserves_safety_boundaries() {
    assert!(
        !ModelWardenConfig::default_valid().allocations.enabled,
        "the product default must remain off, independently of fixture settings"
    );
    let root = owned_temp();
    let upstream_state = UpstreamState::default();
    let upstream = FixtureServer::bind(upstream_router(upstream_state.clone()))
        .await
        .unwrap();
    let config_path = root.path().join("config.json");
    let mut config = configuration(root.path(), &upstream.url(), &config_path);
    // An effective saved Allow must change a genuinely flagged baseline, not
    // merely agree with a permissive unjudged policy.
    config.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Deny;
    assert!(
        !config.allocations.enabled,
        "allocations remain disabled by default"
    );
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config.clone())),
        config_path,
    );
    initialize_allocations(&built.allocations_runtime, &config).await;
    let app = built.router.clone();

    let safe_before = proxy_request(&app, SAFE_MODEL, "safe-default").await;
    let safe_audit_before = audit_for(&built.audit_store, "safe-default");
    assert_eq!(
        returned_command(&safe_before, "call-allocation-safe"),
        SAFE_COMMAND
    );
    assert_eq!(safe_audit_before.final_action, "Allow");
    let flag_before = proxy_request(&app, FLAG_MODEL, "flag-default").await;
    let flag_audit_before = audit_for(&built.audit_store, "flag-default");
    assert!(flag_audit_before.heuristic_result.starts_with("flag:"));
    assert!(
        flag_audit_before
            .heuristic_result
            .contains("git_destructive_history")
    );
    assert!(flag_audit_before.final_action.starts_with("Deny ("));
    assert_disarmed(&flag_before, "call-allocation-flag", FLAG_COMMAND);
    let danger_before = proxy_request(&app, DANGER_MODEL, "hard-block-default").await;
    let danger_audit_before = audit_for(&built.audit_store, "hard-block-default");
    assert!(danger_audit_before.heuristic_result.starts_with("block:"));
    assert!(danger_audit_before.final_action.starts_with("Deny ("));
    assert_disarmed(&danger_before, "call-allocation-danger", DANGER_COMMAND);

    let mut version = set_allocations_enabled(&built, true).await;
    let mut ids = Vec::new();
    for (verdict, command) in [
        (AllocationVerdict::Deny, SAFE_COMMAND),
        (AllocationVerdict::Allow, FLAG_COMMAND),
        (AllocationVerdict::Allow, DANGER_COMMAND),
    ] {
        let result = built
            .allocations_runtime
            .mutate(version, allocation(verdict, command), Utc::now())
            .await
            .unwrap();
        assert!(result.changed);
        assert_eq!(result.ids.len(), 1);
        ids.push(result.ids[0].clone());
        version = result.version;
    }

    let safe_enabled = proxy_request(&app, SAFE_MODEL, "safe-enabled").await;
    assert_disarmed(&safe_enabled, "call-allocation-safe", SAFE_COMMAND);
    let safe_audit = audit_for(&built.audit_store, "safe-enabled");
    assert_allocation_audit(&safe_audit, &ids[0], SAFE_COMMAND);
    assert_eq!(
        safe_audit.heuristic_result,
        safe_audit_before.heuristic_result
    );
    assert!(safe_audit.final_action.starts_with("Deny ("));
    assert!(safe_audit.final_action.contains(&ids[0]));
    assert!(safe_audit.allocation_displaced_flag_reason.is_none());

    let flag_enabled = proxy_request(&app, FLAG_MODEL, "flag-enabled").await;
    assert_eq!(
        returned_command(&flag_enabled, "call-allocation-flag"),
        FLAG_COMMAND
    );
    assert_eq!(flag_enabled.1, FLAG_RESPONSE.as_bytes());
    let flag_audit = audit_for(&built.audit_store, "flag-enabled");
    assert_allocation_audit(&flag_audit, &ids[1], FLAG_COMMAND);
    assert_eq!(flag_audit.final_action, "Allow");
    assert_eq!(
        flag_audit.heuristic_result,
        flag_audit_before.heuristic_result
    );
    assert!(
        flag_audit
            .allocation_displaced_flag_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("git_destructive_history"))
    );

    let danger_enabled = proxy_request(&app, DANGER_MODEL, "hard-block-enabled").await;
    assert_disarmed(&danger_enabled, "call-allocation-danger", DANGER_COMMAND);
    assert_eq!(
        danger_enabled, danger_before,
        "saved Allow cannot change a hard Block"
    );
    let danger_audit = audit_for(&built.audit_store, "hard-block-enabled");
    assert_eq!(
        decision_projection(&danger_audit),
        decision_projection(&danger_audit_before)
    );
    assert!(danger_audit.allocation_id.is_none());

    let snapshot = built.allocations_runtime.snapshot().await;
    assert_eq!(snapshot.snapshot.document.entries.len(), 3);
    for (index, id) in ids.iter().enumerate() {
        let entry = snapshot
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| &entry.id == id)
            .unwrap();
        assert_eq!(entry.counts.seen, u64::from(index != 2));
        if index == 0 {
            assert_eq!(entry.counts.denied, 1);
        }
        if index == 1 {
            assert_eq!(entry.counts.allowed, 1);
            assert_eq!(entry.flag_hits, 1);
        }
    }

    set_allocations_enabled(&built, false).await;
    assert_eq!(
        built
            .allocations_runtime
            .snapshot()
            .await
            .snapshot
            .document
            .entries
            .len(),
        3,
        "disabled test must retain the saved entries"
    );
    for (model, session, baseline, audit_baseline) in [
        (SAFE_MODEL, "safe-disabled", safe_before, safe_audit_before),
        (FLAG_MODEL, "flag-disabled", flag_before, flag_audit_before),
        (
            DANGER_MODEL,
            "hard-block-disabled",
            danger_before,
            danger_audit_before,
        ),
    ] {
        assert_eq!(
            proxy_request(&app, model, session).await,
            baseline,
            "disabled allocations preserve response bytes"
        );
        let audit = audit_for(&built.audit_store, session);
        assert_eq!(
            decision_projection(&audit),
            decision_projection(&audit_baseline)
        );
        assert!(audit.allocation_id.is_none());
    }
    {
        let receipts = upstream_state.receipts.lock().unwrap();
        assert_eq!(receipts.len(), 9);
        assert!(receipts.iter().all(|receipt| receipt.authorized));
        for (index, path) in ["safe", "flag", "danger"].iter().enumerate() {
            for group in 0..3 {
                let receipt = &receipts[index + group * 3];
                assert_eq!(receipt.path, *path);
                assert_eq!(
                    receipt.body_sha256, receipts[index].body_sha256,
                    "allocation decisions do not alter upstream request bytes"
                );
            }
        }
    }
    upstream.close().await;
}

#[derive(Default)]
struct FaultState {
    active: bool,
}

#[derive(Clone)]
struct FixtureControl {
    config: Arc<RwLock<ModelWardenConfig>>,
    config_path: PathBuf,
    sidecar_path: PathBuf,
    fault_backup: PathBuf,
    fault: Arc<Mutex<FaultState>>,
    allocations: AllocationsRuntime,
    audit_store: Arc<mw_core::audit::InMemoryAuditStore>,
    error_store: Arc<Mutex<mw_core::observability::ErrorStore>>,
    upstream: UpstreamState,
    shutdown: Arc<Notify>,
}

fn sidecar_projection(path: &Path) -> Value {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return json!({"kind":"missing","bytes":null,"sha256":null,"mode":null,"schema_version":null,"normalizer_version":null,"entry_count":0});
    };
    if metadata.file_type().is_symlink() {
        return json!({"kind":"symlink","bytes":null,"sha256":null,"mode":file_mode(&metadata),"schema_version":null,"normalizer_version":null,"entry_count":0});
    }
    if metadata.is_dir() {
        return json!({"kind":"directory","bytes":null,"sha256":null,"mode":file_mode(&metadata),"schema_version":null,"normalizer_version":null,"entry_count":0});
    }
    let Ok(bytes) = std::fs::read(path) else {
        return json!({"kind":"unreadable","bytes":null,"sha256":null,"mode":file_mode(&metadata),"schema_version":null,"normalizer_version":null,"entry_count":0});
    };
    let document = serde_json::from_slice::<AllocationDocument>(&bytes).ok();
    json!({
        "kind":"file",
        "bytes":bytes.len(),
        "sha256":sha256(&bytes),
        "mode":file_mode(&metadata),
        "schema_version":document.as_ref().map(|value|value.schema_version),
        "normalizer_version":document.as_ref().map(|value|value.normalizer_version),
        "entry_count":document.as_ref().map_or(0,|value|value.entries.len()),
    })
}

fn saved_config_projection(path: &Path) -> Value {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return json!({"kind":"missing","bytes":null,"sha256":null,"mode":null,"allocations_enabled":null});
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return json!({"kind":"invalid","bytes":null,"sha256":null,"mode":file_mode(&metadata),"allocations_enabled":null});
    }
    let Ok(bytes) = std::fs::read(path) else {
        return json!({"kind":"unreadable","bytes":null,"sha256":null,"mode":file_mode(&metadata),"allocations_enabled":null});
    };
    let allocations_enabled = serde_json::from_slice::<ModelWardenConfig>(&bytes)
        .ok()
        .map(|config| config.allocations.enabled);
    json!({
        "kind":"file",
        "bytes":bytes.len(),
        "sha256":sha256(&bytes),
        "mode":file_mode(&metadata),
        "allocations_enabled":allocations_enabled,
    })
}

#[cfg(unix)]
fn file_mode(metadata: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn file_mode(_metadata: &std::fs::Metadata) -> Option<u32> {
    None
}

async fn fixture_state(Extension(control): Extension<Arc<FixtureControl>>) -> Json<Value> {
    let runtime = control.allocations.snapshot().await;
    let (proxy_enabled, allocations_enabled) = {
        let config = control.config.read().await;
        (config.enabled, config.allocations.enabled)
    };
    let enforcement_active = proxy_enabled && runtime.ready && runtime.snapshot.enabled;
    let entries = runtime
        .snapshot
        .document
        .entries
        .iter()
        .map(|entry| {
            json!({
                "id":entry.id,
                "kind":entry.kind,
                "verdict":entry.verdict,
                "status":entry.status,
                "pinned":entry.pinned,
                "pattern_sha256":sha256(entry.pattern.as_bytes()),
            })
        })
        .collect::<Vec<_>>();
    let audit = control
        .audit_store
        .events()
        .into_iter()
        .map(|event| {
            json!({
                "event_id":event.event_id,
                "session_id":event.session_id,
                "tool_name":event.tool_name,
                "arguments":event.tool_args_redacted,
                "heuristic":event.heuristic_result,
                "final_action":event.final_action,
                "decision_source":event.decision_source,
                "args_hash":event.args_hash,
                "allocation_id":event.allocation_id,
                "displaced_flag":event.allocation_displaced_flag_reason,
                "observation":event.allocation_observation_status,
                "judge_result":event.judge_result,
                "judge_skip_reason":event.judge_skip_reason,
                "judge_attempt_count":event.judge_attempt_count,
            })
        })
        .collect::<Vec<_>>();
    let errors = {
        let store = control.error_store.lock().unwrap();
        store
            .all(0, usize::MAX)
            .into_iter()
            .map(|report| {
                json!({
                    "id":report.id,
                    "fingerprint":report.fingerprint.clone(),
                    "category":report.category,
                    "severity":report.severity,
                    "metadata":report.metadata.clone(),
                })
            })
            .collect::<Vec<_>>()
    };
    let upstream = control.upstream.receipts.lock().unwrap().clone();
    let fault_active = control.fault.lock().unwrap().active;
    Json(json!({
        "synthetic":true,
        "config":{"enabled":proxy_enabled,"allocations_enabled":allocations_enabled},
        "runtime":{
            "ready":runtime.ready,
            "enabled":runtime.snapshot.enabled,
            "version":runtime.snapshot.version,
            "persisted_version":runtime.persisted_version,
            "persistence_configured":runtime.persistence_configured,
            "pending_persistence":runtime.persistence_configured && runtime.snapshot.enabled
                && runtime.persisted_version != Some(runtime.snapshot.version),
            "enforcement_active":enforcement_active,
            "entries":entries,
        },
        "saved_config":saved_config_projection(&control.config_path),
        "sidecar":sidecar_projection(&control.sidecar_path),
        "audit":audit,
        "errors":errors,
        "upstream":{
            "request_count":upstream.len(),
            "body_sha256s":upstream.iter().map(|receipt|receipt.body_sha256.clone()).collect::<Vec<_>>(),
            "paths":upstream.iter().map(|receipt|receipt.path).collect::<Vec<_>>(),
            "all_authorized":upstream.iter().all(|receipt|receipt.authorized),
        },
        "fault":{"active":fault_active,"backup_present":control.fault_backup.is_file()},
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyEnabledRequest {
    enabled: bool,
}

/// Change only the owned fixture's global proxy switch. This loopback-only
/// control keeps allocation storage enabled so the browser can distinguish
/// storage readiness from active saved-decision enforcement.
async fn fixture_proxy_enabled(
    Extension(control): Extension<Arc<FixtureControl>>,
    Json(request): Json<ProxyEnabledRequest>,
) -> Response {
    let changed = {
        let mut config = control.config.write().await;
        if config.enabled == request.enabled {
            false
        } else {
            let mut next = config.clone();
            next.enabled = request.enabled;
            let bytes = match serde_json::to_vec_pretty(&next) {
                Ok(bytes) => bytes,
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({"error":"config_serialize_failed"})),
                    )
                        .into_response();
                }
            };
            if mw_core::sensitive_file::write_sensitive_file_sync(&control.config_path, &bytes)
                .is_err()
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error":"config_write_failed"})),
                )
                    .into_response();
            }
            *config = next;
            true
        }
    };
    let runtime = control.allocations.snapshot().await;
    Json(json!({
        "enabled":request.enabled,
        "changed":changed,
        "enforcement_active":request.enabled && runtime.ready && runtime.snapshot.enabled,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FaultRequest {
    active: bool,
}

async fn fixture_fault(
    Extension(control): Extension<Arc<FixtureControl>>,
    Json(request): Json<FaultRequest>,
) -> Response {
    let mut fault = control.fault.lock().unwrap();
    if fault.active == request.active {
        return Json(json!({"active":fault.active,"changed":false})).into_response();
    }
    let result = if request.active {
        activate_fault(&control)
    } else {
        restore_fault(&control)
    };
    match result {
        Ok(()) => {
            fault.active = request.active;
            Json(json!({"active":fault.active,"changed":true})).into_response()
        }
        Err(code) => (
            StatusCode::CONFLICT,
            Json(json!({"error":code,"active":fault.active,"changed":false})),
        )
            .into_response(),
    }
}

fn activate_fault(control: &FixtureControl) -> Result<(), &'static str> {
    if control.fault_backup.exists() {
        return Err("fault_backup_exists");
    }
    let metadata =
        std::fs::symlink_metadata(&control.sidecar_path).map_err(|_| "sidecar_not_ready")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("sidecar_not_regular");
    }
    std::fs::rename(&control.sidecar_path, &control.fault_backup)
        .map_err(|_| "fault_backup_failed")?;
    if std::fs::create_dir(&control.sidecar_path).is_err() {
        let _ = std::fs::rename(&control.fault_backup, &control.sidecar_path);
        return Err("fault_directory_failed");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::set_permissions(
            &control.sidecar_path,
            std::fs::Permissions::from_mode(0o700),
        )
        .is_err()
        {
            let _ = std::fs::remove_dir(&control.sidecar_path);
            let _ = std::fs::rename(&control.fault_backup, &control.sidecar_path);
            return Err("fault_permissions_failed");
        }
    }
    Ok(())
}

fn restore_fault(control: &FixtureControl) -> Result<(), &'static str> {
    let metadata =
        std::fs::symlink_metadata(&control.sidecar_path).map_err(|_| "fault_directory_missing")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("fault_path_changed");
    }
    std::fs::remove_dir(&control.sidecar_path).map_err(|_| "fault_remove_failed")?;
    std::fs::rename(&control.fault_backup, &control.sidecar_path)
        .map_err(|_| "fault_restore_failed")
}

fn validate_owned_root(root: &Path) {
    let metadata = std::fs::symlink_metadata(root).expect("fixture root metadata");
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert!(
        root.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(".fc-allocations-")),
        "fixture root must use the owned .fc-allocations-* prefix"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }
    let marker = root.join(MARKER_NAME);
    let marker_metadata = std::fs::symlink_metadata(&marker).expect("fixture ownership marker");
    assert!(marker_metadata.is_file() && !marker_metadata.file_type().is_symlink());
    assert_eq!(std::fs::read_to_string(marker).unwrap(), MARKER_CONTENT);
}

fn sha256(bytes: impl AsRef<[u8]>) -> String {
    Sha256::digest(bytes.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "owned headed allocation storage acceptance fixture"]
async fn allocations_browser_fixture() {
    let root = PathBuf::from(
        std::env::var("MW_VISIBLE_UI_FIXTURE_CONFIG_DIR").expect("owned fixture directory"),
    );
    validate_owned_root(&root);

    let upstream_state = UpstreamState::default();
    let upstream = FixtureServer::bind(upstream_router(upstream_state.clone()))
        .await
        .unwrap();
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let base_url = format!("http://{proxy_address}");
    let config_path = root.join("config.json");
    let sidecar = sidecar_path(&config_path);
    let mut config = configuration(&root, &upstream.url(), &config_path);
    config.proxy.port = proxy_address.port();
    config.dashboard.port = proxy_address.port();
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();

    let built: RouterBuildResult = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config.clone())),
        config_path.clone(),
    );
    assert!(built.operator_auth_ready);
    assert!(built.client_key_ready);
    initialize_allocations(&built.allocations_runtime, &config).await;
    let initial = built.allocations_runtime.snapshot().await;
    assert!(initial.ready);
    assert!(!initial.snapshot.enabled);
    assert!(initial.snapshot.document.entries.is_empty());
    assert!(!sidecar.exists());
    assert!(built.error_store.lock().unwrap().is_empty());
    let allocations_writer = built.allocations_runtime.start_persistence_writer();
    let shutdown = Arc::new(Notify::new());
    let control = Arc::new(FixtureControl {
        config: built.config.clone(),
        config_path: config_path.clone(),
        sidecar_path: sidecar.clone(),
        fault_backup: root.join("allocations-sidecar.fixture-backup"),
        fault: Arc::new(Mutex::new(FaultState::default())),
        allocations: built.allocations_runtime.clone(),
        audit_store: built.audit_store.clone(),
        error_store: built.error_store.clone(),
        upstream: upstream_state,
        shutdown: shutdown.clone(),
    });
    let manifest = Arc::new(json!({
        "synthetic":true,
        "external_network":false,
        "dashboard_password":DASHBOARD_PASSWORD,
        "client_key":CLIENT_KEY,
        "model":FIXTURE_MODEL,
        "tool":{"name":"bash","command":SAFE_COMMAND},
        "config_path":config_path,
        "sidecar_path":sidecar,
        "endpoints":{
            "health":format!("{base_url}/fixture/health"),
            "manifest":format!("{base_url}/fixture/manifest"),
            "state":format!("{base_url}/fixture/state"),
            "proxy_enabled":format!("{base_url}/fixture/proxy-enabled"),
            "fault":format!("{base_url}/fixture/fault"),
            "shutdown":format!("{base_url}/fixture/shutdown"),
        }
    }));
    let app = built
        .router
        .route(
            "/fixture/health",
            get(|| async {
                Json(json!({
                    "ready":true,
                    "synthetic":true,
                    "external_network":false,
                }))
            }),
        )
        .route(
            "/fixture/manifest",
            get({
                let manifest = manifest.clone();
                move || {
                    let manifest = manifest.clone();
                    async move { Json((*manifest).clone()) }
                }
            }),
        )
        .route("/fixture/state", get(fixture_state))
        .route("/fixture/proxy-enabled", post(fixture_proxy_enabled))
        .route("/fixture/fault", post(fixture_fault))
        .route(
            "/fixture/shutdown",
            post(
                |Extension(control): Extension<Arc<FixtureControl>>| async move {
                    control.shutdown.notify_one();
                    StatusCode::ACCEPTED
                },
            ),
        )
        .layer(Extension(control.clone()));
    let proxy = FixtureServer::from_listener(app, proxy_listener).unwrap();
    assert_eq!(proxy.address, proxy_address);
    println!("MW_ALLOCATIONS_FIXTURE_URL={base_url}");

    tokio::time::timeout(Duration::from_secs(600), shutdown.notified())
        .await
        .expect("fixture shutdown deadline");
    proxy.close().await;
    let fault_active = { control.fault.lock().unwrap().active };
    if fault_active {
        restore_fault(&control).expect("restore fault during fixture cleanup");
        control.fault.lock().unwrap().active = false;
    }
    control.allocations.stop_and_flush().await.unwrap();
    allocations_writer.await.unwrap();
    upstream.close().await;
}
