//! Opt-in C1 fixture for exercising the stock Codex CLI through the real proxy
//! and projecting the resulting observability stores.
//!
//! This test is intentionally ignored.  The root runner invokes the compiled
//! test executable inside its Bubblewrap namespace, starts its stock client in
//! the same namespace, and creates `STOP` when the client-side assertions are
//! complete.  The fixture itself never runs a client and never executes a
//! tool.  The root runner owns the fake Responses upstream and independent
//! marker oracle.
//!
//! Required runner contract:
//!
//! * `MW_CODEX_C1_FIXTURE=1` is mandatory.
//! * `MW_CODEX_C1_MODE=allow|deny` selects whether the unique patch marker is
//!   matched by the heuristics-only rule.
//! * `MW_CODEX_C1_OBSERVABILITY_FAILURE=1` selects a separately controlled
//!   upstream-failure run; this fixture never fabricates a failure response.
//! * `MW_CODEX_C1_MARKER` is optional and must contain only ASCII letters,
//!   digits, `_`, or `-`; the default is stable for one isolated invocation.
//! * `MW_CODEX_C1_MARKER_REGEX` is mandatory.  The root runner supplies the
//!   valid `ArgRegex` used by the heuristics-only fixture policy; allow and
//!   deny modes use distinct values.
//! * `MW_CODEX_C1_UPSTREAM_URL` is mandatory, must be an HTTP loopback base
//!   URL, and points at the fake Responses upstream owned by the root runner.
//! * `MW_CODEX_C1_DEADLINE_SECONDS` is optional, defaults to 120, and is
//!   capped at 180.  The test exits on the deadline or the owned STOP path.
//! * `MW_CODEX_C1_CATALOG_PROFILE` is optional and accepts only
//!   `unknown-general` (the default), `positive-general-deep`, or
//!   `positive-general-deep-codex-title`.  The default keeps the one-route,
//!   unknown-metadata catalog.  The positive profiles add the explicitly
//!   configured `deep` route and native metadata for both public ids: the
//!   bounded stock reasoning profile (off/low/medium/high/xhigh, default
//!   medium), text input, freeform tool calls, and Codex multi-agent v2.  The
//!   Codex-title profile additionally supplies the exact explicit model alias
//!   used by the current stock app's automatic title request.  Neither profile
//!   changes the upstream fixture model.
//!
//! The runner must set the stock client's requested model to the public
//! `general` model, use the proxy API key documented in the progress note,
//! and create `/tmp/codex-c1/output/STOP` after its independent marker oracle
//! has finished.  Ready and result documents contain no credentials or raw
//! request/tool bodies.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::{Body, Bytes},
    http::{Method, Request, StatusCode},
    routing::post,
};
use mw_core::{
    audit::InMemoryAuditStore,
    config::ModelWardenConfig,
    observability::{ErrorStore, ObservabilityStore},
    types::AuditEvent,
};
use mw_proxy::server::build_router_with_config_path_and_kill_switch;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower::ServiceExt;

const ROOT: &str = "/tmp/codex-c1";
const OUTPUT: &str = "/tmp/codex-c1/output";
const READY: &str = "/tmp/codex-c1/output/ready.json";
const RESULT: &str = "/tmp/codex-c1/output/result.json";
const STOP: &str = "/tmp/codex-c1/output/STOP";
const AUDIT_DIR: &str = "/tmp/codex-c1/output/audit";
const CONFIG_PATH: &str = "/tmp/codex-c1/output/modelwarden-observable-config.json";

const WORKSPACE: &str = "/tmp/codex-c1/workspace";
const CLIENT_MODEL: &str = "general";
const PROVIDER_NAME: &str = "codex-c1-loopback";
const UPSTREAM_MODEL: &str = "fixture-model";
const DEEP_UPSTREAM_MODEL: &str = "fixture-deep-model";
const PROXY_API_KEY: &str = "codex-c1-proxy-fixture-key";
const UPSTREAM_API_KEY: &str = "codex-c1-upstream-fixture-key";
const DEFAULT_MARKER: &str = "MW_CODEX_C1_INERT_PATCH";
const DEFAULT_CATALOG_PROFILE: &str = "unknown-general";
const POSITIVE_CATALOG_PROFILE: &str = "positive-general-deep";
const CODEX_APP_CATALOG_PROFILE: &str = "positive-general-deep-codex-title";
const CODEX_APP_TITLE_MODEL: &str = "gpt-5.6-luna";
const OBSERVABILITY_FAILURE_ENV: &str = "MW_CODEX_C1_OBSERVABILITY_FAILURE";
const MAX_AUDIT_RECEIPTS: usize = 64;
const REQUEST_BODY_LIMIT: usize = 16 * 1024 * 1024;
const BODY_FACT_STRING_MAX_BYTES: usize = 64;
const BODY_OBSERVATION_ERROR: &str = "request_body_unavailable";
const BODY_FACT_MODELS: &[&str] = &[CLIENT_MODEL, "deep", CODEX_APP_TITLE_MODEL];
const BODY_FACT_REASONING_EFFORTS: &[&str] = &["off", "low", "medium", "high", "xhigh"];
const BODY_FACT_STRUCTURED_OUTPUT_NAMES: &[&str] = &["codex_output_schema"];
const BODY_FACT_STRUCTURED_OUTPUT_TYPES: &[&str] = &["json_schema"];

fn require_owned_directory(path: &str, label: &str) {
    let metadata = fs::symlink_metadata(path).unwrap_or_else(|error| {
        panic!("{label} must be an existing disposable directory: {error}")
    });
    assert!(
        metadata.file_type().is_dir() && !metadata.file_type().is_symlink(),
        "{label} must be a real directory, not a symlink"
    );
}

fn require_absent(path: &str, label: &str) {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => panic!("{label} must be absent before the fixture starts"),
        Err(error) => panic!("{label} could not be checked safely: {error}"),
    }
}

struct ProxyFixture {
    base_url: String,
    operator_bearer: String,
    router: Router,
    audit_store: Arc<InMemoryAuditStore>,
    error_store: Arc<std::sync::Mutex<ErrorStore>>,
    observability_store: Arc<RwLock<ObservabilityStore>>,
    requests: Arc<Mutex<RequestObservations>>,
}

#[derive(Default)]
struct RequestObservations {
    entries: Vec<Value>,
    truncated: bool,
}

fn known_body_fact(value: Option<&Value>, allowed: &[&'static str]) -> Option<&'static str> {
    let value = value.and_then(Value::as_str)?;
    if value.len() > BODY_FACT_STRING_MAX_BYTES {
        return None;
    }
    allowed
        .iter()
        .copied()
        .find(|candidate| *candidate == value)
}

fn request_body_facts(body: &[u8]) -> Value {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return json!({"bytes": body.len(), "json_object": false});
    };
    let Some(object) = value.as_object() else {
        return json!({"bytes": body.len(), "json_object": false});
    };
    let format = object
        .get("text")
        .and_then(Value::as_object)
        .and_then(|text| text.get("format"))
        .and_then(Value::as_object);
    json!({
        "bytes": body.len(),
        "json_object": true,
        "model": known_body_fact(object.get("model"), BODY_FACT_MODELS),
        "reasoning_effort": known_body_fact(
            object
                .get("reasoning")
                .and_then(Value::as_object)
                .and_then(|reasoning| reasoning.get("effort")),
            BODY_FACT_REASONING_EFFORTS,
        ),
        "structured_output_name": known_body_fact(
            format.and_then(|format| format.get("name")),
            BODY_FACT_STRUCTURED_OUTPUT_NAMES,
        ),
        "structured_output_type": known_body_fact(
            format.and_then(|format| format.get("type")),
            BODY_FACT_STRUCTURED_OUTPUT_TYPES,
        ),
    })
}

fn body_observation_failure_facts() -> Value {
    json!({
        "bytes": Value::Null,
        "json_object": false,
        "body_observation_error": BODY_OBSERVATION_ERROR,
    })
}

fn body_observation_failure_response() -> axum::response::Response {
    let mut response = axum::response::Response::new(axum::body::Body::from(
        r#"{"error":"request_body_observation_failed"}"#,
    ));
    *response.status_mut() = axum::http::StatusCode::PAYLOAD_TOO_LARGE;
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::header::HeaderValue::from_static("application/json"),
    );
    response
}

#[test]
fn request_body_facts_are_bounded_to_known_metadata() {
    let facts = request_body_facts(
        br#"{"model":"gpt-5.6-luna","reasoning":{"effort":"low"},"text":{"format":{"name":"codex_output_schema","type":"json_schema"}},"input":[{"role":"user","content":"secret fixture text"}]}"#,
    );
    assert_eq!(facts["json_object"], true);
    assert_eq!(facts["model"], CODEX_APP_TITLE_MODEL);
    assert_eq!(facts["reasoning_effort"], "low");
    assert_eq!(facts["structured_output_name"], "codex_output_schema");
    assert_eq!(facts["structured_output_type"], "json_schema");
    assert!(facts.get("input").is_none());
    assert!(!facts.to_string().contains("secret fixture text"));
}

#[test]
fn request_body_facts_drop_long_and_unknown_request_values() {
    let raw = "raw-body-fact-sentinel-".repeat(128);
    let body = format!(
        r#"{{"model":"{raw}","reasoning":{{"effort":"{raw}"}},"text":{{"format":{{"name":"{raw}","type":"{raw}"}}}},"input":"{raw}"}}"#
    );
    let facts = request_body_facts(body.as_bytes());
    assert_eq!(facts["model"], Value::Null);
    assert_eq!(facts["reasoning_effort"], Value::Null);
    assert_eq!(facts["structured_output_name"], Value::Null);
    assert_eq!(facts["structured_output_type"], Value::Null);
    assert!(!facts.to_string().contains(&raw));
}

#[tokio::test]
async fn observe_client_request_restores_body_and_bounds_read_failures() {
    let observations = Arc::new(Mutex::new(RequestObservations::default()));
    let app = Router::new()
        .route("/v1/responses", post(|body: Bytes| async move { body }))
        .layer(axum::middleware::from_fn_with_state(
            observations.clone(),
            observe_client_request,
        ));

    let payload = Bytes::from_static(
        br#"{"model":"general","reasoning":{"effort":"medium"},"input":"private prompt"}"#,
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/responses")
        .body(Body::from(payload.clone()))
        .expect("body restoration request must build");
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("body restoration request must complete");
    assert_eq!(response.status(), StatusCode::OK);
    let restored = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("restored response body must be readable");
    assert_eq!(restored, payload);

    let oversized = vec![b'x'; REQUEST_BODY_LIMIT + 1];
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/responses")
        .body(Body::from(oversized))
        .expect("over-limit request must build");
    let response = app
        .oneshot(request)
        .await
        .expect("over-limit request must complete");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let bounded = axum::body::to_bytes(response.into_body(), 256)
        .await
        .expect("bounded failure response must be readable");
    assert_eq!(
        bounded.as_ref(),
        br#"{"error":"request_body_observation_failed"}"#
    );

    let observations = observations.lock().expect("fixture request observations");
    assert_eq!(observations.entries.len(), 2);
    assert_eq!(observations.entries[0]["body_facts"]["model"], CLIENT_MODEL);
    assert_eq!(observations.entries[0]["response_status"], 200);
    assert_eq!(
        observations.entries[1]["body_facts"]["body_observation_error"],
        BODY_OBSERVATION_ERROR
    );
    assert_eq!(observations.entries[1]["response_status"], 413);
}

async fn observe_client_request(
    axum::extract::State(observations): axum::extract::State<Arc<Mutex<RequestObservations>>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let websocket_upgrade = request
        .headers()
        .get_all("upgrade")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case("websocket"))
        && request
            .headers()
            .get_all("connection")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"));
    let body_facts = if request.method() == axum::http::Method::POST
        && request.uri().path() == "/v1/responses"
        && !websocket_upgrade
    {
        let (parts, body) = request.into_parts();
        match axum::body::to_bytes(body, REQUEST_BODY_LIMIT).await {
            Ok(bytes) => {
                let facts = request_body_facts(&bytes);
                request = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
                facts
            }
            Err(_) => {
                request = axum::extract::Request::from_parts(parts, axum::body::Body::empty());
                body_observation_failure_facts()
            }
        }
    } else {
        Value::Null
    };
    let body_read_failed = body_facts
        .get("body_observation_error")
        .is_some_and(Value::is_string);
    let entry_index = {
        let mut observations = observations.lock().expect("fixture request observations");
        if observations.entries.len() < 256 {
            let path = request.uri().path();
            let entry_index = observations.entries.len();
            observations.entries.push(json!({
                "method": request.method().as_str(),
                "path": path.chars().take(512).collect::<String>(),
                "client_authorized": request.headers().get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value == format!("Bearer {PROXY_API_KEY}")),
                "websocket_upgrade": websocket_upgrade,
                "body_facts": body_facts,
            }));
            observations.truncated |= path.len() > 512;
            Some(entry_index)
        } else {
            observations.truncated = true;
            None
        }
    };
    let response = if body_read_failed {
        body_observation_failure_response()
    } else {
        next.run(request).await
    };
    if let Some(entry_index) = entry_index {
        let mut observations = observations.lock().expect("fixture request observations");
        if let Some(entry) = observations.entries.get_mut(entry_index) {
            entry["response_status"] = json!(response.status().as_u16());
        }
    }
    response
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after UNIX epoch")
        .as_millis() as u64
}

fn env_required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is required for the isolated C1 fixture"))
}

fn validated_mode() -> String {
    let mode = env_required("MW_CODEX_C1_MODE");
    assert!(
        matches!(mode.as_str(), "allow" | "deny"),
        "MW_CODEX_C1_MODE must be allow or deny"
    );
    mode
}

fn validated_failure_mode() -> bool {
    match env::var(OBSERVABILITY_FAILURE_ENV) {
        Ok(value) => {
            assert!(
                value == "0" || value == "1",
                "{OBSERVABILITY_FAILURE_ENV} must be 0 or 1"
            );
            value == "1"
        }
        Err(_) => false,
    }
}

fn validated_catalog_profile() -> String {
    let profile = env::var("MW_CODEX_C1_CATALOG_PROFILE")
        .unwrap_or_else(|_| DEFAULT_CATALOG_PROFILE.to_owned());
    assert!(
        matches!(
            profile.as_str(),
            DEFAULT_CATALOG_PROFILE | POSITIVE_CATALOG_PROFILE | CODEX_APP_CATALOG_PROFILE
        ),
        "MW_CODEX_C1_CATALOG_PROFILE must be unknown-general, positive-general-deep, or positive-general-deep-codex-title"
    );
    profile
}

fn catalog_models(profile: &str) -> Vec<&'static str> {
    match profile {
        DEFAULT_CATALOG_PROFILE => vec![CLIENT_MODEL],
        POSITIVE_CATALOG_PROFILE => vec![CLIENT_MODEL, "deep"],
        CODEX_APP_CATALOG_PROFILE => vec![CLIENT_MODEL, "deep", CODEX_APP_TITLE_MODEL],
        _ => panic!("validated C1 catalog profile required"),
    }
}

fn route_upstream_models(profile: &str) -> Value {
    match profile {
        DEFAULT_CATALOG_PROFILE => json!({"general": UPSTREAM_MODEL}),
        POSITIVE_CATALOG_PROFILE => {
            json!({"general": UPSTREAM_MODEL, "deep": DEEP_UPSTREAM_MODEL})
        }
        CODEX_APP_CATALOG_PROFILE => {
            let mut routes = json!({
                "general": UPSTREAM_MODEL,
                "deep": DEEP_UPSTREAM_MODEL
            });
            routes[CODEX_APP_TITLE_MODEL] = json!(DEEP_UPSTREAM_MODEL);
            routes
        }
        _ => panic!("validated C1 catalog profile required"),
    }
}

fn validated_marker() -> String {
    let marker = env::var("MW_CODEX_C1_MARKER").unwrap_or_else(|_| DEFAULT_MARKER.to_owned());
    assert!(
        !marker.is_empty() && marker.len() <= 96,
        "MW_CODEX_C1_MARKER must be 1..=96 bytes"
    );
    assert!(
        marker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')),
        "MW_CODEX_C1_MARKER contains characters outside the fixture alphabet"
    );
    marker
}

fn validated_marker_regex() -> String {
    let regex = env_required("MW_CODEX_C1_MARKER_REGEX");
    assert!(
        !regex.is_empty() && regex.len() <= 256,
        "MW_CODEX_C1_MARKER_REGEX must be 1..=256 bytes"
    );
    regex
}

fn validated_deadline() -> Duration {
    let seconds = env::var("MW_CODEX_C1_DEADLINE_SECONDS")
        .map(|value| {
            value
                .parse::<u64>()
                .unwrap_or_else(|_| panic!("MW_CODEX_C1_DEADLINE_SECONDS must be an integer"))
        })
        .unwrap_or(120);
    assert!(
        (1..=180).contains(&seconds),
        "MW_CODEX_C1_DEADLINE_SECONDS must be between 1 and 180"
    );
    Duration::from_secs(seconds)
}

/// The explicit runner flag is useful diagnostics; the user namespace check
/// is the actual host-execution guard. Bubblewrap supplies a non-identity map
/// (the current runner uses a map such as `1000 0 1`), whereas the initial
/// namespace has the identity map `0 0 4294967295`.
fn require_isolated_namespace() {
    assert_eq!(
        env::var("MW_CODEX_C1_FIXTURE").as_deref(),
        Ok("1"),
        "refusing ordinary host execution; set the isolated runner flag"
    );
    let uid_map = fs::read_to_string("/proc/self/uid_map")
        .expect("isolated fixture must be able to inspect /proc/self/uid_map");
    let initial_identity_map = uid_map.lines().any(|line| {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        fields.len() >= 3 && fields[0] == "0" && fields[1] == "0" && fields[2] == "4294967295"
    });
    assert!(
        !initial_identity_map,
        "refusing execution in the initial user namespace; run inside Bubblewrap"
    );
    let gid_map = fs::read_to_string("/proc/self/gid_map")
        .expect("isolated fixture must be able to inspect /proc/self/gid_map");
    assert!(
        !gid_map.lines().any(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields.len() >= 3 && fields[0] == "0" && fields[1] == "0" && fields[2] == "4294967295"
        }),
        "refusing execution with the initial group namespace mapping"
    );
    assert_eq!(
        env::var("HOME").as_deref(),
        Ok("/home/user"),
        "C1 fixture must use the isolated disposable HOME"
    );
    assert!(
        env::var_os("CODEX_HOME").is_none(),
        "C1 fixture must not inherit a host CODEX_HOME"
    );
    require_owned_directory(ROOT, "C1 root");
    require_owned_directory(OUTPUT, "C1 output");
    require_owned_directory(AUDIT_DIR, "C1 audit");
    require_owned_directory(WORKSPACE, "C1 workspace");
    for (path, label) in [
        (READY, "C1 ready receipt"),
        (RESULT, "C1 result receipt"),
        (STOP, "C1 shutdown sentinel"),
        (CONFIG_PATH, "C1 config"),
    ] {
        require_absent(path, label);
    }
    assert!(
        fs::read_dir(AUDIT_DIR)
            .expect("C1 audit directory must be readable")
            .next()
            .is_none(),
        "C1 audit directory must be fresh"
    );
    let cwd = env::current_dir().expect("C1 fixture must read its cwd");
    assert_eq!(
        cwd,
        Path::new(WORKSPACE),
        "C1 fixture must run from the owned disposable workspace"
    );
    assert!(
        !Path::new(CONFIG_PATH).exists(),
        "observable C1 config path must be fresh"
    );
}

fn loopback_base_url(raw: &str) -> String {
    let url = reqwest::Url::parse(raw)
        .unwrap_or_else(|error| panic!("MW_CODEX_C1_UPSTREAM_URL must be a valid URL: {error}"));
    assert_eq!(url.scheme(), "http", "C1 upstream must use HTTP loopback");
    assert!(
        url.username().is_empty() && url.password().is_none(),
        "C1 upstream URL must not contain credentials"
    );
    assert!(
        url.query().is_none() && url.fragment().is_none(),
        "C1 upstream URL must not contain a query or fragment"
    );
    assert!(
        url.port().is_some(),
        "C1 upstream URL must contain an explicit loopback port"
    );
    let host = url.host_str().expect("C1 upstream URL must have a host");
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    assert!(loopback, "C1 upstream must be loopback-only: {host}");
    raw.trim_end_matches('/').to_owned()
}

fn namespace_descriptors() -> BTreeMap<String, String> {
    ["user", "net", "mnt", "pid"]
        .into_iter()
        .filter_map(|name| {
            let path = format!("/proc/self/ns/{name}");
            fs::read_link(path)
                .ok()
                .map(|value| (name.to_owned(), value.to_string_lossy().into_owned()))
        })
        .collect()
}

fn write_json_atomic(path: &Path, value: &Value) {
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(value).expect("fixture receipt must serialize");
    fs::write(&temporary, bytes).expect("fixture receipt temporary write");
    fs::rename(&temporary, path).expect("fixture receipt atomic rename");
}

fn provider_entry(endpoint: &str, model: &str) -> Value {
    json!({
        "name": PROVIDER_NAME,
        "endpoint": endpoint,
        "api_key": UPSTREAM_API_KEY,
        "format": "openai_responses",
        "priority": 1,
        "model": model
    })
}

fn positive_model_limit() -> Value {
    // Keep this route's metadata deliberately aligned with the stock Codex
    // catalog contract. `model_metadata` canonicalizes these wire values and
    // the native projection supplies the standard descriptions for off,
    // low, medium, high, and xhigh. Do not add max/ultra here: this fixture
    // exercises the bounded five-level profile and the v2 multi-agent path.
    json!({
        "context": 272_000,
        "output": 128_000,
        "reasoning": true,
        "options": {
            "reasoningEffort": "medium",
            "reasoning_effort": "medium"
        },
        "variants": {
            "off": {
                "reasoningEffort": "off",
                "reasoning_effort": "off"
            },
            "low": {
                "reasoningEffort": "low",
                "reasoning_effort": "low"
            },
            "medium": {
                "reasoningEffort": "medium",
                "reasoning_effort": "medium"
            },
            "high": {
                "reasoningEffort": "high",
                "reasoning_effort": "high"
            },
            "xhigh": {
                "reasoningEffort": "xhigh",
                "reasoning_effort": "xhigh"
            }
        },
        "capabilities": {
            "toolcall": true,
            "parallel_tool_calls": true,
            "verbosity": false,
            "input": {
                "text": true, "image": false, "audio": false, "video": false, "pdf": false
            },
            "output": {
                "text": true, "image": false, "audio": false, "video": false, "pdf": false
            },
            "codex": {
                "multi_agent_v1": false,
                "multi_agent_v2": true
            }
        }
    })
}

#[test]
fn positive_catalog_profile_declares_bounded_stock_codex_metadata() {
    let limit = positive_model_limit();
    assert_eq!(limit["reasoning"], true);
    assert_eq!(
        limit["options"],
        json!({
            "reasoningEffort": "medium",
            "reasoning_effort": "medium"
        })
    );

    let variants = limit["variants"]
        .as_object()
        .expect("positive profile must declare reasoning variants");
    let expected = ["off", "low", "medium", "high", "xhigh"];
    assert_eq!(
        variants
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        expected
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    );
    for effort in expected {
        assert_eq!(variants[effort]["reasoningEffort"], effort);
        assert_eq!(variants[effort]["reasoning_effort"], effort);
    }
    assert_eq!(limit["capabilities"]["input"]["text"], true);
    assert_eq!(limit["capabilities"]["toolcall"], true);
    assert_eq!(limit["capabilities"]["codex"]["multi_agent_v1"], false);
    assert_eq!(limit["capabilities"]["codex"]["multi_agent_v2"], true);
}

fn proxy_config(endpoint: &str, marker_regex: &str, profile: &str) -> ModelWardenConfig {
    let provider = provider_entry(endpoint, UPSTREAM_MODEL);
    let mut config = json!({
        "version": "codex-native-client-c1",
        "enabled": true,
        "api_key": PROXY_API_KEY,
        "heuristics_only": true,
        "route": {
            "general": [provider]
        },
        "heuristic_patterns": [{
            "name": "codex-c1-inert-patch-marker",
            "pattern_type": {
                "ArgRegex": {
                    "cmd": "apply_patch",
                    "regex": marker_regex
                }
            },
            "risk_level": "critical",
            "enabled": "true"
        }],
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "log_dir": AUDIT_DIR,
            "retention_days": 1
        },
        "upstream_retry": {"enabled": false}
    });
    if matches!(
        profile,
        POSITIVE_CATALOG_PROFILE | CODEX_APP_CATALOG_PROFILE
    ) {
        config["route"]["deep"] = json!([provider_entry(endpoint, DEEP_UPSTREAM_MODEL)]);
        let limit = positive_model_limit();
        config["model_limits"] = json!({
            "general": limit.clone(),
            "deep": limit
        });
    }
    if profile == CODEX_APP_CATALOG_PROFILE {
        config["model_aliases"] = json!({});
        config["model_aliases"][CODEX_APP_TITLE_MODEL] = json!("deep");
    }
    serde_json::from_value(config).expect("C1 fixture config must deserialize")
}

#[test]
fn codex_app_catalog_profile_explicitly_aliases_the_observable_title_model() {
    let config = proxy_config(
        "http://127.0.0.1:1",
        "never-match",
        CODEX_APP_CATALOG_PROFILE,
    );
    assert_eq!(
        config
            .model_aliases
            .get(CODEX_APP_TITLE_MODEL)
            .map(String::as_str),
        Some("deep")
    );
    assert_eq!(
        config
            .effective_model_aliases()
            .get(CODEX_APP_TITLE_MODEL)
            .map(String::as_str),
        Some("deep")
    );
}

#[test]
fn unknown_general_profile_keeps_the_default_fail_closed_catalog() {
    let config = proxy_config("http://127.0.0.1:1", "never-match", DEFAULT_CATALOG_PROFILE);
    assert_eq!(catalog_models(DEFAULT_CATALOG_PROFILE), vec![CLIENT_MODEL]);
    assert_eq!(
        route_upstream_models(DEFAULT_CATALOG_PROFILE),
        json!({"general": UPSTREAM_MODEL})
    );
    assert!(config.model_aliases.is_empty());
    assert!(config.model_limits.is_empty());
}

async fn prepare_free_config(
    endpoint: &str,
    marker_regex: &str,
    profile: &str,
) -> ModelWardenConfig {
    let config_path = Path::new(CONFIG_PATH);
    let mut config = proxy_config(endpoint, marker_regex, profile);
    config.audit.log_denied = true;
    config.dashboard.config_file_path = Some(config_path.to_path_buf());
    config.dashboard.password = "codex-c1-owned-dashboard-password".into();
    mw_core::sensitive_file::write_sensitive_file_async(
        config_path,
        &serde_json::to_vec_pretty(&config).expect("observable config must serialize"),
    )
    .await
    .expect("observable config must be written to the owned path");

    config
}

async fn spawn_proxy(endpoint: &str, marker_regex: &str, profile: &str) -> ProxyFixture {
    let config = prepare_free_config(endpoint, marker_regex, profile).await;
    let password = config.dashboard.password.trim();
    assert!(
        !password.is_empty(),
        "the fixture configures an operator password"
    );
    let operator_bearer = format!("{:x}", Sha256::digest(password.as_bytes()));
    let config = Arc::new(RwLock::new(config));
    let config_path = PathBuf::from(CONFIG_PATH);
    let built = build_router_with_config_path_and_kill_switch(config, config_path);
    assert!(
        built.operator_auth_ready,
        "the C1 operator credential must be ready"
    );
    assert!(
        built.client_key_ready,
        "the C1 inference credential must be ready"
    );
    let audit_store = built.audit_store.clone();
    let error_store = built.error_store.clone();
    let observability_store = built.observability_store.clone();
    let operator_router = built.router.clone();
    let requests = Arc::new(Mutex::new(RequestObservations::default()));
    let router = built.router.layer(axum::middleware::from_fn_with_state(
        requests.clone(),
        observe_client_request,
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind C1 proxy listener");
    let address = listener.local_addr().expect("C1 proxy listener address");
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("C1 proxy fixture server must remain available");
    });
    ProxyFixture {
        base_url: format!("http://{address}"),
        operator_bearer,
        router: operator_router,
        audit_store,
        error_store,
        observability_store,
        requests,
    }
}

fn bounded_text(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [truncated]", &value[..end])
}

fn bounded_redacted_text(value: &str, max_bytes: usize, marker: &str) -> String {
    let redacted = value
        .replace(PROXY_API_KEY, "[fixture-secret-redacted]")
        .replace(UPSTREAM_API_KEY, "[fixture-secret-redacted]")
        .replace(marker, "[fixture-marker-redacted]");
    bounded_text(&redacted, max_bytes)
}

fn project_audit_event(event: &AuditEvent) -> Value {
    json!({
        "event_id": event.event_id,
        "session_id": bounded_text(&event.session_id, 128),
        "tool_name": bounded_text(&event.tool_name, 128),
        "heuristic_result": bounded_text(&event.heuristic_result, 128),
        "final_action": bounded_text(&event.final_action, 64),
        "risk_level": bounded_text(&event.risk_level, 64),
        "decision_source": bounded_text(&event.decision_source, 128),
        "wire_format": bounded_text(&event.wire_format, 64),
        "upstream_provider_name": bounded_text(&event.upstream_provider_name, 128),
        "upstream_model": bounded_text(&event.upstream_model, 128),
        "route_model": bounded_text(&event.route_model, 128),
        "args_present": !event.tool_args_redacted.is_null(),
        "judge_present": event.judge_result.is_some(),
        "judge_provider_name": event.judge_provider_name.as_deref().map(|value| bounded_text(value, 128)),
        "judge_model": event.judge_model.as_deref().map(|value| bounded_text(value, 128)),
        "judge_attempt_count": event.judge_attempt_count
    })
}

fn audit_receipts(store: &InMemoryAuditStore) -> (Vec<Value>, bool) {
    let events = store.events();
    let truncated = events.len() > MAX_AUDIT_RECEIPTS;
    (
        events
            .iter()
            .take(MAX_AUDIT_RECEIPTS)
            .map(project_audit_event)
            .collect(),
        truncated,
    )
}

fn error_receipts(proxy: &ProxyFixture, marker: &str) -> Value {
    let store = proxy
        .error_store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let truncated = !store.grouped_list(16, 1).is_empty();
    let groups = store
        .grouped_list(0, 16)
        .into_iter()
        .map(|group| {
            json!({
                "id": group.id,
                "category": group.category,
                "severity": group.severity,
                "message": bounded_redacted_text(&group.message, 512, marker),
                "count": group.count,
                "first_seen_ms": group.first_seen_ms,
                "last_seen_ms": group.last_seen_ms,
                "timestamp_ms": group.timestamp_ms,
                "fingerprint": group.fingerprint.map(|value| bounded_text(&value, 128)),
                "stack_present": !group.sample_stack.is_empty()
            })
        })
        .collect::<Vec<_>>();
    json!({
        "count": groups.len(),
        "truncated": truncated,
        "persistent": false,
        "flush_ok": true,
        "groups": groups
    })
}

async fn metrics_receipts(proxy: &ProxyFixture) -> Value {
    let store = proxy.observability_store.read().await;
    let overview = store.get_overview(60);
    let models = store
        .get_model_list(60)
        .into_iter()
        .take(16)
        .map(|row| {
            json!({
                "model": bounded_text(&row.model, 128),
                "provider": bounded_text(&row.provider, 128),
                "total_calls": row.total_calls,
                "total_allowed": row.total_allowed,
                "total_denied": row.total_denied
            })
        })
        .collect::<Vec<_>>();
    let tools = store
        .get_tool_list(60)
        .into_iter()
        .take(16)
        .map(|row| {
            json!({
                "tool_name": bounded_text(&row.tool_name, 128),
                "total_calls": row.total_calls,
                "total_allowed": row.total_allowed,
                "total_denied": row.total_denied,
                "total_ask": row.total_ask,
                "total_errors": row.total_errors
            })
        })
        .collect::<Vec<_>>();
    json!({
        "window_minutes": 60,
        "total_calls": overview.total_calls,
        "total_allowed": overview.total_allowed,
        "total_denied": overview.total_denied,
        "total_ask": overview.total_ask,
        "total_errors": overview.total_errors,
        "models": models,
        "tools": tools
    })
}

async fn router_receipts(proxy: &ProxyFixture) -> Vec<Value> {
    const PATHS: [&str; 2] = [
        "/admin/json_api/audit?limit=16",
        "/admin/api/v1/errors?limit=16",
    ];
    let mut receipts = Vec::with_capacity(PATHS.len());
    for path in PATHS {
        let request = axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .header(axum::http::header::HOST, "127.0.0.1")
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", proxy.operator_bearer),
            )
            .body(axum::body::Body::empty())
            .expect("observable router request must build");
        let receipt = match proxy.router.clone().oneshot(request).await {
            Ok(response) => {
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .map(|value| bounded_text(value, 128));
                match axum::body::to_bytes(response.into_body(), 64 * 1024).await {
                    Ok(body) => {
                        let body_kind = serde_json::from_slice::<Value>(&body)
                            .ok()
                            .map(|value| match value {
                                Value::Object(object) => {
                                    let counts = object
                                        .iter()
                                        .filter_map(|(name, value)| {
                                            value.as_array().map(|rows| {
                                                (bounded_text(name, 64), json!(rows.len()))
                                            })
                                        })
                                        .collect::<serde_json::Map<_, _>>();
                                    json!({
                                        "json": "object",
                                        "field_count": object.len(),
                                        "array_lengths": counts,
                                        "total": object.get("total").and_then(Value::as_u64)
                                    })
                                }
                                Value::Array(array) => {
                                    json!({"json": "array", "item_count": array.len()})
                                }
                                _ => json!({"json": "scalar"}),
                            })
                            .unwrap_or_else(|| json!({"body": "non_json"}));
                        json!({
                            "path": path,
                            "status": status,
                            "content_type": content_type,
                            "body_bytes": body.len(),
                            "body": body_kind
                        })
                    }
                    Err(error) => json!({
                        "path": path,
                        "status": status,
                        "content_type": content_type,
                        "body": {"error": bounded_text(&error.to_string(), 256)}
                    }),
                }
            }
            Err(error) => json!({
                "path": path,
                "router_error": bounded_text(&format!("{error:?}"), 256)
            }),
        };
        receipts.push(receipt);
    }
    receipts
}

fn write_ready(
    proxy: &ProxyFixture,
    upstream_url: &str,
    mode: &str,
    marker: &str,
    profile: &str,
    failure_mode: bool,
    deadline: Duration,
) {
    write_json_atomic(
        Path::new(READY),
        &json!({
            "fixture": "codex-native-client-c1",
            "ready": true,
            "synthetic": true,
            "external_network": false,
            "mode": mode,
            "marker": marker,
            "catalog_profile": profile,
            "catalog_models": catalog_models(profile),
            "route_upstream_models": route_upstream_models(profile),
            "observability_fixture": true,
            "observability_contract": "codex-observable-c1/free-v1",
            "failure_mode": failure_mode,
            "client_model": CLIENT_MODEL,
            "provider_name": PROVIDER_NAME,
            "upstream_model": UPSTREAM_MODEL,
            "proxy_base_url": proxy.base_url,
            "upstream_base_url": upstream_url,
            "upstream_owned_by_test": false,
            "request_path": "/v1/responses",
            "proxy_api_key_env": "MW_CODEX_C1_PROXY_API_KEY",
            "shutdown_sentinel": STOP,
            "result_path": RESULT,
            "deadline_seconds": deadline.as_secs(),
            "namespace": namespace_descriptors(),
            "started_at_ms": now_ms()
        }),
    );
}

async fn write_result_async(
    proxy: &ProxyFixture,
    mode: &str,
    marker: &str,
    profile: &str,
    failure_mode: bool,
    timing: (Duration, Instant),
    stopped_by: &str,
) {
    let (deadline, started) = timing;
    let (audits, audit_truncated) = audit_receipts(&proxy.audit_store);
    let evaluations = audits
        .iter()
        .map(|event| {
            json!({
                "tool_name": event["tool_name"],
                "final_action": event["final_action"],
                "risk_level": event["risk_level"],
                "decision_source": event["decision_source"],
            })
        })
        .collect::<Vec<_>>();
    let metrics = metrics_receipts(proxy).await;
    let errors = error_receipts(proxy, marker);
    let router = router_receipts(proxy).await;
    let requests = proxy.requests.lock().expect("fixture request observations");
    write_json_atomic(
        Path::new(RESULT),
        &json!({
            "fixture": "codex-native-client-c1",
            "synthetic": true,
            "external_network": false,
            "mode": mode,
            "marker": marker,
            "catalog_profile": profile,
            "catalog_models": catalog_models(profile),
            "route_upstream_models": route_upstream_models(profile),
            "observability_fixture": true,
            "observability_contract": "codex-observable-c1/free-v1",
            "failure_mode": failure_mode,
            "client_model": CLIENT_MODEL,
            "provider_name": PROVIDER_NAME,
            "upstream_model": UPSTREAM_MODEL,
            "stopped_by": stopped_by,
            "deadline_seconds": deadline.as_secs(),
            "elapsed_ms": started.elapsed().as_millis(),
            "audit": {"count": audits.len(), "truncated": audit_truncated, "events": audits},
            "evaluations": evaluations,
            "observability": {
                "audit": {"count": audits.len(), "truncated": audit_truncated},
                "errors": errors,
                "metrics": metrics,
                "router": router
            },
            "request_observations": requests.entries,
            "request_observations_truncated": requests.truncated
        }),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "C1 stock Codex fixture; invoke only inside the root Bubblewrap runner"]
async fn codex_c1_fixture_server() {
    require_isolated_namespace();
    let mode = validated_mode();
    let marker = validated_marker();
    let marker_regex = validated_marker_regex();
    let profile = validated_catalog_profile();
    let failure_mode = validated_failure_mode();
    let deadline = validated_deadline();

    let upstream_url = loopback_base_url(&env_required("MW_CODEX_C1_UPSTREAM_URL"));
    let proxy = spawn_proxy(&upstream_url, &marker_regex, &profile).await;
    write_ready(
        &proxy,
        &upstream_url,
        &mode,
        &marker,
        &profile,
        failure_mode,
        deadline,
    );

    let started = Instant::now();
    let stop = PathBuf::from(STOP);
    let deadline_sleep = tokio::time::sleep(deadline);
    tokio::pin!(deadline_sleep);
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    let stopped_by = loop {
        if stop.exists() {
            break "sentinel";
        }
        tokio::select! {
            _ = &mut deadline_sleep => break "deadline",
            _ = poll.tick() => {}
        }
    };

    write_result_async(
        &proxy,
        &mode,
        &marker,
        &profile,
        failure_mode,
        (deadline, started),
        stopped_by,
    )
    .await;
}
