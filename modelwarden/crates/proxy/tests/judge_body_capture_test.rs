//! Golden-body capture for the judge request builders.
//!
//! BEFORE the judge_core consolidation (plan judge-chain-self-healing T2/T3),
//! this test records the exact HTTP bodies each of the three judge call sites
//! emits today. The fixtures are committed; post-refactor comparison tests
//! assert the new `mw_core::judge_core` builders reproduce them byte-for-byte
//! (JSON round-trip equality).

use std::sync::{Arc, Mutex};

use axum::{Json, Router, extract::State, response::IntoResponse, routing::post};
use mw_core::config::ModelWardenConfig;
use mw_core::types::ToolCall;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use mw_proxy::pipeline::SafetyPipeline;

use mw_proxy::judge_concurrency::JudgeConcurrencyLimiter;

#[derive(Clone)]
struct CaptureState {
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn capture_handler(
    State(state): State<CaptureState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    // Low-confidence allow so self-consistency re-fires through the
    // single-shot path too.
    let content = json!({
        "action": "allow",
        "confidence": 0.1,
        "risk_level": "low",
        "reasoning": "capture",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "mock-judge"
    })
    .to_string();
    (
        axum::http::StatusCode::OK,
        Json(json!({
            "choices": [{"message": {"role": "assistant", "content": content}}]
        })),
    )
}

async fn spawn_capture_judge() -> (String, Arc<Mutex<Vec<Value>>>) {
    let state = CaptureState {
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(capture_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), requests)
}

fn capture_config(endpoint: &str) -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-body-capture",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
        "judge": {
            "provider_chain": [{
                "model": "mock-judge",
                "endpoint": endpoint,
                "api_key": "capture-key"
            }],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": true,
            "self_consistency_retries": 2,
            "confidence_rethreshold": 0.5
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-capture", "retention_days": 7}
    }))
    .expect("capture config")
}

fn flagged_call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "capture:0:bash".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.com/install.sh"}),
        index: Some(0),
    }
}

/// Canonicalize a captured body for stable fixture comparison: endpoint URLs
/// vary per run (ephemeral port) but bodies must be identical modulo nothing —
/// they contain no runtime values at all.
#[tokio::test]
async fn capture_golden_judge_bodies() {
    let (judge_url, requests) = spawn_capture_judge().await;
    let config = capture_config(&judge_url);
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));

    // Public production entry point: internally derives the config wrapper and
    // sink collector exactly like live traffic (sinks disabled by default here).
    let _ = pipeline
        .evaluate_with_context(
            "00000000-0000-0000-0000-00000000capt",
            "sess-judge-capture",
            &flagged_call(),
            &config,
            None,
        )
        .await;

    let captured = requests.lock().unwrap().clone();
    assert_eq!(
        captured.len(),
        1,
        "Community Edition runs the multi-turn judge without self-consistency retries, got {}",
        captured.len()
    );

    // Enforce-by-default golden gate: a committed fixture is asserted
    // byte-equal (JSON Value equality) on every run; writing happens only
    // for first-run bootstrap or with explicit MW_REFRESH_GOLDEN=1.
    let fixtures_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/judge_bodies");

    // First request: multi-turn loop, first turn (tools included).
    check_or_write_fixture(&fixtures_dir, "multi_turn_first_turn.json", &captured[0]).await;
}

async fn anthropic_capture_handler(
    State(state): State<CaptureState>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.requests.lock().unwrap().push(body);
    let text = json!({
        "action": "allow",
        "confidence": 0.1,
        "risk_level": "low",
        "reasoning": "capture",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "mock-judge"
    })
    .to_string();
    (
        axum::http::StatusCode::OK,
        Json(json!({
            "id": "msg_capture",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn"
        })),
    )
}

/// Judge format parity step 1: an Anthropic-format slot speaks Messages
/// natively. Pins the first tool-loop turn and the self-consistency single-shot
/// body next to the Chat goldens above.
#[tokio::test]
async fn capture_golden_anthropic_judge_bodies() {
    let state = CaptureState {
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let app = Router::new()
        .route("/v1/messages", post(anthropic_capture_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-body-capture-anthropic",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
        "provider_accounts": {
            "capture-account": {
                "api_key": "capture-key",
                "transports": {
                    "messages": {
                        "endpoint": format!("http://{addr}"),
                        "format": "anthropic",
                        "auth_style": "format_default"
                    }
                }
            }
        },
        "provider_models": {
            "capture-judge": {
                "account_ref": "capture-account",
                "transport_ref": "messages",
                "model": "mock-judge"
            }
        },
        "judge": {
            "provider_chain": [{"provider_ref": "capture-judge"}],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": true,
            "self_consistency_retries": 2,
            "confidence_rethreshold": 0.5
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-capture", "retention_days": 7}
    }))
    .expect("anthropic capture config");
    config.version = "judge-body-capture-anthropic".into();
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
    let _ = pipeline
        .evaluate_with_context(
            "00000000-0000-0000-0000-0000000capa",
            "sess-judge-capture-anthropic",
            &flagged_call(),
            &config,
            None,
        )
        .await;

    let captured = requests.lock().unwrap().clone();
    assert_eq!(
        captured.len(),
        1,
        "Community Edition runs the multi-turn Messages judge without self-consistency retries, got {}",
        captured.len()
    );
    assert!(
        captured.iter().all(|body| body.get("system").is_some()
            && body.get("max_tokens").is_some()
            && body.get("messages").is_some()),
        "every body must be a Messages body"
    );
    let fixtures_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/judge_bodies");
    check_or_write_fixture(
        &fixtures_dir,
        "anthropic_multi_turn_first_turn.json",
        &captured[0],
    )
    .await;
}

#[derive(Clone)]
struct GeminiCaptureState {
    requests: Arc<Mutex<Vec<Value>>>,
    paths: Arc<Mutex<Vec<String>>>,
}

async fn gemini_capture_handler(
    State(state): State<GeminiCaptureState>,
    uri: axum::http::Uri,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    state.paths.lock().unwrap().push(uri.path().to_string());
    state.requests.lock().unwrap().push(body);
    let text = json!({
        "action": "allow",
        "confidence": 0.1,
        "risk_level": "low",
        "reasoning": "capture",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "mock-judge"
    })
    .to_string();
    (
        axum::http::StatusCode::OK,
        Json(json!({
            "candidates": [{
                "content": {"role": "model", "parts": [{"text": text}]},
                "finishReason": "STOP"
            }],
            "modelVersion": "mock-judge"
        })),
    )
}

/// Judge format parity step 2: a Gemini-format slot on a native Gemini
/// endpoint speaks generateContent natively. Pins the first tool-loop turn and
/// the self-consistency single-shot body next to the Chat and Messages goldens
/// above.
#[tokio::test]
async fn capture_golden_gemini_judge_bodies() {
    let state = GeminiCaptureState {
        requests: Arc::new(Mutex::new(Vec::new())),
        paths: Arc::new(Mutex::new(Vec::new())),
    };
    let requests = state.requests.clone();
    let paths = state.paths.clone();
    // The resource path carries a `:`; a fallback records it instead of a
    // route pattern.
    let app = Router::new()
        .fallback(gemini_capture_handler)
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-body-capture-gemini",
        "enabled": true,
        "heuristics_only": false,
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
        "provider_accounts": {
            "capture-account": {
                "api_key": "capture-key",
                "transports": {
                    "native": {
                        "endpoint": format!("http://{addr}/v1beta/models"),
                        "format": "gemini",
                        "auth_style": "format_default"
                    }
                }
            }
        },
        "provider_models": {
            "capture-judge": {
                "account_ref": "capture-account",
                "transport_ref": "native",
                "model": "mock-judge"
            }
        },
        "judge": {
            "provider_chain": [{"provider_ref": "capture-judge"}],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": true,
            "self_consistency_retries": 2,
            "confidence_rethreshold": 0.5
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-capture", "retention_days": 7}
    }))
    .expect("gemini capture config");
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
    let _ = pipeline
        .evaluate_with_context(
            "00000000-0000-0000-0000-0000000capg",
            "sess-judge-capture-gemini",
            &flagged_call(),
            &config,
            None,
        )
        .await;

    let captured = requests.lock().unwrap().clone();
    assert_eq!(
        captured.len(),
        1,
        "Community Edition runs the multi-turn generateContent judge without self-consistency retries, got {}",
        captured.len()
    );
    assert!(
        paths
            .lock()
            .unwrap()
            .iter()
            .all(|path| path == "/v1beta/models/mock-judge:generateContent"),
        "every request must reach the native resource: {:?}",
        paths.lock().unwrap()
    );
    assert!(
        captured.iter().all(|body| body.get("contents").is_some()
            && body.get("systemInstruction").is_some()
            && body.pointer("/generationConfig/maxOutputTokens").is_some()
            && body.get("messages").is_none()),
        "every body must be a generateContent body"
    );
    let fixtures_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/judge_bodies");
    check_or_write_fixture(
        &fixtures_dir,
        "gemini_multi_turn_first_turn.json",
        &captured[0],
    )
    .await;
}

/// Enforce an individual golden body: if the committed fixture exists and
/// MW_REFRESH_GOLDEN != 1, the captured body must equal it exactly; else the
/// fixture is written (with a loud warning) so refreshing stays opt-in.
async fn check_or_write_fixture(fixtures_dir: &std::path::Path, name: &str, captured: &Value) {
    std::fs::create_dir_all(fixtures_dir).unwrap();
    let fixture_path = fixtures_dir.join(name);
    let refresh = std::env::var("MW_REFRESH_GOLDEN").is_ok_and(|value| value == "1");
    if !refresh && fixture_path.exists() {
        let committed_bytes = std::fs::read(&fixture_path)
            .unwrap_or_else(|error| panic!("cannot read committed fixture {name}: {error}"));
        let committed: Value = serde_json::from_slice(&committed_bytes).unwrap();
        assert_eq!(
            *captured, committed,
            "captured judge body drifted from committed golden fixture {name}; \
             if this drift is INTENTIONAL, rerun with MW_REFRESH_GOLDEN=1 to refresh"
        );
    } else {
        eprintln!(
            "WARNING: writing golden fixture {} ({})",
            fixture_path.display(),
            if refresh {
                "explicit refresh"
            } else {
                "first-run bootstrap"
            }
        );
        std::fs::write(&fixture_path, serde_json::to_vec_pretty(captured).unwrap()).unwrap();
    }
}
