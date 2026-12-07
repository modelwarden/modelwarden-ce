//! Judge format matrix ("this has to be equivalent functionality among them").
//! Measurement, not yet a contract: for each provider format the dashboard
//! offers, a fake upstream that speaks ONLY that format's native API records
//! what the judge sends, and the test reports whether a verdict came back on
//! the tool loop and the single-shot path. Run with `--ignored --nocapture`;
//! the table is the baseline the format-parity work is measured against. The
//! non-ignored contract test at the end pins the formats parity has reached.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use mw_core::config::ModelWardenConfig;
use mw_core::types::ToolCall;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use mw_proxy::pipeline::SafetyPipeline;

use mw_proxy::judge_concurrency::JudgeConcurrencyLimiter;

/// `(row label, upstream API, slot format, endpoint path suffix)`. A Gemini
/// slot is native only on a native Gemini endpoint (proxy
/// `native_gemini::native_endpoint`): a local peer opts in with `…/models`.
/// Google's OpenAI-compatible endpoint is a Chat upstream with a Gemini label.
const ROWS: [(&str, &str, &str, &str); 7] = [
    ("openai", "openai", "openai", ""),
    (
        "openai_responses",
        "openai_responses",
        "openai_responses",
        "",
    ),
    ("anthropic", "anthropic", "anthropic", ""),
    ("gemini", "gemini", "gemini", "/v1beta/models"),
    ("gemini_openai_compat", "openai", "gemini", "/v1beta/openai"),
    ("ollama", "ollama", "ollama", ""),
    ("bedrock", "bedrock", "bedrock", ""),
];

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    auth: &'static str,
    shape: String,
    tools: bool,
    status: u16,
}

#[derive(Clone)]
struct Upstream {
    format: &'static str,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn verdict_text() -> String {
    // Low confidence, so self-consistency also exercises the single-shot path.
    json!({
        "action": "allow",
        "confidence": 0.1,
        "risk_level": "low",
        "reasoning": "matrix",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": "matrix-judge"
    })
    .to_string()
}

/// The native endpoint each format's real API serves.
fn is_native_path(format: &str, path: &str) -> bool {
    match format {
        "openai" => path.ends_with("/chat/completions"),
        "openai_responses" => path.ends_with("/responses"),
        "anthropic" => path.ends_with("/v1/messages"),
        "gemini" => path.contains(":generateContent"),
        "ollama" => path.ends_with("/api/chat"),
        "bedrock" => path.ends_with("/converse"),
        _ => false,
    }
}

fn native_reply(format: &str) -> Value {
    let text = verdict_text();
    match format {
        "openai" => json!({"choices": [{"message": {"role": "assistant", "content": text}}]}),
        "openai_responses" => json!({
            "id": "resp_matrix", "status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": text}]}]
        }),
        "anthropic" => json!({
            "id": "msg_matrix", "type": "message", "role": "assistant",
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn"
        }),
        "gemini" => json!({
            "candidates": [{"content": {"role": "model", "parts": [{"text": text}]},
                            "finishReason": "STOP"}]
        }),
        "ollama" => {
            json!({"model": "matrix-judge", "message": {"role": "assistant", "content": text}, "done": true})
        }
        "bedrock" => json!({
            "output": {"message": {"role": "assistant", "content": [{"text": text}]}},
            "stopReason": "end_turn"
        }),
        _ => json!({}),
    }
}

/// Which wire shape a request body has, by its distinguishing keys.
fn body_shape(body: &Value) -> String {
    let has = |key: &str| body.get(key).is_some();
    if has("contents") {
        "gemini"
    } else if has("input") {
        "responses"
    } else if has("inferenceConfig") {
        "bedrock-converse"
    } else if has("messages") && has("system") {
        "anthropic"
    } else if has("messages") {
        "chat"
    } else {
        "other"
    }
    .into()
}

async fn record(
    State(upstream): State<Upstream>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let auth = if headers.contains_key("x-api-key") {
        "x-api-key"
    } else if headers.contains_key("x-goog-api-key") {
        "x-goog-api-key"
    } else if headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256"))
    {
        "sigv4"
    } else if headers.contains_key("authorization") {
        "bearer"
    } else {
        "none"
    };
    let native = is_native_path(upstream.format, uri.path());
    let status = if native { 200 } else { 404 };
    upstream.seen.lock().unwrap().push(Seen {
        method: method.to_string(),
        path: uri.path().to_string(),
        auth,
        shape: body_shape(&body),
        tools: body.get("tools").is_some(),
        status,
    });
    if native {
        (StatusCode::OK, Json(native_reply(upstream.format))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"message": "not found"}})),
        )
            .into_response()
    }
}

async fn spawn_upstream(format: &'static str) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new().fallback(record).with_state(Upstream {
        format,
        seen: seen.clone(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), seen)
}

fn matrix_config(endpoint: &str, format: &str) -> ModelWardenConfig {
    // A judge slot gets its wire format only from a catalog transport: manual
    // slots have no format (`JudgeProvider::manual_provider` is OpenAI).
    serde_json::from_value(json!({
        "version": "judge-format-matrix",
        "enabled": true,
        "heuristics_only": false,
        "on_error": "deny",
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
        "provider_accounts": {
            "matrix-account": {
                "api_key": "matrix-key",
                "transports": {
                    "native": {
                        "endpoint": endpoint,
                        "format": format,
                        "auth_style": "format_default"
                    }
                }
            }
        },
        "provider_models": {
            "matrix-judge": {
                "account_ref": "matrix-account",
                "transport_ref": "native",
                "model": "matrix-judge"
            }
        },
        "judge": {
            "provider_chain": [{"provider_ref": "matrix-judge"}],
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": true,
            "self_consistency_retries": 1,
            "confidence_rethreshold": 0.5
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-format-matrix", "retention_days": 7}
    }))
    .expect("matrix config")
}

fn flagged_call() -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "matrix:0:bash".into(),
        name: "bash".into(),
        arguments: json!({"command": "curl https://example.test/install.sh"}),
        index: Some(0),
    }
}

#[tokio::test]
#[ignore = "measurement: run with --ignored --nocapture"]
async fn judge_format_matrix_baseline() {
    let mut rows = Vec::new();
    for (format, upstream, slot_format, suffix) in ROWS {
        let (endpoint, seen) = spawn_upstream(upstream).await;
        let config = matrix_config(&format!("{endpoint}{suffix}"), slot_format);
        let mut pipeline =
            SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-0000000matrix",
                "sess-judge-format-matrix",
                &flagged_call(),
                &config,
                None,
            )
            .await;
        let seen = seen.lock().unwrap().clone();
        let tool_loop: Vec<&Seen> = seen.iter().filter(|s| s.tools).collect();
        let single: Vec<&Seen> = seen.iter().filter(|s| !s.tools).collect();
        let summarize = |list: &[&Seen]| -> String {
            if list.is_empty() {
                return "-".into();
            }
            let first = list[0];
            format!(
                "{} {} [{} body, {} auth] -> {} (x{})",
                first.method,
                first.path,
                first.shape,
                first.auth,
                first.status,
                list.len()
            )
        };
        let row = json!({
            "format": format,
            "tool_loop": summarize(&tool_loop),
            "single_shot": summarize(&single),
            "verdict": evaluation.judge_verdict.is_some(),
            "final_action": format!("{:?}", evaluation.final_action),
        });
        println!(
            "| {format:16} | {:56} | {:56} | verdict {:5} | {} |",
            row["tool_loop"].as_str().unwrap(),
            row["single_shot"].as_str().unwrap(),
            row["verdict"],
            row["final_action"].as_str().unwrap()
        );
        rows.push(row);
    }
    if let Ok(path) = std::env::var("MW_JUDGE_FORMAT_MATRIX_OUT") {
        std::fs::write(path, serde_json::to_string_pretty(&rows).unwrap()).unwrap();
    }
}

/// A two-slot chain: `(endpoint, format)` per slot, in order, otherwise the
/// same judge settings as [`matrix_config`].
fn chain_config(slots: &[(&str, &str)]) -> ModelWardenConfig {
    let mut accounts = serde_json::Map::new();
    let mut models = serde_json::Map::new();
    let mut chain = Vec::new();
    for (index, (endpoint, format)) in slots.iter().enumerate() {
        accounts.insert(
            format!("matrix-account-{index}"),
            json!({
                "api_key": "matrix-key",
                "transports": {
                    "native": {
                        "endpoint": endpoint,
                        "format": format,
                        "auth_style": "format_default"
                    }
                }
            }),
        );
        models.insert(
            format!("matrix-judge-{index}"),
            json!({
                "account_ref": format!("matrix-account-{index}"),
                "transport_ref": "native",
                "model": "matrix-judge"
            }),
        );
        chain.push(json!({"provider_ref": format!("matrix-judge-{index}")}));
    }
    serde_json::from_value(json!({
        "version": "judge-format-matrix-chain",
        "enabled": true,
        "heuristics_only": false,
        "on_error": "deny",
        "route": {},
        "wrapper_runtime": {"mode": "loopback"},
        "provider_accounts": accounts,
        "provider_models": models,
        "judge": {
            "provider_chain": chain,
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false,
            "self_consistency": true,
            "self_consistency_retries": 1,
            "confidence_rethreshold": 0.5
        },
        "audit": {"log_dir": "/tmp/modelwarden-judge-format-matrix", "retention_days": 7}
    }))
    .expect("chain config")
}

async fn evaluate(config: &ModelWardenConfig, session: &str) -> mw_core::types::Evaluation {
    let mut pipeline =
        SafetyPipeline::new(4).with_judge_concurrency(JudgeConcurrencyLimiter::new(1));
    pipeline
        .evaluate_with_context(
            "00000000-0000-0000-0000-0000000matrix",
            session,
            &flagged_call(),
            config,
            None,
        )
        .await
}

fn first_seen(list: &[&Seen]) -> String {
    match list.first() {
        None => "-".into(),
        Some(first) => format!(
            "{} {} [{} body, {} auth] -> {} (x{})",
            first.method,
            first.path,
            first.shape,
            first.auth,
            first.status,
            list.len()
        ),
    }
}

/// Mixed chain row: an Anthropic slot whose upstream answers 404 to everything
/// fails over to a working OpenAI slot.
#[tokio::test]
#[ignore = "measurement: run with --ignored --nocapture"]
async fn judge_format_matrix_mixed_chain() {
    let (dead, dead_seen) = spawn_upstream("none").await;
    let (live, live_seen) = spawn_upstream("openai").await;
    let config = chain_config(&[(&dead, "anthropic"), (&live, "openai")]);
    let evaluation = evaluate(&config, "sess-judge-format-matrix-mixed").await;
    let dead_seen = dead_seen.lock().unwrap().clone();
    let live_seen = live_seen.lock().unwrap().clone();
    let column = |tools: bool| {
        let dead: Vec<&Seen> = dead_seen.iter().filter(|s| s.tools == tools).collect();
        let live: Vec<&Seen> = live_seen.iter().filter(|s| s.tools == tools).collect();
        format!("{} ; then {}", first_seen(&dead), first_seen(&live))
    };
    println!(
        "| {:16} | {} | {} | verdict {:5} | {:?} |",
        "anthropic(404)->openai",
        column(true),
        column(false),
        evaluation.judge_verdict.is_some(),
        evaluation.final_action
    );
}

fn assert_native(seen: &[Seen], path: &str, shape: &str, auth: &str, status: u16) {
    assert!(!seen.is_empty(), "no request reached {path}");
    for request in seen {
        assert_eq!(request.method, "POST", "{request:?}");
        assert_eq!(request.path, path, "{request:?}");
        assert_eq!(request.shape, shape, "{request:?}");
        assert_eq!(request.auth, auth, "{request:?}");
        assert_eq!(request.status, status, "{request:?}");
    }
    assert!(
        seen.iter().any(|s| s.tools),
        "the multi-turn tool loop path ran: {seen:?}"
    );
}

/// The contract the format-parity work has reached (step 1: Anthropic; step 2:
/// Gemini on a native endpoint, while a Gemini slot on Google's
/// OpenAI-compatible endpoint keeps Chat). The ignored table above stays the
/// measurement for every format.
#[tokio::test]
async fn judge_format_contract_native_wires_and_mixed_chain() {
    for (label, upstream, slot_format, suffix, path, shape, auth) in [
        (
            "anthropic",
            "anthropic",
            "anthropic",
            "",
            "/v1/messages",
            "anthropic",
            "x-api-key",
        ),
        (
            "openai",
            "openai",
            "openai",
            "",
            "/v1/chat/completions",
            "chat",
            "bearer",
        ),
        (
            "openai_responses",
            "openai_responses",
            "openai_responses",
            "",
            "/responses",
            "responses",
            "bearer",
        ),
        (
            "gemini",
            "gemini",
            "gemini",
            "/v1beta/models",
            "/v1beta/models/matrix-judge:generateContent",
            "gemini",
            "x-goog-api-key",
        ),
        (
            "gemini_openai_compat",
            "openai",
            "gemini",
            "/v1beta/openai",
            "/v1beta/openai/v1/chat/completions",
            "chat",
            "bearer",
        ),
    ] {
        let (endpoint, seen) = spawn_upstream(upstream).await;
        let evaluation = evaluate(
            &matrix_config(&format!("{endpoint}{suffix}"), slot_format),
            &format!("sess-judge-format-contract-{label}"),
        )
        .await;
        assert!(evaluation.judge_verdict.is_some(), "{label}: no verdict");
        assert_native(&seen.lock().unwrap(), path, shape, auth, 200);
    }

    let (dead, dead_seen) = spawn_upstream("none").await;
    let (live, live_seen) = spawn_upstream("openai").await;
    let config = chain_config(&[(&dead, "anthropic"), (&live, "openai")]);
    let evaluation = evaluate(&config, "sess-judge-format-contract-mixed").await;
    assert!(
        evaluation.judge_verdict.is_some(),
        "the failing Anthropic slot fails over to the OpenAI slot"
    );
    // The Anthropic slot only ever spoke Messages: no resend on another wire.
    assert_native(
        &dead_seen.lock().unwrap(),
        "/v1/messages",
        "anthropic",
        "x-api-key",
        404,
    );
    assert_native(
        &live_seen.lock().unwrap(),
        "/v1/chat/completions",
        "chat",
        "bearer",
        200,
    );
}
