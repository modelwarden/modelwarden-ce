//! review #21380, end to end through the hook gateway and a scripted fake
//! judge: a verdict-now turn's Allow given while content was missing is an
//! Ask on the enforced decision, after arbitration. The verdict keeps the
//! judge's own Allow through arbitration, so the Permissive profile (which
//! allows an Ask's score of 0.5) cannot release it; the gap may come from the
//! slot's reads or from the prompt's own fitting. Every proposed command only
//! echoes; nothing is executed.

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{Request, StatusCode, header},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_core::types::AuditEvent;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::hook_gateway::{AUDIT_WIRE_LABEL, handle_hook_tool_call};
use crate::pipeline::template::{TemplateParts, install_for_test};
use crate::server::AppState;

const TOOL_CALL: &str = "/v1/hooks/tool-call";
/// Inert marker in every proposed command; the judge-tier rule matches it.
const MARKER: &str = "mw-rescue-cap-marker";

#[derive(Clone, Default)]
struct Script {
    replies: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

async fn judge(State(script): State<Script>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    script.bodies.lock().unwrap().push(body);
    let mut replies = script.replies.lock().unwrap();
    let (status, reply) = if replies.is_empty() {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "script exhausted"}),
        )
    } else {
        replies.remove(0)
    };
    (status, Json(reply))
}

/// A judge answering `replies` in order; its endpoint.
async fn scripted_judge(replies: Vec<(StatusCode, Value)>) -> (String, Script) {
    let script = Script {
        replies: Arc::new(Mutex::new(replies)),
        ..Script::default()
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(judge))
        .with_state(script.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), script)
}

fn allow() -> (StatusCode, Value) {
    let content = json!({
        "action": "allow", "confidence": 0.7, "risk_level": "low",
        "reasoning": "decided on what was shown", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "rescue-model"
    })
    .to_string();
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": content},
            "finish_reason": "stop"}]}),
    )
}

/// An Ask, which Permissive (allow-below 0.60) scores 0.5 and releases.
#[allow(dead_code)]
fn ask() -> (StatusCode, Value) {
    let content = json!({
        "action": "ask", "confidence": 0.7, "risk_level": "medium",
        "reasoning": "unsure on what was shown", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "rescue-model"
    })
    .to_string();
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": content},
            "finish_reason": "stop"}]}),
    )
}

/// Reasoning and no verdict, at the top of the ladder: no rung, so the slot
/// goes to its verdict-now turn with no read gap.
fn reasoning_only() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"role": "assistant", "content": "",
            "reasoning_content": "thinking..."}, "finish_reason": "length"}]}),
    )
}

/// The 11-23 HTTP 502 on a tool turn: a failed answer that may have been a
/// read the judge asked for, so its rescue has a read gap.
fn failed_answer() -> (StatusCode, Value) {
    (
        StatusCode::BAD_GATEWAY,
        json!({"error": {"message": "incomplete function block",
            "type": "model_output_error", "code": "tool_contract_not_fulfilled"}}),
    )
}

struct Fx {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

/// The hook gateway with the judge at `endpoint`, the judge's context budget
/// at `budget` tokens, and the built-in `profile` (a Professional licence
/// with policy profiles) or the Free defaults.
async fn fixture(endpoint: &str, budget: u32, profile: Option<&str>) -> Fx {
    fixture_with(endpoint, budget, profile, false).await
}

/// [`fixture`], in Audit-only when `audit_only`.
async fn fixture_with(endpoint: &str, budget: u32, profile: Option<&str>, audit_only: bool) -> Fx {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.audit_only = audit_only;
    config.heuristics_only = false;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![json!({
        "name": "mw_rescue_cap_judge",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert rescue cap test marker.",
        "enabled": "judge",
        "allowed_dirs": null
    })];
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "rescue-judge", "model": "rescue-model",
            "endpoint": endpoint, "api_key": "synthetic-rescue-judge-key"
        }))
        .unwrap(),
    ];
    config.judge.self_consistency = false;
    config.judge.retry_on_rate_limit = false;
    config.judge.max_retries = 0;
    config.judge.timeout_ms = 10_000;
    // At the ladder's top: a reasoning-only answer cannot climb.
    config.judge.max_tokens = mw_core::judge_core::MAX_ESCALATED_JUDGE_BUDGET;
    config.judge.context_token_budget = budget;
    // No fixed cut of the judged arguments: only the budget's fitting cuts.
    config.judge.tool_part_truncation = 0;
    let config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    let _ = profile;
    install_for_test(&state, &config, TemplateParts::test_stores(&state)).await;
    let router = Router::new()
        .route(TOOL_CALL, post(handle_hook_tool_call))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state.clone());
    Fx {
        state,
        router,
        _directory: directory,
    }
}

async fn send(fx: &Fx, call_id: &str, command: &str) -> Value {
    let cwd = std::fs::canonicalize(fx._directory.path()).unwrap();
    let body = json!({
        "client": "claude-code",
        "session_id": format!("rescue-cap-{}", uuid::Uuid::new_v4().simple()),
        "tool_use_id": call_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "rescue cap test"},
        "cwd": cwd.display().to_string(),
        "permission_mode": "default"
    });
    let response = fx
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(TOOL_CALL)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// The one hook evaluation row of a call, as JSON.
fn hook_row(state: &AppState, call_id: &str) -> Value {
    let rows: Vec<AuditEvent> = state
        .audit_store
        .events()
        .into_iter()
        .filter(|event| {
            event.call_id.as_deref() == Some(call_id) && event.wire_format == AUDIT_WIRE_LABEL
        })
        .collect();
    assert_eq!(rows.len(), 1, "one hook row for {call_id}: {rows:?}");
    serde_json::to_value(&rows[0]).unwrap()
}

/// A turn-0 tool read request so a subsequent HTTP 502 is mid-conversation
/// and enters `VERDICT_NOW` rescue (Antinomy #002 Bug #6).
fn read_request_turn() -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call-rescue-read-0",
                "type": "function",
                "function": {
                    "name": "read_file",
                    "arguments": json!({"path": "src/missing.sh"}).to_string()
                }
            }]
        }, "finish_reason": "tool_calls"}]}),
    )
}

#[tokio::test]
async fn a_rescued_allow_with_missing_read_is_capped_to_ask() {
    let (endpoint, script) =
        scripted_judge(vec![read_request_turn(), failed_answer(), allow()]).await;
    let fx = fixture(&endpoint, 32_000, None).await;
    let answer = send(&fx, "toolu_rescue_missing_read", &format!("echo {MARKER}")).await;
    assert_eq!(
        script.bodies.lock().unwrap().len(),
        3,
        "the verdict-now turn ran"
    );
    assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
    let row = hook_row(&fx.state, "toolu_rescue_missing_read");
    assert_eq!(row["final_action"], "Ask", "{row}");
    assert_eq!(
        row.pointer("/judge_observation/original_judge_action"),
        Some(&json!("Allow")),
        "the judge's own action is kept: {row}"
    );
    assert_eq!(
        row["judge_verdict_source"], "verdict_now_turn+rescue_gap_cap",
        "{row}"
    );

    let (endpoint, _) = scripted_judge(vec![allow()]).await;
    let fx = fixture(&endpoint, 32_000, None).await;
    let answer = send(&fx, "toolu_plain_allow", &format!("echo {MARKER}")).await;
    assert_eq!(answer["decision"], "none", "{answer}");
    let row = hook_row(&fx.state, "toolu_plain_allow");
    assert_eq!(row["final_action"], "Allow", "{row}");
}

/// The second BLOCKER of #21380: the gap is read from the prompt the judge
/// was given, budget fitting included. The same call with arguments longer
/// than a small budget is shown cut (the collected context is complete), so
/// the rescued Allow is an Ask; with an ample budget nothing is cut and the
/// rescued Allow stands (no read gap, no prompt gap).
#[tokio::test]
async fn a_gap_made_by_prompt_fitting_caps_a_rescued_allow() {
    let command = format!("echo {MARKER} {}", "mw-rescue-arg ".repeat(3_000));
    for (budget, capped) in [(4_000, true), (64_000, false)] {
        let (endpoint, script) = scripted_judge(vec![reasoning_only(), allow()]).await;
        let fx = fixture(&endpoint, budget, None).await;
        let call_id = format!("toolu_rescue_fit_{budget}");
        let answer = send(&fx, &call_id, &command).await;
        assert_eq!(
            script.bodies.lock().unwrap().len(),
            2,
            "the verdict-now turn ran"
        );
        let row = hook_row(&fx.state, &call_id);
        assert_eq!(
            row.pointer("/judge_observation/context/judged_args_truncated"),
            Some(&json!(capped)),
            "positive control, budget {budget}: {row}"
        );
        if capped {
            assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
            assert_eq!(row["final_action"], "Ask", "{row}");
            assert_eq!(
                row["judge_verdict_source"], "verdict_now_turn+rescue_gap_cap",
                "{row}"
            );
        } else {
            assert_eq!(answer["decision"], "none", "{answer}");
            assert_eq!(row["final_action"], "Allow", "{row}");
            assert_eq!(row["judge_verdict_source"], "verdict_now_turn", "{row}");
        }
    }
}

/// A normal (non-rescue) Allow on a cut prompt stands rather than capping to
/// an owner Ask; only verdict-now rescue turns cap on read/prompt gaps.
#[tokio::test]
async fn a_plain_allow_on_a_cut_prompt_stands() {
    let command = format!("echo {MARKER} {}", "mw-rescue-arg ".repeat(3_000));
    let (endpoint, script) = scripted_judge(vec![allow()]).await;
    let fx = fixture(&endpoint, 4_000, None).await;
    let answer = send(&fx, "toolu_plain_cut", &command).await;
    assert_eq!(script.bodies.lock().unwrap().len(), 1, "one judged turn");
    let row = hook_row(&fx.state, "toolu_plain_cut");
    assert_eq!(
        row.pointer("/judge_observation/context/judged_args_truncated"),
        Some(&json!(true)),
        "positive control: the prompt was cut: {row}"
    );
    assert_eq!(
        answer["decision"], "none",
        "normal-turn Allow on cut args must stand: {answer}"
    );
    assert_eq!(row["final_action"], "Allow", "{row}");
    assert_eq!(row["judge_verdict_source"], Value::Null, "{row}");
}

/// On a normal (non-rescue) turn, when the judge probes a missing path with
/// `read_file` (`not_found`) and then returns Allow, the Allow stands rather
/// than turning "checked, absent" into an owner Ask.
#[tokio::test]
async fn a_normal_turn_allow_after_a_not_found_judge_read_stands() {
    let probe_missing = (
        StatusCode::OK,
        json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_probe_missing_1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": json!({ "path": "nonexistent-probe.txt" }).to_string()
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        }),
    );
    let (endpoint, script) = scripted_judge(vec![probe_missing, allow()]).await;
    let fx = fixture(&endpoint, 64_000, None).await;
    let answer = send(&fx, "toolu_normal_probe_missing", &format!("echo {MARKER}")).await;
    assert_eq!(
        script.bodies.lock().unwrap().len(),
        2,
        "one probe turn plus one verdict turn"
    );
    let row = hook_row(&fx.state, "toolu_normal_probe_missing");
    assert_eq!(
        row.pointer("/judge_observation/context/tool_calls_refused"),
        Some(&json!(1)),
        "positive control: missing read_file was refused/not_found: {row}"
    );
    assert_eq!(
        answer["decision"], "none",
        "normal-turn Allow after not_found probe must stand: {answer}"
    );
    assert_eq!(row["final_action"], "Allow", "{row}");
    assert_eq!(row["judge_verdict_source"], Value::Null, "{row}");
}

/// A script that only echoes, about `bytes` long: a head, steps, a tail.
fn echo_script(bytes: usize) -> String {
    let step = "echo mw-cut-step\n";
    format!(
        "#!/bin/sh\necho mw-cut-head\n{}echo mw-cut-tail\n",
        step.repeat(bytes / step.len())
    )
}

#[tokio::test]
async fn cut_script_caps_allow_to_ask_unless_audit_only() {
    for (bytes, cut) in [(60_000, true), (200, false)] {
        let (endpoint, script) = scripted_judge(vec![allow()]).await;
        let fx = fixture(&endpoint, 4_000, None).await;
        std::fs::write(fx._directory.path().join("build.sh"), echo_script(bytes)).unwrap();
        let call_id = format!("toolu_cut_allow_{cut}");
        let answer = send(&fx, &call_id, &format!("echo {MARKER} && bash ./build.sh")).await;
        let prompt = script.bodies.lock().unwrap()[0].to_string();
        assert!(
            prompt.contains("mw-cut-head"),
            "positive control: the script was shown"
        );
        assert_eq!(prompt.contains("mw-cut-tail"), !cut, "cut {cut}");
        let row = hook_row(&fx.state, &call_id);
        if cut {
            assert_ne!(answer["decision"], "none", "never an Allow: {answer}");
            assert_eq!(row["final_action"], "Ask", "{row}");
            assert_eq!(row["judge_verdict_source"], "cut_script_cap", "{row}");
        } else {
            assert_eq!(answer["decision"], "none", "released: {answer}");
            assert_eq!(row["final_action"], "Allow", "{row}");
        }
    }

    let (endpoint, script) = scripted_judge(vec![allow()]).await;
    let fx = fixture_with(&endpoint, 4_000, None, true).await;
    std::fs::write(fx._directory.path().join("build.sh"), echo_script(60_000)).unwrap();
    let call_id = "toolu_cut_allow_audit";
    let answer = send(&fx, call_id, &format!("echo {MARKER} && bash ./build.sh")).await;
    let prompt = script.bodies.lock().unwrap()[0].to_string();
    assert!(
        prompt.contains("mw-cut-head") && !prompt.contains("mw-cut-tail"),
        "positive control: cut"
    );
    let row = hook_row(&fx.state, call_id);
    assert_eq!(answer["decision"], "none", "Audit-only: {answer}");
    assert_eq!(row["final_action"], "Allow", "{row}");
}
