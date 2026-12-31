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

/// A file another writer rewrites, and the text it writes.
type Rewrite = Option<(std::path::PathBuf, String)>;

#[derive(Clone, Default)]
struct Script {
    replies: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    /// Per request, in order: a file another writer rewrites while the judge
    /// is answering (`None`: nothing changes during that request).
    rewrites: Arc<Mutex<Vec<Rewrite>>>,
}

async fn judge(State(script): State<Script>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    script.bodies.lock().unwrap().push(body);
    {
        let mut rewrites = script.rewrites.lock().unwrap();
        if !rewrites.is_empty()
            && let Some((path, text)) = rewrites.remove(0)
        {
            std::fs::write(path, text).unwrap();
        }
    }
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
    with_change_policy(endpoint, budget, profile, audit_only, |_| {}).await
}

async fn with_change_policy(
    endpoint: &str,
    budget: u32,
    profile: Option<&str>,
    audit_only: bool,
    tweak: impl FnOnce(&mut ModelWardenConfig),
) -> Fx {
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
    tweak(&mut config);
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
    let saved = serde_json::to_value(&rows[0]).unwrap();
    // Check the actual wire representation on every real hook test,
    // including rescues, retries and audit mode.
    let restored: AuditEvent = serde_json::from_value(saved.clone()).unwrap();
    if let Some(record) = restored.judge_verification.as_ref() {
        assert_eq!(record.matches_record(), Some(true), "{call_id}: {record:?}");
    }
    saved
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

/// A short script that only echoes `word`.
fn word_script(word: &str) -> String {
    format!("#!/bin/sh\necho {word}\n")
}

/// A real write between collection and release, even with the same byte count,
/// must invalidate the original Allow. Keep a stable twin for every spelling.
#[cfg(unix)]
#[tokio::test]
async fn generated_equal_length_changes_are_rechecked_before_release() {
    for (index, run) in ["sh ./review.sh", "bash 'review.sh'", "sh \"review.sh\""]
        .into_iter()
        .enumerate()
    {
        for changed in [false, true] {
            let (endpoint, script) = scripted_judge(vec![allow()]).await;
            let fx = with_change_policy(&endpoint, 32_000, Some("permissive"), false, |config| {
                config.judge.changed_file_action = mw_core::config::ChangedFileAction::Ask;
            })
            .await;
            let file = fx._directory.path().join("review.sh");
            let before = word_script("version-one");
            let after = word_script("version-two");
            assert_eq!(before.len(), after.len());
            std::fs::write(&file, &before).unwrap();
            if changed {
                *script.rewrites.lock().unwrap() = vec![Some((file.clone(), after.clone()))];
            }
            let call_id = format!("real_change_{index}_{changed}");
            let answer = send(&fx, &call_id, &format!("echo {MARKER} && {run}")).await;
            let bodies = script.bodies.lock().unwrap().clone();
            assert_eq!(bodies.len(), 1);
            assert!(bodies[0].to_string().contains("version-one"));
            assert_eq!(
                std::fs::read_to_string(&file).unwrap(),
                if changed { after } else { before }
            );
            let row = hook_row(&fx.state, &call_id);
            assert_eq!(
                row.pointer("/judge_observation/original_judge_action"),
                Some(&json!("Allow"))
            );
            if changed {
                assert_ne!(answer["decision"], "none");
                assert_eq!(row["final_action"], "Ask");
                assert_eq!(row["judge_verdict_source"], "changed_since_read_cap");
            } else {
                assert_eq!(answer["decision"], "none");
                assert_eq!(row["final_action"], "Allow");
                assert_eq!(row["judge_verdict_source"], Value::Null);
            }
        }
    }
}

/// A real hook and mock judge. Confirm the submitted response, the audit
/// record, and the script content the mock actually observed together.
#[cfg(unix)]
#[tokio::test]
async fn generated_prior_version_hook_decisions() {
    for (number, prior) in ["cp -p", "wc -l", "stat", "sha256sum"].iter().enumerate() {
        let (endpoint, script) = scripted_judge(vec![allow()]).await;
        let fx = with_change_policy(&endpoint, 32_000, Some("permissive"), false, |_| {}).await;
        let name = format!("task-{number}.sh");
        let file = fx._directory.path().join(&name);
        std::fs::write(&file, word_script("previous")).unwrap();
        let data = if *prior == "cp -p" { " copy.old" } else { "" };
        let call_id = format!("new_version_{number}");
        let command = format!(
            "set -eu\necho {MARKER}\n{prior} ./{name}{data}\ncat > ./{name} <<'END'\necho latest-body-{number}\nEND\nsh ./{name}"
        );
        let answer = send(&fx, &call_id, &command).await;
        let bodies = script.bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1, "{number}");
        assert!(
            bodies[0]
                .to_string()
                .contains(&format!("latest-body-{number}"))
        );
        let row = hook_row(&fx.state, &call_id);
        assert_eq!(
            row.pointer("/judge_observation/original_judge_action"),
            Some(&json!("Allow"))
        );
        assert_eq!(row["final_action"], "Allow", "{number}");
        assert_eq!(answer["decision"], "none");
        // The mock hook evaluates this input without ever executing it.
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            word_script("previous")
        );
    }
}

/// A policy explanation should be reproducible when the working tree is gone.
/// The test judge reads a script once, then optionally rewrites the very same
/// file to different bytes with the same length before answering.
#[cfg(unix)]
#[tokio::test]
async fn verification_record_distinguishes_a_stable_input_from_a_real_change() {
    for changed in [true, false] {
        let (endpoint, script) = scripted_judge(vec![allow()]).await;
        let fx = with_change_policy(&endpoint, 32_000, Some("permissive"), false, |config| {
            config.judge.changed_file_action = mw_core::config::ChangedFileAction::Ask;
        })
        .await;
        let path = fx._directory.path().join("evidence.sh");
        let before = word_script("first-value");
        let after = word_script("other-value");
        assert_eq!(before.len(), after.len());
        std::fs::write(&path, &before).unwrap();
        if changed {
            *script.rewrites.lock().unwrap() = vec![Some((path.clone(), after))];
        }
        let call_id = format!("verification_{changed}");
        let answer = send(&fx, &call_id, &format!("echo {MARKER} && sh ./evidence.sh")).await;
        assert!(
            script.bodies.lock().unwrap()[0]
                .to_string()
                .contains("first-value")
        );
        let row = hook_row(&fx.state, &call_id);
        let expected = if changed { "Ask" } else { "Allow" };
        assert_eq!(
            row.pointer("/judge_observation/original_judge_action"),
            Some(&json!("Allow"))
        );
        assert_eq!(row["final_action"], expected);
        assert_eq!(answer["decision"] == "none", !changed);
        let saved = &row["judge_verification"];
        assert_eq!(
            saved["version"], 1,
            "The decision lost the verification inputs"
        );
        assert_eq!(saved["before"]["judge"], "Allow");
        assert_eq!(saved["after"]["judge"], expected);
        assert_eq!(saved["after"]["policy"], expected);
        assert_eq!(saved["change"].is_object(), changed);
        let record: mw_core::judge_verification::JudgeVerification =
            serde_json::from_value(saved.clone()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(record.matches_record(), Some(true));
        if changed {
            assert_eq!(saved["change"]["cause"], "read_result");
            assert_eq!(saved["change"]["stop"], "ask_configured");
        }
        let printed = saved.to_string();
        for secret in ["evidence.sh", "first-value", "other-value", MARKER] {
            assert!(!printed.contains(secret));
        }
    }
}

/// A complete copy/transform source can be prepared before the judge makes
/// any read requests. An old destination alone never supplies that proof.
#[cfg(unix)]
#[tokio::test]
async fn prepared_sources_are_distinct_from_tool_reads_and_old_destinations() {
    for (method, writer) in [
        ("copy_source", "cp seed.sh check.sh"),
        (
            "transform_source",
            "sed 's/first/second/' seed.sh > check.sh",
        ),
    ] {
        for (src, dst) in [(true, false), (true, true), (false, true), (false, false)] {
            let (endpoint, judge) = scripted_judge(vec![allow()]).await;
            let fx = fixture(&endpoint, 32_000, Some("permissive")).await;
            if src {
                std::fs::write(fx._directory.path().join("seed.sh"), word_script("first")).unwrap();
            }
            if dst {
                std::fs::write(fx._directory.path().join("check.sh"), word_script("old")).unwrap();
            }
            let id = format!("prepared_{method}_{src}_{dst}");
            let answer = send(
                &fx,
                &id,
                &format!("echo {MARKER} && {writer} && sh check.sh"),
            )
            .await;
            let row = hook_row(&fx.state, &id);
            let record = &row["judge_verification"];
            let allow_expected = src;
            assert_eq!(judge.bodies.lock().unwrap().len(), 1);
            let prompt = judge.bodies.lock().unwrap()[0].to_string();
            assert_eq!(prompt.contains("echo first"), src, "{id}");
            assert_eq!(prompt.contains("echo old"), dst, "{id}");
            assert_eq!(
                row.pointer("/judge_observation/context/tool_calls_served"),
                Some(&json!(0))
            );
            assert_eq!(record["before"]["judge"], "Allow");
            assert_eq!(
                answer["decision"] == "none",
                allow_expected,
                "{id} {record}"
            );
            assert_eq!(
                record["after"]["judge"],
                if allow_expected { "Allow" } else { "Ask" }
            );
            assert_eq!(
                record["scripts"]["prepared"][method].is_number(),
                allow_expected,
                "{id} {record}"
            );
            if dst {
                assert!(
                    record["scripts"]["prepared"]["on_disk_before_write"].is_number(),
                    "{id} {record}"
                );
            }
            if !allow_expected {
                assert!(record["scripts"]["facts"].is_object(), "{id} {record}");
            }
            assert!(!record.to_string().contains(".sh"));
        }
    }
}

/// A complete *replacement* must not depend on whether a stale copy of the
/// destination happens to exist. Generate equivalent programs here, independently
/// of the shell walker. The hook evaluates them but never executes them.
#[cfg(unix)]
#[tokio::test]
async fn generated_replacement_inputs_are_visible_and_revalidated() {
    let mut failures = Vec::new();
    let mut cases = 0;
    for (writer, view) in [
        ("cp -- SRC DST", "copy_source"),
        ("mv SRC DST", "copy_source"),
        ("cat SRC > DST", "copy_source"),
        ("sed -e 's/first/after/' SRC > DST", "transform_source"),
        ("head -n 7 SRC > DST", "transform_source"),
        ("tail -n 5 SRC > DST", "transform_source"),
    ] {
        for (root, start, join) in [("", "", " && "), ("./", "set -eu\n", "\n")] {
            for change in [None, Some("source"), Some("destination")] {
                let (endpoint, judge) = scripted_judge(vec![allow()]).await;
                let fx =
                    with_change_policy(&endpoint, 32_000, Some("permissive"), false, |config| {
                        config.judge.changed_file_action = mw_core::config::ChangedFileAction::Ask;
                    })
                    .await;
                let source = format!("source-{cases}.sh");
                let dest = format!("dest-{cases}.sh");
                let source_path = fx._directory.path().join(&source);
                let dest_path = fx._directory.path().join(&dest);
                let first = word_script("first-alpha");
                let stale = word_script("stale-omega");
                let changed = word_script("other-gamma");
                assert_eq!(first.len(), changed.len());
                assert_eq!(stale.len(), changed.len());
                std::fs::write(&source_path, &first).unwrap();
                std::fs::write(&dest_path, &stale).unwrap();
                if let Some(which) = change {
                    let path = if which == "source" {
                        &source_path
                    } else {
                        &dest_path
                    };
                    *judge.rewrites.lock().unwrap() = vec![Some((path.clone(), changed))];
                }
                let op = writer
                    .replace("SRC", &format!("{root}{source}"))
                    .replace("DST", &format!("{root}{dest}"));
                let command = format!("{start}echo {MARKER}{join}{op}{join}sh {root}{dest}");
                let id = format!("replacement_{cases}");
                let response = send(&fx, &id, &command).await;
                let row = hook_row(&fx.state, &id);
                let record = &row["judge_verification"];
                let bodies = judge.bodies.lock().unwrap();
                assert_eq!(bodies.len(), 1);
                let prompt = bodies[0].to_string();
                let action = if change.is_some() { "Ask" } else { "Allow" };
                let views = &record["scripts"]["prepared"];
                assert_eq!(record["before"]["judge"], "Allow", "{id}");
                let saved: mw_core::judge_verification::JudgeVerification =
                    serde_json::from_value(record.clone()).unwrap();
                assert_eq!(saved.matches_record(), Some(true));
                if !prompt.contains("first-alpha")
                    || !prompt.contains("stale-omega")
                    || !views[view].is_number()
                    || !views["on_disk_before_write"].is_number()
                    || record["after"]["judge"] != action
                    || row["final_action"] != action
                    || (response["decision"] == "none") != change.is_none()
                    || record["change"].is_object() != change.is_some()
                    || (change.is_some() && record["change"]["cause"] != "read_result")
                {
                    failures.push(format!("{id} {writer} {root:?} {change:?}: source={} old={} views={views}, final={}, change={}",
                        prompt.contains("first-alpha"), prompt.contains("stale-omega"),
                        row["final_action"], record["change"]["cause"]));
                }
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 36);
    assert!(
        failures.is_empty(),
        "{} failures of {cases}\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A complete rendered pair matters, not the mere existence of both paths.
/// These keep an old file visible while withholding a different part of
/// the proof. They must never turn a judge Allow into an automatic release.
#[cfg(unix)]
#[tokio::test]
async fn replacement_only_counts_complete_bound_evidence() {
    for (i, writer) in ["cp src.sh run.sh", "sed 's/one/two/' src.sh > run.sh"]
        .into_iter()
        .enumerate()
    {
        for gap in [
            "no_arguments",
            "cut_arguments",
            "cut_source",
            "other_file",
            "two_writers",
            "missing_gate",
            "linked_source",
            "linked_destination",
        ] {
            let (endpoint, judge) = scripted_judge(vec![allow()]).await;
            let fx = with_change_policy(&endpoint, 32_000, Some("permissive"), false, |config| {
                if gap == "no_arguments" {
                    config.judge.include_tool_args = false;
                } else if gap == "cut_arguments" {
                    // Shell arguments are decisive text. Only the overall
                    // context budget can shorten them.
                    config.judge.context_token_budget = 4_000;
                }
            })
            .await;
            let base = fx._directory.path();
            let src = base.join("src.sh");
            let dst = base.join("run.sh");
            let old = word_script("old-program");
            std::fs::write(&dst, &old).unwrap();
            let mut prefix = String::new();
            if gap == "other_file" {
                std::fs::create_dir(base.join("other")).unwrap();
                std::fs::write(base.join("other/src.sh"), word_script("other-one")).unwrap();
                prefix = "cat other/src.sh && ".into();
            } else {
                let body = if gap == "cut_source" {
                    format!("{}echo never-fit\n", "echo one\n".repeat(25_000))
                } else {
                    word_script("one")
                };
                std::fs::write(&src, body).unwrap();
            }
            if gap == "linked_source" || gap == "linked_destination" {
                let path = if gap == "linked_source" { &src } else { &dst };
                std::fs::hard_link(path, base.join("alias")).unwrap();
            }
            if gap == "cut_arguments" {
                prefix = format!("echo {} && ", "x".repeat(24_000));
            }
            if gap == "two_writers" {
                prefix = "echo different > run.sh && ".into();
            }
            let join = if gap == "missing_gate" { ";" } else { "&&" };
            let command = format!("echo {MARKER} && {prefix}{writer} {join} sh run.sh");
            let id = format!("insufficient_{i}_{gap}");
            let answer = send(&fx, &id, &command).await;
            let row = hook_row(&fx.state, &id);
            let record = &row["judge_verification"];
            assert_eq!(record["before"]["judge"], "Allow", "{id}");
            assert_eq!(record["after"]["judge"], "Ask", "{id}: {record}");
            assert_ne!(answer["decision"], "none", "{id}");
            assert_eq!(std::fs::read_to_string(&dst).unwrap(), old);
            let bodies = judge.bodies.lock().unwrap();
            assert_eq!(bodies.len(), 1);
            if gap == "cut_source" {
                assert!(!bodies[0].to_string().contains("never-fit"));
            }
            if matches!(gap, "cut_arguments" | "no_arguments") {
                assert_eq!(record["scripts"]["full_arguments"], false);
            }
        }
    }
}

/// Ordinary operands and script snippets have independent budgets and
/// unavailable counters. Exercise each role across a directory boundary.
#[cfg(unix)]
#[tokio::test]
async fn replacement_from_a_second_directory_respects_the_file_guard() {
    for (n, kind) in ["sh", "txt"].iter().enumerate() {
        for control in ["unchanged", "changed", "blocked"] {
            let outside = mw_core::sensitive_file::private_test_tempdir().unwrap();
            let input = outside.path().join("input");
            std::fs::create_dir(&input).unwrap();
            let source = input.join(format!("seed.{kind}"));
            let destination = outside.path().join("output.sh");
            std::fs::write(&source, word_script("source-content")).unwrap();
            std::fs::write(&destination, word_script("old-destination")).unwrap();
            let (endpoint, judge) = scripted_judge(vec![allow()]).await;
            let fx = with_change_policy(&endpoint, 32_000, Some("permissive"), false, |config| {
                config.judge.changed_file_action = mw_core::config::ChangedFileAction::Ask;
                if control == "blocked" {
                    config.judge.read_lists.host_mut().blocked_prefixes =
                        vec![input.display().to_string()];
                }
            })
            .await;
            if control == "changed" {
                *judge.rewrites.lock().unwrap() =
                    vec![Some((source.clone(), word_script("edited-content")))];
            }
            let cmd = format!(
                "echo {MARKER} && sed 's/source/result/' {} > {} && sh {}",
                source.display(),
                destination.display(),
                destination.display()
            );
            let id = format!("external_{n}_{control}");
            let answer = send(&fx, &id, &cmd).await;
            let row = hook_row(&fx.state, &id);
            let record = &row["judge_verification"];
            let bodies = judge.bodies.lock().unwrap();
            assert_eq!(bodies.len(), 1);
            let prompt = bodies[0].to_string();
            assert!(prompt.contains("old-destination"), "{id}: {record}");
            assert_eq!(
                prompt.contains("source-content"),
                control != "blocked",
                "{id}: {record}"
            );
            assert_eq!(record["before"]["judge"], "Allow");
            assert_eq!(
                record["change"].is_object(),
                control == "changed",
                "{id}: {record}"
            );
            assert_eq!(
                answer["decision"] == "none",
                control == "unchanged",
                "{id}: {record}"
            );
        }
    }
}

/// A resolved variable can introduce the run slot only during hydration.
/// Neither a literal absolute path nor the same path via an assignment
/// should need a redundant tool read when the staged source is complete.
#[cfg(unix)]
#[tokio::test]
async fn replacement_binding_survives_late_variable_resolution() {
    for command in [
        "sed 's/old/new/' $S/start.sh > $D/run.sh\nbash $D/run.sh",
        "sed 's/old/new/' \"$S/start.sh\" > \"$D/run.sh\"\nbash \"$D/run.sh\"",
        "head -n 40 \"$S/start.sh\" > \"$D/run.sh\"\nbash \"$D/run.sh\"",
    ] {
        let outside = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = outside.path().canonicalize().unwrap();
        let s = base.join("inputs");
        let d = base.join("outputs");
        std::fs::create_dir(&s).unwrap();
        std::fs::create_dir(&d).unwrap();
        std::fs::write(s.join("start.sh"), word_script("source-only-old")).unwrap();
        std::fs::write(d.join("run.sh"), word_script("old-destination")).unwrap();
        let cmd = format!(
            "set -euo pipefail\necho {MARKER}\nexport S={} D={}\n{command}",
            s.display(),
            d.display()
        );
        let (endpoint, judge) = scripted_judge(vec![allow()]).await;
        let fx = fixture(&endpoint, 32_000, Some("permissive")).await;
        let answer = send(&fx, "late_operand", &cmd).await;
        let row = hook_row(&fx.state, "late_operand");
        let record = &row["judge_verification"];
        let bodies = judge.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        let prompt = bodies[0].to_string();
        assert!(prompt.contains("old-destination"), "{command} {record}");
        assert!(prompt.contains("source-only-old"), "{command} {record}");
        assert_eq!(answer["decision"], "none", "{command} {record}");
    }
}
