//! A Judge slot's reasoning effort against the vocabulary its host accepts.
//!
//! The case is glm-5.3-flash as a Judge on an Ollama-style OpenAI-compatible
//! endpoint (`https://ollama.com/v1`) with an effort chosen in the dashboard.
//! The built-in profile for that model id (from the opencode zen host) is
//! low/high/max, with no off and no medium.
//!
//! Each case runs the real Judge client against a loopback fake host. The
//! host either accepts a fixed vocabulary and answers 400 in Ollama's
//! enumerating format, rejects the effort field outright, or fails for an
//! unrelated reason. Each case runs in its own child process, because learned
//! effort profiles are process-global and keyed by model id.

use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::post;
use mw_core::config::ModelWardenConfig;
use mw_core::types::{HeuristicVerdict, JudgeAction, ToolCall};
use mw_proxy::judge_client::call_judge;
use mw_proxy::judge_context::{ConversationMessage, JudgeContext};
use mw_proxy::judge_tools::run_judge_loop;
use mw_proxy::wrapper_client::LoopbackWrapper;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const MODEL: &str = "glm-5.3-flash";
const CHILD_MODE: &str = "MODELWARDEN_JUDGE_EFFORT_HOST_CHILD";
/// Ollama's own list (captured from ollama.com for kimi-k3 on 2026-08-26).
const OLLAMA_GENERIC: &[&str] = &["high", "medium", "low", "max", "none"];
/// The owner's description of glm-5.3-flash on Ollama: off, low, high.
const THREE_LEVEL: &[&str] = &["none", "low", "high"];

#[derive(Clone, Copy)]
enum Host {
    /// Accepts these effort values; any other value gets Ollama's 400.
    Vocabulary(&'static [&'static str]),
    /// Rejects the effort field itself, without listing values.
    NoEffortField,
    /// Fails every request for a reason unrelated to effort.
    Unrelated,
}

#[derive(Clone)]
struct HostState {
    host: Host,
    efforts_seen: Arc<Mutex<Vec<Option<String>>>>,
}

fn verdict_reply(responses: bool) -> (StatusCode, Value) {
    let verdict = json!({
        "action": "allow",
        "confidence": 0.9,
        "risk_level": "low",
        "reasoning": "synthetic host verdict",
        "concerns": [],
        "suggestions": [],
        "tier": "llm",
        "judge_model": MODEL
    });
    let reply = if responses {
        json!({"id": "resp-synthetic", "object": "response", "status": "completed", "output": [{
            "type": "message", "id": "msg-synthetic", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "annotations": [], "text": verdict.to_string()}]
        }]})
    } else {
        json!({"choices": [{"message": {"role": "assistant", "content": verdict.to_string()}}]})
    };
    (StatusCode::OK, reply)
}

fn error_reply(message: String) -> (StatusCode, Value) {
    (
        StatusCode::BAD_REQUEST,
        json!({"error": {"message": message, "type": "invalid_request_error"}}),
    )
}

/// Ollama's enumerating rejection of `value` for a host accepting `accepted`.
fn vocabulary_rejection(value: &str, accepted: &[&str]) -> String {
    let (last, rest) = accepted.split_last().unwrap();
    let listed: Vec<String> = rest.iter().map(|level| format!("\"{level}\"")).collect();
    format!(
        "invalid reasoning value: '{value}' (must be {}, or \"{last}\") (ref: synthetic)",
        listed.join(", ")
    )
}

/// Store the profile a THREE_LEVEL host teaches, as learned `days` ago for
/// `provider_scope` (P-1 / R8-A2-05 provider-scoped learned thinking store).
fn learn_three_level_profile_days_ago_scoped(provider_scope: &str, days: i64) {
    let (_, reply) = error_reply(vocabulary_rejection("max", THREE_LEVEL));
    let profile =
        mw_proxy::thinking_profiles::parse_supported_levels(reply.to_string().as_bytes()).unwrap();
    let learned_at = mw_core::thinking_learned::now_secs() - days * 86_400;
    mw_core::thinking_learned::global_learned_thinking_store().learn_scoped_at(
        provider_scope,
        MODEL,
        profile,
        learned_at,
    );
}

async fn host_handler(State(state): State<HostState>, body: Bytes) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let responses = body.get("input").is_some();
    let effort = body
        .get("reasoning_effort")
        .or_else(|| body.pointer("/reasoning/effort"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    state.efforts_seen.lock().unwrap().push(effort.clone());
    let (status, reply) = match (state.host, effort) {
        (Host::Unrelated, _) => error_reply(format!("model '{MODEL}' not found")),
        (Host::NoEffortField, Some(_)) => {
            error_reply("Unrecognized request argument supplied: reasoning_effort".into())
        }
        (Host::Vocabulary(accepted), Some(value)) if !accepted.contains(&value.as_str()) => {
            error_reply(vocabulary_rejection(&value, accepted))
        }
        _ => verdict_reply(responses),
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(reply.to_string()))
        .unwrap()
}

/// Run the real Judge client twice against a fake `host` with the slot set to
/// `effort`. Returns the action of each call and every effort the host saw.
/// Which Judge entry point runs the slot: the single-shot client or the
/// agentic loop (the path used when Judge file tools are enabled).
#[derive(Clone, Copy)]
enum JudgePath {
    SingleShot,
    Agentic,
}

async fn judge_twice(host: Host, effort: &str) -> (Vec<Option<JudgeAction>>, Vec<Option<String>>) {
    judge_twice_with_seed(host, effort, "openai", JudgePath::SingleShot, None).await
}

async fn judge_twice_with(
    host: Host,
    effort: &str,
    format: &str,
    path: JudgePath,
) -> (Vec<Option<JudgeAction>>, Vec<Option<String>>) {
    judge_twice_with_seed(host, effort, format, path, None).await
}

async fn judge_twice_with_seed(
    host: Host,
    effort: &str,
    format: &str,
    path: JudgePath,
    seed_days_ago: Option<i64>,
) -> (Vec<Option<JudgeAction>>, Vec<Option<String>>) {
    let state = HostState {
        host,
        efforts_seen: Arc::new(Mutex::new(Vec::new())),
    };
    let seen = state.efforts_seen.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = format!("http://{address}/v1");
    if let Some(days) = seed_days_ago {
        learn_three_level_profile_days_ago_scoped(&endpoint, days);
    }
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/{*path}", post(host_handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });

    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.audit.enabled = false;
    config.judge.max_retries = 0;
    config.judge.retry_on_rate_limit = false;
    config.judge.timeout_ms = 5_000;
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "model": MODEL,
            "endpoint": endpoint,
            "api_key": "synthetic-host-key",
            "format": format,
            "reasoning_effort": effort
        }))
        .unwrap(),
    ];
    let tool_call = ToolCall {
        provider: "synthetic-provider".into(),
        call_id: "synthetic-effort-call".into(),
        name: "bash".into(),
        arguments: json!({"command": "printf 'synthetic'"}),
        index: Some(0),
    };
    let context = JudgeContext {
        recent_messages: vec![ConversationMessage {
            role: "user".into(),
            content: "Review this synthetic command.".into(),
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
    };
    let heuristic = HeuristicVerdict::Flag("synthetic-risk".into());
    let mut actions = Vec::new();
    // The second call shows what the first rejection taught the slot.
    let wrapper = LoopbackWrapper::new();
    for _ in 0..2 {
        let verdict = match path {
            JudgePath::SingleShot => call_judge(&tool_call, &heuristic, &context, &config).await,
            JudgePath::Agentic => {
                run_judge_loop(&tool_call, &heuristic, &context, &config, &wrapper).await
            }
        };
        actions.push(verdict.map(|verdict| verdict.action));
    }
    task.abort();
    let seen = seen.lock().unwrap().clone();
    (actions, seen)
}

/// Run `case` in a fresh child process so learned profiles cannot leak
/// between cases. Returns true in the child, where the caller runs the case.
fn in_isolated_child(test_name: &str) -> bool {
    if std::env::var_os(CHILD_MODE).is_some() {
        return true;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(CHILD_MODE, "run")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "isolated case {test_name} failed:\nstdout={stdout}\nstderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A misspelt name would run nothing and still exit 0.
    assert!(
        stdout.contains(&format!("test {test_name} ... ok"))
            && stdout.contains("test result: ok. 1 passed"),
        "isolated case {test_name} did not run exactly once:\n{stdout}"
    );
    false
}

fn efforts(values: &[Option<&str>]) -> Vec<Option<String>> {
    values
        .iter()
        .map(|value| value.map(str::to_owned))
        .collect()
}

/// A host that accepts max receives max.
#[tokio::test]
async fn max_is_sent_as_max_where_the_host_accepts_it() {
    if !in_isolated_child("max_is_sent_as_max_where_the_host_accepts_it") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Vocabulary(OLLAMA_GENERIC), "max").await;
    assert_eq!(seen, efforts(&[Some("max"), Some("max")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// Like routes: a host without max rejects it once and lists its levels. The
/// Judge learns them and resends at the nearest supported level (high), and
/// later calls send high directly.
#[tokio::test]
async fn max_on_a_host_without_max_resends_at_its_highest_level_and_remembers() {
    if !in_isolated_child("max_on_a_host_without_max_resends_at_its_highest_level_and_remembers") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Vocabulary(THREE_LEVEL), "max").await;
    assert_eq!(seen, efforts(&[Some("max"), Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// Extra high rounds up to max in the built-in profile; on a host without max
/// it is resent at high, the nearest level.
#[tokio::test]
async fn extra_high_on_a_host_without_max_resends_at_high() {
    if !in_isolated_child("extra_high_on_a_host_without_max_resends_at_high") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Vocabulary(THREE_LEVEL), "xhigh").await;
    assert_eq!(seen, efforts(&[Some("max"), Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// Medium is not in the built-in profile and rounds up to high.
#[tokio::test]
async fn medium_rounds_up_to_high() {
    if !in_isolated_child("medium_rounds_up_to_high") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Vocabulary(OLLAMA_GENERIC), "medium").await;
    assert_eq!(seen, efforts(&[Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// Known limitation, shared with routes: the built-in profile for this model
/// id has no off, so Off rounds up to low. A host that supports off accepts
/// low, so nothing is learned and thinking stays on.
#[tokio::test]
async fn off_is_sent_as_low_because_the_builtin_profile_has_no_off() {
    if !in_isolated_child("off_is_sent_as_low_because_the_builtin_profile_has_no_off") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Vocabulary(THREE_LEVEL), "off").await;
    assert_eq!(seen, efforts(&[Some("low"), Some("low")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// Like routes: a host that rejects the effort field without listing values
/// gets the request once more without it, so its default applies.
#[tokio::test]
async fn a_host_without_the_effort_field_gets_one_resend_without_it() {
    if !in_isolated_child("a_host_without_the_effort_field_gets_one_resend_without_it") {
        return;
    }
    let (actions, seen) = judge_twice(Host::NoEffortField, "max").await;
    assert_eq!(seen, efforts(&[Some("max"), None, Some("max"), None]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// A 400 unrelated to effort is not resent: the slot fails as before.
#[tokio::test]
async fn an_unrelated_rejection_is_not_resent() {
    if !in_isolated_child("an_unrelated_rejection_is_not_resent") {
        return;
    }
    let (actions, seen) = judge_twice(Host::Unrelated, "max").await;
    assert_eq!(seen, efforts(&[Some("max"), Some("max")]));
    assert_eq!(actions, vec![None, None]);
}

/// The agentic Judge loop (Judge file tools enabled) recovers the same way.
#[tokio::test]
async fn agentic_judge_loop_resends_max_at_the_highest_level() {
    if !in_isolated_child("agentic_judge_loop_resends_max_at_the_highest_level") {
        return;
    }
    let (actions, seen) = judge_twice_with(
        Host::Vocabulary(THREE_LEVEL),
        "max",
        "openai",
        JudgePath::Agentic,
    )
    .await;
    assert_eq!(seen, efforts(&[Some("max"), Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// A Responses-format slot carries effort as `reasoning.effort` and recovers
/// the same way.
#[tokio::test]
async fn responses_slot_resends_max_at_the_highest_level() {
    if !in_isolated_child("responses_slot_resends_max_at_the_highest_level") {
        return;
    }
    let (actions, seen) = judge_twice_with(
        Host::Vocabulary(THREE_LEVEL),
        "max",
        "openai_responses",
        JudgePath::SingleShot,
    )
    .await;
    assert_eq!(seen, efforts(&[Some("max"), Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// I042.2: a profile learned 1 day ago (the default lifetime is 30 days)
/// outranks the built-in list, so the first call already sends high.
/// P-1 / R8-A2-05 scopes learned profiles by provider endpoint.
#[tokio::test]
async fn a_fresh_learned_profile_is_used_from_the_first_call() {
    if !in_isolated_child("a_fresh_learned_profile_is_used_from_the_first_call") {
        return;
    }
    let (actions, seen) = judge_twice_with_seed(
        Host::Vocabulary(THREE_LEVEL),
        "max",
        "openai",
        JudgePath::SingleShot,
        Some(1),
    )
    .await;
    assert_eq!(seen, efforts(&[Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}

/// I042.2: a profile learned 31 days ago is stale, so the built-in list sends
/// max again. The host's rejection re-stamps the same levels, the Judge
/// resends at high at once, and later calls send high directly.
#[tokio::test]
async fn a_stale_learned_profile_yields_to_the_builtin_list_until_relearned() {
    if !in_isolated_child("a_stale_learned_profile_yields_to_the_builtin_list_until_relearned") {
        return;
    }
    let (actions, seen) = judge_twice_with_seed(
        Host::Vocabulary(THREE_LEVEL),
        "max",
        "openai",
        JudgePath::SingleShot,
        Some(31),
    )
    .await;
    assert_eq!(seen, efforts(&[Some("max"), Some("high"), Some("high")]));
    assert_eq!(actions, vec![Some(JudgeAction::Allow); 2]);
}
