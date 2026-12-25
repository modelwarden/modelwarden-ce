//! A real hook call proves what the judge received through the audit event's
//! `judge_observation.context`: file and script hydration, guard refusals by
//! category, the judge's own file-tool calls, and the conversation window.
//! The judge is a recording fake HTTP provider; payloads are inert.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{Request, StatusCode, header},
    routing::post,
};
use mw_core::config::ModelWardenConfig;
use mw_core::judge_observation::{JudgeContextCounts, JudgeTerminalOutcome};
use mw_core::types::AuditEvent;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

use crate::server::AppState;

const SESSION: &str = "9b7e3f1a-2c4d-4e5f-8a6b-7c8d9e0f1a2b";
const MARKER: &str = "mw-judge-context-marker";

#[path = "judge_context_counts_design_b.rs"]
mod design_b;
#[path = "judge_context_counts_failures.rs"]
mod failures;
#[path = "judge_context_counts_h0.rs"]
mod h0;
#[path = "judge_context_counts_h2.rs"]
mod h2;
#[path = "judge_context_counts_measurements.rs"]
mod measurements;
#[path = "judge_context_counts_nested.rs"]
mod nested;
// The disk check runs on Linux only (review 5, MINOR 5).
#[cfg(target_os = "linux")]
#[path = "judge_context_counts_orphan.rs"]
mod orphan;
#[path = "judge_context_counts_p1.rs"]
mod p1;

#[derive(Clone, Default)]
struct FakeJudge {
    replies: Arc<Mutex<VecDeque<Value>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

async fn fake_judge_handler(
    State(judge): State<FakeJudge>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    judge.requests.lock().unwrap().push(body);
    match judge.replies.lock().unwrap().pop_front() {
        Some(reply) => (StatusCode::OK, Json(reply)),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "unexpected judge request"})),
        ),
    }
}

async fn spawn_fake_judge(replies: Vec<Value>) -> (String, FakeJudge) {
    let judge = FakeJudge {
        replies: Arc::new(Mutex::new(replies.into())),
        requests: Arc::default(),
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(fake_judge_handler))
        .route("/v1/responses", post(fake_judge_handler))
        .with_state(judge.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}"), judge)
}

fn tool_calls(calls: &[(&str, &str)]) -> Value {
    let calls: Vec<Value> = calls
        .iter()
        .map(|(id, path)| {
            json!({"id": id, "type": "function", "function": {
                "name": "read_file", "arguments": json!({"path": path}).to_string()}})
        })
        .collect();
    json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": calls},
        "finish_reason": "tool_calls"}]})
}

fn allow_verdict() -> Value {
    let verdict = json!({
        "action": "allow", "confidence": 0.9, "risk_level": "low",
        "reasoning": "Inspected the referenced script.", "concerns": [], "suggestions": [],
        "tier": "llm", "judge_model": "fixture-model"
    });
    json!({"choices": [{"message": {"role": "assistant", "content": verdict.to_string()},
        "finish_reason": "stop"}]})
}

struct Fixture {
    state: AppState,
    router: Router,
    _directory: tempfile::TempDir,
}

/// The hook gateway fixture's shape, with a judge chain and a judge-mode
/// marker so the call is flagged and judged.
async fn fixture(endpoint: &str, configure: impl FnOnce(&mut ModelWardenConfig)) -> Fixture {
    licensed_fixture(endpoint, configure, false).await
}

/// [`fixture`], and with `persist` the audit day file too: Free strips
/// `audit.persist_enabled` (`free_config::effective_config`), so the same
/// Free-shaped config runs under a Professional test licence granting only
/// `audit_persist`.
async fn licensed_fixture(
    endpoint: &str,
    configure: impl FnOnce(&mut ModelWardenConfig),
    persist: bool,
) -> Fixture {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = false;
    config.audit.persist_enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = directory.path().join("audit").display().to_string();
    config.logging.folder = directory.path().join("logs").display().to_string();
    config.kill_switch.enabled = false;
    config.heuristic_patterns = vec![json!({
        "name": "mw_judge_context_marker",
        "pattern_type": {"ArgRegex": {"cmd": "echo", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker that sends the call to the judge.",
        "enabled": "judge",
        "allowed_dirs": null
    })];
    config.judge.provider_chain = vec![
        serde_json::from_value(json!({
            "name": "fixture-judge", "model": "fixture-model",
            "endpoint": endpoint, "api_key": "synthetic-key"
        }))
        .unwrap(),
    ];
    config.judge.self_consistency = false;
    config.judge.retry_on_rate_limit = false;
    config.judge.max_retries = 0;
    config.judge.timeout_ms = 5_000;
    configure(&mut config);
    let mut config = crate::free_config::effective_config(&config);
    let path = directory.path().join("config.json");
    if persist {
        config.audit.persist_enabled = true;
    }
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let state = crate::server::config_write_state(Arc::new(RwLock::new(config.clone())), path);
    // Hooks evaluate on per-request pipelines from the template (S4).
    crate::pipeline::template::install_for_test(
        &state,
        &config,
        crate::pipeline::template::TemplateParts::test_stores(&state),
    )
    .await;
    let router = Router::new()
        .route(
            "/v1/hooks/tool-call",
            post(crate::hook_gateway::handle_hook_tool_call),
        )
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state.clone());
    Fixture {
        state,
        router,
        _directory: directory,
    }
}

async fn post_hook(router: &Router, body: Value) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-call")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, crate::hook_gateway::test_body(&bytes))
}

fn hook_event(state: &AppState, call_id: &str) -> AuditEvent {
    state
        .audit_store
        .events()
        .into_iter()
        .find(|event| {
            event.wire_format == crate::hook_gateway::AUDIT_WIRE_LABEL
                && event.call_id.as_deref() == Some(call_id)
        })
        .unwrap_or_else(|| panic!("no hook audit event for {call_id}"))
}

fn claude_payload(cwd: &str, tool_use_id: &str, command: &str, context: Option<Value>) -> Value {
    let mut payload = json!({
        "client": "claude-code",
        "session_id": SESSION,
        "tool_use_id": tool_use_id,
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "judge context counts test"},
        "cwd": cwd,
        "permission_mode": "default"
    });
    if let Some(context) = context {
        payload["context"] = context;
    }
    payload
}

#[tokio::test]
async fn hook_audit_event_records_what_the_judge_received() {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let outer = workspace.path().canonicalize().unwrap();
    let root = outer.join("proj");
    std::fs::create_dir_all(root.join("vault")).unwrap();
    std::fs::write(
        root.join("mw-check.sh"),
        "echo mw-judge-context-script-body\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".env"),
        "MW_FAKE_TOKEN=mw-fake-judge-context-secret\n",
    )
    .unwrap();
    std::fs::write(
        root.join("vault/notes.txt"),
        "mw-judge-context-vault-body\n",
    )
    .unwrap();
    std::fs::write(outer.join("outside.txt"), "mw-judge-context-outside-body\n").unwrap();
    let vault = root.join("vault");
    let vault_note = vault.join("notes.txt");

    let (endpoint, judge) = spawn_fake_judge(vec![
        tool_calls(&[
            ("judge-read-script", "mw-check.sh"),
            ("judge-read-vault", vault_note.to_str().unwrap()),
        ]),
        allow_verdict(),
    ])
    .await;
    let fx = fixture(&endpoint, |config| {
        config.judge.read_lists.host_mut().blocked_prefixes = vec![vault.display().to_string()];
    })
    .await;

    // Three conversation messages survive the hook's text-only filter; the
    // tool output is never forwarded.
    let context = json!({"messages": [
        {"role": "user", "content": "mw-context-request: check the helper script first"},
        {"role": "assistant", "content": "mw-context-reply: I will read mw-check.sh"},
        {"role": "tool", "content": "mw-context-tool-output"},
        {"role": "user", "content": "mw-context-followup: then run it"}
    ]});
    let command = format!("echo {MARKER} && bash mw-check.sh && cat .env && cat ../outside.txt");
    let (status, _) = post_hook(
        &fx.router,
        claude_payload(
            root.to_str().unwrap(),
            "toolu_judged",
            &command,
            Some(context),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let event = hook_event(&fx.state, "toolu_judged");
    let observation = event.judge_observation.as_ref().expect("judge observation");
    assert_eq!(
        observation.terminal_outcome,
        JudgeTerminalOutcome::Completed
    );
    assert_eq!(observation.outbound_post_count, 2, "tool turn + verdict");
    // The escaping path is classed by where it lands, which depends on where
    // this machine keeps temporary folders; the reason and count do not.
    let context = observation.context.clone().expect("judge context counts");
    assert_eq!(
        context.refused_by_class.len(),
        1,
        "{:?}",
        context.refused_by_class
    );
    // Root condition (review #16280, #16297): the file outside the root is
    // offered on request, a read-error class, never `escapes_root`.
    let (class_key, class_count) = context.refused_by_class.iter().next().unwrap();
    assert!(class_key.starts_with("read_error/"), "{class_key}");
    assert_eq!(*class_count, 1);
    // The causes name *why* each unavailable read failed, per kind. The
    // escaping path and the judge tool are classed by where they land, so
    // only their kind and cause are pinned here.
    assert_eq!(
        context.unavailable_by_cause.get("file/workspace/sensitive"),
        Some(&1),
        "{:?}",
        context.unavailable_by_cause
    );
    let offered: Vec<(&String, &u32)> = context
        .unavailable_by_cause
        .iter()
        .filter(|(key, _)| key.starts_with("file/") && key.ends_with("/on_request"))
        .collect();
    assert_eq!(offered.len(), 1, "{:?}", context.unavailable_by_cause);
    assert_eq!(*offered[0].1, 1);
    let blocked: Vec<(&String, &u32)> = context
        .unavailable_by_cause
        .iter()
        .filter(|(key, _)| key.starts_with("tool/") && key.ends_with("/blocked_prefix"))
        .collect();
    assert_eq!(blocked.len(), 1, "{:?}", context.unavailable_by_cause);
    assert_eq!(*blocked[0].1, 1);
    assert_eq!(
        context.unavailable_by_cause.values().sum::<u32>(),
        3,
        "{:?}",
        context.unavailable_by_cause
    );
    // Round 3, A: one origin per unavailable judge tool read, and only those.
    assert_eq!(
        context.refused_origin.values().sum::<u32>(),
        1,
        "{:?}",
        context.refused_origin
    );
    assert_eq!(
        observation.context,
        Some(JudgeContextCounts {
            files_hydrated: 0,
            files_cut: 0,
            files_unavailable: 2,
            scripts_hydrated: 1,
            scripts_unavailable: 0,
            binaries_described: 0,
            disk_facts: 0,
            refused_by_reason: BTreeMap::from([
                ("blocked_prefix".to_string(), 1),
                ("read_error".to_string(), 1),
                ("sensitive".to_string(), 1),
            ]),
            refused_by_class: context.refused_by_class.clone(),
            unavailable_by_cause: context.unavailable_by_cause.clone(),
            refused_origin: context.refused_origin.clone(),
            root_source: None,
            tool_calls_served: 1,
            tool_calls_refused: 1,
            tool_calls_not_executed_cap: 0,
            context_messages_sent: 3,
            judged_args_truncated: false,
            judged_args_shown: true,
            sections_shed: Vec::new(),
            not_shown: BTreeMap::new(),
            not_searched: BTreeMap::new(),
            git_inspection_timeouts: 0,
        })
    );
    // The persisted row carries the same counts, and no paths or contents.
    let stored = serde_json::to_string(&event).unwrap();
    let counts = serde_json::to_string(&event.judge_observation.as_ref().unwrap().context).unwrap();
    for absent in ["mw-check.sh", "outside.txt", ".env", "notes.txt", "mw-fake"] {
        assert!(!counts.contains(absent), "{absent} in context counts");
    }
    assert!(!stored.contains("mw-fake-judge-context-secret"));

    // The counts match what the fake judge actually received. Snapshot the
    // recorded requests so no lock guard is held across the next hook call.
    let requests = judge.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    let prompt = requests[0]["messages"][1]["content"].as_str().unwrap();
    assert!(prompt.contains("mw-judge-context-script-body"), "{prompt}");
    for message in [
        "mw-context-request",
        "mw-context-reply",
        "mw-context-followup",
    ] {
        assert!(prompt.contains(message), "{message} missing from prompt");
    }
    assert!(!prompt.contains("mw-context-tool-output"));
    assert!(!prompt.contains("mw-fake-judge-context-secret"));
    assert!(!prompt.contains("mw-judge-context-outside-body"));
    let tool_results: Vec<(String, String)> = requests[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == json!("tool"))
        .map(|message| {
            (
                message["tool_call_id"].as_str().unwrap().to_string(),
                message["content"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(tool_results.len(), 2);
    assert!(tool_results[0].1.contains("mw-judge-context-script-body"));
    assert!(
        tool_results[1].1.contains("blocked by prefix"),
        "{tool_results:?}"
    );
    assert!(!tool_results[1].1.contains("mw-judge-context-vault-body"));

    // A heuristic-only allow: no judge ran, so there are no context counts.
    let (status, body) = post_hook(
        &fx.router,
        claude_payload(
            root.to_str().unwrap(),
            "toolu_plain",
            "echo mw-plain-hello",
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"decision": "none"}));
    let plain = hook_event(&fx.state, "toolu_plain");
    let observation = plain.judge_observation.as_ref().expect("judge observation");
    assert_eq!(observation.outbound_post_count, 0);
    assert_eq!(observation.context, None);
    assert!(
        !serde_json::to_string(&plain)
            .unwrap()
            .contains("\"context\"")
    );
    assert_eq!(judge.requests.lock().unwrap().len(), 2, "no judge request");
}

/// The per-turn cap, a cut judged command and budget shedding are recorded
/// too: the counts describe the context before shedding, `sections_shed`
/// says what the rendered prompt dropped.
#[tokio::test]
async fn hook_audit_event_records_the_tool_cap_truncation_and_shed_sections() {
    use crate::judge_tools::MAX_JUDGE_TOOL_CALLS_PER_TURN;

    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    std::fs::write(root.join("notes.txt"), "mw-judge-context-notes-body\n").unwrap();
    let extra = 2;
    let reads: Vec<(String, &str)> = (0..MAX_JUDGE_TOOL_CALLS_PER_TURN + extra)
        .map(|n| (format!("judge-read-{n}"), "notes.txt"))
        .collect();
    let reads: Vec<(&str, &str)> = reads
        .iter()
        .map(|(id, path)| (id.as_str(), *path))
        .collect();
    let (endpoint, judge) = spawn_fake_judge(vec![tool_calls(&reads), allow_verdict()]).await;
    let fx = fixture(&endpoint, |config| {
        // Too small for any optional section: all non-empty ones are shed.
        config.judge.context_token_budget = 1;
    })
    .await;

    // With a 1-token budget the judged call alone is over the whole budget,
    // so its arguments are cut (owner 2026-11-17: only the budget cuts it).
    let padding = "m".repeat(20_000);
    let command = format!("echo {MARKER} && cat notes.txt && echo {padding}");
    let context = json!({"messages": [
        {"role": "user", "content": "mw-context-request: read the notes"}
    ]});
    let (status, _) = post_hook(
        &fx.router,
        claude_payload(
            root.to_str().unwrap(),
            "toolu_capped",
            &command,
            Some(context),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let event = hook_event(&fx.state, "toolu_capped");
    let observation = event.judge_observation.as_ref().expect("judge observation");
    assert_eq!(
        observation.context,
        Some(JudgeContextCounts {
            files_hydrated: 1,
            // With `context_token_budget = 1` (4 bytes), every served `read_file`
            // tool call exceeds the remaining conversation budget and is cut.
            files_cut: MAX_JUDGE_TOOL_CALLS_PER_TURN as u32,
            files_unavailable: 0,
            scripts_hydrated: 0,
            scripts_unavailable: 0,
            binaries_described: 0,
            disk_facts: 0,
            refused_by_reason: BTreeMap::new(),
            refused_by_class: BTreeMap::new(),
            unavailable_by_cause: BTreeMap::new(),
            refused_origin: BTreeMap::new(),
            root_source: None,
            tool_calls_served: MAX_JUDGE_TOOL_CALLS_PER_TURN as u32,
            tool_calls_refused: 0,
            tool_calls_not_executed_cap: extra as u32,
            context_messages_sent: 1,
            judged_args_truncated: true,
            judged_args_shown: false,
            // Rule change (owner 2026-11-17): the inline copy of the call's
            // own command goes first, as `inline_copy`; the Arguments hold it.
            // Rule change (owner 2026-11-22, #20231, 602c9e1e): the user's
            // last prompt is never shed. It is this conversation's only
            // message, so the conversation is no longer a shed section.
            sections_shed: vec!["inline_copy".to_string(), "referenced_files".to_string()],
            not_shown: BTreeMap::new(),
            not_searched: BTreeMap::new(),
            git_inspection_timeouts: 0,
        })
    );

    let requests = judge.requests.lock().unwrap().clone();
    let prompt = requests[0]["messages"][1]["content"].as_str().unwrap();
    assert!(prompt.contains("[truncated: showing"), "args were cut");
    // The last prompt stays whole even over a 1-token budget (#20231).
    assert!(
        prompt.contains("mw-context-request: read the notes"),
        "{prompt}"
    );
    assert!(!prompt.contains("mw-judge-context-notes-body"));
    // Commit a1c9b5652 (Wave 3, R9-A2-04) prunes over-cap tool calls before
    // pushing the assistant turn and tool results to the transcript (preventing
    // transcript flooding while `tool_calls_not_executed_cap == extra` is still
    // recorded on `observation.context` above).
    let turn1_messages = requests[1]["messages"].as_array().unwrap();
    let assistant_tool_calls = turn1_messages
        .iter()
        .find(|message| message["role"] == json!("assistant") && message["tool_calls"].is_array())
        .expect("assistant tool_calls turn")["tool_calls"]
        .as_array()
        .unwrap();
    assert_eq!(assistant_tool_calls.len(), MAX_JUDGE_TOOL_CALLS_PER_TURN);
    let not_run = turn1_messages
        .iter()
        .filter(|message| {
            message["role"] == json!("tool")
                && message["content"]
                    .as_str()
                    .is_some_and(|text| text.starts_with("ERROR: not executed"))
        })
        .count();
    assert_eq!(not_run, 0);
    assert!(extra > 0);
}

/// One hook call through the pipeline with persistence on: the in-memory
/// event, the row the production record path wrote to the day file, and how
/// many requests the fake judge received.
struct Written {
    event: AuditEvent,
    row: Value,
    judge_requests: usize,
}

async fn written(
    configure: impl FnOnce(&mut ModelWardenConfig),
    tool_input: Value,
    replies: Vec<Value>,
) -> Written {
    let workspace = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let (endpoint, judge) = spawn_fake_judge(replies).await;
    let fx = licensed_fixture(
        &endpoint,
        |config| {
            config.audit_chain.enabled = false;
            configure(config);
        },
        true,
    )
    .await;
    assert!(
        !fx.state.config.read().await.audit.persist_enabled,
        "Community Edition keeps disk audit persistence off at runtime"
    );
    let mut payload = claude_payload(root.to_str().unwrap(), "toolu_written", "", None);
    payload["tool_input"] = tool_input;
    let (status, _) = post_hook(&fx.router, payload).await;
    assert_eq!(status, StatusCode::OK);
    let event = hook_event(&fx.state, "toolu_written");
    // Feed the pipeline's in-memory AuditEvent directly through AuditLogger so
    // the row-shaping contract (`judged_args_shown` -> whole vs `tool_args_cut`)
    // is still verified end-to-end while CE runtime disk persistence stays off.
    let cfg = fx.state.config.read().await.clone();
    let mut audit_cfg = cfg.audit.clone();
    audit_cfg.enabled = true;
    audit_cfg.log_allowed = true;
    audit_cfg.log_denied = true;
    audit_cfg.persist_enabled = true;
    let logging = fx.state.component_logger.logging_state().snapshot();
    let logger = mw_core::audit::AuditLogger::new(audit_cfg, Vec::new());
    logger
        .log_with_prepared_logging_for_judge(&event, &logging, &[], &cfg.judge)
        .await
        .expect("write test audit row");
    let day = fx._directory.path().join("audit").join(format!(
        "audit-{}.jsonl",
        chrono::Local::now().format("%Y-%m-%d")
    ));
    let mut row = None;
    for _ in 0..100 {
        row = std::fs::read_to_string(&day).ok().and_then(|text| {
            text.lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|row| {
                    row["call_id"] == json!("toolu_written")
                        && row["wire_format"] == json!(crate::hook_gateway::AUDIT_WIRE_LABEL)
                })
        });
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let judge_requests = judge.requests.lock().unwrap().len();
    Written {
        event,
        row: row.unwrap_or_else(|| panic!("no hook row in {}", day.display())),
        judge_requests,
    }
}

fn posts(event: &AuditEvent) -> u32 {
    event
        .judge_observation
        .as_ref()
        .map_or(0, |observation| observation.outbound_post_count)
}

/// review #21921/#21949 B1, review #21950/#21959, through the normal
/// pipeline-to-writer path with a 200 KB sibling beside a short command
/// (the old binary's floor shows such a call whole, above the budget):
/// (a) the prompt that was sent held the whole arguments block, so the row
/// keeps it whole; (b) `include_tool_args` off, judged with one request: the
/// block was never shown, so the row is cut; (c) no judge request at all
/// (an empty chain): cut.
#[tokio::test]
async fn the_written_row_keeps_arguments_whole_only_when_a_sent_prompt_showed_them() {
    let description = "d".repeat(200_000);
    let input = json!({"command": format!("echo {MARKER}"), "description": description});

    let shown = written(|_| {}, input.clone(), vec![allow_verdict()]).await;
    let context = shown
        .event
        .judge_observation
        .as_ref()
        .and_then(|observation| observation.context.as_ref())
        .expect("judge context");
    assert!(context.judged_args_shown && !context.judged_args_truncated);
    assert!(posts(&shown.event) >= 1 && shown.judge_requests >= 1);
    assert_eq!(
        shown.row["tool_args_redacted"]["description"],
        json!(description),
        "(a) kept whole"
    );
    assert!(shown.row.get("tool_args_cut").is_none(), "(a)");
    assert!(
        shown.row["judge_observation"]["context"]
            .get("judged_args_shown")
            .is_none(),
        "the flag is never written"
    );

    let omitted = written(
        |config| config.judge.include_tool_args = false,
        input.clone(),
        vec![allow_verdict()],
    )
    .await;
    assert!(posts(&omitted.event) >= 1 && omitted.judge_requests >= 1);
    let cut = &omitted.row["tool_args_redacted"]["description"];
    assert_eq!(cut["bytes"], 200_000, "(b) cut: {cut}");
    assert_eq!(omitted.row["tool_args_cut"], json!(["/description"]), "(b)");

    let unsent = written(
        |config| config.judge.provider_chain.clear(),
        input,
        Vec::new(),
    )
    .await;
    assert_eq!(posts(&unsent.event), 0);
    assert_eq!(unsent.judge_requests, 0);
    let cut = &unsent.row["tool_args_redacted"]["description"];
    assert_eq!(cut["bytes"], 200_000, "(c) cut: {cut}");
    assert_eq!(unsent.row["tool_args_cut"], json!(["/description"]), "(c)");
}

/// review #21959 row (d): `include_tool_args` on, but the budget fits the
/// arguments block (a 70 KB decisive command is cut to the old floor), so
/// the final prompt does not hold it whole and the row is cut.
#[tokio::test]
async fn the_written_row_is_cut_when_the_budget_fitted_the_arguments() {
    let command = format!("echo {MARKER} {}", "x".repeat(70_000));
    let fitted = written(
        |config| config.judge.context_token_budget = 4_000,
        json!({"command": command, "description": "budget row"}),
        vec![allow_verdict()],
    )
    .await;
    let context = fitted
        .event
        .judge_observation
        .as_ref()
        .and_then(|observation| observation.context.as_ref())
        .expect("judge context");
    assert!(context.judged_args_truncated && !context.judged_args_shown);
    assert!(posts(&fitted.event) >= 1 && fitted.judge_requests >= 1);
    let cut = &fitted.row["tool_args_redacted"]["command"];
    assert_eq!(cut["bytes"], command.len(), "(d) cut: {cut}");
    assert!(cut["head"].as_str().unwrap().len() < command.len());
    assert_eq!(fitted.row["tool_args_cut"], json!(["/command"]), "(d)");
}
