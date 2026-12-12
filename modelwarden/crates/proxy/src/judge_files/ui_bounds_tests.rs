//! Regression pins for UI-governed file/script read bounds (`judge.script_inspection_lines`
//! and `judge.context_token_budget`):
//! - review #25248/#25258: `gates/run.py`-shaped external script (>200 lines, >8 KiB) shown whole
//!   under default config, cut under explicit `script_inspection_lines`; judge tool loop stays
//!   within remaining conversation budget across 8 large reads in one turn.
//! - review #25257: per-call budget across several big executed scripts, secret past byte 8,192
//!   in a 40 KiB script redacted, and `files_cut` audit count recorded and omitted when zero.
//! - review #25263/#25270: deterministic prompt shedding drops data files before the call's own
//!   executed scripts when two large files compete for the budget.

use super::*;
use crate::context_sinks::{ContextSinks, NoopContextSinkCollector};
use crate::judge_context::{
    JudgeContext, ReferencedFileSnippet, ReferencedScriptSnippet, build_judge_prompt, prompt_shape,
};
use crate::judge_tools::{JudgeToolTally, count_tool_calls, run_judge_loop};
use crate::wrapper_client::{LoopbackWrapper, WrapperConfig};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use mw_core::command_facts::FactsCache;
use mw_core::config::ModelWardenConfig;
use mw_core::judge_observation::JudgeContextCounts;
use mw_core::types::{HeuristicVerdict, JudgeAction, ToolCall};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn bash_call(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "call-1".into(),
        name: "Bash".into(),
        arguments: json!({"command": command}),
        index: Some(0),
    }
}

fn escalate_heuristic() -> HeuristicVerdict {
    HeuristicVerdict::Flag("needs_judge_review".into())
}

/// review #25248/#25258 item 2 & review #25263: default config (`script_inspection_lines = 0`,
/// `context_token_budget = 32_000`) shows a >200-line / >8 KiB `gates/run.py`-shaped
/// external script whole (`truncated == Some(false)`), while setting an explicit
/// `script_inspection_lines = 50` cuts it at 50 lines (`truncated == Some(true)`).
#[tokio::test]
async fn default_config_shows_gates_run_py_shaped_external_script_whole_and_explicit_line_cap_cuts_it()
 {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    let external = tmp.path().join("gates");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&external).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    let external = external.canonicalize().unwrap();

    // 260 lines, ~9,460 bytes (matches the live `gates/run.py` Ask shape).
    let mut body = String::from("#!/usr/bin/env python3\n");
    for idx in 1..260 {
        body.push_str(&format!("# gate check step {idx:03}: padding text\n"));
    }
    assert_eq!(body.lines().count(), 260);
    assert!(body.len() > 9_000, "len={}", body.len());

    let script = external.join("run.py");
    std::fs::write(&script, &body).unwrap();
    let command = format!("python3 '{}'", script.display());
    let call = bash_call(&command);

    // 1. Default config: script_inspection_lines = 0, context_token_budget = 32_000 -> WHOLE!
    let default_cfg = ModelWardenConfig::default_valid();
    assert_eq!(default_cfg.judge.script_inspection_lines, 0);
    let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
    let facts = FactsCache::new();
    let reads = read_cache::ReadCache::new(&inner);
    let root = JudgeClientRoot::from_client_cwd(Some(workspace.to_str().unwrap()));
    let guard = JudgeStageGuard::build(
        &reads,
        Some(&root),
        &default_cfg,
        &call,
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (context, hydration) = JudgeContext::collect_for_stage(
        &reads,
        &guard,
        Some(&root),
        None,
        &call,
        &default_cfg,
        None,
        &sinks,
        &facts,
    )
    .await;
    let shown = context
        .referenced_scripts
        .iter()
        .find(|s| s.path.as_deref() == Some(script.to_str().unwrap()))
        .expect("gates/run.py must be hydrated");
    assert!(
        !shown.truncated,
        "default config must show >200-line / >8 KiB script whole"
    );
    assert!(shown.content.contains("gate check step 259"));
    assert_eq!(hydration.files_cut, 0);

    // 2. Explicit script_inspection_lines = 50 -> cut at 50 lines!
    let mut capped_cfg = ModelWardenConfig::default_valid();
    capped_cfg.judge.script_inspection_lines = 50;
    let reads2 = read_cache::ReadCache::new(&inner);
    let guard2 = JudgeStageGuard::build(
        &reads2,
        Some(&root),
        &capped_cfg,
        &call,
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let direct = guard2
        .client()
        .read_file(script.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(direct.truncated, Some(true));
    assert!(direct.content.lines().count() <= 50);
    assert!(!direct.content.contains("gate check step 259"));
}

/// review #25257 item 2 & review #25270: a secret past byte 8,192 in a 40 KiB
/// script comes out masked when read under the UI budget.
#[tokio::test]
async fn secret_past_8192_bytes_in_40kib_script_is_redacted() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    let external = tmp.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&external).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    let external = external.canonicalize().unwrap();

    let secret = "fixture-secret-past-8k-never-leak";
    let mut body = String::new();
    for idx in 0..400 {
        body.push_str(&format!("# benign line {idx:04} {}\n", "a".repeat(60)));
    }
    assert!(body.len() > 20_000, "secret must lie well past byte 8,192");
    body.push_str(&format!("export API_TOKEN={secret}\n"));
    for idx in 400..550 {
        body.push_str(&format!("# trailing line {idx:04} {}\n", "b".repeat(60)));
    }
    assert!(body.len() > 40_000, "script should be > 40 KiB");

    let script = external.join("deploy.sh");
    std::fs::write(&script, &body).unwrap();
    let command = format!("bash '{}'", script.display());
    let call = bash_call(&command);
    let config = ModelWardenConfig::default_valid();
    let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
    let facts = FactsCache::new();
    let reads = read_cache::ReadCache::new(&inner);
    let root = JudgeClientRoot::from_client_cwd(Some(workspace.to_str().unwrap()));
    let guard = JudgeStageGuard::build(
        &reads,
        Some(&root),
        &config,
        &call,
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let response = guard
        .client()
        .read_file(script.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(response.truncated, Some(false));
    assert!(response.content.len() > 40_000);
    assert!(
        !response.content.contains(secret),
        "secret past byte 8,192 in 40 KiB script must be redacted"
    );
    assert!(response.content.contains("API_TOKEN="));
}

/// review #25257 item 1 & review #25263 item 4:
/// - Five large executed scripts stay within `context_token_budget * 4` in the
///   built prompt instead of ballooning to 5x the budget.
/// - Two large referenced data files are shed BEFORE the call's own executed
///   script, keeping the executed script whole.
#[test]
fn several_big_executed_scripts_stay_within_budget_and_data_files_shed_before_executed_script() {
    let mut config = ModelWardenConfig::default_valid();
    config.judge.context_token_budget = 8_000; // 32,000 bytes
    let budget_bytes = (config.judge.context_token_budget as usize) * 4;
    let heuristic = escalate_heuristic();

    // Part A: five 40 KiB executed scripts (200 KiB total) -> fitted strictly within 32 KiB.
    let call_five = bash_call("bash s1.sh && bash s2.sh && bash s3.sh && bash s4.sh && bash s5.sh");
    let mut ctx_five = JudgeContext::empty(&config);
    for i in 1..=5 {
        let name = format!("s{i}.sh");
        let content = format!("# script {i}\n{}", "echo ok\n".repeat(5_000));
        assert!(content.len() > 40_000);
        ctx_five.note_run_script(&name, Some(content.len() as u64));
        ctx_five.referenced_scripts.push(ReferencedScriptSnippet {
            path: Some(name),
            content,
            truncated: false,
            shape: Default::default(),
            origin: None,
            level: 0,
            budget_role: Default::default(),
        });
    }
    let prompt_five = build_judge_prompt(&call_five, &heuristic, &ctx_five, &config);
    let shape_five = prompt_shape(&call_five, &heuristic, &ctx_five, &config);
    assert!(
        prompt_five.len() <= budget_bytes + 512,
        "five 40 KiB scripts produced {} B prompt, exceeding {} B budget",
        prompt_five.len(),
        budget_bytes
    );
    assert!(
        shape_five.sections_shed.contains(&"referenced_scripts_cut")
            || !shape_five.scripts_shed.is_empty(),
        "shedding must record that scripts were cut/shed: {shape_five:?}"
    );

    // Part B: two 40 KiB data files + one 8 KiB executed script -> data files shed first,
    // executed script stays 100% whole!
    let call_mix = bash_call("cat data1.txt data2.txt && bash run.sh");
    let mut ctx_mix = JudgeContext::empty(&config);
    for i in 1..=2 {
        ctx_mix.referenced_files.push(ReferencedFileSnippet {
            path: format!("data{i}.txt"),
            content: format!("DATA_{i}_START\n{}", "d".repeat(40_000)),
            truncated: false,
            shape: Default::default(),
        });
    }
    let script_body = format!(
        "#!/bin/sh\n{}\necho EXECUTED_TAIL_MARKER",
        "x".repeat(7_000)
    );
    ctx_mix.note_run_script("run.sh", Some(script_body.len() as u64));
    ctx_mix.referenced_scripts.push(ReferencedScriptSnippet {
        path: Some("run.sh".into()),
        content: script_body.clone(),
        truncated: false,
        shape: Default::default(),
        origin: None,
        level: 0,
        budget_role: Default::default(),
    });
    let prompt_mix = build_judge_prompt(&call_mix, &heuristic, &ctx_mix, &config);
    let shape_mix = prompt_shape(&call_mix, &heuristic, &ctx_mix, &config);
    assert!(
        prompt_mix.len() <= budget_bytes + 512,
        "two 40 KiB data files + script produced {} B prompt, exceeding {} B budget",
        prompt_mix.len(),
        budget_bytes
    );
    assert!(
        prompt_mix.contains("EXECUTED_TAIL_MARKER"),
        "executed script must stay whole while large data files are shed first"
    );
    assert!(
        shape_mix.sections_shed.contains(&"referenced_files_cut")
            || shape_mix.sections_shed.contains(&"referenced_files"),
        "data files must be recorded as cut/shed: {shape_mix:?}"
    );
    assert!(
        !shape_mix.sections_shed.contains(&"referenced_scripts_cut"),
        "executed script must not be cut when shedding data files frees enough budget: {shape_mix:?}"
    );
}

/// review #25258 blocking item 1: one judge turn requesting 8 reads of 40 KiB
/// files keeps total tool-result bytes strictly within the remaining
/// `context_token_budget * 4` conversation budget, cuts/skips reads past what
/// remains with `truncated: Some(true)`, and counts them in `files_cut`.
#[tokio::test]
async fn judge_tool_loop_eight_large_reads_stay_within_remaining_conversation_budget() {
    #[derive(Clone)]
    struct MockState {
        responses: Arc<Mutex<Vec<String>>>,
        captured_requests: Arc<Mutex<Vec<Value>>>,
    }
    async fn handler(
        State(state): State<MockState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, String) {
        state.captured_requests.lock().unwrap().push(body);
        let next = state.responses.lock().unwrap().remove(0);
        (StatusCode::OK, next)
    }

    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().canonicalize().unwrap();
    let mut tool_calls = Vec::new();
    for idx in 1..=8 {
        let name = format!("big_{idx}.txt");
        std::fs::write(
            workspace.join(&name),
            format!("FILE_{idx}\n{}", "z".repeat(40_000)),
        )
        .unwrap();
        tool_calls.push(json!({
            "id": format!("read-{idx}"),
            "type": "function",
            "function": {
                "name": "read_file",
                "arguments": json!({"path": name}).to_string()
            }
        }));
    }

    let turn_1 = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": tool_calls
            },
            "finish_reason": "tool_calls"
        }]
    })
    .to_string();
    let turn_2 = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "{\"action\":\"allow\",\"confidence\":0.9,\"risk_level\":\"low\",\"reasoning\":\"checked\",\"concerns\":[],\"suggestions\":[]}"
            },
            "finish_reason": "stop"
        }]
    })
    .to_string();

    let state = MockState {
        responses: Arc::new(Mutex::new(vec![turn_1, turn_2])),
        captured_requests: Arc::new(Mutex::new(Vec::new())),
    };
    let captured = state.captured_requests.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .route("/v1/chat/completions", post(handler))
                .with_state(state),
        )
        .await
        .unwrap();
    });

    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "ui-bounds-8-reads",
        "enabled": true,
        "heuristics_only": false,
        "provider_accounts": {
            "judge": {
                "api_keys": ["test-key"],
                "transports": {
                    "chat": {
                        "endpoint": format!("http://{addr}/v1"),
                        "format": "openai",
                        "auth_style": "bearer"
                    }
                }
            }
        },
        "provider_models": {
            "mock_judge": {
                "account_ref": "judge",
                "transport_ref": "chat",
                "model": "mock-judge"
            }
        },
        "judge": {
            "provider_chain": [{"provider_ref": "mock_judge"}],
            "context_token_budget": 8000,
            "script_inspection_lines": 0,
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {
            "log_dir": workspace.join("audit"),
            "retention_days": 7
        }
    }))
    .unwrap();
    config.judge.context_token_budget = 8_000; // 32,000 bytes
    let budget_bytes = (config.judge.context_token_budget as usize) * 4;

    let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
    let guard = JudgeFileGuard::new(&inner, Ok(workspace), &config);
    let call = bash_call("echo hello");
    let heuristic = escalate_heuristic();
    let context = JudgeContext::empty(&config);
    let counts = Arc::new(JudgeToolTally::default());

    let verdict = count_tool_calls(
        counts.clone(),
        run_judge_loop(&call, &heuristic, &context, &config, &guard),
    )
    .await
    .expect("judge should return a verdict");
    assert_eq!(verdict.action, JudgeAction::Allow);
    assert_eq!(counts.served(), 8);
    assert!(
        counts.files_cut() >= 7,
        "at least 7 of 8 40 KiB reads must be cut/exhausted under 32 KiB budget, got {}",
        counts.files_cut()
    );

    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 2, "expected tool turn + verdict turn");
    let messages = requests[1]["messages"].as_array().unwrap();
    let tool_bytes: usize = messages
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["content"].as_str().unwrap_or("").len())
        .sum();
    // 8 reads of 40 KiB (320 KiB total) must stay strictly within 32 KiB budget
    // (+ at most 8 short "[read skipped: ...]" notes).
    assert!(
        tool_bytes <= budget_bytes + 8 * 64,
        "8 tool reads pulled {tool_bytes} bytes into transcript, far past {budget_bytes} B budget"
    );
}

/// review #25257 item 5: `JudgeContextCounts::files_cut` is omitted when zero
/// and serialized as a plain integer count when non-zero.
#[test]
fn files_cut_counts_cut_hydrated_reads_and_omits_when_zero() {
    let zero = JudgeContextCounts::default();
    let zero_json = serde_json::to_value(&zero).unwrap();
    assert!(
        zero_json.get("files_cut").is_none(),
        "files_cut must be omitted when zero for backward compatibility"
    );

    let nonzero = JudgeContextCounts {
        files_hydrated: 2,
        files_cut: 1,
        ..JudgeContextCounts::default()
    };
    let nonzero_json = serde_json::to_value(&nonzero).unwrap();
    assert_eq!(nonzero_json["files_cut"], json!(1));
    let roundtrip: JudgeContextCounts = serde_json::from_value(nonzero_json).unwrap();
    assert_eq!(roundtrip.files_cut, 1);
}

/// review #25366 & review #25367: local reads fetch a redaction lookahead window
/// past `bounds.max_bytes` before slicing back to `bounds`, so a token-pattern
/// secret starting 10 bytes before the cut never leaks an unmasked prefix on:
/// 1) an external data file under default config (`script_inspection_lines = 0`),
/// 2) an in-root file under default config,
/// 3) an executed script exceeding `executed_max_bytes` (`read_executed_whole_at`),
/// 4) a secret-shrinking file whose redacted output shrinks past `bounds` while
///    another token straddles the wrapper's fetch cutoff.
#[tokio::test]
async fn redaction_lookahead_masks_secrets_straddling_local_read_cuts() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    let external = tmp.path().join("external");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&external).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    let external = external.canonicalize().unwrap();

    let default_cfg = ModelWardenConfig::default_valid();
    assert_eq!(default_cfg.judge.script_inspection_lines, 0);
    let bound = executed::scoped_file_read_bounds(&default_cfg).max_bytes;
    assert_eq!(bound, 32_000 * 4);

    // Build payloads with token-pattern secrets starting exactly 10 bytes before
    // `bound`, preceded by whitespace so the token sits on a real word boundary.
    let make_straddling = |secret: &str| {
        let mut body = String::with_capacity(bound + 4_096);
        while bound - 10 - body.len() > 64 {
            body.push_str("# benign padding line for lookahead test 0123456789abcdef\n");
        }
        let rem = (bound - 10) - body.len();
        body.push_str(&"p".repeat(rem - 1));
        body.push(' ');
        assert_eq!(body.len(), bound - 10);
        body.push_str(secret);
        body.push_str(" TAIL_AFTER_CUT\n");
        body.push_str(&"# trailing\n".repeat(200));
        body
    };

    let ext_secret = concat!("sk-a", "nt-api03-LOOKAHEADEXTERNAL0123456789");
    let ext_data = external.join("data.log");
    std::fs::write(&ext_data, make_straddling(ext_secret)).unwrap();

    let root_secret = concat!("gh", "p_LOOKAHEADINROOT0123456789abcdef01");
    let root_file = workspace.join("inside.log");
    std::fs::write(&root_file, make_straddling(root_secret)).unwrap();

    let exec_secret = concat!("AKIA", "LOOKAHEADEXEC999");
    let exec_script = workspace.join("big_exec.sh");
    std::fs::write(&exec_script, make_straddling(exec_secret)).unwrap();

    let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
    let facts = FactsCache::new();
    let root = JudgeClientRoot::from_client_cwd(Some(workspace.to_str().unwrap()));

    // 1) External data file cut at default 128 KiB bound (`script_inspection_lines = 0`).
    let call_ext = bash_call("echo inspect");
    let reads_ext = read_cache::ReadCache::new(&inner);
    let guard_ext = JudgeStageGuard::build(
        &reads_ext,
        Some(&root),
        &default_cfg,
        &call_ext,
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let ext_resp = guard_ext
        .client()
        .read_file(ext_data.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(ext_resp.truncated, Some(true));
    assert!(
        !ext_resp.content.contains("sk-ant"),
        "unmasked prefix of straddling token leaked from external data file"
    );
    assert!(!ext_resp.content.contains("TAIL_AFTER_CUT"));

    // 2) In-root file cut at default 128 KiB bound (`script_inspection_lines = 0`).
    let root_resp = guard_ext.client().read_file("inside.log").await.unwrap();
    assert_eq!(root_resp.truncated, Some(true));
    assert!(
        !root_resp.content.contains("ghp_"),
        "unmasked prefix of straddling token leaked from in-root file"
    );
    assert!(!root_resp.content.contains("TAIL_AFTER_CUT"));

    // 3) Executed script exceeding `executed_max_bytes` (128 KiB) via hydration.
    let call_exec = bash_call("bash big_exec.sh");
    let reads_exec = read_cache::ReadCache::new(&inner);
    let guard_exec = JudgeStageGuard::build(
        &reads_exec,
        Some(&root),
        &default_cfg,
        &call_exec,
        &facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (ctx_exec, _) = JudgeContext::collect_for_stage(
        &reads_exec,
        &guard_exec,
        Some(&root),
        None,
        &call_exec,
        &default_cfg,
        None,
        &sinks,
        &facts,
    )
    .await;
    let shown_exec = ctx_exec
        .referenced_scripts
        .iter()
        .find(|s| s.path.as_deref() == Some("big_exec.sh"))
        .expect("big_exec.sh must be hydrated");
    assert!(shown_exec.truncated);
    assert!(
        !shown_exec.content.contains("AKIA"),
        "unmasked prefix of straddling token leaked from executed script"
    );
    assert!(!shown_exec.content.contains("TAIL_AFTER_CUT"));

    // 4) Secret-shrinking adversarial file: many long tokens shrink the 136 KiB
    //    fetch buffer far below 128 KiB while another token straddles the 136 KiB
    //    wrapper fetch cutoff -> tail safety guard prevents leaking the fetch edge!
    let fetch_cut = bound + executed::REDACTION_LOOKAHEAD_BYTES;
    let long_tok = format!(concat!("sk", "-ant-api03-{} "), "Z".repeat(200));
    let mut shrink_body = String::with_capacity(fetch_cut + 2_048);
    while shrink_body.len() + long_tok.len() <= fetch_cut - 10 {
        shrink_body.push_str(&long_tok);
    }
    let pad = (fetch_cut - 10) - shrink_body.len();
    if pad > 0 {
        shrink_body.push_str(&"q".repeat(pad - 1));
        shrink_body.push(' ');
    }
    assert_eq!(shrink_body.len(), fetch_cut - 10);
    shrink_body.push_str(concat!("AKIA", "FETCHEDGE9999999 trailing\n"));
    shrink_body.push_str(&"x".repeat(2_048));
    let shrink_file = external.join("shrink.log");
    std::fs::write(&shrink_file, &shrink_body).unwrap();
    let shrink_resp = guard_ext
        .client()
        .read_file(shrink_file.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(shrink_resp.truncated, Some(true));
    assert!(
        !shrink_resp.content.contains("AKIA"),
        "half-cut token at fetch edge leaked after prefix shrinkage"
    );
}

/// review #25366 & review #25367: a token-pattern secret starting 10 bytes before
/// the judge-tool loop's `remaining_bytes` budget cut is redacted whole before
/// slicing — tested through the real `run_judge_loop` on both a scoped guard
/// (`for_command`) and an unscoped guard (`JudgeFileGuard::new`).
#[tokio::test]
async fn judge_tool_loop_redaction_lookahead_masks_token_at_remaining_budget_cut() {
    #[derive(Clone)]
    struct MockState {
        responses: Arc<Mutex<Vec<String>>>,
        captured_requests: Arc<Mutex<Vec<Value>>>,
    }
    async fn handler(
        State(state): State<MockState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, String) {
        state.captured_requests.lock().unwrap().push(body);
        let next = state.responses.lock().unwrap().remove(0);
        (StatusCode::OK, next)
    }

    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().canonicalize().unwrap();

    // Budget = 4,000 tokens (16,000 bytes). First read consumes ~10,000 bytes,
    // leaving a smaller `remaining_bytes` for the second read; place a token
    // secret every 100 bytes AND specifically straddling every offset in the
    // second file (or compute exact remaining_bytes by crafting two files!).
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "ui-bounds-tool-lookahead",
        "enabled": true,
        "heuristics_only": false,
        "provider_accounts": {
            "judge": {
                "api_keys": ["test-key"],
                "transports": {
                    "chat": {
                        "endpoint": "http://127.0.0.1:1/v1",
                        "format": "openai",
                        "auth_style": "bearer"
                    }
                }
            }
        },
        "provider_models": {
            "mock_judge": {
                "account_ref": "judge",
                "transport_ref": "chat",
                "model": "mock-judge"
            }
        },
        "judge": {
            "provider_chain": [{"provider_ref": "mock_judge"}],
            "context_token_budget": 4000,
            "script_inspection_lines": 0,
            "timeout_ms": 5000,
            "max_retries": 0,
            "retry_on_rate_limit": false
        },
        "audit": {
            "log_dir": workspace.join("audit"),
            "retention_days": 7
        }
    }))
    .unwrap();
    config.judge.context_token_budget = 4_000; // 16,000 bytes
    assert_eq!(config.judge.script_inspection_lines, 0);

    let call = bash_call("echo inspect");
    let heuristic = escalate_heuristic();
    let context = JudgeContext::empty(&config);
    let initial_prompt_len = build_judge_prompt(&call, &heuristic, &context, &config).len();
    assert!(initial_prompt_len > 0);

    let tool_calls = json!([
        {
            "id": "read-target",
            "type": "function",
            "function": {
                "name": "read_file",
                "arguments": json!({"path": "target.log"}).to_string()
            }
        }
    ]);
    let assistant_calls_len = tool_calls.to_string().len();
    let budget_bytes = (config.judge.context_token_budget as usize) * 4;
    let remaining_bytes = budget_bytes - assistant_calls_len;
    assert!(
        remaining_bytes > 1_000 && remaining_bytes < budget_bytes,
        "unexpected remaining_bytes={remaining_bytes}"
    );

    // Place a token-pattern secret starting EXACTLY 10 bytes before `remaining_bytes`,
    // preceded by whitespace so `\b` matches the token boundary.
    let secret = concat!("sk-a", "nt-api03-TOOLBUDGETSTRADDLE01234567");
    let mut target_body = "a".repeat(remaining_bytes - 11);
    target_body.push(' ');
    assert_eq!(target_body.len(), remaining_bytes - 10);
    target_body.push_str(secret);
    target_body.push_str(" AFTER_REMAINING_CUT\n");
    target_body.push_str(&"b".repeat(8_000));
    std::fs::write(workspace.join("target.log"), &target_body).unwrap();

    for use_scoped in [false, true] {
        let turn_1 = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": tool_calls
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string();
        let turn_2 = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "{\"action\":\"allow\",\"confidence\":0.9,\"risk_level\":\"low\",\"reasoning\":\"checked\",\"concerns\":[],\"suggestions\":[]}"
                },
                "finish_reason": "stop"
            }]
        })
        .to_string();

        let state = MockState {
            responses: Arc::new(Mutex::new(vec![turn_1, turn_2])),
            captured_requests: Arc::new(Mutex::new(Vec::new())),
        };
        let captured = state.captured_requests.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/chat/completions", post(handler))
                    .with_state(state),
            )
            .await
            .unwrap();
        });

        let mut cfg = config.clone();
        cfg.provider_accounts
            .get_mut("judge")
            .unwrap()
            .transports
            .get_mut("chat")
            .unwrap()
            .endpoint = format!("http://{addr}/v1");

        let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
        let guard = if use_scoped {
            JudgeFileGuard::new(&inner, Ok(workspace.clone()), &cfg)
                .for_command(&call, &FactsCache::new())
        } else {
            JudgeFileGuard::new(&inner, Ok(workspace.clone()), &cfg)
        };
        let counts = Arc::new(JudgeToolTally::default());
        let verdict = count_tool_calls(
            counts.clone(),
            run_judge_loop(&call, &heuristic, &context, &cfg, &guard),
        )
        .await
        .expect("judge should return a verdict");
        assert_eq!(verdict.action, JudgeAction::Allow);
        assert_eq!(counts.files_cut(), 1, "use_scoped={use_scoped}");

        let requests = captured.lock().unwrap();
        let tool_msg = requests[1]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "tool")
            .expect("tool result message must be present");
        let tool_text = tool_msg["content"].as_str().unwrap();
        assert!(
            tool_text.len() <= remaining_bytes,
            "tool read exceeded remaining_bytes (use_scoped={use_scoped}): {} > {remaining_bytes}",
            tool_text.len()
        );
        assert!(
            !tool_text.contains("sk-ant"),
            "unmasked prefix of straddling secret leaked at judge-tool remaining_bytes cut (use_scoped={use_scoped})"
        );
        assert!(
            !tool_text.contains("AFTER_REMAINING_CUT"),
            "content past remaining_bytes must stay cut (use_scoped={use_scoped})"
        );
    }
}

/// review #25372 & review #25376 non-blocking #1: even when
/// `judge.context_token_budget` is configured above 2,097,152 tokens (`u32::MAX`),
/// `scoped_file_read_bounds` and `executed_file_max_bytes` leave full
/// `REDACTION_LOOKAHEAD_BYTES` (8 KiB) headroom inside the 8 MiB backstop.
#[test]
fn huge_context_token_budget_preserves_redaction_lookahead_headroom_at_backstop() {
    for budget in [2_097_152u32, u32::MAX] {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.judge.context_token_budget = budget;
        let scoped = executed::scoped_file_read_bounds(&cfg);
        let exec_max = executed::executed_file_max_bytes(&cfg);
        assert_eq!(scoped.max_bytes, executed::EXECUTED_FILE_MAX_BOUND_BYTES);
        assert_eq!(exec_max, executed::EXECUTED_FILE_MAX_BOUND_BYTES);
        let fetch = executed::lookahead_read_bounds(scoped);
        assert_eq!(
            fetch.max_bytes - scoped.max_bytes,
            executed::REDACTION_LOOKAHEAD_BYTES,
            "budget={budget} must retain full 8 KiB redaction lookahead"
        );
        assert_eq!(fetch.max_bytes, executed::EXECUTED_FILE_BACKSTOP_BYTES);
    }
}

/// review #28392 (review #28396: the judge saw 8 KB of a script run this
/// way, behind a listed wrapper): a script run under `systemd-run --scope`
/// is the call's executed file, shown whole as under `timeout`; a service
/// unit, a property that is not a resource control, an environment name that
/// changes what loads, or an option the reader does not place is not.
#[tokio::test]
async fn a_script_run_in_a_systemd_run_scope_is_shown_whole() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    let external = tmp.path().join("gates");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&external).unwrap();
    let workspace = workspace.canonicalize().unwrap();
    let external = external.canonicalize().unwrap();
    let mut body = String::from("#!/usr/bin/env python3\n");
    for idx in 1..260 {
        body.push_str(&format!("# gate check step {idx:03}: padding text\n"));
    }
    let script = external.join("run.py");
    std::fs::write(&script, &body).unwrap();
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics.visible_command_programs = vec!["withlock".to_string()];
    let inner = LoopbackWrapper::with_config(WrapperConfig::for_workspace(workspace.clone()));
    let root = JudgeClientRoot::from_client_cwd(Some(workspace.to_str().unwrap()));
    let shown_whole = |command: String| {
        let inner = &inner;
        let root = &root;
        let config = &config;
        let script = script.to_str().unwrap().to_string();
        async move {
            let call = bash_call(&command);
            let facts = FactsCache::new();
            let reads = read_cache::ReadCache::new(inner);
            let guard = JudgeStageGuard::build(
                &reads,
                Some(root),
                config,
                &call,
                &facts,
                None,
                mw_core::config::ClientOs::host(),
            );
            let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
            let (context, _) = JudgeContext::collect_for_stage(
                &reads,
                &guard,
                Some(root),
                None,
                &call,
                config,
                None,
                &sinks,
                &facts,
            )
            .await;
            context
                .referenced_scripts
                .iter()
                .find(|shown| shown.path.as_deref() == Some(script.as_str()))
                .is_some_and(|shown| {
                    !shown.truncated && shown.content.contains("gate check step 259")
                })
        }
    };
    let quoted = format!("'{}'", script.display());
    // Red on master: the listed wrapper's inner command is placed by core
    // alone, and core did not place a file run in a scope. Outside a listed
    // wrapper the absolute file was already shown as one that may run.
    for prefix in [
        "withlock --shared -- systemd-run --user --scope --quiet -p MemoryMax=4G",
        "withlock --shared -- systemd-run --scope -pCPUQuota=50% nice -n 10",
        "systemd-run --user --scope --quiet -p MemoryMax=4G",
        "withlock --shared -- timeout 600",
    ] {
        let command = format!("{prefix} python3 {quoted}");
        assert!(shown_whole(command.clone()).await, "{command}");
    }
    for prefix in [
        "withlock --shared -- systemd-run --user",
        "withlock --shared -- systemd-run --scope -p BindPaths=/a:/b",
        "withlock --shared -- systemd-run --scope -E PYTHONPATH=/w",
        "withlock --shared -- systemd-run --scope --uid=1000",
        // Reviewer (review #28423): systemd-run rewrites `'$W'` first.
        "withlock --shared -- systemd-run --user --scope -E W=x python3 -W '$W'",
    ] {
        let command = format!("{prefix} python3 {quoted}");
        assert!(!shown_whole(command.clone()).await, "{command}");
    }
}
