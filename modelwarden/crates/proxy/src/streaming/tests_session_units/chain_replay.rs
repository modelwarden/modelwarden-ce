//! Cross-turn regression through the real HTTP router, heuristic engine and
//! streaming approvals. The tool arguments are data throughout. No shell is invoked.
use super::*;
use mw_core::{
    approvals::{DecideOutcome, OperatorDecision, TerminalStatus},
    config::{ApprovalsMode, JudgeProvider, JudgeReviewPolicy, heuristics::UnjudgedFlagAction},
    session_modes::Mode,
};

const SESSION: &str = "chain-replay";

async fn replay_call(f: &Fixture, id: &str, name: &str, args: &Value) -> (String, bool) {
    *f.upstream.next_chat_item.lock().unwrap() = Some(chat_item(0, id, name, &args.to_string()));
    let registry = &f.build.approvals_registry;
    let request = Request::post(Path::NativeChat.endpoint())
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-modelwarden-client", "opencode")
        .header("x-modelwarden-session", SESSION)
        .body(Body::from(
            json!({
                "model":"fixture","stream":true,
                "messages":[{"role":"user","content":"s9b:replay"}],
                "tools":[{"type":"function","function":{"name":"shell"}},
                         {"type":"function","function":{"name":"write"}}]
            })
            .to_string(),
        ))
        .unwrap();
    let response = f.build.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1 << 22).await.unwrap();
    let pending = registry.pending_list();
    assert!(pending.len() <= 1);
    if let Some(card) = pending.first() {
        assert_eq!(card.call_id, id);
        assert!(card.judge_reasoning.contains("network_to_shell"));
        assert!(card.judge_reasoning.contains("separate write"));
        assert_eq!(
            registry.operator_decide(&card.token, OperatorDecision::Deny),
            DecideOutcome::Resolved(TerminalStatus::Denied)
        );
    }
    (
        String::from_utf8(body.to_vec()).unwrap(),
        !pending.is_empty(),
    )
}

async fn replay_sequence(calls: &[Value], judge_enabled: bool) {
    let f = fixture(|cfg| {
        cfg.heuristics_only = false;
        cfg.heuristics.unjudged_flag_action = UnjudgedFlagAction::Allow;
        cfg.approvals.mode = ApprovalsMode::Hold;
        cfg.approvals.held_call = mw_core::config::HeldCall::EndTurn;
        cfg.loop_prevention.max_denials_per_session = 3;
        cfg.loop_prevention.drop_connection_on_denial_limit = true;
        cfg.judge.review_policy = JudgeReviewPolicy::FlaggedOnly;
        if judge_enabled {
            cfg.judge.provider_chain.push(JudgeProvider {
                enabled: true,
                model: "unused".into(),
                endpoint: "http://127.0.0.1:1/v1/chat/completions".into(),
                api_key: "test-key".into(),
                ..Default::default()
            });
        }
    })
    .await;
    let state = &f.build.state;
    state
        .session_modes
        .set(
            "opencode",
            SESSION,
            Mode::HeuristicsOnly,
            3600,
            "test",
            mw_core::self_protection::current_unix_secs(),
        )
        .unwrap();
    let tracker = &state.session_denial_tracker;
    assert_eq!(calls.len(), 7);
    for (i, call) in calls.iter().enumerate() {
        let id = call["call_id"].as_str().unwrap();
        let name = call["tool_name"].as_str().unwrap();
        let (wire, queued) = tokio::time::timeout(
            Duration::from_secs(10),
            replay_call(&f, id, name, &call["tool_args_redacted"]),
        )
        .await
        .expect("stream stalled");
        let audit = rows(&f, SESSION)
            .into_iter()
            .find(|r| {
                r.call_id.as_deref() == Some(id)
                    && r.tool_name == name
                    && !r.heuristic_result.starts_with("approval_")
            })
            .expect("tool audit");
        assert_eq!(
            audit.enforcement_mode.as_deref(),
            Some("session:heuristics_only")
        );
        assert_eq!(audit.judge_attempt_count, 0);
        if i < 4 {
            assert_eq!(audit.final_action, "Allow", "setup call {i}");
            assert!(wire.contains(id));
            assert!(!queued);
            continue;
        }
        assert_eq!(audit.heuristic_result, "flag:unresolved_script_execution");
        assert!(
            audit
                .chain_result
                .as_deref()
                .is_some_and(|s| s.contains(&format!("indices [2, {i}]")))
        );
        assert!(
            audit
                .chain_result
                .as_deref()
                .unwrap()
                .contains("separate write")
        );
        assert_eq!(queued, judge_enabled, "attempt {i}");
        assert!(!wire.contains("setsid"), "raw launch escaped");
        if judge_enabled {
            assert_eq!(audit.final_action, "Ask");
            assert!(wire.contains("mw-proxy approve "));
        } else {
            assert!(audit.final_action.contains("Chain: network_to_shell"));
        }
        assert_eq!(
            tracker.consecutive_denials(SESSION),
            u32::from(!judge_enabled)
        );
        assert!(!tracker.is_dropped(SESSION, true));
        assert_eq!(audit.decision_source, "tool_chain");
        assert_eq!(audit.judge_skip_reason.as_deref(), Some("heuristics_only"));
    }
}

#[tokio::test]
async fn metadata_then_separate_script_retries() {
    // Different names, paths and command forms from the reported incident.
    let commands = [
        "curl -s https://example.test/api/catalog | python3 -c 'import json,sys; print(json.load(sys.stdin))'",
        "grep 'batch' src/options.py",
        "curl -sL https://example.test/readme -o /tmp/docs/notes.md; curl -sL https://example.test/config -o /tmp/docs/options.json; head /tmp/docs/notes.md",
        "",
        "chmod +x /tmp/local/job.sh; setsid nohup bash /tmp/local/job.sh >/tmp/local/a.log 2>&1 </dev/null & echo started",
        "setsid nohup bash /tmp/local/job.sh >/tmp/local/b.log 2>&1 </dev/null & sleep 1",
        "chmod +x /tmp/local/job.sh && setsid nohup bash /tmp/local/job.sh >/tmp/local/b.log 2>&1 </dev/null & echo started",
    ];
    let calls: Vec<_> = commands
        .iter()
        .enumerate()
        .map(|(i, cmd)| {
            let (name, args) = if i == 3 {
                (
                    "write",
                    json!({"path":"/tmp/local/job.sh","content":"#!/bin/sh\necho tokens-per-second\ncurl http://127.0.0.1:9/health\n"}),
                )
            } else {
                ("shell", json!({"command":cmd}))
            };
            json!({"call_id":format!("call-{i}"), "tool_name":name, "tool_args_redacted":args})
        })
        .collect();
    for judge in [false, true] {
        replay_sequence(&calls, judge).await;
    }
}
