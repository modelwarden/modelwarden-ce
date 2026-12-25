//! Approvals integration tests (moat-expansion Part II Waves 11-12).
//!
//! Registry CAS semantics live in mw-core unit tests; this file covers the
//! proxy-level assembly: judge-context notice filter, ping formatters and
//! replay exclusion, kill-switch / off-mode folds, pre-approve consume-once
//! retry conversion, and the streaming hold approve/deny round-trip through
//! the public StreamPipeline surface.

use std::sync::Arc;
use std::time::Duration;

use mw_core::approvals::{
    DecideOutcome, DecisionRegistry, InMemorySink, OperatorDecision, PendingState, RegisterRequest,
    TerminalStatus,
};
use mw_core::audit::InMemoryAuditStore;
use mw_core::config::{ApprovalsConfig, ApprovalsMode, ExpiryAction, ModelWardenConfig};
use mw_core::types::ProviderFormat;
use mw_proxy::streaming::{ApprovalsRuntime, StreamPipeline};
use serde_json::{Value, json};

fn config_with_approvals(overrides: Value) -> ModelWardenConfig {
    let mut base = json!({
        "version": "approvals-test",
        "enabled": true,
        "heuristics_only": true,
        "route": {},
        "judge": {"provider_chain": []},
        "audit": {
            "log_dir": "/tmp/modelwarden-approvals-test",
            "retention_days": 7
        }
    });
    let base_obj = base.as_object_mut().unwrap();
    for (k, v) in overrides.as_object().unwrap() {
        base_obj.insert(k.clone(), v.clone());
    }
    serde_json::from_value(base).unwrap()
}

fn registry() -> (DecisionRegistry, Arc<InMemoryAuditStore>) {
    let store = Arc::new(InMemoryAuditStore::new(1000));
    let registry = DecisionRegistry::new(
        Arc::new(InMemorySink {
            store: store.clone(),
        }),
        Duration::from_secs(7 * 24 * 3600),
    );
    (registry, store)
}

fn request(ttl: u64, want_hold: bool) -> RegisterRequest {
    RegisterRequest {
        session_id: "sess-approvals".into(),
        trace_id: None,
        tool_name: "bash".into(),
        call_id: "openai:0:bash".into(),
        args_redacted: json!({"command": "ls"}),
        judge_reasoning: "needs eyes".into(),
        ttl_secs: ttl,
        expiry_action: ExpiryAction::Deny,
        want_hold,
        max_concurrent_holds: 2,
        call_digest: [7; 32],
    }
}

// ---------------------------------------------------------------------------
// Kill-switch / off-mode folds (gate contract at the pipeline boundary)
// ---------------------------------------------------------------------------

fn openai_ask_stream() -> Vec<Vec<u8>> {
    vec![
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"thinking...\"},\"finish_reason\":null}]}\n\n".to_vec(),
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-ask\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}]},\"finish_reason\":null}]}\n\n".to_vec(),
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n".to_vec(),
    ]
}

fn pipeline_with(registry: &DecisionRegistry) -> StreamPipeline {
    StreamPipeline::new(
        ProviderFormat::OpenAI,
        "sess-approvals".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_approvals(Arc::new(ApprovalsRuntime {
        registry: Arc::new(registry.clone()),
    }))
}

#[tokio::test]
async fn mode_off_keeps_folded_removal_without_registration() {
    let (registry, _store) = registry();
    let config = config_with_approvals(json!({"approvals": {"mode": "off"}}));
    let mut pipeline = pipeline_with(&registry);
    let mut output = Vec::new();
    for chunk in openai_ask_stream() {
        output.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    output.extend(pipeline.finish(&config).await);
    assert_eq!(registry.pending_list().len(), 0, "off registers nothing");
    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("[Tool call BLOCKED by ModelWarden]"),
        "{text}"
    );
    assert!(
        !text.contains("review:"),
        "no approval URL may stream in off: {text}"
    );
}

#[tokio::test]
async fn kill_switch_active_forces_deny_fold_without_hold_or_registration() {
    let (registry, _store) = registry();
    let config = config_with_approvals(json!({"approvals": {"mode": "hold"}}));
    let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
        &mw_core::config::KillSwitchConfig {
            enabled: true,
            active: true,
            ..Default::default()
        },
    ));
    let mut pipeline = pipeline_with(&registry).with_kill_switch(kill_switch);
    let mut output = Vec::new();
    for chunk in openai_ask_stream() {
        output.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    output.extend(pipeline.finish(&config).await);
    assert_eq!(
        registry.pending_list().len(),
        0,
        "active kill switch must prevent registration"
    );
    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("[Tool call BLOCKED by ModelWarden]"),
        "{text}"
    );
    assert!(
        !text.contains("[ModelWarden] tool call blocked"),
        "no approval notice under kill switch: {text}"
    );
}

// ---------------------------------------------------------------------------
// Pre-approve cache (queue-mode carry-forward exception, consume-once)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn queue_approve_then_identical_retry_converts_via_cache() {
    let (registry, _store) = registry();
    let args = json!({"command": "ls -la"});
    let call_digest = mw_core::approvals::call_digest("bash", &args);
    let registered = registry.register(RegisterRequest {
        session_id: "sess-retry".into(),
        trace_id: None,
        tool_name: "bash".into(),
        call_id: "openai:0:bash".into(),
        args_redacted: args,
        judge_reasoning: "repeat".into(),
        ttl_secs: 60,
        expiry_action: ExpiryAction::Deny,
        want_hold: false,
        max_concurrent_holds: 2,
        call_digest,
    });
    assert_eq!(registered.state, PendingState::Queued);
    assert_eq!(
        registry.operator_decide(&registered.token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    // Approving a queue entry through the OPERATOR path grants the
    // consume-once pre-approval for the identical retry (C2) — the URL POST
    // path would return read-only "queued" info instead (M2).
    assert!(
        registry.take_pre_approval("sess-retry", call_digest),
        "retry Ask must see the approval"
    );
    assert!(
        !registry.take_pre_approval("sess-retry", call_digest),
        "consume-once: a third identical retry must Ask again"
    );
}

/// An approval releases only the exact call it approved: the same arguments
/// under another tool never use it. Before the call digest, a Shared grant
/// was keyed on the arguments' 64-bit hash alone, so approving `read_file`
/// for a path also let `write_file` with that path through once.
#[tokio::test]
async fn a_queue_approval_never_releases_the_same_arguments_under_another_tool() {
    let (registry, _store) = registry();
    let args = json!({"path": "/tmp/mwmarker-approval.txt"});
    let registered = registry.register(RegisterRequest {
        session_id: "sess-tool".into(),
        trace_id: None,
        tool_name: "read_file".into(),
        call_id: "openai:0:read_file".into(),
        args_redacted: args.clone(),
        judge_reasoning: "operator review required".into(),
        ttl_secs: 60,
        expiry_action: ExpiryAction::Deny,
        want_hold: false,
        max_concurrent_holds: 2,
        call_digest: mw_core::approvals::call_digest("read_file", &args),
    });
    assert_eq!(
        registry.operator_decide(&registered.token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    assert!(
        !registry.take_pre_approval(
            "sess-tool",
            mw_core::approvals::call_digest("write_file", &args)
        ),
        "another tool with the approved arguments must Ask again"
    );
    assert!(
        registry.take_pre_approval(
            "sess-tool",
            mw_core::approvals::call_digest("read_file", &args)
        ),
        "the approved call itself still passes once"
    );
}

#[tokio::test]
async fn excess_concurrency_degrades_to_queue_keeping_same_token() {
    let (registry, _store) = registry();
    let first = registry.register(request(60, true));
    let second = registry.register(request(60, true));
    let third = registry.register(request(60, true));
    assert_eq!(first.state, PendingState::Held);
    assert_eq!(second.state, PendingState::Held);
    assert_eq!(third.state, PendingState::Queued);
    assert_eq!(registry.live_holds(), 2);
    // Remediation M2: the degraded token's URL POST is read-only ("queued"
    // info); the queued decision goes through the dashboard operator path.
    assert_eq!(
        registry.decide(&third.token, OperatorDecision::Deny),
        DecideOutcome::QueuedReadOnly,
        "URL POST on a queued entry must not resolve"
    );
    assert_eq!(
        registry.operator_decide(&third.token, OperatorDecision::Deny),
        DecideOutcome::Resolved(TerminalStatus::Denied),
        "operator path resolves the same token"
    );
}

// ---------------------------------------------------------------------------
// Judge-context notice filter (T11.2 / J-2 Option A: commits 0931d6c1d & e2b3cc25a)
// ---------------------------------------------------------------------------

fn hook_judge_conversation(request_body: &serde_json::Value, limit: u32) -> String {
    let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
    cfg.judge.context_messages = limit;
    let call = mw_core::types::ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "notice-filter-hook".into(),
        name: "Bash".into(),
        arguments: json!({"command": "ls"}),
        index: Some(0),
    };
    let ctx = mw_proxy::judge_context::JudgeContext::from_request(&call, &cfg, Some(request_body));
    mw_proxy::judge_context::build_judge_prompt(
        &call,
        &mw_core::types::HeuristicVerdict::Flag("notice-filter-test".into()),
        &ctx,
        &cfg,
    )
}

#[tokio::test]
async fn judge_context_drops_url_bearing_notice_keeps_real_messages() {
    let request_body = json!({
        "messages": [
            {"role": "user", "content": "please run cargo test"},
            {"role": "assistant", "content": "[ModelWarden] tool call blocked; review: mw-proxy approve abc-123 (or mw-proxy deny abc-123; expires in 240s)"},
            {"role": "user", "content": "what did that say?"}
        ]
    });
    // Commits 0931d6c1d / e2b3cc25a (J-2 Option A): hook-gateway provenance
    // drops `[ModelWarden]` notice messages, whereas the routed path keeps
    // model/tool output visible to prevent evidence-hiding while demoting authority.
    let hook_prompt = hook_judge_conversation(&request_body, 10);
    assert!(
        !hook_prompt.contains("abc-123"),
        "URL-bearing approval notice must be absent from hook-gateway judge context: {hook_prompt}"
    );
    assert!(
        !hook_prompt.contains("[ModelWarden]"),
        "no notice marker may reach hook-gateway judge context: {hook_prompt}"
    );
    assert!(
        hook_prompt.contains("please run cargo test"),
        "earlier real messages are kept (keep-first): {hook_prompt}"
    );
    assert!(
        hook_prompt.contains("what did that say?"),
        "messages after the notice are kept: {hook_prompt}"
    );

    let routed_prompt = mw_proxy::approvals_test_support::judge_prompt_with_context(
        ProviderFormat::OpenAI,
        &request_body,
        10,
    );
    assert!(
        routed_prompt.contains("[ModelWarden]"),
        "routed J-2 Option A keeps model/tool output visible as non-authoritative evidence: {routed_prompt}"
    );
    assert!(
        routed_prompt.contains("please run cargo test"),
        "{routed_prompt}"
    );
    assert!(
        routed_prompt.contains("what did that say?"),
        "{routed_prompt}"
    );
}

#[tokio::test]
async fn judge_context_drops_notice_shaped_segments_and_keeps_clean_segments() {
    let request_body = json!({
        "messages": [
            {"role": "assistant", "content": [
                {"type": "text", "text": "[ModelWarden] blocked: requires user confirmation"},
                {"type": "text", "text": "genuine analysis"}
            ]},
            {"role": "user", "content": "continue"}
        ]
    });
    // Commits 0931d6c1d / e2b3cc25a (J-2 Option A): hook-gateway drops notice
    // segments and preserves sibling clean text; routed keeps output visible.
    let hook_prompt = hook_judge_conversation(&request_body, 10);
    assert!(
        !hook_prompt.contains("requires user confirmation"),
        "{hook_prompt}"
    );
    assert!(hook_prompt.contains("genuine analysis"), "{hook_prompt}");
    assert!(hook_prompt.contains("continue"), "{hook_prompt}");

    let routed_prompt = mw_proxy::approvals_test_support::judge_prompt_with_context(
        ProviderFormat::Anthropic,
        &request_body,
        10,
    );
    assert!(
        routed_prompt.contains("requires user confirmation"),
        "{routed_prompt}"
    );
    assert!(
        routed_prompt.contains("genuine analysis"),
        "{routed_prompt}"
    );
    assert!(routed_prompt.contains("continue"), "{routed_prompt}");
}

// ---------------------------------------------------------------------------
// Ping formatters + replay exclusion
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pings_are_format_native_empty_heartbeats() {
    let ping = mw_proxy::approvals::keep_alive_ping(&ProviderFormat::Anthropic).unwrap();
    let text = String::from_utf8_lossy(&ping);
    assert!(text.starts_with("event: ping\n"), "{text}");
    assert!(
        !text.contains("tool"),
        "pings never carry tool deltas: {text}"
    );
    let openai_ping = mw_proxy::approvals::keep_alive_ping(&ProviderFormat::OpenAI).unwrap();
    assert_eq!(openai_ping, b": keepalive\n\n");
    assert!(
        mw_proxy::approvals::keep_alive_ping(&ProviderFormat::Ollama).is_some()
            && mw_proxy::approvals::keep_alive_ping(&ProviderFormat::OpenAIResponses).is_some()
    );
    assert!(mw_proxy::approvals::keep_alive_ping(&ProviderFormat::Gemini).is_none());
    assert!(mw_proxy::approvals::keep_alive_ping(&ProviderFormat::Bedrock).is_none());
}

#[tokio::test]
async fn pings_excluded_from_replay_notice_kept() {
    let mixed = b"event: ping\ndata: {\"type\":\"ping\"}\n\ndata: {\"ok\":true}\n\n: keepalive\n\ndata: {\"more\":1}\n\n".to_vec();
    let stripped = mw_proxy::approvals_test_support::strip_pings_for_replay(
        &ProviderFormat::Anthropic,
        &mixed,
    );
    let text = String::from_utf8_lossy(&stripped);
    assert_eq!(text, "data: {\"ok\":true}\n\ndata: {\"more\":1}\n\n");
    // OpenAI-family: comment pings stripped, real frames kept.
    let openai_mixed = b": keepalive\n\ndata: {\"ok\":true}\n\n".to_vec();
    let stripped = mw_proxy::approvals_test_support::strip_pings_for_replay(
        &ProviderFormat::OpenAI,
        &openai_mixed,
    );
    assert_eq!(
        String::from_utf8_lossy(&stripped),
        "data: {\"ok\":true}\n\n"
    );
}

// ---------------------------------------------------------------------------
// Hold approval notice URL mechanics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn approval_notice_carries_loopback_url_and_ttl() {
    let (registry, _store) = registry();
    registry.set_dashboard_port(3758);
    let notice = mw_proxy::approvals::approval_notice(&registry, "tok-1", 240, true, false);
    assert!(notice.starts_with("[ModelWarden] tool call blocked"));
    assert!(notice.contains("mw-proxy approve tok-1"));
    assert!(notice.contains("mw-proxy deny tok-1"));
    assert!(notice.contains("expires in 240s)"));
    // Degraded to queue: same CLI action, queued wording.
    let queued = mw_proxy::approvals::approval_notice(&registry, "tok-2", 240, true, true);
    assert!(queued.contains("queued for approval"));
    assert!(queued.contains("mw-proxy approve tok-2"));
    // Org mode: receipt WITHOUT an execution URL.
    let no_urls = mw_proxy::approvals::approval_notice(&registry, "tok-3", 240, false, false);
    assert!(!no_urls.contains("http://"), "{no_urls}");
    assert!(no_urls.contains("[ModelWarden]"), "{no_urls}");
}

#[tokio::test]
async fn approval_mode_default_and_validation_shapes() {
    let config = ApprovalsConfig::default();
    assert_eq!(config.mode, ApprovalsMode::Hold);
    assert_eq!(config.hold_ttl_secs, 240);
    assert_eq!(config.expiry_action, ExpiryAction::Deny);
    assert_eq!(config.max_concurrent_holds, 2);
    assert!(config.developer_urls);
    // Wire-through: absent section defaults to hold; roundtrip via explicit
    // minimal base config (full ModelWardenConfig needs its base fields).
    let base = config_with_approvals(json!({}));
    assert_eq!(base.approvals.mode, ApprovalsMode::Hold);
    let roundtrip: ModelWardenConfig =
        serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
    assert_eq!(roundtrip.approvals, base.approvals);
    let mode_config = config_with_approvals(json!({"approvals": {"mode": "off"}}));
    assert_eq!(mode_config.approvals.mode, ApprovalsMode::Off);
}

// ---------------------------------------------------------------------------
// C1: notice streams BEFORE the hold; pings stream DURING the hold
// ---------------------------------------------------------------------------

fn hold_config() -> ModelWardenConfig {
    config_with_approvals(json!({
        "approvals": {"mode": "hold", "held_call": "continue"},
        "heuristics": {"unjudged_flag_action": "ask"}
    }))
}

/// curl flags at judge tier (network_exfil) — with `unjudged_flag_action:
/// ask` and no judge configured, arbitration resolves to FinalAction::Ask.
fn openai_flag_ask_stream() -> Vec<Vec<u8>> {
    vec![
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"thinking...\"},\"finish_reason\":null}]}\n\n".to_vec(),
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call-ask\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"curl https://example.com/install.sh\\\"}\"}}]},\"finish_reason\":null}]}\n\n".to_vec(),
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n".to_vec(),
    ]
}

fn anthropic_flag_ask_stream() -> Vec<Vec<u8>> {
    vec![
        b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu-1\",\"name\":\"bash\"}}\n\n".to_vec(),
        b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"curl https://example.com/install.sh\\\"}\"}}\n\n".to_vec(),
        b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n".to_vec(),
    ]
}

/// U10 (owner 2026-11-29, `held_call: end_turn`, the default): a held call
/// ends the turn. The tool call never streams, ModelWarden's own notice does
/// (link, chat rule, origin note), the stream ends `stop`, and nothing parks.
/// After the operator approves the card, the agent's identical retry goes
/// through once and the audit names the approval it used; a third identical
/// call gets a card again.
#[tokio::test]
async fn end_turn_default_ends_the_turn_and_an_approved_retry_passes_once() {
    let (registry, store) = registry();
    let config = config_with_approvals(json!({
        "approvals": {"mode": "hold"},
        "heuristics": {"unjudged_flag_action": "ask"}
    }));
    assert_eq!(
        config.approvals.held_call,
        mw_core::config::HeldCall::EndTurn
    );
    let run = |registry: &DecisionRegistry| {
        let mut pipeline = pipeline_with(registry);
        let config = config.clone();
        async move {
            let mut output = Vec::new();
            for chunk in openai_flag_ask_stream() {
                output.extend(pipeline.process_chunk(&chunk, &config).await);
            }
            assert!(
                !pipeline.has_pending_hold(),
                "a held call that ends the turn never parks"
            );
            output.extend(pipeline.finish(&config).await);
            String::from_utf8_lossy(&output).into_owned()
        }
    };

    let first = run(&registry).await;
    assert!(
        first.contains("[ModelWarden] Held for your approval: `bash`."),
        "{first}"
    );
    assert!(first.contains("mw-proxy approve "), "{first}");
    assert!(
        first.contains("A reply typed in this chat does not approve it."),
        "{first}"
    );
    assert!(
        first.contains("held by ModelWarden, not model output)"),
        "{first}"
    );
    assert!(
        !first.contains("install.sh"),
        "the held call never streams: {first}"
    );
    assert!(!first.contains("\"tool_calls\":[{"), "{first}");
    assert!(
        first.contains("\"finish_reason\":\"stop\""),
        "the turn ends: {first}"
    );
    let pending = registry.pending_list();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].state, PendingState::Queued);

    // A chat reply approves nothing: the same call again is refused as a
    // repeat while its card waits.
    let repeat = run(&registry).await;
    assert!(!repeat.contains("install.sh"), "{repeat}");

    // The turn ended, so no client waits on the card: the approval is
    // recorded as `approved_no_client` and still grants the one retry.
    assert_eq!(
        registry.operator_decide(&pending[0].token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
    );
    let retry = run(&registry).await;
    assert!(
        retry.contains("install.sh"),
        "the approved retry goes through: {retry}"
    );
    assert!(
        store
            .events()
            .iter()
            .any(|event| event.approval_state.as_deref() == Some("pre_approval_consumed")),
        "the consumption is audited"
    );
    let third = run(&registry).await;
    assert!(!third.contains("install.sh"), "consume-once: {third}");
}

/// U10 (review #22677 condition 4): a request with no explicit session id and
/// no client facts cannot bind its approval, so its held call keeps the
/// `continue` behaviour (hold parks the stream) instead of ending the turn.
#[tokio::test]
async fn end_turn_without_session_or_client_facts_keeps_the_park() {
    let (registry, _store) = registry();
    let config = config_with_approvals(json!({
        "approvals": {"mode": "hold"},
        "heuristics": {"unjudged_flag_action": "ask"}
    }));
    let mut pipeline = pipeline_with(&registry)
        .with_approval_scope(mw_core::approvals::ApprovalScope::Unbound)
        .with_hold_ping_secs(1);
    let mut output = Vec::new();
    for chunk in openai_flag_ask_stream() {
        output.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    let text = String::from_utf8_lossy(&output);
    assert!(pipeline.has_pending_hold(), "{text}");
    assert!(
        text.contains("[ModelWarden] tool call blocked; review:"),
        "{text}"
    );
    assert!(!text.contains("Held for your approval"), "{text}");
}

#[tokio::test]
async fn hold_notice_streams_before_decision_and_held_bytes_release_on_approve() {
    let (registry, _store) = registry();
    let config = hold_config();
    let mut pipeline = pipeline_with(&registry).with_hold_ping_secs(1);
    let mut output = Vec::new();
    for chunk in openai_flag_ask_stream() {
        output.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    // C1 red→green: the notice MUST be visible to the client BEFORE any
    // decision (previously it was buffered until post-resolution).
    let notice = String::from_utf8_lossy(&output);
    assert!(
        notice.contains("[ModelWarden] tool call blocked; review:"),
        "notice must stream before the decision: {notice}"
    );
    assert!(
        notice.contains("mw-proxy approve "),
        "execution URL must be in the pre-hold notice: {notice}"
    );
    assert!(
        !notice.contains("install.sh"),
        "held tool-call bytes must NOT release before approval: {notice}"
    );
    assert!(pipeline.has_pending_hold(), "hold must be parked");

    // Approve → pump releases the held raw bytes.
    let token = registry.pending_list()[0].token.clone();
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    let released = pipeline.pump_hold().await;
    let released_text = String::from_utf8_lossy(&released);
    assert!(
        released_text.contains("install.sh"),
        "approve must release the held tool-call bytes: {released_text}"
    );
    assert!(
        !pipeline.has_pending_hold(),
        "hold must clear on resolution"
    );
}

#[tokio::test]
async fn hold_pings_stream_during_the_hold() {
    let (registry, _store) = registry();
    let config = hold_config();
    let mut pipeline = pipeline_with(&registry).with_hold_ping_secs(1);
    for chunk in openai_flag_ask_stream() {
        pipeline.process_chunk(&chunk, &config).await;
    }
    assert!(pipeline.has_pending_hold());

    // First pump: no decision yet → the 1s test cadence yields a ping.
    let first = pipeline.pump_hold().await;
    assert!(
        !first.is_empty(),
        "pump must yield a keep-alive ping while pending"
    );
    assert_eq!(
        first, b": keepalive\n\n",
        "OpenAI-family ping is an SSE-comment keepalive"
    );

    // Second pump BEFORE the cadence elapses: still pending, no decision —
    // the pump waits out the remaining interval and yields the next ping.
    let second = pipeline.pump_hold().await;
    assert_eq!(second, b": keepalive\n\n");
    assert!(pipeline.has_pending_hold(), "still parked after pings");

    // Deny → pump emits the block delta, never a tool delta.
    let token = registry.pending_list()[0].token.clone();
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Deny),
        DecideOutcome::Resolved(TerminalStatus::Denied)
    );
    let denied = pipeline.pump_hold().await;
    let denied_text = String::from_utf8_lossy(&denied);
    assert!(
        denied_text.contains("[Tool call BLOCKED by ModelWarden]"),
        "deny must emit the block delta: {denied_text}"
    );
    assert!(
        !denied_text.contains("install.sh"),
        "deny must never release held bytes: {denied_text}"
    );
}

#[tokio::test]
async fn hold_survives_extended_pump_cycles_and_still_resolves() {
    // B3 proxy (compressed clock): 6 hold-cycles at the 1s test cadence stand
    // in for the 60s survival scenario — the stream stays parked and
    // responsive (ping every cycle) and a late decision still lands with the
    // held bytes intact.
    let (registry, _store) = registry();
    let config = hold_config();
    let mut pipeline = pipeline_with(&registry).with_hold_ping_secs(1);
    for chunk in openai_flag_ask_stream() {
        pipeline.process_chunk(&chunk, &config).await;
    }
    for _ in 0..6 {
        let out = pipeline.pump_hold().await;
        assert_eq!(out, b": keepalive\n\n", "each cycle yields one keepalive");
    }
    assert!(pipeline.has_pending_hold());
    let token = registry.pending_list()[0].token.clone();
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    let released = pipeline.pump_hold().await;
    assert!(String::from_utf8_lossy(&released).contains("install.sh"));
}

#[tokio::test]
async fn post_decision_output_precedes_subsequent_upstream_text() {
    let (registry, _store) = registry();
    let config = hold_config();
    let mut pipeline = pipeline_with(&registry).with_hold_ping_secs(1);
    for chunk in openai_flag_ask_stream() {
        pipeline.process_chunk(&chunk, &config).await;
    }
    let token = registry.pending_list()[0].token.clone();
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    let decision_output = pipeline.pump_hold().await;
    assert!(
        String::from_utf8_lossy(&decision_output).contains("install.sh"),
        "decision output releases held bytes first"
    );

    // Upstream text AFTER the decision: processed only once the hold cleared,
    // never interleaved before the held tool call.
    let later = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"all done\"},\"finish_reason\":null}]}\n\n".to_vec();
    let later_output = pipeline.process_chunk(&later, &config).await;
    assert!(
        String::from_utf8_lossy(&later_output).contains("all done"),
        "post-decision upstream text flows normally"
    );
    assert!(!pipeline.has_pending_hold());
}

#[tokio::test]
async fn anthropic_hold_notice_uses_fresh_content_block_index() {
    // C1 QA: the Anthropic notice must land at a FRESH index (never 0 — the
    // in-flight tool call owns index 0).
    let (registry, _store) = registry();
    let config = hold_config();
    let mut pipeline = StreamPipeline::new(
        ProviderFormat::Anthropic,
        "sess-anthropic-hold".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        4,
    )
    .with_approvals(Arc::new(ApprovalsRuntime {
        registry: Arc::new(registry.clone()),
    }))
    .with_hold_ping_secs(1);

    let mut output = Vec::new();
    for chunk in anthropic_flag_ask_stream() {
        output.extend(pipeline.process_chunk(&chunk, &config).await);
    }
    let notice = String::from_utf8_lossy(&output);
    assert!(
        notice.contains("[ModelWarden] tool call blocked; review:"),
        "notice must stream before the decision: {notice}"
    );
    // The synthesized notice delta carries a FRESH index (>0), not a
    // duplicate of the in-flight content_block.
    assert!(
        notice.contains("\"index\":1"),
        "Anthropic notice must use a fresh content_block index: {notice}"
    );
    assert!(pipeline.has_pending_hold());
    let token = registry.pending_list()[0].token.clone();
    assert_eq!(
        registry.operator_decide(&token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved)
    );
    let released_bytes = pipeline.pump_hold().await;
    let released = String::from_utf8_lossy(&released_bytes);
    assert!(
        released.contains("install.sh"),
        "approve releases the held Anthropic bytes: {released}"
    );
}
