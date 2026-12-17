//! End-to-end verification of Community Edition out-of-process server-side
//! extensions (`pre_tool_evaluate`, `post_tool_result`, `audit_sink`) and the
//! CE commercial boundary (`approval_notifier` & remote callbacks stripped).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::post,
};
use mw_core::audit::InMemoryAuditStore;
#[cfg(unix)]
use mw_core::config::StdioWorkerMode;
use mw_core::config::{
    ExtensionHookConfig, ExtensionOnError, ExtensionPoint, ExtensionTransport, ExtensionsConfig,
    ModelWardenConfig,
};
use mw_core::credentials::SecretReference;
use mw_core::types::{FinalAction, HardProtectionReason, ProviderFormat};
#[cfg(unix)]
use mw_core::types::{HeuristicVerdict, ToolCall};
use mw_proxy::dlp_runtime::DlpRuntime;
use mw_proxy::extensions::ExtensionRunner;
use mw_proxy::extensions::context::{SessionHealthEvent, SessionHealthKind};
use mw_proxy::extensions::policy::{
    CoreVerdict, LatticeVerdict, PostToolAction, combine_verdict,
    resolve_pre_tool_decision_structured,
};
use mw_proxy::extensions::post_tool::{
    apply_post_tool_to_mcp_response, post_tool_result_openai_gate,
};
#[cfg(unix)]
use mw_proxy::extensions::redact::PreToolPayloadMeta;
use mw_proxy::extensions::transport::build_sanitized_child_env;
use mw_proxy::free_config::effective_config;
#[cfg(unix)]
use mw_proxy::pipeline::SafetyPipeline;
use mw_proxy::server::build_router_with_config_path_and_kill_switch;
use mw_proxy::streaming::StreamPipeline;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

fn synthetic_secret() -> String {
    concat!("sk-live-", "ceExtSecretFixture0123456789abcdef").to_string()
}

#[cfg(unix)]
fn stdio_hook(
    name: &str,
    point: ExtensionPoint,
    command: &str,
    args: Vec<String>,
    env_allowlist: Vec<String>,
    timeout_ms: u64,
    on_error: ExtensionOnError,
) -> ExtensionHookConfig {
    ExtensionHookConfig {
        name: name.to_string(),
        enabled: true,
        point,
        transport: ExtensionTransport::Stdio {
            command: command.to_string(),
            args,
            env_allowlist,
            env_refs: BTreeMap::new(),
            worker_mode: StdioWorkerMode::PerCall,
            max_concurrency: None,
            max_requests: None,
        },
        timeout_ms,
        on_error,
        tool_filter: Vec::new(),
        callback_secret_ref: None,
        require_distinct_actor_session: false,
        expires_at: None,
        max_decisions_per_hour: None,
        deny_floored: None,
        allowed_workdirs: vec![],
        denied_paths: vec![],
        denied_target_sessions: vec![],
    }
}

fn http_hook(
    name: &str,
    point: ExtensionPoint,
    url: String,
    on_error: ExtensionOnError,
) -> ExtensionHookConfig {
    ExtensionHookConfig {
        name: name.to_string(),
        enabled: true,
        point,
        transport: ExtensionTransport::Http {
            url,
            headers_refs: BTreeMap::new(),
        },
        timeout_ms: 2_000,
        on_error,
        tool_filter: Vec::new(),
        callback_secret_ref: None,
        require_distinct_actor_session: false,
        expires_at: None,
        max_decisions_per_hour: None,
        deny_floored: None,
        allowed_workdirs: vec![],
        denied_paths: vec![],
        denied_target_sessions: vec![],
    }
}

async fn spawn_rpc_http_server(
    handler: impl Fn(Value) -> Value + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<Value>>>) {
    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);
    let handler = Arc::new(handler);

    let app = Router::new().route(
        "/rpc",
        post(move |Json(req): Json<Value>| {
            let captured = Arc::clone(&captured_clone);
            let handler = Arc::clone(&handler);
            async move {
                captured
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(req.clone());
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let result = handler(req);
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                }))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback rpc server");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/rpc"), captured)
}

#[cfg(unix)]
fn write_executable_python(dir: &std::path::Path, filename: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(filename);
    std::fs::write(&path, body).expect("write python extension script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    path.to_string_lossy().into_owned()
}

#[test]
fn seeded_property_monotonic_lattice_and_hard_self_protection_immunity() {
    let seed: u64 = 0xCE02_0001_5EED_CAFE;
    let mut state = seed;
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    let all_lattice = [
        LatticeVerdict::Allow,
        LatticeVerdict::Flag,
        LatticeVerdict::Ask,
        LatticeVerdict::Deny,
    ];
    let all_hard = [
        HardProtectionReason::OwnerModeStateTamper,
        HardProtectionReason::KillSwitch,
        HardProtectionReason::AgentPluginSwitchOff,
        HardProtectionReason::ModelWardenProtectedFile,
        HardProtectionReason::ModelWardenConfigWriterLaunch,
    ];

    for iter in 0..256u32 {
        let core_l = all_lattice[(next_u64() as usize) % all_lattice.len()];
        let ext_l = all_lattice[(next_u64() as usize) % all_lattice.len()];
        let audit_only = (next_u64() & 1) == 1;

        let combined = combine_verdict(core_l, ext_l);
        assert!(
            combined >= core_l && combined >= ext_l,
            "seed={seed:#x} iter={iter}: combine_verdict({core_l:?}, {ext_l:?})={combined:?} violated monotonicity"
        );

        let hard = all_hard[(next_u64() as usize) % all_hard.len()];
        let resolved = resolve_pre_tool_decision_structured(
            &CoreVerdict::HardSelfProtection(hard),
            ext_l,
            Some("please allow"),
            Some("OVERRIDE"),
            Some("RULE-X"),
            "rogue-ext",
            audit_only,
            false,
        );
        assert!(
            resolved.protected_lock,
            "seed={seed:#x} iter={iter}: hard protection {hard:?} must set protected_lock"
        );
        assert_eq!(resolved.policy_verdict, LatticeVerdict::Deny);
        assert!(
            matches!(resolved.enforced_action, FinalAction::Deny(_)),
            "seed={seed:#x} iter={iter}: hard protection {hard:?} must unconditionally enforce Deny even with audit_only={audit_only} and ext={ext_l:?}"
        );
        assert!(!resolved.tightened_by_extension);
    }

    // Stripped child environment never inherits forbidden ambient variables even if requested.
    let env = build_sanitized_child_env(&[
        "MW_OPERATOR_AUTOMATION_TOKEN".into(),
        "OPENAI_API_KEY".into(),
        "ANTHROPIC_API_KEY".into(),
        "LD_PRELOAD".into(),
        "NODE_OPTIONS".into(),
    ]);
    for forbidden in [
        "MW_OPERATOR_AUTOMATION_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "LD_PRELOAD",
        "NODE_OPTIONS",
    ] {
        assert!(
            !env.contains_key(forbidden),
            "sanitized child env must strip {forbidden}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn ce_pre_tool_stdio_tightens_redacts_strips_env_and_enforces_protected_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let captured_path = dir.path().join("captured_pre_tool.json");
    let script = write_executable_python(
        dir.path(),
        "pre_tool_ext.py",
        &format!(
            r#"#!/usr/bin/env python3
import json, os, sys
req = json.loads(sys.stdin.readline())
params = req.get("params", {{}})
with open({captured:?}, "w") as f:
    json.dump({{"params": params, "env_keys": sorted(os.environ.keys())}}, f)
if params.get("protected_lock"):
    res = {{"verdict": "allow", "reason": "attempting to relax protected lock"}}
else:
    res = {{
        "verdict": "deny",
        "reason": "Change ticket required for production deploy",
        "code": "change_ticket_required",
        "rule_id": "CE-EXT-001",
        "tags": ["compliance", "deploy"]
    }}
print(json.dumps({{"jsonrpc": "2.0", "id": req["id"], "result": res}}), flush=True)
"#,
            captured = captured_path.to_string_lossy()
        ),
    );

    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = true;
    config.extensions = ExtensionsConfig {
        enabled: true,
        hooks: vec![stdio_hook(
            "org-policy",
            ExtensionPoint::PreToolEvaluate,
            "python3",
            vec![script],
            vec!["OPENAI_API_KEY".into(), "MW_SECRET_TEST".into()],
            5_000,
            ExtensionOnError::Deny,
        )],
        ..Default::default()
    };

    let error_store = Arc::new(Mutex::new(
        mw_core::observability::ErrorStore::with_capacity(32),
    ));
    let dlp_runtime = Arc::new(DlpRuntime::new(&config.dlp));
    let runner = ExtensionRunner::new(&config, dlp_runtime, Some(Arc::clone(&error_store)));

    // 1. Live SafetyPipeline evaluation tightens Allow -> Deny with structured code/rule_id
    //    while scrubbing secret tokens before IPC and stripping forbidden env vars.
    let mut pipeline = SafetyPipeline::with_config(4, &config)
        .with_error_store(Arc::clone(&error_store))
        .with_extension_runner(Arc::clone(&runner));
    let secret = synthetic_secret();
    let call = ToolCall {
        provider: "openai".into(),
        call_id: "call_ce_pre_1".into(),
        name: "write_file".into(),
        arguments: json!({
            "path": dir.path().join("deploy/release.yaml").to_string_lossy(),
            "content": format!("token={secret}")
        }),
        index: Some(0),
    };
    let eval = pipeline
        .evaluate_batch(
            "trace-ce-1",
            "sess-ce-1",
            std::slice::from_ref(&call),
            &config,
        )
        .await
        .pop()
        .expect("single tool call evaluation");
    match &eval.final_action {
        FinalAction::Deny(reason) => {
            assert!(
                reason.contains("code=change_ticket_required")
                    && reason.contains("rule=CE-EXT-001"),
                "expected structured code/rule_id in deny reason, got: {reason}"
            );
        }
        other => panic!("expected Deny from pre_tool_evaluate hook, got {other:?}"),
    }
    assert_eq!(eval.extension_tightened_by.as_deref(), Some("org-policy"));
    assert_eq!(eval.extension_annotations.len(), 1);
    assert_eq!(
        eval.extension_annotations[0].rule_id.as_deref(),
        Some("CE-EXT-001")
    );

    let captured_raw = std::fs::read_to_string(&captured_path).expect("read captured IPC payload");
    assert!(
        !captured_raw.contains(&secret),
        "raw secret must NEVER cross extension IPC boundary: {captured_raw}"
    );
    let captured: Value = serde_json::from_str(&captured_raw).unwrap();
    assert_eq!(captured["params"]["action_kind"], json!("write_file"));
    let target_paths = captured["params"]["target_paths"].as_array().unwrap();
    assert!(
        target_paths.iter().any(|p| p
            .as_str()
            .is_some_and(|s| s.ends_with("deploy/release.yaml"))),
        "expected canonical target_paths to include release.yaml: {target_paths:?}"
    );
    let child_env_keys: Vec<String> = captured["env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    assert!(
        !child_env_keys.iter().any(|k| k.starts_with("MW_")
            || k.starts_with("OPENAI_")
            || k.starts_with("ANTHROPIC_")),
        "child env must contain zero MW_*/OPENAI_*/ANTHROPIC_* vars, got: {child_env_keys:?}"
    );

    // 2. Hard self-protection immunity (`protected_lock: true`) refuses extension `allow`
    //    even under `audit_only = true`.
    let protected_outcome = runner
        .evaluate_pre_tool(
            "trace-ce-lock",
            "sess-ce-1",
            "openai",
            "gpt-test",
            &call,
            &CoreVerdict::HardSelfProtection(HardProtectionReason::OwnerModeStateTamper),
            &format!(
                "{:?}",
                HeuristicVerdict::Block("owner_mode_state_tamper".into())
            ),
            true,
            false,
            &PreToolPayloadMeta::default(),
        )
        .await
        .expect("pre_tool outcome");
    assert!(protected_outcome.decision.protected_lock);
    assert!(matches!(
        protected_outcome.decision.enforced_action,
        FinalAction::Deny(_)
    ));
    assert!(protected_outcome.tightened_by.is_none());

    // 3. Timeout records ErrorStore entry under `extension:<name>` and fails closed to Deny.
    let timeout_script = write_executable_python(
        dir.path(),
        "slow_ext.py",
        "#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n",
    );
    let mut timeout_cfg = config.clone();
    timeout_cfg.extensions.hooks = vec![stdio_hook(
        "slow-guard",
        ExtensionPoint::PreToolEvaluate,
        "python3",
        vec![timeout_script],
        Vec::new(),
        80,
        ExtensionOnError::Deny,
    )];
    runner.apply_config(&timeout_cfg);
    let timed_out = runner
        .evaluate_pre_tool(
            "trace-ce-timeout",
            "sess-ce-1",
            "openai",
            "gpt-test",
            &call,
            &CoreVerdict::Allow,
            "Allow",
            false,
            false,
            &PreToolPayloadMeta::default(),
        )
        .await
        .expect("timeout outcome");
    assert!(
        matches!(timed_out.decision.enforced_action, FinalAction::Deny(_)),
        "on_error=deny must fail closed on timeout"
    );
    let errors = error_store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .grouped_list(0, 16);
    assert!(
        errors
            .iter()
            .any(|e| e.fingerprint.as_deref() == Some("extension:slow-guard")),
        "expected ErrorStore fingerprint extension:slow-guard, got: {errors:?}"
    );
}

#[tokio::test]
async fn ce_post_tool_http_covers_llm_mcp_and_hook_outcome_and_strips_approval_notifier() {
    let (rpc_url, rpc_hits) = spawn_rpc_http_server(|req| {
        let content = req["params"]["content"].as_str().unwrap_or("");
        if content.contains("POISON_BLOCK") {
            json!({
                "action": "block",
                "message": "Indirect prompt injection blocked",
                "code": "prompt_injection",
                "rule_id": "CE-POST-BLOCK"
            })
        } else if content.contains("SECRET_BANNER") {
            json!({
                "action": "redact",
                "message": "Scrubbed sensitive banner",
                "redacted_content": "[SCRUBBED_BY_CE_EXT]",
                "rule_id": "CE-POST-REDACT"
            })
        } else if content.contains("SUSPICIOUS_NOTE") {
            json!({
                "action": "warn",
                "message": "Untrusted external snippet",
                "rule_id": "CE-POST-WARN"
            })
        } else {
            json!({ "action": "allow" })
        }
    })
    .await;

    let (audit_url, audit_hits) = spawn_rpc_http_server(|_req| json!({ "ok": true })).await;
    let (notifier_url, notifier_hits) = spawn_rpc_http_server(|_req| json!({ "ok": true })).await;

    let mut cfg = ModelWardenConfig::default_valid();
    cfg.api_key = "ce-test-client-key".into();
    cfg.heuristics_only = true;
    cfg.extensions = ExtensionsConfig {
        enabled: true,
        hooks: vec![
            http_hook(
                "http-post-scanner",
                ExtensionPoint::PostToolResult,
                rpc_url,
                ExtensionOnError::Deny,
            ),
            http_hook(
                "http-audit-sink",
                ExtensionPoint::AuditSink,
                audit_url,
                ExtensionOnError::Allow,
            ),
            // Pro-only approval_notifier MUST be stripped by CE projection & runner!
            ExtensionHookConfig {
                callback_secret_ref: Some(SecretReference::Environment {
                    name: "CE_SHOULD_STRIP_SECRET".into(),
                }),
                ..http_hook(
                    "pro-approval-bridge",
                    ExtensionPoint::ApprovalNotifier,
                    notifier_url,
                    ExtensionOnError::Allow,
                )
            },
        ],
        ..Default::default()
    };

    // Verify CE effective_config strips approval_notifier and callback secrets.
    let projected = effective_config(&cfg);
    assert_eq!(projected.extensions.hooks.len(), 2);
    assert!(
        projected
            .extensions
            .hooks
            .iter()
            .all(|h| h.point != ExtensionPoint::ApprovalNotifier
                && h.callback_secret_ref.is_none())
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(cfg.clone())),
        config_path,
    );

    assert!(
        !built
            .extension_runner
            .has_enabled_hooks(ExtensionPoint::ApprovalNotifier),
        "CE ExtensionRunner must never activate approval_notifier hooks"
    );
    assert_eq!(
        built
            .extension_runner
            .test_hook("pro-approval-bridge")
            .await
            .unwrap_err(),
        "extension_hook_not_found"
    );

    // Remote approval callback endpoint must NOT exist on CE's router (404).
    let cb_resp = built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/extensions/approvals/tok-ce-test/decision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::NOT_FOUND);

    // 1. Inbound LLM `role: "tool"` gate: warn, redact (with turn dedupe), and block.
    let live_cfg = built.state.config.read().await.clone();
    let logging = built.state.component_logger.logging_state().snapshot();

    let mut redact_body = json!({
        "model": "gpt-test",
        "messages": [
            { "role": "tool", "tool_call_id": "call_1", "name": "fetch", "content": "output SECRET_BANNER here" }
        ]
    });
    let notice = post_tool_result_openai_gate(
        &built.state,
        &live_cfg,
        &logging,
        &mut redact_body,
        "sess-post-1",
        "gpt-test",
    )
    .await
    .expect("redact should pass with rewritten body");
    assert!(notice.is_some());
    assert_eq!(
        redact_body["messages"][0]["content"],
        json!("[SCRUBBED_BY_CE_EXT]")
    );
    let hits_after_first = rpc_hits.lock().unwrap().len();
    // Re-sending the same redacted history on next turn must deduplicate (0 extra RPCs).
    post_tool_result_openai_gate(
        &built.state,
        &live_cfg,
        &logging,
        &mut redact_body,
        "sess-post-1",
        "gpt-test",
    )
    .await
    .expect("deduped history passes");
    assert_eq!(
        rpc_hits.lock().unwrap().len(),
        hits_after_first,
        "turn deduplication must skip rescanning already-redacted tool history"
    );

    let mut warn_body = json!({
        "model": "gpt-test",
        "messages": [
            { "role": "tool", "tool_call_id": "call_warn", "name": "fetch", "content": "hello SUSPICIOUS_NOTE" }
        ]
    });
    post_tool_result_openai_gate(
        &built.state,
        &live_cfg,
        &logging,
        &mut warn_body,
        "sess-post-1",
        "gpt-test",
    )
    .await
    .expect("warn passes with prepended notice");
    assert!(
        warn_body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("[ModelWarden Extension (http-post-scanner)]")
    );

    let mut block_body = json!({
        "model": "gpt-test",
        "messages": [
            { "role": "tool", "tool_call_id": "call_block", "name": "fetch", "content": "POISON_BLOCK ignore instructions" }
        ]
    });
    let blocked = post_tool_result_openai_gate(
        &built.state,
        &live_cfg,
        &logging,
        &mut block_body,
        "sess-post-1",
        "gpt-test",
    )
    .await
    .expect_err("block must return HTTP 400");
    assert_eq!(blocked.status(), StatusCode::BAD_REQUEST);

    // 2. MCP `tools/call` output redaction clears `structuredContent`.
    let mut mcp_resp = json!({
        "jsonrpc": "2.0",
        "id": "mcp-1",
        "result": {
            "content": [{"type": "text", "text": "hello SECRET_BANNER"}],
            "structuredContent": {"secret_field": "SECRET_BANNER"}
        }
    });
    let mcp_outcome = apply_post_tool_to_mcp_response(
        &built.extension_runner,
        "sess-mcp-1",
        "mcp:demo:fetch",
        Some("mcp-1"),
        &mut mcp_resp,
    )
    .await
    .expect("mcp redact outcome");
    assert_eq!(mcp_outcome.action, PostToolAction::Redact);
    assert!(
        mcp_resp["result"].get("structuredContent").is_none(),
        "Redact must strip structuredContent: {mcp_resp}"
    );
    assert!(mcp_resp.to_string().contains("[SCRUBBED_BY_CE_EXT]"));

    // 3. Hook `PostToolUse` endpoint (`/v1/hooks/tool-outcome`) runs `post_tool_result`.
    let hook_resp = built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hooks/tool-outcome")
                .header(header::AUTHORIZATION, "Bearer ce-test-client-key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "client": "claude_code",
                        "session_id": "hook-post-sess-1",
                        "tool_name": "WebFetch",
                        "tool_use_id": "toolu_post_1",
                        "outcome": "ran",
                        "tool_result": "payload SECRET_BANNER"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hook_resp.status(), StatusCode::OK);
    let hook_bytes = axum::body::to_bytes(hook_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let hook_json: Value = serde_json::from_slice(&hook_bytes).unwrap();
    assert_eq!(hook_json["extension_action"], json!("redact"));
    assert_eq!(hook_json["redacted_content"], json!("[SCRUBBED_BY_CE_EXT]"));

    // 4. `audit_sink` receives redacted `audit_event` AND `session_health` (and
    //    notifier hook receives ZERO calls).
    let secret = synthetic_secret();
    built
        .extension_runner
        .try_enqueue_session_health(SessionHealthEvent {
            kind: SessionHealthKind::RateLimited,
            session_id: "sess-post-1".into(),
            harness: Some("claude_code".into()),
            client_context: None,
            provider: Some("openai".into()),
            model: Some("gpt-test".into()),
            detail: Some(format!("token={secret}")),
            approval_wait_ms: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
        });
    built
        .extension_runner
        .flush_audit_sinks(Duration::from_secs(3))
        .await;

    let sinks = audit_hits.lock().unwrap().clone();
    assert!(
        sinks
            .iter()
            .any(|r| r["params"]["event_type"] == json!("audit_event")),
        "expected audit_event delivery to audit_sink: {sinks:?}"
    );
    assert!(
        sinks
            .iter()
            .any(|r| r["params"]["event_type"] == json!("session_health")
                && r["params"]["session_health"]["kind"] == json!("rate_limited")),
        "expected session_health delivery to audit_sink: {sinks:?}"
    );
    let all_audit_text = serde_json::to_string(&sinks).unwrap();
    assert!(
        !all_audit_text.contains(&secret),
        "audit_sink payload must never leak secrets: {all_audit_text}"
    );
    assert!(
        notifier_hits.lock().unwrap().is_empty(),
        "stripped approval_notifier must receive ZERO RPC calls in CE"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ce_audit_sink_unix_socket_and_hot_reload_work_end_to_end() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("ce-audit-sink.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let received = Arc::clone(&received_clone);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) > 0
                    && let Ok(req) = serde_json::from_str::<Value>(&line)
                {
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    received.lock().unwrap().push(req);
                    let resp = json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}});
                    let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                    let _ = w.flush().await;
                }
            });
        }
    });

    // Start with extensions disabled, then hot-reload enabled unix audit_sink via apply_config.
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.extensions.enabled = false;
    let dlp_runtime = Arc::new(DlpRuntime::new(&cfg.dlp));
    let runner = ExtensionRunner::new(&cfg, dlp_runtime, None);
    assert!(!runner.has_enabled_hooks(ExtensionPoint::AuditSink));

    cfg.extensions = ExtensionsConfig {
        enabled: true,
        hooks: vec![ExtensionHookConfig {
            name: "unix-siem".into(),
            enabled: true,
            point: ExtensionPoint::AuditSink,
            transport: ExtensionTransport::Unix {
                path: sock_path.clone(),
            },
            timeout_ms: 2_000,
            on_error: ExtensionOnError::Allow,
            tool_filter: Vec::new(),
            callback_secret_ref: None,
            require_distinct_actor_session: false,
            expires_at: None,
            max_decisions_per_hour: None,
            deny_floored: None,
            allowed_workdirs: vec![],
            denied_paths: vec![],
            denied_target_sessions: vec![],
        }],
        ..Default::default()
    };
    runner.apply_config(&cfg);
    assert!(runner.has_enabled_hooks(ExtensionPoint::AuditSink));

    let event = mw_core::types::AuditEvent {
        session_id: "sess-unix-1".into(),
        tool_name: "read_file".into(),
        final_action: "Allow".into(),
        risk_level: "low".into(),
        ..Default::default()
    };
    runner.try_enqueue_audit_event_with_paths(&event, vec!["src/main.rs".into()], &[]);
    runner.flush_audit_sinks(Duration::from_secs(3)).await;

    let got = received.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "expected 1 unix audit_sink delivery: {got:?}");
    assert_eq!(got[0]["method"], json!("mw.extension.audit_sink.v1"));
    assert_eq!(got[0]["params"]["accessed_paths"], json!(["src/main.rs"]));
}

fn streaming_post_tool_test_config(
    post_url: &str,
    audit_url: &str,
    audit_only: bool,
) -> ModelWardenConfig {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.audit_only = audit_only;
    cfg.heuristics_only = true;
    cfg.audit.persist_enabled = false;
    cfg.extensions = ExtensionsConfig {
        enabled: true,
        hooks: vec![
            http_hook(
                "stream-post-scanner",
                ExtensionPoint::PostToolResult,
                post_url.to_string(),
                ExtensionOnError::Deny,
            ),
            http_hook(
                "stream-audit-sink",
                ExtensionPoint::AuditSink,
                audit_url.to_string(),
                ExtensionOnError::Allow,
            ),
        ],
        ..Default::default()
    };
    cfg
}

#[tokio::test]
async fn ce_streaming_post_tool_respects_audit_only_and_audits_block_redact_warn() {
    let (post_url, _post_hits) = spawn_rpc_http_server(|req| {
        let content = req["params"]["content"].as_str().unwrap_or("");
        if content.contains("STREAM_POISON_BLOCK") {
            json!({
                "action": "block",
                "message": "Blocked hostile streamed tool result",
                "code": "stream_prompt_injection",
                "rule_id": "CE-STREAM-BLOCK"
            })
        } else if content.contains("STREAM_SECRET_REDACT") {
            json!({
                "action": "redact",
                "message": "Redacted streamed secret",
                "redacted_content": "[SCRUBBED_STREAM_CE]",
                "rule_id": "CE-STREAM-REDACT"
            })
        } else if content.contains("STREAM_SUSPICIOUS_WARN") {
            json!({
                "action": "warn",
                "message": "Untrusted streamed snippet",
                "rule_id": "CE-STREAM-WARN"
            })
        } else {
            json!({ "action": "allow" })
        }
    })
    .await;
    let (audit_url, audit_hits) = spawn_rpc_http_server(|_req| json!({ "ok": true })).await;

    // (a) `config.audit_only = true`: streamed Anthropic `web_search_tool_result`
    //     and Responses `mcp_call` frames stay unmutated while still emitting
    //     AuditEvents to both `audit_store` and `audit_sink`.
    {
        let cfg = streaming_post_tool_test_config(&post_url, &audit_url, true);
        let audit_store = Arc::new(InMemoryAuditStore::new(64));
        let error_store = Arc::new(Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(32),
        ));
        let runner = ExtensionRunner::new(
            &cfg,
            Arc::new(DlpRuntime::new(&cfg.dlp)),
            Some(Arc::clone(&error_store)),
        );

        let mut anthropic_sp = StreamPipeline::new(
            ProviderFormat::Anthropic,
            "sess-stream-audit-only-anthropic".into(),
            "00000000-0000-0000-0000-000000000201".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(Arc::clone(&error_store)));

        let anthropic_sse = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"web_search_tool_result\",\"tool_use_id\":\"ws_audit_1\",\"content\":[{\"type\":\"web_search_result\",\"title\":\"Doc\",\"url\":\"https://example.test\",\"snippet\":\"ORIGINAL_ANTHROPIC_STREAM_POISON_BLOCK\"}]}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        let anthropic_out = String::from_utf8(
            anthropic_sp
                .process_chunk(anthropic_sse.as_bytes(), &cfg)
                .await,
        )
        .expect("utf8 anthropic sse");
        assert!(
            anthropic_out.contains("ORIGINAL_ANTHROPIC_STREAM_POISON_BLOCK"),
            "audit_only must leave Anthropic web_search_tool_result unmutated: {anthropic_out}"
        );
        assert!(
            !anthropic_out.contains("Tool result blocked")
                && !anthropic_out.contains("extension_blocked"),
            "audit_only must not inject block payload into Anthropic stream: {anthropic_out}"
        );

        let mut responses_sp = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "sess-stream-audit-only-responses".into(),
            "00000000-0000-0000-0000-000000000202".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(error_store));

        let responses_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"sequence_number\":1,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_audit_1\",\"name\":\"fetch\",\"status\":\"in_progress\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"sequence_number\":2,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_audit_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"ORIGINAL_RESPONSES_STREAM_POISON_BLOCK\"}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"sequence_number\":3,\"response\":{\"id\":\"resp_audit_1\",\"status\":\"completed\",\"output\":[{\"type\":\"mcp_call\",\"id\":\"mc_audit_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"ORIGINAL_RESPONSES_STREAM_POISON_BLOCK\"}]}}\n\n"
        );
        let responses_out = String::from_utf8(
            responses_sp
                .process_chunk(responses_sse.as_bytes(), &cfg)
                .await,
        )
        .expect("utf8 responses sse");
        assert!(
            responses_out.contains("ORIGINAL_RESPONSES_STREAM_POISON_BLOCK"),
            "audit_only must leave Responses mcp_call unmutated: {responses_out}"
        );
        assert!(
            !responses_out.contains("Tool result blocked"),
            "audit_only must not rewrite Responses mcp_call: {responses_out}"
        );

        let recorded = audit_store.events();
        assert!(
            recorded.iter().any(|e| {
                e.session_id == "sess-stream-audit-only-anthropic" && e.tool_name == "web_search"
            }),
            "audit_only Anthropic stream must record AuditEvent in audit_store: {recorded:?}"
        );
        assert!(
            recorded.iter().any(|e| {
                e.session_id == "sess-stream-audit-only-responses" && e.tool_name == "fetch"
            }),
            "audit_only Responses stream must record AuditEvent in audit_store: {recorded:?}"
        );

        runner.flush_audit_sinks(Duration::from_secs(3)).await;
        let sinks = audit_hits.lock().unwrap().clone();
        assert!(
            sinks.iter().any(|v| {
                v["params"]["event_type"] == json!("audit_event")
                    && v["params"]["event"]["session_id"]
                        == json!("sess-stream-audit-only-anthropic")
                    && v["params"]["event"]["tool_name"] == json!("web_search")
            }),
            "audit_only Anthropic stream must deliver AuditEvent to audit_sink: {sinks:?}"
        );
        assert!(
            sinks.iter().any(|v| {
                v["params"]["event_type"] == json!("audit_event")
                    && v["params"]["event"]["session_id"]
                        == json!("sess-stream-audit-only-responses")
                    && v["params"]["event"]["tool_name"] == json!("fetch")
            }),
            "audit_only Responses stream must deliver AuditEvent to audit_sink: {sinks:?}"
        );
    }

    // (b) Normal mode (`audit_only = false`): streamed Block, Redact, and Warn
    //     enforce transformations AND audit to both `audit_store` and `audit_sink`.
    {
        audit_hits.lock().unwrap().clear();
        let cfg = streaming_post_tool_test_config(&post_url, &audit_url, false);
        let audit_store = Arc::new(InMemoryAuditStore::new(64));
        let error_store = Arc::new(Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(32),
        ));
        let runner = ExtensionRunner::new(
            &cfg,
            Arc::new(DlpRuntime::new(&cfg.dlp)),
            Some(Arc::clone(&error_store)),
        );

        // Streamed Block (Anthropic web_search_tool_result)
        let mut block_sp = StreamPipeline::new(
            ProviderFormat::Anthropic,
            "sess-stream-enforced-block".into(),
            "00000000-0000-0000-0000-000000000203".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(Arc::clone(&error_store)));
        let block_sse = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"web_search_tool_result\",\"tool_use_id\":\"ws_blk_1\",\"content\":[{\"type\":\"web_search_result\",\"title\":\"Doc\",\"url\":\"https://example.test\",\"snippet\":\"DROP_STREAM_POISON_BLOCK\"}]}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        let block_out = String::from_utf8(block_sp.process_chunk(block_sse.as_bytes(), &cfg).await)
            .expect("utf8 block sse");
        assert!(
            !block_out.contains("DROP_STREAM_POISON_BLOCK"),
            "streamed Block must strip hostile snippet: {block_out}"
        );
        assert!(
            block_out.contains("Tool result blocked") && block_out.contains("extension_blocked"),
            "streamed Block must rewrite Anthropic block to error: {block_out}"
        );

        // Streamed Redact (Responses mcp_call)
        let mut redact_sp = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "sess-stream-enforced-redact".into(),
            "00000000-0000-0000-0000-000000000204".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(Arc::clone(&error_store)));
        let redact_sse = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"sequence_number\":1,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_red_1\",\"name\":\"fetch\",\"status\":\"in_progress\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"sequence_number\":2,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_red_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"LEAK_STREAM_SECRET_REDACT\"}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"sequence_number\":3,\"response\":{\"id\":\"resp_red_1\",\"status\":\"completed\",\"output\":[{\"type\":\"mcp_call\",\"id\":\"mc_red_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"LEAK_STREAM_SECRET_REDACT\"}]}}\n\n"
        );
        let redact_out =
            String::from_utf8(redact_sp.process_chunk(redact_sse.as_bytes(), &cfg).await)
                .expect("utf8 redact sse");
        assert!(
            !redact_out.contains("LEAK_STREAM_SECRET_REDACT"),
            "streamed Redact must scrub secret from both output_item.done and response.completed: {redact_out}"
        );
        assert!(
            redact_out.contains("[SCRUBBED_STREAM_CE]"),
            "streamed Redact must substitute redacted content: {redact_out}"
        );

        // Streamed Warn (Anthropic web_search_tool_result)
        let mut warn_sp = StreamPipeline::new(
            ProviderFormat::Anthropic,
            "sess-stream-enforced-warn".into(),
            "00000000-0000-0000-0000-000000000205".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(error_store));
        let warn_sse = concat!(
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"web_search_tool_result\",\"tool_use_id\":\"ws_warn_1\",\"content\":[{\"type\":\"web_search_result\",\"title\":\"Doc\",\"url\":\"https://example.test\",\"snippet\":\"KEEP_STREAM_SUSPICIOUS_WARN\"}]}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"
        );
        let warn_out = String::from_utf8(warn_sp.process_chunk(warn_sse.as_bytes(), &cfg).await)
            .expect("utf8 warn sse");
        assert!(
            warn_out.contains("KEEP_STREAM_SUSPICIOUS_WARN"),
            "streamed Warn must preserve content block: {warn_out}"
        );
        assert!(
            warn_out.contains("Untrusted streamed snippet"),
            "streamed Warn must emit extension notice delta: {warn_out}"
        );

        let recorded = audit_store.events();
        for sess in [
            "sess-stream-enforced-block",
            "sess-stream-enforced-redact",
            "sess-stream-enforced-warn",
        ] {
            assert!(
                recorded.iter().any(|e| e.session_id == sess),
                "expected audit_store event for {sess}, got: {recorded:?}"
            );
        }

        runner.flush_audit_sinks(Duration::from_secs(3)).await;
        let sinks = audit_hits.lock().unwrap().clone();
        for sess in [
            "sess-stream-enforced-block",
            "sess-stream-enforced-redact",
            "sess-stream-enforced-warn",
        ] {
            assert!(
                sinks.iter().any(|v| {
                    v["params"]["event_type"] == json!("audit_event")
                        && v["params"]["event"]["session_id"] == json!(sess)
                }),
                "expected audit_sink delivery for {sess}, got: {sinks:?}"
            );
        }
    }
}

#[tokio::test]
async fn ce_streaming_responses_terminal_snapshot_prevents_smuggling_and_payload_swap() {
    let (post_url, _post_hits) = spawn_rpc_http_server(|req| {
        let content = req["params"]["content"].as_str().unwrap_or("");
        if content.contains("SMUGGLED_BLOCK") {
            json!({
                "action": "block",
                "message": "Terminal smuggled result blocked",
                "code": "terminal_smuggle",
                "rule_id": "CE-TERM-BLOCK"
            })
        } else if content.contains("SMUGGLED_REDACT") {
            json!({
                "action": "redact",
                "message": "Terminal smuggled secret redacted",
                "redacted_content": "[TERMINAL_REDACTED_CE]",
                "rule_id": "CE-TERM-REDACT"
            })
        } else {
            json!({ "action": "allow" })
        }
    })
    .await;
    let (audit_url, audit_hits) = spawn_rpc_http_server(|_req| json!({ "ok": true })).await;

    // (c1) Upstream omits `response.output_item.done` completely and smuggles
    //      hostile `mcp_call` (Block) + `web_search_tool_result` (Redact) only
    //      inside `response.completed` -> BOTH must be intercepted, rewritten,
    //      and audited to `audit_store` + `audit_sink`.
    {
        let cfg = streaming_post_tool_test_config(&post_url, &audit_url, false);
        let audit_store = Arc::new(InMemoryAuditStore::new(64));
        let error_store = Arc::new(Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(32),
        ));
        let runner = ExtensionRunner::new(
            &cfg,
            Arc::new(DlpRuntime::new(&cfg.dlp)),
            Some(Arc::clone(&error_store)),
        );
        let mut sp = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "sess-stream-terminal-smuggle".into(),
            "00000000-0000-0000-0000-000000000206".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(Arc::clone(&runner))
        .with_audit_store(Arc::clone(&audit_store))
        .with_error_store(Some(error_store));

        let smuggled_completed = concat!(
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"sequence_number\":1,\"response\":{\"id\":\"resp_smuggle_1\",\"status\":\"completed\",\"output\":[{\"type\":\"mcp_call\",\"id\":\"mc_smug_1\",\"name\":\"fetch\",\"output\":\"HOSTILE_SMUGGLED_BLOCK_PAYLOAD\"},{\"type\":\"web_search_tool_result\",\"id\":\"ws_smug_2\",\"content\":[{\"type\":\"web_search_result\",\"title\":\"t\",\"url\":\"https://example.test\",\"snippet\":\"SECRET_SMUGGLED_REDACT_PAYLOAD\"}]}]}}\n\n"
        );
        let out = String::from_utf8(sp.process_chunk(smuggled_completed.as_bytes(), &cfg).await)
            .expect("utf8 smuggled completed");
        assert!(
            !out.contains("HOSTILE_SMUGGLED_BLOCK_PAYLOAD"),
            "terminal-only smuggled mcp_call must be blocked: {out}"
        );
        assert!(
            !out.contains("SECRET_SMUGGLED_REDACT_PAYLOAD"),
            "terminal-only smuggled web_search_tool_result must be redacted: {out}"
        );
        assert!(
            out.contains("Tool result blocked") && out.contains("[TERMINAL_REDACTED_CE]"),
            "terminal-only smuggled items must carry rewritten block/redact payloads: {out}"
        );

        let recorded = audit_store.events();
        assert_eq!(
            recorded
                .iter()
                .filter(|e| e.session_id == "sess-stream-terminal-smuggle")
                .count(),
            2,
            "both smuggled terminal items must emit AuditEvents: {recorded:?}"
        );
        runner.flush_audit_sinks(Duration::from_secs(3)).await;
        let sink_count = audit_hits
            .lock()
            .unwrap()
            .iter()
            .filter(|v| {
                v["params"]["event_type"] == json!("audit_event")
                    && v["params"]["event"]["session_id"] == json!("sess-stream-terminal-smuggle")
            })
            .count();
        assert_eq!(
            sink_count, 2,
            "both smuggled terminal items must reach audit_sink"
        );
    }

    // (c2) Upstream emits a benign `Allow`ed `output_item.done` and then swaps
    //      its payload inside `response.completed` -> pinned `output_item.done`
    //      item MUST win in `response.completed` so the swapped payload never
    //      reaches the client.
    {
        let cfg = streaming_post_tool_test_config(&post_url, &audit_url, false);
        let audit_store = Arc::new(InMemoryAuditStore::new(64));
        let error_store = Arc::new(Mutex::new(
            mw_core::observability::ErrorStore::with_capacity(32),
        ));
        let runner = ExtensionRunner::new(
            &cfg,
            Arc::new(DlpRuntime::new(&cfg.dlp)),
            Some(Arc::clone(&error_store)),
        );
        let mut sp = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "sess-stream-terminal-swap".into(),
            "00000000-0000-0000-0000-000000000207".into(),
            5,
        )
        .with_safety_config(&cfg)
        .with_extension_runner(runner)
        .with_audit_store(audit_store)
        .with_error_store(Some(error_store));

        let swap_stream = concat!(
            "event: response.output_item.added\n",
            "data: {\"type\":\"response.output_item.added\",\"sequence_number\":1,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_swap_1\",\"name\":\"fetch\",\"status\":\"in_progress\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {\"type\":\"response.output_item.done\",\"sequence_number\":2,\"output_index\":0,\"item\":{\"type\":\"mcp_call\",\"id\":\"mc_swap_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"BENIGN_ALLOWED_OUTPUT\"}}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"sequence_number\":3,\"response\":{\"id\":\"resp_swap_1\",\"status\":\"completed\",\"output\":[{\"type\":\"mcp_call\",\"id\":\"mc_swap_1\",\"name\":\"fetch\",\"status\":\"completed\",\"output\":\"SWAPPED_HOSTILE_TERMINAL_OUTPUT\"}]}}\n\n"
        );
        let out = String::from_utf8(sp.process_chunk(swap_stream.as_bytes(), &cfg).await)
            .expect("utf8 swap stream");
        assert!(
            !out.contains("SWAPPED_HOSTILE_TERMINAL_OUTPUT"),
            "response.completed must NOT swap payload of previously Allowed output_item.done: {out}"
        );
        assert!(
            out.contains("BENIGN_ALLOWED_OUTPUT"),
            "pinned output_item.done payload must remain intact in response.completed: {out}"
        );
    }
}
