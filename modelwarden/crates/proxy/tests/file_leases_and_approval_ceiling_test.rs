//! End-to-end headless integration tests for Community Edition covering:
//! - Cross-harness concurrent file-edit leases (`Off`, `Warn`, `Ask`, `Deny`)
//! - Hook `/v1/hooks/tool-call`, buffered `/v1/chat/completions`, and `/v1/hooks/stop` lease release
//! - Per-session approval ceiling and rolling 60s ask-rate limit enforcement & reset
//! - `CheckOnly` N-th ask `permission-hold` follow-up and atomic multi-file `apply_patch` deferral

use std::sync::Arc;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use mw_core::approvals::{DecideOutcome, OperatorDecision, PendingState, TerminalStatus};
use mw_core::config::{ApprovalsMode, ModelWardenConfig, ToolAccessRule};
use mw_core::credentials::{DashboardAuthenticationConfig, SecretReference, hash_password};
use mw_core::file_leases::FileLeaseMode;
use mw_proxy::free_config;
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

const CLIENT_API_KEY: &str = "mw-ce-m1-test-client-key";

fn base_config(dir: &std::path::Path) -> ModelWardenConfig {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.enabled = true;
    cfg.heuristics_only = true;
    cfg.heuristics.unjudged_flag_action = mw_core::config::heuristics::UnjudgedFlagAction::Allow;
    cfg.api_key = CLIENT_API_KEY.to_string();
    cfg.completion_guard.enabled = false;
    cfg.audit.enabled = false;
    cfg.audit.persist_enabled = false;
    cfg.audit.log_dir = dir.join("audit").display().to_string();
    cfg.logging.folder = dir.join("logs").display().to_string();
    cfg.judge.provider_chain.clear();
    cfg
}

fn build_ce_router(cfg: ModelWardenConfig, config_path: &std::path::Path) -> RouterBuildResult {
    let effective = free_config::effective_config(&cfg);
    mw_core::sensitive_file::write_sensitive_file_sync(
        config_path,
        &serde_json::to_vec_pretty(&effective).unwrap(),
    )
    .unwrap();
    build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(effective)),
        config_path.to_path_buf(),
    )
}

async fn post_hook(router: &Router, path: &str, payload: Value) -> (StatusCode, HeaderMap, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {CLIENT_API_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, body)
}

async fn spawn_chat_upstream(response_body: Value) -> String {
    async fn handler(State(val): State<Value>) -> axum::response::Response {
        Json(val).into_response()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(response_body);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn file_leases_off_warn_deny_and_hook_stop_release_end_to_end() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    // Wave 5 (R14-C-10) anchors enforced file leases strictly to validated
    // `JudgeClientRoot::Known` directories that exist on disk.
    let repo_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let repo = repo_dir.path().canonicalize().unwrap();
    let repo_str = repo.to_string_lossy().into_owned();
    let warn_file = format!("{repo_str}/src/warn.rs");
    let exclusive_file = format!("{repo_str}/src/exclusive.rs");
    let off_file = format!("{repo_str}/off.rs");

    let upstream_url = spawn_chat_upstream(json!({
        "id": "chatcmpl-lease-warn",
        "object": "chat.completion",
        "created": 1,
        "model": "gpt-4o-mini",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_lease_buf",
                    "type": "function",
                    "function": {
                        "name": "write_file",
                        "arguments": json!({"file_path": warn_file, "content": "x"}).to_string()
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    }))
    .await;
    let mut cfg = base_config(dir.path());
    cfg.file_leases.mode = FileLeaseMode::Off;
    cfg.route = serde_json::from_value(json!({
        "gpt-4o-mini": [{
            "name": "mock-upstream",
            "endpoint": upstream_url,
            "format": "openai",
            "api_key": "upstream-k",
            "model": "gpt-4o-mini",
            "priority": 0
        }]
    }))
    .unwrap();
    let built = build_ce_router(cfg, &config_path);

    // 1. Mode Off: concurrent writes by different sessions produce no conflict/warning.
    for (sid, call_id) in [("ses-off-a", "c1"), ("ses-off-b", "c2")] {
        let (status, headers, body) = post_hook(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": "claude-code",
                "session_id": sid,
                "tool_use_id": call_id,
                "tool_name": "Write",
                "tool_input": { "file_path": off_file, "content": "fn a() {}" },
                "cwd": repo_str
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["decision"], "none");
        assert!(headers.get("x-modelwarden-file-lease-warning").is_none());
    }

    // 2. Mode Warn: session A writes -> session B read OK -> session B write warns via header.
    {
        let mut w = built.config.write().await;
        w.file_leases.mode = FileLeaseMode::Warn;
        w.file_leases.ttl_secs = 120;
    }
    let (s, h, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-warn-a",
            "tool_use_id": "cw1",
            "tool_name": "Write",
            "tool_input": { "file_path": "src/warn.rs", "content": "SECRET_CANARY=do_not_leak" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");
    assert!(h.get("x-modelwarden-file-lease-warning").is_none());

    // Pure read from another session must NOT trigger conflict warning.
    let (s, h, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-warn-b",
            "tool_use_id": "cw_read",
            "tool_name": "bash",
            "tool_input": { "command": "cat src/warn.rs" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");
    assert!(h.get("x-modelwarden-file-lease-warning").is_none());

    // Write from Session B in Warn mode succeeds with warning header.
    let (s, h, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-warn-b",
            "tool_use_id": "cw2",
            "tool_name": "apply_patch",
            "tool_input": { "command": "*** Begin Patch\n*** Update File: ./src//warn.rs\n@@\n-1\n+2\n*** End Patch" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none", "expected Warn allow, got: {b}");
    let warn_hdr = h
        .get("x-modelwarden-file-lease-warning")
        .and_then(|v| v.to_str().ok())
        .expect("Warn mode must emit x-modelwarden-file-lease-warning");
    assert!(warn_hdr.contains(&warn_file), "{warn_hdr}");
    assert!(!warn_hdr.contains("SECRET_CANARY"), "{warn_hdr}");

    // Also verify buffered `/v1/chat/completions` propagates `x-modelwarden-file-lease-warning`.
    let chat_req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header(header::AUTHORIZATION, format!("Bearer {CLIENT_API_KEY}"))
        .header("x-modelwarden-session", "ses-warn-c")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "model": "gpt-4o-mini",
                "stream": false,
                "messages": [{"role": "user", "content": "edit file"}]
            })
            .to_string(),
        ))
        .unwrap();
    let chat_resp = built.router.clone().oneshot(chat_req).await.unwrap();
    let chat_status = chat_resp.status();
    let chat_headers = chat_resp.headers().clone();
    let chat_body_bytes = to_bytes(chat_resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let chat_body = String::from_utf8_lossy(&chat_body_bytes);
    assert_eq!(chat_status, StatusCode::OK, "chat resp body: {chat_body}");
    assert!(
        chat_headers
            .get("x-modelwarden-file-lease-warning")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains(&warn_file)),
        "buffered response must surface x-modelwarden-file-lease-warning"
    );

    // 3. Mode Deny + `/v1/hooks/stop` lease release (even when completion_guard.enabled == false).
    {
        let mut w = built.config.write().await;
        w.file_leases.mode = FileLeaseMode::Deny;
    }
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-deny-a",
            "tool_use_id": "cd1",
            "tool_name": "Write",
            "tool_input": { "file_path": exclusive_file, "content": "v1" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");

    // Different session using mutating shell (`sed -i`) on lexically equivalent path is DENIED.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-deny-b",
            "tool_use_id": "cd2",
            "tool_name": "bash",
            "tool_input": { "command": "sed -i 's/v1/v2/' src/./exclusive.rs" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "deny");
    let deny_reason = b["reason"].as_str().unwrap_or("");
    assert!(deny_reason.contains(&exclusive_file), "{deny_reason}");
    assert!(deny_reason.contains("ses-deny-a"), "{deny_reason}");

    // Same session refreshes without conflict.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-deny-a",
            "tool_use_id": "cd3",
            "tool_name": "Edit",
            "tool_input": { "file_path": exclusive_file, "old_string": "a", "new_string": "b" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");

    // `/v1/hooks/stop` on ses-deny-a releases its leases immediately (even with completion_guard off).
    let (s, _, stop_body) = post_hook(
        &built.router,
        "/v1/hooks/stop",
        json!({
            "client": "claude-code",
            "session_id": "ses-deny-a",
            "final_response": "done"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(stop_body["action"], "allow");
    assert!(
        built
            .state
            .file_leases
            .active_leases(mw_core::file_leases::now_epoch_ms())
            .into_iter()
            .all(|l| l.session_id != "ses-deny-a")
    );

    // Session B now acquires `{repo_str}/src/exclusive.rs` cleanly!
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-deny-b",
            "tool_use_id": "cd4",
            "tool_name": "Write",
            "tool_input": { "file_path": exclusive_file, "content": "v2" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");
}

#[tokio::test]
async fn file_leases_ask_mode_and_per_session_approval_ceiling_enforced_end_to_end() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let mut cfg = base_config(dir.path());
    cfg.approvals.mode = ApprovalsMode::Queue;
    cfg.approvals.max_approvals_per_session = 1;
    cfg.approvals.max_asks_per_session_per_minute = 2;
    cfg.file_leases.mode = FileLeaseMode::Ask;

    let built = build_ce_router(cfg, &config_path);

    // Session H acquires lease on `/repo/shared.rs`.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-holder",
            "tool_use_id": "h1",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/shared.rs", "content": "v1" },
            "cwd": "/repo"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");

    // Session X (Claude Code dialog_ask) gets `ask` twice -> 3rd ask inside 60s fails closed with `ask_rate_ceiling_reached`.
    for i in 1..=2 {
        let (s, _, b) = post_hook(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": "claude-code",
                "session_id": "ses-ceiling-cc",
                "tool_use_id": format!("cc-{i}"),
                "tool_name": "Write",
                "tool_input": { "file_path": "/repo/shared.rs", "content": format!("v{i}") },
                "cwd": "/repo"
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["decision"], "ask", "ask #{i} should be allowed: {b}");
    }
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-ceiling-cc",
            "tool_use_id": "cc-3",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/shared.rs", "content": "v3" },
            "cwd": "/repo"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "deny");
    assert!(
        b["reason"]
            .as_str()
            .unwrap_or("")
            .contains("ask_rate_ceiling_reached"),
        "{b}"
    );
    assert!(
        built
            .audit_store
            .events()
            .iter()
            .any(|e| e.session_id == "ses-ceiling-cc" && e.decision_source == "approvals_ceiling")
    );

    // Session Q (codex queued hold): ask #1 queues card -> operator approves -> granted=1 == max_approvals_per_session (1) -> ask #2 fails closed with `approval_ceiling_reached`.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-ceiling-q",
            "tool_use_id": "q1",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/shared.rs", "content": "q1" },
            "cwd": "/repo"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b["decision"], "deny",
        "Queue receipt returns deny notice: {b}"
    );
    let pending = built.approvals_registry.pending_list();
    let card = pending
        .iter()
        .find(|p| p.session_id == "ses-ceiling-q")
        .expect("queued card created for FileLeaseMode::Ask conflict");
    assert!(
        card.judge_reasoning
            .contains("Concurrent file-edit lease conflict"),
        "{}",
        card.judge_reasoning
    );
    assert!(matches!(
        built
            .approvals_registry
            .operator_decide(&card.token, OperatorDecision::Approve),
        DecideOutcome::Resolved(TerminalStatus::Approved | TerminalStatus::ApprovedNoClient)
    ));

    // Next distinct ask for `ses-ceiling-q` hits `approval_ceiling_reached` until reset.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-ceiling-q",
            "tool_use_id": "q2",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/shared.rs", "content": "q2" },
            "cwd": "/repo"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "deny");
    assert!(
        b["reason"]
            .as_str()
            .unwrap_or("")
            .contains("approval_ceiling_reached"),
        "{b}"
    );

    // Explicit reset restores session ask capability cleanly.
    assert!(
        built
            .approvals_registry
            .reset_session_ceiling("ses-ceiling-q")
    );
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-ceiling-q",
            "tool_use_id": "q3",
            "tool_name": "Write",
            "tool_input": { "file_path": "/repo/shared.rs", "content": "q3" },
            "cwd": "/repo"
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "deny");
    assert!(
        !b["reason"]
            .as_str()
            .unwrap_or("")
            .contains("approval_ceiling_reached"),
        "expected normal queue receipt after reset, got: {b}"
    );
}

#[tokio::test]
async fn claude_code_pre_tool_use_to_permission_hold_respects_exact_ask_rate_limits_one_and_two() {
    for limit in [1u32, 2u32] {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let bearer_path = dir.path().join("admin-bearer.secret");
        mw_core::sensitive_file::write_sensitive_file_sync(
            &bearer_path,
            b"mw-ce-test-admin-bearer",
        )
        .unwrap();

        let mut cfg = base_config(dir.path());
        cfg.approvals.mode = ApprovalsMode::Hold;
        cfg.approvals.hold_ttl_secs = 120;
        cfg.approvals.max_approvals_per_session = 0;
        cfg.approvals.max_asks_per_session_per_minute = limit;
        cfg.file_leases.mode = FileLeaseMode::Ask;
        let auth_cfg = DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("mw-ce-test-operator-password").unwrap(),
            admin_bearer_ref: SecretReference::File {
                path: bearer_path.clone(),
            },
            legacy_admin_bearer: false,
        };
        let effective = free_config::effective_config(&cfg);
        mw_core::sensitive_file::write_sensitive_file_sync(
            &config_path,
            &serde_json::to_vec_pretty(&effective).unwrap(),
        )
        .unwrap();
        let store_paths =
            mw_core::dashboard_auth_store::StorePaths::for_config(&config_path).unwrap();
        mw_core::dashboard_auth_store::save(&store_paths, &auth_cfg, false).unwrap();

        let built = build_router_with_config_path_and_kill_switch(
            Arc::new(RwLock::new(effective)),
            config_path.clone(),
        );
        assert!(
            built.operator_auth_ready,
            "protected operator auth must initialize cleanly"
        );

        // Another session holds `/repo/hold_target.rs` so `FileLeaseMode::Ask` triggers asks.
        let holder_sid = format!("ses-holder-{limit}");
        let (s, _, b) = post_hook(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": "codex",
                "session_id": holder_sid,
                "tool_use_id": format!("holder-{limit}"),
                "tool_name": "Write",
                "tool_input": { "file_path": "/repo/hold_target.rs", "content": "locked" },
                "cwd": "/repo"
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["decision"], "none");

        let cc_sid = format!("ses-cc-limit-{limit}");
        for idx in 1..=limit {
            let tool_use_id = format!("toolu_cc_{limit}_{idx}");
            let tool_input =
                json!({ "file_path": "/repo/hold_target.rs", "content": format!("v{idx}") });

            // Step 1: PreToolUse must succeed with decision=ask (even when limit == 1 or N == limit).
            let (s, _, pre_body) = post_hook(
                &built.router,
                "/v1/hooks/tool-call",
                json!({
                    "client": "claude-code",
                    "session_id": cc_sid,
                    "tool_use_id": tool_use_id,
                    "tool_name": "Write",
                    "tool_input": tool_input,
                    "cwd": "/repo"
                }),
            )
            .await;
            assert_eq!(s, StatusCode::OK);
            assert_eq!(
                pre_body["decision"], "ask",
                "limit={limit} ask #{idx} PreToolUse failed: {pre_body}"
            );

            // Step 2: Immediate follow-up POST /v1/hooks/permission-hold (`CheckOnly`) MUST NOT falsely fail.
            let router = built.router.clone();
            let hold_payload = json!({
                "client": "claude-code",
                "session_id": cc_sid,
                "tool_name": "Write",
                "tool_input": tool_input,
                "tool_use_id": tool_use_id,
                "remaining_ms": 120_000
            });
            let hold_task = tokio::spawn(async move {
                post_hook(&router, "/v1/hooks/permission-hold", hold_payload).await
            });

            // Wait until the pending hold card is visibly listed on the registry.
            let card = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    if let Some(found) = built
                        .approvals_registry
                        .pending_list()
                        .into_iter()
                        .find(|p| p.session_id == cc_sid && p.call_id == tool_use_id)
                    {
                        break found;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect(
                "permission-hold must register a pending hold card rather than ceiling-denying",
            );
            assert_eq!(card.state, PendingState::Held);

            // Resolve card via Deny so hold unparks without incrementing `granted_approvals`.
            assert!(matches!(
                built
                    .approvals_registry
                    .operator_decide(&card.token, OperatorDecision::Deny),
                DecideOutcome::Resolved(TerminalStatus::Denied)
            ));
            let (hs, _, hold_body) =
                tokio::time::timeout(std::time::Duration::from_secs(5), hold_task)
                    .await
                    .expect("permission-hold responds")
                    .expect("join hold");
            assert_eq!(hs, StatusCode::OK);
            assert_eq!(hold_body["answer"], "deny", "{hold_body}");
            assert_eq!(hold_body["status"], "denied", "{hold_body}");
        }

        // Step 3: Ask #(limit + 1) inside 60s MUST fail closed at PreToolUse with `ask_rate_ceiling_reached`.
        let (s, _, over_body) = post_hook(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": "claude-code",
                "session_id": cc_sid,
                "tool_use_id": format!("toolu_cc_{limit}_over"),
                "tool_name": "Write",
                "tool_input": { "file_path": "/repo/hold_target.rs", "content": "over" },
                "cwd": "/repo"
            }),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(over_body["decision"], "deny", "{over_body}");
        assert!(
            over_body["reason"]
                .as_str()
                .unwrap_or("")
                .contains("ask_rate_ceiling_reached"),
            "expected ask_rate_ceiling_reached at limit={limit}, got: {over_body}"
        );
    }
}

#[tokio::test]
async fn codex_multi_file_apply_patch_acquires_zero_leases_when_blocked_or_conflicting() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let mut cfg = base_config(dir.path());
    cfg.approvals.mode = ApprovalsMode::Queue;
    cfg.file_leases.mode = FileLeaseMode::Deny;

    let built = build_ce_router(cfg, &config_path);
    let lease_store = &built.state.file_leases;

    // Wave 5 (R14-C-10) anchors enforced file leases strictly to validated
    // `JudgeClientRoot::Known` directories on disk.
    let repo_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let repo = repo_dir.path().canonicalize().unwrap();
    let repo_str = repo.to_string_lossy().into_owned();
    let locked_file = format!("{repo_str}/locked.rs");
    let free_ask_file = format!("{repo_str}/free_ask.rs");
    let free_heur_file = format!("{repo_str}/free_heur.rs");
    let blocked_new_file = format!("{repo_str}/blocked_new.rs");
    let clean_1_file = format!("{repo_str}/clean_1.rs");
    let clean_2_file = format!("{repo_str}/clean_2.rs");

    // Session H locks `{repo_str}/locked.rs`.
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": "ses-patch-lock",
            "tool_use_id": "pl1",
            "tool_name": "Write",
            "tool_input": { "file_path": locked_file, "content": "locked" },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "none");

    // 1. Deny mode: multi-file Codex `apply_patch` modifying `free_deny.rs` and `locked.rs`.
    // Must deny AND acquire ZERO leases (`free_deny.rs` must stay unleased!).
    let patch_deny = "*** Begin Patch\n*** Update File: free_deny.rs\n@@\n-1\n+2\n*** Update File: locked.rs\n@@\n-1\n+2\n*** End Patch";
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-codex-deny",
            "tool_use_id": "cp-deny",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch_deny },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["decision"], "deny", "expected conflict deny: {b}");
    let active = lease_store.active_leases(mw_core::file_leases::now_epoch_ms());
    assert_eq!(
        active.len(),
        1,
        "expected only holder lease, got: {active:?}"
    );
    assert!(
        active
            .iter()
            .all(|l| l.session_id == "ses-patch-lock" && l.path == locked_file),
        "blocked multi-file patch leaked lease: {active:?}"
    );

    // 2. Ask mode: multi-file Codex `apply_patch` modifying `free_ask.rs` and `locked.rs`.
    // Must NOT allow AND must acquire ZERO leases (`free_ask.rs` must stay unleased!).
    {
        built.config.write().await.file_leases.mode = FileLeaseMode::Ask;
    }
    let patch_ask = "*** Begin Patch\n*** Update File: free_ask.rs\n@@\n-1\n+2\n*** Update File: locked.rs\n@@\n-1\n+2\n*** End Patch";
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-codex-ask",
            "tool_use_id": "cp-ask",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch_ask },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(
        b["decision"], "none",
        "Ask conflict must block/queue patch: {b}"
    );
    let active = lease_store.active_leases(mw_core::file_leases::now_epoch_ms());
    assert!(
        active
            .iter()
            .all(|l| l.session_id != "ses-codex-ask" && l.path != free_ask_file),
        "Ask-blocked multi-file patch leaked lease: {active:?}"
    );

    // 3. Warn mode + sub-view policy block (`write_file` sub-view denied by `tool_access.deny_rules`
    // while `calls[0]` `apply_patch` and `calls[1]` `edit` on `free_heur.rs` evaluate Allow):
    // ZERO leases may be acquired on `free_heur.rs` or `blocked_new.rs`!
    {
        let mut w = built.config.write().await;
        w.file_leases.mode = FileLeaseMode::Warn;
        w.tool_access.deny_rules = vec![ToolAccessRule {
            tool_name_pattern: "write_file".into(),
            source_provider_pattern: String::new(),
            reason: Some("blocked write_file sub-view".into()),
        }];
    }
    let patch_heur = format!(
        "*** Begin Patch\n*** Update File: {free_heur_file}\n@@\n-1\n+2\n*** Add File: {blocked_new_file}\n+secret\n*** End Patch"
    );
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-codex-heur",
            "tool_use_id": "cp-heur",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch_heur },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b["decision"], "deny",
        "expected sub-view block on write_file view: {b}"
    );
    let active = lease_store.active_leases(mw_core::file_leases::now_epoch_ms());
    assert!(
        active
            .iter()
            .all(|l| l.session_id != "ses-codex-heur" && l.path != free_heur_file),
        "sub-view-blocked multi-file patch leaked lease on free_heur.rs: {active:?}"
    );

    // 4. Allowed multi-file Codex `apply_patch` (`Deliver`) acquires leases for ALL files in the patch.
    {
        let mut w = built.config.write().await;
        w.file_leases.mode = FileLeaseMode::Deny;
        w.tool_access.deny_rules.clear();
    }
    let patch_ok = "*** Begin Patch\n*** Update File: clean_1.rs\n@@\n-1\n+2\n*** Add File: clean_2.rs\n+hi\n*** End Patch";
    let (s, _, b) = post_hook(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "codex",
            "session_id": "ses-codex-ok",
            "tool_use_id": "cp-ok",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch_ok },
            "cwd": repo_str
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        b["decision"], "none",
        "clean multi-file patch must pass: {b}"
    );
    let active = lease_store.active_leases(mw_core::file_leases::now_epoch_ms());
    assert!(
        active
            .iter()
            .any(|l| l.session_id == "ses-codex-ok" && l.path == clean_1_file)
            && active
                .iter()
                .any(|l| l.session_id == "ses-codex-ok" && l.path == clean_2_file),
        "allowed multi-file patch must acquire leases for all patch files: {active:?}"
    );
}
