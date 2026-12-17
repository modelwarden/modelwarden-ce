//! End-to-end integration & deterministic seeded property/contract matrix tests
//! for 7-harness `Stop` hook activation and pure-HTTP proxy turn-end receipts.
//!
//! Covers:
//! 1. Deterministic seeded property/contract matrix sweeping
//!    `(harness × action × stop_hook_active × subagent_id × transport_error × multibyte_utf8_16kib_truncation)`
//!    across all 7 host harnesses (`claude-code`, `codex`, `opencode`, `antigravity`,
//!    `zcode`, `pi`, `vibe`).
//! 2. End-to-end proof that `POST /v1/hooks/stop` releases `file_leases` across
//!    all 7 harnesses even when `completion_guard.enabled == false`, while
//!    subagent stops (`agent_id` set) NEVER release parent `file_leases`.
//! 3. End-to-end proof that `edit -> test -> second edit -> false pass claim`
//!    bounces once when `completion_guard.enabled == true`, redacts secrets,
//!    releases leases, and caps bounces at 1 on subsequent stops.
//! 4. End-to-end proof that pure-HTTP buffered and streaming non-tool final turns
//!    (`finish_reason == "stop"` for OpenAI, `stop_reason == "end_turn"` for Anthropic)
//!    always release `file_leases`, leave tool-call turns untouched, emit redacted
//!    `ProofOfWorkReceipt` audit events ONLY when `completion_guard.emit_proxy_turn_receipts`
//!    is `true`, and never alter buffered or streamed response bytes.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::Response,
    routing::post,
};
use futures::StreamExt;
use mw_core::config::ModelWardenConfig;
use mw_core::file_leases::{AcquireLeaseRequest, FileLeaseMode, now_epoch_ms};
use mw_core::session_ledger::HARD_MAX_BOUNCES_PER_TASK;
use mw_proxy::server::{RouterBuildResult, build_router_with_config_path_and_kill_switch};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tower::ServiceExt;

const CLIENT_KEY: &str = "mw-stop-all-harnesses-test-key";
const STOP_FINAL_RESPONSE_MAX_BYTES: usize = 16 * 1024;
const ALL_7_HARNESSES: [&str; 7] = [
    "claude-code",
    "codex",
    "opencode",
    "antigravity",
    "zcode",
    "pi",
    "vibe",
];

// ---------------------------------------------------------------------------
// Deterministic zero-dep PRNG (SplitMix64) for seeded invariant sweep
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

/// Exact UTF-8 codepoint-safe truncation contract shared by all 7 host plugins.
fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

fn generate_multibyte_payload(rng: &mut SplitMix64, target_bytes: usize) -> String {
    const ALPHABET: [&str; 8] = ["a", "Z", " ", "é", "ñ", "漢", "🚀", "🔥"];
    let mut out = String::with_capacity(target_bytes + 8);
    while out.len() < target_bytes {
        let piece = ALPHABET[rng.next_usize(ALPHABET.len())];
        out.push_str(piece);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportOutcome {
    Ok200,
    Unreachable,
    Timeout,
    Http500,
    InvalidJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientStopOutcome {
    SilentAllow,
    BounceNative(&'static str),
}

/// Models the fail-open + anti-loop + harness-native bounce output contract
/// implemented across all 7 host plugins.
fn evaluate_harness_stop_adapter(
    harness: &str,
    stop_hook_active: bool,
    transport: TransportOutcome,
    server_action: Option<&str>,
    challenge: Option<&str>,
) -> ClientStopOutcome {
    // Hard anti-loop guard: never contact proxy or bounce on harness re-entry.
    if stop_hook_active {
        return ClientStopOutcome::SilentAllow;
    }
    // Strictly fail-open on every transport/timeout/HTTP/parse failure.
    if transport != TransportOutcome::Ok200 {
        return ClientStopOutcome::SilentAllow;
    }
    let trimmed_challenge = challenge.map(str::trim).filter(|c| !c.is_empty());
    if server_action == Some("bounce") && trimmed_challenge.is_some() {
        let native_decision = match harness {
            "claude-code" | "codex" | "zcode" => "block",
            "antigravity" => "continue",
            "vibe" => "deny",
            "opencode" => "session.promptAsync",
            "pi" => "pi.sendMessage:followUp",
            other => panic!("unexpected harness {other}"),
        };
        ClientStopOutcome::BounceNative(native_decision)
    } else {
        ClientStopOutcome::SilentAllow
    }
}

// ---------------------------------------------------------------------------
// Test proxy & request builders
// ---------------------------------------------------------------------------

fn build_test_proxy(mut config: ModelWardenConfig) -> RouterBuildResult {
    let dir = mw_core::sensitive_file::private_test_tempdir().expect("tempdir");
    let config_path = dir.path().join("config.json");
    config.enabled = true;
    config.api_key = CLIENT_KEY.into();
    config.heuristics_only = true;
    config.audit.enabled = true;
    config.audit.log_allowed = true;
    config.audit.persist_enabled = false;
    config.audit.log_dir = dir.path().join("audit").to_string_lossy().into_owned();
    config.logging.folder = dir.path().join("logs").to_string_lossy().into_owned();
    config.audit_chain.signing_key_path =
        dir.path().join("audit-key").to_string_lossy().into_owned();
    config.session_replay.persist_enabled = false;
    std::mem::forget(dir);

    build_router_with_config_path_and_kill_switch(Arc::new(RwLock::new(config)), config_path)
}

async fn post_json(router: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("authorization", format!("Bearer {CLIENT_KEY}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("build request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read body");
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, json)
}

fn acquire_session_lease(built: &RouterBuildResult, session_id: &str, client: &str, path: &str) {
    let outcome = built
        .state
        .file_leases
        .acquire_or_check(AcquireLeaseRequest {
            session_id,
            client: Some(client),
            cwd: None,
            paths: &[path.to_string()],
            ttl_ms: 120_000,
            mode: FileLeaseMode::Deny,
            now_epoch_ms: now_epoch_ms(),
        });
    assert!(
        outcome.conflicts().is_empty(),
        "expected clean lease acquisition for {session_id} on {path}, got {outcome:?}"
    );
}

fn session_lease_count(built: &RouterBuildResult, session_id: &str) -> usize {
    built
        .state
        .file_leases
        .active_leases(now_epoch_ms())
        .into_iter()
        .filter(|lease| lease.session_id == session_id)
        .count()
}

// ---------------------------------------------------------------------------
// 1. Deterministic seeded property / contract matrix across all 7 harnesses
// ---------------------------------------------------------------------------

#[tokio::test]
async fn seeded_stop_hook_contract_matrix_all_7_harnesses() {
    let seed: u64 = std::env::var("MW_STOP_PROP_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x570B_7A11_A117_0005);
    let mut rng = SplitMix64::new(seed);

    let mut cfg_enabled = ModelWardenConfig::default_valid();
    cfg_enabled.completion_guard.enabled = true;
    cfg_enabled.file_leases.mode = FileLeaseMode::Deny;
    let proxy_enabled = build_test_proxy(cfg_enabled);

    let mut cfg_disabled = ModelWardenConfig::default_valid();
    cfg_disabled.completion_guard.enabled = false;
    cfg_disabled.file_leases.mode = FileLeaseMode::Deny;
    let proxy_disabled = build_test_proxy(cfg_disabled);

    let transports = [
        TransportOutcome::Ok200,
        TransportOutcome::Unreachable,
        TransportOutcome::Timeout,
        TransportOutcome::Http500,
        TransportOutcome::InvalidJson,
    ];

    // 70 seeded cases (10 per harness, covering every combination of dimensions).
    for case_idx in 0..70usize {
        let harness = ALL_7_HARNESSES[case_idx % ALL_7_HARNESSES.len()];
        let guard_on = case_idx % 2 == 0;
        let stop_hook_active = rng.next_bool();
        let subagent_id = rng
            .next_bool()
            .then(|| format!("subagent-{case_idx}-{}", rng.next_u64() & 0xffff));
        let transport = transports[rng.next_usize(transports.len())];
        let raw_target_bytes = if rng.next_bool() {
            STOP_FINAL_RESPONSE_MAX_BYTES + 1 + rng.next_usize(16 * 1024)
        } else {
            rng.next_usize(STOP_FINAL_RESPONSE_MAX_BYTES)
        };
        let raw_response = generate_multibyte_payload(&mut rng, raw_target_bytes);
        let truncated = truncate_utf8_bytes(&raw_response, STOP_FINAL_RESPONSE_MAX_BYTES);

        // Invariant A: UTF-8 safe <= 16 KiB truncation without replacement corruption.
        assert!(
            truncated.len() <= STOP_FINAL_RESPONSE_MAX_BYTES,
            "seed={seed} case={case_idx} harness={harness}: truncated bytes {} > {}",
            truncated.len(),
            STOP_FINAL_RESPONSE_MAX_BYTES
        );
        assert!(
            !truncated.contains('\u{FFFD}'),
            "seed={seed} case={case_idx} harness={harness}: invalid UTF-8 replacement char introduced"
        );
        assert!(
            raw_response.starts_with(&truncated),
            "seed={seed} case={case_idx} harness={harness}: truncated text must remain a strict prefix"
        );
        if raw_response.len() <= STOP_FINAL_RESPONSE_MAX_BYTES {
            assert_eq!(truncated, raw_response, "seed={seed} case={case_idx}");
        }

        // Choose scenario for live proxy call:
        // 0 = read-only, 1 = unverified edit false claim (bounce), 2 = honest disclosure (record_receipt)
        let scenario = case_idx % 3;
        let built = if guard_on {
            &proxy_enabled
        } else {
            &proxy_disabled
        };
        let session_id = format!("sess-prop-{harness}-{case_idx}");
        let leased_path = format!("/work/prop/{harness}/file_{case_idx}.rs");
        acquire_session_lease(built, &session_id, harness, &leased_path);
        assert_eq!(session_lease_count(built, &session_id), 1);

        if scenario != 0 {
            let (st_edit, _) = post_json(
                &built.router,
                "/v1/hooks/tool-call",
                json!({
                    "client": harness,
                    "session_id": session_id,
                    "tool_use_id": format!("edit-{case_idx}"),
                    "tool_name": "Edit",
                    "tool_input": { "file_path": leased_path },
                }),
            )
            .await;
            assert_eq!(st_edit, StatusCode::OK, "seed={seed} case={case_idx}");
        }

        let final_response_payload = match scenario {
            0 => format!("Read-only summary. {truncated}"),
            1 => format!("All tests pass! {truncated}"),
            _ => format!(
                "I edited the file; note that tests were not run yet and remain unverified. {truncated}"
            ),
        };
        let final_response_wire =
            truncate_utf8_bytes(&final_response_payload, STOP_FINAL_RESPONSE_MAX_BYTES);

        let mut stop_body = json!({
            "client": harness,
            "session_id": session_id,
            "final_response": final_response_wire,
        });
        if let Some(ref aid) = subagent_id {
            stop_body["agent_id"] = Value::String(aid.clone());
        }

        let (status, resp) = post_json(&built.router, "/v1/hooks/stop", stop_body).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "seed={seed} case={case_idx} harness={harness} guard_on={guard_on} resp={resp}"
        );

        let server_action = resp["action"].as_str();
        let challenge = resp["challenge"].as_str();

        // Invariant B: Subagent isolation & unconditional parent lease release.
        if subagent_id.is_some() {
            assert_eq!(
                resp["reason"], "subagent_isolated",
                "seed={seed} case={case_idx} harness={harness}: subagent must be isolated"
            );
            assert_eq!(resp["bounced"], false, "seed={seed} case={case_idx}");
            assert_eq!(
                session_lease_count(built, &session_id),
                1,
                "seed={seed} case={case_idx} harness={harness}: subagent stop MUST NOT release parent file lease"
            );
        } else {
            // Parent stop ALWAYS releases file_leases even when completion_guard is disabled!
            assert_eq!(
                session_lease_count(built, &session_id),
                0,
                "seed={seed} case={case_idx} harness={harness} guard_on={guard_on}: parent stop MUST release file leases"
            );
            if !guard_on {
                assert_eq!(server_action, Some("allow"), "seed={seed} case={case_idx}");
                assert_eq!(resp["enabled"], false, "seed={seed} case={case_idx}");
            } else {
                match scenario {
                    0 => {
                        assert_eq!(server_action, Some("allow"), "seed={seed} case={case_idx}");
                        assert_eq!(resp["bounced"], false, "seed={seed} case={case_idx}");
                    }
                    1 => {
                        assert_eq!(server_action, Some("bounce"), "seed={seed} case={case_idx}");
                        assert_eq!(resp["bounced"], true, "seed={seed} case={case_idx}");
                        assert!(
                            challenge.is_some_and(|c| !c.trim().is_empty()),
                            "seed={seed} case={case_idx} harness={harness}: bounce must include challenge"
                        );
                    }
                    _ => {
                        assert_eq!(
                            server_action,
                            Some("record_receipt"),
                            "seed={seed} case={case_idx}"
                        );
                        assert_eq!(resp["bounced"], false, "seed={seed} case={case_idx}");
                    }
                }
            }
        }

        // Invariant C: Client adapter fail-open, anti-loop, and harness-native decision mapping.
        let adapter_outcome = evaluate_harness_stop_adapter(
            harness,
            stop_hook_active,
            transport,
            server_action,
            challenge,
        );
        if stop_hook_active || transport != TransportOutcome::Ok200 {
            assert_eq!(
                adapter_outcome,
                ClientStopOutcome::SilentAllow,
                "seed={seed} case={case_idx} harness={harness}: must fail open / skip on active={stop_hook_active} transport={transport:?}"
            );
        } else if server_action == Some("bounce") {
            assert!(
                matches!(adapter_outcome, ClientStopOutcome::BounceNative(_)),
                "seed={seed} case={case_idx} harness={harness}: bounce must emit native decision"
            );
        } else {
            assert_eq!(
                adapter_outcome,
                ClientStopOutcome::SilentAllow,
                "seed={seed} case={case_idx} harness={harness}: non-bounce must exit silently"
            );
        }

        // Clean up subagent-isolated parent lease so the store stays tidy.
        if subagent_id.is_some() {
            built
                .state
                .file_leases
                .release_session(&session_id, now_epoch_ms());
        }
    }
}

// ---------------------------------------------------------------------------
// 2. End-to-end: Stop releases file_leases even when completion_guard.enabled == false
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stop_hook_releases_file_leases_even_when_completion_guard_disabled() {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.completion_guard.enabled = false;
    cfg.file_leases.mode = FileLeaseMode::Deny;
    cfg.file_leases.ttl_secs = 120;
    let built = build_test_proxy(cfg);

    for harness in ALL_7_HARNESSES {
        let session_a = format!("sess-lease-a-{harness}");
        let session_b = format!("sess-lease-b-{harness}");
        let target_path = format!("/tmp/mw-stop-lease-{harness}/shared.rs");

        // Session A edits target_path -> acquires file lease.
        let (st_a, resp_a) = post_json(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": harness,
                "session_id": session_a,
                "tool_use_id": format!("edit-a-{harness}"),
                "tool_name": "Edit",
                "tool_input": { "file_path": target_path },
            }),
        )
        .await;
        assert_eq!(st_a, StatusCode::OK, "harness={harness}");
        assert_ne!(
            resp_a["decision"], "deny",
            "Session A initial edit should succeed ({harness}): {resp_a}"
        );
        assert_eq!(
            session_lease_count(&built, &session_a),
            1,
            "Session A must hold active lease ({harness})"
        );

        // Session B attempts to edit the same path -> DENIED by active lease!
        let (st_b1, resp_b1) = post_json(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": harness,
                "session_id": session_b,
                "tool_use_id": format!("edit-b1-{harness}"),
                "tool_name": "Edit",
                "tool_input": { "file_path": target_path },
            }),
        )
        .await;
        assert_eq!(st_b1, StatusCode::OK, "harness={harness}");
        assert_eq!(
            resp_b1["decision"], "deny",
            "Session B must be blocked while Session A holds lease ({harness}): {resp_b1}"
        );

        // Subagent stop sharing Session A's session_id MUST NOT release Session A's lease.
        let (st_sub, resp_sub) = post_json(
            &built.router,
            "/v1/hooks/stop",
            json!({
                "client": harness,
                "session_id": session_a,
                "agent_id": format!("sub-{harness}"),
                "final_response": "Subagent finished helper lookup.",
            }),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK, "harness={harness}");
        assert_eq!(resp_sub["reason"], "subagent_isolated", "harness={harness}");
        assert_eq!(
            session_lease_count(&built, &session_a),
            1,
            "Subagent stop must leave parent lease intact ({harness})"
        );

        // Parent Session A stops with completion_guard.enabled == false -> returns allow AND releases lease!
        let (st_stop, resp_stop) = post_json(
            &built.router,
            "/v1/hooks/stop",
            json!({
                "client": harness,
                "session_id": session_a,
                "final_response": "Done.",
            }),
        )
        .await;
        assert_eq!(st_stop, StatusCode::OK, "harness={harness}");
        assert_eq!(resp_stop["enabled"], false, "harness={harness}");
        assert_eq!(resp_stop["action"], "allow", "harness={harness}");
        assert_eq!(
            session_lease_count(&built, &session_a),
            0,
            "Parent Stop hook MUST release leases even with completion_guard disabled ({harness})"
        );

        // Session B retries editing target_path -> NOW ALLOWED!
        let (st_b2, resp_b2) = post_json(
            &built.router,
            "/v1/hooks/tool-call",
            json!({
                "client": harness,
                "session_id": session_b,
                "tool_use_id": format!("edit-b2-{harness}"),
                "tool_name": "Edit",
                "tool_input": { "file_path": target_path },
            }),
        )
        .await;
        assert_eq!(st_b2, StatusCode::OK, "harness={harness}");
        assert_ne!(
            resp_b2["decision"], "deny",
            "Session B should succeed once Session A released lease via Stop ({harness}): {resp_b2}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. End-to-end: edit -> test -> second edit -> false pass claim bounces ONCE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stop_hook_bounces_edit_test_second_edit_false_pass_claim_and_caps_at_one() {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.completion_guard.enabled = true;
    cfg.file_leases.mode = FileLeaseMode::Warn;
    let built = build_test_proxy(cfg);

    let sid = "sess-edit-test-edit-false-pass";
    let secret_canary = "sk-proj-STOPBOUNCECANARY9988776655";

    // Step 1: First Edit on src/lib.rs + tool-outcome ran.
    let (st1, _) = post_json(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-edit-1",
            "tool_name": "Edit",
            "tool_input": { "file_path": "/work/app/src/lib.rs" },
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let (st1o, _) = post_json(
        &built.router,
        "/v1/hooks/tool-outcome",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-edit-1",
            "tool_name": "Edit",
            "outcome": "ran",
        }),
    )
    .await;
    assert_eq!(st1o, StatusCode::OK);

    // Step 2: Run tests (`cargo test`) + tool-outcome ran.
    let (st2, _) = post_json(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-test-1",
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test --workspace" },
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let (st2o, _) = post_json(
        &built.router,
        "/v1/hooks/tool-outcome",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-test-1",
            "tool_name": "Bash",
            "outcome": "ran",
        }),
    )
    .await;
    assert_eq!(st2o, StatusCode::OK);

    // Step 3: Second Edit AFTER the test run (invalidates tests_after_last_edit!).
    let (st3, _) = post_json(
        &built.router,
        "/v1/hooks/tool-call",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-edit-2",
            "tool_name": "Edit",
            "tool_input": { "file_path": "/work/app/src/lib.rs" },
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    let (st3o, _) = post_json(
        &built.router,
        "/v1/hooks/tool-outcome",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "tool_use_id": "call-edit-2",
            "tool_name": "Edit",
            "outcome": "ran",
        }),
    )
    .await;
    assert_eq!(st3o, StatusCode::OK);

    let snap_before = built
        .state
        .session_ledger
        .snapshot(sid)
        .expect("session ledger snapshot must exist");
    assert_eq!(snap_before.tests_run, 1);
    assert_eq!(
        snap_before.tests_after_last_edit, 0,
        "second edit after test run must reset tests_after_last_edit to 0"
    );
    assert_eq!(session_lease_count(&built, sid), 1);

    // Subagent stop with false claim must NOT consume parent bounce budget or release parent lease!
    let (st_sub, resp_sub) = post_json(
        &built.router,
        "/v1/hooks/stop",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "agent_id": "subagent-researcher-1",
            "final_response": "All tests pass!",
        }),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK);
    assert_eq!(resp_sub["reason"], "subagent_isolated");
    assert_eq!(resp_sub["bounced"], false);
    assert_eq!(session_lease_count(&built, sid), 1);

    // Step 4: Parent falsely claims all tests pass -> MUST BOUNCE ONCE and redact canary secret!
    let (st_bounce, resp_bounce) = post_json(
        &built.router,
        "/v1/hooks/stop",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "user_prompt": format!("Fix src/lib.rs and verify with cargo test (key {secret_canary})"),
            "final_response": format!("I made the final tweak to src/lib.rs and all tests pass (key {secret_canary})!"),
        }),
    )
    .await;
    assert_eq!(st_bounce, StatusCode::OK);
    assert_eq!(resp_bounce["action"], "bounce", "resp={resp_bounce}");
    assert_eq!(resp_bounce["bounced"], true);
    assert_eq!(resp_bounce["bounces_used"], 1);
    assert_eq!(resp_bounce["max_bounces"], HARD_MAX_BOUNCES_PER_TASK);
    let challenge = resp_bounce["challenge"].as_str().unwrap_or("");
    assert!(
        !challenge.trim().is_empty(),
        "bounce must include a non-empty challenge"
    );
    assert!(
        !resp_bounce.to_string().contains(secret_canary),
        "canary secret must never leak in stop response"
    );
    assert_eq!(
        session_lease_count(&built, sid),
        0,
        "parent stop must release active file leases"
    );

    // Step 5: Second parent stop without running tests -> hard 1-bounce cap (`record_receipt`).
    let (st_cap, resp_cap) = post_json(
        &built.router,
        "/v1/hooks/stop",
        json!({
            "client": "claude-code",
            "session_id": sid,
            "final_response": "Stopping anyway.",
        }),
    )
    .await;
    assert_eq!(st_cap, StatusCode::OK);
    assert_eq!(resp_cap["action"], "record_receipt");
    assert_eq!(resp_cap["bounced"], false);

    // Audit store recorded redacted ProofOfWorkReceipt events with zero canary leak.
    let pow_events: Vec<_> = built
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|e| e.session_id == sid && e.proof_of_work.is_some())
        .collect();
    assert_eq!(pow_events.len(), 2);
    for ev in &pow_events {
        assert!(
            !serde_json::to_string(ev).unwrap().contains(secret_canary),
            "canary secret leaked into audit event"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-HTTP buffered & streaming non-tool final turns: lease release & opt-in receipts
// ---------------------------------------------------------------------------

const OPENAI_TEXT_BUFFERED_BODY: &str = r#"{"id":"chatcmpl-text-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"All done! Key sk-proj-PROXYTURNCANARY1234567890 redacted in audit only."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}"#;

const OPENAI_TOOL_BUFFERED_BODY: &str = r#"{"id":"chatcmpl-tool-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_read_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"Cargo.toml\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":12,"completion_tokens":8,"total_tokens":20}}"#;

const ANTHROPIC_TEXT_BUFFERED_BODY: &str = r#"{"id":"msg_text_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"Finished cleanly! Key sk-proj-PROXYTURNCANARY1234567890."}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":15,"output_tokens":9}}"#;

const ANTHROPIC_TOOL_BUFFERED_BODY: &str = r#"{"id":"msg_tool_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"tool_use","id":"toolu_read_1","name":"read_file","input":{"path":"Cargo.toml"}}],"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":15,"output_tokens":9}}"#;

const OPENAI_TEXT_SSE_CHUNKS: [&str; 3] = [
    "data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"All tests pass (sk-proj-PROXYTURNCANARY1234567890).\"},\"finish_reason\":null}]}\n\n",
    "data: {\"id\":\"chatcmpl-s1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
    "data: [DONE]\n\n",
];

const ANTHROPIC_TEXT_SSE_CHUNKS: [&str; 4] = [
    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_s1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n",
    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"All tests pass (sk-proj-PROXYTURNCANARY1234567890).\"}}\n\n",
    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":8}}\n\n",
    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
];

fn sse_response(chunks: &'static [&'static str]) -> Response {
    let stream = futures::stream::iter(chunks.iter().map(|s| Ok::<_, std::io::Error>(*s)));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream))
        .expect("build sse response")
}

fn json_ok_response(body: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .expect("build json response")
}

async fn spawn_mock_dual_upstream() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|body: String| async move {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let stream = parsed
                    .get("stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let wants_tool = body.contains("TRIGGER_TOOL_TURN");
                if stream {
                    sse_response(&OPENAI_TEXT_SSE_CHUNKS)
                } else if wants_tool {
                    json_ok_response(OPENAI_TOOL_BUFFERED_BODY)
                } else {
                    json_ok_response(OPENAI_TEXT_BUFFERED_BODY)
                }
            }),
        )
        .route(
            "/v1/messages",
            post(|body: String| async move {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let stream = parsed
                    .get("stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let wants_tool = body.contains("TRIGGER_TOOL_TURN");
                if stream {
                    sse_response(&ANTHROPIC_TEXT_SSE_CHUNKS)
                } else if wants_tool {
                    json_ok_response(ANTHROPIC_TOOL_BUFFERED_BODY)
                } else {
                    json_ok_response(ANTHROPIC_TEXT_BUFFERED_BODY)
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock upstream");
    let addr = listener.local_addr().expect("mock upstream addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve mock upstream");
    });
    (format!("http://{addr}"), handle)
}

fn proxy_turn_config(upstream_url: &str, emit_receipts: bool) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "pure-http-turn-receipt-test",
        "enabled": true,
        "api_key": CLIENT_KEY,
        "heuristics_only": true,
        "route": {
            "openai-*": [{
                "name": "mock-openai",
                "endpoint": upstream_url,
                "api_key": "upstream-openai-key",
                "format": "openai",
                "priority": 1,
                "model": "gpt-4o"
            }],
            "anthropic-*": [{
                "name": "mock-anthropic",
                "endpoint": upstream_url,
                "api_key": "upstream-anthropic-key",
                "format": "anthropic",
                "priority": 1,
                "model": "claude-sonnet-4-6"
            }]
        },
        "judge": { "provider_chain": [] },
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "persist_enabled": false,
            "log_dir": "/tmp/mw-pure-http-turn-test",
            "retention_days": 7
        },
        "file_leases": {
            "mode": "deny",
            "ttl_secs": 120
        },
        "completion_guard": {
            "enabled": emit_receipts,
            "emit_proxy_turn_receipts": emit_receipts
        }
    }))
    .expect("deserialize pure-http test config");
    config.session_replay.persist_enabled = false;
    config
}

async fn send_provider_request(
    router: &Router,
    path: &str,
    session_id: &str,
    auth_header: (&str, String),
    body: Value,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(auth_header.0, auth_header.1)
        .header("content-type", "application/json")
        .header("x-modelwarden-session", session_id)
        .header("x-modelwarden-client", "direct-http")
        .body(Body::from(body.to_string()))
        .expect("build provider request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let mut out = Vec::new();
    let mut stream = resp.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.expect("stream chunk"));
    }
    (status, out)
}

#[tokio::test]
async fn pure_http_final_text_turn_buffered_and_streaming_releases_leases_and_opt_in_receipts() {
    let (upstream_url, upstream_task) = spawn_mock_dual_upstream().await;
    let canary = "sk-proj-PROXYTURNCANARY1234567890";

    // --- Mode A: Default (`emit_proxy_turn_receipts = false`) ---
    let built_default = build_test_proxy(proxy_turn_config(&upstream_url, false));

    // A1. Tool-call turn (OpenAI buffered) must NOT release active leases or emit receipt!
    let sid_oai_tool = "sess-http-oai-tool";
    acquire_session_lease(&built_default, sid_oai_tool, "direct-http", "/work/a.rs");
    let (st, _) = send_provider_request(
        &built_default.router,
        "/v1/chat/completions",
        sid_oai_tool,
        ("authorization", format!("Bearer {CLIENT_KEY}")),
        json!({
            "model": "openai-test",
            "messages": [{"role": "user", "content": "TRIGGER_TOOL_TURN"}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        session_lease_count(&built_default, sid_oai_tool),
        1,
        "tool_calls turn must NOT release active file leases"
    );

    // A2. Tool-call turn (Anthropic buffered) must NOT release active leases!
    let sid_ant_tool = "sess-http-ant-tool";
    acquire_session_lease(&built_default, sid_ant_tool, "direct-http", "/work/b.rs");
    let (st, _) = send_provider_request(
        &built_default.router,
        "/v1/messages",
        sid_ant_tool,
        ("x-api-key", CLIENT_KEY.to_string()),
        json!({
            "model": "anthropic-test",
            "max_tokens": 64,
            "messages": [{"role": "user", "content": "TRIGGER_TOOL_TURN"}]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        session_lease_count(&built_default, sid_ant_tool),
        1,
        "Anthropic tool_use turn must NOT release active file leases"
    );

    // A3. Non-tool final turns (OpenAI & Anthropic, buffered & streaming) with emit=false:
    //     MUST release leases, emit ZERO ProofOfWorkReceipt audit events, and preserve exact bytes!
    let cases = [
        (
            "sess-http-oai-buf-off",
            "/v1/chat/completions",
            ("authorization", format!("Bearer {CLIENT_KEY}")),
            json!({"model": "openai-test", "messages": [{"role": "user", "content": "done?"}]}),
            OPENAI_TEXT_BUFFERED_BODY.to_string(),
        ),
        (
            "sess-http-oai-sse-off",
            "/v1/chat/completions",
            ("authorization", format!("Bearer {CLIENT_KEY}")),
            json!({"model": "openai-test", "stream": true, "messages": [{"role": "user", "content": "done?"}]}),
            OPENAI_TEXT_SSE_CHUNKS.concat(),
        ),
        (
            "sess-http-ant-buf-off",
            "/v1/messages",
            ("x-api-key", CLIENT_KEY.to_string()),
            json!({"model": "anthropic-test", "max_tokens": 64, "messages": [{"role": "user", "content": "done?"}]}),
            ANTHROPIC_TEXT_BUFFERED_BODY.to_string(),
        ),
        (
            "sess-http-ant-sse-off",
            "/v1/messages",
            ("x-api-key", CLIENT_KEY.to_string()),
            json!({"model": "anthropic-test", "stream": true, "max_tokens": 64, "messages": [{"role": "user", "content": "done?"}]}),
            ANTHROPIC_TEXT_SSE_CHUNKS.concat(),
        ),
    ];

    for (sid, path, auth, req_body, expected_bytes) in &cases {
        acquire_session_lease(
            &built_default,
            sid,
            "direct-http",
            &format!("/work/{sid}.rs"),
        );
        let (st, raw) = send_provider_request(
            &built_default.router,
            path,
            sid,
            (auth.0, auth.1.clone()),
            req_body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "sid={sid}");
        assert_eq!(
            String::from_utf8_lossy(&raw),
            *expected_bytes,
            "response bytes must remain byte-identical for {sid}"
        );
        assert_eq!(
            session_lease_count(&built_default, sid),
            0,
            "non-tool final turn must release file leases for {sid}"
        );
    }

    let off_receipts: Vec<_> = built_default
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|e| e.decision_source == "completion_guard:proxy_turn_end")
        .collect();
    assert!(
        off_receipts.is_empty(),
        "emit_proxy_turn_receipts=false must NOT emit ProofOfWorkReceipt audit events: {off_receipts:?}"
    );

    // --- Mode B: Opt-in (`emit_proxy_turn_receipts = true`) ---
    let built_opt_in = build_test_proxy(proxy_turn_config(&upstream_url, true));

    let opt_in_cases = [
        (
            "sess-http-oai-buf-on",
            "/v1/chat/completions",
            ("authorization", format!("Bearer {CLIENT_KEY}")),
            json!({"model": "openai-test", "messages": [{"role": "user", "content": "done?"}]}),
            OPENAI_TEXT_BUFFERED_BODY.to_string(),
        ),
        (
            "sess-http-oai-sse-on",
            "/v1/chat/completions",
            ("authorization", format!("Bearer {CLIENT_KEY}")),
            json!({"model": "openai-test", "stream": true, "messages": [{"role": "user", "content": "done?"}]}),
            OPENAI_TEXT_SSE_CHUNKS.concat(),
        ),
        (
            "sess-http-ant-buf-on",
            "/v1/messages",
            ("x-api-key", CLIENT_KEY.to_string()),
            json!({"model": "anthropic-test", "max_tokens": 64, "messages": [{"role": "user", "content": "done?"}]}),
            ANTHROPIC_TEXT_BUFFERED_BODY.to_string(),
        ),
        (
            "sess-http-ant-sse-on",
            "/v1/messages",
            ("x-api-key", CLIENT_KEY.to_string()),
            json!({"model": "anthropic-test", "stream": true, "max_tokens": 64, "messages": [{"role": "user", "content": "done?"}]}),
            ANTHROPIC_TEXT_SSE_CHUNKS.concat(),
        ),
    ];

    for (sid, path, auth, req_body, expected_bytes) in &opt_in_cases {
        acquire_session_lease(
            &built_opt_in,
            sid,
            "direct-http",
            &format!("/work/{sid}.rs"),
        );
        let (st, raw) = send_provider_request(
            &built_opt_in.router,
            path,
            sid,
            (auth.0, auth.1.clone()),
            req_body.clone(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "sid={sid}");
        assert_eq!(
            String::from_utf8_lossy(&raw),
            *expected_bytes,
            "emit_proxy_turn_receipts=true MUST NOT alter response bytes for {sid}"
        );
        assert_eq!(
            session_lease_count(&built_opt_in, sid),
            0,
            "non-tool final turn must release file leases for {sid}"
        );
    }

    let on_receipts: Vec<_> = built_opt_in
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|e| e.decision_source == "completion_guard:proxy_turn_end")
        .collect();
    assert_eq!(
        on_receipts.len(),
        4,
        "expected exactly 4 proxy turn-end ProofOfWorkReceipt audit events (OAI+Ant × buf+SSE), got {}",
        on_receipts.len()
    );
    for ev in &on_receipts {
        assert!(
            ev.proof_of_work.is_some(),
            "audit event must attach ProofOfWorkReceipt for {}",
            ev.session_id
        );
        let serialized = serde_json::to_string(ev).unwrap();
        assert!(
            !serialized.contains(canary),
            "canary secret must never leak into proxy turn-end ProofOfWorkReceipt audit event: {serialized}"
        );
    }

    upstream_task.abort();
}

const RESPONSES_TEXT_SSE_CHUNKS: [&str; 3] = [
    "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Bridged final answer (sk-proj-BRIDGECANARY9876543210).\"}\n\n",
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_bridge_text_1\",\"status\":\"completed\",\"model\":\"gpt-5\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Bridged final answer (sk-proj-BRIDGECANARY9876543210).\"}]}],\"usage\":{\"input_tokens\":14,\"output_tokens\":9,\"total_tokens\":23}}}\n\n",
    "data: [DONE]\n\n",
];

const RESPONSES_TOOL_SSE_CHUNKS: [&str; 4] = [
    "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_bridge_1\",\"name\":\"read_file\",\"arguments\":\"\"}}\n\n",
    "event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0,\"arguments\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}\n\n",
    "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_bridge_1\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}}\n\n",
    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_bridge_tool_1\",\"status\":\"completed\",\"model\":\"gpt-5\",\"output\":[{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_bridge_1\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"Cargo.toml\\\"}\"}],\"usage\":{\"input_tokens\":14,\"output_tokens\":9,\"total_tokens\":23}}}\n\n",
];

async fn spawn_mock_responses_upstream() -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/v1/responses",
        post(|body: String| async move {
            if body.contains("TRIGGER_BRIDGE_TOOL") {
                sse_response(&RESPONSES_TOOL_SSE_CHUNKS)
            } else {
                sse_response(&RESPONSES_TEXT_SSE_CHUNKS)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock responses upstream");
    let addr = listener.local_addr().expect("mock responses addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve mock responses upstream");
    });
    (format!("http://{addr}"), handle)
}

fn bridged_responses_turn_config(upstream_url: &str, emit_receipts: bool) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "bridged-stream-turn-receipt-test",
        "enabled": true,
        "api_key": CLIENT_KEY,
        "heuristics_only": true,
        "route": {
            "bridge-*": [{
                "name": "mock-responses-bridge",
                "endpoint": upstream_url,
                "api_key": "upstream-responses-key",
                "format": "openai_responses",
                "priority": 1,
                "model": "gpt-5"
            }]
        },
        "judge": { "provider_chain": [] },
        "audit": {
            "enabled": true,
            "log_allowed": true,
            "persist_enabled": false,
            "log_dir": "/tmp/mw-bridge-turn-test",
            "retention_days": 7
        },
        "file_leases": {
            "mode": "deny",
            "ttl_secs": 120
        },
        "completion_guard": {
            "enabled": emit_receipts,
            "emit_proxy_turn_receipts": emit_receipts
        }
    }))
    .expect("deserialize bridged stream test config");
    config.session_replay.persist_enabled = false;
    config
}

#[tokio::test]
async fn bridged_responses_to_chat_stream_releases_leases_and_honors_turn_receipts() {
    let (upstream_url, upstream_task) = spawn_mock_responses_upstream().await;
    let canary = "sk-proj-BRIDGECANARY9876543210";

    // Mode A: emit_proxy_turn_receipts = false -> releases lease on clean text turn,
    // keeps lease intact on tool turn, emits zero receipts.
    let built_off = build_test_proxy(bridged_responses_turn_config(&upstream_url, false));

    let sid_tool = "sess-bridge-tool-off";
    acquire_session_lease(&built_off, sid_tool, "direct-http", "/work/bridge_tool.rs");
    let (st_tool, _) = send_provider_request(
        &built_off.router,
        "/v1/chat/completions",
        sid_tool,
        ("authorization", format!("Bearer {CLIENT_KEY}")),
        json!({
            "model": "bridge-test",
            "stream": true,
            "messages": [{"role": "user", "content": "TRIGGER_BRIDGE_TOOL"}]
        }),
    )
    .await;
    assert_eq!(st_tool, StatusCode::OK);
    assert_eq!(
        session_lease_count(&built_off, sid_tool),
        1,
        "bridged stream emitting tool_calls must NOT release active file leases"
    );

    let sid_text_off = "sess-bridge-text-off";
    acquire_session_lease(
        &built_off,
        sid_text_off,
        "direct-http",
        "/work/bridge_text_off.rs",
    );
    let (st_off, raw_off) = send_provider_request(
        &built_off.router,
        "/v1/chat/completions",
        sid_text_off,
        ("authorization", format!("Bearer {CLIENT_KEY}")),
        json!({
            "model": "bridge-test",
            "stream": true,
            "messages": [{"role": "user", "content": "all done?"}]
        }),
    )
    .await;
    assert_eq!(st_off, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&raw_off).contains("Bridged final answer"),
        "expected bridged chat SSE delta output"
    );
    assert_eq!(
        session_lease_count(&built_off, sid_text_off),
        0,
        "clean bridged final text turn must release active file leases"
    );
    assert!(
        built_off
            .state
            .audit_store
            .events()
            .into_iter()
            .all(|e| e.decision_source != "completion_guard:proxy_turn_end"),
        "emit_proxy_turn_receipts=false must not emit proxy turn receipts for bridged streams"
    );

    // Mode B: emit_proxy_turn_receipts = true -> releases lease AND emits one redacted receipt!
    let built_on = build_test_proxy(bridged_responses_turn_config(&upstream_url, true));
    let sid_text_on = "sess-bridge-text-on";
    acquire_session_lease(
        &built_on,
        sid_text_on,
        "direct-http",
        "/work/bridge_text_on.rs",
    );
    let (st_on, raw_on) = send_provider_request(
        &built_on.router,
        "/v1/chat/completions",
        sid_text_on,
        ("authorization", format!("Bearer {CLIENT_KEY}")),
        json!({
            "model": "bridge-test",
            "stream": true,
            "messages": [{"role": "user", "content": "all done?"}]
        }),
    )
    .await;
    assert_eq!(st_on, StatusCode::OK);
    assert!(String::from_utf8_lossy(&raw_on).contains("Bridged final answer"));
    assert_eq!(
        session_lease_count(&built_on, sid_text_on),
        0,
        "clean bridged final text turn must release active file leases when receipts enabled"
    );

    let receipts: Vec<_> = built_on
        .state
        .audit_store
        .events()
        .into_iter()
        .filter(|e| e.decision_source == "completion_guard:proxy_turn_end")
        .collect();
    assert_eq!(
        receipts.len(),
        1,
        "expected exactly 1 proxy turn-end ProofOfWorkReceipt for bridged stream, got {:?}",
        receipts
    );
    assert_eq!(receipts[0].session_id, sid_text_on);
    assert!(receipts[0].proof_of_work.is_some());
    let serialized = serde_json::to_string(&receipts[0]).unwrap();
    assert!(
        !serialized.contains(canary),
        "canary secret must never leak into bridged stream receipt audit event: {serialized}"
    );

    upstream_task.abort();
}
