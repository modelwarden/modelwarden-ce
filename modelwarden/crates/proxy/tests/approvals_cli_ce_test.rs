//! Community Edition verification for:
//! 1. Shipped `examples/config.example.json` schema + startup validation.
//! 2. Local interactive approvals CLI (`mw-proxy approvals` / `approve` / `deny`)
//!    over live Unix IPC (`approvals_cli` listener attached by
//!    `build_router_with_config_path_and_kill_switch` + `send_cli_request`),
//!    including `#007` anti-self-approval enforcement and `#014` custom
//!    `redact_keys` redaction.

use mw_core::config::{ModelWardenConfig, validate_config};

#[test]
fn shipped_example_config_deserializes_and_passes_ce_validation() {
    let raw = include_str!("../../../../examples/config.example.json");
    let config: ModelWardenConfig =
        serde_json::from_str(raw).expect("examples/config.example.json must deserialize cleanly");
    validate_config(&config).expect("examples/config.example.json must pass validate_config");
    mw_proxy::free_config::validate_startup(&config, &config.proxy.host)
        .expect("examples/config.example.json must pass CE validate_startup");
}

#[cfg(unix)]
#[tokio::test]
async fn ce_local_approvals_cli_enforces_anti_self_approval_and_redaction() {
    use std::sync::Arc;

    use mw_core::approvals::{RegisterRequest, call_digest};
    use mw_core::config::{ApprovalsMode, ExpiryAction};
    use mw_core::credentials::{
        DashboardAuthenticationConfig, SecretReference, SecretValue, hash_password,
    };
    use mw_proxy::approvals_cli::{
        CliAuth, CliDecision, CliRequest, CliResponse, send_cli_request,
    };
    use mw_proxy::server::build_router_with_config_path_and_kill_switch;
    use serde_json::json;
    use tokio::sync::RwLock;

    const OWNER_PASSWORD: &str = "ce-approvals-cli-owner-pw-2026";
    const ADMIN_BEARER: &str = "ce-agent-readable-admin-bearer-token-value";
    const CLIENT_API_KEY: &str = "ce-proxy-client-api-key-visible-32chars";
    const OPERATOR_TOKEN: &str = "ce-headless-operator-token-32-plus-bytes-secret";

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let bearer_path = dir.path().join("admin-bearer.secret");
    mw_core::sensitive_file::write_sensitive_file_sync(&bearer_path, ADMIN_BEARER.as_bytes())
        .unwrap();
    let auth_cfg = DashboardAuthenticationConfig {
        version: 1,
        password_verifier: hash_password(OWNER_PASSWORD).unwrap(),
        admin_bearer_ref: SecretReference::File {
            path: bearer_path.clone(),
        },
        legacy_admin_bearer: false,
    };

    let mut config = ModelWardenConfig::default_valid();
    config.api_key = CLIENT_API_KEY.into();
    config.audit.enabled = false;
    config.audit.log_dir = dir.path().join("audit").display().to_string();
    config.logging.folder = dir.path().join("logs").display().to_string();
    config.redact_keys.push("my_cli_secret".into());
    config.approvals.mode = ApprovalsMode::Hold;
    config.approvals.hold_ttl_secs = 240;
    config.approvals.expiry_action = ExpiryAction::Deny;
    mw_core::sensitive_file::write_sensitive_file_sync(
        &config_path,
        &serde_json::to_vec_pretty(&config).unwrap(),
    )
    .unwrap();
    let store_paths = mw_core::dashboard_auth_store::StorePaths::for_config(&config_path).unwrap();
    mw_core::dashboard_auth_store::save(&store_paths, &auth_cfg, false).unwrap();

    // `build_router_with_config_path_and_kill_switch` attaches the approvals CLI
    // Unix IPC listener onto `built.router` for `config_path`; keep `built` alive
    // for the duration of the test so the listener stays active.
    let built = build_router_with_config_path_and_kill_switch(
        Arc::new(RwLock::new(config)),
        config_path.clone(),
    );
    assert!(built.operator_auth_ready);
    built
        .state
        .authentication
        .set_operator_token(Some(SecretValue::new(OPERATOR_TOKEN.into()).unwrap()))
        .unwrap();

    let custom_secret = "CE_CUSTOM_CLI_SECRET_CANARY_987654";
    let reg_held = built.state.approvals_registry.register(RegisterRequest {
        session_id: "ce-cli-sess".into(),
        trace_id: None,
        tool_name: "bash".into(),
        call_id: "call-ce-held".into(),
        args_redacted: json!({
            "command": format!("echo my_cli_secret={custom_secret}"),
            "my_cli_secret": custom_secret,
        }),
        judge_reasoning: format!("confirm secret my_cli_secret={custom_secret}"),
        ttl_secs: 240,
        expiry_action: ExpiryAction::Deny,
        want_hold: true,
        max_concurrent_holds: 4,
        call_digest: call_digest("bash", &json!({"command": "echo hi"})),
    });

    let reg_queued = built.state.approvals_registry.register(RegisterRequest {
        session_id: "ce-cli-sess".into(),
        trace_id: None,
        tool_name: "bash".into(),
        call_id: "call-ce-queued".into(),
        args_redacted: json!({"command": "rm -rf /tmp/scratch"}),
        judge_reasoning: "confirm delete".into(),
        ttl_secs: 240,
        expiry_action: ExpiryAction::Deny,
        want_hold: false,
        max_concurrent_holds: 4,
        call_digest: call_digest("bash", &json!({"command": "rm -rf /tmp/scratch"})),
    });

    // 1. Authenticated list returns both cards and redacts custom `redact_keys` secret.
    let list_resp = send_cli_request(
        &config_path,
        CliRequest::List {
            version: 1,
            context: String::new(),
            auth: Some(CliAuth::Password {
                password: OWNER_PASSWORD.into(),
            }),
        },
    )
    .await
    .unwrap();
    match list_resp {
        CliResponse::Pending { items, read_only } => {
            assert!(!read_only);
            assert_eq!(items.len(), 2);
            let encoded = serde_json::to_string(&items).unwrap();
            assert!(
                !encoded.contains(custom_secret),
                "CLI pending list must redact custom redact_keys secret: {encoded}"
            );
        }
        other => panic!("expected Pending response, got {other:?}"),
    }

    // 2. Anti-self-approval: admin_bearer, client_api_key, wrong password, and None all fail.
    for (label, bad_auth, expected_code) in [
        (
            "admin_bearer",
            Some(CliAuth::OperatorToken {
                token: ADMIN_BEARER.into(),
            }),
            "operator_token_rejected",
        ),
        (
            "client_api_key",
            Some(CliAuth::OperatorToken {
                token: CLIENT_API_KEY.into(),
            }),
            "operator_token_rejected",
        ),
        (
            "wrong_password",
            Some(CliAuth::Password {
                password: "wrong-password".into(),
            }),
            "invalid_password",
        ),
        ("missing_auth", None, "authentication_required"),
    ] {
        let resp = send_cli_request(
            &config_path,
            CliRequest::Decide {
                version: 1,
                context: String::new(),
                target: reg_held.token.clone(),
                decision: CliDecision::Approve,
                reason: None,
                once: true,
                auth: bad_auth,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, CliResponse::Error { ref code, .. } if code == expected_code),
            "{label}: expected {expected_code}, got {resp:?}"
        );
    }

    // 3. Valid OperatorToken approves Held card via 8-char prefix (`short_id`).
    let short_held: String = reg_held.token.chars().take(8).collect();
    let approved = send_cli_request(
        &config_path,
        CliRequest::Decide {
            version: 1,
            context: String::new(),
            target: short_held,
            decision: CliDecision::Approve,
            reason: None,
            once: true,
            auth: Some(CliAuth::OperatorToken {
                token: OPERATOR_TOKEN.into(),
            }),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            approved,
            CliResponse::Decided {
                ref resolution,
                ref decision_source,
                retry_grant_issued: false,
                ..
            } if resolution == "approved" && decision_source == "protected_session"
        ),
        "expected approved Decided response, got {approved:?}"
    );

    // 4. Valid owner Password denies Queued card with custom secret in reason -> redacted in audit.
    let short_queued: String = reg_queued.token.chars().take(8).collect();
    let denied = send_cli_request(
        &config_path,
        CliRequest::Decide {
            version: 1,
            context: String::new(),
            target: short_queued,
            decision: CliDecision::Deny,
            reason: Some(format!("denied because my_cli_secret={custom_secret}")),
            once: false,
            auth: Some(CliAuth::Password {
                password: OWNER_PASSWORD.into(),
            }),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            denied,
            CliResponse::Decided {
                ref resolution,
                ref decision_source,
                retry_grant_issued: false,
                ..
            } if resolution == "denied" && decision_source == "protected_session"
        ),
        "expected denied Decided response, got {denied:?}"
    );

    let audit_dump = serde_json::to_string(&built.audit_store.events()).unwrap();
    assert!(
        !audit_dump.contains(custom_secret),
        "approval audit events must redact custom secret: {audit_dump}"
    );
    drop(built);
}
