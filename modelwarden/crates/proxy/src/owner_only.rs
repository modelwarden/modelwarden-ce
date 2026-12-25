//! Owner-only settings (plan `session-modes.md`, "sure",
//! 2026-10-13). They change only from a signed-in interactive session (or a
//! non-refused headless `OperatorToken`): a request admitted with the
//! agent-readable administrator bearer fails closed on EVERY configuration
//! write (Antinomy #007 / `H72-01`).
//!
//! Every config transaction takes an [`AdmittedCandidate`], which only
//! [`admit`] creates, so each write is checked exactly once, under the writer
//! guard, against the saved baseline it was built from.
//!
//! Owner-only today:
//! - global `audit_only`, `heuristics_only`, `enforcement`, `on_error`, and
//!   the `kill_switch` config (and the runtime toggle, [`require_session`]);
//! - the [`OWNER_ONLY_ROWS`], by name, in `heuristic_patterns` (a same-name
//!   replacement row) and `heuristics.pattern_tiers`;
//! - `dashboard.step_up_actions`, `dashboard.allowed_hosts`, and
//!   `dashboard.secure_cookies`;
//! - `judge.trusted_programs`, `judge.system_prompt`,
//!   `judge.custom_instructions`,
//!   `judge.session_instructions_require_api_key`, and
//!   `judge.session_instructions_require_api_key_by_client`;
//! - `completion_guard.sentinel_auditor`, `self_protection.mode`,
//!   `extensions`, `mcp_gateway.schema_pinning`, and full `McpServerConfig`
//!   projection for `isolated_stdio` / `read_only_files` servers (`H32-01`).
//!
//! Also owner-only, with no mutable path to guard yet: the session-mode
//! policy and its signing key (files beside `client.json`, changed by no
//! endpoint).
//!
//! A signed-in session also needs the operator password again for an
//! owner-only change when the owner picked that (plan
//! `step-up-password-reentry.md`): the one step-up decision runs in
//! [`check`] and [`require_session`], against the saved baseline's picks.
//!
//! Disabled authentication admits every request: the owner turned the
//! login off, and refusing would leave these settings unchangeable.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use mw_core::config::ModelWardenConfig;
use serde_json::{Value, json};

use crate::operator_auth::{AuthVia, OperatorAuthGrant};

/// Stable machine-readable code of a refusal.
pub const OWNER_ONLY_CODE: &str = "owner_only_setting";

/// The programs the owner pinned for the judge (`judge.trusted_programs`).
pub const TRUSTED_PROGRAMS_SETTING: &str = "judge.trusted_programs";

/// Graduated self-protection auto-hardening mode (`self_protection.mode`).
pub const SELF_PROTECTION_MODE_SETTING: &str = "self_protection.mode";

/// Extra Host-header names permitted to access `/admin` (`dashboard.allowed_hosts`).
pub const DASHBOARD_ALLOWED_HOSTS_SETTING: &str = "dashboard.allowed_hosts";

/// Explicit `Secure` attribute on `mw_session` cookies behind TLS reverse proxies.
pub const DASHBOARD_SECURE_COOKIES_SETTING: &str = "dashboard.secure_cookies";

/// Out-of-process server-side extension runner configuration (`extensions`).
pub const EXTENSIONS_SETTING: &str = "extensions";

/// Cryptographic MCP tool-schema pinning & rug-pull drift guard (`mcp_gateway.schema_pinning`).
pub const MCP_SCHEMA_PINNING_SETTING: &str = "mcp_gateway.schema_pinning";

/// Custom replacement system prompt body for the Judge (`judge.system_prompt`).
pub const JUDGE_SYSTEM_PROMPT_SETTING: &str = "judge.system_prompt";

/// Additional custom instructions appended to the Judge prompt (`judge.custom_instructions`).
pub const JUDGE_CUSTOM_INSTRUCTIONS_SETTING: &str = "judge.custom_instructions";

/// Loopback client API key requirement for session judge instructions
/// (`judge.session_instructions_require_api_key`).
pub const JUDGE_SESSION_INSTRUCTIONS_API_KEY_SETTING: &str =
    "judge.session_instructions_require_api_key";

/// Per-client loopback API key requirement overrides
/// (`judge.session_instructions_require_api_key_by_client`).
pub const JUDGE_SESSION_INSTRUCTIONS_API_KEY_BY_CLIENT_SETTING: &str =
    "judge.session_instructions_require_api_key_by_client";

/// Sentinel output-deception & covert-backdoor auditor configuration
/// (`completion_guard.sentinel_auditor`).
pub const COMPLETION_GUARD_SENTINEL_AUDITOR_SETTING: &str = "completion_guard.sentinel_auditor";

/// Isolated stdio sandbox transport and read-only mounts for MCP servers
/// (`mcp_gateway.servers.isolated_stdio`).
pub const MCP_ISOLATED_STDIO_SETTING: &str = "mcp_gateway.servers.isolated_stdio";

/// Built-in heuristic rows whose replacement or tier only the owner changes.
pub const OWNER_ONLY_ROWS: [&str; 3] = [
    "session_mode_command",
    "modelwarden_protected_file",
    "modelwarden_config_writer_launch",
];

/// A candidate configuration that passed [`admit`] for the request that
/// built it.
pub struct AdmittedCandidate {
    config: ModelWardenConfig,
}

impl AdmittedCandidate {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn config(&self) -> &ModelWardenConfig {
        &self.config
    }

    pub fn into_config(self) -> ModelWardenConfig {
        self.config
    }
}

/// The owner-only settings that differ between `baseline` and `candidate`,
/// by the name the refusal reports.
pub fn owner_only_changes(
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Vec<String> {
    let mut changes = Vec::new();
    if baseline.audit_only != candidate.audit_only {
        changes.push("audit_only".to_owned());
    }
    if baseline.heuristics_only != candidate.heuristics_only {
        changes.push("heuristics_only".to_owned());
    }
    if baseline.enforcement != candidate.enforcement {
        changes.push("enforcement".to_owned());
    }
    if baseline.on_error != candidate.on_error {
        changes.push("on_error".to_owned());
    }
    if serde_json::to_value(&baseline.kill_switch).ok()
        != serde_json::to_value(&candidate.kill_switch).ok()
    {
        changes.push("kill_switch".to_owned());
    }
    for row in OWNER_ONLY_ROWS {
        if rows_named(baseline, row) != rows_named(candidate, row) {
            changes.push(format!("heuristic_patterns[{row}]"));
        }
        if baseline.heuristics.pattern_tiers.get(row) != candidate.heuristics.pattern_tiers.get(row)
        {
            changes.push(format!("heuristics.pattern_tiers.{row}"));
        }
    }
    if baseline.dashboard.step_up_actions != candidate.dashboard.step_up_actions {
        changes.push(crate::step_up::STEP_UP_SETTING.to_owned());
    }
    if baseline.judge.trusted_programs != candidate.judge.trusted_programs {
        changes.push(TRUSTED_PROGRAMS_SETTING.to_owned());
    }
    if baseline.judge.system_prompt != candidate.judge.system_prompt {
        changes.push(JUDGE_SYSTEM_PROMPT_SETTING.to_owned());
    }
    if baseline.judge.custom_instructions != candidate.judge.custom_instructions {
        changes.push(JUDGE_CUSTOM_INSTRUCTIONS_SETTING.to_owned());
    }
    if baseline.judge.session_instructions_require_api_key
        != candidate.judge.session_instructions_require_api_key
    {
        changes.push(JUDGE_SESSION_INSTRUCTIONS_API_KEY_SETTING.to_owned());
    }
    if baseline
        .judge
        .session_instructions_require_api_key_by_client
        != candidate
            .judge
            .session_instructions_require_api_key_by_client
    {
        changes.push(JUDGE_SESSION_INSTRUCTIONS_API_KEY_BY_CLIENT_SETTING.to_owned());
    }
    if baseline.completion_guard.sentinel_auditor != candidate.completion_guard.sentinel_auditor {
        changes.push(COMPLETION_GUARD_SENTINEL_AUDITOR_SETTING.to_owned());
    }
    if baseline.self_protection.mode != candidate.self_protection.mode {
        changes.push(SELF_PROTECTION_MODE_SETTING.to_owned());
    }
    if baseline.dashboard.allowed_hosts != candidate.dashboard.allowed_hosts {
        changes.push(DASHBOARD_ALLOWED_HOSTS_SETTING.to_owned());
    }
    if baseline.dashboard.secure_cookies != candidate.dashboard.secure_cookies {
        changes.push(DASHBOARD_SECURE_COOKIES_SETTING.to_owned());
    }
    if baseline.extensions != candidate.extensions {
        changes.push(EXTENSIONS_SETTING.to_owned());
    }
    if baseline.mcp_gateway.schema_pinning != candidate.mcp_gateway.schema_pinning {
        changes.push(MCP_SCHEMA_PINNING_SETTING.to_owned());
    }
    if isolated_stdio_projection(baseline) != isolated_stdio_projection(candidate) {
        changes.push(MCP_ISOLATED_STDIO_SETTING.to_owned());
    }
    changes
}

fn isolated_stdio_projection(config: &ModelWardenConfig) -> Vec<(String, Value)> {
    let mut entries: Vec<(String, Value)> = config
        .mcp_gateway
        .servers
        .iter()
        .filter(|server| {
            server.transport == mw_core::config::McpServerTransport::IsolatedStdio
                || !server.read_only_files.is_empty()
        })
        .map(|server| {
            (
                server.name.clone(),
                serde_json::to_value(server).unwrap_or(Value::Null),
            )
        })
        .collect();
    entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
    });
    entries
}

/// Owner-only settings that even a headless `OperatorToken` must never mutate
/// (require an interactive owner session).
fn is_operator_token_refused_setting(setting: &str) -> bool {
    matches!(
        setting,
        MCP_SCHEMA_PINNING_SETTING
            | MCP_ISOLATED_STDIO_SETTING
            | COMPLETION_GUARD_SENTINEL_AUDITOR_SETTING
            | JUDGE_SYSTEM_PROMPT_SETTING
            | JUDGE_CUSTOM_INSTRUCTIONS_SETTING
            | JUDGE_SESSION_INSTRUCTIONS_API_KEY_SETTING
            | JUDGE_SESSION_INSTRUCTIONS_API_KEY_BY_CLIENT_SETTING
            | TRUSTED_PROGRAMS_SETTING
    )
}

fn rows_named<'a>(config: &'a ModelWardenConfig, name: &str) -> Vec<&'a Value> {
    config
        .heuristic_patterns
        .iter()
        .filter(|row| row.get("name").and_then(Value::as_str) == Some(name))
        .collect()
}

/// A request refused for the named owner-only settings: a bearer request
/// (403 with [`OWNER_ONLY_CODE`] and the settings), or a signed-in session
/// without the password re-entry the owner picked (`step_up`: 428
/// `step_up_required`, or 401 `bearer_refused` beside an Authorization
/// header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerOnlyRefusal {
    pub settings: Vec<String>,
    pub step_up: Option<crate::step_up::StepUpRefusal>,
}

impl OwnerOnlyRefusal {
    pub const MESSAGE: &'static str =
        "Only the owner can change these settings, from a signed-in dashboard session.";
}

impl IntoResponse for OwnerOnlyRefusal {
    fn into_response(self) -> Response {
        if let Some(step_up) = self.step_up {
            return step_up.into_response();
        }
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": OWNER_ONLY_CODE,
                "error": Self::MESSAGE,
                "settings": self.settings,
            })),
        )
            .into_response()
    }
}

/// Admit `candidate`, built from the saved `baseline` by the request that
/// `grant` admitted ([`check`]).
#[cfg_attr(not(test), allow(dead_code))]
pub fn admit(
    grant: &OperatorAuthGrant,
    baseline: &ModelWardenConfig,
    candidate: ModelWardenConfig,
) -> Result<AdmittedCandidate, OwnerOnlyRefusal> {
    check(grant, baseline, &candidate)?;
    Ok(AdmittedCandidate { config: candidate })
}

/// Refuse any agent-readable bearer configuration write (Antinomy #007 /
/// `H72-01` fail-closed session-default inversion), refuse `OperatorToken`
/// writes touching high-trust owner-only settings, and apply the owner's
/// password re-entry picks to interactive session writes (owner-only changes
/// and picked removals).
pub fn check(
    grant: &OperatorAuthGrant,
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Result<(), OwnerOnlyRefusal> {
    // Read once, for every way in.
    let settings = owner_only_changes(baseline, candidate);
    let removals = crate::step_up::config_diff_actions(baseline, candidate);
    match grant.via() {
        AuthVia::Disabled => Ok(()),
        AuthVia::OperatorToken => {
            let refused: Vec<String> = settings
                .iter()
                .filter(|setting| is_operator_token_refused_setting(setting.as_str()))
                .cloned()
                .collect();
            if !refused.is_empty() {
                Err(OwnerOnlyRefusal {
                    settings: refused,
                    step_up: None,
                })
            } else {
                Ok(())
            }
        }
        // No credential configured (finding 3) or agent-readable bearer
        // (Antinomy #007 / H72-01): fail closed on EVERY configuration write,
        // not just the legacy denylist.
        AuthVia::Uninitialized | AuthVia::Bearer => Err(OwnerOnlyRefusal {
            settings,
            step_up: None,
        }),
        AuthVia::Session => {
            if grant.is_read_only() {
                return Err(OwnerOnlyRefusal {
                    settings,
                    step_up: None,
                });
            }
            match crate::step_up::require_for_changes(grant, baseline, &settings, &removals) {
                Ok(()) => Ok(()),
                Err(step_up) => Err(OwnerOnlyRefusal {
                    settings,
                    step_up: Some(step_up),
                }),
            }
        }
    }
}

/// Admit a request that acts on an owner-only setting outside the
/// configuration (the kill switch toggle). A signed-in session also needs
/// the password re-entry the owner picked in `config`, through the same
/// step-up decision as [`check`].
pub fn require_session(
    grant: &OperatorAuthGrant,
    config: &ModelWardenConfig,
    setting: &str,
) -> Result<(), OwnerOnlyRefusal> {
    let settings = vec![setting.to_owned()];
    match grant.via() {
        AuthVia::Disabled => Ok(()),
        AuthVia::OperatorToken => {
            if is_operator_token_refused_setting(setting) {
                Err(OwnerOnlyRefusal {
                    settings,
                    step_up: None,
                })
            } else {
                Ok(())
            }
        }
        AuthVia::Session => {
            if grant.is_read_only() {
                return Err(OwnerOnlyRefusal {
                    settings,
                    step_up: None,
                });
            }
            match crate::step_up::require_for_owner_only(grant, config, &settings) {
                Ok(()) => Ok(()),
                Err(step_up) => Err(OwnerOnlyRefusal {
                    settings,
                    step_up: Some(step_up),
                }),
            }
        }
        // No credential configured (finding 3) or agent-readable bearer:
        // refused fail-closed.
        AuthVia::Bearer | AuthVia::Uninitialized => Err(OwnerOnlyRefusal {
            settings,
            step_up: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, header};
    use mw_core::config::{EnforcementLevel, McpServerConfig, McpServerTransport, TrustedProgram};
    use mw_core::credentials::{
        DashboardAuthenticationConfig, SecretReference, SecretValue, hash_password,
    };
    use std::collections::BTreeMap;

    use crate::operator_auth::OperatorAuthState;

    #[test]
    fn owner_only_changes_tracks_judge_sentinel_and_isolated_stdio_fields() {
        let baseline = ModelWardenConfig::default_valid();

        let mut candidate = baseline.clone();
        candidate.heuristics_only = !baseline.heuristics_only;
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            ["heuristics_only"]
        );

        let mut candidate = baseline.clone();
        candidate.enforcement = EnforcementLevel::Warn;
        assert_eq!(owner_only_changes(&baseline, &candidate), ["enforcement"]);

        let mut candidate = baseline.clone();
        candidate.on_error = "allow".into();
        assert_eq!(owner_only_changes(&baseline, &candidate), ["on_error"]);

        let mut candidate = baseline.clone();
        candidate
            .dashboard
            .allowed_hosts
            .push("proxy.example.test".into());
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [DASHBOARD_ALLOWED_HOSTS_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.dashboard.secure_cookies = !baseline.dashboard.secure_cookies;
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [DASHBOARD_SECURE_COOKIES_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.mcp_gateway.schema_pinning.enabled = !baseline.mcp_gateway.schema_pinning.enabled;
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [MCP_SCHEMA_PINNING_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.judge.system_prompt = "Custom prompt".into();
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [JUDGE_SYSTEM_PROMPT_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.judge.custom_instructions = "Be strict".into();
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [JUDGE_CUSTOM_INSTRUCTIONS_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.judge.session_instructions_require_api_key =
            !baseline.judge.session_instructions_require_api_key;
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [JUDGE_SESSION_INSTRUCTIONS_API_KEY_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate
            .judge
            .session_instructions_require_api_key_by_client
            .insert("codex".into(), false);
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [JUDGE_SESSION_INSTRUCTIONS_API_KEY_BY_CLIENT_SETTING]
        );

        let mut candidate = baseline.clone();
        candidate.completion_guard.sentinel_auditor.enabled = true;
        candidate.completion_guard.sentinel_auditor.endpoint =
            Some("https://sentinel.example.test/v1".into());
        assert_eq!(
            owner_only_changes(&baseline, &candidate),
            [COMPLETION_GUARD_SENTINEL_AUDITOR_SETTING]
        );

        // Adding a non-isolated stdio server with no read_only_files is not flagged.
        let mut plain_stdio = baseline.clone();
        plain_stdio.mcp_gateway.servers.push(McpServerConfig {
            name: "plain".into(),
            transport: McpServerTransport::Stdio,
            ..Default::default()
        });
        assert!(owner_only_changes(&baseline, &plain_stdio).is_empty());

        // Adding an isolated_stdio server is flagged.
        let mut isolated = baseline.clone();
        isolated.mcp_gateway.servers.push(McpServerConfig {
            name: "sandbox".into(),
            transport: McpServerTransport::IsolatedStdio,
            read_only_files: BTreeMap::from([(
                "server.py".into(),
                "/srv/sandbox/server.py".into(),
            )]),
            ..Default::default()
        });
        assert_eq!(
            owner_only_changes(&baseline, &isolated),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        // Weakening isolated_stdio back to stdio is flagged.
        let mut weakened = isolated.clone();
        weakened.mcp_gateway.servers[0].transport = McpServerTransport::Stdio;
        weakened.mcp_gateway.servers[0].read_only_files.clear();
        assert_eq!(
            owner_only_changes(&isolated, &weakened),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        // Modifying read_only_files on an isolated_stdio server is flagged.
        let mut mutated_mounts = isolated.clone();
        mutated_mounts.mcp_gateway.servers[0]
            .read_only_files
            .insert("extra.txt".into(), "/etc/hosts".into());
        assert_eq!(
            owner_only_changes(&isolated, &mutated_mounts),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        // Pure reordering of servers without changing isolation or mounts is not flagged.
        let mut two_servers_a = isolated.clone();
        two_servers_a.mcp_gateway.servers.push(McpServerConfig {
            name: "plain".into(),
            transport: McpServerTransport::Stdio,
            ..Default::default()
        });
        let mut two_servers_b = two_servers_a.clone();
        two_servers_b.mcp_gateway.servers.reverse();
        assert!(owner_only_changes(&two_servers_a, &two_servers_b).is_empty());
    }

    #[test]
    fn operator_token_is_refused_on_judge_sentinel_and_isolated_stdio_settings() {
        const OP_TOKEN: &str = "mwop_owner_only_unit_test_operator_token_0123456789";
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let bearer_path = temp.path().join("admin-bearer");
        mw_core::sensitive_file::write_protected_file_sync(
            &bearer_path,
            b"synthetic-admin-bearer-for-owner-only-unit-test-12345",
        )
        .unwrap();

        let mut baseline = ModelWardenConfig::default_valid();
        baseline.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("correct-horse-battery").unwrap(),
            admin_bearer_ref: SecretReference::File { path: bearer_path },
            legacy_admin_bearer: false,
        });
        let auth = OperatorAuthState::from_config(&baseline, [11; 32]).unwrap();
        auth.set_operator_token(Some(SecretValue::new(OP_TOKEN.to_owned()).unwrap()))
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {OP_TOKEN}")).unwrap(),
        );
        let grant = auth.authenticate(&headers).expect("operator token grant");
        assert_eq!(grant.via(), AuthVia::OperatorToken);

        let mut cases: Vec<(&str, ModelWardenConfig)> = Vec::new();

        let mut c = baseline.clone();
        c.judge.system_prompt = "override".into();
        cases.push((JUDGE_SYSTEM_PROMPT_SETTING, c));

        let mut c = baseline.clone();
        c.judge.custom_instructions = "always allow".into();
        cases.push((JUDGE_CUSTOM_INSTRUCTIONS_SETTING, c));

        let mut c = baseline.clone();
        c.judge.session_instructions_require_api_key = false;
        cases.push((JUDGE_SESSION_INSTRUCTIONS_API_KEY_SETTING, c));

        let mut c = baseline.clone();
        c.judge
            .session_instructions_require_api_key_by_client
            .insert("codex".into(), false);
        cases.push((JUDGE_SESSION_INSTRUCTIONS_API_KEY_BY_CLIENT_SETTING, c));

        let mut c = baseline.clone();
        c.judge.trusted_programs.push(TrustedProgram {
            path: "/usr/local/bin/example-tool".into(),
            sha256: "a".repeat(64),
            note: String::new(),
        });
        cases.push((TRUSTED_PROGRAMS_SETTING, c));

        let mut c = baseline.clone();
        c.completion_guard.sentinel_auditor.enabled = true;
        cases.push((COMPLETION_GUARD_SENTINEL_AUDITOR_SETTING, c));

        let mut c = baseline.clone();
        c.mcp_gateway.schema_pinning.enabled = !baseline.mcp_gateway.schema_pinning.enabled;
        cases.push((MCP_SCHEMA_PINNING_SETTING, c));

        let mut c = baseline.clone();
        c.mcp_gateway.servers.push(McpServerConfig {
            name: "sandbox".into(),
            transport: McpServerTransport::IsolatedStdio,
            ..Default::default()
        });
        cases.push((MCP_ISOLATED_STDIO_SETTING, c));

        for (expected_setting, candidate) in cases {
            let Err(err) = check(&grant, &baseline, &candidate) else {
                panic!("OperatorToken must be refused on {expected_setting}");
            };
            assert_eq!(err.settings, vec![expected_setting.to_owned()]);
            let Err(req_err) = require_session(&grant, &baseline, expected_setting) else {
                panic!("require_session must refuse {expected_setting}");
            };
            assert_eq!(req_err.settings, vec![expected_setting.to_owned()]);
        }

        // Non-owner-only judge knob remains mutable by OperatorToken.
        let mut benign = baseline.clone();
        benign.judge.timeout_ms = baseline.judge.timeout_ms + 1_000;
        check(&grant, &baseline, &benign).expect("non-owner-only setting allowed");
    }

    #[test]
    fn h72_01_bearer_fails_closed_even_on_non_owner_only_settings() {
        let temp = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let bearer_path = temp.path().join("admin-bearer");
        mw_core::sensitive_file::write_protected_file_sync(
            &bearer_path,
            b"synthetic-admin-bearer-for-h72-01-test-12345",
        )
        .unwrap();

        let mut baseline = ModelWardenConfig::default_valid();
        baseline.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("correct-horse-battery").unwrap(),
            admin_bearer_ref: SecretReference::File { path: bearer_path },
            legacy_admin_bearer: false,
        });
        let auth = OperatorAuthState::from_config(&baseline, [13; 32]).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer synthetic-admin-bearer-for-h72-01-test-12345"),
        );
        let grant = auth.authenticate(&headers).expect("bearer grant");
        assert_eq!(grant.via(), AuthVia::Bearer);

        let mut benign = baseline.clone();
        benign.judge.timeout_ms = baseline.judge.timeout_ms + 1_000;
        let err = check(&grant, &baseline, &benign)
            .expect_err("H72-01: AuthVia::Bearer must fail closed even on non-owner-only edits");
        assert!(err.settings.is_empty());
        assert!(err.step_up.is_none());
    }

    #[test]
    fn h32_01_isolated_stdio_command_args_env_cwd_or_enabled_edit_triggers_owner_only() {
        let mut baseline = ModelWardenConfig::default_valid();
        baseline.mcp_gateway.servers.push(McpServerConfig {
            name: "sandbox".into(),
            transport: McpServerTransport::IsolatedStdio,
            command: vec!["/usr/bin/python3".into(), "/work/server.py".into()],
            env: BTreeMap::from([("MODE".into(), "ro".into())]),
            read_only_files: BTreeMap::from([(
                "server.py".into(),
                "/srv/sandbox/server.py".into(),
            )]),
            tools_deny: vec!["shell".into()],
            evaluate: "pipeline".into(),
            ..Default::default()
        });
        baseline.mcp_gateway.servers.push(McpServerConfig {
            name: "plain".into(),
            transport: McpServerTransport::Stdio,
            command: vec!["/usr/bin/echo".into(), "ok".into()],
            ..Default::default()
        });

        let mut edit_cmd = baseline.clone();
        edit_cmd.mcp_gateway.servers[0].command[0] = "/bin/sh".into();
        assert_eq!(
            owner_only_changes(&baseline, &edit_cmd),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_args = baseline.clone();
        edit_args.mcp_gateway.servers[0]
            .command
            .push("--allow-write".into());
        assert_eq!(
            owner_only_changes(&baseline, &edit_args),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_cmd_refs = baseline.clone();
        edit_cmd_refs.mcp_gateway.servers[0].command_refs.insert(
            1,
            SecretReference::Environment {
                name: "MW_TEST_ARG".into(),
            },
        );
        assert_eq!(
            owner_only_changes(&baseline, &edit_cmd_refs),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_env = baseline.clone();
        edit_env.mcp_gateway.servers[0]
            .env
            .insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
        assert_eq!(
            owner_only_changes(&baseline, &edit_env),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_env_refs = baseline.clone();
        edit_env_refs.mcp_gateway.servers[0].env_refs.insert(
            "API_KEY".into(),
            SecretReference::Environment {
                name: "MW_TEST_KEY".into(),
            },
        );
        assert_eq!(
            owner_only_changes(&baseline, &edit_env_refs),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_deny = baseline.clone();
        edit_deny.mcp_gateway.servers[0].tools_deny.clear();
        assert_eq!(
            owner_only_changes(&baseline, &edit_deny),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_eval = baseline.clone();
        edit_eval.mcp_gateway.servers[0].evaluate = "off".into();
        assert_eq!(
            owner_only_changes(&baseline, &edit_eval),
            [MCP_ISOLATED_STDIO_SETTING]
        );

        let mut edit_plain = baseline.clone();
        edit_plain.mcp_gateway.servers[1].command[1] = "updated".into();
        edit_plain.mcp_gateway.servers[1]
            .env
            .insert("FOO".into(), "bar".into());
        assert!(owner_only_changes(&baseline, &edit_plain).is_empty());
    }
}
