//! Owner-only settings (plan `session-modes.md`, "sure",
//! 2026-10-13). They change only from a signed-in dashboard session: a
//! request admitted with the administrator bearer, which leads use for their
//! live-config rein, is refused when it would change one. Every other
//! setting keeps the bearer's free rein.
//!
//! Every config transaction takes an [`AdmittedCandidate`], which only
//! [`admit`] creates, so each write is checked exactly once, under the writer
//! guard, against the saved baseline it was built from.
//!
//! Owner-only today:
//! - global `audit_only` and the `kill_switch` config (and the runtime
//!   toggle, [`require_session`]);
//! - the [`OWNER_ONLY_ROWS`], by name, in `heuristic_patterns` (a same-name
//!   replacement row) and `heuristics.pattern_tiers`;
//! - `dashboard.step_up_actions`, the password re-entry list
//!   (`crate::step_up`).
//!
//! Also owner-only, with no mutable path to guard yet: the session-mode
//! policy and its signing key (files beside `client.json`, changed by no
//! endpoint).
//!
//! A signed-in session also needs the dashboard password again for an
//! owner-only change when the owner picked that (plan
//! `step-up-password-reentry.md`): the one step-up decision runs in
//! [`check`] and [`require_session`], against the saved baseline's picks.
//! [`check`] also reads, once per write and for every way in, which provider
//! items the write removes (`crate::step_up::config_diff_actions`): when the
//! owner picked `delete_provider_items`, the bearer is refused (401
//! `bearer_refused`) and a signed-in session needs the password, through the
//! raw config write, the settings registry and management apply alike.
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

/// Out-of-process server-side extension runner configuration (`extensions`).
pub const EXTENSIONS_SETTING: &str = "extensions";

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
    if baseline.self_protection.mode != candidate.self_protection.mode {
        changes.push(SELF_PROTECTION_MODE_SETTING.to_owned());
    }
    if baseline.extensions != candidate.extensions {
        changes.push(EXTENSIONS_SETTING.to_owned());
    }
    changes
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

/// Refuse a bearer request whose `candidate` changes an owner-only setting
/// of the saved `baseline`, and apply the owner's password re-entry picks to
/// the write (owner-only changes and picked removals). Writers outside the
/// dashboard transactions (the proxy's bearer-only `PUT /admin/api/v1/config`)
/// call this directly.
pub fn check(
    grant: &OperatorAuthGrant,
    baseline: &ModelWardenConfig,
    candidate: &ModelWardenConfig,
) -> Result<(), OwnerOnlyRefusal> {
    // Read once, for every way in.
    let settings = owner_only_changes(baseline, candidate);
    let removals = crate::step_up::config_diff_actions(baseline, candidate);
    match grant.via() {
        AuthVia::Disabled | AuthVia::OperatorToken => Ok(()),
        // No credential configured (finding 3): nobody is the owner, so any
        // write fails closed, even one touching no owner-only setting.
        AuthVia::Uninitialized => Err(OwnerOnlyRefusal {
            settings,
            step_up: None,
        }),
        // The bearer never changes an owner-only setting, picks or not.
        AuthVia::Bearer if !settings.is_empty() => Err(OwnerOnlyRefusal {
            settings,
            step_up: None,
        }),
        // Password re-entry where the baseline picks it (plan
        // step-up-password-reentry); the bearer gets 401 for a picked removal.
        AuthVia::Bearer | AuthVia::Session => {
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
        AuthVia::Disabled | AuthVia::OperatorToken => Ok(()),
        AuthVia::Session => {
            match crate::step_up::require_for_owner_only(grant, config, &settings) {
                Ok(()) => Ok(()),
                Err(step_up) => Err(OwnerOnlyRefusal {
                    settings,
                    step_up: Some(step_up),
                }),
            }
        }
        // No credential configured (finding 3): the kill switch is locked
        // too until a dashboard password is set.
        AuthVia::Bearer | AuthVia::Uninitialized => Err(OwnerOnlyRefusal {
            settings,
            step_up: None,
        }),
    }
}
