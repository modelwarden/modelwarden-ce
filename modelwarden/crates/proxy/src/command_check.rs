//! `mw-proxy check "<command>"`: what ModelWarden would decide for one shell
//! command, read-only. Evaluates the same heuristic step, review policy and
//! unjudged arbitration as the live proxy on the saved configuration. Nothing
//! runs, no judge is called, no audit row is written, and no router, provider
//! or log writer starts.

use std::path::Path;

use mw_core::{
    arbitration::arbitrate,
    config::ModelWardenConfig,
    heuristic::HeuristicEngine,
    review_policy::apply_default_review_policy,
    sensitive_file::read_sensitive_file_async,
    types::{FinalAction, HeuristicVerdict, ToolCall},
};
use serde_json::{Value, json};

/// The largest configuration this reads (16 MiB).
const MAX_CONFIG_BYTES: usize = 16 * 1024 * 1024;

pub async fn check(config_path: &Path, command: &str, tool: &str) -> Result<Value, String> {
    let bytes = read_sensitive_file_async(config_path, MAX_CONFIG_BYTES)
        .await
        .map_err(|_| format!("could not read the configuration {}", config_path.display()))?;
    let config: ModelWardenConfig = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| format!("the configuration {} is not valid", config_path.display()))?;
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|dir| dir.canonicalize().ok());
    let call_cwd = match cwd {
        Some(path) => mw_core::heuristic::CallCwd::Known(path),
        None => mw_core::heuristic::CallCwd::Unknown,
    };
    let _cwd = mw_core::heuristic::enter_call_cwd(call_cwd);
    Ok(evaluate(&config, command, tool))
}

struct ActionSummary {
    kind: &'static str,
    reason: Option<String>,
}

fn heuristic_reason(verdict: &HeuristicVerdict) -> Option<String> {
    match verdict {
        HeuristicVerdict::Allow => None,
        HeuristicVerdict::Flag(reason) | HeuristicVerdict::Block(reason) => Some(reason.clone()),
    }
}

fn final_action_summary(action: &FinalAction) -> ActionSummary {
    match action {
        FinalAction::Allow => ActionSummary {
            kind: "allow",
            reason: None,
        },
        FinalAction::Ask => ActionSummary {
            kind: "ask",
            reason: None,
        },
        FinalAction::Deny(reason) => ActionSummary {
            kind: "deny",
            reason: (!reason.is_empty()).then(|| reason.clone()),
        },
    }
}

fn natural_policy_judge_selection(
    natural: &HeuristicVerdict,
    config: &ModelWardenConfig,
    has_judge_provider: bool,
) -> bool {
    if config.heuristics_only || !has_judge_provider {
        return false;
    }
    match config.judge.review_policy {
        mw_core::config::JudgeReviewPolicy::AllTools => true,
        mw_core::config::JudgeReviewPolicy::FlaggedOnly => {
            matches!(natural, HeuristicVerdict::Flag(_))
        }
    }
}

/// The decision for `command` under `config`, as printed by `check`.
pub fn evaluate(config: &ModelWardenConfig, command: &str, tool: &str) -> Value {
    if !config.enabled {
        return json!({
            "decision": "allow",
            "rule": Value::Null,
            "reason": "protection_disabled",
            "without_judge": "allow",
            "read_only": true,
            "note": "Evaluated with the saved configuration (protection disabled). Nothing was run, no judge was called and no audit row was written.",
        });
    }
    let tool_call = ToolCall {
        provider: "cli".into(),
        call_id: "mw-proxy-check".into(),
        name: tool.into(),
        arguments: json!({ "command": command }),
        index: None,
    };
    let heuristic = HeuristicEngine::from_config(config).evaluate(&tool_call);
    let natural = apply_default_review_policy(&tool_call, heuristic, config);
    let judge_reviews =
        natural_policy_judge_selection(&natural, config, config.judge.has_enabled_providers());
    let (unjudged, _) = arbitrate(
        &natural,
        None,
        &config.thresholds,
        config.audit_only,
        false,
        config.heuristics.unjudged_flag_action,
    );
    let rule = heuristic_reason(&natural);
    let without_judge = final_action_summary(&unjudged);
    let decision =
        if !config.audit_only && judge_reviews && matches!(natural, HeuristicVerdict::Flag(_)) {
            "judge"
        } else {
            without_judge.kind
        };
    json!({
        "decision": decision,
        "rule": rule,
        "reason": without_judge.reason.clone().or_else(|| rule.clone()),
        "without_judge": without_judge.kind,
        "read_only": true,
        "note": "Evaluated with the saved configuration. Nothing was run, no judge was called and no audit row was written. A running proxy may also apply denylists, danger tiers and saved decisions.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_denies_root_wipe_and_asks_on_unjudged_credential_store_delete() {
        let cfg = ModelWardenConfig::default_valid();
        let deny = evaluate(&cfg, "rm -rf /", "Bash");
        assert_eq!(deny["decision"], "deny");
        assert_eq!(deny["rule"], "rm_rf_root");
        assert_eq!(deny["read_only"], true);

        let cred = evaluate(&cfg, "rm -rf ~/.ssh", "Bash");
        assert_eq!(cred["decision"], "ask");
        assert_eq!(cred["without_judge"], "ask");
        assert!(
            cred["rule"]
                .as_str()
                .is_some_and(|r| r.contains("credential_store_delete")),
            "{cred}"
        );
    }
}
