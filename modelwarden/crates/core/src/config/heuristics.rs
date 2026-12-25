//! Heuristic tuning configuration (plan `heuristic-tier-softening`).
//!
//! Two knobs:
//! - `pattern_tiers`: per-pattern enforcement-tier overrides applied to each
//!   match where it is found; built-in pattern order and keep-first Flag
//!   deferral are untouched. `off` drops only that pattern's matches, so later
//!   matches still decide; `judge` turns a Block into a deferred Flag and
//!   scanning continues; `block` turns a Flag into an immediate Block.
//!   Matching uses the BASE pattern name — `[obfuscated: …]` suffixes are
//!   stripped before lookup.
//! - `unjudged_flag_action`: what a Flag verdict resolves to when the judge
//!   was never consulted (heuristics_only / empty chain). Judge-error paths
//!   are owned by `on_error` and unaffected.
//! - `incomplete_block_overrides_flag`: whether a block-tiered
//!   `command_analysis_incomplete` vote also replaces another rule's Flag
//!   (default) or decides only an otherwise allowed call.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Enforcement tier for a heuristic pattern (config override vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PatternTier {
    /// Hard block: deny before the judge sees the call.
    Block,
    /// Flag: consult the judge (or `unjudged_flag_action` when no judge runs).
    Judge,
    /// Fully disable this pattern's detection.
    Off,
}

/// What happens to a flagged call when no judge is consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum UnjudgedFlagAction {
    /// Today's behavior (arbitration.rs: Flag + no judge → Allow).
    #[default]
    Allow,
    /// Deny with reason `unjudged_flag` (feeds the session circuit breaker).
    Deny,
    /// Ask (degrades to deny-with-notice when no interactive responder exists).
    Ask,
}

/// Configuration for bounded shell AST per-part breakdown on approvals and
/// non-Allow audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AstBreakdownConfig {
    /// Compute and attach bounded per-part shell AST breakdowns (default: true).
    pub enabled: bool,
}

impl Default for AstBreakdownConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl AstBreakdownConfig {
    /// Whether this config equals its default value (omitted from saved JSON).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Heuristic tuning section. Defaults keep every behavior byte-identical to
/// the pre-knob build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeuristicsConfig {
    /// Per-pattern tier overrides keyed by pattern name (base name — the
    /// `[obfuscated: …]` suffix is stripped before lookup). Unknown names are
    /// a config-validation error; names of custom `heuristic_patterns` are
    /// valid and take precedence over the custom pattern's own `enabled`.
    #[serde(default)]
    pub pattern_tiers: BTreeMap<String, PatternTier>,
    /// Flag disposition when the judge was never consulted.
    #[serde(default)]
    pub unjudged_flag_action: UnjudgedFlagAction,
    /// Whether a `command_analysis_incomplete` vote tiered to `block` also
    /// replaces another rule's Flag (`true`, the default since plan rev
    /// 2.9) or decides only a call nothing else flagged (`false`). It does
    /// not set that row's tier; see `HeuristicEngine::evaluate`.
    #[serde(default = "default_incomplete_block_overrides_flag")]
    pub incomplete_block_overrides_flag: bool,
    /// Programs that never run their arguments (owner #2070): for a listed
    /// program, only the `unknown_command_runner` row goes quiet (`mxgit grep
    /// sudo` only searches). Every other rule still applies. Matched by
    /// basename, any case. Empty by default.
    #[serde(default)]
    pub non_runner_programs: Vec<String>,
    /// Programs that run the command you can see after `--` (owner #2514):
    /// for a listed program with a literal `--` and literal words after it,
    /// the heuristics evaluate those words as a command of their own, with
    /// every rule, instead of flagging the wrapper. Matched by basename, any
    /// case. Empty by default.
    #[serde(default)]
    pub visible_command_programs: Vec<String>,
    /// Bounded shell AST per-part breakdown for approvals and non-Allow audit events.
    #[serde(default, skip_serializing_if = "AstBreakdownConfig::is_default")]
    pub ast_breakdown: AstBreakdownConfig,
    /// Enable path-scoped JIT ADR briefings on reads and one-time cold-edit
    /// pauses on writes when workspace ADR/rule files exist (JIT ADR governance).
    /// Default `true`.
    #[serde(default = "default_adr_governance", skip_serializing_if = "is_true")]
    pub adr_governance: bool,
}

fn default_incomplete_block_overrides_flag() -> bool {
    true
}

fn default_adr_governance() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl Default for HeuristicsConfig {
    fn default() -> Self {
        Self {
            pattern_tiers: BTreeMap::new(),
            unjudged_flag_action: UnjudgedFlagAction::default(),
            incomplete_block_overrides_flag: default_incomplete_block_overrides_flag(),
            non_runner_programs: Vec::new(),
            visible_command_programs: Vec::new(),
            ast_breakdown: AstBreakdownConfig::default(),
            adr_governance: default_adr_governance(),
        }
    }
}

/// Most entries in each program list.
pub const MAX_LISTED_PROGRAMS: usize = 64;

impl HeuristicsConfig {
    /// Validation of the two program lists. An entry is a program name (1-64
    /// characters from letters, digits, `.`, `_`, `+` and `-`; no path), it
    /// is in at most one list, and it is never a program the heuristics
    /// already understand as running commands: a built-in wrapper (`sudo`,
    /// `env`, `timeout`, …) or a runner word (`sh`, `bash`, `python`, …).
    /// Listing one of those would hide a real runner.
    ///
    /// `heuristics.visible_command_programs` also takes `program subcommand`
    /// (review #16127, #16176): a program name, one space and one subcommand
    /// word of the same characters, not starting with `-`. Only that
    /// subcommand, as the program's first word, is unwrapped
    /// ([`crate::heuristic::visible_entry_runs`]). Any other entry with a
    /// space is refused, as before.
    pub fn program_list_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for (key, list) in [
            ("heuristics.non_runner_programs", &self.non_runner_programs),
            (
                "heuristics.visible_command_programs",
                &self.visible_command_programs,
            ),
        ] {
            if list.len() > MAX_LISTED_PROGRAMS {
                errors.push(format!(
                    "{key} lists {} programs; at most {MAX_LISTED_PROGRAMS}",
                    list.len()
                ));
            }
            let word = |word: &str| {
                !word.is_empty()
                    && word.len() <= 64
                    && word
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
                    && !word.starts_with('-')
            };
            let visible = key == "heuristics.visible_command_programs";
            for entry in list {
                // `program subcommand`, in the visible list only.
                let name = match entry.split_once(' ') {
                    Some((program, subcommand)) if visible && word(program) && word(subcommand) => {
                        program
                    }
                    _ => entry.as_str(),
                };
                if !word(name) {
                    errors.push(if visible {
                        format!(
                            "{key}: '{entry}' must be a program name, or a program name, one space and one subcommand (letters, digits, '.', '_', '+', '-'; no path)"
                        )
                    } else {
                        format!(
                            "{key}: '{entry}' must be a program name (letters, digits, '.', '_', '+', '-'; no path or spaces)"
                        )
                    });
                    continue;
                }
                if crate::heuristic::runs_commands_already(name) {
                    errors.push(format!(
                        "{key}: '{name}' is a program ModelWarden already knows runs commands (a shell, interpreter, privilege tool or known wrapper); listing it would hide a real command"
                    ));
                }
            }
        }
        for name in &self.non_runner_programs {
            // A `program subcommand` entry names its program too.
            if self.visible_command_programs.iter().any(|other| {
                other
                    .split_once(' ')
                    .map_or(other.as_str(), |(program, _)| program)
                    .eq_ignore_ascii_case(name)
            }) {
                errors.push(format!(
                    "'{name}' is in both heuristics.non_runner_programs and heuristics.visible_command_programs; a program either runs a command or never does"
                ));
            }
        }
        errors
    }
    /// Pattern names that are valid override targets: built-ins plus any
    /// custom `heuristic_patterns` names configured by the operator.
    pub fn known_pattern_names(config: &crate::config::ModelWardenConfig) -> Vec<String> {
        let mut names: Vec<String> = crate::heuristic::default_patterns()
            .iter()
            .map(|pattern| pattern.name.clone())
            .collect();
        for value in &config.heuristic_patterns {
            if let Ok(pattern) = serde_json::from_value::<crate::heuristic::Pattern>(value.clone())
                && !names.contains(&pattern.name)
            {
                names.push(pattern.name);
            }
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ModelWardenConfig;
    use serde_json::json;

    fn base_config_json(judge_overrides: serde_json::Value) -> serde_json::Value {
        json!({
            "version": "heuristics-config-test",
            "heuristics_only": true,
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp", "retention_days": 7},
            "heuristics": judge_overrides
        })
    }

    #[test]
    fn defaults_are_empty_map_and_allow() {
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "t", "heuristics_only": true,
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        assert!(config.heuristics.pattern_tiers.is_empty());
        assert_eq!(
            config.heuristics.unjudged_flag_action,
            UnjudgedFlagAction::Allow
        );
        assert_eq!(
            ModelWardenConfig::default_valid()
                .heuristics
                .unjudged_flag_action,
            UnjudgedFlagAction::Allow
        );
    }

    #[test]
    fn incomplete_block_overrides_flag_defaults_to_true_everywhere() {
        // Plan rev 3.0, T8.2: an omitted section, an empty section, the Rust
        // default and `default_valid()` agree; only an explicit `false`
        // turns it off.
        let omitted: ModelWardenConfig = serde_json::from_value(json!({
            "version": "t", "heuristics_only": true,
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        let empty: ModelWardenConfig = serde_json::from_value(base_config_json(json!({}))).unwrap();
        assert!(omitted.heuristics.incomplete_block_overrides_flag);
        assert!(empty.heuristics.incomplete_block_overrides_flag);
        assert!(HeuristicsConfig::default().incomplete_block_overrides_flag);
        assert!(
            ModelWardenConfig::default_valid()
                .heuristics
                .incomplete_block_overrides_flag
        );
        let off: ModelWardenConfig = serde_json::from_value(base_config_json(json!({
            "incomplete_block_overrides_flag": false
        })))
        .unwrap();
        assert!(!off.heuristics.incomplete_block_overrides_flag);
        let round_trip: HeuristicsConfig =
            serde_json::from_value(serde_json::to_value(&off.heuristics).unwrap()).unwrap();
        assert_eq!(round_trip, off.heuristics);
    }

    #[test]
    fn explicit_tiers_and_action_parse() {
        let config: ModelWardenConfig = serde_json::from_value(base_config_json(json!({
            "pattern_tiers": {
                "curl_pipe_bash": "judge",
                "rm_rf_root": "block",
                "write_system_path": "off"
            },
            "unjudged_flag_action": "deny"
        })))
        .unwrap();
        assert_eq!(config.heuristics.pattern_tiers.len(), 3);
        assert_eq!(
            config.heuristics.pattern_tiers["curl_pipe_bash"],
            PatternTier::Judge
        );
        assert_eq!(
            config.heuristics.unjudged_flag_action,
            UnjudgedFlagAction::Deny
        );
    }

    #[test]
    fn unknown_pattern_name_is_a_validation_error() {
        let config: ModelWardenConfig = serde_json::from_value(base_config_json(json!({
            "pattern_tiers": {"no_such_pattern": "judge"}
        })))
        .unwrap();
        let error = crate::config::validate_config(&config).unwrap_err();
        match error {
            crate::config::ConfigError::Validation(list) => assert!(
                list.iter().any(|message| {
                    message.contains("unknown heuristic pattern")
                        && message.contains("no_such_pattern")
                }),
                "unexpected: {list:?}"
            ),
            other => panic!("expected validation error, got {other:?}"),
        }
    }

    #[test]
    fn custom_heuristic_pattern_names_are_valid_targets() {
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "t", "heuristics_only": true,
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp", "retention_days": 7},
            "heuristic_patterns": [{
                "name": "my_custom_pattern", "pattern_type": {"CommandMatch": ["bash"]},
                "risk_level": "low", "enabled": "judge", "allowed_dirs": null
            }],
            "heuristics": {"pattern_tiers": {"my_custom_pattern": "off"}}
        }))
        .unwrap();
        crate::config::validate_config(&config)
            .expect("custom pattern names are valid override targets");
    }

    #[test]
    fn ast_breakdown_defaults_enabled_and_skips_when_default() {
        let cfg = HeuristicsConfig::default();
        assert!(cfg.ast_breakdown.enabled);
        assert!(cfg.ast_breakdown.is_default());
        let val = serde_json::to_value(&cfg).unwrap();
        assert!(
            val.get("ast_breakdown").is_none(),
            "default ast_breakdown must be omitted when serializing"
        );
        let disabled: ModelWardenConfig = serde_json::from_value(base_config_json(json!({
            "ast_breakdown": {"enabled": false}
        })))
        .unwrap();
        assert!(!disabled.heuristics.ast_breakdown.enabled);
        assert!(!disabled.heuristics.ast_breakdown.is_default());
        let serialized = serde_json::to_value(&disabled.heuristics).unwrap();
        assert_eq!(serialized["ast_breakdown"]["enabled"], json!(false));
    }
}
