//! Security & privacy configuration presets and grouped toggle metadata.
//!
//! Used by both the CLI `mw-proxy init` wizard and the Dashboard onboarding
//! preset picker (`/admin/api/v1/onboarding/presets`). Does not alter
//! `ModelWardenConfig::default_valid()` defaults.

use serde::{Deserialize, Serialize};

use super::ModelWardenConfig;
use super::heuristics::{PatternTier, UnjudgedFlagAction};
use super::hooks::{HookOutputRedactionFailPolicy, HookOutputRedactionMode};
use super::judge::{
    MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS, MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS,
};
use crate::file_leases::FileLeaseMode;

/// Canonical heuristic pattern key controlled by the Active Guards group.
pub const FILE_READ_CREDENTIAL_PATTERN: &str = "file_read_credential";

/// Named security & privacy presets offered during first-run setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetId {
    #[default]
    Recommended,
    BattleTested,
    Relaxed,
    Paranoid,
}

impl PresetId {
    pub const ALL: [PresetId; 4] = [
        PresetId::Recommended,
        PresetId::BattleTested,
        PresetId::Relaxed,
        PresetId::Paranoid,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recommended => "recommended",
            Self::BattleTested => "battle_tested",
            Self::Relaxed => "relaxed",
            Self::Paranoid => "paranoid",
        }
    }

    pub const fn slug(self) -> &'static str {
        self.as_str()
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Recommended => "Recommended",
            Self::BattleTested => "Battle-Tested",
            Self::Relaxed => "Relaxed",
            Self::Paranoid => "Paranoid",
        }
    }

    pub const fn summary(self) -> &'static str {
        match self {
            Self::Recommended => {
                "Balanced default: redacted file contents shared with Judge, prompt digests off, post-tool secret redaction on (fail-open), Codex secret-leak block on, unjudged flags ask, file leases warn, 24h TTL."
            }
            Self::BattleTested => {
                "Low-friction daily driver: redacted file contents shared with Judge, silent fail-open secret redaction without Codex hard-blocks, session judge instructions unlocked without API key (7d TTL), unjudged flags ask, file leases warn, and Judge learning/self-consistency pre-tuned (clamped gracefully on Free/Pro)."
            }
            Self::Relaxed => {
                "Low-friction workflow: redacted file contents shared with Judge, post-tool secret redaction on (fail-open), credential reads judged, unjudged flags allow, file leases off, 7d TTL."
            }
            Self::Paranoid => {
                "Strictest enforcement: file contents never shared with Judge, credential reads hard-blocked, unjudged flags deny, completion guard on, file leases deny conflicts, post-tool redaction fail-closed, 8h TTL."
            }
        }
    }

    /// Parse a preset identifier (`recommended`, `battle-tested`, `relaxed`, or `paranoid`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "recommended" => Some(Self::Recommended),
            "battle_tested" => Some(Self::BattleTested),
            "relaxed" => Some(Self::Relaxed),
            "paranoid" => Some(Self::Paranoid),
            _ => None,
        }
    }
}

/// Complete typed snapshot of all toggles managed by presets and groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetValues {
    pub share_file_contents: bool,
    pub log_prompts: bool,
    pub always_ask_credential_egress: bool,
    pub output_redaction: HookOutputRedactionMode,
    pub output_redaction_fail_policy: HookOutputRedactionFailPolicy,
    pub codex_block_on_secret_leak: bool,
    pub file_read_credential: PatternTier,
    pub unjudged_flag_action: UnjudgedFlagAction,
    pub completion_guard_enabled: bool,
    pub file_leases_mode: FileLeaseMode,
    pub session_instructions_idle_ttl_secs: u64,
    pub session_instructions_require_api_key: bool,
    pub insecure_allow_remote_http: bool,
}

impl PresetValues {
    /// Values for a named preset. `insecure_allow_remote_http` is always `false`.
    pub const fn for_preset(id: PresetId) -> Self {
        match id {
            PresetId::Recommended => Self {
                share_file_contents: true,
                log_prompts: false,
                always_ask_credential_egress: false,
                output_redaction: HookOutputRedactionMode::Redact,
                output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailOpen,
                codex_block_on_secret_leak: true,
                file_read_credential: PatternTier::Judge,
                unjudged_flag_action: UnjudgedFlagAction::Ask,
                completion_guard_enabled: false,
                file_leases_mode: FileLeaseMode::Warn,
                session_instructions_idle_ttl_secs: 86_400,
                session_instructions_require_api_key: true,
                insecure_allow_remote_http: false,
            },
            PresetId::BattleTested => Self {
                share_file_contents: true,
                log_prompts: false,
                always_ask_credential_egress: false,
                output_redaction: HookOutputRedactionMode::Redact,
                output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailOpen,
                codex_block_on_secret_leak: false,
                file_read_credential: PatternTier::Judge,
                unjudged_flag_action: UnjudgedFlagAction::Ask,
                completion_guard_enabled: false,
                file_leases_mode: FileLeaseMode::Warn,
                session_instructions_idle_ttl_secs: 604_800,
                session_instructions_require_api_key: false,
                insecure_allow_remote_http: false,
            },
            PresetId::Relaxed => Self {
                share_file_contents: true,
                log_prompts: false,
                always_ask_credential_egress: false,
                output_redaction: HookOutputRedactionMode::Redact,
                output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailOpen,
                codex_block_on_secret_leak: false,
                file_read_credential: PatternTier::Judge,
                unjudged_flag_action: UnjudgedFlagAction::Allow,
                completion_guard_enabled: false,
                file_leases_mode: FileLeaseMode::Off,
                session_instructions_idle_ttl_secs: 604_800,
                session_instructions_require_api_key: true,
                insecure_allow_remote_http: false,
            },
            PresetId::Paranoid => Self {
                share_file_contents: false,
                log_prompts: false,
                always_ask_credential_egress: true,
                output_redaction: HookOutputRedactionMode::Redact,
                output_redaction_fail_policy: HookOutputRedactionFailPolicy::FailClosed,
                codex_block_on_secret_leak: true,
                file_read_credential: PatternTier::Block,
                unjudged_flag_action: UnjudgedFlagAction::Deny,
                completion_guard_enabled: true,
                file_leases_mode: FileLeaseMode::Deny,
                session_instructions_idle_ttl_secs: 28_800,
                session_instructions_require_api_key: true,
                insecure_allow_remote_http: false,
            },
        }
    }
}

/// Metadata for a single toggle inside a preset group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresetFieldSpec {
    pub key: &'static str,
    pub config_path: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
}

/// Metadata for one expandable preset group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresetGroupSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub fields: Vec<PresetFieldSpec>,
}

/// Complete serialized definition of one preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresetDefinition {
    pub id: PresetId,
    pub slug: &'static str,
    pub label: &'static str,
    pub summary: &'static str,
    pub values: PresetValues,
}

/// Returns the 3 ordered preset groups and their individual toggles.
pub fn preset_groups() -> Vec<PresetGroupSpec> {
    vec![
        PresetGroupSpec {
            id: "judge_data",
            title: "Judge & Output Inspection",
            description: "Controls what file contents reach the Judge, whether audit logs store prompt digests, and whether post-tool hook output redaction inspects tool results.",
            fields: vec![
                PresetFieldSpec {
                    key: "share_file_contents",
                    config_path: "judge.share_file_contents",
                    label: "Share redacted file contents with Judge",
                    description: "Allows referenced files and scripts (with secret redaction) to be sent to the Judge for deeper review.",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "log_prompts",
                    config_path: "judge.log_prompts",
                    label: "Attach Judge prompt digests to audit events",
                    description: "Records section list, SHA-256 digest, and byte size of assembled Judge prompts (no raw prompt text).",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "always_ask_credential_egress",
                    config_path: "judge.always_ask_credential_egress",
                    label: "Always ask before credentials leave the machine",
                    description: "Instructs the Judge never to allow outbound credentials on chat approval alone.",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "output_redaction",
                    config_path: "hooks.output_redaction",
                    label: "Post-tool secret output redaction",
                    description: "Scrubs or blocks secrets inside hook tool results before they reach the model (`off`, `redact`, or `block`). Runs locally on your proxy.",
                    kind: "enum",
                    choices: vec!["off", "redact", "block"],
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "output_redaction_fail_policy",
                    config_path: "hooks.output_redaction_fail_policy",
                    label: "Output redaction fail policy",
                    description: "Behavior when post-tool output redaction times out, fails, or hits the 512 KiB limit (`fail_open` or `fail_closed`).",
                    kind: "enum",
                    choices: vec!["fail_open", "fail_closed"],
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "codex_block_on_secret_leak",
                    config_path: "hooks.codex_block_on_secret_leak",
                    label: "Codex: block tool output on secret leak",
                    description: "Codex 0.179.0 cannot rewrite tool output upstream; when enabled with output redaction, leaked secrets trigger decision: block.",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
            ],
        },
        PresetGroupSpec {
            id: "guards",
            title: "Active Guards",
            description: "Controls local heuristic enforcement, completion verification, concurrent file-edit leases, and session-instruction expiry.",
            fields: vec![
                PresetFieldSpec {
                    key: "file_read_credential",
                    config_path: "heuristics.pattern_tiers.file_read_credential",
                    label: "Credential file read tier",
                    description: "Enforcement tier for native file-read tools targeting credential files (`off`, `judge`, or `block`).",
                    kind: "enum",
                    choices: vec!["off", "judge", "block"],
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "unjudged_flag_action",
                    config_path: "heuristics.unjudged_flag_action",
                    label: "Flagged command action when no Judge runs",
                    description: "How flagged heuristic calls resolve when no Judge is configured or consulted (`allow`, `ask`, or `deny`).",
                    kind: "enum",
                    choices: vec!["allow", "ask", "deny"],
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "completion_guard_enabled",
                    config_path: "completion_guard.enabled",
                    label: "Evidence-backed completion guard",
                    description: "Opt-in Stop hook gate checking edits for verification commands and unresolved failures.",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "file_leases_mode",
                    config_path: "file_leases.mode",
                    label: "Concurrent file-edit lease mode",
                    description: "Cross-harness conflict policy when two sessions edit the same file (`off`, `warn`, `ask`, or `deny`).",
                    kind: "enum",
                    choices: vec!["off", "warn", "ask", "deny"],
                    min: None,
                    max: None,
                },
                PresetFieldSpec {
                    key: "session_instructions_idle_ttl_secs",
                    config_path: "judge.session_instructions_idle_ttl_secs",
                    label: "Session judge instructions idle TTL (seconds)",
                    description: "Sliding idle expiry (60..=31,536,000 seconds) for untouched per-session judge instructions.",
                    kind: "integer",
                    choices: Vec::new(),
                    min: Some(MIN_SESSION_INSTRUCTIONS_IDLE_TTL_SECS),
                    max: Some(MAX_SESSION_INSTRUCTIONS_IDLE_TTL_SECS),
                },
                PresetFieldSpec {
                    key: "session_instructions_require_api_key",
                    config_path: "judge.session_instructions_require_api_key",
                    label: "Require API key for session judge instructions",
                    description: "Requires a configured proxy API key before harness plugins can append or clear per-session judge instructions.",
                    kind: "boolean",
                    choices: Vec::new(),
                    min: None,
                    max: None,
                },
            ],
        },
        PresetGroupSpec {
            id: "remote",
            title: "Remote & Exposure",
            description: "Explicit opt-in only. Every preset keeps plaintext remote HTTP disabled.",
            fields: vec![PresetFieldSpec {
                key: "insecure_allow_remote_http",
                config_path: "proxy.insecure_allow_remote_http",
                label: "Allow plaintext remote HTTP listener (insecure)",
                description: "Explicit opt-in to bind a non-loopback listener without TLS. Always false in every preset.",
                kind: "boolean",
                choices: Vec::new(),
                min: None,
                max: None,
            }],
        },
    ]
}

/// Returns all 4 built-in preset definitions in display order.
pub fn all_presets() -> Vec<PresetDefinition> {
    PresetId::ALL
        .into_iter()
        .map(|id| PresetDefinition {
            id,
            slug: id.slug(),
            label: id.label(),
            summary: id.summary(),
            values: PresetValues::for_preset(id),
        })
        .collect()
}

/// Apply a named preset to `config` using tier-universal fields only.
///
/// Use [`apply_preset_with_entitlements`] when license entitlements are known
/// so Pro/Enterprise-gated `Battle-Tested` judge options (`smart_mode`,
/// `self_consistency`) are enabled automatically without causing HTTP 402
/// rejections on Free installs.
pub fn apply_preset(config: &mut ModelWardenConfig, preset: PresetId) {
    apply_group_patch(config, &PresetValues::for_preset(preset));
    if preset == PresetId::BattleTested {
        config.judge.changed_file_action = super::judge::ChangedFileAction::Rejudge;
        config.judge.changed_file_rejudges = 2;
        config.judge.context_messages = 8;
        config.judge.tool_part_truncation = 3000;
        config.allocations.enabled = true;
        config.allocations.learn_from_judge = true;
        config.approvals.desktop_notifications = true;
    }
}

/// Apply a named preset to `config`, also enabling Pro/Enterprise-gated
/// `Battle-Tested` judge options when the active license entitles them.
pub fn apply_preset_with_entitlements(
    config: &mut ModelWardenConfig,
    preset: PresetId,
    allows_smart_judge: bool,
    allows_self_consistency: bool,
) {
    apply_preset(config, preset);
    if preset == PresetId::BattleTested {
        if allows_smart_judge {
            config.judge.smart_mode = true;
        }
        if allows_self_consistency {
            config.judge.self_consistency = true;
            config.judge.self_consistency_retries = 2;
        }
    }
}

/// Apply an explicit `PresetValues` patch to `config`.
pub fn apply_group_patch(config: &mut ModelWardenConfig, values: &PresetValues) {
    config.judge.share_file_contents = values.share_file_contents;
    config.judge.log_prompts = values.log_prompts;
    config.judge.always_ask_credential_egress = values.always_ask_credential_egress;
    config.hooks.output_redaction = values.output_redaction;
    config.hooks.output_redaction_fail_policy = values.output_redaction_fail_policy;
    config.hooks.codex_block_on_secret_leak = values.codex_block_on_secret_leak;
    config.heuristics.pattern_tiers.insert(
        FILE_READ_CREDENTIAL_PATTERN.to_string(),
        values.file_read_credential,
    );
    config.heuristics.unjudged_flag_action = values.unjudged_flag_action;
    config.completion_guard.enabled = values.completion_guard_enabled;
    config.file_leases.mode = values.file_leases_mode;
    config.judge.session_instructions_idle_ttl_secs = values.session_instructions_idle_ttl_secs;
    config.judge.session_instructions_require_api_key = values.session_instructions_require_api_key;
    config.proxy.insecure_allow_remote_http = values.insecure_allow_remote_http;
}

/// Read the current values of all preset-managed fields from `config`.
pub fn snapshot_preset_values(config: &ModelWardenConfig) -> PresetValues {
    PresetValues {
        share_file_contents: config.judge.share_file_contents,
        log_prompts: config.judge.log_prompts,
        always_ask_credential_egress: config.judge.always_ask_credential_egress,
        output_redaction: config.hooks.output_redaction,
        output_redaction_fail_policy: config.hooks.output_redaction_fail_policy,
        codex_block_on_secret_leak: config.hooks.codex_block_on_secret_leak,
        file_read_credential: config
            .heuristics
            .pattern_tiers
            .get(FILE_READ_CREDENTIAL_PATTERN)
            .copied()
            .unwrap_or(PatternTier::Judge),
        unjudged_flag_action: config.heuristics.unjudged_flag_action,
        completion_guard_enabled: config.completion_guard.enabled,
        file_leases_mode: config.file_leases.mode,
        session_instructions_idle_ttl_secs: config.judge.session_instructions_idle_ttl_secs,
        session_instructions_require_api_key: config.judge.session_instructions_require_api_key,
        insecure_allow_remote_http: config.proxy.insecure_allow_remote_http,
    }
}

/// Return the preset whose values exactly match `config`, if any.
pub fn detect_matching_preset(config: &ModelWardenConfig) -> Option<PresetId> {
    let current = snapshot_preset_values(config);
    PresetId::ALL
        .into_iter()
        .find(|&id| PresetValues::for_preset(id) == current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_config;

    #[test]
    fn all_presets_validate_round_trip_and_disable_insecure_remote_http() {
        let presets = all_presets();
        assert_eq!(presets.len(), 4);
        assert_eq!(preset_groups().len(), 3);
        assert_eq!(PresetId::default(), PresetId::Recommended);
        assert_eq!(
            PresetId::parse("battle-tested"),
            Some(PresetId::BattleTested)
        );
        assert_eq!(
            PresetId::parse("battle_tested"),
            Some(PresetId::BattleTested)
        );
        assert_eq!(PresetId::parse("nothing-sent"), None);
        assert_eq!(PresetId::parse("nothing_sent"), None);

        for preset in presets {
            assert!(
                !preset.values.insecure_allow_remote_http,
                "preset {:?} must never enable insecure_allow_remote_http",
                preset.id
            );
            let mut config = ModelWardenConfig::default_valid();
            apply_preset(&mut config, preset.id);
            validate_config(&config).unwrap_or_else(|err| {
                panic!("preset {:?} failed validate_config: {err}", preset.id)
            });
            assert_eq!(detect_matching_preset(&config), Some(preset.id));
            assert_eq!(snapshot_preset_values(&config), preset.values);
            assert_eq!(PresetId::parse(preset.slug), Some(preset.id));
            assert_eq!(PresetId::parse(preset.id.as_str()), Some(preset.id));
        }

        let bt = PresetValues::for_preset(PresetId::BattleTested);
        assert!(bt.share_file_contents);
        assert_eq!(bt.output_redaction, HookOutputRedactionMode::Redact);
        assert!(!bt.codex_block_on_secret_leak);
        assert!(!bt.session_instructions_require_api_key);
        assert_eq!(bt.unjudged_flag_action, UnjudgedFlagAction::Ask);
        assert_eq!(bt.file_leases_mode, FileLeaseMode::Warn);
        assert_eq!(bt.session_instructions_idle_ttl_secs, 604_800);

        let mut bt_cfg = ModelWardenConfig::default_valid();
        apply_preset(&mut bt_cfg, PresetId::BattleTested);
        assert!(!bt_cfg.judge.smart_mode);
        assert!(!bt_cfg.judge.self_consistency);
        assert!(bt_cfg.allocations.enabled);
        assert!(bt_cfg.allocations.learn_from_judge);
        assert!(!bt_cfg.judge.session_instructions_require_api_key);

        let mut bt_pro_cfg = ModelWardenConfig::default_valid();
        apply_preset_with_entitlements(&mut bt_pro_cfg, PresetId::BattleTested, true, true);
        assert!(bt_pro_cfg.judge.smart_mode);
        assert!(bt_pro_cfg.judge.self_consistency);
        assert_eq!(bt_pro_cfg.judge.self_consistency_retries, 2);
        assert!(bt_pro_cfg.allocations.enabled);
        assert!(bt_pro_cfg.allocations.learn_from_judge);

        let rec = PresetValues::for_preset(PresetId::Recommended);
        assert!(rec.share_file_contents);
        assert!(!rec.log_prompts);
        assert!(!rec.always_ask_credential_egress);
        assert_eq!(rec.output_redaction, HookOutputRedactionMode::Redact);
        assert_eq!(
            rec.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailOpen
        );
        assert!(rec.codex_block_on_secret_leak);
        assert_eq!(rec.unjudged_flag_action, UnjudgedFlagAction::Ask);

        let rel = PresetValues::for_preset(PresetId::Relaxed);
        assert_eq!(rel.output_redaction, HookOutputRedactionMode::Redact);
        assert!(!rel.codex_block_on_secret_leak);
        assert_eq!(rel.unjudged_flag_action, UnjudgedFlagAction::Allow);

        let par = PresetValues::for_preset(PresetId::Paranoid);
        assert!(!par.share_file_contents);
        assert!(par.always_ask_credential_egress);
        assert_eq!(par.output_redaction, HookOutputRedactionMode::Redact);
        assert_eq!(
            par.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailClosed
        );
        assert!(par.codex_block_on_secret_leak);
        assert_eq!(par.unjudged_flag_action, UnjudgedFlagAction::Deny);
    }

    #[test]
    fn modified_field_reports_custom_no_matching_preset() {
        let mut config = ModelWardenConfig::default_valid();
        apply_preset(&mut config, PresetId::Recommended);
        assert_eq!(detect_matching_preset(&config), Some(PresetId::Recommended));
        config.hooks.output_redaction = HookOutputRedactionMode::Off;
        assert_eq!(detect_matching_preset(&config), None);
    }

    #[test]
    fn default_valid_remains_unchanged_and_distinct() {
        let config = ModelWardenConfig::default_valid();
        assert!(config.judge.share_file_contents);
        assert!(config.judge.log_prompts);
        assert!(!config.judge.always_ask_credential_egress);
        assert_eq!(config.hooks.output_redaction, HookOutputRedactionMode::Off);
        assert_eq!(
            config.hooks.output_redaction_fail_policy,
            HookOutputRedactionFailPolicy::FailOpen
        );
        assert!(!config.hooks.codex_block_on_secret_leak);
        assert_eq!(
            config.heuristics.unjudged_flag_action,
            UnjudgedFlagAction::Allow
        );
        assert!(!config.proxy.insecure_allow_remote_http);
        assert_eq!(detect_matching_preset(&config), None);
    }
}
