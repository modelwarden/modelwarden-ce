//! Core security invariants for out-of-process server-side extensions.
//!
//! Enforced unconditionally in Rust core — never delegable to extensions:
//! 1. Monotonic `tighten_only` verdict lattice: `Allow < Flag < Ask < Deny`,
//!    with `combine_verdict(core, ext) = max(core, ext)`.
//! 2. Core Hard Self-Protection Immunity: `owner_mode_state_tamper`,
//!    `kill_switch`, `agent_plugin_switch_off` (`Block`), and `license_refusal`
//!    always set `protected_lock = true` and unconditionally resolve to
//!    `FinalAction::Deny`, even when `audit_only = true` or when an extension
//!    returns `allow`.

use mw_core::config::ExtensionOnError;
pub use mw_core::types::HardProtectionReason;
use mw_core::types::{Evaluation, FinalAction, HeuristicVerdict};
use serde::{Deserialize, Serialize};

/// Monotonic verdict lattice for `pre_tool_evaluate`.
///
/// Ordering is strictly `Allow < Flag < Ask < Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatticeVerdict {
    Allow = 0,
    Flag = 1,
    Ask = 2,
    Deny = 3,
}

impl LatticeVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Flag => "flag",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "flag" | "warn" | "annotate" => Some(Self::Flag),
            "ask" => Some(Self::Ask),
            "deny" | "block" => Some(Self::Deny),
            _ => None,
        }
    }

    /// Map an extension error policy onto the monotonic verdict lattice.
    pub const fn from_on_error(policy: ExtensionOnError) -> Self {
        match policy {
            ExtensionOnError::Deny => Self::Deny,
            ExtensionOnError::Flag => Self::Flag,
            ExtensionOnError::Allow => Self::Allow,
        }
    }
}

/// Monotonic `tighten_only` lattice join: extensions can tighten or annotate,
/// NEVER loosen a core verdict.
#[inline]
pub fn combine_verdict(core: LatticeVerdict, ext: LatticeVerdict) -> LatticeVerdict {
    core.max(ext)
}

/// Typed core verdict input to the extension decision combiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreVerdict {
    Allow,
    Flag(String),
    Ask(String),
    Deny(String),
    HardSelfProtection(HardProtectionReason),
}

impl CoreVerdict {
    pub fn lattice(&self) -> LatticeVerdict {
        match self {
            Self::Allow => LatticeVerdict::Allow,
            Self::Flag(_) => LatticeVerdict::Flag,
            Self::Ask(_) => LatticeVerdict::Ask,
            Self::Deny(_) | Self::HardSelfProtection(_) => LatticeVerdict::Deny,
        }
    }

    pub fn is_hard_self_protection(&self) -> bool {
        matches!(self, Self::HardSelfProtection(_))
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::Flag(r) | Self::Ask(r) | Self::Deny(r) => Some(r.as_str()),
            Self::HardSelfProtection(reason) => Some(reason.as_str()),
        }
    }
}

fn rule_matches(reason: &str, base: &str) -> bool {
    reason.split(';').any(|segment| {
        let seg = segment.trim();
        seg == base
            || seg.strip_prefix(base).is_some_and(|rest| {
                rest.starts_with(' ') || rest.starts_with(':') || rest.starts_with('[')
            })
    })
}

/// Classify a heuristic `Block(reason)` label as a Core Hard Self-Protection
/// reason when it matches `owner_mode_state_tamper`, `agent_plugin_switch_off`,
/// `modelwarden_protected_file` (Day-8+ auto-hardened or pinned `Block`), or
/// `modelwarden_config_writer_launch` (including decorated forms such as
/// `[obfuscated: ...]`, `[inside ...]`, or `: Blocked by ModelWarden...`).
pub fn hard_self_protection_rule(reason: &str) -> Option<HardProtectionReason> {
    if rule_matches(reason, "owner_mode_state_tamper")
        || rule_matches(reason, "session_mode_command")
        || rule_matches(reason, "session_mode_harness_launch")
        || rule_matches(reason, "session_mode_pi_launch")
        || rule_matches(reason, "session_mode_endpoint")
        || rule_matches(reason, "hook_endpoint_call")
    {
        return Some(HardProtectionReason::OwnerModeStateTamper);
    }
    if rule_matches(reason, "agent_plugin_switch_off") {
        return Some(HardProtectionReason::AgentPluginSwitchOff);
    }
    if rule_matches(reason, "modelwarden_protected_file") {
        return Some(HardProtectionReason::ModelWardenProtectedFile);
    }
    if rule_matches(reason, "modelwarden_config_writer_launch") {
        return Some(HardProtectionReason::ModelWardenConfigWriterLaunch);
    }
    None
}

/// Detect whether a pipeline evaluation triggered any Core Hard Self-Protection
/// boundary.
pub fn detect_hard_self_protection(
    owner_mode_protection: bool,
    heuristic_verdict: &HeuristicVerdict,
    kill_switch_active: bool,
    license_refusal: bool,
) -> Option<HardProtectionReason> {
    if license_refusal {
        return Some(HardProtectionReason::LicenseRefusal);
    }
    if kill_switch_active {
        return Some(HardProtectionReason::KillSwitch);
    }
    if owner_mode_protection {
        return Some(HardProtectionReason::OwnerModeStateTamper);
    }
    if let HeuristicVerdict::Block(reason) = heuristic_verdict
        && let Some(hard) = hard_self_protection_rule(reason)
    {
        return Some(hard);
    }
    None
}

/// Construct a [`CoreVerdict`] from pipeline evaluation state.
pub fn core_verdict_from_pipeline(
    final_action: &FinalAction,
    heuristic_verdict: &HeuristicVerdict,
    hard_protection: Option<HardProtectionReason>,
) -> CoreVerdict {
    if let Some(reason) = hard_protection {
        return CoreVerdict::HardSelfProtection(reason);
    }
    match final_action {
        FinalAction::Deny(reason) => CoreVerdict::Deny(reason.clone()),
        FinalAction::Ask => {
            let reason = match heuristic_verdict {
                HeuristicVerdict::Flag(r) | HeuristicVerdict::Block(r) => r.clone(),
                HeuristicVerdict::Allow => "confirmation_required".into(),
            };
            CoreVerdict::Ask(reason)
        }
        FinalAction::Allow => match heuristic_verdict {
            HeuristicVerdict::Flag(r) => CoreVerdict::Flag(r.clone()),
            HeuristicVerdict::Block(r) => CoreVerdict::Flag(r.clone()),
            HeuristicVerdict::Allow => CoreVerdict::Allow,
        },
    }
}

/// Outcome of combining a core verdict with an extension verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedPreToolDecision {
    /// Whether `protected_lock: true` was set on the IPC payload and enforced.
    pub protected_lock: bool,
    /// Monotonic combined policy verdict (`combine_verdict(core, ext)`).
    pub policy_verdict: LatticeVerdict,
    /// Enforced final action (always `Deny` when `protected_lock == true`, even
    /// under `audit_only == true`).
    pub enforced_action: FinalAction,
    /// True iff the extension strictly tightened the verdict over core.
    pub tightened_by_extension: bool,
}

/// Combine a core verdict with an extension's returned verdict while enforcing
/// monotonic tightening and unconditional hard self-protection immunity.
pub fn resolve_pre_tool_decision(
    core: &CoreVerdict,
    ext_verdict: LatticeVerdict,
    ext_reason: Option<&str>,
    ext_name: &str,
    audit_only: bool,
    circuit_breaker_deny: bool,
) -> ResolvedPreToolDecision {
    resolve_pre_tool_decision_structured(
        core,
        ext_verdict,
        ext_reason,
        None,
        None,
        ext_name,
        audit_only,
        circuit_breaker_deny,
    )
}

/// Structured variant of [`resolve_pre_tool_decision`] that surfaces optional
/// machine-readable `code` and `rule_id` in the returned agent deny message so
/// coding agents stop retrying deterministic policy refusals.
#[allow(clippy::too_many_arguments)]
pub fn resolve_pre_tool_decision_structured(
    core: &CoreVerdict,
    ext_verdict: LatticeVerdict,
    ext_reason: Option<&str>,
    ext_code: Option<&str>,
    ext_rule_id: Option<&str>,
    ext_name: &str,
    audit_only: bool,
    circuit_breaker_deny: bool,
) -> ResolvedPreToolDecision {
    let protected_lock = core.is_hard_self_protection();
    if protected_lock {
        let deny_reason = core
            .reason()
            .unwrap_or("core_hard_self_protection")
            .to_string();
        return ResolvedPreToolDecision {
            protected_lock: true,
            policy_verdict: LatticeVerdict::Deny,
            enforced_action: FinalAction::Deny(deny_reason),
            tightened_by_extension: false,
        };
    }

    let core_lattice = core.lattice();
    let policy_verdict = combine_verdict(core_lattice, ext_verdict);
    let tightened_by_extension = policy_verdict > core_lattice;

    let enforced_action = if audit_only && !circuit_breaker_deny {
        FinalAction::Allow
    } else {
        match policy_verdict {
            LatticeVerdict::Allow | LatticeVerdict::Flag => FinalAction::Allow,
            LatticeVerdict::Ask => FinalAction::Ask,
            LatticeVerdict::Deny => {
                if core_lattice == LatticeVerdict::Deny {
                    FinalAction::Deny(core.reason().unwrap_or("core policy denied").to_string())
                } else {
                    let mut meta = Vec::new();
                    if let Some(code) = ext_code.map(str::trim).filter(|s| !s.is_empty()) {
                        meta.push(format!("code={code}"));
                    }
                    if let Some(rule_id) = ext_rule_id.map(str::trim).filter(|s| !s.is_empty()) {
                        meta.push(format!("rule={rule_id}"));
                    }
                    let meta_str = if meta.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", meta.join(", "))
                    };
                    let detail = ext_reason
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("extension:{ext_name}{meta_str}: {s}"))
                        .unwrap_or_else(|| format!("Denied by extension '{ext_name}'{meta_str}"));
                    FinalAction::Deny(detail)
                }
            }
        }
    };

    ResolvedPreToolDecision {
        protected_lock: false,
        policy_verdict,
        enforced_action,
        tightened_by_extension,
    }
}

/// Human-readable, redacted reasoning shown in Approval prompts / cards.
///
/// Propagates extension `Ask` reasons whenever an out-of-process extension
/// tightened the call to `Ask`, falling back to Judge reasoning and finally
/// `heuristic_fallback`, applying live effective `redact_keys` (BUG-014-11).
pub fn approval_hold_reasoning_with_keys(
    evaluation: &Evaluation,
    redact_keys: &[String],
    heuristic_fallback: &str,
) -> String {
    let effective_keys = mw_core::redaction::effective_redact_keys_cow(redact_keys);
    if let Some(ext_name) = evaluation.extension_tightened_by.as_deref() {
        let ext_msg = evaluation
            .extension_annotations
            .iter()
            .rev()
            .find(|ann| {
                ann.extension.eq_ignore_ascii_case(ext_name)
                    && ann.message.as_deref().is_some_and(|m| !m.trim().is_empty())
            })
            .or_else(|| {
                evaluation.extension_annotations.iter().rev().find(|ann| {
                    ann.verdict.as_deref() == Some("ask")
                        && ann.message.as_deref().is_some_and(|m| !m.trim().is_empty())
                })
            })
            .and_then(|ann| ann.message.as_deref());
        return match ext_msg {
            Some(msg) => format!(
                "Extension '{ext_name}': {}",
                mw_core::redaction::redact_text_with_keys(msg.trim(), &effective_keys)
            ),
            None => format!("Extension '{ext_name}' requested operator confirmation"),
        };
    }
    if let Some(lease_msg) = evaluation
        .extension_annotations
        .iter()
        .rev()
        .find_map(|ann| {
            (ann.extension == crate::pipeline::FILE_LEASE_GUARD_EXTENSION
                && ann.verdict.as_deref() == Some("ask"))
            .then_some(ann.message.as_deref())
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        })
    {
        return mw_core::redaction::redact_text_with_keys(lease_msg, &effective_keys);
    }
    if let Some(verdict) = evaluation.judge_verdict.as_ref() {
        return mw_core::redaction::redact_text_with_keys(&verdict.reasoning, &effective_keys);
    }
    if let Some(chain_match) = evaluation.enforced_chain() {
        return crate::pipeline::chain_reason_with_keys(chain_match, redact_keys);
    }
    heuristic_fallback.to_string()
}

/// Human-readable, redacted reasoning shown in Approval prompts / cards using
/// default redaction keys.
pub fn approval_hold_reasoning(evaluation: &Evaluation, heuristic_fallback: &str) -> String {
    approval_hold_reasoning_with_keys(evaluation, &[], heuristic_fallback)
}

/// Monotonic action lattice for `post_tool_result`.
///
/// Ordering is strictly `Allow < Warn < Redact < Block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostToolAction {
    Allow = 0,
    Warn = 1,
    Redact = 2,
    Block = 3,
}

impl PostToolAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "warn" | "annotate" | "flag" => Some(Self::Warn),
            "redact" => Some(Self::Redact),
            "block" | "deny" => Some(Self::Block),
            _ => None,
        }
    }

    pub const fn from_on_error(policy: ExtensionOnError) -> Self {
        match policy {
            ExtensionOnError::Deny => Self::Block,
            ExtensionOnError::Flag => Self::Warn,
            ExtensionOnError::Allow => Self::Allow,
        }
    }
}

#[inline]
pub fn combine_post_tool_action(a: PostToolAction, b: PostToolAction) -> PostToolAction {
    a.max(b)
}
