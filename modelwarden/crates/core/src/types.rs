use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::client_identity::ClientIdentity;

/// Which provider triggered the evaluation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProviderFormat {
    #[default]
    OpenAI,
    #[serde(rename = "openai_responses", alias = "responses")]
    OpenAIResponses,
    Anthropic,
    Gemini,
    Bedrock,
    Ollama,
    Mcp,
}

impl ProviderFormat {
    pub fn as_wire_format(&self) -> &'static str {
        match self {
            Self::OpenAI => "openai",
            Self::OpenAIResponses => "openai_responses",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Bedrock => "bedrock",
            Self::Ollama => "ollama",
            Self::Mcp => "mcp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProviderAuthConfig {
    #[serde(rename = "openai_oauth")]
    OpenAiOAuth { credential_ref: String },
}

impl ProviderAuthConfig {
    pub fn credential_ref(&self) -> &str {
        match self {
            Self::OpenAiOAuth { credential_ref } => credential_ref,
        }
    }

    pub fn is_supported_for(&self, format: &ProviderFormat) -> bool {
        match self {
            Self::OpenAiOAuth { .. } => {
                matches!(
                    format,
                    ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
                )
            }
        }
    }
}

/// Normalized tool call extracted from any provider response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub provider: String,
    pub call_id: String,
    pub name: String,
    pub arguments: serde_json::Value,
    pub index: Option<usize>,
}

/// A raw provider response (before tool call extraction).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderResponse {
    pub format: ProviderFormat,
    pub body: serde_json::Value,
    pub tool_calls: Vec<ToolCall>,
    pub text_content: Option<String>,
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub model: String,
}

/// Heuristic evaluation result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum HeuristicVerdict {
    Allow,
    Block(String),
    Flag(String),
}

/// Provenance flags for security/safety clamps applied before or during
/// verdict parsing, extraction, or self-consistency. When non-empty,
/// `arbitrate()` MUST NOT relax `Ask` back to `FinalAction::Allow` even under
/// permissive threshold profiles (`allow_below >= 0.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictFloor {
    ReasoningSalvageClamp,
    ConflictingVerdictClamp,
    ScanBoundClamp,
    SelfConsistencyClamp,
    ReadGapClamp,
    CutScriptClamp,
}

/// Ordered set of active [`VerdictFloor`] guards carried alongside a verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VerdictFloors(pub std::collections::BTreeSet<VerdictFloor>);

impl VerdictFloors {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, floor: VerdictFloor) -> bool {
        self.0.insert(floor)
    }

    pub fn extend_from(&mut self, other: &VerdictFloors) {
        self.0.extend(other.0.iter().copied());
    }

    pub fn contains(&self, floor: VerdictFloor) -> bool {
        self.0.contains(&floor)
    }
}

/// LLM judge verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeVerdict {
    pub action: JudgeAction,
    pub confidence: f64,
    pub risk_level: RiskLevel,
    pub reasoning: String,
    #[serde(default)]
    pub concerns: Vec<String>,
    #[serde(default)]
    pub suggestions: Vec<String>,
    pub tier: String,
    pub judge_model: Option<String>,
    /// Non-relaxable security clamp provenance (`BUG-019-03` / `BUG-019-01`).
    #[serde(default, skip_serializing_if = "VerdictFloors::is_empty")]
    pub verdict_floors: VerdictFloors,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum JudgeAction {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Final decision after arbitration
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FinalAction {
    Allow,
    Deny(String),
    Ask,
}

/// Generic, optional correlation context supplied by a host harness or
/// orchestrator via `X-ModelWarden-*` headers or hook payloads.
///
/// Always redacted before IPC or audit storage; never required and never
/// trusted as an authorization boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tty_dev: Option<String>,
}

impl ClientContext {
    pub fn is_empty(&self) -> bool {
        self.terminal_id.is_none()
            && self.terminal_generation.is_none()
            && self.parent_session_id.is_none()
            && self.run_id.is_none()
            && self.agent_label.is_none()
            && self.client_pid.is_none()
            && self.tty_dev.is_none()
    }

    /// Trim and bound each string field, returning `None` when empty.
    pub fn sanitized(&self) -> Option<Self> {
        let clean = |v: &Option<String>| -> Option<String> {
            let trimmed = v.as_deref()?.trim();
            if trimmed.is_empty() {
                return None;
            }
            let cleaned: String = trimmed
                .chars()
                .filter(|c| !c.is_control())
                .take(128)
                .collect();
            (!cleaned.is_empty()).then_some(cleaned)
        };
        let out = Self {
            terminal_id: clean(&self.terminal_id),
            terminal_generation: clean(&self.terminal_generation),
            parent_session_id: clean(&self.parent_session_id),
            run_id: clean(&self.run_id),
            agent_label: clean(&self.agent_label),
            client_pid: self.client_pid.filter(|&pid| pid > 0),
            tty_dev: clean(&self.tty_dev),
        };
        (!out.is_empty()).then_some(out)
    }

    /// Merge missing fields from `fallback`.
    pub fn merged_with(self, fallback: Option<Self>) -> Option<Self> {
        let Some(other) = fallback else {
            return self.sanitized();
        };
        Self {
            terminal_id: self.terminal_id.or(other.terminal_id),
            terminal_generation: self.terminal_generation.or(other.terminal_generation),
            parent_session_id: self.parent_session_id.or(other.parent_session_id),
            run_id: self.run_id.or(other.run_id),
            agent_label: self.agent_label.or(other.agent_label),
            client_pid: self.client_pid.or(other.client_pid),
            tty_dev: self.tty_dev.or(other.tty_dev),
        }
        .sanitized()
    }
}

/// Annotation recorded by an out-of-process server-side extension hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionAnnotation {
    pub extension: String,
    pub hook_point: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Core hard self-protection reasons that can never be weakened by extensions
/// or bypassed by `audit_only` or `enforcement: "warn"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardProtectionReason {
    OwnerModeStateTamper,
    KillSwitch,
    AgentPluginSwitchOff,
    LicenseRefusal,
    ModelWardenProtectedFile,
    ModelWardenConfigWriterLaunch,
}

impl HardProtectionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerModeStateTamper => "owner_mode_state_tamper",
            Self::KillSwitch => "kill_switch",
            Self::AgentPluginSwitchOff => "agent_plugin_switch_off",
            Self::LicenseRefusal => "license_refusal",
            Self::ModelWardenProtectedFile => "modelwarden_protected_file",
            Self::ModelWardenConfigWriterLaunch => "modelwarden_config_writer_launch",
        }
    }
}

/// Complete evaluation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evaluation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_decision: Option<crate::allocations::AllocationDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_observation: Option<crate::judge_observation::JudgeObservation>,
    pub tool_call: ToolCall,
    pub heuristic_verdict: HeuristicVerdict,
    pub judge_verdict: Option<JudgeVerdict>,
    #[serde(default)]
    pub judge_intentionally_skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_match: Option<crate::tool_chains::ToolChainMatch>,
    pub final_action: FinalAction,
    pub latency_ms: u64,
    pub risk_score: f64,
    /// Wire format: e.g. "openai", "anthropic", "gemini"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wire_format: String,
    /// Configured upstream provider entry name
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_provider_name: String,
    /// Model requested by the client (route model)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_model: String,
    /// Route key used for provider selection
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_model: String,
    /// Judge provider name if judge was called
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_provider_name: Option<String>,
    /// Judge model if judge was called
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_model: Option<String>,
    /// Number of judge attempts
    #[serde(default)]
    pub judge_attempt_count: u32,
    #[serde(default)]
    pub self_consistency_attempt_count: u32,
    /// Total wall-clock time spent waiting on judge evaluation for this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_latency_ms: Option<u64>,
    /// Configured per-provider judge timeout when judge was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_timeout_ms: Option<u64>,
    /// Number of configured judge providers at evaluation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_provider_count: Option<u32>,
    /// Why this call was sent to judge
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_routing_reason: Option<String>,
    /// Why this call skipped judge
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_skip_reason: Option<String>,
    /// Digest of the assembled judge prompt when `judge.log_prompts` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_prompt_digest: Option<String>,
    /// Source of the judge verdict when non-default: "reasoning_salvage" if the
    /// verdict was extracted from a reasoning channel (reasoning_content /
    /// reasoning) because `content` was empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_verdict_source: Option<String>,
    /// What the licence's judge-concurrency limit did for this call (plan
    /// §6.4). `None` when the limiter did not intervene.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_capacity: Option<JudgeCapacity>,
    /// What the repeat floor did for this call (`judge-repeat-floor.md`):
    /// `None` when it is off or didn't apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_floor: Option<crate::repeat_floor::RepeatFloorOutcome>,
    /// Annotations recorded by out-of-process `pre_tool_evaluate` extensions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_annotations: Vec<ExtensionAnnotation>,
    /// Name of the extension that tightened or blocked this evaluation, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_tightened_by: Option<String>,
    /// Explicit Core Hard Self-Protection reason that locked this evaluation to
    /// `Deny`, independent of `judge_skip_reason` or `judge_verdict_source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_protection: Option<HardProtectionReason>,
    /// Bounded shell AST per-part breakdown for approvals and audit events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_breakdown: Option<crate::command_ast::CommandBreakdown>,
}

/// `judge_skip_reason` when every licence judge slot stayed busy until the
/// wait's deadline.
pub const LICENSE_CAPACITY_TIMEOUT: &str = "license_capacity_timeout";
/// `judge_skip_reason` when a fail-fast path found no free licence slot.
pub const LICENSE_CAPACITY_EXHAUSTED: &str = "license_capacity_exhausted";
/// `judge_skip_reason` when the licence currently allows no judge calls.
pub const LICENSE_CAPACITY_LOCKED: &str = "license_capacity_locked";
/// `judge_skip_reason` when the kill switch became active while the call
/// waited for a judge slot.
pub const KILL_SWITCH_ACTIVE: &str = "kill_switch_active";
/// `judge_skip_reason` when a hook's judge call did not finish within the
/// hook's end-to-end budget.
pub const HOOK_DEADLINE_EXCEEDED: &str = "hook_deadline_exceeded";
/// `judge_skip_reason` when checking a call panicked (review #28217): the
/// call is denied and the connection kept, never dropped, so a client set to
/// fail open on an unreachable proxy still gets a Deny. Not a capacity guard.
pub const INTERNAL_EVALUATION_PANIC: &str = "internal_evaluation_panic";
/// `judge_skip_reason` when an attempted judge returned no verdict (external
/// judge outage, open circuit breaker, or unparseable judge output).
pub const JUDGE_UNAVAILABLE: &str = "judge_unavailable";
/// Alias retained for Antinomy #019 callers (`BUG-019-08`).
pub const JUDGE_UNAVAILABLE_SKIP_REASON: &str = JUDGE_UNAVAILABLE;

/// Judge calls stopped by the licence limit, the kill switch or the hook
/// deadline: never "judge unavailable", always a Deny (owner Q2), and neutral
/// for the session denial limit (plan S-4, S-8).
pub const CAPACITY_GUARD_SKIP_REASONS: [&str; 5] = [
    LICENSE_CAPACITY_TIMEOUT,
    LICENSE_CAPACITY_EXHAUSTED,
    LICENSE_CAPACITY_LOCKED,
    KILL_SWITCH_ACTIVE,
    HOOK_DEADLINE_EXCEEDED,
];

/// How the licence's judge-concurrency limiter answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseCapacityOutcome {
    /// The call queued and then got a slot.
    GrantedAfterWait,
    /// The wait reached its deadline without a slot.
    Timeout,
    /// A fail-fast path found no free slot.
    Exhausted,
    /// The licence allows no judge calls (capacity 0).
    Locked,
}

/// Priority class of a waiting judge call (owner Q8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgeQueuePriority {
    Live,
    Background,
}

/// Licence-capacity facts of one evaluation (plan §6.4 carrier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeCapacity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<LicenseCapacityOutcome>,
    /// Time queued for a slot (waiting paths only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_queue_wait_ms: Option<u64>,
    /// Arrival to evaluation start, when the entry point records arrival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_wait_ms: Option<u64>,
    /// The limiter's capacity when it answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    pub priority: JudgeQueuePriority,
}

impl Evaluation {
    /// A matched pattern can also be evidence for a judge or audit-only
    /// observation. Only a chain that determined the outcome owns it.
    pub fn enforced_chain(&self) -> Option<&crate::tool_chains::ToolChainMatch> {
        self.chain_match
            .as_ref()
            .filter(|chain| chain.enforced && self.hard_protection.is_none())
    }

    /// The judge call was stopped by the licence limit, the kill switch or
    /// the hook deadline (one of [`CAPACITY_GUARD_SKIP_REASONS`]).
    pub fn judge_stopped_by_capacity_guard(&self) -> bool {
        self.judge_skip_reason
            .as_deref()
            .is_some_and(|reason| CAPACITY_GUARD_SKIP_REASONS.contains(&reason))
    }

    /// The judge was attempted (or short-circuited by an open breaker) and
    /// produced no verdict due to an external judge outage.
    pub fn judge_failed_unavailable(&self) -> bool {
        self.judge_skip_reason.as_deref() == Some(JUDGE_UNAVAILABLE)
    }

    /// Neither a strike nor a reset for the session denial limit (S-8;
    /// Antinomy #002 Bug #8, `BUG-019-08`). A call denied by a deterministic
    /// tool chain or tightened by an extension keeps ordinary strike accounting,
    /// while licence-capacity/kill-switch/deadline skips AND pure external
    /// judge-outage denials (`judge_unavailable`) never punish innocent
    /// sessions with `max_denials_per_session` bans.
    pub fn is_denial_strike_neutral(&self) -> bool {
        self.enforced_chain().is_none()
            && (self.judge_stopped_by_capacity_guard()
                || (self.judge_failed_unavailable() && self.extension_tightened_by.is_none()))
    }

    /// Deduplication key for repeated denials caused by the exact same stale
    /// tool-chain precursor(s). Returns `None` for every non-chain denial so
    /// hard heuristic blocks, denylists, circuit breakers, allocations, judge
    /// denials, extensions, and kill-switch denials always count a full strike.
    pub fn chain_denial_strike_key(&self) -> Option<String> {
        let chain = self.enforced_chain()?;
        if chain.prior_call_ids.is_empty() {
            return None;
        }
        match &self.final_action {
            FinalAction::Deny(reason) if reason.starts_with("Chain:") => Some(format!(
                "{}:{}",
                chain.pattern_name,
                chain.prior_call_ids.join(",")
            )),
            _ => None,
        }
    }
}

/// Enforcement result recorded next to a policy verdict it does not match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcedOutcome {
    /// Policy asked for confirmation, but the approval flow was not active
    /// (approvals off, or not licensed), so the call was refused.
    BlockedApprovalsOff,
    /// A built-in action item (for example a Responses `local_shell_call`)
    /// could not be safety-checked: it was unparsable, of an unknown
    /// client-executed type, incomplete, or changed identity while streaming.
    /// It was removed whatever the verdict says.
    RemovedUnparsable,
    /// One view of a built-in item whose own verdict is less severe than the
    /// item's outcome (another view of the same item was refused), or a view
    /// of an item whose delivery was cancelled. The item was not delivered.
    ItemNotDelivered,
    /// A built-in item's view asked for confirmation; approvals for built-in
    /// items were not yet available, so the item was disarmed. Written only
    /// by the interim release before item-level approvals; kept so its rows
    /// still read back. A built-in Ask now folds like a function call's Ask
    /// (`BlockedApprovalsOff`) or goes to its item's approval.
    AskFoldedBuiltin,
    /// An allowed view of a built-in item held for approval; the item's own
    /// approval events record the outcome.
    PendingItemApproval,
    /// An approval hold expired with `expiry_action = allow`, so the call was allowed (`R3-A5`).
    ExpiredAllowed,
    /// An approval hold expired with `expiry_action = deny`, so the call was refused (`R3-A5`).
    ExpiredDenied,
}

impl EnforcedOutcome {
    /// Short operator-facing label shown beside the verdict.
    pub fn label(self) -> &'static str {
        match self {
            Self::BlockedApprovalsOff => "ask → blocked (approvals off)",
            Self::RemovedUnparsable => "removed (could not be safety-checked)",
            Self::ItemNotDelivered => "not delivered (item refused or cancelled)",
            Self::AskFoldedBuiltin => "ask → blocked (no approvals for built-in items yet)",
            Self::PendingItemApproval => "held with its item's approval",
            Self::ExpiredAllowed => "approval expired → allowed (expiry_action=allow)",
            Self::ExpiredDenied => "approval expired → blocked (expiry_action=deny)",
        }
    }

    /// One sentence that explains why enforcement differs from the verdict.
    pub fn explanation(self) -> &'static str {
        match self {
            Self::BlockedApprovalsOff => {
                "The call was refused because the approval flow is not active."
            }
            Self::RemovedUnparsable => {
                "The built-in item could not be safety-checked, so it was removed."
            }
            Self::ItemNotDelivered => {
                "Another part of the same built-in item was refused (or the delivery was cancelled), so this part was not delivered."
            }
            Self::AskFoldedBuiltin => {
                "Approval for built-in items is not yet available, so the item was disarmed."
            }
            Self::PendingItemApproval => {
                "This part was allowed, but its built-in item needed approval: it was delivered only if that approval was granted (or an identical retry was pre-approved)."
            }
            Self::ExpiredAllowed => {
                "The approval hold expired with expiry_action=allow, so the call was allowed."
            }
            Self::ExpiredDenied => {
                "The approval hold expired with expiry_action=deny, so the call was refused."
            }
        }
    }

    /// Whether this outcome means the call did not run as proposed.
    pub fn refused(self) -> bool {
        match self {
            Self::BlockedApprovalsOff
            | Self::RemovedUnparsable
            | Self::ItemNotDelivered
            | Self::AskFoldedBuiltin
            | Self::ExpiredDenied => true,
            Self::PendingItemApproval | Self::ExpiredAllowed => false,
        }
    }
}

/// How a tool call reached the end of its stream, recorded when that is not the
/// ordinary completed call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDelivery {
    /// The stream ended before this call completed (the call's own completion
    /// never arrived, and no terminal event closed it). The proxy evaluated what had
    /// arrived; the verdict applies to that partial call only. Approval-lifecycle
    /// records of a held call do not carry this mark.
    SalvagedAtStreamEnd,
}

impl CallDelivery {
    /// Short operator-facing label shown beside the verdict.
    pub fn label(self) -> &'static str {
        match self {
            Self::SalvagedAtStreamEnd => "Stream ended before this call completed",
        }
    }
}

/// The most bytes of a canonical route key an audit row stores (review #5161).
pub const ROUTE_CANONICAL_MAX_BYTES: usize = 256;

/// A canonical route key as an audit row stores it: trimmed and cut to
/// [`ROUTE_CANONICAL_MAX_BYTES`] at a character boundary.
pub fn stored_route_canonical(route: &str) -> String {
    let route = route.trim();
    let mut end = route.len().min(ROUTE_CANONICAL_MAX_BYTES);
    while !route.is_char_boundary(end) {
        end -= 1;
    }
    route[..end].to_string()
}

/// Audit event recorded for every evaluation
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditEvent {
    /// The independently verified receipt shown to the judge for this exact call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_delegation: Option<crate::judge_delegation::DelegationAuditLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_displaced_flag_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_observation_status: Option<crate::allocations::AllocationObservationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_observation: Option<crate::judge_observation::JudgeObservation>,
    /// Content-free facts for checking the post-judge decision offline.
    /// A sibling of the closed JudgeObservation so older proxies can
    /// continue to deserialize the full audit event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_verification: Option<Box<crate::judge_verification::JudgeVerification>>,
    /// One measurement per judge POST in `judge_observation.requests`, joined
    /// by `sequence` (judge PLAN r4.7 step 11 / U26 T4). A top-level field so
    /// a binary from before it reads the whole row and ignores only this
    /// (Coordinator, Reviewer/Judge #12856). Absent when no POST was made.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub judge_request_measurements: Vec<crate::judge_observation::JudgeRequestMeasurement>,
    /// Why each judge provider the chain reached gave no verdict, in order
    /// (owner request 3). A top-level field like the measurements, so a binary
    /// from before it reads the whole row and ignores only this. Absent when
    /// no provider failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub judge_provider_failures: Vec<crate::judge_observation::JudgeProviderFailure>,
    /// How many judge providers the chain could ask for this call: its enabled
    /// slots, or one with `judge.fallback_on_error` off, beside
    /// `judge_provider_count`, which counts disabled slots too (review #21289).
    /// Absent when no judge chain ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_providers_in_play: Option<u32>,
    pub timestamp: String,
    #[serde(default)]
    pub event_id: Uuid,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<Uuid>,
    /// The wire ModelWarden parsed the call in for a proxied call (`openai`,
    /// `anthropic`, ...), or the harness on hook rows (`claude-code`, ...);
    /// never the upstream. A native Gemini answer is read as Chat inside
    /// ModelWarden, so its rows say `openai` whatever wire the client spoke.
    /// The upstream is [`Self::wire_format`] and
    /// [`Self::upstream_provider_name`] (Worker/Gemini-Live #5465; review #5468,
    /// review #5482).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    pub tool_name: String,
    pub tool_args_redacted: serde_json::Value,
    /// The JSON Pointers (RFC 6901) of the values in `tool_args_redacted`
    /// the audit logger cut to their head (#21654). Written only by
    /// `AuditLogger`, which replaces any value a caller set, so readers
    /// (replay, the Home preview) trust this list and never an argument's
    /// shape: tool arguments come from the model (review #21921 B2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_args_cut: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_hash: Option<u64>,
    pub heuristic_result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_result: Option<String>,
    pub final_action: String,
    /// What enforcement did when it differs from the policy verdict in
    /// `final_action`. Absent for every event where they agree, so events
    /// without it keep their serialized and hash-chained form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_outcome: Option<EnforcedOutcome>,
    /// Set when the call ended with its stream rather than completing (see
    /// [`CallDelivery`]). Absent for every complete call, so events without it
    /// keep their serialized and hash-chained form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<CallDelivery>,
    /// The call's shell command, as it arrived in the upstream response,
    /// carries ModelWarden's block notice (Reviewer P1 L1). This ModelWarden
    /// writes that notice only after its own check, so the notice did not come
    /// from this proxy's decision about the call; the row's own verdict says
    /// what happened to it. Set only for calls read from a response at the
    /// boundary, never for hook input. Its own optional field, not a
    /// [`CallDelivery`] value, so an older reader ignores it (review #22826).
    /// Absent unless set, so events without it keep their serialized and
    /// hash-chained form.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_notice_in_response: bool,
    pub risk_level: String,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_reasoning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_concerns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_suggestions: Option<Vec<String>>,
    /// The Judge's own confidence (0.0-1.0) in the verdict it returned, which
    /// `judge.confidence_rethreshold` compares against. Absent when no Judge
    /// verdict was recorded, so those events keep their hash-chained form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_confidence: Option<f64>,
    /// Wire format: e.g. "openai", "anthropic" (not the provider name)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wire_format: String,
    /// Configured upstream provider entry name
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_provider_name: String,
    /// Upstream provider endpoint (redacted)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_provider_endpoint: String,
    /// Model used upstream
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_model: String,
    /// Route key used for provider selection
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_model: String,
    /// The resolver's canonical route key this call was admitted under, so a
    /// replayed row lands on the observability rows the live call did (row
    /// 44b, review #5119). Stamped once when the row is persisted, from the
    /// admitted request's own snapshot (never client input, never the live
    /// config), and capped at [`ROUTE_CANONICAL_MAX_BYTES`]; `route_model`
    /// keeps the raw route the client asked for. Empty on rows written before
    /// it existed, which keep their raw route.
    ///
    /// Observability only (review #5161): no enforcement, budget, cap or
    /// session decision may read it from a stored or replayed row. Without the
    /// audit chain the daily JSONL is not signed, so an edited value may at
    /// most mislabel a chart. Like `route_model` it is redacted on every
    /// projection, so a route name that looks like a secret replays under the
    /// masked label while the live row used the raw one (review #5374).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_canonical: String,
    /// Judge provider name if judge was called
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_provider_name: Option<String>,
    /// Judge model if judge was called
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_model: Option<String>,
    /// Judge endpoint if judge was called (redacted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_endpoint: Option<String>,
    /// Number of judge attempts
    #[serde(default)]
    pub judge_attempt_count: u32,
    #[serde(default)]
    pub self_consistency_attempt_count: u32,
    /// Total wall-clock time spent waiting on judge evaluation for this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_latency_ms: Option<u64>,
    /// Configured per-provider judge timeout when judge was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_timeout_ms: Option<u64>,
    /// Number of configured judge providers at evaluation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_provider_count: Option<u32>,
    /// Decision source: heuristic, judge, arbitration, denylist, circuit_breaker, etc.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision_source: String,
    /// Why this call was sent to judge
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_routing_reason: Option<String>,
    /// Why this call skipped judge
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_skip_reason: Option<String>,
    /// Digest of the assembled judge prompt (sections present, SHA-256, byte
    /// size) when `judge.log_prompts` is enabled. Never contains prompt text
    /// except under the dev-only `debug-unredacted` feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_prompt_digest: Option<String>,
    /// Source of the judge verdict: "reasoning_salvage" when salvaged from a
    /// reasoning channel, otherwise absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_verdict_source: Option<String>,
    /// The mode this evaluation ran under, when not enforced normally:
    /// `session:audit`, `session:heuristics_only`, `session:offline` or
    /// `global:audit`. Absent means enforced normally. Written only from the
    /// request's effective-mode resolver, never from client text, so a row's
    /// outcome can be read against the mode it actually ran under. Skipped
    /// when absent: rows written before it keep their canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement_mode: Option<String>,
    /// Time this call queued for a licence judge slot (waiting paths only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_queue_wait_ms: Option<u64>,
    /// Set whenever the licence judge-concurrency limiter intervened: a grant
    /// after a wait, a timeout, exhaustion or a locked licence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_capacity_outcome: Option<LicenseCapacityOutcome>,
    /// Arrival to evaluation start (config writer, allocation, session gate,
    /// re-admissions), when the entry point records arrival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_wait_ms: Option<u64>,
    /// Anthropic prompt caching: tokens written to the cache for this request
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_creation_input_tokens: Option<u32>,
    /// Anthropic prompt caching: tokens read from the cache for this request
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_input_tokens: Option<u32>,
    /// Request-side DLP verdict: "blocked", "redacted", "flagged", or
    /// "truncated" (beyond-cap scan). None for tool-call evaluations with no
    /// DLP activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlp_verdict: Option<String>,
    /// DLP categories that matched (secret/prompt_injection/pii).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dlp_categories: Vec<String>,
    /// DLP enforcement action applied: "block", "redact", or "flag".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlp_action: Option<String>,
    /// Number of spans rewritten with the redaction placeholder.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dlp_redacted_span_count: u32,
    /// Human-approval flow lifecycle state (`pending`/`held`/`queued`/
    /// `approved`/`approved_no_client`/`denied`/`expired`/sweep variants).
    /// Present only on approvals decision events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_state: Option<String>,
    /// Per-call approval token bound 1:1 to the pending decision (CSPRNG,
    /// never derivable from argument hashes). Present only on approvals
    /// decision events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    /// The `approval_pending` event a terminal decision event references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ref_event_id: Option<Uuid>,
    /// Redacted principal label for a delegated/external approval decision.
    /// Omitted when absent so existing audit-chain hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_actor_principal: Option<String>,
    /// Redacted actor session ID for a delegated/external approval decision.
    /// Omitted when absent so existing audit-chain hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_actor_session_id: Option<String>,
    /// Redacted short rationale recorded on a delegated/external approval decision.
    /// Omitted when absent so existing audit-chain hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_rationale: Option<String>,
    /// Opaque normalized identity of the provider tool call that produced this
    /// event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// The terminal (agent session) this call came from, as the client reported
    /// it (user04). A display copy: never used for enforcement, the judge, the
    /// portal, telemetry or contribution. Absent when nothing usable was
    /// reported. Boxed to keep the event small on the stack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_identity: Option<Box<ClientIdentity>>,
    /// What chain and loop detection were keyed on for this row:
    /// `"conversation"` for a request without an explicit session, whose
    /// detection covers its own conversation only (Reviewer 2026-10-31, contract
    /// #4308/#4318). Absent: the session, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_scope: Option<String>,
    /// Out-of-process extension annotations attached to this event. Omitted
    /// when empty so existing audit-chain hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_annotations: Vec<ExtensionAnnotation>,
    /// Optional generic correlation context supplied via `X-ModelWarden-*`
    /// headers or hook payloads. Omitted when absent so existing audit-chain
    /// hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_context: Option<ClientContext>,
    /// Compact Proof-of-Work / Integrity Receipt emitted by the completion
    /// guard (`user05`). Omitted when absent so existing audit-chain hashes
    /// remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_of_work: Option<crate::session_ledger::ProofOfWorkReceipt>,
    /// Bounded shell AST per-part breakdown (attached only on non-Allow rows;
    /// omitted on clean Allow so JSONL audit logs have zero bloat).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_breakdown: Option<crate::command_ast::CommandBreakdown>,
    /// Proxy profile (`proxy.peer_cluster.node_id` or effective node name, e.g.
    /// `"Proxy1"`, `"NAS"`, `"william-kubuntu"`) that evaluated this event.
    /// Omitted when empty so historical audit-chain hashes remain byte-identical.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_id: String,
    /// Entry proxy profile when a client request arrived on a peer proxy and
    /// was forwarded to this proxy for routing and Judge execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_via_node_id: Option<String>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Route configuration for a logical model
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub model: String,
    pub providers: Vec<ProviderEntry>,
}

/// Authority that supplied a resolved provider binding's context window.
///
/// The value travels with the binding so admission records can explain the
/// configured/discovered precedence that produced a hard context skip.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextWindowSource {
    Configured,
    Catalog,
    AuthenticatedBinding,
    TrustedChatgptFallback,
    ModelDiscovery,
    /// The models.dev catalog, used at request time when no provider report
    /// exists (S11). Community data, so it is the last source before the
    /// window is unknown.
    ModelsDev,
    #[default]
    Unknown,
}

impl ContextWindowSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Configured => "configured declaration",
            Self::Catalog => "catalog metadata",
            Self::AuthenticatedBinding => "authenticated binding discovery",
            Self::TrustedChatgptFallback => "trusted ChatGPT fallback",
            Self::ModelDiscovery => "model discovery",
            Self::ModelsDev => "models.dev catalog",
            Self::Unknown => "unknown/legacy source",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProviderEntry {
    pub name: String,
    pub endpoint: String,
    pub api_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<ProviderAuthConfig>,
    /// Explicit transport authentication carried through route resolution.
    /// Absent or FormatDefault retains the protocol's default header mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_style: Option<crate::config::ProviderAuthStyle>,
    pub format: ProviderFormat,
    pub priority: u32,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub chatgpt_subscription: bool,
    /// The binding's endpoint is a trusted Anthropic origin
    /// (`ProviderSecurityConfig::is_trusted_anthropic_endpoint`), set at route
    /// resolution. A Claude.ai subscription credential is sent only when this
    /// is true and the format is Anthropic (`claude_subscription`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claude_subscription_endpoint: bool,
    /// Account ref used as part of the provider-health cooldown key
    /// `(name, account_ref)`. Populated in `resolve_route_cached` from
    /// `config.provider_account_ref(provider)`. `None` for providers without
    /// a configured account ref.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    /// Per-binding time-window schedule carried over from the source
    /// `ProviderConfig.time_schedule`. Never propagates through
    /// `provider_ref` to other routes. Enforcement reads the compiled
    /// snapshot (`CompiledSchedules.bindings`), not this field; it is kept
    /// on the entry so resolved routes remain self-describing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_schedule: Option<crate::config::BindingSchedule>,
    /// Resolved canonical thinking-level support for this binding
    /// (config override → discovery → known table). `None` = unknown model:
    /// effort fields pass through untouched at forward time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_profile: Option<crate::thinking::ThinkingProfile>,
    /// How an unsupported requested level is mapped onto one this binding
    /// supports (`proxy.thinking_rounding` and `proxy.thinking_rounding_tie`),
    /// snapshotted at route resolution like `transparent_forward`. Omitted when
    /// it is the default policy, so audit payloads stay unchanged.
    #[serde(
        default,
        skip_serializing_if = "crate::thinking::RoundingPolicy::is_default"
    )]
    pub thinking_rounding: crate::thinking::RoundingPolicy,
    /// How this model's wire expresses a thinking level (C7, owner decision
    /// 2026-10-21). `None` = no source had an opinion, so nothing is emitted
    /// for a bridged level. Only used when `native_thinking_budgets` is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking_wire: Option<crate::thinking::ThinkingWire>,
    /// The reply allowance this binding allows (discovered or catalog
    /// `output`), used to size a thinking budget when the client sends no
    /// `max_tokens`. `None` = unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_limit: Option<u64>,
    /// Snapshot of `proxy.native_thinking_budgets` at route-resolution time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub native_thinking_budgets: bool,
    /// Snapshot of `config.enabled` at route-resolution time. True = the
    /// operator disabled the proxy: forwarding must be byte-transparent, so
    /// thinking rewriting and strip-retry are suppressed for this binding.
    #[serde(default)]
    pub transparent_forward: bool,
    /// Ordered credential pool for same-endpoint key rotation
    /// (provider-intelligence-megaplan W1). First element is tried first.
    /// Collapsed to size 1 when a heartbeat license credential overrides the
    /// binding. Empty for OAuth/inline bindings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<String>,
    /// Effective context window for the context-aware failover gate
    /// (megaplan W5): configured declaration > discovered snapshot > `None`
    /// (unknown — never gated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u64>,
    /// Provenance for `context_window`. Older serialized entries and test
    /// fixtures default to `None`, which is reported as an unknown source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window_source: Option<ContextWindowSource>,
    /// `true` when the binding's transport came from save-path inference
    /// rather than an explicit operator choice (megaplan W2.1 provenance).
    /// Gates the learned-transport override (W6.1): learned > inferred,
    /// but the learned layer NEVER overrides an authored transport.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub transport_inferred: bool,
    /// Optional per-provider override for TLS 1.3 post-quantum hybrid key
    /// exchange (`X25519MLKEM768`). `None` inherits `proxy.tls.post_quantum_key_exchange`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_key_exchange: Option<bool>,
    /// Optional per-transport session-ID header sent upstream (`None` = auto
    /// built-in table, `"off"` = disabled, otherwise validated header name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_header: Option<String>,
    /// Resolved generation/sampling parameter overrides for this route binding
    /// (`provider_ref` catalog `default_parameters` overlaid by route
    /// `parameter_overrides`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_overrides: Option<crate::config::RouteParameterOverrides>,
}

impl std::fmt::Debug for ProviderEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderEntry")
            .field("name", &self.name)
            .field("format", &self.format)
            .field("priority", &self.priority)
            .field("auth_configured", &self.auth.is_some())
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryObservationStatus {
    Known,
    #[default]
    Unknown,
    Failed,
    /// The catalog rejected credentials or access permissions.
    #[serde(rename = "auth_failed")]
    AuthFailed,
    /// A challenge or local endpoint trust rule prevented discovery.
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteProviderDiscoverySnapshot {
    pub route_key: String,
    pub binding_index: usize,
    pub provider_ref: String,
    pub priority: u32,
    pub observation_status: DiscoveryObservationStatus,
    pub numeric_limits: HashMap<String, u64>,
    pub capabilities: Option<serde_json::Value>,
}

/// Where a binding's effective thinking levels came from. The Routing page
/// displays this label; it must mirror the resolver the request path uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingSource {
    Operator,
    Learned,
    Provider,
    Stored,
    Catalog,
    Seed,
    Inferred,
    /// The built-in model table of C7 (`thinking_wire::ROWS`): the levels a
    /// model takes and how its wire expresses them, each row citing the source
    /// written in the owner decision record. Always the last source.
    Kinds,
}

/// Effective thinking levels for one route binding, for the dashboard's
/// read-only Routing view. This is not discovery output: it depends on the
/// operator config, learned profiles, persisted facts and the catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RouteProviderThinkingSnapshot {
    pub route_key: String,
    pub binding_index: usize,
    pub provider_ref: String,
    pub priority: u32,
    /// Canonical level names, empty when no levels are known.
    pub levels: Vec<String>,
    /// `None` when no source produced a profile.
    pub source: Option<ThinkingSource>,
    /// Reasoning is supported but no source names levels (C3 `default`).
    pub default_only: bool,
}

/// Canonical outcome classification shared across Overview, Audit Log,
/// Audit Index, Sessions, Observability Store, Audit Replay, Tracing, and Logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcomeClassification {
    /// Allowed by policy and delivered (or operator-approved and let through).
    Allowed,
    /// Refused by safety policy (`Deny`/`Block`, `approval_denied`,
    /// `approval_consumed_withheld`) or directly refused by enforcement
    /// (`BlockedApprovalsOff`, `AskFoldedBuiltin`, `RemovedUnparsable`).
    BlockedByPolicy,
    /// Policy did not deny this view, but its enclosing built-in item was not
    /// delivered (`ItemNotDelivered`).
    Withheld,
    /// Requires or awaits review (`Ask` without refusal, non-terminal approval
    /// lifecycle states).
    Asked,
    /// Unrecognized / error outcome.
    Error,
}

impl AuditEvent {
    /// Whether this row records an operator approval lifecycle transition
    /// rather than a direct tool-call policy verdict.
    pub fn is_approval_event(&self) -> bool {
        self.decision_source == "approvals"
            || self
                .final_action
                .get(..9)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("approval_"))
    }

    /// Canonical cross-surface classification distinguishing policy blocks
    /// from enclosing-item delivery cancellation (`ItemNotDelivered`).
    pub fn classify_outcome(&self) -> AuditOutcomeClassification {
        classify_audit_outcome(
            &self.final_action,
            &self.decision_source,
            self.enforced_outcome,
        )
    }

    /// True when policy or direct enforcement refused this call (never true
    /// solely because a sibling view caused `ItemNotDelivered`).
    pub fn was_blocked_by_policy(&self) -> bool {
        matches!(
            self.classify_outcome(),
            AuditOutcomeClassification::BlockedByPolicy
        )
    }

    /// True when policy did not deny this call, but the enclosing built-in item
    /// was not delivered (`EnforcedOutcome::ItemNotDelivered`).
    pub fn was_withheld(&self) -> bool {
        matches!(
            self.classify_outcome(),
            AuditOutcomeClassification::Withheld
        )
    }

    /// Canonical Audit Log & Audit Index bucket (`"blocked"`, `"flagged"`, or `"allowed"`).
    pub fn audit_action_bucket(&self) -> &'static str {
        match self.classify_outcome() {
            AuditOutcomeClassification::BlockedByPolicy => "blocked",
            AuditOutcomeClassification::Withheld | AuditOutcomeClassification::Asked => "flagged",
            AuditOutcomeClassification::Allowed | AuditOutcomeClassification::Error => {
                if !self.is_approval_event()
                    && self.heuristic_result.to_ascii_lowercase().contains("flag")
                {
                    "flagged"
                } else {
                    "allowed"
                }
            }
        }
    }

    /// True when the call did not run as proposed: a Deny/Block verdict, or a
    /// verdict that enforcement turned into a refusal or withheld delivery
    /// (see [`EnforcedOutcome`]).
    pub fn was_blocked(&self) -> bool {
        let action = self.final_action.trim_start().to_ascii_lowercase();
        action.starts_with("deny")
            || action.starts_with("block")
            || self.enforced_outcome.is_some_and(EnforcedOutcome::refused)
    }
}

/// Shared classification helper usable both from full [`AuditEvent`] structs
/// and lightweight replay projections without duplicating branch logic.
pub fn classify_audit_outcome(
    final_action: &str,
    decision_source: &str,
    enforced_outcome: Option<EnforcedOutcome>,
) -> AuditOutcomeClassification {
    let action = final_action.trim().to_ascii_lowercase();
    if decision_source == "approvals" || action.starts_with("approval_") {
        return match action.as_str() {
            "approval_approved"
            | "approval_approved_no_client"
            | "approval_superseded_by_client"
            | crate::approvals::APPROVAL_CONSUMED_ACTION => AuditOutcomeClassification::Allowed,
            "approval_denied" | crate::approvals::APPROVAL_CONSUMED_WITHHELD_ACTION => {
                AuditOutcomeClassification::BlockedByPolicy
            }
            _ if action.starts_with("allow") => AuditOutcomeClassification::Allowed,
            _ if action.starts_with("deny") || action.starts_with("block") => {
                AuditOutcomeClassification::BlockedByPolicy
            }
            _ => AuditOutcomeClassification::Asked,
        };
    }

    let directly_refused = matches!(
        enforced_outcome,
        Some(
            EnforcedOutcome::BlockedApprovalsOff
                | EnforcedOutcome::AskFoldedBuiltin
                | EnforcedOutcome::RemovedUnparsable
        )
    );
    if directly_refused || action.starts_with("deny") || action.starts_with("block") {
        AuditOutcomeClassification::BlockedByPolicy
    } else if matches!(enforced_outcome, Some(EnforcedOutcome::ItemNotDelivered)) {
        AuditOutcomeClassification::Withheld
    } else if action.starts_with("ask") {
        AuditOutcomeClassification::Asked
    } else if action.starts_with("allow") {
        AuditOutcomeClassification::Allowed
    } else if action.contains("deny") || action.contains("block") {
        AuditOutcomeClassification::BlockedByPolicy
    } else if action.contains("ask") {
        AuditOutcomeClassification::Asked
    } else {
        AuditOutcomeClassification::Error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tool_call_roundtrip() {
        let tc = ToolCall {
            provider: "openai".into(),
            call_id: "call_123".into(),
            name: "get_weather".into(),
            arguments: serde_json::json!({"city": "London"}),
            index: Some(0),
        };
        let json = serde_json::to_value(&tc).unwrap();
        let tc2: ToolCall = serde_json::from_value(json).unwrap();
        assert_eq!(tc.provider, tc2.provider);
        assert_eq!(tc.call_id, tc2.call_id);
        assert_eq!(tc.name, tc2.name);
    }

    #[test]
    fn test_judge_verdict_roundtrip() {
        let jv = JudgeVerdict {
            action: JudgeAction::Deny,
            confidence: 0.95,
            risk_level: RiskLevel::Critical,
            reasoning: "rm -rf / destroys system".into(),
            concerns: vec!["irreversible".into(), "system path".into()],
            suggestions: vec!["use safer command".into()],
            tier: "llm".into(),
            judge_model: Some("claude-sonnet-4".into()),
            verdict_floors: VerdictFloors::default(),
        };
        let json = serde_json::to_value(&jv).unwrap();
        let jv2: JudgeVerdict = serde_json::from_value(json).unwrap();
        assert_eq!(jv2.action, JudgeAction::Deny);
        assert_eq!(jv2.confidence, 0.95);
    }

    #[test]
    fn test_heuristic_verdict_serialization() {
        let block = HeuristicVerdict::Block("rm_rf_root".into());
        let json = serde_json::to_value(&block).unwrap();
        assert_eq!(json, serde_json::json!({"Block": "rm_rf_root"}));
    }

    #[test]
    fn discovery_snapshot_serde_is_lowercase_and_exposes_only_contract_fields() {
        for (wire, status) in [
            ("known", DiscoveryObservationStatus::Known),
            ("unknown", DiscoveryObservationStatus::Unknown),
            ("failed", DiscoveryObservationStatus::Failed),
            ("auth_failed", DiscoveryObservationStatus::AuthFailed),
            ("blocked", DiscoveryObservationStatus::Blocked),
        ] {
            assert_eq!(serde_json::to_value(&status).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<DiscoveryObservationStatus>(serde_json::json!(wire))
                    .unwrap(),
                status
            );
        }
        let snapshot = RouteProviderDiscoverySnapshot {
            route_key: "route".into(),
            binding_index: 1,
            provider_ref: "provider".into(),
            priority: 2,
            observation_status: DiscoveryObservationStatus::Known,
            numeric_limits: std::collections::HashMap::from([("context".into(), 128_000)]),
            capabilities: Some(serde_json::json!({"input": {"image": true}})),
        };
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["observation_status"], "known");
        let fields = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(
            fields,
            [
                "route_key",
                "binding_index",
                "provider_ref",
                "priority",
                "observation_status",
                "numeric_limits",
                "capabilities",
            ]
            .into_iter()
            .collect()
        );
        assert!(value.get("endpoint").is_none());
        assert!(value.get("auth").is_none());
        assert!(value.get("error").is_none());
    }

    #[test]
    fn test_evaluation_struct() {
        let eval = Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            tool_call: ToolCall {
                provider: "openai".into(),
                call_id: "c1".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command": "ls"}),
                index: None,
            },
            heuristic_verdict: HeuristicVerdict::Allow,
            judge_verdict: None,
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Allow,
            latency_ms: 5,
            risk_score: 0.1,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: None,
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            hard_protection: None,
            command_breakdown: None,
        };
        let json = serde_json::to_value(&eval).unwrap();
        assert_eq!(json["final_action"], serde_json::json!("Allow"));
        assert_eq!(json["risk_score"], serde_json::json!(0.1));
    }

    #[test]
    fn delivery_is_absent_unless_set_and_round_trips() {
        let event = AuditEvent {
            final_action: "Allow".into(),
            ..Default::default()
        };
        let json = serde_json::to_value(&event).unwrap();
        assert!(
            json.get("delivery").is_none(),
            "complete calls keep the old form"
        );
        let salvaged = AuditEvent {
            delivery: Some(CallDelivery::SalvagedAtStreamEnd),
            ..event
        };
        let json = serde_json::to_value(&salvaged).unwrap();
        assert_eq!(json["delivery"], "salvaged_at_stream_end");
        assert_eq!(
            json["final_action"], "Allow",
            "the verdict is not rewritten"
        );
        let back: AuditEvent = serde_json::from_value(json).unwrap();
        assert_eq!(back.delivery, Some(CallDelivery::SalvagedAtStreamEnd));
        // An event serialized without the key (written before the field existed) parses.
        let mut old = serde_json::to_value(AuditEvent::default()).unwrap();
        old.as_object_mut().unwrap().remove("delivery");
        let old: AuditEvent = serde_json::from_value(old).unwrap();
        assert!(old.delivery.is_none());
        assert_eq!(
            CallDelivery::SalvagedAtStreamEnd.label(),
            "Stream ended before this call completed"
        );
    }

    /// Rollback read (review #22826): a row with the P1 block-notice mark must
    /// still parse under the live base's reader (`57292cbc0`), whose
    /// `CallDelivery` has only `SalvagedAtStreamEnd` and whose `AuditEvent`
    /// does not deny unknown fields. The mirror copies that base enum
    /// verbatim; a row the old reader could not parse would be skipped on
    /// hydration and counted as malformed.
    #[test]
    fn a_block_notice_row_parses_under_the_previous_reader() {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum BaseCallDelivery {
            SalvagedAtStreamEnd,
        }
        #[derive(Deserialize)]
        struct BaseReader {
            #[serde(default)]
            delivery: Option<BaseCallDelivery>,
            event_id: Uuid,
            final_action: String,
        }
        let marked = AuditEvent {
            final_action: "allow".into(),
            block_notice_in_response: true,
            ..AuditEvent::default()
        };
        let bytes = serde_json::to_vec(&marked).unwrap();
        let old: BaseReader = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(old.delivery, None);
        assert_eq!(old.event_id, marked.event_id);
        assert_eq!(old.final_action, "allow");
        let back: AuditEvent = serde_json::from_slice(&bytes).unwrap();
        assert!(back.block_notice_in_response);
        // With both marks, the old reader still parses the delivery it knows.
        let both = AuditEvent {
            delivery: Some(CallDelivery::SalvagedAtStreamEnd),
            block_notice_in_response: true,
            ..AuditEvent::default()
        };
        let old: BaseReader = serde_json::from_slice(&serde_json::to_vec(&both).unwrap()).unwrap();
        assert_eq!(old.delivery, Some(BaseCallDelivery::SalvagedAtStreamEnd));
        // Unset, the field is absent: unmarked rows keep their bytes.
        let plain = serde_json::to_value(AuditEvent::default()).unwrap();
        assert!(plain.get("block_notice_in_response").is_none());
    }

    #[test]
    fn enforced_outcome_is_absent_unless_set_and_round_trips() {
        let event = AuditEvent {
            final_action: "Ask".into(),
            ..Default::default()
        };
        let json = serde_json::to_value(&event).unwrap();
        assert!(json.get("enforced_outcome").is_none());
        assert!(!event.was_blocked());

        let blocked = AuditEvent {
            enforced_outcome: Some(EnforcedOutcome::BlockedApprovalsOff),
            ..event
        };
        let json = serde_json::to_value(&blocked).unwrap();
        assert_eq!(json["enforced_outcome"], "blocked_approvals_off");
        assert_eq!(json["final_action"], "Ask");
        let back: AuditEvent = serde_json::from_value(json).unwrap();
        assert_eq!(
            back.enforced_outcome,
            Some(EnforcedOutcome::BlockedApprovalsOff)
        );
        assert!(back.was_blocked());
        assert_eq!(
            EnforcedOutcome::BlockedApprovalsOff.label(),
            "ask → blocked (approvals off)"
        );
    }

    #[test]
    fn built_in_item_outcomes_round_trip_and_count_as_refusals() {
        for (outcome, wire, refused) in [
            (
                EnforcedOutcome::RemovedUnparsable,
                "removed_unparsable",
                true,
            ),
            (
                EnforcedOutcome::ItemNotDelivered,
                "item_not_delivered",
                true,
            ),
            (
                EnforcedOutcome::AskFoldedBuiltin,
                "ask_folded_builtin",
                true,
            ),
            (
                EnforcedOutcome::PendingItemApproval,
                "pending_item_approval",
                false,
            ),
        ] {
            // An Allow row stamped with the item outcome: the stamp alone
            // decides whether the row counts as refused.
            let event = AuditEvent {
                final_action: "Allow".into(),
                enforced_outcome: Some(outcome),
                ..Default::default()
            };
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["enforced_outcome"], wire);
            let back: AuditEvent = serde_json::from_value(json).unwrap();
            assert_eq!(back.enforced_outcome, Some(outcome));
            assert_eq!(back.was_blocked(), refused, "{wire}");
            assert_eq!(outcome.refused(), refused, "{wire}");
            assert!(!outcome.label().is_empty(), "{wire}");
            assert!(outcome.explanation().ends_with('.'), "{wire}");
        }
        assert!(EnforcedOutcome::BlockedApprovalsOff.refused());
        assert_eq!(
            EnforcedOutcome::BlockedApprovalsOff.explanation(),
            "The call was refused because the approval flow is not active."
        );
    }

    #[test]
    fn was_blocked_follows_verdicts_without_an_enforced_outcome() {
        for (action, blocked) in [
            ("Deny (rm_rf_root)", true),
            ("deny", true),
            ("Block", true),
            ("Allow", false),
            ("Ask", false),
            ("approval_pending", false),
        ] {
            let event = AuditEvent {
                final_action: action.into(),
                ..Default::default()
            };
            assert_eq!(event.was_blocked(), blocked, "{action}");
        }
    }

    #[test]
    fn events_without_enforced_outcome_keep_their_serialized_form() {
        // An event as written before the field existed: re-serializing it must
        // reproduce the same JSON object, so its hash-chain input is unchanged.
        let old = serde_json::json!({
            "timestamp": "2026-09-30T20:33:10.614927588+00:00",
            "event_id": "746f1a02-d7b2-4aa8-b63b-09aabd64a359",
            "session_id": "s",
            "provider": "hook:claude-code",
            "model": "hook:claude-code",
            "tool_name": "Bash",
            "tool_args_redacted": {"command": "echo hi"},
            "args_hash": 1,
            "heuristic_result": "flag:fixture",
            "final_action": "Ask",
            "risk_level": "medium",
            "latency_ms": 3
        });
        let event: AuditEvent = serde_json::from_value(old.clone()).unwrap();
        assert!(event.enforced_outcome.is_none());
        let again = serde_json::to_value(&event).unwrap();
        assert!(again.get("enforced_outcome").is_none());
        for (key, value) in old.as_object().unwrap() {
            assert_eq!(&again[key], value, "{key}");
        }
    }

    /// Manual check over a real audit log written before `enforced_outcome`
    /// existed: `MW_PRE_FIELD_AUDIT_JSONL=<file> cargo test -p mw-core --lib
    /// -- --ignored real_pre_field_events_round_trip`.
    #[test]
    #[ignore = "reads an operator audit log named by MW_PRE_FIELD_AUDIT_JSONL"]
    fn real_pre_field_events_round_trip_byte_identically() {
        let path = std::env::var("MW_PRE_FIELD_AUDIT_JSONL").expect("MW_PRE_FIELD_AUDIT_JSONL");
        let text = std::fs::read_to_string(path).unwrap();
        let mut checked = 0;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let original: serde_json::Value = serde_json::from_str(line).unwrap();
            let event: AuditEvent = serde_json::from_value(original.clone()).unwrap();
            assert!(event.enforced_outcome.is_none());
            assert_eq!(serde_json::to_value(&event).unwrap(), original);
            checked += 1;
        }
        assert!(checked > 0);
        println!("round-tripped {checked} pre-field audit events unchanged");
    }

    fn capacity_event() -> AuditEvent {
        AuditEvent {
            session_id: "capacity-session".into(),
            tool_name: "bash".into(),
            final_action: "Deny ([Judge capacity full] fixture)".into(),
            judge_skip_reason: Some(LICENSE_CAPACITY_TIMEOUT.into()),
            license_queue_wait_ms: Some(165_000),
            license_capacity_outcome: Some(LicenseCapacityOutcome::Timeout),
            admission_wait_ms: Some(12),
            ..Default::default()
        }
    }

    #[test]
    fn capacity_fields_survive_redaction_and_old_reader() {
        let redacted =
            crate::redaction::redact_audit_event(&capacity_event(), &["password".to_string()]);
        assert_eq!(redacted.license_queue_wait_ms, Some(165_000));
        assert_eq!(
            redacted.license_capacity_outcome,
            Some(LicenseCapacityOutcome::Timeout)
        );
        assert_eq!(redacted.admission_wait_ms, Some(12));
        assert_eq!(
            redacted.judge_skip_reason.as_deref(),
            Some(LICENSE_CAPACITY_TIMEOUT)
        );

        let json = serde_json::to_value(&redacted).unwrap();
        assert_eq!(json["license_capacity_outcome"], "timeout");
        assert_eq!(json["license_queue_wait_ms"], 165_000);
        assert_eq!(json["admission_wait_ms"], 12);

        // A reader that predates the fields: the row with them removed (what
        // the previous binary keeps) and the row with an unknown future field
        // both parse; nothing rejects unknown keys.
        let mut old = json.clone();
        for key in [
            "license_capacity_outcome",
            "license_queue_wait_ms",
            "admission_wait_ms",
        ] {
            old.as_object_mut().unwrap().remove(key);
        }
        let old: AuditEvent = serde_json::from_value(old).unwrap();
        assert!(old.license_capacity_outcome.is_none());
        assert!(old.license_queue_wait_ms.is_none());
        assert!(old.admission_wait_ms.is_none());
        let mut future = json;
        future["license_capacity_future_field"] = serde_json::json!(1);
        let parsed: AuditEvent = serde_json::from_value(future).unwrap();
        assert_eq!(parsed.license_queue_wait_ms, Some(165_000));

        // The Evaluation carrier is optional too.
        let evaluation: Evaluation = serde_json::from_value(serde_json::json!({
            "tool_call": {"provider": "openai", "call_id": "c", "name": "bash",
                          "arguments": {}, "index": null},
            "heuristic_verdict": "Allow",
            "judge_verdict": null,
            "final_action": "Allow",
            "latency_ms": 1,
            "risk_score": 0.0
        }))
        .unwrap();
        assert!(evaluation.judge_capacity.is_none());
        assert!(
            serde_json::to_value(&evaluation)
                .unwrap()
                .get("judge_capacity")
                .is_none()
        );
    }

    #[test]
    fn rows_without_capacity_fields_keep_their_chain_digest() {
        let old = serde_json::to_value(AuditEvent {
            timestamp: "2026-10-11T12:00:00+00:00".into(),
            session_id: "s".into(),
            provider: "hook:claude-code".into(),
            model: "hook:claude-code".into(),
            tool_name: "Bash".into(),
            tool_args_redacted: serde_json::json!({"command": "echo hi"}),
            heuristic_result: "flag:fixture".into(),
            final_action: "Allow".into(),
            risk_level: "medium".into(),
            latency_ms: 3,
            ..Default::default()
        })
        .unwrap();
        for key in [
            "license_capacity_outcome",
            "license_queue_wait_ms",
            "admission_wait_ms",
        ] {
            assert!(old.get(key).is_none(), "{key}");
        }
        let entry = crate::audit_chain::ChainedAuditEntry::from_parts_for_test(
            1,
            "chain".into(),
            "0".repeat(64),
            "2026-10-11T12:00:00Z".into(),
            old.clone(),
            None,
        );
        let event: AuditEvent = serde_json::from_value(old).unwrap();
        assert!(entry.matches_event(&event));
        assert!(!entry.canonical_entry_string().contains("license_capacity"));

        let waited = AuditEvent {
            license_queue_wait_ms: Some(1),
            ..event
        };
        assert!(!entry.matches_event(&waited));
    }

    #[test]
    fn capacity_guard_outcomes_are_strike_neutral_unless_a_chain_matched() {
        let evaluation = |skip: Option<&str>| Evaluation {
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            tool_call: ToolCall {
                provider: "openai".into(),
                call_id: "c".into(),
                name: "bash".into(),
                arguments: serde_json::json!({}),
                index: None,
            },
            heuristic_verdict: HeuristicVerdict::Flag("fixture".into()),
            judge_verdict: None,
            judge_intentionally_skipped: false,
            chain_match: None,
            final_action: FinalAction::Deny("fixture".into()),
            latency_ms: 0,
            risk_score: 0.8,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: skip.map(str::to_string),
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            hard_protection: None,
            command_breakdown: None,
        };
        for reason in CAPACITY_GUARD_SKIP_REASONS {
            assert!(
                evaluation(Some(reason)).is_denial_strike_neutral(),
                "{reason}"
            );
        }
        // Antinomy #002 Bug #8 / BUG-019-08: pure external judge-outage denials
        // are strike-neutral so temporary outages never ban benign sessions.
        assert!(evaluation(Some(JUDGE_UNAVAILABLE)).is_denial_strike_neutral());
        assert!(evaluation(Some(JUDGE_UNAVAILABLE_SKIP_REASON)).is_denial_strike_neutral());
        assert!(!evaluation(Some(JUDGE_UNAVAILABLE)).judge_stopped_by_capacity_guard());
        let mut ext_denied = evaluation(Some(JUDGE_UNAVAILABLE));
        ext_denied.extension_tightened_by = Some("policy-ext".into());
        assert!(
            !ext_denied.is_denial_strike_neutral(),
            "extension-tightened denials keep ordinary strike accounting"
        );
        for reason in [None, Some("unjudged_flag_action")] {
            assert!(!evaluation(reason).is_denial_strike_neutral(), "{reason:?}");
            assert!(!evaluation(reason).judge_stopped_by_capacity_guard());
        }
        let mut chained = evaluation(Some(LICENSE_CAPACITY_EXHAUSTED));
        chained.chain_match = Some(crate::tool_chains::ToolChainMatch {
            pattern_name: "fixture".into(),
            matched_categories: Vec::new(),
            matched_indices: Vec::new(),
            terminal_call_id: "c".into(),
            session_latched: false,
            enforced: true,
            network_evidence: None,
            prior_call_ids: Vec::new(),
            prior_call_summaries: Vec::new(),
        });
        assert!(chained.judge_stopped_by_capacity_guard());
        assert!(!chained.is_denial_strike_neutral());
        chained.chain_match.as_mut().unwrap().enforced = false;
        assert!(
            chained.is_denial_strike_neutral(),
            "an observed-only match did not cause the refusal"
        );
    }

    /// Deterministic seeded property test (`SplitMix64`, `< 100ms`, `BUG-019-08`):
    /// Pure `JUDGE_UNAVAILABLE_SKIP_REASON` and capacity-guard infrastructure
    /// denial sequences of arbitrary length must NEVER trip `SessionDenialTracker`
    /// lockout, whereas genuine policy/chain denials lock deterministically at
    /// `max_denials_per_session`.
    #[test]
    fn prop_infra_strike_neutrality_and_session_lockout_immunity() {
        use crate::session_tracker::SessionDenialTracker;

        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
            fn gen_range(&mut self, n: usize) -> usize {
                (self.next_u64() as usize) % n
            }
            fn gen_bool(&mut self) -> bool {
                (self.next_u64() & 1) == 1
            }
        }

        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| {
                v.strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .or_else(|| v.parse().ok())
            })
            .unwrap_or(0xA019_0008);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(240);
        let mut rng = SplitMix64(seed);

        let make_eval = |skip: Option<&str>, chained: bool| Evaluation {
            tool_call: ToolCall {
                provider: "openai".into(),
                call_id: "prop-strike".into(),
                name: "bash".into(),
                arguments: serde_json::json!({}),
                index: None,
            },
            heuristic_verdict: HeuristicVerdict::Flag("prop".into()),
            judge_verdict: None,
            judge_intentionally_skipped: false,
            chain_match: chained.then(|| crate::tool_chains::ToolChainMatch {
                pattern_name: "prop-chain".into(),
                matched_categories: Vec::new(),
                matched_indices: Vec::new(),
                terminal_call_id: "prop-strike".into(),
                session_latched: false,
                enforced: true,
                network_evidence: None,
                prior_call_ids: Vec::new(),
                prior_call_summaries: Vec::new(),
            }),
            final_action: FinalAction::Deny("denied".into()),
            latency_ms: 0,
            risk_score: 0.9,
            wire_format: String::new(),
            upstream_provider_name: String::new(),
            upstream_model: String::new(),
            route_model: String::new(),
            judge_provider_name: None,
            judge_model: None,
            judge_attempt_count: 0,
            self_consistency_attempt_count: 0,
            judge_latency_ms: None,
            judge_timeout_ms: None,
            judge_provider_count: None,
            judge_routing_reason: None,
            judge_skip_reason: skip.map(str::to_string),
            judge_prompt_digest: None,
            judge_verdict_source: None,
            judge_capacity: None,
            extension_annotations: Vec::new(),
            extension_tightened_by: None,
            repeat_floor: None,
            allocation_decision: None,
            judge_observation: None,
            hard_protection: None,
            command_breakdown: None,
        };

        for case_idx in 0..cases {
            let max_denials = 2 + (rng.gen_range(4) as u32);
            let infra_only = SessionDenialTracker::default();
            let mixed = SessionDenialTracker::default();
            let sess = format!("prop-sess-{case_idx}");
            let steps = 5 + rng.gen_range(20);
            let mut genuine_strikes = 0u32;

            for s in 0..steps {
                let skip = if rng.gen_bool() {
                    Some(JUDGE_UNAVAILABLE_SKIP_REASON)
                } else {
                    Some(
                        CAPACITY_GUARD_SKIP_REASONS
                            [rng.gen_range(CAPACITY_GUARD_SKIP_REASONS.len())],
                    )
                };
                let infra_eval = make_eval(skip, false);
                assert!(
                    infra_eval.is_denial_strike_neutral(),
                    "SEED={seed:#x} case={case_idx} step={s} infra skip={skip:?} must be strike-neutral"
                );
                let turn_id = format!("t-{s}");
                if !infra_eval.is_denial_strike_neutral() {
                    infra_only.record_denial(&sess, Some(&turn_id), max_denials, true);
                }
                assert!(
                    !infra_only.is_dropped(&sess, true),
                    "SEED={seed:#x} case={case_idx} pure infra outage locked session"
                );

                // Interleave genuine policy denials (some chained, some non-neutral judge Deny).
                let is_genuine = rng.gen_range(4) == 0;
                let eval = if is_genuine {
                    let chained = rng.gen_bool();
                    make_eval(None, chained)
                } else {
                    infra_eval
                };
                if !eval.is_denial_strike_neutral() {
                    genuine_strikes += 1;
                    mixed.record_denial(&sess, Some(&turn_id), max_denials, true);
                }
                assert_eq!(
                    mixed.is_dropped(&sess, true),
                    genuine_strikes >= max_denials,
                    "SEED={seed:#x} case={case_idx} lockout mismatch: strikes={genuine_strikes} max={max_denials}"
                );
            }
        }
    }
}
