//! Human-approval decision registry (moat-expansion Part II Waves 11-12).
//!
//! One registry, two transports, one decision path:
//! - **Held** entries back the in-band streaming hold (the stream parks on the
//!   returned `oneshot::Receiver` while format-native pings keep the client
//!   alive) and are visible on the dashboard pending list.
//! - **Queued** entries (org mode, buffered/WS fallback, excess-concurrency
//!   degradation) surface only on the dashboard; approving one grants a
//!   consume-once pre-approval keyed `(session_id, call_digest)` so the
//!   next identical retry passes, and only that call.
//!
//! Every token is a per-call UUIDv4 bound 1:1 to one pending decision (never
//! derivable from argument hashes). Terminal transitions are CAS first-wins:
//! the first of {approve, deny, expiry, reload-sweep, kill-switch-sweep,
//! disabled-drain} resolves the entry; losers get the tombstone recording the
//! ATTEMPTED transition (approve-lost-to-expiry reads "expired"). Tombstones
//! are swept on the audit-retention clock, distinct from the per-entry TTL.
//!
//! Decision tasks are spawned per entry and own nothing but the registry
//! handle, so a client abort mid-hold (receiver dropped) can never strand a
//! decision: an approve whose receiver is gone records
//! `approval_approved_no_client`, and TTL expiry always lands.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Persisted Tier-1 store for active queued consume-once pre-approval grants.
pub const APPROVALS_GRANTS_FILE: &str = "approvals-grants.json";
/// Local 0600 HMAC-SHA256 key authenticating [`APPROVALS_GRANTS_FILE`] (R20-M-04).
pub const APPROVALS_GRANTS_KEY_FILE: &str = "approvals-grants.key";
/// Hard upper bound on persisted grant lifetime (7 days, R20-L-05).
const MAX_PERSISTED_GRANT_LIFETIME_SECS: i64 = 7 * 24 * 3600;
/// Default cap on total retained entries (live + tombstones) in `DecisionRegistry`.
pub const DEFAULT_MAX_ENTRIES: usize = 8_192;
/// Default cap on active consume-once pre-approval grants in `DecisionRegistry`.
pub const DEFAULT_MAX_PRE_APPROVALS: usize = 4_096;
/// Default bounded TTL (seconds) for direct programmatic pre-approval grants.
pub const DEFAULT_DIRECT_GRANT_TTL_SECS: i64 = 300;
/// Maximum single sleep horizon for the deadline wheel (1 year) so `Instant + Duration` never overflows.
const MAX_DEADLINE_SLEEP_SECS: u64 = 365 * 24 * 3600;
/// Default cap on tracked per-session approval ceiling entries in memory (LRU evicted).
pub const DEFAULT_MAX_SESSION_CEILINGS: usize = 4_096;
/// Sliding-window horizon in seconds for `max_asks_per_session_per_minute`.
pub const ASK_CEILING_WINDOW_SECS: i64 = 60;
const MAX_ASK_WINDOW_TIMESTAMPS: usize = 4_096;

/// Machine-readable reason when a per-session approval ceiling trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCeilingReason {
    ApprovalCeilingReached,
    AskRateCeilingReached,
}

impl ApprovalCeilingReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovalCeilingReached => "approval_ceiling_reached",
            Self::AskRateCeilingReached => "ask_rate_ceiling_reached",
        }
    }
}

/// Snapshot of one session's approval ceiling & rolling 60s ask rate counters.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SessionCeilingStatus {
    pub session_id: String,
    pub session_label: String,
    pub granted_approvals: u32,
    pub asks_in_last_minute: u32,
    pub max_approvals_per_session: u32,
    pub max_asks_per_session_per_minute: u32,
    pub approval_ceiling_reached: bool,
    pub ask_rate_ceiling_reached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<ApprovalCeilingReason>,
    pub last_updated_at: i64,
}

/// Fail-closed violation returned before queuing or asking when a session hits
/// `max_approvals_per_session` or `max_asks_per_session_per_minute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCeilingViolation {
    pub reason: ApprovalCeilingReason,
    pub session_id: String,
    pub session_label: String,
    pub granted_approvals: u32,
    pub max_approvals_per_session: u32,
    pub asks_in_last_minute: u32,
    pub max_asks_per_session_per_minute: u32,
    pub message: String,
}

use serde_json::Value;
use uuid::Uuid;

use crate::types::AuditEvent;

/// Stable per-call argument hash for the consume-once pre-approval cache.
/// FNV-1a over the canonical JSON — deterministic across retry requests.
pub fn ask_args_hash(args: &Value) -> u64 {
    let canonical = args.to_string();
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in canonical.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// The same JSON with every object's keys sorted, recursively. Two argument
/// objects that differ only in key order canonicalize identically.
pub fn canonical_args(args: &Value) -> Value {
    match args {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|key| (key.clone(), canonical_args(&map[key])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_args).collect()),
        other => other.clone(),
    }
}

/// [`ask_args_hash`] over [`canonical_args`]: independent of key order, for
/// clients that may send the same call with its keys in another order (a
/// Claude Code PermissionRequest and the identical retry of a queued call).
pub fn canonical_args_hash(args: &Value) -> u64 {
    ask_args_hash(&canonical_args(args))
}

/// The digest that binds an approval to one exact call: SHA-256 of the
/// canonical JSON `[tool_name, canonical_args(arguments)]`. Consume-once
/// pre-approvals are keyed on it, so approving one call never lets a
/// different call through, whichever 64-bit [`ask_args_hash`] it has (an
/// FNV-1a, whose collisions can be built on purpose).
pub type CallDigest = [u8; 32];

/// [`CallDigest`] of one call.
pub fn call_digest(tool_name: &str, arguments: &Value) -> CallDigest {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::json!([tool_name, canonical_args(arguments)]);
    Sha256::digest(canonical.to_string().as_bytes()).into()
}

/// [`call_digest`] of a call as its retry repeats it: a `Bash` call's
/// `description` is left out, because the model rewords it on a retry. The
/// Claude Code pre-approvals and the repeat floor both key on it, so a
/// reworded description is the same call to both (review #16503).
pub fn retry_digest(tool_name: &str, arguments: &Value) -> CallDigest {
    if tool_name == "Bash"
        && let Some(map) = arguments.as_object()
        && map.contains_key("description")
    {
        let mut input = map.clone();
        input.remove("description");
        return call_digest(tool_name, &Value::Object(input));
    }
    call_digest(tool_name, arguments)
}

/// The requesting client's facts, read from the request itself (U10): what an
/// approval is bound to when the request has no explicit session id, and what
/// the card can name. Every value is one line; empty when the request has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestClient {
    /// The client's label (`x-modelwarden-client`), else the client the
    /// User-Agent names, else the User-Agent's first product token.
    pub client: String,
    /// The User-Agent, at most 200 characters.
    pub user_agent: String,
    /// The working folder the client states (its header, else its
    /// instructions).
    pub cwd: String,
}

impl RequestClient {
    pub fn is_empty(&self) -> bool {
        self.client.is_empty() && self.user_agent.is_empty() && self.cwd.is_empty()
    }
}

/// The request fields that may name a sessionless request's identity, in the
/// order they are tried (review #22965, #22975; review #22943): the
/// Messages `metadata.user_id`, then `prompt_cache_key`, `safety_identifier`
/// and `user`. An explicit session id comes before all of them
/// ([`ApprovalScope::Explicit`]). Each is a protocol field, read the same way
/// for every client; none is parsed.
pub const PROTOCOL_IDENTITY_FIELDS: &[(&str, &[&str])] = &[
    ("metadata.user_id", &["metadata", "user_id"]),
    ("prompt_cache_key", &["prompt_cache_key"]),
    ("safety_identifier", &["safety_identifier"]),
    ("user", &["user"]),
];

/// The longest identity value used, in bytes; a longer one is not used.
pub const MAX_PROTOCOL_IDENTITY_BYTES: usize = 1024;

/// A sessionless request's protocol identity: a SHA-256 of a domain, the
/// field's name and its whole value, which is opaque (never parsed, never
/// logged, shown or stored). It scopes a grant; it authenticates no one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProtocolIdentity([u8; 32]);

impl std::fmt::Debug for ProtocolIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtocolIdentity(..)")
    }
}

/// The identity of a request with no explicit session id: the first field of
/// [`PROTOCOL_IDENTITY_FIELDS`] the body carries (present and not null)
/// decides. A string of 1 to [`MAX_PROTOCOL_IDENTITY_BYTES`] bytes is hashed
/// whole; anything else in that first field (another type, empty, too long)
/// gives no identity, so the request stays unbound and parks.
pub fn protocol_identity(body: &Value) -> Option<ProtocolIdentity> {
    use sha2::{Digest, Sha256};
    for (name, path) in PROTOCOL_IDENTITY_FIELDS {
        let Some(value) = path
            .iter()
            .try_fold(body, |value, key| value.get(*key))
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        let text = value
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= MAX_PROTOCOL_IDENTITY_BYTES)?;
        let mut hasher = Sha256::new();
        hasher.update(b"mw-approval-protocol-identity/v1\0");
        hasher.update(name.as_bytes());
        hasher.update([0]);
        hasher.update(text.as_bytes());
        return Some(ProtocolIdentity(hasher.finalize().into()));
    }
    None
}

/// Whose a grant is (U10, review #22677 condition 4; review #22965). A
/// request with no explicit session id is keyed `model:{model}`, a key every
/// client on that model shares, so its approval is also bound to the
/// request's protocol identity ([`protocol_identity`]) and its stated folder.
/// Client facts alone (label, User-Agent, folder) never bind: two ordinary
/// clients share them.
///
/// Documented behaviour (review #22965): two sessions that send the same
/// identity value, in the same folder, share a grant for the byte-identical
/// call; one of them consumes it and the other is asked again. Nothing runs
/// that the operator did not approve for that exact call in that folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ApprovalScope {
    /// An explicit session id with neither protocol identity nor client cwd.
    #[default]
    Explicit,
    /// An explicit session id additionally bound to the requesting client's
    /// stated folder and/or protocol identity when present (Antinomy #012 Bug 14).
    ExplicitBound {
        identity: Option<ProtocolIdentity>,
        cwd: String,
    },
    /// No explicit session id, but a protocol identity: the grant is also
    /// keyed by it and the stated folder.
    Bound {
        identity: ProtocolIdentity,
        cwd: String,
    },
    /// No explicit session id and no protocol identity: nothing tells two
    /// sessions apart, so a held call never ends the turn here (`held_call`
    /// acts as `continue`).
    Unbound,
}

impl ApprovalScope {
    /// The scope of a request: `ExplicitBound` when it names its session and
    /// carries a protocol identity or stated folder, `Explicit` when it names
    /// its session with neither, else `Bound` by its protocol identity (with
    /// `client`'s stated folder), else `Unbound`.
    pub fn for_request(
        explicit: bool,
        identity: Option<ProtocolIdentity>,
        client: &RequestClient,
    ) -> Self {
        match (explicit, identity) {
            (true, identity) if identity.is_some() || !client.cwd.is_empty() => {
                Self::ExplicitBound {
                    identity,
                    cwd: client.cwd.clone(),
                }
            }
            (true, _) => Self::Explicit,
            (false, Some(identity)) => Self::Bound {
                identity,
                cwd: client.cwd.clone(),
            },
            (false, None) => Self::Unbound,
        }
    }

    /// The digest a card is registered and its grant is taken under: the
    /// call's own, or for a bound scope the call's bound to the identity and
    /// the folder.
    pub fn bind(&self, call_digest: CallDigest) -> CallDigest {
        use sha2::{Digest, Sha256};
        match self {
            Self::Explicit | Self::Unbound => call_digest,
            Self::Bound { identity, cwd } => {
                let mut hasher = Sha256::new();
                hasher.update(b"mw-approval-binding/v2\0");
                hasher.update(call_digest);
                hasher.update(identity.0);
                hasher.update((cwd.len() as u64).to_be_bytes());
                hasher.update(cwd.as_bytes());
                hasher.finalize().into()
            }
            Self::ExplicitBound { identity, cwd } => {
                let mut hasher = Sha256::new();
                hasher.update(b"mw-approval-explicit-binding/v1\0");
                hasher.update(call_digest);
                match identity {
                    Some(id) => {
                        hasher.update([1u8]);
                        hasher.update(id.0);
                    }
                    None => hasher.update([0u8]),
                }
                hasher.update((cwd.len() as u64).to_be_bytes());
                hasher.update(cwd.as_bytes());
                hasher.finalize().into()
            }
        }
    }

    /// False only for [`Self::Unbound`]: a held call may end the turn when its
    /// grant can be told apart from another client's.
    pub fn can_end_turn(&self) -> bool {
        !matches!(self, Self::Unbound)
    }
}

/// Which hold budget an entry counts against. Streams and Codex hooks share
/// `approvals.max_concurrent_holds`; Claude Code PermissionRequest holds have
/// their own budget (owner decision D9), so a few waiting Claude Code dialogs
/// never take the slots a stream needs.
/// A consume-once pre-approval: the approved call's tool and, for an
/// operator's decision, the approval's pending audit event (never its token,
/// which is a capability the audit store does not expose).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreApprovalGrant {
    pub tool_name: String,
    pub pending_event_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldClass {
    Shared,
    ClaudeCode,
}

impl HoldClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::ClaudeCode => "claude_code",
        }
    }
}

/// Redacted actor attribution recorded on delegated/external approval decisions.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DecisionAttribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
}

impl DecisionAttribution {
    /// Sanitize and redact every field (single-line, bounded, default secret
    /// redaction). Returns `None` when all fields are empty.
    pub fn sanitized(&self) -> Option<Self> {
        let out = Self {
            actor_principal: self
                .actor_principal
                .as_deref()
                .map(|s| sanitize_bounded_text(s, 128))
                .filter(|s| !s.is_empty()),
            actor_session_id: self
                .actor_session_id
                .as_deref()
                .map(|s| sanitize_bounded_text(s, 128))
                .filter(|s| !s.is_empty()),
            rationale: self
                .rationale
                .as_deref()
                .map(|s| sanitize_bounded_text(s, 500))
                .filter(|s| !s.is_empty()),
        };
        (out.actor_principal.is_some() || out.actor_session_id.is_some() || out.rationale.is_some())
            .then_some(out)
    }
}

/// Read-only metadata snapshot for a registered approval token used to validate
/// signed extension callbacks before mutating the replay cache or registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackTargetInfo {
    pub class: HoldClass,
    pub tool_name: String,
    pub state: PendingState,
    pub is_live: bool,
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub terminal_id: Option<String>,
    pub risk_level: Option<String>,
    pub rule_id: Option<String>,
    pub verdict_source: Option<String>,
    pub floored: bool,
    pub project_root: Option<String>,
    pub cwd: Option<String>,
    pub target_paths: Vec<String>,
    pub waiter_closed: bool,
}

/// Operator decision submitted through the decision API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorDecision {
    Approve,
    Deny,
}

/// Who made a decision: a trusted in-process surface, never supplied by
/// tool-call input. One type for the audit source and for the proof an
/// approval needs (approval-deciders.md r3 D1, Oracle M4; review #16474).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    /// A signed-in dashboard session with password protection on.
    ProtectedSession,
    /// The desktop card this proxy created (set by [`DecisionRegistry::desktop_decide`]).
    Desktop,
    /// A bearer: the admin token, the management API, the Codex MCP tool.
    /// The unattributed [`DecisionRegistry::decide`] and
    /// [`DecisionRegistry::operator_decide`] mean this.
    Bearer,
    /// A signed-in session on a dashboard without password protection.
    LegacySession,
    /// A signed callback from an out-of-process `approval_notifier` extension
    /// (`POST /v1/extensions/approvals/{token}/decision`). Never an operator
    /// surface for the repeat floor and never resolves queued entries (`M2`).
    Extension,
    /// A signed, distinct-actor delegated supervisor/coordinator decision from
    /// an opt-in `approval_notifier` hook with `require_distinct_actor_session`.
    /// Never an operator surface for the repeat floor and never resolves queued
    /// entries (`M2`) or `HoldClass::ClaudeCode` holds (`D5`).
    CoordinatorDelegated,
}

impl DecisionSource {
    /// The audit row's `decision_source`. Every dashboard source stays
    /// `approvals` until the approval-deciders change names them (its D4).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedSession | Self::Bearer | Self::LegacySession => "approvals",
            Self::Desktop => "desktop",
            Self::Extension => "extension",
            Self::CoordinatorDelegated => "coordinator_delegated",
        }
    }

    /// An operator surface for the repeat floor (judge-repeat-floor.md r5
    /// F2, review #16461 (3), #16467): a protected dashboard session or the
    /// desktop card, never a bearer, a legacy login, an extension callback,
    /// a delegated coordinator, or a client prompt.
    fn is_operator_surface(self) -> bool {
        matches!(self, Self::ProtectedSession | Self::Desktop)
    }
}

/// Non-blocking lifecycle event emitted by [`DecisionRegistry`] for external
/// `approval_notifier` extensions.
#[derive(Debug, Clone)]
pub enum ApprovalLifecycleEvent {
    /// A new pending approval card was registered.
    Pending(Box<PendingApprovalView>),
    /// A pending approval card reached a terminal resolution.
    Resolved {
        view: Box<PendingApprovalView>,
        status: TerminalStatus,
        decision_source: Option<String>,
        attribution: Option<DecisionAttribution>,
    },
}

/// Told about approvals that end a repeat floor entry (judge-repeat-floor.md
/// r5 F2). Called after the registry's lock is released, never under it.
pub trait ApprovalObserver: Send + Sync {
    /// An operator surface approved this exact call (Hold or Queue).
    fn operator_approved(&self, session_id: &str, call_digest: CallDigest);
    /// A Queue grant for this exact call was consumed by its retry.
    fn pre_approval_consumed(&self, session_id: &str, call_digest: CallDigest);
}

/// A floored registration refused because a card for the same
/// `(session, call digest)` is still pending (judge-repeat-floor.md F2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingRepeat {
    pub pending_event_id: Uuid,
}

/// A floor entry's key: the scope and call digest the repeat floor recorded
/// the call under (judge-repeat-floor.md r7).
pub type FloorKey = (String, CallDigest);

/// The repeat floor's terms for one card (judge-repeat-floor.md F2, r7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FloorTerms {
    /// An earlier identical call was judged Ask or Deny: the card refuses a
    /// pending twin and always expires to Deny.
    pub floored: bool,
    /// The floor entries an operator surface's approval of this card ends:
    /// the keys its evaluation carried, which may differ from the card's own
    /// `(session_id, call_digest)` (a Claude Code `Bash` digest drops its
    /// `description`, a built-in item's card covers several views). Empty: the
    /// card's own key.
    pub keys: Vec<FloorKey>,
}

/// Resolution delivered to a waiting stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalResolution {
    /// Operator approved (or expiry-action=allow fired) — release held bytes.
    Approved,
    /// Deny/expiry/sweep — emit the block delta.
    Denied { reason: String },
}

/// Where a pending decision currently lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingState {
    Held,
    Queued,
}

impl PendingState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Queued => "queued",
        }
    }
}

/// Terminal CAS outcome recorded on the entry (and in audit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalStatus {
    Approved,
    ApprovedNoClient,
    Denied,
    Expired,
    SweptKillSwitch,
    SweptReload,
    SweptDisabled,
    /// The waiting client went away (Claude Code killed the hook after a
    /// terminal "No", a Codex hook was dropped) or reported that the call
    /// already ran or was refused: the entry is no longer approvable. Never
    /// an expiry: `expiry_action` does not apply.
    WithdrawnByClient,
    /// The embedder revoked approval authority (for example the licence
    /// stopped granting approvals): every live entry is swept as denied and
    /// no approval granted before the revocation can be used afterwards.
    SweptAuthority,
}

impl TerminalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedNoClient => "approved_no_client",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::SweptKillSwitch => "kill_switch_swept",
            Self::SweptReload => "reload_swept",
            Self::SweptDisabled => "disabled_swept",
            Self::WithdrawnByClient => "withdrawn_by_client",
            Self::SweptAuthority => "authority_swept",
        }
    }

    fn audit_final_action(self) -> &'static str {
        match self {
            Self::Approved => "approval_approved",
            Self::ApprovedNoClient => "approval_approved_no_client",
            Self::Denied => "approval_denied",
            Self::Expired => "approval_expired",
            Self::SweptKillSwitch => "approval_swept_kill_switch",
            Self::SweptReload => "approval_swept_reload",
            Self::SweptDisabled => "approval_swept_disabled",
            Self::WithdrawnByClient => "approval_withdrawn",
            Self::SweptAuthority => "approval_swept_authority",
        }
    }
}

/// Audit decision-event sink. Implementations decide persistence policy
/// (in-memory store, JSONL audit log, drains) — the registry only emits.
pub trait DecisionEventSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// Everything the dashboard/notice surfaces need about a live pending entry.
#[derive(Debug, Clone)]
pub struct PendingApprovalView {
    pub token: String,
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub terminal_id: Option<String>,
    pub trace_id: Option<String>,
    pub tool_name: String,
    pub call_id: String,
    /// Args already passed through `AuditLogger::redact_value` by the caller —
    /// the registry never sees raw args.
    pub args_redacted: Value,
    pub judge_reasoning: String,
    pub state: PendingState,
    pub hold_class: HoldClass,
    pub risk_level: Option<String>,
    pub rule_id: Option<String>,
    pub verdict_source: Option<String>,
    pub floored: bool,
    pub project_root: Option<String>,
    pub cwd: Option<String>,
    pub target_paths: Vec<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub pending_event_id: Uuid,
    /// Redacted request/evaluation context retained for every lifecycle event.
    pub audit_context: Box<AuditEvent>,
    /// `true` only for a live [`PendingState::Held`] entry whose waiting client
    /// channel has already dropped/closed, so approving cannot release or run
    /// the call. Always `false` for [`PendingState::Queued`] entries (which are
    /// consume-once retry grants with no parked waiter by design).
    pub waiter_closed: bool,
}

impl PendingApprovalView {
    /// Card lifetime in seconds (always at least 1), matching the consume-once
    /// retry grant TTL used when a queued card is approved.
    pub fn ttl_secs(&self) -> i64 {
        self.expires_at.saturating_sub(self.created_at).max(1)
    }

    /// `true` when this card is a queued retry-grant entry rather than an
    /// in-band parked hold.
    pub fn is_queued(&self) -> bool {
        self.state == PendingState::Queued
    }
}

/// Computes the exact Unix expiry timestamp of a consume-once retry grant
/// created when a queued card `(created_at, card_expires_at)` is approved at
/// `approved_at`. Matches the registry's runtime formula with saturating math.
pub fn queued_grant_expires_at(created_at: i64, card_expires_at: i64, approved_at: i64) -> i64 {
    approved_at.saturating_add(card_expires_at.saturating_sub(created_at).max(1))
}

/// Formats a retry-grant lifetime (card TTL in seconds) cleanly for operator
/// copy: e.g. `"45s"`, `"1 min"`, `"5 min"`, `"15 min"`, `"1m 30s"`, `"1 hr"`.
pub fn format_grant_lifetime(ttl_secs: i64) -> String {
    let secs = ttl_secs.max(1);
    if secs < 60 {
        format!("{secs}s")
    } else if secs % 3600 == 0 {
        format!("{} hr", secs / 3600)
    } else if secs < 3600 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins} min")
        } else {
            format!("{mins}m {rem}s")
        }
    } else {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{hours}h {mins}m {rem}s")
        }
    }
}

/// Pre-click operator copy explaining what Approve does on a queued
/// (already-blocked, consume-once retry grant) approval card.
pub fn queued_approve_notice(ttl_secs: i64) -> String {
    format!(
        "Call already blocked. Approve lets the agent's next identical call run (within {}).",
        format_grant_lifetime(ttl_secs)
    )
}

fn format_hh_mm_utc(unix: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(unix, 0).map(|dt| dt.format("%H:%M UTC").to_string())
}

/// Reconciled post-approval status of a queued card's consume-once retry grant.
///
/// Every approved queued card resolves to **exactly one** of these states:
/// - [`Self::Used`] when a matching consumption audit row
///   (`approval_ref_event_id == Some(pending_event_id)` with
///   `pre_approval_consumed`, `pre_approval_consumed_withheld`, or
///   `approval_retry_allowed`) exists — even after `grant_expires_at`.
/// - [`Self::WaitingForRetry`] when unconsumed and `now < grant_expires_at`
///   (or for a non-expiring grant).
/// - [`Self::UnusedExpired`] when unconsumed and `now >= grant_expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueuedRetryStatus {
    /// A matching retry consumed the grant.
    Used {
        /// Original RFC 3339 timestamp recorded on the consuming audit row.
        consumed_at: String,
        /// Parsed Unix seconds of `consumed_at`, when valid RFC 3339.
        consumed_at_unix: Option<i64>,
        /// Audit event ID of the consuming row.
        consumed_event_id: Uuid,
        /// `true` when the consuming row was `pre_approval_consumed_withheld`.
        withheld: bool,
    },
    /// Unconsumed and the retry-grant window is still open (`now < expires_at`).
    WaitingForRetry {
        /// Unix seconds when the consume-once retry grant expires (`None` only
        /// for non-expiring grants).
        expires_at: Option<i64>,
    },
    /// Unconsumed and `now >= expired_at`: the retry grant expired unused.
    UnusedExpired {
        /// Unix seconds when the consume-once retry grant expired.
        expired_at: i64,
    },
}

impl QueuedRetryStatus {
    /// Stable wire/API status code (`used`, `used_withheld`,
    /// `waiting_for_retry`, `unused_expired`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Used {
                withheld: false, ..
            } => "used",
            Self::Used { withheld: true, .. } => "used_withheld",
            Self::WaitingForRetry { .. } => "waiting_for_retry",
            Self::UnusedExpired { .. } => "unused_expired",
        }
    }

    /// Top-level 3-state invariant variant (`used`, `waiting_for_retry`,
    /// `unused_expired`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Used { .. } => "used",
            Self::WaitingForRetry { .. } => "waiting_for_retry",
            Self::UnusedExpired { .. } => "unused_expired",
        }
    }

    /// Human-readable reconciled summary in UTC (`HH:MM UTC`).
    pub fn display_label(&self) -> String {
        match self {
            Self::Used {
                consumed_at,
                consumed_at_unix,
                withheld,
                ..
            } => {
                let time = consumed_at_unix
                    .and_then(format_hh_mm_utc)
                    .unwrap_or_else(|| consumed_at.clone());
                if *withheld {
                    format!("Retry used at {time} (withheld)")
                } else {
                    format!("Retry used at {time}")
                }
            }
            Self::WaitingForRetry { expires_at } => match expires_at.and_then(format_hh_mm_utc) {
                Some(time) => format!("Waiting for identical retry (expires {time})"),
                None => "Waiting for identical retry".to_string(),
            },
            Self::UnusedExpired { expired_at } => match format_hh_mm_utc(*expired_at) {
                Some(time) => format!("Unused — expired at {time}"),
                None => "Unused — expired".to_string(),
            },
        }
    }
}

#[derive(Debug, Clone)]
struct ConsumedRetryRow {
    consumed_at: String,
    consumed_at_unix: Option<i64>,
    consumed_event_id: Uuid,
    withheld: bool,
}

/// Returns `Some(withheld)` iff `event` is a pre-approval consumption audit row.
fn pre_approval_consumption_kind(event: &AuditEvent) -> Option<bool> {
    match event.approval_state.as_deref() {
        Some("pre_approval_consumed") => Some(false),
        Some("pre_approval_consumed_withheld") => Some(true),
        _ => match event.final_action.as_str() {
            APPROVAL_CONSUMED_ACTION => Some(false),
            APPROVAL_CONSUMED_WITHHELD_ACTION => Some(true),
            "approval_retry_allowed" => Some(false),
            _ => None,
        },
    }
}

/// Single-pass index of pre-approval consumption rows keyed by
/// `approval_ref_event_id` (the approved card's `pending_event_id`).
#[derive(Debug, Default)]
pub struct QueuedRetryIndex {
    consumed: HashMap<Uuid, ConsumedRetryRow>,
}

impl QueuedRetryIndex {
    pub fn from_events<'a>(events: impl IntoIterator<Item = &'a AuditEvent>) -> Self {
        let mut consumed: HashMap<Uuid, ConsumedRetryRow> = HashMap::new();
        for event in events {
            let Some(pending_event_id) = event.approval_ref_event_id else {
                continue;
            };
            let Some(withheld) = pre_approval_consumption_kind(event) else {
                continue;
            };
            let consumed_at_unix = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
                .ok()
                .map(|dt| dt.timestamp());
            let candidate = ConsumedRetryRow {
                consumed_at: event.timestamp.clone(),
                consumed_at_unix,
                consumed_event_id: event.event_id,
                withheld,
            };
            match consumed.entry(pending_event_id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(candidate);
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    // Deterministic tie-break independent of input order:
                    // earliest valid timestamp wins, breaking ties by event_id.
                    let existing = slot.get();
                    let candidate_key = (
                        candidate.consumed_at_unix.unwrap_or(i64::MAX),
                        candidate.consumed_event_id,
                    );
                    let existing_key = (
                        existing.consumed_at_unix.unwrap_or(i64::MAX),
                        existing.consumed_event_id,
                    );
                    if candidate_key < existing_key {
                        slot.insert(candidate);
                    }
                }
            }
        }
        Self { consumed }
    }

    pub fn has_consumed(&self, pending_event_id: Uuid) -> bool {
        self.consumed.contains_key(&pending_event_id)
    }

    pub fn status_for(
        &self,
        pending_event_id: Uuid,
        grant_expires_at: Option<i64>,
        now: i64,
    ) -> QueuedRetryStatus {
        if let Some(row) = self.consumed.get(&pending_event_id) {
            return QueuedRetryStatus::Used {
                consumed_at: row.consumed_at.clone(),
                consumed_at_unix: row.consumed_at_unix,
                consumed_event_id: row.consumed_event_id,
                withheld: row.withheld,
            };
        }
        match grant_expires_at {
            Some(expires_at) if now >= expires_at => QueuedRetryStatus::UnusedExpired {
                expired_at: expires_at,
            },
            expires_at => QueuedRetryStatus::WaitingForRetry { expires_at },
        }
    }

    pub fn status_for_decided(
        &self,
        decided: &DecidedApproval,
        now: i64,
    ) -> Option<QueuedRetryStatus> {
        decided.retry_grant_issued.then(|| {
            self.status_for(
                decided.view.pending_event_id,
                decided.retry_grant_expires_at,
                now,
            )
        })
    }
}

/// Pure reconciliation of one approved queued card's consume-once retry grant
/// against `events` and the wall clock `now`.
pub fn reconcile_queued_retry_status<'a>(
    pending_event_id: Uuid,
    grant_expires_at: Option<i64>,
    events: impl IntoIterator<Item = &'a AuditEvent>,
    now: i64,
) -> QueuedRetryStatus {
    QueuedRetryIndex::from_events(events).status_for(pending_event_id, grant_expires_at, now)
}

/// Read-only status for a single-token URL: a live pending entry, a decided
/// tombstone, or nothing (unknown/swept token).
#[derive(Debug, Clone)]
pub enum TokenStatus {
    Pending(Box<PendingApprovalView>),
    Decided {
        token: String,
        status: TerminalStatus,
        /// Transition a CAS loser attempted, for transparency (an
        /// approve-after-expiry tombstone still reads "expired").
        attempted: Option<String>,
        pending_event_id: Uuid,
        resolved_at: i64,
        /// The held call as it was registered (U8): its redacted arguments,
        /// reasoning and evaluation context, for the read-only detail page.
        view: Box<PendingApprovalView>,
        /// An `expired` held entry whose expiry approved it and whose waiting
        /// call received that approval. Config alone never sets it: a queued
        /// card's expiry runs nothing (no retry grant), and an approval with
        /// no waiting receiver reaches no call.
        released_on_expiry: bool,
        /// `true` iff approving this queued card inserted a consume-once retry grant.
        retry_grant_issued: bool,
        /// Exact Unix expiry timestamp of that consume-once retry grant (`None`
        /// if no grant was issued or the grant has no TTL expiry).
        retry_grant_expires_at: Option<i64>,
        /// Trusted decision surface that resolved this entry (`None` for
        /// automatic expiry, withdrawal, or sweeps).
        decision_source: Option<DecisionSource>,
        /// Redacted actor attribution recorded on delegated/external decisions.
        decision_attribution: Option<DecisionAttribution>,
    },
    Missing,
}

struct Entry {
    view: PendingApprovalView,
    status: EntryStatus,
    expiry_action: crate::config::ExpiryAction,
    attempted: Option<String>,
    resolved_at: Option<i64>,
    /// [`call_digest`] of the tool name and the ORIGINAL pre-DLP args
    /// (remediation C2). Approving a queued entry grants the consume-once
    /// pre-approval keyed `(session_id, call_digest)`, so the next identical
    /// retry passes, and only that call.
    call_digest: CallDigest,
    class: HoldClass,
    /// The approval authority generation this entry was registered under.
    generation: u64,
    /// The exact held approval may authorize its waiting call only once.
    held_approval_consumed: bool,
    /// A repeat-floored card: it always expires to Deny, whatever
    /// `expiry_action` says (judge-repeat-floor.md F2, Metis B3).
    floored: bool,
    /// The floor entries an operator surface's approval ends ([`FloorTerms`]).
    floor_keys: Vec<FloorKey>,
    /// Set where the resolution is sent: the entry expired with an approval
    /// (`ExpiryAction::Allow`), it was held, and its waiting call received
    /// the approval. A queued card's expiry runs nothing (no retry grant),
    /// and an approval with no receiver reaches no call.
    expiry_released: bool,
    /// `true` iff approving this queued entry inserted a consume-once retry grant.
    retry_grant_issued: bool,
    /// Exact Unix expiry timestamp of the consume-once retry grant inserted
    /// when this queued entry was approved (`None` if none / non-expiring).
    retry_grant_expires_at: Option<i64>,
    /// Trusted decision surface that resolved this entry (`None` for expiry/sweeps).
    decision_source: Option<DecisionSource>,
    /// Redacted actor attribution for delegated/external decisions.
    decision_attribution: Option<DecisionAttribution>,
    /// True when `target_paths` extraction hit the 64-path cap and dropped
    /// additional distinct paths (callbacks with path rules fail closed).
    target_paths_truncated: bool,
}

impl Entry {
    /// See [`TokenStatus::Decided`]'s `released_on_expiry`.
    fn released_on_expiry(&self, status: TerminalStatus) -> bool {
        status == TerminalStatus::Expired && self.expiry_released
    }
}

/// A decided card in the Approvals history (U9,
/// [`DecisionRegistry::decided_list`]).
#[derive(Debug, Clone)]
pub struct DecidedApproval {
    pub status: TerminalStatus,
    pub resolved_at: i64,
    /// See [`TokenStatus::Decided`]'s field of the same name.
    pub released_on_expiry: bool,
    /// `true` iff approving this queued card inserted a consume-once retry grant.
    pub retry_grant_issued: bool,
    /// Exact Unix expiry timestamp of the consume-once retry grant (`None` if
    /// no grant was issued or the grant does not expire).
    pub retry_grant_expires_at: Option<i64>,
    pub decision_source: Option<DecisionSource>,
    pub decision_attribution: Option<DecisionAttribution>,
    pub view: PendingApprovalView,
}

/// The `final_action` of the audit row recorded when a retry takes an
/// operator's consume-once grant (U10, review #22677 condition 4). The audit
/// index and the dashboard count it as allowed, like `approval_approved`.
pub const APPROVAL_CONSUMED_ACTION: &str = "approval_consumed";

/// The `final_action` of a consumption row whose call was then withheld: the
/// retry took the grant, but the hook's answer became a denial after the take
/// (its declared deadline, a session stop; review #22937 point 3). Counted as
/// blocked. The grant stays consumed.
pub const APPROVAL_CONSUMED_WITHHELD_ACTION: &str = "approval_consumed_withheld";

/// A taken grant whose consumption row is written once the caller knows
/// whether the approved call was delivered
/// ([`DecisionRegistry::take_pre_approval_deferred`]). Clones share one row:
/// [`Self::delivered`] writes it as [`APPROVAL_CONSUMED_ACTION`]; if no clone
/// delivers it, the last one dropped writes it as
/// [`APPROVAL_CONSUMED_WITHHELD_ACTION`].
#[derive(Clone)]
pub struct DeferredConsumption {
    inner: std::sync::Arc<DeferredInner>,
}

struct DeferredInner {
    event: Mutex<Option<AuditEvent>>,
    sink: std::sync::Arc<dyn DecisionEventSink>,
}

impl DeferredConsumption {
    /// The approved call was delivered: writes the consumption row (once),
    /// off the caller's path ([`record_off_path`]).
    pub fn delivered(&self) {
        let event = self
            .inner
            .event
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(event) = event {
            record_off_path(self.inner.sink.clone(), event);
        }
    }
}

impl Drop for DeferredInner {
    fn drop(&mut self) {
        let event = self
            .event
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut event) = event {
            event.final_action = APPROVAL_CONSUMED_WITHHELD_ACTION.into();
            event.approval_state = Some("pre_approval_consumed_withheld".into());
            record_off_path(self.sink.clone(), event);
        }
    }
}

/// Writes `event` on a blocking worker when a Tokio runtime is current, so a
/// contended audit store never delays the answer whose outcome it records
/// (review #23013 point 3); inline otherwise. Exactly one write either way.
fn record_off_path(sink: std::sync::Arc<dyn DecisionEventSink>, event: AuditEvent) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn_blocking(move || sink.record(event));
        }
        Err(_) => sink.record(event),
    }
}

impl std::fmt::Debug for DeferredConsumption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredConsumption")
            .finish_non_exhaustive()
    }
}

/// A consume-once grant (see `RegistryInner::pre_approvals`).
#[derive(Clone)]
struct Grant {
    grant: PreApprovalGrant,
    generation: u64,
    /// Policy generation active when this grant was issued (bumped on reload).
    policy_generation: u64,
    /// The decision that made it (`None` for a direct grant).
    source: Option<DecisionSource>,
    /// Unix seconds when this grant was issued (R20-L-05).
    issued_at: i64,
    /// Unix seconds after which this grant can no longer be taken. Every
    /// grant (both Shared and ClaudeCode) carries a bounded expiry.
    expires_at: Option<i64>,
    /// Monotonic runtime deadline guarding against wall-clock rollback (R20-L-05).
    monotonic_deadline: Option<std::time::Instant>,
}

impl Grant {
    fn is_live(&self, now: i64, mono_now: std::time::Instant) -> bool {
        self.expires_at.is_none_or(|exp| now < exp)
            && self.monotonic_deadline.is_none_or(|dl| mono_now < dl)
    }
}

fn grant_monotonic_deadline(now: i64, expires_at: i64) -> Option<std::time::Instant> {
    let remaining = expires_at.saturating_sub(now).max(0) as u64;
    std::time::Instant::now().checked_add(Duration::from_secs(remaining))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn compute_grants_mac(key: &[u8; 32], file: &PersistedGrantsFile) -> io::Result<String> {
    let payload = serde_json::to_vec(file).map_err(io::Error::other)?;
    let mut message = Vec::with_capacity(23 + payload.len());
    message.extend_from_slice(b"mw-approvals-grants-v1\0");
    message.extend_from_slice(&payload);
    Ok(encode_call_digest(&crate::self_protection::hmac_sha256(
        key, &message,
    )))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedGrantsFile {
    version: u32,
    #[serde(default)]
    policy_generation: u64,
    grants: Vec<PersistedGrantRow>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedGrantsEnvelope {
    version: u32,
    #[serde(default)]
    policy_generation: u64,
    grants: Vec<PersistedGrantRow>,
    mac_hex: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PersistedGrantRow {
    session_id: String,
    call_digest_hex: String,
    class: HoldClass,
    tool_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_event_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<DecisionSource>,
    #[serde(default)]
    generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_generation: Option<u64>,
    #[serde(default)]
    terminal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(default)]
    issued_at: i64,
    expires_at: i64,
}

fn encode_call_digest(digest: &CallDigest) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn decode_call_digest(text: &str) -> Option<CallDigest> {
    if text.len() != 64 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[idx * 2] {
            b'0'..=b'9' => bytes[idx * 2] - b'0',
            b'a'..=b'f' => bytes[idx * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[idx * 2 + 1] {
            b'0'..=b'9' => bytes[idx * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[idx * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn write_tier1_grants_sync(path: &Path, bytes: &[u8]) -> io::Result<()> {
    crate::sensitive_file::write_sensitive_file_sync(path, bytes)
}

enum EntryStatus {
    Live(tokio::sync::oneshot::Sender<ApprovalResolution>),
    Terminal(TerminalStatus),
}

#[derive(Debug, Clone, Default)]
struct SessionCeilingEntry {
    granted_approvals: u32,
    ask_timestamps: VecDeque<i64>,
    blocked_reason: Option<ApprovalCeilingReason>,
    last_updated_at: i64,
    lru_seq: u64,
}

struct RegistryInner {
    entries: HashMap<String, Entry>,
    /// Bounded tombstones for live entries evicted under capacity pressure so
    /// their tokens remain visibly terminal instead of silently turning `Missing`.
    evicted_tombstones: HashMap<String, (TerminalStatus, i64, Uuid, Box<PendingApprovalView>)>,
    evicted_tombstone_order: VecDeque<String>,
    /// Consume-once pre-approvals keyed `(session_id, call_digest, class)`,
    /// valued with the approved call's tool name. Bounded in size and TTL.
    pre_approvals: HashMap<(String, CallDigest, HoldClass), Grant>,
    /// Ordered deadlines for live entries handled by the single bounded
    /// deadline worker task (replacing per-card detached sleep tasks).
    deadlines: BTreeSet<(tokio::time::Instant, String)>,
    /// Bumped by [`DecisionRegistry::invalidate_authority`]. An entry or grant
    /// from an older generation can never approve or be consumed.
    authority_generation: u64,
    /// Bumped by [`DecisionRegistry::sweep_reload`]. Starts at 1 so persisted
    /// grant rows without a generation (None or 0) are rejected fail-closed.
    policy_generation: u64,
    max_entries: usize,
    max_pre_approvals: usize,
    session_ceilings: HashMap<String, SessionCeilingEntry>,
    session_ceiling_lru: BTreeMap<u64, String>,
    session_ceiling_seq: u64,
    max_session_ceilings: usize,
    max_approvals_per_session: u32,
    max_asks_per_session_per_minute: u32,
    persist_path: Option<PathBuf>,
    persist_mac_key: Option<[u8; 32]>,
    persist_error_count: u64,
    last_persist_error: Option<String>,
    pending_clear_flush: bool,
}

impl Default for RegistryInner {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            evicted_tombstones: HashMap::new(),
            evicted_tombstone_order: VecDeque::new(),
            pre_approvals: HashMap::new(),
            deadlines: BTreeSet::new(),
            authority_generation: 0,
            policy_generation: 1,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_pre_approvals: DEFAULT_MAX_PRE_APPROVALS,
            session_ceilings: HashMap::new(),
            session_ceiling_lru: BTreeMap::new(),
            session_ceiling_seq: 1,
            max_session_ceilings: DEFAULT_MAX_SESSION_CEILINGS,
            max_approvals_per_session: 0,
            max_asks_per_session_per_minute: 0,
            persist_path: None,
            persist_mac_key: None,
            persist_error_count: 0,
            last_persist_error: None,
            pending_clear_flush: false,
        }
    }
}

impl RegistryInner {
    fn alloc_ceiling_seq(&mut self) -> u64 {
        let seq = self.session_ceiling_seq;
        self.session_ceiling_seq = self.session_ceiling_seq.saturating_add(1);
        seq
    }

    fn touch_or_insert_session_ceiling(&mut self, session_id: &str) -> &mut SessionCeilingEntry {
        if !self.session_ceilings.contains_key(session_id) {
            while self.session_ceilings.len() >= self.max_session_ceilings.max(1) {
                // Prefer evicting idle/zeroed entries before active counters or
                // currently-blocked sessions so churn cannot silently reset an
                // active session's ceiling (R16-A-2).
                let victim = self
                    .session_ceilings
                    .iter()
                    .min_by_key(|(_, e)| {
                        let tier = if e.blocked_reason.is_some() {
                            2u8
                        } else if e.granted_approvals > 0 || !e.ask_timestamps.is_empty() {
                            1u8
                        } else {
                            0u8
                        };
                        (tier, e.lru_seq)
                    })
                    .map(|(k, e)| (k.clone(), e.lru_seq));
                let Some((oldest_key, oldest_seq)) = victim else {
                    break;
                };
                self.session_ceiling_lru.remove(&oldest_seq);
                self.session_ceilings.remove(&oldest_key);
            }
            let seq = self.alloc_ceiling_seq();
            self.session_ceiling_lru.insert(seq, session_id.to_string());
            self.session_ceilings.insert(
                session_id.to_string(),
                SessionCeilingEntry {
                    lru_seq: seq,
                    ..Default::default()
                },
            );
        } else {
            let old_seq = self
                .session_ceilings
                .get(session_id)
                .map(|e| e.lru_seq)
                .unwrap_or(0);
            self.session_ceiling_lru.remove(&old_seq);
            let new_seq = self.alloc_ceiling_seq();
            self.session_ceiling_lru
                .insert(new_seq, session_id.to_string());
            if let Some(entry) = self.session_ceilings.get_mut(session_id) {
                entry.lru_seq = new_seq;
            }
        }
        self.session_ceilings
            .get_mut(session_id)
            .expect("inserted or updated session ceiling entry")
    }

    fn prune_ask_window(entry: &mut SessionCeilingEntry, now: i64) {
        entry
            .ask_timestamps
            .retain(|ts| now.saturating_sub(*ts) < ASK_CEILING_WINDOW_SECS);
    }

    fn record_session_granted_approval(&mut self, session_id: &str, now: i64) {
        let clean = session_id.trim();
        if clean.is_empty() {
            return;
        }
        let max_approvals = self.max_approvals_per_session;
        let entry = self.touch_or_insert_session_ceiling(clean);
        entry.granted_approvals = entry.granted_approvals.saturating_add(1);
        entry.last_updated_at = now;
        if max_approvals > 0 && entry.granted_approvals >= max_approvals {
            entry.blocked_reason = Some(ApprovalCeilingReason::ApprovalCeilingReached);
        }
    }
    fn record_persist_ok(&mut self) {
        self.last_persist_error = None;
        self.pending_clear_flush = false;
    }

    fn record_persist_err(&mut self, error: &io::Error) {
        self.persist_error_count = self.persist_error_count.saturating_add(1);
        self.last_persist_error = Some(error.to_string());
    }

    fn flush_cleared_grants(&mut self, now: i64) -> io::Result<()> {
        match self.persist_pre_approvals(now) {
            Ok(()) => {
                self.record_persist_ok();
                Ok(())
            }
            Err(error) => {
                // Fail-safe fallback (e.g. ENOSPC where writing a temp file fails):
                // unlinking the grants file still guarantees cleared grants cannot
                // resurrect across restart.
                if let Some(path) = self.persist_path.as_ref()
                    && crate::sensitive_file::remove_protected_file(path).is_ok()
                {
                    self.record_persist_ok();
                    return Ok(());
                }
                self.pending_clear_flush = true;
                self.record_persist_err(&error);
                Err(error)
            }
        }
    }
    fn sweep_expired_pre_approvals(&mut self, now: i64) -> bool {
        let current = self.authority_generation;
        let current_policy = self.policy_generation;
        let mono_now = std::time::Instant::now();
        let before = self.pre_approvals.len();
        self.pre_approvals.retain(|_, grant| {
            grant.generation == current
                && grant.policy_generation == current_policy
                && grant.is_live(now, mono_now)
        });
        self.pre_approvals.len() != before
    }

    fn persist_pre_approvals(&self, now: i64) -> io::Result<()> {
        let Some(path) = self.persist_path.as_ref() else {
            return Ok(());
        };
        let mac_key = self
            .persist_mac_key
            .as_ref()
            .ok_or_else(|| io::Error::other("approvals grants MAC key unavailable"))?;
        let current = self.authority_generation;
        let current_policy = self.policy_generation;
        let mono_now = std::time::Instant::now();
        let grants: Vec<PersistedGrantRow> = self
            .pre_approvals
            .iter()
            .filter_map(|((session_id, digest, class), grant)| {
                let expires_at = grant.expires_at?;
                if grant.generation != current
                    || grant.policy_generation != current_policy
                    || !grant.is_live(now, mono_now)
                {
                    return None;
                }
                let issued_at = if grant.issued_at > 0 {
                    grant.issued_at
                } else {
                    now
                };
                let bounded_exp =
                    expires_at.min(issued_at.saturating_add(MAX_PERSISTED_GRANT_LIFETIME_SECS));
                if now >= bounded_exp {
                    return None;
                }
                Some(PersistedGrantRow {
                    session_id: session_id.clone(),
                    call_digest_hex: encode_call_digest(digest),
                    class: *class,
                    tool_name: grant.grant.tool_name.clone(),
                    pending_event_id: grant.grant.pending_event_id,
                    source: grant.source,
                    generation: grant.generation,
                    policy_generation: Some(grant.policy_generation),
                    terminal: false,
                    status: Some("active".to_string()),
                    issued_at,
                    expires_at: bounded_exp,
                })
            })
            .collect();
        let file = PersistedGrantsFile {
            version: 1,
            policy_generation: current_policy,
            grants,
        };
        let mac_hex = compute_grants_mac(mac_key, &file)?;
        let envelope = PersistedGrantsEnvelope {
            version: file.version,
            policy_generation: file.policy_generation,
            grants: file.grants,
            mac_hex,
        };
        let bytes = serde_json::to_vec(&envelope).map_err(io::Error::other)?;
        write_tier1_grants_sync(path, &bytes)
    }

    fn record_evicted_tombstone(
        &mut self,
        token: String,
        status: TerminalStatus,
        resolved_at: i64,
        view: PendingApprovalView,
    ) {
        let pending_event_id = view.pending_event_id;
        let compact = PendingApprovalView {
            args_redacted: Value::Null,
            judge_reasoning: String::new(),
            audit_context: Box::new(AuditEvent::default()),
            ..view
        };
        let max_tombstones = self.max_entries.max(1);
        while self.evicted_tombstones.len() >= max_tombstones {
            if let Some(old_key) = self.evicted_tombstone_order.pop_front() {
                self.evicted_tombstones.remove(&old_key);
            } else {
                self.evicted_tombstones.clear();
                break;
            }
        }
        self.evicted_tombstone_order.push_back(token.clone());
        self.evicted_tombstones.insert(
            token,
            (status, resolved_at, pending_event_id, Box::new(compact)),
        );
    }

    /// Evict oldest entries when at `max_entries` so memory stays strictly
    /// bounded: terminal tombstones first (oldest `resolved_at`), then expired
    /// live entries, then oldest live queued/held entry (denied cleanly with a
    /// recorded tombstone and audit event returned for emission outside the lock).
    fn evict_for_capacity(&mut self, now: i64) -> Vec<(PendingApprovalView, TerminalStatus, Uuid)> {
        let mut evicted_events = Vec::new();
        while self.entries.len() >= self.max_entries {
            if let Some(token) = self
                .entries
                .iter()
                .filter(|(_, entry)| matches!(entry.status, EntryStatus::Terminal(_)))
                .min_by_key(|(_, entry)| entry.resolved_at.unwrap_or(0))
                .map(|(token, _)| token.clone())
            {
                self.entries.remove(&token);
                continue;
            }
            if let Some(token) = self
                .entries
                .iter()
                .filter(|(_, entry)| {
                    matches!(entry.status, EntryStatus::Live(_)) && now >= entry.view.expires_at
                })
                .min_by_key(|(_, entry)| entry.view.expires_at)
                .map(|(token, _)| token.clone())
            {
                if let Some(entry) = self.entries.remove(&token)
                    && let EntryStatus::Live(sender) = entry.status
                {
                    let _ = sender.send(ApprovalResolution::Denied {
                        reason: "approval expired".into(),
                    });
                    let event_id = entry.view.pending_event_id;
                    let view = entry.view;
                    self.record_evicted_tombstone(
                        token,
                        TerminalStatus::Expired,
                        now,
                        view.clone(),
                    );
                    evicted_events.push((view, TerminalStatus::Expired, event_id));
                }
                continue;
            }
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| {
                    let priority = match entry.view.state {
                        PendingState::Queued => 0u8,
                        PendingState::Held => 1u8,
                    };
                    (priority, entry.view.created_at)
                })
                .map(|(token, _)| token.clone());
            let Some(token) = victim else {
                break;
            };
            if let Some(entry) = self.entries.remove(&token)
                && let EntryStatus::Live(sender) = entry.status
            {
                let _ = sender.send(ApprovalResolution::Denied {
                    reason: "approval registry capacity reached".into(),
                });
                let event_id = entry.view.pending_event_id;
                let view = entry.view;
                self.record_evicted_tombstone(token, TerminalStatus::Denied, now, view.clone());
                evicted_events.push((view, TerminalStatus::Denied, event_id));
            }
        }
        evicted_events
    }
}

/// Validate an approval token before mirroring, storing, or embedding in URLs.
/// Rejects empty or oversized tokens, whitespace, ASCII controls, URL/path
/// delimiters (`/`, `?`, `#`, `\`), and parent-directory traversal (`..`).
pub fn is_valid_approval_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && !token.contains("..")
        && !token.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'?' | b'#' | b'\\')
        })
}

/// Shared decision registry. Cheap to clone (`Arc` inside).
#[derive(Clone)]
pub struct DecisionRegistry {
    inner: std::sync::Arc<Mutex<RegistryInner>>,
    judge_delegations: std::sync::Arc<crate::judge_delegation::DelegationRegistry>,
    sink: std::sync::Arc<dyn DecisionEventSink>,
    tombstone_retention: Duration,
    sweep_task: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    deadline_notify: std::sync::Arc<tokio::sync::Notify>,
    deadline_task: std::sync::Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
    clock: std::sync::Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Dashboard base port used to render the loopback approval URL in the
    /// in-band notice (`mw-proxy approve {token}` / `mw-proxy deny {token}`).
    dashboard_port: std::sync::Arc<std::sync::atomic::AtomicU16>,
    /// The repeat floor, told about operator approvals and consumed grants.
    observer: std::sync::Arc<std::sync::RwLock<Option<std::sync::Arc<dyn ApprovalObserver>>>>,
    /// Shared kill switch checked atomically inside approval resolution CAS so
    /// decisions cannot beat the background sweep tick (W7-21).
    kill_switch: std::sync::Arc<
        std::sync::RwLock<Option<std::sync::Arc<crate::kill_switch::KillSwitchState>>>,
    >,
    /// Non-blocking lifecycle broadcast for `approval_notifier` extensions.
    lifecycle_tx: tokio::sync::broadcast::Sender<ApprovalLifecycleEvent>,
}

/// Request to register one pending decision.
#[derive(Debug, Clone)]
pub struct RegisterRequest {
    pub session_id: String,
    pub trace_id: Option<String>,
    pub tool_name: String,
    pub call_id: String,
    /// Already-redacted args (callers apply `AuditLogger::redact_value`).
    pub args_redacted: Value,
    pub judge_reasoning: String,
    /// TTL for this entry (from `approvals.hold_ttl_secs` at snapshot time).
    pub ttl_secs: u64,
    /// Terminal action on TTL expiry (from `approvals.expiry_action`).
    pub expiry_action: crate::config::ExpiryAction,
    /// Caller prefers a hold (streaming finalize-stage); the registry
    /// degrades to queue when the concurrency budget is exhausted.
    pub want_hold: bool,
    /// Max simultaneous holds (from `approvals.max_concurrent_holds`).
    pub max_concurrent_holds: usize,
    /// [`call_digest`] of the tool name and the ORIGINAL pre-DLP args
    /// (remediation C2), computed at the Ask arm. Approving a queued entry
    /// grants the consume-once pre-approval for this exact call.
    pub call_digest: CallDigest,
}

/// Result of one registration.
#[derive(Debug)]
pub struct RegisteredApproval {
    pub token: String,
    /// Waiting side of the decision. Dropping it is safe: the decision still
    /// resolves (approve → `approved_no_client`, deny/expiry recorded).
    pub receiver: tokio::sync::oneshot::Receiver<ApprovalResolution>,
    /// Actual state after concurrency degradation (`Held` or `Queued`).
    pub state: PendingState,
    pub expires_at: i64,
}

/// Outcome of an operator decision POST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecideOutcome {
    /// CAS won; the entry resolved to `status`.
    Resolved(TerminalStatus),
    /// CAS lost; `status` is the already-terminal state.
    AlreadyResolved(TerminalStatus),
    /// Entry is live but QUEUED (never held in-band): the token-URL POST must
    /// NOT resolve it (remediation M2 — the in-band URL is a receipt once the
    /// entry degraded to queue; only LIVE held entries POST-resolve). Queued
    /// decisions go through the dashboard operator path, which authenticates
    /// the operator and uses [`DecisionRegistry::operator_decide`].
    QueuedReadOnly,
    UnknownToken,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl DecisionRegistry {
    /// Create a registry. `tombstone_retention` should reuse the audit
    /// retention clock (`audit.retention_days`) — tombstones outlive the
    /// pending decision so a stale URL degrades to a read-only page.
    pub fn new(sink: std::sync::Arc<dyn DecisionEventSink>, tombstone_retention: Duration) -> Self {
        Self::with_limits(
            sink,
            tombstone_retention,
            DEFAULT_MAX_ENTRIES,
            DEFAULT_MAX_PRE_APPROVALS,
        )
    }

    /// Create a registry with explicit memory bounds for `entries` and
    /// `pre_approvals`.
    pub fn with_limits(
        sink: std::sync::Arc<dyn DecisionEventSink>,
        tombstone_retention: Duration,
        max_entries: usize,
        max_pre_approvals: usize,
    ) -> Self {
        let (lifecycle_tx, _) = tokio::sync::broadcast::channel(256);
        let inner = RegistryInner {
            max_entries: max_entries.max(1),
            max_pre_approvals: max_pre_approvals.max(1),
            ..RegistryInner::default()
        };
        Self {
            inner: std::sync::Arc::new(Mutex::new(inner)),
            judge_delegations: std::sync::Arc::new(
                crate::judge_delegation::DelegationRegistry::new(sink.clone()),
            ),
            sink,
            tombstone_retention,
            sweep_task: std::sync::Arc::new(std::sync::Mutex::new(None)),
            deadline_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            deadline_task: std::sync::Arc::new(std::sync::Mutex::new(None)),
            clock: std::sync::Arc::new(unix_now),
            dashboard_port: std::sync::Arc::new(std::sync::atomic::AtomicU16::new(0)),
            observer: std::sync::Arc::new(std::sync::RwLock::new(None)),
            kill_switch: std::sync::Arc::new(std::sync::RwLock::new(None)),
            lifecycle_tx,
        }
    }

    /// Replace the wall clock used for deadlines and grant expiry (primarily
    /// for deterministic unit and property tests).
    pub fn with_clock(mut self, clock: std::sync::Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    /// Attach Tier-1 persistence for active queued consume-once grants in `dir`
    /// (`approvals-grants.json`). Unexpired grants survive restart; corrupt
    /// files are quarantined rather than silently overwritten.
    pub fn enable_persistence(&self, dir: &Path) -> io::Result<()> {
        crate::sensitive_file::create_private_directory_tree(dir)?;
        let path = dir.join(APPROVALS_GRANTS_FILE);
        let key_path = dir.join(APPROVALS_GRANTS_KEY_FILE);
        let now = self.now();
        let (mac_key, key_created) =
            match crate::sensitive_file::read_sensitive_file_sync(&key_path, 64) {
                Ok(bytes) if bytes.len() == 32 => {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&bytes);
                    (key, false)
                }
                Ok(_) => {
                    let quarantine = dir.join(format!(
                        "{APPROVALS_GRANTS_KEY_FILE}.corrupt-{now}-{}",
                        Uuid::new_v4()
                    ));
                    crate::sensitive_file::quarantine_non_symlink_file_sync(
                        &key_path,
                        &quarantine,
                    )?;
                    let mut key = [0u8; 32];
                    getrandom::fill(&mut key).map_err(|e| io::Error::other(e.to_string()))?;
                    crate::sensitive_file::write_sensitive_file_sync(&key_path, &key)?;
                    (key, true)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let mut key = [0u8; 32];
                    getrandom::fill(&mut key).map_err(|e| io::Error::other(e.to_string()))?;
                    crate::sensitive_file::write_sensitive_file_sync(&key_path, &key)?;
                    (key, true)
                }
                Err(error) => return Err(error),
            };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let generation = inner.authority_generation;
        let max_grants = inner.max_pre_approvals;
        match crate::sensitive_file::read_sensitive_file_sync(&path, 8 * 1024 * 1024) {
            Ok(bytes) => {
                let verified_file = if key_created {
                    None
                } else {
                    match serde_json::from_slice::<PersistedGrantsEnvelope>(bytes.as_slice()) {
                        Ok(env) if env.version == 1 => {
                            let file = PersistedGrantsFile {
                                version: env.version,
                                policy_generation: env.policy_generation,
                                grants: env.grants,
                            };
                            match (
                                decode_call_digest(&env.mac_hex),
                                compute_grants_mac(&mac_key, &file)
                                    .ok()
                                    .and_then(|hex| decode_call_digest(&hex)),
                            ) {
                                (Some(actual), Some(expected))
                                    if constant_time_eq_32(&actual, &expected) =>
                                {
                                    Some(file)
                                }
                                _ => None,
                            }
                        }
                        Ok(_) | Err(_) => None,
                    }
                };
                match verified_file {
                    Some(file) => {
                        if file.policy_generation > 0 {
                            inner.policy_generation =
                                inner.policy_generation.max(file.policy_generation);
                        }
                        let current_policy = inner.policy_generation;
                        for row in file.grants {
                            // Reject expired, terminal, generation-less, wrong-gen, excessive-lifetime, or stale-policy rows fail-closed.
                            if now >= row.expires_at || row.terminal {
                                continue;
                            }
                            if row.generation != generation {
                                continue;
                            }
                            if row.issued_at <= 0
                                || row.issued_at > now.saturating_add(300)
                                || row.expires_at <= row.issued_at
                                || row.expires_at.saturating_sub(row.issued_at)
                                    > MAX_PERSISTED_GRANT_LIFETIME_SECS
                            {
                                continue;
                            }
                            if row.status.as_deref().is_some_and(|s| s != "active") {
                                continue;
                            }
                            let Some(row_policy_gen) = row.policy_generation.filter(|g| *g > 0)
                            else {
                                continue;
                            };
                            if row_policy_gen < current_policy {
                                continue;
                            }
                            if inner.pre_approvals.len() >= max_grants {
                                break;
                            }
                            let Some(digest) = decode_call_digest(&row.call_digest_hex) else {
                                continue;
                            };
                            let key = (row.session_id, digest, row.class);
                            if inner.pre_approvals.contains_key(&key) {
                                continue;
                            }
                            inner.pre_approvals.insert(
                                key,
                                Grant {
                                    grant: PreApprovalGrant {
                                        tool_name: row.tool_name,
                                        pending_event_id: row.pending_event_id,
                                    },
                                    generation,
                                    policy_generation: row_policy_gen,
                                    source: row.source,
                                    issued_at: row.issued_at,
                                    expires_at: Some(row.expires_at),
                                    monotonic_deadline: grant_monotonic_deadline(
                                        now,
                                        row.expires_at,
                                    ),
                                },
                            );
                        }
                    }
                    None => {
                        let quarantine = dir.join(format!(
                            "{APPROVALS_GRANTS_FILE}.corrupt-{now}-{}",
                            Uuid::new_v4()
                        ));
                        let _ = crate::sensitive_file::quarantine_non_symlink_file_sync(
                            &path,
                            &quarantine,
                        );
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        inner.persist_mac_key = Some(mac_key);
        inner.persist_path = Some(path);
        Ok(())
    }

    /// Number of Tier-1 pre-approval persistence failures observed.
    pub fn persistence_error_count(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .persist_error_count
    }

    /// Most recent Tier-1 pre-approval persistence failure, cleared on the next
    /// successful flush.
    pub fn last_persistence_error(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_persist_error
            .clone()
    }

    /// True if a kill-switch / drain / authority-invalidation clear has not yet
    /// been durably flushed to disk.
    pub fn has_pending_clear_flush(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_clear_flush
    }

    /// Number of retained entries (live + tombstones), for tests and diagnostics.
    pub fn entry_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Number of active consume-once pre-approval grants, for tests and diagnostics.
    pub fn pre_approval_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pre_approvals
            .len()
    }

    /// Run tombstone and expired-grant sweeping immediately.
    pub fn sweep_tombstones(&self) {
        let now = self.now();
        let retention = i64::try_from(self.tombstone_retention.as_secs()).unwrap_or(i64::MAX);
        let cutoff = now.saturating_sub(retention);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let stale_tokens: Vec<String> = inner
            .entries
            .iter()
            .filter(|(_, entry)| {
                matches!(entry.status, EntryStatus::Terminal(_))
                    && entry.resolved_at.unwrap_or(i64::MAX) < cutoff
            })
            .map(|(token, _)| token.clone())
            .collect();
        for token in stale_tokens {
            inner.entries.remove(&token);
        }
        let swept = inner.sweep_expired_pre_approvals(now);
        if inner.pending_clear_flush && inner.pre_approvals.is_empty() {
            if let Err(error) = inner.flush_cleared_grants(now) {
                tracing::error!(
                    kind = ?error.kind(),
                    "retry flush of cleared pre-approval grants failed"
                );
            }
        } else if swept {
            match inner.persist_pre_approvals(now) {
                Ok(()) => inner.record_persist_ok(),
                Err(error) => {
                    inner.record_persist_err(&error);
                    tracing::warn!(kind = ?error.kind(), "failed to persist swept pre-approval grants");
                }
            }
        }
    }

    fn ensure_deadline_worker(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut slot = self.deadline_task.lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let registry = self.clone();
        *slot = Some(tokio::spawn(async move {
            registry.run_deadline_wheel().await;
        }));
    }

    async fn run_deadline_wheel(self) {
        loop {
            let next = {
                let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = tokio::time::Instant::now();
                let mut due = Vec::new();
                while let Some(first) = inner.deadlines.first().cloned() {
                    if !inner
                        .entries
                        .get(&first.1)
                        .is_some_and(|entry| matches!(entry.status, EntryStatus::Live(_)))
                    {
                        inner.deadlines.pop_first();
                        continue;
                    }
                    if first.0 <= now {
                        inner.deadlines.pop_first();
                        due.push(first.1);
                    } else {
                        break;
                    }
                }
                let next_instant = inner.deadlines.first().map(|(instant, _)| *instant);
                (due, next_instant)
            };
            let (due, next_instant) = next;
            for token in due {
                self.resolve_expiry(&token);
            }
            if let Some(instant) = next_instant {
                tokio::select! {
                    _ = tokio::time::sleep_until(instant) => {}
                    _ = self.deadline_notify.notified() => {}
                }
            } else {
                // Exit cleanly when idle so dropped test registries never leak
                // background tasks; re-check under both locks to avoid a race
                // with a concurrent registration.
                let mut slot = self.deadline_task.lock().unwrap_or_else(|e| e.into_inner());
                let empty = self
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .deadlines
                    .is_empty();
                if empty {
                    *slot = None;
                    return;
                }
            }
        }
    }

    /// Subscribe to non-blocking pending/resolved approval lifecycle notifications.
    pub fn subscribe_lifecycle(&self) -> tokio::sync::broadcast::Receiver<ApprovalLifecycleEvent> {
        self.lifecycle_tx.subscribe()
    }

    /// Sets the observer told about approvals that end a repeat floor entry
    /// (called once, when the server is built).
    pub fn set_observer(&self, observer: std::sync::Arc<dyn ApprovalObserver>) {
        *self.observer.write().unwrap_or_else(|e| e.into_inner()) = Some(observer);
    }

    fn observer(&self) -> Option<std::sync::Arc<dyn ApprovalObserver>> {
        self.observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Attach the shared kill switch so approving decisions atomically fail
    /// closed to [`TerminalStatus::SweptKillSwitch`] while active.
    pub fn attach_kill_switch(
        &self,
        kill_switch: std::sync::Arc<crate::kill_switch::KillSwitchState>,
    ) {
        *self.kill_switch.write().unwrap_or_else(|e| e.into_inner()) = Some(kill_switch);
    }

    /// Return `true` when an attached kill switch is active.
    pub fn is_kill_switch_active(&self) -> bool {
        self.kill_switch
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|ks| ks.is_active_blocking())
    }

    /// Set the dashboard port for approval-URL rendering (called once at
    /// server build; a port of 0 means "unknown" and the notice falls back to
    /// a relative path).
    pub fn set_dashboard_port(&self, port: u16) {
        self.dashboard_port
            .store(port, std::sync::atomic::Ordering::Relaxed);
    }

    /// The local CE CLI action for one token (Community Edition has no web
    /// dashboard; operators approve or deny locally via `mw-proxy approve`).
    pub fn approval_url(&self, token: &str) -> String {
        format!("mw-proxy approve {token}")
    }

    /// The dashboard link that opens one audit event (U9: an expired card's
    /// registration row, named in its stub). Like [`Self::approval_url`], a
    /// relative path until the dashboard port is known.
    pub fn audit_event_url(&self, event_id: uuid::Uuid) -> String {
        let port = self
            .dashboard_port
            .load(std::sync::atomic::Ordering::Relaxed);
        if port == 0 {
            format!("/admin/audit?event_id={event_id}")
        } else {
            format!("http://127.0.0.1:{port}/admin/audit?event_id={event_id}")
        }
    }

    /// Spawn the tombstone sweeper (audit-retention clock). Idempotent; a
    /// no-op outside a tokio runtime so pure sync tests stay sync.
    pub fn start_tombstone_sweeper(&self) {
        let mut slot = self.sweep_task.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let registry = self.clone();
        // Tombstone sweep runs on the AUDIT-RETENTION clock (distinct from
        // the per-entry decision TTL); an hourly period is cheap and exact
        // enough for day-scale retention.
        let period = Duration::from_secs(3600);
        *slot = Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                registry.sweep_tombstones();
            }
        }));
    }

    /// Set active per-session approval ceiling limits (`0` = unlimited).
    pub fn set_ceiling_limits(
        &self,
        max_approvals_per_session: u32,
        max_asks_per_session_per_minute: u32,
    ) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.max_approvals_per_session = max_approvals_per_session;
        inner.max_asks_per_session_per_minute = max_asks_per_session_per_minute;
    }

    /// Override internal capacity for deterministic bounded-LRU testing.
    pub fn set_max_session_ceilings_for_test(&self, max_entries: usize) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.max_session_ceilings = max_entries.max(1);
    }

    /// Check whether `session_id` has reached its approval or rolling 60s ask
    /// ceiling, and if permitted and `record_ask == true`, record this ask in
    /// the session's rolling 60s window.
    pub fn check_session_ceiling(
        &self,
        session_id: &str,
        record_ask: bool,
        max_approvals_override: Option<u32>,
        max_asks_override: Option<u32>,
    ) -> Result<(), SessionCeilingViolation> {
        let clean = session_id.trim();
        if clean.is_empty() {
            return Ok(());
        }
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let max_approvals = max_approvals_override.unwrap_or(inner.max_approvals_per_session);
        let max_asks = max_asks_override.unwrap_or(inner.max_asks_per_session_per_minute);
        if max_approvals == 0 && max_asks == 0 && !inner.session_ceilings.contains_key(clean) {
            return Ok(());
        }
        let label = crate::file_leases::redact_session_label(clean);
        let entry = inner.touch_or_insert_session_ceiling(clean);
        RegistryInner::prune_ask_window(entry, now);
        entry.last_updated_at = now;

        if max_approvals > 0 && entry.granted_approvals >= max_approvals {
            entry.blocked_reason = Some(ApprovalCeilingReason::ApprovalCeilingReached);
            let asks_count = entry.ask_timestamps.len() as u32;
            let granted = entry.granted_approvals;
            return Err(SessionCeilingViolation {
                reason: ApprovalCeilingReason::ApprovalCeilingReached,
                session_id: clean.to_string(),
                session_label: label.clone(),
                granted_approvals: granted,
                max_approvals_per_session: max_approvals,
                asks_in_last_minute: asks_count,
                max_asks_per_session_per_minute: max_asks,
                message: format!(
                    "approval_ceiling_reached: session `{label}` reached {granted}/{max_approvals} granted approvals; start a new session or reset the session approval ceiling to allow further asks."
                ),
            });
        }

        let ask_limit_exceeded = if record_ask {
            entry.ask_timestamps.len() >= max_asks as usize
        } else {
            entry.ask_timestamps.len() > max_asks as usize
        };
        if max_asks > 0 && ask_limit_exceeded {
            entry.blocked_reason = Some(ApprovalCeilingReason::AskRateCeilingReached);
            let asks_count = entry.ask_timestamps.len() as u32;
            let granted = entry.granted_approvals;
            return Err(SessionCeilingViolation {
                reason: ApprovalCeilingReason::AskRateCeilingReached,
                session_id: clean.to_string(),
                session_label: label.clone(),
                granted_approvals: granted,
                max_approvals_per_session: max_approvals,
                asks_in_last_minute: asks_count,
                max_asks_per_session_per_minute: max_asks,
                message: format!(
                    "ask_rate_ceiling_reached: session `{label}` reached {asks_count}/{max_asks} interactive asks in 60s; wait for the window to expire or reset the session approval ceiling."
                ),
            });
        }

        if record_ask {
            entry.blocked_reason = None;
            if max_asks > 0 {
                if entry.ask_timestamps.len() >= MAX_ASK_WINDOW_TIMESTAMPS {
                    entry.ask_timestamps.pop_front();
                }
                entry.ask_timestamps.push_back(now);
            }
        } else if !(max_asks > 0 && entry.ask_timestamps.len() >= max_asks as usize) {
            entry.blocked_reason = None;
        }
        Ok(())
    }

    /// Record structured audit telemetry when a session approval ceiling blocks an ask.
    pub fn record_session_ask_ceiling_audit(
        &self,
        audit_context: &AuditEvent,
        violation: &SessionCeilingViolation,
    ) {
        let mut event = crate::redaction::redact_audit_event(
            audit_context,
            crate::redaction::default_effective_redact_keys(),
        );
        event.event_id = Uuid::new_v4();
        event.timestamp = chrono::Utc::now().to_rfc3339();
        event.session_id = violation.session_id.clone();
        event.tool_args_redacted = Value::Null;
        event.final_action = "Deny".to_string();
        event.decision_source = "approvals_ceiling".to_string();
        event.heuristic_result = format!("{}: {}", violation.reason.as_str(), violation.message);
        event.judge_reasoning = Some(violation.message.clone());
        event.approval_state = Some(violation.reason.as_str().to_string());
        event.enforced_outcome = None;
        self.sink.record(event);
    }

    /// Reset all approval ceiling counters and blocks for `session_id`.
    /// Returns `true` if the session had tracked ceiling state.
    pub fn reset_session_ceiling(&self, session_id: &str) -> bool {
        let clean = session_id.trim();
        if clean.is_empty() {
            return false;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(removed) = inner.session_ceilings.remove(clean) {
            inner.session_ceiling_lru.remove(&removed.lru_seq);
            true
        } else {
            false
        }
    }

    /// Current per-session approval ceiling snapshots, pruning stale 60s ask timestamps.
    pub fn session_ceiling_statuses(&self) -> Vec<SessionCeilingStatus> {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let max_approvals = inner.max_approvals_per_session;
        let max_asks = inner.max_asks_per_session_per_minute;
        let mut out = Vec::new();
        let keys: Vec<String> = inner.session_ceilings.keys().cloned().collect();
        for sid in keys {
            let Some(entry) = inner.session_ceilings.get_mut(&sid) else {
                continue;
            };
            RegistryInner::prune_ask_window(entry, now);
            let approval_reached = max_approvals > 0 && entry.granted_approvals >= max_approvals;
            let rate_reached = max_asks > 0 && entry.ask_timestamps.len() >= max_asks as usize;
            let blocked_reason = if approval_reached {
                Some(ApprovalCeilingReason::ApprovalCeilingReached)
            } else if rate_reached {
                Some(ApprovalCeilingReason::AskRateCeilingReached)
            } else {
                None
            };
            entry.blocked_reason = blocked_reason;
            if entry.granted_approvals == 0 && entry.ask_timestamps.is_empty() {
                continue;
            }
            out.push(SessionCeilingStatus {
                session_label: crate::file_leases::redact_session_label(&sid),
                session_id: sid,
                granted_approvals: entry.granted_approvals,
                asks_in_last_minute: entry.ask_timestamps.len() as u32,
                max_approvals_per_session: max_approvals,
                max_asks_per_session_per_minute: max_asks,
                approval_ceiling_reached: approval_reached,
                ask_rate_ceiling_reached: rate_reached,
                blocked_reason,
                last_updated_at: entry.last_updated_at,
            });
        }
        out.sort_by(|a, b| {
            b.blocked_reason
                .is_some()
                .cmp(&a.blocked_reason.is_some())
                .then(b.last_updated_at.cmp(&a.last_updated_at))
                .then(a.session_id.cmp(&b.session_id))
        });
        out
    }

    /// Record a reset event for auditability.
    pub fn record_session_ceiling_reset_audit(&self, session_id: &str, actor: &str) {
        let event = AuditEvent {
            event_id: Uuid::new_v4(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            session_id: session_id.trim().to_string(),
            tool_name: "__approval_ceiling__".to_string(),
            final_action: "Allow".to_string(),
            decision_source: "approvals_ceiling".to_string(),
            heuristic_result: "approval_ceiling_reset".to_string(),
            judge_reasoning: Some(format!(
                "Session approval ceiling counters reset by {}",
                crate::redaction::redact_text(actor)
            )),
            approval_actor_principal: Some(crate::redaction::redact_text(actor)),
            approval_state: Some("reset".to_string()),
            ..Default::default()
        };
        self.sink.record(event);
    }

    /// Register a pending decision. Emits the `approval_pending` event and
    /// spawns the TTL sweeper (own clock — never the stream idle timer).
    pub fn register(&self, request: RegisterRequest) -> RegisteredApproval {
        self.register_with_audit_context(request, AuditEvent::default())
    }

    /// Register a decision with the original evaluated request context.
    /// The registry owns lifecycle identity/status; callers cannot supply them.
    /// Context is redacted again before entering pending memory or the sink.
    pub fn register_with_audit_context(
        &self,
        request: RegisterRequest,
        audit_context: AuditEvent,
    ) -> RegisteredApproval {
        self.register_with_class(request, HoldClass::Shared, audit_context)
    }

    /// [`Self::register_with_audit_context`] counting the hold against
    /// `class`'s budget: `request.max_concurrent_holds` holds of the same
    /// class at once, the rest queued.
    pub fn register_with_class(
        &self,
        request: RegisterRequest,
        class: HoldClass,
        audit_context: AuditEvent,
    ) -> RegisteredApproval {
        match self.register_inner(request, class, audit_context, FloorTerms::default(), &[]) {
            Ok(registered) => registered,
            Err(_) => unreachable!("only a floored registration is ever refused"),
        }
    }

    /// Registers a card under the repeat floor's terms (judge-repeat-floor.md
    /// F2, r7). A floored card refuses, under the registry's own lock, when a
    /// live entry for the same `(session_id, call_digest)` exists (no
    /// check-then-act, review #16444 (1)), and otherwise always expires to
    /// Deny, whatever `request.expiry_action` says. Every card keeps the floor
    /// keys an operator surface's approval of it ends. Production code reaches
    /// this only through the proxy's `register_or_refuse_repeat`.
    /// Non-blocking helper projecting a [`PendingApprovalView`] with operator
    /// custom `redact_keys` for desktop/peer notification cards.
    pub fn project_pending_view_with_redact_keys(
        view: &PendingApprovalView,
        redact_keys: &[String],
    ) -> PendingApprovalView {
        if redact_keys.is_empty() {
            return view.clone();
        }
        let mut projected = view.clone();
        projected.args_redacted = crate::redaction::redact_json(&view.args_redacted, redact_keys);
        projected.judge_reasoning =
            crate::redaction::redact_text_with_keys(&view.judge_reasoning, redact_keys);
        projected.tool_name = crate::redaction::redact_text_with_keys(&view.tool_name, redact_keys);
        projected.target_paths = view
            .target_paths
            .iter()
            .map(|p| crate::redaction::redact_text_with_keys(p, redact_keys))
            .collect();
        projected.audit_context = Box::new(crate::redaction::redact_audit_event(
            &view.audit_context,
            redact_keys,
        ));
        projected
    }

    pub fn register_with_floor(
        &self,
        request: RegisterRequest,
        class: HoldClass,
        audit_context: AuditEvent,
        terms: FloorTerms,
    ) -> Result<RegisteredApproval, PendingRepeat> {
        self.register_inner(request, class, audit_context, terms, &[])
    }

    /// Variant of [`Self::register_with_floor`] applying operator custom `redact_keys`
    /// in addition to the default redaction set.
    pub fn register_with_floor_and_redact_keys(
        &self,
        request: RegisterRequest,
        class: HoldClass,
        audit_context: AuditEvent,
        terms: FloorTerms,
        redact_keys: &[String],
    ) -> Result<RegisteredApproval, PendingRepeat> {
        self.register_inner(request, class, audit_context, terms, redact_keys)
    }

    fn register_inner(
        &self,
        mut request: RegisterRequest,
        class: HoldClass,
        audit_context: AuditEvent,
        terms: FloorTerms,
        extra_redact_keys: &[String],
    ) -> Result<RegisteredApproval, PendingRepeat> {
        let FloorTerms {
            floored,
            keys: floor_keys,
        } = terms;
        if floored {
            request.expiry_action = crate::config::ExpiryAction::Deny;
        }
        let effective_keys: Vec<String> = if extra_redact_keys.is_empty() {
            crate::redaction::default_effective_redact_keys().to_vec()
        } else {
            let mut merged = crate::redaction::default_effective_redact_keys().to_vec();
            for key in extra_redact_keys {
                if !key.trim().is_empty() {
                    merged.push(key.clone());
                }
            }
            merged
        };
        let mut audit_context =
            crate::redaction::redact_audit_event(&audit_context, &effective_keys);
        // These are supplied by the registration/lifecycle itself. Do not keep
        // duplicate argument payloads or inherit another approval's identity.
        audit_context.tool_args_redacted = Value::Null;
        audit_context.approval_token = None;
        audit_context.approval_state = None;
        audit_context.approval_ref_event_id = None;
        audit_context.approval_actor_principal = None;
        audit_context.approval_actor_session_id = None;
        audit_context.approval_rationale = None;
        audit_context.enforced_outcome = None;
        let token = Uuid::new_v4().to_string();
        let now = self.now();
        let ttl_i64 = i64::try_from(request.ttl_secs).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl_i64);
        let pending_event_id = Uuid::new_v4();

        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if floored
            && let Some(twin) = inner.entries.values().find(|entry| {
                matches!(entry.status, EntryStatus::Live(_))
                    && entry.view.session_id == request.session_id
                    && entry.call_digest == request.call_digest
            })
        {
            return Err(PendingRepeat {
                pending_event_id: twin.view.pending_event_id,
            });
        }
        let evicted_events = inner.evict_for_capacity(now);
        let live_holds = Self::count_live_holds(&inner, class);
        let state = if request.want_hold && live_holds < request.max_concurrent_holds.max(1) {
            PendingState::Held
        } else {
            PendingState::Queued
        };
        // Registration is a projection boundary. Callers should redact before
        // constructing this request, but the registry also applies the
        // default content rules (plus any custom keys) so credentials cannot
        // persist in pending memory or audit events.
        let args_redacted =
            crate::redaction::redact_json(&request.args_redacted, extra_redact_keys);
        let judge_reasoning =
            crate::redaction::redact_text_with_keys(&request.judge_reasoning, extra_redact_keys);
        let parent_session_id = audit_context
            .client_context
            .as_ref()
            .and_then(|ctx| ctx.parent_session_id.clone())
            .map(|s| crate::redaction::redact_text(s.trim()))
            .filter(|s| !s.is_empty());
        let terminal_id = audit_context
            .client_context
            .as_ref()
            .and_then(|ctx| ctx.terminal_id.clone())
            .map(|s| crate::redaction::redact_text(s.trim()))
            .filter(|s| !s.is_empty());
        let risk_level = (!audit_context.risk_level.trim().is_empty())
            .then(|| crate::redaction::redact_text(audit_context.risk_level.trim()));
        let rule_id = derive_rule_id(&audit_context)
            .map(|s| crate::redaction::redact_text(s.trim()))
            .filter(|s| !s.is_empty());
        let verdict_source = derive_verdict_source(&audit_context)
            .map(|s| crate::redaction::redact_text(s.trim()))
            .filter(|s| !s.is_empty());
        let project_root = audit_context
            .client_identity
            .as_deref()
            .and_then(|id| id.project_dir.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(crate::redaction::redact_text);
        let cwd = audit_context
            .client_identity
            .as_deref()
            .and_then(|id| id.cwd.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(crate::redaction::redact_text);
        let base_cwd = cwd.as_deref().or(project_root.as_deref()).map(Path::new);
        let (target_paths, target_paths_truncated) = extract_approval_target_paths_with_truncation(
            &request.tool_name,
            &audit_context.provider,
            &args_redacted,
            base_cwd,
        );
        let view = PendingApprovalView {
            token: token.clone(),
            session_id: request.session_id,
            parent_session_id,
            terminal_id,
            trace_id: request.trace_id,
            tool_name: request.tool_name,
            call_id: request.call_id,
            args_redacted,
            judge_reasoning,
            state,
            hold_class: class,
            risk_level,
            rule_id,
            verdict_source,
            floored,
            project_root,
            cwd,
            target_paths,
            created_at: now,
            expires_at,
            pending_event_id,
            audit_context: Box::new(audit_context),
            waiter_closed: false,
        };
        let generation = inner.authority_generation;
        inner.entries.insert(
            token.clone(),
            Entry {
                status: EntryStatus::Live(sender),
                expiry_action: request.expiry_action,
                attempted: None,
                resolved_at: None,
                call_digest: request.call_digest,
                class,
                generation,
                held_approval_consumed: false,
                floored,
                floor_keys,
                expiry_released: false,
                retry_grant_issued: false,
                retry_grant_expires_at: None,
                decision_source: None,
                decision_attribution: None,
                target_paths_truncated,
                view: view.clone(),
            },
        );
        let scheduled = if tokio::runtime::Handle::try_current().is_ok() {
            let sleep_secs = request.ttl_secs.clamp(1, MAX_DEADLINE_SLEEP_SECS);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(sleep_secs);
            inner.deadlines.insert((deadline, token.clone()));
            true
        } else {
            false
        };
        drop(inner);

        for (evicted_view, evicted_status, evicted_event_id) in evicted_events {
            self.sink.record(self.decision_event_with_expiry(
                &evicted_view,
                evicted_status,
                evicted_event_id,
                false,
            ));
            let _ = self.lifecycle_tx.send(ApprovalLifecycleEvent::Resolved {
                view: Box::new(evicted_view),
                status: evicted_status,
                decision_source: None,
                attribution: None,
            });
        }

        self.sink.record(Self::lifecycle_event(
            &view,
            pending_event_id,
            "approval_pending",
            state.as_str(),
            None,
        ));
        let _ = self
            .lifecycle_tx
            .send(ApprovalLifecycleEvent::Pending(Box::new(view.clone())));

        if scheduled {
            self.ensure_deadline_worker();
            self.deadline_notify.notify_one();
        }

        Ok(RegisteredApproval {
            token,
            receiver,
            state,
            expires_at,
        })
    }

    /// Operator decision through the TOKEN-URL decision endpoint. CAS
    /// first-wins for live HOLDS; a live QUEUED entry never resolves here
    /// (remediation M2): the in-band URL is a receipt-only surface after
    /// degradation, and queued decisions are reserved for the authenticated
    /// dashboard operator path ([`DecisionRegistry::operator_decide`]).
    pub fn decide(&self, token: &str, decision: OperatorDecision) -> DecideOutcome {
        self.decide_with_source(token, decision, DecisionSource::Bearer)
    }

    /// [`Self::decide`] saying who decided: only a
    /// [`DecisionSource::ProtectedSession`] or [`DecisionSource::Desktop`]
    /// approval ends a repeat floor entry.
    pub fn decide_as(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
    ) -> DecideOutcome {
        self.decide_with_source_and_attribution(token, decision, source, None)
    }

    /// [`Self::decide_as`] attaching redacted actor attribution (principal,
    /// actor session ID, rationale) to the terminal audit row and approval
    /// history while strictly preserving the held-only queued gate (`M2`).
    pub fn decide_as_with_attribution(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
        attribution: Option<DecisionAttribution>,
    ) -> DecideOutcome {
        self.decide_with_source_and_attribution(token, decision, source, attribution)
    }

    /// [`Self::operator_decide`] saying who decided (see [`Self::decide_as`]).
    pub fn operator_decide_as(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
    ) -> DecideOutcome {
        self.operator_decide_with_source(token, decision, source)
    }

    /// Decision from a local desktop notification created by this proxy.
    /// The caller must validate the notification server's sender and bind its
    /// own notification id to a still-pending token before invoking this API.
    /// This trusted operator surface resolves held and queued entries like
    /// [`Self::operator_decide`]; the token-URL [`Self::decide`] policy remains
    /// held-only. A successful click is audited as `desktop`; an elapsed TTL
    /// retains normal expiry behavior and is never recorded as an operator
    /// decision.
    pub fn desktop_decide(&self, token: &str, decision: OperatorDecision) -> DecideOutcome {
        self.operator_decide_with_source(token, decision, DecisionSource::Desktop)
    }

    fn decide_with_source(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
    ) -> DecideOutcome {
        self.decide_with_source_and_attribution(token, decision, source, None)
    }

    fn decide_with_source_and_attribution(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
        attribution: Option<DecisionAttribution>,
    ) -> DecideOutcome {
        // Gate BEFORE the CAS: a queued entry must not resolve via URL POST.
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.entries.get(token)
                && matches!(entry.status, EntryStatus::Live(_))
                && entry.view.state == PendingState::Queued
            {
                return DecideOutcome::QueuedReadOnly;
            }
        }
        self.operator_decide_with_source_reason_and_attribution(
            token,
            decision,
            source,
            None,
            attribution,
        )
    }

    /// Operator decision through the authenticated DASHBOARD surface. This is
    /// the operator path: it resolves live queued entries (granting the
    /// consume-once pre-approval on approve — C2) and live holds alike.
    pub fn operator_decide(&self, token: &str, decision: OperatorDecision) -> DecideOutcome {
        self.operator_decide_with_source(token, decision, DecisionSource::Bearer)
    }

    /// Like [`Self::operator_decide_as`], attaching an optional single-line
    /// redacted operator reason (used by the local CLI on `--reason`).
    pub fn operator_decide_with_source_and_reason(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
        reason: Option<&str>,
    ) -> DecideOutcome {
        self.operator_decide_with_source_reason_and_attribution(
            token, decision, source, reason, None,
        )
    }

    fn operator_decide_with_source_reason_and_attribution(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
        reason: Option<&str>,
        attribution: Option<DecisionAttribution>,
    ) -> DecideOutcome {
        let cleaned_reason = reason
            .map(sanitize_operator_reason)
            .filter(|text| !text.is_empty());
        let cleaned_attribution = attribution.and_then(|attr| attr.sanitized());
        let deny_reason = cleaned_reason
            .clone()
            .or_else(|| {
                cleaned_attribution
                    .as_ref()
                    .and_then(|attr| attr.rationale.clone())
            })
            .unwrap_or_else(|| "operator denied".into());
        let resolution = match decision {
            OperatorDecision::Approve => ApprovalResolution::Approved,
            OperatorDecision::Deny => ApprovalResolution::Denied {
                reason: deny_reason,
            },
        };
        let want_status = match decision {
            OperatorDecision::Approve => TerminalStatus::Approved,
            OperatorDecision::Deny => TerminalStatus::Denied,
        };
        let approving = matches!(decision, OperatorDecision::Approve);
        // Antinomy #012 Bug 2: enforce `check_deadline = true` unconditionally
        // for ALL `DecisionSource` variants (Dashboard, Bearer, Desktop,
        // Extension, CoordinatorDelegated), and perform CAS + `ApprovedNoClient`
        // + queued `pre_approvals` insertion atomically under ONE `self.inner.lock()`.
        match self.cas_resolve_inner(
            token,
            want_status,
            resolution,
            want_status,
            approving,
            true,
            Some(source),
            cleaned_attribution.clone(),
        ) {
            CasOutcome::Won {
                view,
                status: final_status,
                pending_event_id,
                floor_keys,
                clear_floor,
                ..
            } => {
                let mut event = self.decision_event_with_expiry(
                    &view,
                    final_status,
                    pending_event_id,
                    final_status == TerminalStatus::Expired
                        && self.was_expiry_released(&view.token),
                );
                // A late decision can discover an expiry or authority sweep
                // before the TTL wheel runs. Preserve the automatic transition's source.
                let (emitted_source, emitted_attribution) = if !matches!(
                    final_status,
                    TerminalStatus::Expired
                        | TerminalStatus::SweptAuthority
                        | TerminalStatus::SweptKillSwitch
                ) {
                    event.decision_source = source.as_str().into();
                    if let Some(reason_text) = &cleaned_reason {
                        if event.heuristic_result.is_empty() {
                            event.heuristic_result = format!("operator reason: {reason_text}");
                        } else {
                            event.heuristic_result = format!(
                                "{}; operator reason: {reason_text}",
                                event.heuristic_result
                            );
                        }
                    }
                    if let Some(attr) = &cleaned_attribution {
                        event.approval_actor_principal = attr.actor_principal.clone();
                        event.approval_actor_session_id = attr.actor_session_id.clone();
                        event.approval_rationale = attr.rationale.clone();
                    }
                    (
                        Some(source.as_str().to_string()),
                        cleaned_attribution.clone(),
                    )
                } else {
                    (None, None)
                };
                self.sink.record(event);
                let _ = self.lifecycle_tx.send(ApprovalLifecycleEvent::Resolved {
                    view: view.clone(),
                    status: final_status,
                    decision_source: emitted_source,
                    attribution: emitted_attribution,
                });
                // The repeat floor ends for this exact call only when an
                // operator surface approved it AND it was NOT a Held
                // `ApprovedNoClient` (which never executed).
                if clear_floor
                    && source.is_operator_surface()
                    && let Some(observer) = self.observer()
                {
                    for (scope, digest) in floor_keys {
                        observer.operator_approved(&scope, digest);
                    }
                }
                DecideOutcome::Resolved(final_status)
            }
            CasOutcome::Lost { status } => DecideOutcome::AlreadyResolved(status),
            CasOutcome::UnknownToken => DecideOutcome::UnknownToken,
        }
    }

    fn operator_decide_with_source(
        &self,
        token: &str,
        decision: OperatorDecision,
        source: DecisionSource,
    ) -> DecideOutcome {
        self.operator_decide_with_source_and_reason(token, decision, source, None)
    }

    /// TTL sweeper entry point. Fires the configured expiry action.
    pub fn resolve_expiry(&self, token: &str) {
        let (resolution, approving) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner.entries.get(token) else {
                return;
            };
            if !matches!(entry.status, EntryStatus::Live(_)) {
                return;
            }
            // A floored card always expires to Deny (also forced at
            // registration; this is the second guard).
            let expiry_action = if entry.floored {
                crate::config::ExpiryAction::Deny
            } else {
                entry.expiry_action
            };
            match expiry_action {
                crate::config::ExpiryAction::Deny => (
                    ApprovalResolution::Denied {
                        reason: "approval expired".into(),
                    },
                    false,
                ),
                crate::config::ExpiryAction::Allow => (ApprovalResolution::Approved, true),
            }
        };
        if let CasOutcome::Won {
            view,
            status,
            pending_event_id,
            ..
        } = self.cas_resolve(
            token,
            TerminalStatus::Expired,
            resolution,
            TerminalStatus::Expired,
            approving,
        ) {
            self.sink.record(self.decision_event_with_expiry(
                &view,
                status,
                pending_event_id,
                self.was_expiry_released(&view.token),
            ));
            let _ = self.lifecycle_tx.send(ApprovalLifecycleEvent::Resolved {
                view,
                status,
                decision_source: None,
                attribution: None,
            });
        }
    }

    /// The client withdrew (its waiting request went away, or it reported
    /// that the call already ran or was refused): CAS to
    /// [`TerminalStatus::WithdrawnByClient`] and record the decision event.
    /// Unlike [`Self::resolve_expiry`], `expiry_action` never applies.
    pub fn withdraw(&self, token: &str) -> DecideOutcome {
        match self.cas_resolve(
            token,
            TerminalStatus::WithdrawnByClient,
            ApprovalResolution::Denied {
                reason: "withdrawn by the client".into(),
            },
            TerminalStatus::WithdrawnByClient,
            false,
        ) {
            CasOutcome::Won {
                view,
                status,
                pending_event_id,
                ..
            } => {
                self.sink
                    .record(self.decision_event(&view, status, pending_event_id));
                let _ = self.lifecycle_tx.send(ApprovalLifecycleEvent::Resolved {
                    view,
                    status,
                    decision_source: None,
                    attribution: None,
                });
                DecideOutcome::Resolved(status)
            }
            CasOutcome::Lost { status } => DecideOutcome::AlreadyResolved(status),
            CasOutcome::UnknownToken => DecideOutcome::UnknownToken,
        }
    }

    /// Kill-switch activation: clear ALL consume-once pre-approval grants and
    /// deny sweep across ALL pendings (holds + queue), decision events recorded.
    pub fn sweep_kill_switch(&self) {
        self.clear_pre_approvals();
        self.sweep_all(TerminalStatus::SweptKillSwitch, "kill switch active", true);
        self.clear_pre_approvals();
    }

    /// Config reload: resolve-as-deny + drain in-flight holds, advance
    /// `policy_generation`, and drop pre-approval grants from older policy
    /// generations. Queued entries stay pending and re-evaluate against the
    /// new config (decision 1).
    pub fn sweep_reload(&self) {
        {
            let now = self.now();
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.policy_generation = inner.policy_generation.saturating_add(1);
            let had_grants = !inner.pre_approvals.is_empty();
            inner.pre_approvals.clear();
            if (had_grants || inner.pending_clear_flush)
                && let Err(error) = inner.flush_cleared_grants(now)
            {
                tracing::error!(
                    kind = ?error.kind(),
                    "failed to persist cleared pre-approval grants on reload sweep"
                );
            }
        }
        self.sweep_all(TerminalStatus::SweptReload, "config reload", false);
    }

    /// `approvals` disabled: clear ALL consume-once pre-approval grants and
    /// inert-drain everything (decision 3).
    pub fn drain_inert(&self) {
        self.clear_pre_approvals();
        self.sweep_all(TerminalStatus::SweptDisabled, "approvals disabled", true);
        self.clear_pre_approvals();
    }

    /// Clear all in-memory pre-approval grants and durably flush the cleared
    /// state to Tier-1 persistence, returning any I/O error to callers.
    pub fn clear_pre_approvals_checked(&self) -> io::Result<()> {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let had_grants = !inner.pre_approvals.is_empty();
        inner.pre_approvals.clear();
        if had_grants || inner.pending_clear_flush {
            inner.flush_cleared_grants(now)
        } else {
            Ok(())
        }
    }

    fn clear_pre_approvals(&self) {
        if let Err(error) = self.clear_pre_approvals_checked() {
            tracing::error!(
                kind = ?error.kind(),
                "failed to durably persist cleared pre-approval grants; pending retry latched"
            );
        }
    }

    /// The embedder's approval authority ended (for example the licence no
    /// longer grants approvals). Irreversible for everything that exists now:
    /// the generation advances and every pre-approval grant is dropped under
    /// one lock, so no grant or approval from before can be used, even if
    /// authority later returns; then every live entry (held and queued) is
    /// swept as denied. An approval racing this sweep resolves as swept.
    pub fn invalidate_authority(&self) {
        self.judge_delegations.invalidate_authority();
        {
            let now = self.now();
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.authority_generation = inner.authority_generation.saturating_add(1);
            let had_grants = !inner.pre_approvals.is_empty();
            inner.pre_approvals.clear();
            if (had_grants || inner.pending_clear_flush)
                && let Err(error) = inner.flush_cleared_grants(now)
            {
                tracing::error!(
                    kind = ?error.kind(),
                    "failed to durably persist authority-invalidated pre-approval grants; pending retry latched"
                );
            }
        }
        self.sweep_all(
            TerminalStatus::SweptAuthority,
            "approval authority ended",
            true,
        );
    }

    /// Owner-enrolled judge evidence shares this dashboard's authority lifecycle.
    pub fn judge_delegations(&self) -> &crate::judge_delegation::DelegationRegistry {
        &self.judge_delegations
    }

    fn sweep_all(&self, status: TerminalStatus, reason: &str, include_queued: bool) {
        let tokens: Vec<String> = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .entries
                .iter()
                .filter(|(_, entry)| {
                    matches!(entry.status, EntryStatus::Live(_))
                        && (include_queued || entry.view.state == PendingState::Held)
                })
                .map(|(token, _)| token.clone())
                .collect()
        };
        for token in tokens {
            let resolution = ApprovalResolution::Denied {
                reason: reason.to_string(),
            };
            if let CasOutcome::Won {
                view,
                status: resolved,
                pending_event_id,
                ..
            } = self.cas_resolve(&token, status, resolution, status, false)
            {
                self.sink
                    .record(self.decision_event(&view, resolved, pending_event_id));
                let _ = self.lifecycle_tx.send(ApprovalLifecycleEvent::Resolved {
                    view,
                    status: resolved,
                    decision_source: None,
                    attribution: None,
                });
            }
        }
    }

    /// Grant a consume-once Shared pre-approval (queue-mode approve).
    pub fn grant_pre_approval(&self, session_id: &str, call_digest: CallDigest) {
        self.grant_pre_approval_for(session_id, call_digest, HoldClass::Shared, "");
    }

    /// Grant a consume-once pre-approval of `class` for `tool_name`, with no
    /// recorded origin (an operator decision records its own, see `decide`).
    pub fn grant_pre_approval_for(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        class: HoldClass,
        tool_name: &str,
    ) {
        self.grant_pre_approval_for_until(session_id, call_digest, class, tool_name, None);
    }

    /// Grant a consume-once pre-approval of `class` for `tool_name`, bounded by
    /// the minimum of `expires_at` (when supplied) and `now + DEFAULT_DIRECT_GRANT_TTL_SECS`.
    pub fn grant_pre_approval_for_until(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        class: HoldClass,
        tool_name: &str,
        expires_at: Option<i64>,
    ) {
        let now = self.now();
        let max_exp = now.saturating_add(DEFAULT_DIRECT_GRANT_TTL_SECS);
        let bounded_exp = expires_at.map_or(max_exp, |exp| exp.min(max_exp));
        if bounded_exp <= now {
            return;
        }
        let (generation, policy_generation) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (inner.authority_generation, inner.policy_generation)
        };
        self.insert_grant(
            session_id,
            call_digest,
            class,
            Grant {
                grant: PreApprovalGrant {
                    tool_name: tool_name.to_string(),
                    pending_event_id: None,
                },
                generation,
                policy_generation,
                source: None,
                issued_at: now,
                expires_at: Some(bounded_exp),
                monotonic_deadline: grant_monotonic_deadline(now, bounded_exp),
            },
        );
    }

    /// Inserts only while `generation` is still current: an approval decided
    /// before an authority revocation never becomes a usable grant after it.
    /// Direct grants receive a bounded TTL ([`DEFAULT_DIRECT_GRANT_TTL_SECS`]).
    #[allow(dead_code)]
    fn insert_pre_approval(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        class: HoldClass,
        grant: PreApprovalGrant,
        generation: u64,
    ) -> bool {
        let now = self.now();
        let policy_generation = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .policy_generation;
        let exp = now.saturating_add(DEFAULT_DIRECT_GRANT_TTL_SECS);
        self.insert_grant(
            session_id,
            call_digest,
            class,
            Grant {
                grant,
                generation,
                policy_generation,
                source: None,
                issued_at: now,
                expires_at: Some(exp),
                monotonic_deadline: grant_monotonic_deadline(now, exp),
            },
        )
    }

    /// [`Self::insert_pre_approval`] with the deciding source, non-overwrite
    /// collision protection, and bounded capacity.
    fn insert_grant(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        class: HoldClass,
        grant: Grant,
    ) -> bool {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if grant.generation != inner.authority_generation {
            return false;
        }
        let key = (session_id.to_string(), call_digest, class);
        let mono_now = std::time::Instant::now();
        if let Some(existing) = inner.pre_approvals.get(&key) {
            let active = existing.generation == inner.authority_generation
                && existing.is_live(now, mono_now);
            if active {
                return false;
            }
            inner.pre_approvals.remove(&key);
        }
        if inner.pre_approvals.len() >= inner.max_pre_approvals {
            inner.sweep_expired_pre_approvals(now);
            if inner.pre_approvals.len() >= inner.max_pre_approvals {
                return false;
            }
        }
        inner.pre_approvals.insert(key.clone(), grant);
        match inner.persist_pre_approvals(now) {
            Ok(()) => inner.record_persist_ok(),
            Err(error) => {
                inner.pre_approvals.remove(&key);
                inner.record_persist_err(&error);
                tracing::warn!(kind = ?error.kind(), "failed to persist pre-approval grant; rolled back");
                return false;
            }
        }
        true
    }

    /// Consume-once check of a Shared grant (routed and Codex retries).
    /// `true` exactly once per grant. Ends the grant's own key's floor entry;
    /// production code says which entries with [`Self::take_pre_approval_ending`].
    pub fn take_pre_approval(&self, session_id: &str, call_digest: CallDigest) -> bool {
        self.take_pre_approval_ending(session_id, call_digest, &[])
    }

    /// [`Self::take_pre_approval`], ending the floor entries the consuming
    /// evaluation recorded (`ends`; empty: the grant's own key). The retry's
    /// entries, not the approved card's: a Claude Code `Bash` retry may carry a
    /// reworded `description`, so its floor digest differs (judge-repeat-floor.md r7).
    pub fn take_pre_approval_ending(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
    ) -> bool {
        self.take_shared_grant(session_id, call_digest, ends)
            .is_some()
    }

    /// [`Self::take_pre_approval_ending`] for a routed retry (U10, review #22677
    /// condition 4): when it takes the grant, the audit gets a row that names
    /// the approval it used (`approval_ref_event_id`) and is the consuming
    /// request's own context (`consumer`: its approval audit context, with its
    /// trace, call, route and model), redacted as a registration's is, with
    /// `final_action` [`APPROVAL_CONSUMED_ACTION`] (a lifecycle row like the
    /// `approval_*` decision rows, counted as allowed) and `approval_state`
    /// `pre_approval_consumed`.
    pub fn take_pre_approval_for(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
        consumer: &AuditEvent,
    ) -> bool {
        match self.take_consumption_row(session_id, call_digest, ends, consumer) {
            Some(event) => {
                self.sink.record(event);
                true
            }
            None => false,
        }
    }

    /// [`Self::take_pre_approval_for`] for a caller whose answer can still be
    /// withheld after the take (the hook gateway's deadline and session-stop
    /// guards; review #22937 point 3): the grant is taken now, and its row is
    /// written when the caller knows the outcome. [`DeferredConsumption::delivered`]
    /// writes the [`APPROVAL_CONSUMED_ACTION`] row; dropped undelivered, it
    /// writes [`APPROVAL_CONSUMED_WITHHELD_ACTION`]. Either way the grant
    /// stays consumed.
    pub fn take_pre_approval_deferred(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
        consumer: &AuditEvent,
    ) -> Option<DeferredConsumption> {
        let event = self.take_consumption_row(session_id, call_digest, ends, consumer)?;
        Some(DeferredConsumption {
            inner: std::sync::Arc::new(DeferredInner {
                event: Mutex::new(Some(event)),
                sink: self.sink.clone(),
            }),
        })
    }

    /// Takes the grant and builds its consumption row, unrecorded.
    fn take_consumption_row(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
        consumer: &AuditEvent,
    ) -> Option<AuditEvent> {
        let grant = self.take_shared_grant(session_id, call_digest, ends)?;
        let mut event = crate::redaction::redact_audit_event(
            consumer,
            crate::redaction::default_effective_redact_keys(),
        );
        event.timestamp = chrono::Utc::now().to_rfc3339();
        event.event_id = Uuid::new_v4();
        event.session_id = session_id.to_string();
        if event.tool_name.is_empty() {
            event.tool_name = grant.grant.tool_name.clone();
        }
        event.tool_args_redacted = Value::Null;
        event.final_action = APPROVAL_CONSUMED_ACTION.into();
        event.decision_source = "approvals".into();
        event.approval_token = None;
        event.approval_state = Some("pre_approval_consumed".into());
        event.approval_ref_event_id = grant.grant.pending_event_id;
        event.enforced_outcome = None;
        Some(event)
    }

    /// Takes a live Shared grant once: of the current authority generation
    /// and before its expiry.
    fn take_shared_grant(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
    ) -> Option<Grant> {
        let taken = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let current = inner.authority_generation;
            let now = self.now();
            if inner.pending_clear_flush && inner.flush_cleared_grants(now).is_err() {
                return None;
            }
            let key = (session_id.to_string(), call_digest, HoldClass::Shared);
            let grant = inner.pre_approvals.remove(&key)?;
            if grant.generation != current || !grant.is_live(now, std::time::Instant::now()) {
                let _ = inner.persist_pre_approvals(now);
                return None;
            }
            match inner.persist_pre_approvals(now) {
                Ok(()) => {
                    inner.record_persist_ok();
                    Some(grant)
                }
                Err(error) => {
                    // Fail closed: roll back in-memory removal and refuse execution
                    // so unpersisted consumption cannot enable post-restart replay.
                    inner.pre_approvals.insert(key, grant);
                    inner.record_persist_err(&error);
                    tracing::error!(
                        kind = ?error.kind(),
                        "failed to persist consumed Shared grant; rolling back and denying execution"
                    );
                    None
                }
            }
        };
        let grant = taken?;
        self.notify_consumed(session_id, call_digest, &grant, ends);
        Some(grant)
    }

    /// The retry consumed an operator surface's grant: the repeat floor entry
    /// it just recorded ends, so a third identical call is judged afresh
    /// (judge-repeat-floor.md F2, Queue). A bearer's grant passes the retry
    /// but ends nothing (review #16467).
    fn notify_consumed(
        &self,
        session_id: &str,
        call_digest: CallDigest,
        grant: &Grant,
        ends: &[FloorKey],
    ) {
        if !grant
            .source
            .is_some_and(DecisionSource::is_operator_surface)
        {
            return;
        }
        let Some(observer) = self.observer() else {
            return;
        };
        if ends.is_empty() {
            observer.pre_approval_consumed(session_id, call_digest);
        }
        for (scope, digest) in ends {
            observer.pre_approval_consumed(scope, *digest);
        }
    }

    /// Consume-once check of a Claude Code grant: only a Claude Code entry's
    /// approval (a protected operator session's) for the same tool counts.
    /// Returns the consumed grant, so the retry's audit row can name the
    /// approval it used.
    pub fn take_claude_code_pre_approval(
        &self,
        session_id: &str,
        tool_name: &str,
        call_digest: CallDigest,
    ) -> Option<PreApprovalGrant> {
        self.take_claude_code_pre_approval_ending(session_id, tool_name, call_digest, &[])
    }

    /// [`Self::take_claude_code_pre_approval`], ending the floor entries the
    /// consuming evaluation recorded (see [`Self::take_pre_approval_ending`]).
    /// Enforces bounded grant TTL expiry on take (Antinomy #012 Bug 5).
    pub fn take_claude_code_pre_approval_ending(
        &self,
        session_id: &str,
        tool_name: &str,
        call_digest: CallDigest,
        ends: &[FloorKey],
    ) -> Option<PreApprovalGrant> {
        let taken = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = self.now();
            let current = inner.authority_generation;
            if inner.pending_clear_flush && inner.flush_cleared_grants(now).is_err() {
                return None;
            }
            let key = (session_id.to_string(), call_digest, HoldClass::ClaudeCode);
            let existing = inner.pre_approvals.get(&key)?;
            // Evict expired or stale-generation grant regardless of tool_name.
            if existing.generation != current || !existing.is_live(now, std::time::Instant::now()) {
                inner.pre_approvals.remove(&key);
                let _ = inner.persist_pre_approvals(now);
                return None;
            }
            if existing.grant.tool_name != tool_name {
                return None;
            }
            let grant = inner.pre_approvals.remove(&key)?;
            match inner.persist_pre_approvals(now) {
                Ok(()) => {
                    inner.record_persist_ok();
                    Some(grant)
                }
                Err(error) => {
                    // Fail closed: roll back in-memory removal and refuse execution
                    // so unpersisted consumption cannot enable post-restart replay.
                    inner.pre_approvals.insert(key, grant);
                    inner.record_persist_err(&error);
                    tracing::error!(
                        kind = ?error.kind(),
                        "failed to persist consumed Claude Code grant; rolling back and denying execution"
                    );
                    None
                }
            }
        };
        let grant = taken?;
        self.notify_consumed(session_id, call_digest, &grant, ends);
        Some(grant.grant)
    }

    /// Consume this exact terminal Claude Code held approval once. This is a
    /// synchronous leaf under the registry mutex: no sink calls or callbacks.
    /// Queued retry grants and the terminal dashboard tombstone are preserved.
    /// NEVER authorizes execution on `TerminalStatus::ApprovedNoClient`
    /// (Antinomy #012 Bug 2).
    pub fn take_claude_code_held_approval(
        &self,
        token: &str,
        session_id: &str,
        tool_name: &str,
        call_digest: CallDigest,
    ) -> Option<PreApprovalGrant> {
        let now = self.now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let current = inner.authority_generation;
        let entry = inner.entries.get_mut(token)?;
        if entry.class != HoldClass::ClaudeCode
            || entry.view.state != PendingState::Held
            || entry.view.session_id != session_id
            || entry.view.tool_name != tool_name
            || entry.call_digest != call_digest
            || entry.generation != current
            || entry.held_approval_consumed
            || now >= entry.view.expires_at
            || entry
                .resolved_at
                .is_none_or(|resolved_at| resolved_at >= entry.view.expires_at)
            || !matches!(
                entry.status,
                EntryStatus::Terminal(TerminalStatus::Approved)
            )
        {
            return None;
        }
        entry.held_approval_consumed = true;
        Some(PreApprovalGrant {
            tool_name: entry.view.tool_name.clone(),
            pending_event_id: Some(entry.view.pending_event_id),
        })
    }

    /// Dashboard pending list (holds first, then queue, oldest first).
    pub fn pending_list(&self) -> Vec<PendingApprovalView> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut views: Vec<PendingApprovalView> = inner
            .entries
            .values()
            .filter_map(|entry| match &entry.status {
                EntryStatus::Live(sender) => {
                    let mut view = entry.view.clone();
                    view.waiter_closed =
                        entry.view.state == PendingState::Held && sender.is_closed();
                    Some(view)
                }
                EntryStatus::Terminal(_) => None,
            })
            .collect();
        views.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.token.cmp(&right.token))
        });
        views.sort_by_key(|view| match view.state {
            PendingState::Held => 0,
            PendingState::Queued => 1,
        });
        views
    }

    /// `true` when `token` is a live [`PendingState::Held`] entry whose waiting
    /// client channel has already dropped/closed.
    pub fn is_held_waiter_closed(&self, token: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.get(token).is_some_and(|entry| {
            matches!(&entry.status, EntryStatus::Live(sender)
                if entry.view.state == PendingState::Held && sender.is_closed())
        })
    }

    /// Single-token status (GET page): pending, decided tombstone, or missing.
    pub fn token_status(&self, token: &str) -> TokenStatus {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match inner.entries.get(token) {
            Some(entry) => match &entry.status {
                EntryStatus::Live(sender) => {
                    let mut view = entry.view.clone();
                    view.waiter_closed =
                        entry.view.state == PendingState::Held && sender.is_closed();
                    TokenStatus::Pending(Box::new(view))
                }
                EntryStatus::Terminal(status) => TokenStatus::Decided {
                    token: token.to_string(),
                    status: *status,
                    attempted: entry.attempted.clone(),
                    pending_event_id: entry.view.pending_event_id,
                    resolved_at: entry.resolved_at.unwrap_or(0),
                    view: Box::new(entry.view.clone()),
                    released_on_expiry: entry.released_on_expiry(*status),
                    retry_grant_issued: entry.retry_grant_issued,
                    retry_grant_expires_at: entry.retry_grant_expires_at,
                    decision_source: entry.decision_source,
                    decision_attribution: entry.decision_attribution.clone(),
                },
            },
            None => {
                if let Some((status, resolved_at, pending_event_id, view)) =
                    inner.evicted_tombstones.get(token)
                {
                    return TokenStatus::Decided {
                        token: token.to_string(),
                        status: *status,
                        attempted: None,
                        pending_event_id: *pending_event_id,
                        resolved_at: *resolved_at,
                        view: view.clone(),
                        released_on_expiry: false,
                        retry_grant_issued: false,
                        retry_grant_expires_at: None,
                        decision_source: None,
                        decision_attribution: None,
                    };
                }
                TokenStatus::Missing
            }
        }
    }

    /// Returns `true` when `token`'s path extraction dropped distinct paths
    /// beyond the 64-path cap (callbacks with path rules fail closed).
    pub fn callback_target_paths_truncated(&self, token: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .entries
            .get(token)
            .is_some_and(|entry| entry.target_paths_truncated)
    }

    fn was_expiry_released(&self, token: &str) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .entries
            .get(token)
            .is_some_and(|entry| entry.expiry_released)
    }

    /// The most recently decided cards, newest first, at most `limit`, only
    /// those with `only` as their status when it is given (U9: the Approvals
    /// history). Tombstones live on the audit-retention clock, so the rows
    /// are chosen and capped under the lock and only those are cloned.
    pub fn decided_list(&self, only: Option<TerminalStatus>, limit: usize) -> Vec<DecidedApproval> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut decided: Vec<(i64, &str, TerminalStatus)> = inner
            .entries
            .iter()
            .filter_map(|(token, entry)| match entry.status {
                EntryStatus::Terminal(status) if only.is_none_or(|only| only == status) => {
                    Some((entry.resolved_at.unwrap_or(0), token.as_str(), status))
                }
                _ => None,
            })
            .collect();
        decided.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
        decided.truncate(limit);
        decided
            .into_iter()
            .filter_map(|(resolved_at, token, status)| {
                let entry = inner.entries.get(token)?;
                Some(DecidedApproval {
                    status,
                    resolved_at,
                    released_on_expiry: entry.released_on_expiry(status),
                    retry_grant_issued: entry.retry_grant_issued,
                    retry_grant_expires_at: entry.retry_grant_expires_at,
                    decision_source: entry.decision_source,
                    decision_attribution: entry.decision_attribution.clone(),
                    view: entry.view.clone(),
                })
            })
            .collect()
    }

    /// Number of live in-band holds in the shared stream/Codex budget
    /// (diagnostics/tests). Claude Code holds: [`Self::live_holds_for`].
    pub fn live_holds(&self) -> usize {
        self.live_holds_for(HoldClass::Shared)
    }

    /// The hold class of a registered entry (live or resolved), so a decision
    /// surface can apply the class's own rule: a Claude Code hold answers the
    /// terminal dialog with `allow`, so only a signed-in operator may decide it.
    pub fn hold_class(&self, token: &str) -> Option<HoldClass> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.get(token).map(|entry| entry.class)
    }

    /// Inspect an approval entry's metadata (`HoldClass`, `tool_name`,
    /// `PendingState`, liveness, and supervisor enforcement/inspection fields)
    /// without mutating registry state. Used by signed extension callbacks to
    /// verify token existence, `HoldClass`, `tool_filter`, and supervisor
    /// guardrails before recording into the replay cache.
    pub fn callback_target(&self, token: &str) -> Option<CallbackTargetInfo> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.get(token).map(|entry| {
            let (is_live, waiter_closed) = match &entry.status {
                EntryStatus::Live(sender) => (
                    true,
                    entry.view.state == PendingState::Held && sender.is_closed(),
                ),
                EntryStatus::Terminal(_) => (false, false),
            };
            CallbackTargetInfo {
                class: entry.class,
                tool_name: entry.view.tool_name.clone(),
                state: entry.view.state,
                is_live,
                session_id: entry.view.session_id.clone(),
                parent_session_id: entry.view.parent_session_id.clone(),
                terminal_id: entry.view.terminal_id.clone(),
                risk_level: entry.view.risk_level.clone(),
                rule_id: entry.view.rule_id.clone(),
                verdict_source: entry.view.verdict_source.clone(),
                floored: entry.floored,
                project_root: entry.view.project_root.clone(),
                cwd: entry.view.cwd.clone(),
                target_paths: entry.view.target_paths.clone(),
                waiter_closed,
            }
        })
    }

    /// Number of live in-band holds counted against `class`'s budget.
    pub fn live_holds_for(&self, class: HoldClass) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::count_live_holds(&inner, class)
    }

    fn count_live_holds(inner: &RegistryInner, class: HoldClass) -> usize {
        inner
            .entries
            .values()
            .filter(|entry| {
                matches!(entry.status, EntryStatus::Live(_))
                    && entry.view.state == PendingState::Held
                    && entry.class == class
            })
            .count()
    }

    /// Number of live queued entries (diagnostics/tests).
    pub fn live_queued(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .entries
            .values()
            .filter(|entry| {
                matches!(entry.status, EntryStatus::Live(_))
                    && entry.view.state == PendingState::Queued
            })
            .count()
    }

    /// `approving` resolutions (operator approve, expiry-Allow) of an entry
    /// from an older authority generation resolve as
    /// [`TerminalStatus::SweptAuthority`] instead, decided under this lock.
    fn cas_resolve(
        &self,
        token: &str,
        want: TerminalStatus,
        resolution: ApprovalResolution,
        attempted: TerminalStatus,
        approving: bool,
    ) -> CasOutcome {
        self.cas_resolve_inner(
            token, want, resolution, attempted, approving, false, None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn cas_resolve_inner(
        &self,
        token: &str,
        want: TerminalStatus,
        resolution: ApprovalResolution,
        attempted: TerminalStatus,
        approving: bool,
        check_deadline: bool,
        operator_source: Option<DecisionSource>,
        attribution: Option<DecisionAttribution>,
    ) -> CasOutcome {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let current = inner.authority_generation;
        let Some(entry) = inner.entries.get_mut(token) else {
            return CasOutcome::UnknownToken;
        };
        match &entry.status {
            EntryStatus::Live(_) => {
                let now = self.now();
                let (want, resolution, approving) =
                    if check_deadline && now >= entry.view.expires_at {
                        let effective_expiry_action = if entry.floored {
                            crate::config::ExpiryAction::Deny
                        } else {
                            entry.expiry_action
                        };
                        match effective_expiry_action {
                            crate::config::ExpiryAction::Deny => (
                                TerminalStatus::Expired,
                                ApprovalResolution::Denied {
                                    reason: "approval expired".into(),
                                },
                                false,
                            ),
                            crate::config::ExpiryAction::Allow => {
                                (TerminalStatus::Expired, ApprovalResolution::Approved, true)
                            }
                        }
                    } else {
                        (want, resolution, approving)
                    };
                // Decided last, so neither an operator approve nor an
                // expiry-Allow can release an entry while the kill switch is
                // active (W7-21) or from an older licence authority generation (§10.7.1).
                let (want, resolution) = if approving && self.is_kill_switch_active() {
                    (
                        TerminalStatus::SweptKillSwitch,
                        ApprovalResolution::Denied {
                            reason: "kill switch active".into(),
                        },
                    )
                } else if approving && entry.generation != current {
                    (
                        TerminalStatus::SweptAuthority,
                        ApprovalResolution::Denied {
                            reason: "approval authority ended".into(),
                        },
                    )
                } else {
                    (want, resolution)
                };
                // Pre-issue the bounded-TTL consume-once retry grant for an
                // operator-approved QUEUED entry BEFORE transitioning to a
                // terminal status so grant-table overflow, collision, or
                // persistence failure never produces a terminal `Approved` /
                // `ApprovedNoClient` with no usable retry grant (R16-A-3).
                let queued_needs_grant = operator_source.is_some()
                    && want == TerminalStatus::Approved
                    && entry.view.state == PendingState::Queued
                    && entry.generation == current;
                let mut pre_issued_grant_expires_at: Option<i64> = None;
                let (want, resolution) = if queued_needs_grant {
                    let grant_expires_at =
                        queued_grant_expires_at(entry.view.created_at, entry.view.expires_at, now);
                    let key = (
                        entry.view.session_id.clone(),
                        entry.call_digest,
                        entry.class,
                    );
                    let tool_name = entry.view.tool_name.clone();
                    let pending_event_id = entry.view.pending_event_id;
                    let generation = entry.generation;
                    let mono_now = std::time::Instant::now();
                    let active_collision = inner.pre_approvals.get(&key).is_some_and(|existing| {
                        existing.generation == current && existing.is_live(now, mono_now)
                    });
                    if active_collision {
                        tracing::warn!(
                            tool = %tool_name,
                            "refusing to overwrite colliding active pre-approval grant; denying queued approval"
                        );
                        (
                            TerminalStatus::Denied,
                            ApprovalResolution::Denied {
                                reason: "colliding active retry grant already exists".into(),
                            },
                        )
                    } else {
                        inner.pre_approvals.remove(&key);
                        if inner.pre_approvals.len() >= inner.max_pre_approvals {
                            inner.sweep_expired_pre_approvals(now);
                        }
                        if inner.pre_approvals.len() < inner.max_pre_approvals {
                            let policy_generation = inner.policy_generation;
                            inner.pre_approvals.insert(
                                key.clone(),
                                Grant {
                                    grant: PreApprovalGrant {
                                        tool_name,
                                        pending_event_id: Some(pending_event_id),
                                    },
                                    generation,
                                    policy_generation,
                                    source: operator_source,
                                    issued_at: now,
                                    expires_at: Some(grant_expires_at),
                                    monotonic_deadline: grant_monotonic_deadline(
                                        now,
                                        grant_expires_at,
                                    ),
                                },
                            );
                            match inner.persist_pre_approvals(now) {
                                Ok(()) => {
                                    inner.record_persist_ok();
                                    pre_issued_grant_expires_at = Some(grant_expires_at);
                                    (want, resolution)
                                }
                                Err(error) => {
                                    inner.pre_approvals.remove(&key);
                                    inner.record_persist_err(&error);
                                    tracing::warn!(
                                        kind = ?error.kind(),
                                        "failed to persist queued pre-approval grant; rolled back and denying"
                                    );
                                    (
                                        TerminalStatus::Denied,
                                        ApprovalResolution::Denied {
                                            reason: "failed to persist retry grant".into(),
                                        },
                                    )
                                }
                            }
                        } else {
                            tracing::warn!(
                                max_pre_approvals = inner.max_pre_approvals,
                                "pre-approval grant table full; denying queued approval"
                            );
                            (
                                TerminalStatus::Denied,
                                ApprovalResolution::Denied {
                                    reason: "retry grant table full".into(),
                                },
                            )
                        }
                    }
                } else {
                    (want, resolution)
                };
                let entry = inner.entries.get_mut(token).expect("entry present");
                let EntryStatus::Live(sender) =
                    std::mem::replace(&mut entry.status, EntryStatus::Terminal(want))
                else {
                    unreachable!("status was Live above");
                };
                let approves = matches!(resolution, ApprovalResolution::Approved);
                let delivered = sender.send(resolution).is_ok();
                // Compute `ApprovedNoClient` atomically under this single lock.
                let final_status = match (want, delivered) {
                    (TerminalStatus::Approved, false) => TerminalStatus::ApprovedNoClient,
                    (status, _) => status,
                };
                entry.status = EntryStatus::Terminal(final_status);
                entry.resolved_at = Some(now);
                if let Some(grant_expires_at) = pre_issued_grant_expires_at {
                    entry.retry_grant_issued = true;
                    entry.retry_grant_expires_at = Some(grant_expires_at);
                }
                if !matches!(
                    final_status,
                    TerminalStatus::Expired
                        | TerminalStatus::SweptAuthority
                        | TerminalStatus::SweptKillSwitch
                ) {
                    entry.decision_source = operator_source;
                    entry.decision_attribution = attribution;
                }
                entry.expiry_released = final_status == TerminalStatus::Expired
                    && approves
                    && delivered
                    && entry.view.state == PendingState::Held;
                let view = Box::new(entry.view.clone());
                let pending_event_id = entry.view.pending_event_id;
                let generation = entry.generation;
                let floor_keys = if entry.floor_keys.is_empty() {
                    vec![(entry.view.session_id.clone(), entry.call_digest)]
                } else {
                    entry.floor_keys.clone()
                };
                // Never clear RepeatFloor for a Held `ApprovedNoClient` (which did not run).
                let clear_floor = final_status == TerminalStatus::Approved
                    || (final_status == TerminalStatus::ApprovedNoClient
                        && view.state == PendingState::Queued);
                let count_granted_approval = approves
                    && generation == current
                    && (final_status == TerminalStatus::Approved
                        || (view.state == PendingState::Queued
                            && final_status == TerminalStatus::ApprovedNoClient));
                if count_granted_approval {
                    inner.record_session_granted_approval(&view.session_id, now);
                }
                CasOutcome::Won {
                    view,
                    status: final_status,
                    pending_event_id,
                    floor_keys,
                    clear_floor,
                }
            }
            EntryStatus::Terminal(status) => {
                entry.attempted = Some(attempted.as_str().to_string());
                CasOutcome::Lost { status: *status }
            }
        }
    }

    fn decision_event(
        &self,
        view: &PendingApprovalView,
        status: TerminalStatus,
        pending_event_id: Uuid,
    ) -> AuditEvent {
        self.decision_event_with_expiry(view, status, pending_event_id, false)
    }

    fn decision_event_with_expiry(
        &self,
        view: &PendingApprovalView,
        status: TerminalStatus,
        pending_event_id: Uuid,
        expiry_allowed: bool,
    ) -> AuditEvent {
        let mut event = Self::lifecycle_event(
            view,
            Uuid::new_v4(),
            status.audit_final_action(),
            status.as_str(),
            Some(pending_event_id),
        );
        if status == TerminalStatus::Expired {
            event.enforced_outcome = Some(if expiry_allowed {
                crate::types::EnforcedOutcome::ExpiredAllowed
            } else {
                crate::types::EnforcedOutcome::ExpiredDenied
            });
        }
        event
    }

    fn lifecycle_event(
        view: &PendingApprovalView,
        event_id: Uuid,
        action: &str,
        state: &str,
        pending_event_id: Option<Uuid>,
    ) -> AuditEvent {
        AuditEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            event_id,
            session_id: view.session_id.clone(),
            trace_id: view
                .trace_id
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok())
                .filter(|id| !id.is_nil()),
            call_id: Some(view.call_id.clone()),
            tool_name: view.tool_name.clone(),
            tool_args_redacted: view.args_redacted.clone(),
            final_action: action.to_string(),
            decision_source: "approvals".into(),
            judge_reasoning: Some(view.judge_reasoning.clone()),
            approval_state: Some(state.to_string()),
            approval_token: Some(view.token.clone()),
            approval_ref_event_id: pending_event_id,
            enforced_outcome: None,
            ..view.audit_context.as_ref().clone()
        }
    }
}

enum CasOutcome {
    Won {
        view: Box<PendingApprovalView>,
        status: TerminalStatus,
        pending_event_id: Uuid,
        floor_keys: Vec<FloorKey>,
        clear_floor: bool,
    },
    Lost {
        status: TerminalStatus,
    },
    UnknownToken,
}

/// convenience wrapper around [`crate::redaction::redact_text`] that collapses
/// control characters onto a single bounded line.
fn sanitize_bounded_text(raw: &str, max_chars: usize) -> String {
    sanitize_bounded_text_with_keys(raw, max_chars, &[])
}

fn sanitize_bounded_text_with_keys(raw: &str, max_chars: usize, redact_keys: &[String]) -> String {
    let single_line: String = raw
        .chars()
        .filter(|ch| {
            !matches!(
                ch,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
            )
        })
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let redacted = if redact_keys.is_empty() {
        crate::redaction::redact_text(trimmed)
    } else {
        crate::redaction::redact_text_with_keys(trimmed, redact_keys)
    };
    let mut out = String::new();
    for ch in redacted.chars().take(max_chars) {
        out.push(ch);
    }
    out.trim().to_string()
}

fn sanitize_operator_reason(raw: &str) -> String {
    sanitize_bounded_text(raw, 240)
}

fn derive_rule_id(event: &AuditEvent) -> Option<String> {
    if let Some(rule_id) = event.extension_annotations.iter().find_map(|ann| {
        ann.rule_id
            .as_deref()
            .or(ann.code.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }) {
        return Some(rule_id.to_string());
    }
    let h = event.heuristic_result.trim();
    if h.is_empty() || h.eq_ignore_ascii_case("allow") {
        return None;
    }
    if let Some(inner) = h
        .strip_prefix("Block(")
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| h.strip_prefix("Flag(").and_then(|s| s.strip_suffix(')')))
        .or_else(|| h.strip_prefix("block:"))
        .or_else(|| h.strip_prefix("flag:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(inner.to_string());
    }
    Some(h.to_string())
}

fn derive_verdict_source(event: &AuditEvent) -> Option<String> {
    if let Some(src) = event
        .judge_verdict_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(src.to_string());
    }
    let src = event.decision_source.trim();
    if !src.is_empty() && src != "approvals" {
        return Some(src.to_string());
    }
    None
}

#[cfg(test)]
#[allow(dead_code)]
fn extract_approval_target_paths(
    tool_name: &str,
    provider: &str,
    args: &Value,
    cwd: Option<&Path>,
) -> Vec<String> {
    extract_approval_target_paths_with_truncation(tool_name, provider, args, cwd).0
}

fn extract_approval_target_paths_with_truncation(
    tool_name: &str,
    provider: &str,
    args: &Value,
    cwd: Option<&Path>,
) -> (Vec<String>, bool) {
    let mut pre_resolved_paths: Vec<String> = Vec::new();
    let mut raw_paths: Vec<String> = Vec::new();
    let mut effective_cwd: Option<PathBuf> = cwd.map(Path::to_path_buf);
    let mut effective_cwd_overridden = false;

    if let Some(obj) = args.as_object() {
        // Capture explicit workdir/cwd from tool args (e.g. `exec_command`)
        // both as a target path (resolved ONCE against client `cwd`) and as
        // base directory for relative command paths. Never push the raw relative
        // workdir back into `raw_paths`, or it would be double-resolved against
        // itself.
        for key in ["workdir", "cwd"] {
            if let Some(val) = obj.get(key).and_then(Value::as_str) {
                let trimmed = val.trim();
                if !trimmed.is_empty() && !trimmed.contains("://") && trimmed != "/dev/null" {
                    let resolved = resolve_lexical_or_canonical(trimmed, cwd);
                    if !effective_cwd_overridden {
                        effective_cwd = Some(PathBuf::from(&resolved));
                        effective_cwd_overridden = true;
                    }
                    pre_resolved_paths.push(resolved);
                }
            }
        }
        const PATH_KEYS: &[&str] = &[
            "path",
            "file_path",
            "filepath",
            "target_file",
            "TargetFile",
            "AbsolutePath",
            "DirectoryPath",
            "SearchPath",
            "directory",
            "dir",
            "src",
            "dst",
            "source",
            "destination",
            "notebook_path",
            "filename",
        ];
        for key in PATH_KEYS {
            if let Some(val) = obj.get(*key) {
                match val {
                    Value::String(s) if !s.trim().is_empty() => raw_paths.push(s.clone()),
                    Value::Array(items) => {
                        for item in items {
                            if let Some(s) = item.as_str()
                                && !s.trim().is_empty()
                            {
                                raw_paths.push(s.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some(Value::Array(paths)) = obj.get("paths") {
            for item in paths {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                {
                    raw_paths.push(s.to_string());
                }
            }
        }
    }

    let tool_call = crate::types::ToolCall {
        provider: provider.to_string(),
        call_id: String::new(),
        name: tool_name.to_string(),
        arguments: args.clone(),
        index: None,
    };
    if let Some((dialect, text)) = crate::command_facts::heuristic_input(&tool_call) {
        let facts = crate::command_facts::FactsCache::new();
        let cmd_facts = facts.get(dialect, &text);
        for target in crate::file_effects::file_effects(&cmd_facts) {
            if !target.path.trim().is_empty() {
                raw_paths.push(target.path);
            }
            if let Some(dest) = target.destination
                && !dest.trim().is_empty()
            {
                raw_paths.push(dest);
            }
        }
        for read_path in &cmd_facts.derived.files_read {
            if !read_path.trim().is_empty() {
                raw_paths.push(read_path.clone());
            }
        }
        for script in &cmd_facts.derived.script_files_executed {
            if !script.trim().is_empty() {
                raw_paths.push(script.clone());
            }
        }
        for redirect in &cmd_facts.derived.redirect_targets {
            if !redirect.target.trim().is_empty()
                && redirect.target != "-"
                && !redirect.target.bytes().all(|b| b.is_ascii_digit())
            {
                raw_paths.push(redirect.target.clone());
            }
        }
    }

    let base_dir = effective_cwd.as_deref().or(cwd);
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::new();
    let mut truncated = false;
    for canonical in pre_resolved_paths {
        let redacted = crate::redaction::redact_text(&canonical);
        if !redacted.is_empty() && !seen.contains(&redacted) {
            if resolved.len() >= 64 {
                truncated = true;
                return (resolved, truncated);
            }
            seen.insert(redacted.clone());
            resolved.push(redacted);
        }
    }
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.contains("://")
            || trimmed == "/dev/null"
        {
            continue;
        }
        let canonical = resolve_lexical_or_canonical(trimmed, base_dir);
        let redacted = crate::redaction::redact_text(&canonical);
        if !redacted.is_empty() && !seen.contains(&redacted) {
            if resolved.len() >= 64 {
                truncated = true;
                break;
            }
            seen.insert(redacted.clone());
            resolved.push(redacted);
        }
    }
    (resolved, truncated)
}

/// Lexically normalize `.` and `..` components without touching the filesystem.
///
/// - `CurDir` (`.`) is dropped (returning `"."` if a non-empty relative path
///   collapses completely).
/// - `ParentDir` (`..`) pops a preceding `Normal(_)` component, is ignored at
///   `RootDir` / `Prefix(_)` (cannot ascend above filesystem root), and is
///   preserved when leading or following another `ParentDir` on a relative path.
pub fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut components: Vec<std::path::Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => match components.last() {
                Some(std::path::Component::Normal(_)) => {
                    components.pop();
                }
                Some(std::path::Component::RootDir) | Some(std::path::Component::Prefix(_)) => {
                    // Cannot ascend above root or volume prefix.
                }
                _ => components.push(component),
            },
            other => components.push(other),
        }
    }
    if components.is_empty() && !path.as_os_str().is_empty() {
        return PathBuf::from(".");
    }
    let mut out = PathBuf::new();
    for component in components {
        out.push(component.as_os_str());
    }
    out
}

fn build_abs_path(
    prefix: Option<&std::ffi::OsStr>,
    has_root: bool,
    segments: &[std::ffi::OsString],
) -> PathBuf {
    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }
    for seg in segments {
        out.push(seg);
    }
    out
}

/// Resolve symlinks on the longest existing prefix of an absolute `path` using
/// POSIX left-to-right symlink semantics (resolving symlinks before applying
/// subsequent `..`) and lexically normalizing any non-existent tail components.
///
/// Relative paths are normalized lexically without resolving against the
/// proxy process's own current working directory.
pub fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    if !path.is_absolute() {
        return lexical_normalize_path(path);
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    let mut segments: Vec<std::ffi::OsString> = Vec::new();
    let mut unresolved_tail_depth: usize = 0;

    for component in path.components() {
        match component {
            std::path::Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
                segments.clear();
                unresolved_tail_depth = 0;
            }
            std::path::Component::RootDir => {
                has_root = true;
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if segments.pop().is_some() {
                    unresolved_tail_depth = unresolved_tail_depth.saturating_sub(1);
                }
            }
            std::path::Component::Normal(seg) => {
                segments.push(seg.to_os_string());
                if unresolved_tail_depth > 0 {
                    unresolved_tail_depth += 1;
                } else {
                    let probe = build_abs_path(prefix.as_deref(), has_root, &segments);
                    if let Ok(canon) = std::fs::canonicalize(&probe) {
                        prefix = None;
                        has_root = false;
                        segments.clear();
                        for c in canon.components() {
                            match c {
                                std::path::Component::Prefix(p) => {
                                    prefix = Some(p.as_os_str().to_os_string());
                                }
                                std::path::Component::RootDir => has_root = true,
                                std::path::Component::Normal(s) => {
                                    segments.push(s.to_os_string());
                                }
                                _ => {}
                            }
                        }
                    } else {
                        unresolved_tail_depth = 1;
                    }
                }
            }
        }
    }

    build_abs_path(prefix.as_deref(), has_root, &segments)
}

/// Resolve `raw` against optional `cwd`, canonicalizing any existing symlinked
/// prefix for absolute paths and normalizing `.`/`..` lexically.
pub fn resolve_lexical_or_canonical(raw: &str, cwd: Option<&Path>) -> String {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if let Some(base) = cwd {
        base.join(candidate)
    } else {
        candidate.to_path_buf()
    };
    canonicalize_existing_prefix(&joined)
        .to_string_lossy()
        .into_owned()
}

/// Convenience sink for tests and simple embedders: in-memory store only.
pub struct InMemorySink {
    pub store: std::sync::Arc<crate::audit::InMemoryAuditStore>,
}

impl DecisionEventSink for InMemorySink {
    fn record(&self, event: AuditEvent) {
        self.store.record_event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A literal call digest for registry tests.
    fn d(n: u8) -> CallDigest {
        [n; 32]
    }
    use crate::audit::InMemoryAuditStore;
    use crate::config::ExpiryAction;
    use std::sync::Arc;
    use std::time::Duration;

    fn registry() -> (DecisionRegistry, Arc<InMemoryAuditStore>) {
        let store = Arc::new(InMemoryAuditStore::new(1000));
        let registry = DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: store.clone(),
            }),
            Duration::from_secs(7 * 24 * 3600),
        );
        (registry, store)
    }

    fn request(ttl: u64, want_hold: bool) -> RegisterRequest {
        RegisterRequest {
            session_id: "sess-1".into(),
            trace_id: None,
            tool_name: "bash".into(),
            call_id: "openai:0:bash".into(),
            args_redacted: serde_json::json!({"command": "ls"}),
            judge_reasoning: "risky command".into(),
            ttl_secs: ttl,
            expiry_action: ExpiryAction::Deny,
            want_hold,
            max_concurrent_holds: 2,
            call_digest: d(42),
        }
    }

    #[tokio::test]
    async fn lifecycle_retains_evaluation_context_and_stable_call_identity() {
        for decision in [OperatorDecision::Approve, OperatorDecision::Deny] {
            let (registry, store) = registry();
            let trace = Uuid::new_v4();
            let mut request = request(60, true);
            request.trace_id = Some(trace.to_string());
            let context = AuditEvent {
                route_model: "review-route".into(),
                upstream_provider_name: "fixture-provider".into(),
                model: "fixture-model".into(),
                heuristic_result: "flag: remote change".into(),
                judge_result: Some("ask".into()),
                judge_provider_name: Some("fixture-judge".into()),
                judge_model: Some("judge-model".into()),
                judge_latency_ms: Some(31),
                latency_ms: 42,
                risk_level: "high".into(),
                judge_concerns: Some(vec!["password=synthetic-context-secret".into()]),
                ..AuditEvent::default()
            };
            let registered = registry.register_with_audit_context(request, context);
            registry
                .decide(&registered.token, decision)
                .expect_resolved();
            let _ = registered.receiver.await.unwrap();
            let events = store.events();
            assert_eq!(events.len(), 2);
            let pending = events
                .iter()
                .find(|e| e.final_action == "approval_pending")
                .unwrap();
            let terminal = events
                .iter()
                .find(|e| e.final_action != "approval_pending")
                .unwrap();
            assert_ne!(pending.event_id, terminal.event_id);
            assert_eq!(terminal.approval_ref_event_id, Some(pending.event_id));
            for event in &events {
                assert_eq!(event.trace_id, Some(trace));
                assert_eq!(event.call_id.as_deref(), Some("openai:0:bash"));
                assert_eq!(event.route_model, "review-route");
                assert_eq!(event.upstream_provider_name, "fixture-provider");
                assert_eq!(event.model, "fixture-model");
                assert_eq!(event.heuristic_result, "flag: remote change");
                assert_eq!(event.judge_result.as_deref(), Some("ask"));
                assert_eq!(event.judge_provider_name.as_deref(), Some("fixture-judge"));
                assert_eq!(event.judge_latency_ms, Some(31));
                assert_eq!(event.latency_ms, 42);
                assert_eq!(event.risk_level, "high");
                assert!(
                    !serde_json::to_string(event)
                        .unwrap()
                        .contains("synthetic-context-secret")
                );
            }
        }
    }

    #[test]
    fn registration_redacts_default_content_before_pending_storage() {
        let (registry, store) = registry();
        let mut request = request(60, true);
        request.args_redacted = serde_json::json!({
            "command": "curl -H 'Authorization: Bearer synthetic-approval-secret' https://example.test",
            "nested": "{\"api_key\":\"synthetic-nested-secret\"}"
        });
        request.judge_reasoning =
            "Copied explanation contains password=synthetic-reason and Bearer synthetic-token"
                .into();

        let registered = registry.register(request);
        let pending = registry.pending_list();
        assert_eq!(pending.len(), 1);
        let view = &pending[0];
        let serialized_args = view.args_redacted.to_string();
        let serialized_event = serde_json::to_string(&store.events()[0]).unwrap();
        for secret in [
            "synthetic-approval-secret",
            "synthetic-nested-secret",
            "synthetic-reason",
            "synthetic-token",
        ] {
            assert!(!serialized_args.contains(secret), "args leaked {secret}");
            assert!(
                !view.judge_reasoning.contains(secret),
                "pending reasoning leaked {secret}"
            );
            assert!(
                !serialized_event.contains(secret),
                "audit event leaked {secret}"
            );
        }
        assert!(serialized_args.contains("curl"));
        drop(registered.receiver);
    }

    fn events_final_actions(store: &InMemoryAuditStore) -> Vec<String> {
        store
            .events()
            .iter()
            .map(|event| event.final_action.clone())
            .collect()
    }

    #[test]
    fn desktop_approve_and_deny_audit_only_the_terminal_event_as_desktop() {
        for (decision, status, resolution) in [
            (
                OperatorDecision::Approve,
                TerminalStatus::Approved,
                ApprovalResolution::Approved,
            ),
            (
                OperatorDecision::Deny,
                TerminalStatus::Denied,
                ApprovalResolution::Denied {
                    reason: "operator denied".into(),
                },
            ),
        ] {
            let (registry, store) = registry();
            let mut registered = registry.register(request(60, true));
            assert_eq!(
                registry.desktop_decide(&registered.token, decision),
                DecideOutcome::Resolved(status)
            );
            assert_eq!(registered.receiver.try_recv(), Ok(resolution));
            let events = store.events();
            assert_eq!(events.len(), 2);
            let pending = events
                .iter()
                .find(|event| event.final_action == "approval_pending")
                .unwrap();
            let terminal = events
                .iter()
                .find(|event| event.final_action == status.audit_final_action())
                .unwrap();
            assert_eq!(pending.decision_source, "approvals");
            assert_eq!(terminal.decision_source, "desktop");
            assert_eq!(terminal.approval_ref_event_id, Some(pending.event_id));
            assert_eq!(terminal.call_id, pending.call_id);
            assert_eq!(terminal.session_id, pending.session_id);
            assert!(registry.pending_list().is_empty());
        }
    }

    #[test]
    fn desktop_source_does_not_change_existing_decision_sources() {
        for operator_surface in [false, true] {
            let (registry, store) = registry();
            let registered = registry.register(request(60, !operator_surface));
            let outcome = if operator_surface {
                registry.operator_decide(&registered.token, OperatorDecision::Approve)
            } else {
                registry.decide(&registered.token, OperatorDecision::Approve)
            };
            assert_eq!(outcome, DecideOutcome::Resolved(TerminalStatus::Approved));
            assert_eq!(store.events().len(), 2);
            assert!(
                store
                    .events()
                    .iter()
                    .all(|event| event.decision_source == "approvals")
            );
            assert_eq!(
                registry.take_pre_approval("sess-1", d(42)),
                operator_surface
            );
        }
    }

    #[test]
    fn desktop_decides_queued_as_operator_but_url_stays_read_only() {
        for (decision, status, expected) in [
            (
                OperatorDecision::Approve,
                TerminalStatus::Approved,
                ApprovalResolution::Approved,
            ),
            (
                OperatorDecision::Deny,
                TerminalStatus::Denied,
                ApprovalResolution::Denied {
                    reason: "operator denied".into(),
                },
            ),
        ] {
            let (registry, store) = registry();
            let mut registered = registry.register(request(60, false));
            assert_eq!(
                registry.decide(&registered.token, decision),
                DecideOutcome::QueuedReadOnly
            );
            assert_eq!(store.events().len(), 1, "URL emitted no decision");
            assert!(!registry.take_pre_approval("sess-1", d(42)));
            assert_eq!(
                registry.desktop_decide(&registered.token, decision),
                DecideOutcome::Resolved(status)
            );
            assert_eq!(registered.receiver.try_recv(), Ok(expected));
            assert_eq!(registry.live_queued(), 0);
            let terminal = store
                .events()
                .into_iter()
                .find(|event| event.final_action == status.audit_final_action())
                .unwrap();
            assert_eq!(terminal.decision_source, "desktop");
            assert_eq!(
                registry.take_pre_approval("sess-1", d(42)),
                decision == OperatorDecision::Approve
            );
            assert!(!registry.take_pre_approval("sess-1", d(42)), "consume once");
        }
    }

    #[test]
    fn desktop_unknown_and_already_resolved_tokens_emit_no_decision() {
        let (registry, store) = registry();
        assert_eq!(
            registry.desktop_decide("not-a-registered-token", OperatorDecision::Approve),
            DecideOutcome::UnknownToken
        );
        assert!(store.events().is_empty());
        let registered = registry.register(request(60, true));
        registry
            .operator_decide(&registered.token, OperatorDecision::Deny)
            .expect_resolved();
        let events_before = store.events().len();
        assert_eq!(
            registry.desktop_decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::AlreadyResolved(TerminalStatus::Denied)
        );
        assert_eq!(store.events().len(), events_before);
        assert!(
            store
                .events()
                .iter()
                .all(|event| event.decision_source == "approvals")
        );
        assert!(matches!(
            registry.token_status(&registered.token),
            TokenStatus::Decided { attempted: Some(attempted), .. } if attempted == "approved"
        ));
    }

    #[test]
    fn desktop_expired_snapshot_uses_configured_expiry_and_automatic_audit_source() {
        for expiry_action in [ExpiryAction::Deny, ExpiryAction::Allow] {
            let (registry, store) = registry();
            let mut registered = registry.register(RegisterRequest {
                expiry_action,
                ..request(60, true)
            });
            // Simulate a delayed TTL task after the notification's pending
            // snapshot was taken. No timers or desktop transport are used.
            registry
                .inner
                .lock()
                .unwrap()
                .entries
                .get_mut(&registered.token)
                .unwrap()
                .view
                .expires_at = unix_now();
            assert_eq!(
                registry.desktop_decide(&registered.token, OperatorDecision::Approve),
                DecideOutcome::Resolved(TerminalStatus::Expired)
            );
            let expected = match expiry_action {
                ExpiryAction::Deny => ApprovalResolution::Denied {
                    reason: "approval expired".into(),
                },
                ExpiryAction::Allow => ApprovalResolution::Approved,
            };
            assert_eq!(registered.receiver.try_recv(), Ok(expected));
            registry.resolve_expiry(&registered.token);
            assert_eq!(store.events().len(), 2, "TTL task cannot resolve twice");
            let terminal = store
                .events()
                .into_iter()
                .find(|event| event.final_action == "approval_expired")
                .unwrap();
            assert_eq!(terminal.decision_source, "approvals");
            assert!(!registry.take_pre_approval("sess-1", d(42)));
        }
    }

    #[test]
    fn desktop_and_dashboard_race_emit_only_the_winning_source() {
        let (registry, store) = registry();
        let registered = registry.register(request(60, true));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let desktop_registry = registry.clone();
        let desktop_token = registered.token.clone();
        let desktop_barrier = barrier.clone();
        let desktop = std::thread::spawn(move || {
            desktop_barrier.wait();
            desktop_registry.desktop_decide(&desktop_token, OperatorDecision::Approve)
        });
        barrier.wait();
        let dashboard = registry.operator_decide(&registered.token, OperatorDecision::Deny);
        let desktop = desktop.join().unwrap();
        let expected_source = match (desktop, dashboard) {
            (
                DecideOutcome::Resolved(TerminalStatus::Approved),
                DecideOutcome::AlreadyResolved(TerminalStatus::Approved),
            ) => "desktop",
            (
                DecideOutcome::AlreadyResolved(TerminalStatus::Denied),
                DecideOutcome::Resolved(TerminalStatus::Denied),
            ) => "approvals",
            outcomes => panic!("CAS must have one winner: {outcomes:?}"),
        };
        assert_eq!(store.events().len(), 2);
        let terminal = store
            .events()
            .into_iter()
            .find(|event| event.final_action != "approval_pending")
            .unwrap();
        assert_eq!(terminal.decision_source, expected_source);
    }

    #[tokio::test]
    async fn register_holds_and_cas_approve_wins() {
        let (registry, store) = registry();
        let registered = registry.register(request(60, true));
        assert_eq!(registered.state, PendingState::Held);
        assert_eq!(registry.live_holds(), 1);

        assert_eq!(
            registry.decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        assert_eq!(registered.receiver.await, Ok(ApprovalResolution::Approved));
        let actions = events_final_actions(&store);
        assert!(actions.contains(&"approval_pending".to_string()));
        assert!(actions.contains(&"approval_approved".to_string()));
    }

    #[tokio::test]
    async fn approve_versus_expiry_cas_first_wins() {
        let (registry, store) = registry();
        let registered = registry.register(request(1, true));
        // Simulate TTL fire, then a late operator approve must LOSE.
        registry.resolve_expiry(&registered.token);
        assert_eq!(
            registered.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "approval expired".into()
            })
        );
        assert_eq!(
            registry.decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::AlreadyResolved(TerminalStatus::Expired)
        );
        let status = registry.token_status(&registered.token);
        match status {
            TokenStatus::Decided {
                status,
                attempted: _,
                ..
            } => {
                assert_eq!(status, TerminalStatus::Expired);
            }
            other => panic!("expected tombstone, got {other:?}"),
        }
        assert!(events_final_actions(&store).contains(&"approval_expired".to_string()));
    }

    #[tokio::test]
    async fn late_approve_tombstone_records_attempted_transition() {
        let (registry, _store) = registry();
        let registered = registry.register(request(60, true));
        registry
            .decide(&registered.token, OperatorDecision::Deny)
            .expect_resolved();
        match registry.token_status(&registered.token) {
            TokenStatus::Decided {
                status,
                attempted: _,
                ..
            } => assert_eq!(status, TerminalStatus::Denied),
            other => panic!("expected tombstone, got {other:?}"),
        }
        // A second approve attempt records the attempted transition.
        let _ = registry.decide(&registered.token, OperatorDecision::Approve);
        match registry.token_status(&registered.token) {
            TokenStatus::Decided { attempted, .. } => {
                assert_eq!(attempted.as_deref(), Some("approved"));
            }
            other => panic!("expected tombstone, got {other:?}"),
        }
    }

    trait DecideOutcomeExt {
        fn expect_resolved(&self) -> TerminalStatus;
    }
    impl DecideOutcomeExt for DecideOutcome {
        fn expect_resolved(&self) -> TerminalStatus {
            match self {
                DecideOutcome::Resolved(status) => *status,
                other => panic!("expected Resolved, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn client_disconnect_survival_approve_records_no_client() {
        let (registry, store) = registry();
        let registered = registry.register(request(60, true));
        // Simulate stream abort: the receiver is dropped without resolving.
        drop(registered.receiver);
        assert_eq!(
            registry.decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
        );
        assert!(events_final_actions(&store).contains(&"approval_approved_no_client".to_string()));

        // Deny with a dropped receiver still records denied.
        let registered = registry.register(request(60, true));
        drop(registered.receiver);
        assert_eq!(
            registry.decide(&registered.token, OperatorDecision::Deny),
            DecideOutcome::Resolved(TerminalStatus::Denied)
        );
    }

    #[tokio::test]
    async fn excess_concurrency_degrades_to_queue_keeping_same_token() {
        let (registry, _store) = registry();
        let first = registry.register(request(60, true));
        let second = registry.register(request(60, true));
        let third = registry.register(request(60, true));
        assert_eq!(first.state, PendingState::Held);
        assert_eq!(second.state, PendingState::Held);
        assert_eq!(third.state, PendingState::Queued, "excess Ask degrades");
        assert_eq!(third.token, third.token);
        assert_eq!(registry.live_holds(), 2);
        assert_eq!(registry.live_queued(), 1);
        // Remediation M2: the degraded (queued) token's URL POST does NOT
        // resolve — read-only "queued" info. The same token stays 1:1 with
        // its pending entry; the queued decision goes through the dashboard
        // operator path (operator_decide).
        assert_eq!(
            registry.decide(&third.token, OperatorDecision::Deny),
            DecideOutcome::QueuedReadOnly,
            "URL POST on a queued entry must be read-only, not resolve"
        );
        assert_eq!(registry.live_queued(), 1, "entry must stay live");
        assert_eq!(
            registry.operator_decide(&third.token, OperatorDecision::Deny),
            DecideOutcome::Resolved(TerminalStatus::Denied),
            "operator path resolves the queued entry"
        );
    }

    #[tokio::test]
    async fn claude_code_holds_have_their_own_budget() {
        let (registry, _store) = registry();
        let claude_code = |n: usize| {
            let mut request = request(60, true);
            request.call_id = format!("claude-code:{n}");
            request.max_concurrent_holds = 8;
            registry.register_with_class(request, HoldClass::ClaudeCode, AuditEvent::default())
        };
        let held: Vec<_> = (0..8).map(claude_code).collect();
        assert!(held.iter().all(|r| r.state == PendingState::Held));
        // A full Claude Code budget leaves the shared stream/Codex slots free.
        let stream_a = registry.register(request(60, true));
        let stream_b = registry.register(request(60, true));
        assert_eq!(stream_a.state, PendingState::Held);
        assert_eq!(stream_b.state, PendingState::Held);
        assert_eq!(
            registry.register(request(60, true)).state,
            PendingState::Queued
        );
        // The ninth Claude Code call queues; the shared count is unchanged.
        assert_eq!(claude_code(8).state, PendingState::Queued);
        assert_eq!(registry.live_holds(), 2);
        assert_eq!(registry.live_holds_for(HoldClass::Shared), 2);
        assert_eq!(registry.live_holds_for(HoldClass::ClaudeCode), 8);
        // Freeing a Claude Code slot lets the next Claude Code hold in.
        registry.withdraw(&held[0].token);
        assert_eq!(claude_code(9).state, PendingState::Held);
    }

    #[tokio::test]
    async fn withdraw_is_a_cas_terminal_without_expiry_action() {
        let (registry, store) = registry();
        let mut allow_on_expiry = request(60, true);
        allow_on_expiry.expiry_action = ExpiryAction::Allow;
        let registered = registry.register(allow_on_expiry);
        assert_eq!(
            registry.withdraw(&registered.token),
            DecideOutcome::Resolved(TerminalStatus::WithdrawnByClient)
        );
        assert_eq!(
            registered.receiver.await.unwrap(),
            ApprovalResolution::Denied {
                reason: "withdrawn by the client".into()
            },
            "expiry_action=allow never applies to a withdrawal"
        );
        assert_eq!(
            registry.operator_decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::AlreadyResolved(TerminalStatus::WithdrawnByClient),
            "a late approve loses to the withdrawal"
        );
        assert_eq!(
            registry.withdraw(&registered.token),
            DecideOutcome::AlreadyResolved(TerminalStatus::WithdrawnByClient)
        );
        assert!(events_final_actions(&store).contains(&"approval_withdrawn".to_string()));
        assert_eq!(registry.live_holds(), 0);
        assert_eq!(
            registry.withdraw("no-such-token"),
            DecideOutcome::UnknownToken
        );
        // A decided entry is not withdrawn.
        let decided = registry.register(request(60, true));
        registry.operator_decide(&decided.token, OperatorDecision::Deny);
        assert_eq!(
            registry.withdraw(&decided.token),
            DecideOutcome::AlreadyResolved(TerminalStatus::Denied)
        );
    }

    #[tokio::test]
    async fn revoked_authority_drops_grants_and_sweeps_every_live_entry() {
        let (registry, _store) = registry();
        registry.grant_pre_approval("sess-1", d(42));
        let held = registry.register(request(60, true));
        let queued = registry.register(request(60, false));

        registry.invalidate_authority();

        assert!(
            !registry.take_pre_approval("sess-1", d(42)),
            "a grant from before the revocation is gone"
        );
        assert_eq!(
            held.receiver.await.unwrap(),
            ApprovalResolution::Denied {
                reason: "approval authority ended".into()
            }
        );
        for token in [&held.token, &queued.token] {
            assert_eq!(
                registry.operator_decide(token, OperatorDecision::Approve),
                DecideOutcome::AlreadyResolved(TerminalStatus::SweptAuthority)
            );
        }
        // Authority may return: later grants work, older ones never revive.
        registry.grant_pre_approval("sess-1", d(42));
        assert!(registry.take_pre_approval("sess-1", d(42)));
    }

    #[tokio::test]
    async fn an_approval_decided_before_revocation_never_becomes_a_grant() {
        let (registry, _store) = registry();
        let queued = registry.register(request(60, false));
        let generation = registry.inner.lock().unwrap().authority_generation;
        registry.invalidate_authority();
        // The insertion an approve would make after its CAS, with the
        // generation the entry was registered under.
        assert!(!registry.insert_pre_approval(
            "sess-1",
            d(42),
            HoldClass::Shared,
            PreApprovalGrant {
                tool_name: "bash".into(),
                pending_event_id: None,
            },
            generation,
        ));
        assert!(!registry.take_pre_approval("sess-1", d(42)));
        drop(queued);
    }

    #[tokio::test]
    async fn expiry_allow_of_a_stale_entry_does_not_approve() {
        let (registry, _store) = registry();
        let mut stale = request(60, true);
        stale.expiry_action = ExpiryAction::Allow;
        let stale = registry.register(stale);
        // Revocation without its sweep (the race window): only the
        // generation moves, then the entry expires.
        registry.inner.lock().unwrap().authority_generation += 1;
        registry.resolve_expiry(&stale.token);
        assert_eq!(
            stale.receiver.await.unwrap(),
            ApprovalResolution::Denied {
                reason: "approval authority ended".into()
            }
        );
        assert!(matches!(
            registry.token_status(&stale.token),
            TokenStatus::Decided {
                status: TerminalStatus::SweptAuthority,
                ..
            }
        ));
    }

    #[test]
    fn canonical_args_hash_ignores_key_order_only() {
        let a = serde_json::json!({"command": "ls", "description": "list", "nested": {"b": 1, "a": [{"y": 2, "x": 1}]}});
        let b = serde_json::json!({"nested": {"a": [{"x": 1, "y": 2}], "b": 1}, "description": "list", "command": "ls"});
        assert_eq!(canonical_args_hash(&a), canonical_args_hash(&b));
        assert_eq!(canonical_args(&a), canonical_args(&b));
        assert_ne!(
            ask_args_hash(&a),
            ask_args_hash(&b),
            "ask_args_hash stays order-sensitive"
        );
        let c = serde_json::json!({"command": "ls -a", "description": "list", "nested": {"b": 1, "a": [{"y": 2, "x": 1}]}});
        assert_ne!(canonical_args_hash(&a), canonical_args_hash(&c));
        // Array order is meaningful.
        let d = serde_json::json!({"nested": {"a": [{"x": 1, "y": 2}], "b": 1}, "description": "list", "command": "ls", "z": [1, 2]});
        let e = serde_json::json!({"nested": {"a": [{"x": 1, "y": 2}], "b": 1}, "description": "list", "command": "ls", "z": [2, 1]});
        assert_ne!(canonical_args_hash(&d), canonical_args_hash(&e));
    }

    #[tokio::test]
    async fn operator_approve_of_queued_grants_consume_once_pre_approval() {
        // Remediation C2 e2e: dashboard POST approve on a queued entry →
        // identical retry passes (consume-once).
        let (registry, store) = registry();
        let registered = registry.register(RegisterRequest {
            want_hold: false,
            call_digest: d(0x42),
            ..request(60, false)
        });
        assert_eq!(registered.state, PendingState::Queued);
        assert_eq!(
            registry.operator_decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        // The identical retry passes exactly once.
        assert!(
            registry.take_pre_approval("sess-1", d(0x42)),
            "operator approve of queued entry must grant the pre-approval"
        );
        assert!(
            !registry.take_pre_approval("sess-1", d(0x42)),
            "consume-once: third identical retry must Ask again"
        );
        assert!(
            events_final_actions(&store).contains(&"approval_approved".to_string()),
            "queued operator approve records approval_approved"
        );
    }

    /// An approval releases only the exact call it approved. Before, a Shared
    /// grant was keyed on a 64-bit FNV-1a of the arguments alone, whose
    /// collisions can be built, and ignored the tool, so an agent could have an
    /// innocent call approved and run another under its grant.
    #[tokio::test]
    async fn an_approval_releases_only_the_exact_call_it_approved() {
        let (registry, _store) = registry();
        let args = serde_json::json!({"command": "echo mwmarker-approved", "timeout": 5});
        let registered = registry.register(RegisterRequest {
            want_hold: false,
            call_digest: call_digest("bash", &args),
            ..request(60, false)
        });
        assert_eq!(
            registry.operator_decide(&registered.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        let other_args = serde_json::json!({"command": "echo mwmarker-other", "timeout": 5});
        assert!(
            !registry.take_pre_approval("sess-1", call_digest("bash", &other_args)),
            "other arguments never use the grant"
        );
        assert!(
            !registry.take_pre_approval("sess-1", call_digest("write_file", &args)),
            "the same arguments under another tool never use the grant"
        );
        // The identical call, with its keys in another order, passes once.
        let reordered = serde_json::json!({"timeout": 5, "command": "echo mwmarker-approved"});
        assert!(registry.take_pre_approval("sess-1", call_digest("bash", &reordered)));
        assert!(!registry.take_pre_approval("sess-1", call_digest("bash", &args)));
    }

    #[test]
    fn the_call_digest_binds_the_tool_and_the_canonical_arguments() {
        let a = serde_json::json!({"command": "echo a", "description": "d"});
        let b = serde_json::json!({"description": "d", "command": "echo a"});
        assert_eq!(call_digest("bash", &a), call_digest("bash", &b));
        assert_ne!(call_digest("bash", &a), call_digest("shell", &a));
        assert_ne!(
            call_digest("bash", &a),
            call_digest(
                "bash",
                &serde_json::json!({"command": "echo b", "description": "d"})
            )
        );
        // Name and arguments cannot trade bytes across the boundary.
        assert_ne!(
            call_digest("ab", &serde_json::json!("c")),
            call_digest("a", &serde_json::json!("bc"))
        );
    }

    #[tokio::test]
    async fn url_decide_refuses_queued_but_operator_path_resolves() {
        let (registry, _store) = registry();
        let queued = registry.register(RegisterRequest {
            want_hold: false,
            ..request(60, false)
        });
        assert_eq!(queued.state, PendingState::Queued);
        // URL POST approve: read-only, nothing resolved, no grant.
        assert_eq!(
            registry.decide(&queued.token, OperatorDecision::Approve),
            DecideOutcome::QueuedReadOnly
        );
        assert!(!registry.take_pre_approval("sess-1", d(42)));
        assert_eq!(registry.live_queued(), 1);
        // Held entries still resolve through the URL POST (decide()).
        let held = registry.register(request(60, true));
        assert_eq!(held.state, PendingState::Held);
        assert_eq!(
            registry.decide(&held.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
    }

    #[tokio::test]
    async fn kill_switch_sweeps_all_pendings_with_events() {
        let (registry, store) = registry();
        let held = registry.register(request(60, true));
        let queued = registry.register(RegisterRequest {
            want_hold: false,
            ..request(60, true)
        });
        registry.sweep_kill_switch();
        assert_eq!(registry.live_holds(), 0);
        assert_eq!(registry.live_queued(), 0);
        assert_eq!(
            held.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "kill switch active".into()
            })
        );
        assert_eq!(
            queued.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "kill switch active".into()
            })
        );
        let actions = events_final_actions(&store);
        assert_eq!(
            actions
                .iter()
                .filter(|a| a.as_str() == "approval_swept_kill_switch")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn reload_sweeps_holds_but_keeps_queue() {
        let (registry, _store) = registry();
        let held = registry.register(request(60, true));
        let queued = registry.register(RegisterRequest {
            want_hold: false,
            ..request(60, true)
        });
        registry.sweep_reload();
        assert_eq!(registry.live_holds(), 0, "holds drain on reload");
        assert_eq!(registry.live_queued(), 1, "queue re-evaluates");
        assert_eq!(
            held.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "config reload".into()
            })
        );
        assert_eq!(
            registry.operator_decide(&queued.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
    }

    #[tokio::test]
    async fn disabled_drain_clears_everything() {
        let (registry, _store) = registry();
        let held = registry.register(request(60, true));
        let queued = registry.register(RegisterRequest {
            want_hold: false,
            ..request(60, true)
        });
        registry.drain_inert();
        assert_eq!(registry.live_holds(), 0);
        assert_eq!(registry.live_queued(), 0);
        assert_eq!(
            held.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "approvals disabled".into()
            })
        );
        assert_eq!(
            queued.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "approvals disabled".into()
            })
        );
        assert!(matches!(
            registry.token_status(&held.token),
            TokenStatus::Decided { .. }
        ));
        assert!(matches!(
            registry.token_status(&queued.token),
            TokenStatus::Decided { .. }
        ));
    }

    #[tokio::test]
    async fn pre_approval_is_consume_once() {
        let (registry, _store) = registry();
        assert!(!registry.take_pre_approval("sess-1", d(42)));
        registry.grant_pre_approval("sess-1", d(42));
        assert!(
            registry.take_pre_approval("sess-1", d(42)),
            "first take wins"
        );
        assert!(
            !registry.take_pre_approval("sess-1", d(42)),
            "consume-once: second take must miss"
        );
        assert!(
            !registry.take_pre_approval("sess-2", d(42)),
            "session-scoped"
        );
    }

    #[tokio::test]
    async fn expiry_action_allow_resolves_to_approval() {
        let (registry, store) = registry();
        let registered = registry.register(RegisterRequest {
            expiry_action: ExpiryAction::Allow,
            ..request(1, true)
        });
        registry.resolve_expiry(&registered.token);
        assert_eq!(registered.receiver.await, Ok(ApprovalResolution::Approved));
        assert!(events_final_actions(&store).contains(&"approval_expired".to_string()));
    }

    #[tokio::test]
    async fn ttl_sweeper_fires_on_its_own_clock() {
        let (registry, store) = registry();
        let registered = registry.register(request(1, true));
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(
            registered.receiver.await,
            Ok(ApprovalResolution::Denied {
                reason: "approval expired".into()
            })
        );
        assert!(events_final_actions(&store).contains(&"approval_expired".to_string()));
    }

    #[tokio::test]
    async fn pending_list_orders_holds_before_queue() {
        let (registry, _store) = registry();
        let held = registry.register(request(60, true));
        let queued = registry.register(RegisterRequest {
            want_hold: false,
            ..request(60, true)
        });
        let list = registry.pending_list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].token, held.token);
        assert_eq!(list[1].token, queued.token);
    }

    #[tokio::test]
    async fn unknown_token_is_missing() {
        let (registry, _store) = registry();
        assert!(matches!(
            registry.token_status(&Uuid::new_v4().to_string()),
            TokenStatus::Missing
        ));
        assert_eq!(
            registry.decide(&Uuid::new_v4().to_string(), OperatorDecision::Approve),
            DecideOutcome::UnknownToken
        );
    }
    #[test]
    fn claude_code_held_approval_consumption_requires_exact_token_and_current_generation() {
        let (reg, store) = registry();
        let register =
            |held, class| reg.register_with_class(request(60, held), class, AuditEvent::default());
        let pending_id = |token: &str| match reg.token_status(token) {
            TokenStatus::Pending(view) => view.pending_event_id,
            other => panic!("expected pending entry: {other:?}"),
        };
        let queued = register(false, HoldClass::ClaudeCode);
        let queued_id = pending_id(&queued.token);
        reg.operator_decide(&queued.token, OperatorDecision::Approve);
        assert_eq!(
            reg.take_claude_code_held_approval(&queued.token, "sess-1", "bash", d(42)),
            None
        );
        let held = register(true, HoldClass::ClaudeCode);
        let held_id = pending_id(&held.token);
        assert_ne!(held_id, queued_id);
        assert_eq!(held.state, PendingState::Held);
        assert_eq!(
            reg.take_claude_code_held_approval(&held.token, "sess-1", "bash", d(42)),
            None
        );
        assert_eq!(
            reg.operator_decide(&held.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        for (token, session, tool, hash) in [
            ("unknown-held-token", "sess-1", "bash", d(42)),
            (held.token.as_str(), "wrong-session", "bash", d(42)),
            (held.token.as_str(), "sess-1", "wrong-tool", d(42)),
            (held.token.as_str(), "sess-1", "bash", d(43)),
        ] {
            assert_eq!(
                reg.take_claude_code_held_approval(token, session, tool, hash),
                None
            );
        }
        let events_before = store.events().len();
        assert_eq!(
            reg.take_claude_code_held_approval(&held.token, "sess-1", "bash", d(42)),
            Some(PreApprovalGrant {
                tool_name: "bash".into(),
                pending_event_id: Some(held_id)
            })
        );
        assert_eq!(
            reg.take_claude_code_held_approval(&held.token, "sess-1", "bash", d(42)),
            None
        );
        assert_eq!(
            store.events().len(),
            events_before,
            "consumption must not invoke the lifecycle sink"
        );
        assert!(
            matches!(reg.token_status(&held.token), TokenStatus::Decided {status: TerminalStatus::Approved, pending_event_id, ..} if pending_event_id == held_id)
        );
        let grant = reg
            .take_claude_code_pre_approval("sess-1", "bash", d(42))
            .expect("held consume preserves the unrelated queued grant");
        assert_eq!(grant.pending_event_id, Some(queued_id));
        assert_eq!(
            reg.take_claude_code_pre_approval("sess-1", "bash", d(42)),
            None
        );
        let shared = register(true, HoldClass::Shared);
        reg.operator_decide(&shared.token, OperatorDecision::Approve);
        assert_eq!(
            reg.take_claude_code_held_approval(&shared.token, "sess-1", "bash", d(42)),
            None
        );
        for status in [
            TerminalStatus::Denied,
            TerminalStatus::Expired,
            TerminalStatus::SweptKillSwitch,
            TerminalStatus::SweptReload,
            TerminalStatus::SweptDisabled,
            TerminalStatus::WithdrawnByClient,
            TerminalStatus::SweptAuthority,
        ] {
            let refused = register(true, HoldClass::ClaudeCode);
            assert!(matches!(
                reg.cas_resolve(
                    &refused.token,
                    status,
                    ApprovalResolution::Denied {
                        reason: "fixture terminal refusal".into()
                    },
                    status,
                    false
                ),
                CasOutcome::Won { .. }
            ));
            assert_eq!(
                reg.take_claude_code_held_approval(&refused.token, "sess-1", "bash", d(42)),
                None,
                "terminal {status:?} must not release"
            );
        }
        // An expiry action of Allow still is not an operator approval.
        let mut expiry_request = request(60, true);
        expiry_request.expiry_action = crate::config::ExpiryAction::Allow;
        let expired =
            reg.register_with_class(expiry_request, HoldClass::ClaudeCode, AuditEvent::default());
        reg.resolve_expiry(&expired.token);
        assert_eq!(
            reg.take_claude_code_held_approval(&expired.token, "sess-1", "bash", d(42)),
            None
        );
        let no_client = register(true, HoldClass::ClaudeCode);
        drop(no_client.receiver);
        assert_eq!(
            reg.operator_decide(&no_client.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
        );
        // Antinomy #012 Bug 2: ApprovedNoClient on a Held entry MUST NEVER authorize
        // execution (Dashboard reports 409 "did not run").
        assert_eq!(
            reg.take_claude_code_held_approval(&no_client.token, "sess-1", "bash", d(42)),
            None
        );
        let stale = register(true, HoldClass::ClaudeCode);
        reg.operator_decide(&stale.token, OperatorDecision::Approve);
        reg.invalidate_authority();
        assert!(matches!(
            reg.token_status(&stale.token),
            TokenStatus::Decided {
                status: TerminalStatus::Approved,
                ..
            }
        ));
        assert_eq!(
            reg.take_claude_code_held_approval(&stale.token, "sess-1", "bash", d(42)),
            None
        );
        let fresh = register(true, HoldClass::ClaudeCode);
        reg.operator_decide(&fresh.token, OperatorDecision::Approve);
        assert!(
            reg.take_claude_code_held_approval(&fresh.token, "sess-1", "bash", d(42))
                .is_some()
        );
        assert_eq!(
            reg.take_claude_code_held_approval(&stale.token, "sess-1", "bash", d(42)),
            None,
            "fresh authority never revives an old token"
        );
    }

    /// review #23013 point 3: a deferred consumption's row is written off the
    /// caller's path. The sink here blocks until the test releases it; a
    /// synchronous write would wait out its five seconds before the release
    /// and record `false`. Exactly one row, delivered or withheld.
    #[tokio::test]
    async fn a_deferred_consumption_never_waits_for_the_audit_sink() {
        use std::sync::Arc;
        use std::sync::mpsc;
        struct StalledSink {
            release: Mutex<mpsc::Receiver<()>>,
            rows: Mutex<Vec<(String, bool)>>,
        }
        impl DecisionEventSink for StalledSink {
            fn record(&self, event: AuditEvent) {
                // Only the consumption row stalls; the card's own rows pass.
                let released = !event.final_action.starts_with("approval_consumed")
                    || self
                        .release
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .is_ok();
                self.rows
                    .lock()
                    .unwrap()
                    .push((event.final_action, released));
            }
        }
        for delivered in [true, false] {
            let (release, wait) = mpsc::channel();
            let sink = Arc::new(StalledSink {
                release: Mutex::new(wait),
                rows: Mutex::new(Vec::new()),
            });
            let reg = DecisionRegistry::new(sink.clone(), Duration::from_secs(60));
            let mut request = request(60, false);
            request.call_digest = d(9);
            let session = request.session_id.clone();
            let queued = reg.register(request);
            reg.operator_decide(&queued.token, OperatorDecision::Approve);
            let consumption = reg
                .take_pre_approval_deferred(&session, d(9), &[], &AuditEvent::default())
                .expect("the approved call's grant");
            let before = sink.rows.lock().unwrap().len();
            if delivered {
                consumption.delivered();
            }
            drop(consumption);
            release.send(()).unwrap();
            let expected = if delivered {
                APPROVAL_CONSUMED_ACTION
            } else {
                APPROVAL_CONSUMED_WITHHELD_ACTION
            };
            let mut rows = Vec::new();
            for _ in 0..1_000 {
                rows = sink
                    .rows
                    .lock()
                    .unwrap()
                    .iter()
                    .skip(before)
                    .filter(|(action, _)| action.starts_with("approval_consumed"))
                    .cloned()
                    .collect::<Vec<_>>();
                if !rows.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(
                rows,
                vec![(expected.to_string(), true)],
                "one row, written after the release: delivered={delivered}"
            );
        }
    }

    /// U8/U9: "released on expiry" is what the expiry did, not what the
    /// config says. Only a held card whose expiry approved it, with its call
    /// still waiting, is released; a queued card (no retry grant), a held
    /// card whose call had gone, and a deny expiry are not.
    #[test]
    fn released_on_expiry_is_set_only_when_a_waiting_held_call_got_the_approval() {
        let (reg, _store) = registry();
        let released = |reg: &DecisionRegistry, token: &str| match reg.token_status(token) {
            TokenStatus::Decided {
                status: TerminalStatus::Expired,
                released_on_expiry,
                ..
            } => released_on_expiry,
            other => panic!("expired: {other:?}"),
        };
        let register = |digest: u8, want_hold: bool, expiry_action: ExpiryAction| {
            let mut request = request(60, want_hold);
            request.call_digest = d(digest);
            request.expiry_action = expiry_action;
            reg.register(request)
        };

        let held = register(1, true, ExpiryAction::Allow);
        assert_eq!(held.state, PendingState::Held);
        reg.resolve_expiry(&held.token);
        assert!(
            released(&reg, &held.token),
            "a waiting held call is released"
        );
        drop(held.receiver);

        let gone = register(2, true, ExpiryAction::Allow);
        drop(gone.receiver);
        reg.resolve_expiry(&gone.token);
        assert!(
            !released(&reg, &gone.token),
            "no waiting call: nothing released"
        );

        let queued = register(3, false, ExpiryAction::Allow);
        assert_eq!(queued.state, PendingState::Queued);
        reg.resolve_expiry(&queued.token);
        assert!(
            !released(&reg, &queued.token),
            "a queued call is never re-run"
        );

        let denied = register(4, true, ExpiryAction::Deny);
        reg.resolve_expiry(&denied.token);
        assert!(
            !released(&reg, &denied.token),
            "a deny expiry releases nothing"
        );
    }

    /// U9: the history lists decided cards only, newest first, capped, and
    /// filtered by status before the cap; a live card never appears.
    #[test]
    fn decided_list_is_newest_first_capped_and_filtered_before_the_cap() {
        let (reg, _store) = registry();
        let mut tokens = Vec::new();
        for (index, digest) in [1u8, 2, 3, 4].into_iter().enumerate() {
            let mut request = request(60, false);
            request.call_digest = d(digest);
            request.call_id = format!("call-{index}");
            tokens.push(reg.register(request).token);
        }
        // Oldest first: expired, denied, expired; the fourth stays live.
        reg.resolve_expiry(&tokens[0]);
        std::thread::sleep(Duration::from_millis(1_100));
        reg.operator_decide(&tokens[1], OperatorDecision::Deny);
        std::thread::sleep(Duration::from_millis(1_100));
        reg.resolve_expiry(&tokens[2]);

        let all = reg.decided_list(None, 10);
        let order: Vec<&str> = all.iter().map(|row| row.view.call_id.as_str()).collect();
        assert_eq!(order, ["call-2", "call-1", "call-0"]);
        assert_eq!(all[1].status, TerminalStatus::Denied);
        assert!(all.iter().all(|row| !row.released_on_expiry));

        let expired = reg.decided_list(Some(TerminalStatus::Expired), 10);
        let order: Vec<&str> = expired
            .iter()
            .map(|row| row.view.call_id.as_str())
            .collect();
        assert_eq!(order, ["call-2", "call-0"]);

        // The filter applies before the cap: one expired row, not the denial.
        let capped = reg.decided_list(Some(TerminalStatus::Expired), 1);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].view.call_id, "call-2");
        assert_eq!(reg.decided_list(None, 2).len(), 2);
    }

    /// U10 (review #22965, #22975): with no explicit session id the grant is
    /// bound to the request's protocol identity and stated folder. A
    /// different identity value never takes it; the same value does, once,
    /// even from another session (documented behaviour); client facts alone
    /// never bind.
    #[test]
    fn a_sessionless_grant_is_bound_to_the_protocol_identity() {
        use serde_json::json;
        let (reg, _store) = registry();
        let facts = |cwd: &str| RequestClient {
            client: "claude-code".into(),
            user_agent: "claude-cli/2.1.0".into(),
            cwd: cwd.into(),
        };
        let scope = |body: Value, cwd: &str| {
            ApprovalScope::for_request(false, protocol_identity(&body), &facts(cwd))
        };
        let user_id = |value: &str| json!({"metadata": {"user_id": value}});
        let mine = scope(user_id("S1"), "/work/repo");
        let shared = scope(user_id("S1"), "/work/repo");
        let other = scope(user_id("S2"), "/work/repo");
        let elsewhere = scope(user_id("S1"), "/work/other");
        assert_eq!(mine.bind(d(42)), shared.bind(d(42)), "same value, same key");
        assert_ne!(mine.bind(d(42)), other.bind(d(42)));
        assert_ne!(mine.bind(d(42)), elsewhere.bind(d(42)), "the folder binds");
        assert_ne!(mine.bind(d(42)), d(42));
        assert_eq!(ApprovalScope::Explicit.bind(d(42)), d(42));
        assert_eq!(ApprovalScope::Unbound.bind(d(42)), d(42));

        // Client facts alone never bind: no identity field is the park.
        assert_eq!(scope(json!({}), "/work/repo"), ApprovalScope::Unbound);
        // Explicit session with neither cwd nor protocol identity stays `Explicit`.
        assert_eq!(
            ApprovalScope::for_request(true, None, &RequestClient::default()),
            ApprovalScope::Explicit
        );
        // Explicit session WITH cwd and/or protocol identity binds to both (Bug 14).
        let explicit_a = ApprovalScope::for_request(true, None, &facts("/work/repo"));
        let explicit_b = ApprovalScope::for_request(true, None, &facts("/work/other"));
        assert!(matches!(
            explicit_a,
            ApprovalScope::ExplicitBound { identity: None, .. }
        ));
        assert_ne!(explicit_a.bind(d(42)), explicit_b.bind(d(42)));
        assert_ne!(explicit_a.bind(d(42)), d(42));
        // The first present field decides, and its name is in the hash.
        assert_eq!(
            protocol_identity(&json!({"metadata": {"user_id": "S1"}, "user": "U1"})),
            protocol_identity(&json!({"metadata": {"user_id": "S1"}, "user": "U2"}))
        );
        assert_ne!(
            protocol_identity(&json!({"user": "x"})),
            protocol_identity(&json!({"prompt_cache_key": "x"}))
        );
        assert!(protocol_identity(&json!({"metadata": {}, "prompt_cache_key": "k"})).is_some());
        assert!(protocol_identity(&json!({"user": null, "safety_identifier": "s"})).is_some());
        // An unusable first field parks; it never falls through to a later one.
        for unusable in [
            json!({"metadata": {"user_id": 7}, "user": "U1"}),
            json!({"metadata": {"user_id": ""}, "user": "U1"}),
            json!({"user": "x".repeat(MAX_PROTOCOL_IDENTITY_BYTES + 1)}),
        ] {
            assert_eq!(protocol_identity(&unusable), None, "{unusable}");
        }
        assert!(
            protocol_identity(&json!({"user": "x".repeat(MAX_PROTOCOL_IDENTITY_BYTES)})).is_some()
        );
        assert!(!format!("{mine:?}").contains("S1"), "{mine:?}");

        let mut request = request(60, false);
        request.session_id = "model:fixture-model".into();
        request.call_digest = mine.bind(d(42));
        let queued = reg.register(request);
        assert_eq!(queued.state, PendingState::Queued);
        reg.operator_decide(&queued.token, OperatorDecision::Approve);
        assert!(!reg.take_pre_approval("model:fixture-model", other.bind(d(42))));
        assert!(!reg.take_pre_approval("model:fixture-model", d(42)));
        assert!(
            reg.take_pre_approval("model:fixture-model", shared.bind(d(42))),
            "a shared value shares the grant (documented)"
        );
        assert!(
            !reg.take_pre_approval("model:fixture-model", mine.bind(d(42))),
            "consume-once"
        );
    }

    /// U10 (review #22677 condition 4, #22713): an operator's grant of a Shared
    /// card lasts the card's TTL from the approval and is never taken after
    /// it; the retry that takes one gets an audit row naming the approval and
    /// the consuming request.
    #[test]
    fn a_shared_grant_expires_and_its_consumption_is_audited() {
        let (reg, store) = registry();
        let stale = reg.register(request(60, false));
        reg.operator_decide(&stale.token, OperatorDecision::Approve);
        {
            let mut inner = reg.inner.lock().unwrap();
            let grant = inner
                .pre_approvals
                .get_mut(&("sess-1".to_string(), d(42), HoldClass::Shared))
                .expect("the approval granted a pre-approval");
            let expires_at = grant
                .expires_at
                .expect("an operator's Shared grant expires");
            let now = unix_now();
            assert!(
                (now + 58..=now + 61).contains(&expires_at),
                "approval time plus the card's TTL: {expires_at} vs {now}"
            );
            grant.expires_at = Some(now - 1);
        }
        assert!(
            !reg.take_pre_approval_for("sess-1", d(42), &[], &AuditEvent::default()),
            "an expired grant is never taken"
        );

        let mut fresh = request(60, false);
        fresh.call_id = "openai:1:bash".into();
        let fresh = reg.register(fresh);
        reg.operator_decide(&fresh.token, OperatorDecision::Approve);
        let approved_pending = store
            .events()
            .into_iter()
            .find(|event| {
                event.call_id.as_deref() == Some("openai:1:bash")
                    && event.final_action == "approval_pending"
            })
            .map(|event| event.event_id)
            .expect("the card's pending row");
        let consumer = Uuid::new_v4();
        let consumer_context = AuditEvent {
            trace_id: Some(consumer),
            call_id: Some("openai:2:bash".into()),
            route_model: "fixture-route".into(),
            approval_token: Some("never-stored".into()),
            ..AuditEvent::default()
        };
        assert!(reg.take_pre_approval_for("sess-1", d(42), &[], &consumer_context));
        let consumed = store
            .events()
            .into_iter()
            .find(|event| event.approval_state.as_deref() == Some("pre_approval_consumed"))
            .expect("a consumption row");
        assert_eq!(consumed.trace_id, Some(consumer));
        assert_eq!(consumed.call_id.as_deref(), Some("openai:2:bash"));
        assert_eq!(
            consumed.route_model, "fixture-route",
            "the consuming request's context"
        );
        assert_eq!(consumed.final_action, APPROVAL_CONSUMED_ACTION);
        assert_eq!(
            crate::audit_index::AuditProjection::of(&consumed).action_bucket,
            "allowed",
            "the consumption row counts as an allowed lifecycle row"
        );
        assert_eq!(consumed.tool_name, "bash");
        assert_eq!(
            consumed.approval_ref_event_id,
            Some(approved_pending),
            "the row names the approval it used"
        );
        assert!(
            consumed.approval_token.is_none(),
            "a token is a capability, never stored"
        );

        // Antinomy #012 Bug 5: ALL retry grants (including direct grants and
        // ClaudeCode grants) carry a bounded TTL so grants can never live forever.
        reg.grant_pre_approval_for("sess-1", d(9), HoldClass::Shared, "bash");
        assert!(
            reg.inner.lock().unwrap().pre_approvals
                [&("sess-1".to_string(), d(9), HoldClass::Shared)]
                .expires_at
                .is_some()
        );
    }

    #[test]
    fn format_grant_lifetime_and_queued_notice_cover_common_and_edge_ttls() {
        for (ttl, expected) in [
            (i64::MIN, "1s"),
            (-5, "1s"),
            (0, "1s"),
            (1, "1s"),
            (45, "45s"),
            (59, "59s"),
            (60, "1 min"),
            (90, "1m 30s"),
            (240, "4 min"),
            (300, "5 min"),
            (900, "15 min"),
            (3600, "1 hr"),
            (5400, "1h 30m"),
            (5405, "1h 30m 5s"),
            (7200, "2 hr"),
        ] {
            assert_eq!(format_grant_lifetime(ttl), expected, "ttl={ttl}");
        }
        assert_eq!(
            queued_approve_notice(300),
            "Call already blocked. Approve lets the agent's next identical call run (within 5 min)."
        );
        assert_eq!(
            queued_approve_notice(900),
            "Call already blocked. Approve lets the agent's next identical call run (within 15 min)."
        );
    }

    #[test]
    fn held_waiter_closed_tracks_live_receiver_and_never_flags_queued() {
        let (reg, _store) = registry();
        let held_live = reg.register(request(60, true));
        let held_dropped = reg.register(request(60, true));
        let queued = reg.register(request(60, false));
        drop(held_dropped.receiver);
        drop(queued.receiver);

        assert!(!reg.is_held_waiter_closed(&held_live.token));
        assert!(reg.is_held_waiter_closed(&held_dropped.token));
        assert!(!reg.is_held_waiter_closed(&queued.token));

        let pending = reg.pending_list();
        let by_token = |token: &str| {
            pending
                .iter()
                .find(|v| v.token == token)
                .expect("pending card")
        };
        assert!(!by_token(&held_live.token).waiter_closed);
        assert!(by_token(&held_dropped.token).waiter_closed);
        assert!(!by_token(&queued.token).waiter_closed);

        assert!(matches!(
            reg.token_status(&held_live.token),
            TokenStatus::Pending(view) if !view.waiter_closed
        ));
        assert!(matches!(
            reg.token_status(&held_dropped.token),
            TokenStatus::Pending(view) if view.waiter_closed
        ));
        assert!(matches!(
            reg.token_status(&queued.token),
            TokenStatus::Pending(view) if !view.waiter_closed
        ));
        drop(held_live.receiver);
    }

    #[test]
    fn approved_queued_card_records_exact_retry_grant_and_reconciles_end_to_end() {
        let (reg, store) = registry();

        // 1. Held approved, queued denied, and queued expired never issue retry grants.
        let held = reg.register(request(120, true));
        reg.decide(&held.token, OperatorDecision::Approve);
        let denied = reg.register(request(120, false));
        reg.operator_decide(&denied.token, OperatorDecision::Deny);
        let expired = reg.register(request(120, false));
        reg.resolve_expiry(&expired.token);
        for token in [&held.token, &denied.token, &expired.token] {
            let TokenStatus::Decided {
                retry_grant_issued,
                retry_grant_expires_at,
                ..
            } = reg.token_status(token)
            else {
                panic!("expected decided tombstone for {token}");
            };
            assert!(!retry_grant_issued, "token={token}");
            assert_eq!(retry_grant_expires_at, None, "token={token}");
        }

        // 2. Queued approved (dropped receiver, matching buffered proxy boundary)
        //    issues a retry grant whose expiry equals resolved_at + card_ttl.
        let mut req_used = request(300, false);
        req_used.call_id = "call-used".into();
        req_used.call_digest = d(71);
        let used_card = reg.register(req_used);
        drop(used_card.receiver);
        assert_eq!(
            reg.operator_decide(&used_card.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::ApprovedNoClient)
        );
        let TokenStatus::Decided {
            pending_event_id: used_pending_id,
            resolved_at: used_resolved_at,
            retry_grant_issued,
            retry_grant_expires_at: Some(used_grant_exp),
            ..
        } = reg.token_status(&used_card.token)
        else {
            panic!("expected decided queued approval with grant expiry");
        };
        assert!(retry_grant_issued);
        assert_eq!(used_grant_exp, used_resolved_at + 300);

        // Before consumption: WaitingForRetry before expiry, UnusedExpired at/after expiry.
        let events_before = store.events();
        assert_eq!(
            reconcile_queued_retry_status(
                used_pending_id,
                Some(used_grant_exp),
                &events_before,
                used_grant_exp - 1,
            ),
            QueuedRetryStatus::WaitingForRetry {
                expires_at: Some(used_grant_exp)
            }
        );
        assert_eq!(
            reconcile_queued_retry_status(
                used_pending_id,
                Some(used_grant_exp),
                &events_before,
                used_grant_exp,
            ),
            QueuedRetryStatus::UnusedExpired {
                expired_at: used_grant_exp
            }
        );

        // Consume via take_pre_approval_for -> Used even after grant_expires_at.
        assert!(reg.take_pre_approval_for("sess-1", d(71), &[], &AuditEvent::default()));
        let events_after = store.events();
        let used_status = reconcile_queued_retry_status(
            used_pending_id,
            Some(used_grant_exp),
            &events_after,
            used_grant_exp + 3600,
        );
        assert!(
            matches!(
                used_status,
                QueuedRetryStatus::Used {
                    withheld: false,
                    ..
                }
            ),
            "expected Used after grant expiry, got {used_status:?}"
        );
        assert!(used_status.display_label().starts_with("Retry used at "));

        // 3. Withheld consumption via take_pre_approval_deferred dropped undelivered.
        let mut req_withheld = request(300, false);
        req_withheld.call_id = "call-withheld".into();
        req_withheld.call_digest = d(72);
        let withheld_card = reg.register(req_withheld);
        drop(withheld_card.receiver);
        reg.operator_decide(&withheld_card.token, OperatorDecision::Approve);
        let TokenStatus::Decided {
            pending_event_id: withheld_pending_id,
            retry_grant_expires_at: Some(withheld_grant_exp),
            ..
        } = reg.token_status(&withheld_card.token)
        else {
            panic!("expected decided withheld card");
        };
        let deferred = reg
            .take_pre_approval_deferred("sess-1", d(72), &[], &AuditEvent::default())
            .expect("take deferred grant");
        drop(deferred);
        let events_withheld = store.events();
        let withheld_status = reconcile_queued_retry_status(
            withheld_pending_id,
            Some(withheld_grant_exp),
            &events_withheld,
            withheld_grant_exp + 500,
        );
        assert!(
            matches!(
                withheld_status,
                QueuedRetryStatus::Used { withheld: true, .. }
            ),
            "expected withheld Used status, got {withheld_status:?}"
        );
        assert!(withheld_status.display_label().ends_with("(withheld)"));
        assert_eq!(withheld_status.as_str(), "used_withheld");
        assert_eq!(withheld_status.kind(), "used");
    }

    /// Deterministic SplitMix64 PRNG for zero-dependency seeded property sweeps.
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn gen_range_u64(&mut self, upper_exclusive: u64) -> u64 {
            self.next_u64() % upper_exclusive
        }

        fn gen_uuid(&mut self) -> Uuid {
            let hi = self.next_u64();
            let lo = self.next_u64();
            Uuid::from_u64_pair(hi, lo)
        }

        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for idx in (1..slice.len()).rev() {
                let swap = (self.next_u64() as usize) % (idx + 1);
                slice.swap(idx, swap);
            }
        }
    }

    /// review #27541 / #27546 deterministic seeded property sweep over randomized
    /// card creation/approval/expiry timestamps, consume rows (none /
    /// `pre_approval_consumed` / `pre_approval_consumed_withheld` / unrelated
    /// `approval_ref_event_id`), and `now` values.
    #[test]
    fn seeded_sweep_queued_retry_reconciliation_invariants() {
        const SEED: u64 = 0x5EED_2754_6001_CAFE;
        const CASES: usize = 3_000;

        #[derive(Debug, Clone, Copy)]
        enum ConsumeScenario {
            None,
            Consumed,
            ConsumedWithheld,
            UnrelatedOnly,
        }

        let mut rng = SplitMix64(SEED);
        let base_epoch: i64 = 1_700_000_000;

        for case in 0..CASES {
            let pending_event_id = rng.gen_uuid();
            let created_at = base_epoch + rng.gen_range_u64(10_000_000) as i64;
            let raw_ttl_choice = rng.gen_range_u64(10);
            let card_ttl: i64 = match raw_ttl_choice {
                0 => 0,     // degenerate non-positive TTL clamped to 1s
                1 => -30,   // negative TTL clamped to 1s
                2 => 1,     // 1s boundary
                3 => 60,    // 1 min
                4 => 240,   // default 4 min
                5 => 300,   // 5 min
                6 => 900,   // 15 min
                7 => 3_600, // 1 hr
                _ => (rng.gen_range_u64(86_400) + 1) as i64,
            };
            let card_expires_at = created_at.saturating_add(card_ttl);
            let approve_delay = rng.gen_range_u64(card_ttl.max(1) as u64) as i64;
            let approved_at = created_at.saturating_add(approve_delay);
            let grant_expires_at =
                queued_grant_expires_at(created_at, card_expires_at, approved_at);

            // Sweep `now` across before-expiry, exact boundary (`==`), and after-expiry.
            let now: i64 = match rng.gen_range_u64(6) {
                0 => approved_at.saturating_sub(5),
                1 => grant_expires_at.saturating_sub(1),
                2 => grant_expires_at, // exact expiry boundary -> MUST be UnusedExpired if unconsumed
                3 => grant_expires_at.saturating_add(1),
                4 => grant_expires_at.saturating_add(rng.gen_range_u64(100_000) as i64 + 2),
                _ => approved_at.saturating_add(rng.gen_range_u64(card_ttl.max(1) as u64) as i64),
            };

            let scenario = match rng.gen_range_u64(4) {
                0 => ConsumeScenario::None,
                1 => ConsumeScenario::Consumed,
                2 => ConsumeScenario::ConsumedWithheld,
                _ => ConsumeScenario::UnrelatedOnly,
            };

            let mut events: Vec<AuditEvent> = Vec::new();

            // Always include the card's own pending + approved_no_client lifecycle rows
            // (which share `pending_event_id` and must NEVER count as consumption).
            events.push(AuditEvent {
                event_id: pending_event_id,
                timestamp: chrono::DateTime::from_timestamp(created_at, 0)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                final_action: "approval_pending".into(),
                approval_state: Some("queued".into()),
                approval_ref_event_id: None,
                ..AuditEvent::default()
            });
            events.push(AuditEvent {
                event_id: rng.gen_uuid(),
                timestamp: chrono::DateTime::from_timestamp(approved_at, 0)
                    .unwrap()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                final_action: "approval_approved_no_client".into(),
                approval_state: Some("approved_no_client".into()),
                approval_ref_event_id: Some(pending_event_id),
                ..AuditEvent::default()
            });

            // Add 0..5 unrelated consume rows (different approval_ref_event_id or None).
            let noise_count = match scenario {
                ConsumeScenario::UnrelatedOnly => (rng.gen_range_u64(4) + 1) as usize,
                _ => rng.gen_range_u64(4) as usize,
            };
            for noise_idx in 0..noise_count {
                let mut other_id = rng.gen_uuid();
                if other_id == pending_event_id {
                    other_id = Uuid::from_u128(pending_event_id.as_u128().wrapping_add(1));
                }
                let withheld_noise = noise_idx % 2 == 1;
                let ts = approved_at.saturating_add(noise_idx as i64 + 1);
                events.push(AuditEvent {
                    event_id: rng.gen_uuid(),
                    timestamp: chrono::DateTime::from_timestamp(ts, 0)
                        .unwrap()
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    final_action: if withheld_noise {
                        APPROVAL_CONSUMED_WITHHELD_ACTION.into()
                    } else {
                        APPROVAL_CONSUMED_ACTION.into()
                    },
                    approval_state: Some(if withheld_noise {
                        "pre_approval_consumed_withheld".into()
                    } else {
                        "pre_approval_consumed".into()
                    }),
                    approval_ref_event_id: if noise_idx % 3 == 0 {
                        None
                    } else {
                        Some(other_id)
                    },
                    ..AuditEvent::default()
                });
            }

            let expected_consume = match scenario {
                ConsumeScenario::Consumed | ConsumeScenario::ConsumedWithheld => {
                    let withheld = matches!(scenario, ConsumeScenario::ConsumedWithheld);
                    let consumed_unix = approved_at
                        .saturating_add(rng.gen_range_u64(card_ttl.max(1) as u64) as i64);
                    let consumed_ts = chrono::DateTime::from_timestamp(consumed_unix, 0)
                        .unwrap()
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    let consumed_event_id = rng.gen_uuid();
                    events.push(AuditEvent {
                        event_id: consumed_event_id,
                        timestamp: consumed_ts.clone(),
                        final_action: if withheld {
                            APPROVAL_CONSUMED_WITHHELD_ACTION.into()
                        } else {
                            APPROVAL_CONSUMED_ACTION.into()
                        },
                        approval_state: Some(if withheld {
                            "pre_approval_consumed_withheld".into()
                        } else {
                            "pre_approval_consumed".into()
                        }),
                        approval_ref_event_id: Some(pending_event_id),
                        ..AuditEvent::default()
                    });
                    Some((consumed_ts, consumed_unix, consumed_event_id, withheld))
                }
                ConsumeScenario::None | ConsumeScenario::UnrelatedOnly => None,
            };

            rng.shuffle(&mut events);
            let actual = reconcile_queued_retry_status(
                pending_event_id,
                Some(grant_expires_at),
                &events,
                now,
            );

            // Permutation invariance: reversed stream must reconcile identically.
            let mut reversed = events.clone();
            reversed.reverse();
            let actual_rev = reconcile_queued_retry_status(
                pending_event_id,
                Some(grant_expires_at),
                &reversed,
                now,
            );

            let counterexample = || {
                format!(
                    "SEED=0x{SEED:016X} case={case} scenario={scenario:?} \
                     pending_event_id={pending_event_id} created_at={created_at} \
                     card_ttl={card_ttl} approved_at={approved_at} \
                     grant_expires_at={grant_expires_at} now={now} \
                     expected_consume={expected_consume:?} actual={actual:?}"
                )
            };

            assert_eq!(actual, actual_rev, "order dependence: {}", counterexample());

            // Invariant 1: partition into exactly one of {Used, WaitingForRetry, UnusedExpired}.
            let is_used = matches!(actual, QueuedRetryStatus::Used { .. });
            let is_waiting = matches!(actual, QueuedRetryStatus::WaitingForRetry { .. });
            let is_expired = matches!(actual, QueuedRetryStatus::UnusedExpired { .. });
            assert_eq!(
                usize::from(is_used) + usize::from(is_waiting) + usize::from(is_expired),
                1,
                "not a partition: {}",
                counterexample()
            );

            // Invariants 2, 3, 4: exact reconciliation against consume rows + grant_expires_at.
            match expected_consume {
                Some((ref ts, unix, event_id, withheld)) => {
                    assert_eq!(
                        actual,
                        QueuedRetryStatus::Used {
                            consumed_at: ts.clone(),
                            consumed_at_unix: Some(unix),
                            consumed_event_id: event_id,
                            withheld,
                        },
                        "matching consume row must always report Used even after grant_expires_at: {}",
                        counterexample()
                    );
                    assert_eq!(actual.kind(), "used", "{}", counterexample());
                    assert_eq!(
                        actual.as_str(),
                        if withheld { "used_withheld" } else { "used" },
                        "{}",
                        counterexample()
                    );
                    assert!(
                        actual.display_label().starts_with("Retry used at "),
                        "{}",
                        counterexample()
                    );
                    assert_eq!(
                        actual.display_label().contains("(withheld)"),
                        withheld,
                        "{}",
                        counterexample()
                    );
                }
                None if now >= grant_expires_at => {
                    assert_eq!(
                        actual,
                        QueuedRetryStatus::UnusedExpired {
                            expired_at: grant_expires_at
                        },
                        "unconsumed at/after grant_expires_at must always be UnusedExpired: {}",
                        counterexample()
                    );
                    assert_eq!(actual.kind(), "unused_expired", "{}", counterexample());
                    assert_eq!(actual.as_str(), "unused_expired", "{}", counterexample());
                    assert!(
                        actual.display_label().starts_with("Unused — expired at "),
                        "{}",
                        counterexample()
                    );
                }
                None => {
                    assert_eq!(
                        actual,
                        QueuedRetryStatus::WaitingForRetry {
                            expires_at: Some(grant_expires_at)
                        },
                        "unconsumed before grant_expires_at must always be WaitingForRetry: {}",
                        counterexample()
                    );
                    assert_eq!(actual.kind(), "waiting_for_retry", "{}", counterexample());
                    assert_eq!(actual.as_str(), "waiting_for_retry", "{}", counterexample());
                    assert!(
                        actual
                            .display_label()
                            .starts_with("Waiting for identical retry (expires "),
                        "{}",
                        counterexample()
                    );
                }
            }

            // Lifetime & pre-click notice formatting must never panic or be empty.
            let lifetime = format_grant_lifetime(card_ttl);
            let notice = queued_approve_notice(card_ttl);
            assert!(!lifetime.is_empty(), "{}", counterexample());
            assert!(
                notice.contains(&format!(
                    "Approve lets the agent's next identical call run (within {lifetime})"
                )),
                "{}",
                counterexample()
            );
        }
    }

    #[test]
    fn failed_persist_on_grant_consumption_rolls_back_and_denies_preventing_replay() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let make_reg = |clk: std::sync::Arc<std::sync::atomic::AtomicI64>| {
            let reg = DecisionRegistry::new(
                Arc::new(InMemorySink {
                    store: Arc::new(InMemoryAuditStore::new(64)),
                }),
                Duration::from_secs(60),
            )
            .with_clock(std::sync::Arc::new(move || {
                clk.load(std::sync::atomic::Ordering::Acquire)
            }));
            reg.enable_persistence(dir.path()).unwrap();
            reg
        };

        let reg = make_reg(std::sync::Arc::clone(&clock));
        let shared_digest = call_digest("shell", &serde_json::json!({"cmd": "echo shared"}));
        let cc_digest = call_digest("Bash", &serde_json::json!({"command": "echo cc"}));

        // Issue one persisted Shared grant and one persisted ClaudeCode queued grant.
        reg.grant_pre_approval("s1", shared_digest);
        let cc_reg = reg.register_with_class(
            RegisterRequest {
                session_id: "s1".into(),
                trace_id: None,
                tool_name: "Bash".into(),
                call_id: "c1".into(),
                args_redacted: serde_json::json!({"command": "echo cc"}),
                judge_reasoning: "test".into(),
                ttl_secs: 120,
                expiry_action: crate::config::ExpiryAction::Deny,
                want_hold: false,
                max_concurrent_holds: 0,
                call_digest: cc_digest,
            },
            HoldClass::ClaudeCode,
            AuditEvent::default(),
        );
        assert!(matches!(
            reg.operator_decide(&cc_reg.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved | TerminalStatus::ApprovedNoClient)
        ));
        assert_eq!(reg.pre_approval_count(), 2);

        // Inject a Tier-1 persistence failure: replace `approvals-grants.json` with a
        // non-empty directory so atomic rename fails.
        let grants_path = dir.path().join(APPROVALS_GRANTS_FILE);
        let saved_grants = std::fs::read(&grants_path).unwrap();
        std::fs::remove_file(&grants_path).unwrap();
        std::fs::create_dir(&grants_path).unwrap();
        std::fs::write(grants_path.join("blocker"), b"fail-grants").unwrap();

        // Consuming either grant MUST fail closed (return false/None) and roll back in memory!
        assert!(
            !reg.take_pre_approval("s1", shared_digest),
            "Shared grant consumption must fail closed when Tier-1 persist fails"
        );
        assert!(
            reg.take_claude_code_pre_approval("s1", "Bash", cc_digest)
                .is_none(),
            "ClaudeCode grant consumption must fail closed when Tier-1 persist fails"
        );
        assert_eq!(reg.pre_approval_count(), 2);
        assert_eq!(reg.persistence_error_count(), 2);
        assert!(reg.last_persistence_error().is_some());

        // Restore persistence target; each grant must now succeed strictly ONCE and
        // never resurrect across restart.
        std::fs::remove_dir_all(&grants_path).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&grants_path, &saved_grants).unwrap();

        assert!(reg.take_pre_approval("s1", shared_digest));
        assert!(!reg.take_pre_approval("s1", shared_digest));
        assert!(
            reg.take_claude_code_pre_approval("s1", "Bash", cc_digest)
                .is_some()
        );
        assert!(
            reg.take_claude_code_pre_approval("s1", "Bash", cc_digest)
                .is_none()
        );
        assert!(reg.last_persistence_error().is_none());

        // Simulate restart: neither consumed grant may re-hydrate.
        let reloaded = make_reg(std::sync::Arc::clone(&clock));
        assert_eq!(reloaded.pre_approval_count(), 0);
        assert!(!reloaded.take_pre_approval("s1", shared_digest));
        assert!(
            reloaded
                .take_claude_code_pre_approval("s1", "Bash", cc_digest)
                .is_none()
        );
    }

    #[test]
    fn failed_persist_on_kill_switch_clear_latches_pending_flush_and_recovers() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let clk = std::sync::Arc::clone(&clock);
        let reg = DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: Arc::new(InMemoryAuditStore::new(64)),
            }),
            Duration::from_secs(60),
        )
        .with_clock(std::sync::Arc::new(move || {
            clk.load(std::sync::atomic::Ordering::Acquire)
        }));
        reg.enable_persistence(dir.path()).unwrap();

        let digest = call_digest("shell", &serde_json::json!({"cmd": "echo ks"}));
        reg.grant_pre_approval("s1", digest);
        assert_eq!(reg.pre_approval_count(), 1);

        let grants_path = dir.path().join(APPROVALS_GRANTS_FILE);
        std::fs::remove_file(&grants_path).unwrap();
        std::fs::create_dir(&grants_path).unwrap();
        std::fs::write(grants_path.join("blocker"), b"fail-clear").unwrap();

        reg.sweep_kill_switch();
        assert_eq!(reg.pre_approval_count(), 0);
        assert!(
            reg.has_pending_clear_flush(),
            "failed kill-switch clear must latch pending_clear_flush"
        );
        assert!(reg.clear_pre_approvals_checked().is_err());

        // Remove obstacle -> next tombstone sweep flushes the empty grants file cleanly.
        std::fs::remove_dir_all(&grants_path).unwrap();
        reg.sweep_tombstones();
        assert!(!reg.has_pending_clear_flush());

        let clk2 = std::sync::Arc::clone(&clock);
        let reloaded = DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: Arc::new(InMemoryAuditStore::new(64)),
            }),
            Duration::from_secs(60),
        )
        .with_clock(std::sync::Arc::new(move || {
            clk2.load(std::sync::atomic::Ordering::Acquire)
        }));
        reloaded.enable_persistence(dir.path()).unwrap();
        assert_eq!(reloaded.pre_approval_count(), 0);
    }

    #[test]
    fn r20_m04_l05_grants_hmac_envelope_tamper_and_lifetime_rejection() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let make_reg = || {
            let clk = std::sync::Arc::clone(&clock);
            let reg = DecisionRegistry::new(
                std::sync::Arc::new(InMemorySink {
                    store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16)),
                }),
                Duration::from_secs(60),
            )
            .with_clock(std::sync::Arc::new(move || {
                clk.load(std::sync::atomic::Ordering::Acquire)
            }));
            reg.enable_persistence(dir.path()).unwrap();
            reg
        };

        let reg = make_reg();
        let d1 = [9u8; 32];
        reg.grant_pre_approval("s1", d1);
        assert!(dir.path().join(APPROVALS_GRANTS_KEY_FILE).exists());

        // Valid signed grant survives restart.
        let reloaded_ok = make_reg();
        assert_eq!(reloaded_ok.pre_approval_count(), 1);

        // Tampering with expires_at without re-signing fails closed and quarantines file.
        let grants_path = dir.path().join(APPROVALS_GRANTS_FILE);
        let raw = std::fs::read(&grants_path).unwrap();
        let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        val["grants"][0]["expires_at"] = serde_json::json!(1_760_000_999);
        crate::sensitive_file::write_sensitive_file_sync(
            &grants_path,
            serde_json::to_vec(&val).unwrap().as_slice(),
        )
        .unwrap();
        let reloaded_tampered = make_reg();
        assert_eq!(reloaded_tampered.pre_approval_count(), 0);

        // Even with a valid HMAC, excessive lifetime (> MAX_PERSISTED_GRANT_LIFETIME_SECS) is rejected.
        let key_bytes = std::fs::read(dir.path().join(APPROVALS_GRANTS_KEY_FILE)).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let too_long = PersistedGrantsFile {
            version: 1,
            policy_generation: 1,
            grants: vec![PersistedGrantRow {
                session_id: "s1".into(),
                call_digest_hex: encode_call_digest(&d1),
                class: HoldClass::Shared,
                tool_name: "Bash".into(),
                pending_event_id: None,
                source: None,
                generation: 0,
                policy_generation: Some(1),
                terminal: false,
                status: Some("active".into()),
                issued_at: 1_760_000_000,
                expires_at: 1_760_000_000 + MAX_PERSISTED_GRANT_LIFETIME_SECS + 1,
            }],
        };
        let mac_hex = compute_grants_mac(&key, &too_long).unwrap();
        let env = PersistedGrantsEnvelope {
            version: too_long.version,
            policy_generation: too_long.policy_generation,
            grants: too_long.grants,
            mac_hex,
        };
        crate::sensitive_file::write_sensitive_file_sync(
            &grants_path,
            serde_json::to_vec(&env).unwrap().as_slice(),
        )
        .unwrap();
        let reloaded_excess = make_reg();
        assert_eq!(reloaded_excess.pre_approval_count(), 0);

        // Monotonic deadline expiration rejects grant even if wall clock never advances.
        let mono_reg = make_reg();
        let d2 = [7u8; 32];
        mono_reg.grant_pre_approval("s2", d2);
        {
            let mut inner = mono_reg.inner.lock().unwrap();
            let g = inner
                .pre_approvals
                .get_mut(&("s2".to_string(), d2, HoldClass::Shared))
                .unwrap();
            g.monotonic_deadline = Some(std::time::Instant::now() - Duration::from_secs(1));
        }
        assert!(!mono_reg.take_pre_approval("s2", d2));
    }

    #[test]
    fn lexical_normalize_handles_root_escape_and_consecutive_relative_parent_dirs() {
        assert_eq!(
            lexical_normalize_path(Path::new("/../secret/a/b")),
            PathBuf::from("/secret/a/b")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("/a/../../secret/b")),
            PathBuf::from("/secret/b")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("/../../..")),
            PathBuf::from("/")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("../../secrets/key")),
            PathBuf::from("../../secrets/key")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("../../../secrets/key")),
            PathBuf::from("../../../secrets/key")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("a/../../secrets/key")),
            PathBuf::from("../secrets/key")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("a/..")),
            PathBuf::from(".")
        );
        assert_eq!(
            resolve_lexical_or_canonical("/../secret/a/b", None),
            "/secret/a/b"
        );
        assert_eq!(
            resolve_lexical_or_canonical("../../secrets/key", None),
            "../../secrets/key"
        );
    }

    #[test]
    fn extract_approval_target_paths_resolves_relative_workdir_and_cwd_once() {
        let client_cwd = Path::new("/workspace/repo");

        // Relative `workdir` must resolve once against client `cwd` to
        // `/workspace/repo/secrets` (never double-resolved to `/workspace/repo/repo/secrets`).
        let paths_workdir = extract_approval_target_paths(
            "exec_command",
            "hook:codex",
            &serde_json::json!({
                "workdir": "../repo/secrets",
                "command": "cat key.txt"
            }),
            Some(client_cwd),
        );
        assert!(
            paths_workdir.contains(&"/workspace/repo/secrets".to_string()),
            "expected /workspace/repo/secrets in {paths_workdir:?}"
        );
        assert!(
            paths_workdir.contains(&"/workspace/repo/secrets/key.txt".to_string()),
            "expected /workspace/repo/secrets/key.txt in {paths_workdir:?}"
        );
        assert!(
            !paths_workdir.iter().any(|p| p.contains("/repo/repo/")),
            "workdir was double-resolved: {paths_workdir:?}"
        );

        // Same check for `args.cwd`.
        let paths_cwd = extract_approval_target_paths(
            "Bash",
            "hook:codex",
            &serde_json::json!({
                "cwd": "../repo/secrets",
                "command": "cat token.env"
            }),
            Some(client_cwd),
        );
        assert!(
            paths_cwd.contains(&"/workspace/repo/secrets".to_string()),
            "expected /workspace/repo/secrets in {paths_cwd:?}"
        );
        assert!(
            paths_cwd.contains(&"/workspace/repo/secrets/token.env".to_string()),
            "expected /workspace/repo/secrets/token.env in {paths_cwd:?}"
        );
        assert!(
            !paths_cwd.iter().any(|p| p.contains("/repo/repo/")),
            "cwd was double-resolved: {paths_cwd:?}"
        );
    }

    // --- Per-session approval ceiling & rolling 60s ask rate property tests ---

    #[test]
    fn session_approval_ceiling_and_rolling_rate_window_and_reset_work_deterministically() {
        use std::sync::atomic::{AtomicI64, Ordering};

        let now = Arc::new(AtomicI64::new(1_000));
        let store = Arc::new(InMemoryAuditStore::new(1000));
        let now_clock = now.clone();
        let registry = DecisionRegistry::new(
            Arc::new(InMemorySink {
                store: store.clone(),
            }),
            Duration::from_secs(60),
        )
        .with_clock(Arc::new(move || now_clock.load(Ordering::SeqCst)));
        registry.set_ceiling_limits(2, 3);

        // 3 asks allowed within 60s; 4th hits ask_rate_ceiling_reached.
        for _ in 0..3 {
            assert!(
                registry
                    .check_session_ceiling("ses-limit", true, None, None)
                    .is_ok()
            );
            now.fetch_add(5, Ordering::SeqCst);
        }
        let rate_err = registry
            .check_session_ceiling("ses-limit", true, None, None)
            .expect_err("4th ask inside 60s must hit ask_rate_ceiling_reached");
        assert_eq!(
            rate_err.reason,
            ApprovalCeilingReason::AskRateCeilingReached
        );
        registry.record_session_ask_ceiling_audit(&AuditEvent::default(), &rate_err);

        // Advance past 60s from earliest ask (1000 + 60 = 1060): 1 slot freed!
        now.store(1_060, Ordering::SeqCst);
        assert!(
            registry
                .check_session_ceiling("ses-limit", true, None, None)
                .is_ok()
        );

        // Grant 2 approvals via real DecisionRegistry flow -> hits max_approvals_per_session (2).
        for idx in 0..2 {
            let reg = registry.register(RegisterRequest {
                tool_name: "bash".into(),
                call_id: format!("c-{idx}"),
                session_id: "ses-limit".into(),
                trace_id: None,
                call_digest: [idx as u8; 32],
                args_redacted: serde_json::json!({"command": "echo hi"}),
                judge_reasoning: "review".into(),
                want_hold: false,
                max_concurrent_holds: 2,
                ttl_secs: 60,
                expiry_action: crate::config::ExpiryAction::Deny,
            });
            assert!(matches!(
                registry.operator_decide(&reg.token, OperatorDecision::Approve),
                DecideOutcome::Resolved(
                    TerminalStatus::Approved | TerminalStatus::ApprovedNoClient
                )
            ));
        }

        now.fetch_add(120, Ordering::SeqCst);
        let cap_err = registry
            .check_session_ceiling("ses-limit", true, None, None)
            .expect_err("approval ceiling must remain latched even after 60s");
        assert_eq!(
            cap_err.reason,
            ApprovalCeilingReason::ApprovalCeilingReached
        );

        // Reset restores both counters cleanly.
        assert!(registry.reset_session_ceiling("ses-limit"));
        assert!(
            registry
                .check_session_ceiling("ses-limit", true, None, None)
                .is_ok()
        );
        assert!(
            store
                .events()
                .iter()
                .any(|e| e.decision_source == "approvals_ceiling" && e.final_action == "Deny")
        );
    }

    #[test]
    fn check_only_allows_nth_ask_follow_up_and_overrides_never_clobber_global_limits() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let now = Arc::new(AtomicI64::new(2_000));
        let store = Arc::new(InMemoryAuditStore::new(100));
        let now_clock = now.clone();
        let registry =
            DecisionRegistry::new(Arc::new(InMemorySink { store }), Duration::from_secs(60))
                .with_clock(Arc::new(move || now_clock.load(Ordering::SeqCst)));
        registry.set_ceiling_limits(3, 1);

        // PreToolUse admits ask #1 (len reaches 1 == max_asks 1), and immediate
        // follow-up PermissionRequest check (`record_ask = false`) must still pass.
        assert!(
            registry
                .check_session_ceiling("ses-checkonly", true, None, None)
                .is_ok()
        );
        assert!(
            registry
                .check_session_ceiling("ses-checkonly", false, None, None)
                .is_ok(),
            "record_ask=false must allow the already-admitted N-th ask at max_asks=1"
        );
        let err = registry
            .check_session_ceiling("ses-checkonly", true, None, None)
            .expect_err("2nd ask with record_ask=true must fail at max_asks=1");
        assert_eq!(err.reason, ApprovalCeilingReason::AskRateCeilingReached);

        // Per-call overrides enforce tighter/custom limits for that check only without
        // mutating `inner.max_approvals_per_session` or `inner.max_asks_per_session_per_minute`.
        let reg = registry.register(RegisterRequest {
            tool_name: "bash".into(),
            call_id: "c-ov".into(),
            session_id: "ses-ov".into(),
            trace_id: None,
            call_digest: [7u8; 32],
            args_redacted: serde_json::json!({"command": "echo hi"}),
            judge_reasoning: "review".into(),
            want_hold: false,
            max_concurrent_holds: 2,
            ttl_secs: 60,
            expiry_action: crate::config::ExpiryAction::Deny,
        });
        assert!(matches!(
            registry.operator_decide(&reg.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved | TerminalStatus::ApprovedNoClient)
        ));
        let ov_err = registry
            .check_session_ceiling("ses-ov", false, Some(1), Some(5))
            .expect_err("override max_approvals=1 must enforce immediately");
        assert_eq!(ov_err.reason, ApprovalCeilingReason::ApprovalCeilingReached);

        // Global limits must remain (3, 1) rather than being overwritten to (1, 5).
        assert!(
            registry
                .check_session_ceiling("ses-ov", true, None, None)
                .is_ok(),
            "global max_approvals must still be 3 after read-only override"
        );
        let rate_err = registry
            .check_session_ceiling("ses-ov", true, None, None)
            .expect_err("global max_asks must still be 1 after read-only override Some(5)");
        assert_eq!(
            rate_err.reason,
            ApprovalCeilingReason::AskRateCeilingReached
        );
        let status = registry
            .session_ceiling_statuses()
            .into_iter()
            .find(|s| s.session_id == "ses-ov")
            .expect("ses-ov tracked");
        assert_eq!(status.max_approvals_per_session, 3);
        assert_eq!(status.max_asks_per_session_per_minute, 1);
    }

    #[test]
    fn seeded_property_session_approval_ceiling_and_rate_invariants() {
        use std::sync::atomic::{AtomicI64, Ordering};

        fn splitmix64(state: &mut u64) -> u64 {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        let seed: u64 = 0x4345_494C_494E_4734;
        let mut rng = seed;
        let cases: usize = std::env::var("MW_PROP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(150);

        let sessions = ["s1", "s2", "s3", "s4", "s5", "s6"];

        for case in 0..cases {
            let max_approvals = 1 + (splitmix64(&mut rng) % 4) as u32;
            let max_asks = 1 + (splitmix64(&mut rng) % 5) as u32;
            let state_cap = 2 + (splitmix64(&mut rng) as usize % 4);
            let clock = Arc::new(AtomicI64::new(10_000));
            let clock_clone = clock.clone();
            let store = Arc::new(InMemoryAuditStore::new(100));
            let registry =
                DecisionRegistry::new(Arc::new(InMemorySink { store }), Duration::from_secs(120))
                    .with_clock(Arc::new(move || clock_clone.load(Ordering::SeqCst)));
            registry.set_ceiling_limits(max_approvals, max_asks);
            registry.set_max_session_ceilings_for_test(state_cap);

            // Reference model per tracked session (respecting bounded LRU only up to live entries).
            let mut now = 10_000i64;
            let mut ref_granted: HashMap<&str, u32> = HashMap::new();
            let mut ref_asks: HashMap<&str, Vec<i64>> = HashMap::new();

            for step in 0..40usize {
                let dt = (splitmix64(&mut rng) % 25) as i64;
                now += dt;
                clock.store(now, Ordering::SeqCst);
                let sid = sessions[splitmix64(&mut rng) as usize % sessions.len()];
                let op = splitmix64(&mut rng) % 7;

                match op {
                    0..=3 => {
                        let record_ask = op <= 1;
                        let res = registry.check_session_ceiling(sid, record_ask, None, None);
                        let statuses = registry.session_ceiling_statuses();
                        assert!(
                            statuses.len() <= state_cap,
                            "seed={seed:#x} case={case} step={step}: tracked {} > cap={state_cap}",
                            statuses.len()
                        );
                        // Only assert exact counts if session remained resident in bounded LRU or newly inserted.
                        let asks_vec = ref_asks.entry(sid).or_default();
                        asks_vec.retain(|ts| now - *ts < ASK_CEILING_WINDOW_SECS);
                        let g = *ref_granted.get(sid).unwrap_or(&0);
                        let rate_exceeded = if record_ask {
                            (asks_vec.len() as u32) >= max_asks
                        } else {
                            (asks_vec.len() as u32) > max_asks
                        };
                        match res {
                            Ok(()) => {
                                assert!(
                                    g < max_approvals && !rate_exceeded,
                                    "seed={seed:#x} case={case} step={step}: allowed when model says blocked (record_ask={record_ask}, g={g}/{max_approvals}, asks={}/{max_asks})",
                                    asks_vec.len()
                                );
                                if record_ask {
                                    asks_vec.push(now);
                                }
                            }
                            Err(err) => {
                                if g >= max_approvals {
                                    assert_eq!(
                                        err.reason,
                                        ApprovalCeilingReason::ApprovalCeilingReached,
                                        "seed={seed:#x} case={case} step={step}: wrong reason"
                                    );
                                } else {
                                    assert_eq!(
                                        err.reason,
                                        ApprovalCeilingReason::AskRateCeilingReached,
                                        "seed={seed:#x} case={case} step={step}: wrong reason"
                                    );
                                    assert!(rate_exceeded);
                                }
                            }
                        }
                    }
                    4..=5 => {
                        // Simulate operator granting an approval.
                        let reg = registry.register(RegisterRequest {
                            tool_name: "bash".into(),
                            call_id: format!("c-{case}-{step}"),
                            session_id: sid.into(),
                            trace_id: None,
                            call_digest: [(step & 0xff) as u8; 32],
                            args_redacted: serde_json::json!({"command": "echo ok"}),
                            judge_reasoning: "ok".into(),
                            want_hold: false,
                            max_concurrent_holds: 4,
                            ttl_secs: 120,
                            expiry_action: crate::config::ExpiryAction::Deny,
                        });
                        let _ = registry.operator_decide(&reg.token, OperatorDecision::Approve);
                        *ref_granted.entry(sid).or_default() += 1;
                    }
                    _ => {
                        let _ = registry.reset_session_ceiling(sid);
                        ref_granted.remove(sid);
                        ref_asks.remove(sid);
                        // Immediately after reset, check_session_ceiling without recording must pass.
                        assert!(
                            registry
                                .check_session_ceiling(sid, false, None, None)
                                .is_ok(),
                            "seed={seed:#x} case={case} step={step}: reset failed to clear {sid}"
                        );
                    }
                }

                // Invariant: if LRU evicted an older session, sync our oracle's evicted keys cleanly.
                let active_sids: std::collections::HashSet<String> = registry
                    .session_ceiling_statuses()
                    .into_iter()
                    .map(|s| s.session_id)
                    .collect();
                ref_granted.retain(|k, v| active_sids.contains(*k) || *v == 0);
                ref_asks.retain(|k, v| {
                    v.retain(|ts| now - *ts < ASK_CEILING_WINDOW_SECS);
                    active_sids.contains(*k) || v.is_empty()
                });
            }
        }
    }
}

#[cfg(test)]
#[path = "approvals_floor_tests.rs"]
mod floor_tests;

#[cfg(test)]
mod security_wave1c_tests {
    use super::*;

    #[test]
    fn approval_token_validator_rejects_delimiters_and_traversal() {
        for bad in [
            "",
            "a/b",
            "a?b=1",
            "a#frag",
            "a\\b",
            "..secret",
            "a..b",
            "has space",
            "has\nnewline",
            "has\x1bescape",
        ] {
            assert!(!is_valid_approval_token(bad), "expected reject for {bad:?}");
        }
        assert!(!is_valid_approval_token(&"x".repeat(129)));
        assert!(is_valid_approval_token("tok_abc-123_XYZ"));
    }

    #[tokio::test]
    async fn attached_kill_switch_blocks_approving_decision_atomically() {
        let store = std::sync::Arc::new(InMemorySink {
            store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(100)),
        });
        let registry = DecisionRegistry::new(store, Duration::from_secs(60));
        let ks = std::sync::Arc::new(crate::kill_switch::KillSwitchState::new(
            &crate::config::KillSwitchConfig::default(),
        ));
        registry.attach_kill_switch(ks.clone());

        let registered = registry.register(RegisterRequest {
            session_id: "sess-ks-race".into(),
            trace_id: None,
            tool_name: "Bash".into(),
            call_id: "call-ks-race".into(),
            args_redacted: serde_json::json!({"command": "echo hi"}),
            judge_reasoning: "needs approval".into(),
            ttl_secs: 60,
            expiry_action: crate::config::ExpiryAction::Deny,
            want_hold: true,
            max_concurrent_holds: 4,
            call_digest: [7u8; 32],
        });
        ks.set_source(crate::kill_switch::KillSwitchSource::Dashboard, true)
            .await;

        let outcome = registry.desktop_decide(&registered.token, OperatorDecision::Approve);
        assert_eq!(
            outcome,
            DecideOutcome::Resolved(TerminalStatus::SweptKillSwitch)
        );
        let resolution = registered.receiver.await.expect("receiver resolved");
        assert!(matches!(resolution, ApprovalResolution::Denied { .. }));
    }

    #[test]
    fn take_claude_code_held_approval_rejects_expired_entry() {
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let clk = std::sync::Arc::clone(&clock);
        let store = std::sync::Arc::new(InMemorySink {
            store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16)),
        });
        let reg = DecisionRegistry::new(store, Duration::from_secs(60)).with_clock(
            std::sync::Arc::new(move || clk.load(std::sync::atomic::Ordering::Acquire)),
        );
        let held = reg.register_with_class(
            RegisterRequest {
                session_id: "sess-cc-exp".into(),
                trace_id: None,
                tool_name: "Bash".into(),
                call_id: "c1".into(),
                args_redacted: serde_json::json!({"command": "echo hi"}),
                judge_reasoning: "check".into(),
                ttl_secs: 60,
                expiry_action: crate::config::ExpiryAction::Deny,
                want_hold: true,
                max_concurrent_holds: 4,
                call_digest: [5u8; 32],
            },
            HoldClass::ClaudeCode,
            AuditEvent::default(),
        );
        assert_eq!(
            reg.operator_decide(&held.token, OperatorDecision::Approve),
            DecideOutcome::Resolved(TerminalStatus::Approved)
        );
        clock.store(1_760_000_120, std::sync::atomic::Ordering::Release);
        assert!(
            reg.take_claude_code_held_approval(&held.token, "sess-cc-exp", "Bash", [5u8; 32])
                .is_none(),
            "expired ClaudeCode held approval must not be consumable"
        );
    }

    #[test]
    fn sweep_reload_advances_policy_generation_and_persistence_rejects_legacy_rows() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let clk = std::sync::Arc::clone(&clock);
        let reg = DecisionRegistry::new(
            std::sync::Arc::new(InMemorySink {
                store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16)),
            }),
            Duration::from_secs(60),
        )
        .with_clock(std::sync::Arc::new(move || {
            clk.load(std::sync::atomic::Ordering::Acquire)
        }));
        reg.enable_persistence(dir.path()).unwrap();
        reg.grant_pre_approval("s1", [8u8; 32]);
        assert_eq!(reg.pre_approval_count(), 1);
        reg.sweep_reload();
        assert_eq!(reg.pre_approval_count(), 0);
        assert!(!reg.take_pre_approval("s1", [8u8; 32]));

        let grants_path = dir.path().join(APPROVALS_GRANTS_FILE);
        let bad_file = serde_json::json!({
            "version": 1,
            "policy_generation": 2,
            "grants": [
                {
                    "session_id": "genless",
                    "call_digest_hex": encode_call_digest(&[1u8; 32]),
                    "class": "shared",
                    "tool_name": "Bash",
                    "expires_at": 1_760_000_500
                },
                {
                    "session_id": "term",
                    "call_digest_hex": encode_call_digest(&[2u8; 32]),
                    "class": "shared",
                    "tool_name": "Bash",
                    "policy_generation": 2,
                    "terminal": true,
                    "status": "consumed",
                    "expires_at": 1_760_000_500
                },
                {
                    "session_id": "stale",
                    "call_digest_hex": encode_call_digest(&[3u8; 32]),
                    "class": "shared",
                    "tool_name": "Bash",
                    "policy_generation": 1,
                    "status": "active",
                    "expires_at": 1_760_000_500
                }
            ]
        });
        crate::sensitive_file::write_sensitive_file_sync(
            &grants_path,
            serde_json::to_vec(&bad_file).unwrap().as_slice(),
        )
        .unwrap();
        let reloaded = DecisionRegistry::new(
            std::sync::Arc::new(InMemorySink {
                store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16)),
            }),
            Duration::from_secs(60),
        )
        .with_clock(std::sync::Arc::new(|| 1_760_000_000));
        reloaded.enable_persistence(dir.path()).unwrap();
        assert_eq!(reloaded.pre_approval_count(), 0);
    }

    #[test]
    fn r20_m04_l05_grants_hmac_envelope_tamper_and_lifetime_rejection() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let clock = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(1_760_000_000));
        let make_reg = || {
            let clk = std::sync::Arc::clone(&clock);
            let reg = DecisionRegistry::new(
                std::sync::Arc::new(InMemorySink {
                    store: std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16)),
                }),
                Duration::from_secs(60),
            )
            .with_clock(std::sync::Arc::new(move || {
                clk.load(std::sync::atomic::Ordering::Acquire)
            }));
            reg.enable_persistence(dir.path()).unwrap();
            reg
        };

        let reg = make_reg();
        let d1 = [9u8; 32];
        reg.grant_pre_approval("s1", d1);
        assert!(dir.path().join(APPROVALS_GRANTS_KEY_FILE).exists());

        // Valid signed grant survives restart.
        let reloaded_ok = make_reg();
        assert_eq!(reloaded_ok.pre_approval_count(), 1);

        // Tampering with expires_at without re-signing fails closed and quarantines file.
        let grants_path = dir.path().join(APPROVALS_GRANTS_FILE);
        let raw = std::fs::read(&grants_path).unwrap();
        let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        val["grants"][0]["expires_at"] = serde_json::json!(1_760_000_999);
        crate::sensitive_file::write_sensitive_file_sync(
            &grants_path,
            serde_json::to_vec(&val).unwrap().as_slice(),
        )
        .unwrap();
        let reloaded_tampered = make_reg();
        assert_eq!(reloaded_tampered.pre_approval_count(), 0);

        // Even with a valid HMAC, excessive lifetime (> MAX_PERSISTED_GRANT_LIFETIME_SECS) is rejected.
        let key_bytes = std::fs::read(dir.path().join(APPROVALS_GRANTS_KEY_FILE)).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let too_long = PersistedGrantsFile {
            version: 1,
            policy_generation: 1,
            grants: vec![PersistedGrantRow {
                session_id: "s1".into(),
                call_digest_hex: encode_call_digest(&d1),
                class: HoldClass::Shared,
                tool_name: "Bash".into(),
                pending_event_id: None,
                source: None,
                generation: 0,
                policy_generation: Some(1),
                terminal: false,
                status: Some("active".into()),
                issued_at: 1_760_000_000,
                expires_at: 1_760_000_000 + MAX_PERSISTED_GRANT_LIFETIME_SECS + 1,
            }],
        };
        let mac_hex = compute_grants_mac(&key, &too_long).unwrap();
        let env = PersistedGrantsEnvelope {
            version: too_long.version,
            policy_generation: too_long.policy_generation,
            grants: too_long.grants,
            mac_hex,
        };
        crate::sensitive_file::write_sensitive_file_sync(
            &grants_path,
            serde_json::to_vec(&env).unwrap().as_slice(),
        )
        .unwrap();
        let reloaded_excess = make_reg();
        assert_eq!(reloaded_excess.pre_approval_count(), 0);

        // Monotonic deadline expiration rejects grant even if wall clock never advances.
        let mono_reg = make_reg();
        let d2 = [7u8; 32];
        mono_reg.grant_pre_approval("s2", d2);
        {
            let mut inner = mono_reg.inner.lock().unwrap();
            let g = inner
                .pre_approvals
                .get_mut(&("s2".to_string(), d2, HoldClass::Shared))
                .unwrap();
            g.monotonic_deadline = Some(std::time::Instant::now() - Duration::from_secs(1));
        }
        assert!(!mono_reg.take_pre_approval("s2", d2));
    }

    #[test]
    fn expiry_audit_event_distinguishes_allow_vs_deny() {
        for (action, expected) in [
            (
                crate::config::ExpiryAction::Allow,
                crate::types::EnforcedOutcome::ExpiredAllowed,
            ),
            (
                crate::config::ExpiryAction::Deny,
                crate::types::EnforcedOutcome::ExpiredDenied,
            ),
        ] {
            let audit = std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16));
            let reg = DecisionRegistry::new(
                std::sync::Arc::new(InMemorySink {
                    store: audit.clone(),
                }),
                Duration::from_secs(60),
            );
            let r = reg.register(RegisterRequest {
                session_id: "sess-exp".into(),
                trace_id: None,
                tool_name: "Bash".into(),
                call_id: "c1".into(),
                args_redacted: serde_json::json!({"command": "echo hi"}),
                judge_reasoning: "check".into(),
                ttl_secs: 60,
                expiry_action: action,
                want_hold: true,
                max_concurrent_holds: 4,
                call_digest: [9u8; 32],
            });
            reg.resolve_expiry(&r.token);
            let ev = audit
                .events()
                .into_iter()
                .find(|e| e.final_action == "approval_expired")
                .expect("expired audit event");
            assert_eq!(ev.enforced_outcome, Some(expected));
        }
    }

    #[test]
    fn capacity_eviction_of_live_hold_records_tombstone_and_emits_audit() {
        let audit = std::sync::Arc::new(crate::audit::InMemoryAuditStore::new(16));
        let reg = DecisionRegistry::new(
            std::sync::Arc::new(InMemorySink {
                store: audit.clone(),
            }),
            Duration::from_secs(60),
        );
        reg.inner.lock().unwrap().max_entries = 1;
        let first = reg.register(RegisterRequest {
            session_id: "s1".into(),
            trace_id: None,
            tool_name: "Bash".into(),
            call_id: "c1".into(),
            args_redacted: serde_json::json!({"command": "echo 1"}),
            judge_reasoning: "check".into(),
            ttl_secs: 60,
            expiry_action: crate::config::ExpiryAction::Deny,
            want_hold: true,
            max_concurrent_holds: 4,
            call_digest: [10u8; 32],
        });
        let _second = reg.register(RegisterRequest {
            session_id: "s2".into(),
            trace_id: None,
            tool_name: "Bash".into(),
            call_id: "c2".into(),
            args_redacted: serde_json::json!({"command": "echo 2"}),
            judge_reasoning: "check".into(),
            ttl_secs: 60,
            expiry_action: crate::config::ExpiryAction::Deny,
            want_hold: true,
            max_concurrent_holds: 4,
            call_digest: [11u8; 32],
        });
        assert!(matches!(
            reg.token_status(&first.token),
            TokenStatus::Decided {
                status: TerminalStatus::Denied,
                ..
            }
        ));
        assert!(audit.events().iter().any(|e| {
            e.session_id == "s1"
                && e.call_id.as_deref() == Some("c1")
                && e.final_action == "approval_denied"
                && e.approval_token.is_none()
        }));
    }

    #[test]
    fn target_path_extraction_flags_truncation_past_64_paths() {
        let paths: Vec<String> = (0..70).map(|i| format!("/workspace/f-{i}.txt")).collect();
        let (resolved, truncated) = extract_approval_target_paths_with_truncation(
            "read_file",
            "test",
            &serde_json::json!({ "paths": paths }),
            None,
        );
        assert_eq!(resolved.len(), 64);
        assert!(truncated);
    }
}
