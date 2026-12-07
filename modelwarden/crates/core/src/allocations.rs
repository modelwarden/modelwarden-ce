//! Local command allocations. Storage and matching do not execute commands or
//! alter pipeline decisions; the proxy owns sidecar I/O and runtime integration.

mod matching;
pub mod seed;
mod store;

pub use matching::{
    canonicalize_command, canonicalize_pattern, hard_safety_floor, is_execution_engine,
    matches_pattern,
};
pub use store::{
    AllocationLookupSnapshot, AllocationObservation, AllocationObservationResult,
    AllocationRejudgeTarget, AllocationStore, PreparedAllocationUpdate, global_allocation_store,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const ALLOCATION_SCHEMA_VERSION: u32 = 2;
/// Allocation identity must not rewrite argument contents as shell syntax.
pub const ALLOCATION_NORMALIZER_VERSION: u32 = 1;
pub const MAX_ALLOCATION_ENTRIES: usize = 10_000;
pub const MAX_ALLOCATION_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ALLOCATION_PATTERN_BYTES: usize = 64 * 1024;
pub const MAX_ALLOCATION_LINEAGE: usize = 128;
pub const MAX_ALLOCATION_SESSION_IDS: usize = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationKind {
    Exact,
    Template,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AllocationVerdict {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationStatus {
    Pending,
    Approved,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationSource {
    Harvest,
    Judge,
    Manual,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AllocationProvenance {
    HarvestConsensus,
    User,
    LiveJudge,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationCounts {
    pub seen: u64,
    pub allowed: u64,
    pub asked: u64,
    pub denied: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationDualGate {
    pub distinct_sessions: usize,
    pub session_ids: Vec<String>,
    pub first_seen: DateTime<Utc>,
}

/// A persisted, exact-command Allow streak that has not crossed the distinct
/// explicit-session gate. Candidates are never allocation grants and are never
/// returned by lookup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationLearningCandidate {
    pub id: String,
    pub tool_name: String,
    pub pattern: String,
    pub confidence: u8,
    pub risk_tier: u8,
    pub seen: u64,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub dual_gate: AllocationDualGate,
    pub route_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationEntry {
    pub id: String,
    pub tool_name: String,
    pub kind: AllocationKind,
    pub pattern: String,
    pub verdict: AllocationVerdict,
    pub status: AllocationStatus,
    pub confidence: u8,
    pub risk_tier: u8,
    pub source: AllocationSource,
    pub provenance: AllocationProvenance,
    pub pinned: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub dual_gate: Option<AllocationDualGate>,
    pub counts: AllocationCounts,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub lineage: Vec<String>,
    pub route_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_scope: Option<String>,
    pub hard_safety_floor: bool,
    pub flag_hits: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    InvalidEntry,
    HardSafetyFloor,
    NormalizerMigration,
    MergeConflict,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedAllocation {
    /// Preserve rejected rows, including fields an older binary cannot decode.
    pub entry: serde_json::Value,
    pub reason: QuarantineReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationDocument {
    pub schema_version: u32,
    pub normalizer_version: u32,
    pub entries: Vec<AllocationEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub learning_candidates: Vec<AllocationLearningCandidate>,
    #[serde(default)]
    pub quarantine: Vec<QuarantinedAllocation>,
}

impl Default for AllocationDocument {
    fn default() -> Self {
        Self {
            schema_version: ALLOCATION_SCHEMA_VERSION,
            normalizer_version: ALLOCATION_NORMALIZER_VERSION,
            entries: Vec::new(),
            learning_candidates: Vec::new(),
            quarantine: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AllocationError {
    #[error("allocations are disabled")]
    Disabled,
    #[error("allocation revision conflict; current revision is {actual}")]
    Conflict { actual: u64 },
    #[error("allocation not found")]
    NotFound,
    #[error("allocation input exceeds a resource limit")]
    BoundExceeded,
    #[error("invalid allocation entry")]
    InvalidEntry,
    #[error("invalid command pattern")]
    InvalidPattern,
    #[error("invalid template grammar")]
    InvalidTemplate,
    #[error("execution engines cannot be parameterized")]
    NonParameterizableEngine,
    #[error("the built-in safety floor forbids this Allow allocation")]
    HardSafetyFloor,
    #[error("changing route scope requires delete and add")]
    ScopeChange,
    #[error("allocation capacity exceeded")]
    Capacity,
    #[error("unsupported allocation schema")]
    UnsupportedSchema,
    #[error("invalid allocation document")]
    InvalidDocument,
    #[error("allocation revision space exhausted")]
    VersionExhausted,
    #[error("allocation usage counter exhausted")]
    CounterExhausted,
}

/// Operator-editable fields; source, approval state and learning history cannot
/// be supplied through a manual mutation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationDraft {
    pub tool_name: String,
    pub kind: AllocationKind,
    pub pattern: String,
    pub verdict: AllocationVerdict,
    pub confidence: u8,
    pub risk_tier: u8,
    pub pinned: bool,
    pub route_scope: Option<String>,
}

#[derive(Debug, Clone)]
pub enum AllocationMutation {
    AddManual(AllocationDraft),
    Edit {
        id: String,
        draft: AllocationDraft,
    },
    Delete {
        id: String,
    },
    Approve {
        ids: Vec<String>,
        pin: bool,
    },
    SetPinned {
        id: String,
        pinned: bool,
    },
    Import {
        document: serde_json::Value,
    },
    /// Expiry makes entries inert without deleting them; clear expired streaks.
    Expire,
}

/// One real judge result eligible for the smart-learning transition. The raw
/// explicit session id is borrowed only long enough to hash it and is never
/// retained in the store or its result.
pub struct AllocationLearningInput<'a> {
    pub command: &'a str,
    pub tool_name: &'a str,
    pub route_scope: Option<&'a str>,
    pub context_scope: Option<&'a str>,
    pub verdict: AllocationVerdict,
    pub confidence: u8,
    pub risk_tier: u8,
    pub header_session_id: Option<&'a str>,
    pub rejudge: Option<AllocationRejudgeTarget>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationLearningOutcome {
    Ignored,
    CandidateUpdated,
    CandidateDropped,
    Promoted,
    AskStored,
    ExistingSeen,
    FloorBlocked,
    RejudgedDeleted,
    RejudgedAsk,
    RejudgedAllow,
    Retired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationLearningResult {
    pub version: u64,
    pub changed: bool,
    pub outcome: AllocationLearningOutcome,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationImportRow {
    pub index: usize,
    pub id: Option<String>,
    pub error: Option<AllocationError>,
    pub changed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationImportReport {
    pub rows: Vec<AllocationImportRow>,
    pub admitted: usize,
    pub rejected: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationMutationResult {
    pub version: u64,
    pub changed: bool,
    pub ids: Vec<String>,
    pub import: Option<AllocationImportReport>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationLoadReport {
    pub loaded: usize,
    pub quarantined: usize,
    pub dropped_relearnable: usize,
    pub normalizer_migrated: bool,
    pub changed: bool,
    pub needs_rewrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationSnapshot {
    pub version: u64,
    pub enabled: bool,
    pub document: AllocationDocument,
}

/// Activity since this runtime started. These counters do not change sidecar
/// revisions or persistence. The dashboard projects them as decimal strings.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationActivity {
    pub hits: u64,
    pub misses: u64,
    pub judge_calls_saved: u64,
}

/// Runtime status captured with the store revision under the I/O owner's lock.
/// An accepted mutation is not durable until its revision has been persisted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationRuntimeSnapshot {
    pub snapshot: AllocationSnapshot,
    #[serde(default)]
    pub activity: AllocationActivity,
    pub ready: bool,
    pub persistence_configured: bool,
    pub persisted_version: Option<u64>,
}

/// Safe operational failures shared by the proxy and dashboard. Never include
/// filesystem paths, command contents, OS errors or serialized sidecar bytes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AllocationRuntimeError {
    #[error("allocation request was rejected: {error}")]
    Invalid { error: AllocationError },
    #[error("allocation runtime is not available")]
    Unavailable,
    #[error("allocation storage is not ready; review Observability Errors")]
    NotReady,
    #[error("allocation storage could not be read; the existing file was preserved")]
    StorageRead,
    #[error("allocation changes could not be persisted; review Observability Errors")]
    StorageWrite,
    #[error("allocation runtime is shutting down")]
    Stopped,
    #[error("allocation operation could not complete; reload the current state")]
    TaskFailed,
}

impl From<AllocationError> for AllocationRuntimeError {
    fn from(error: AllocationError) -> Self {
        Self::Invalid { error }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationMatch {
    pub id: String,
    pub verdict: AllocationVerdict,
    pub kind: AllocationKind,
    pub route_scoped: bool,
    pub provenance: AllocationProvenance,
    pub pinned: bool,
    #[serde(default)]
    pub risk_tier: u8,
}

/// Whether a request's effective allocation decision updated live usage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllocationObservationStatus {
    /// Usage was applied to the live grant; persistence follows the writer.
    Applied,
    /// The request used its captured grant after that grant was edited/retired.
    /// The decision remains attributable, but no current grant usage was changed.
    Retired,
}

/// Provenance of an effective allocation resolution, separate from real judge
/// output. No pattern/raw command is carried; debug output omits the Flag reason.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllocationDecision {
    pub matched: AllocationMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub displaced_flag_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_status: Option<AllocationObservationStatus>,
}

impl std::fmt::Debug for AllocationDecision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AllocationDecision")
            .field("matched", &self.matched)
            .field("observation_status", &self.observation_status)
            .field(
                "displaced_flag_reason",
                &self.displaced_flag_reason.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Read-only matching context. Runtime callers must independently establish
/// canonical route identity and the entitlement before enabling live allows.
pub struct AllocationQuery<'a> {
    pub command: &'a str,
    pub tool_name: &'a str,
    pub route_scope: Option<&'a str>,
    pub context_scope: Option<&'a str>,
    pub workspace_root: &'a std::path::Path,
    pub now: DateTime<Utc>,
    pub allow_live_judge: bool,
}
