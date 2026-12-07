//! Versioned, explicitly reviewed starter seeds. Private harvest candidates are
//! input to this validator, never an import format or an approved allocation.

mod privacy;

pub use privacy::{distributable_seed_pattern, distributable_seed_tool};

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::*;

pub const ALLOCATION_SEED_SCHEMA_VERSION: u32 = 1;
pub const ALLOCATION_CANDIDATE_SCHEMA_VERSION: u32 = 1;
pub const MAX_ALLOCATION_CANDIDATES: usize = 100_000;
pub const MAX_ALLOCATION_CANDIDATE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationSeedEntry {
    pub id: String,
    pub tool_name: String,
    pub kind: AllocationKind,
    pub pattern: String,
    pub verdict: AllocationVerdict,
    pub confidence: u8,
    pub risk_tier: u8,
    pub source: AllocationSource,
    pub provenance: AllocationProvenance,
    pub execution_engine: bool,
    pub hard_safety_floor: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllocationSeedDocument {
    pub seed_schema_version: u32,
    pub normalizer_version: u32,
    pub generated_at: DateTime<Utc>,
    pub entries: Vec<AllocationSeedEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateDocument {
    candidate_schema_version: u32,
    generated_at: DateTime<Utc>,
    #[serde(deserialize_with = "bounded_candidates")]
    entries: Vec<Candidate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    source_id: u64,
    tool_name: String,
    raw_pattern: String,
    suggested_pattern: Option<String>,
    verdict: AllocationVerdict,
    confidence: u64,
    risk_tier: u64,
    claimed_execution_engine: bool,
    claimed_hard_safety_floor: bool,
    occurrence_count: u64,
    canonical_sha256: String,
}

fn bounded_candidates<'de, D>(deserializer: D) -> Result<Vec<Candidate>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct CandidatesVisitor;
    impl<'de> serde::de::Visitor<'de> for CandidatesVisitor {
        type Value = Vec<Candidate>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded candidate array")
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut candidates = Vec::new();
            for _ in 0..MAX_ALLOCATION_CANDIDATES {
                match sequence.next_element()? {
                    Some(candidate) => candidates.push(candidate),
                    None => return Ok(candidates),
                }
            }
            if sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("candidate_entry_limit"));
            }
            Ok(candidates)
        }
    }
    deserializer.deserialize_seq(CandidatesVisitor)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum SeedBuildError {
    #[error("invalid private allocation candidate document")]
    InvalidCandidateDocument,
    #[error("unsupported private allocation candidate schema")]
    UnsupportedCandidateSchema,
    #[error("allocation seed input exceeds a resource limit")]
    BoundExceeded,
    #[error("allocation seed could not be serialized")]
    Serialization,
    #[error("private candidate receipt is missing or does not match the candidate")]
    InvalidCandidateReceipt,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SeedRejectionReason {
    InvalidMetadata,
    DuplicateSource,
    SensitiveContent,
    PrivateToolName,
    PrivatePattern,
    InvalidPattern,
    PatternMismatch,
    NonParameterizableEngine,
    HardSafetyFloor,
    ResourceLimit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedClaimMismatches {
    pub execution_engine: usize,
    pub hard_safety_floor: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedBuildReport {
    pub input_entries: usize,
    pub accepted_candidates: usize,
    pub rejected_candidates: usize,
    pub rejection_reasons: BTreeMap<SeedRejectionReason, usize>,
    pub claim_mismatches: SeedClaimMismatches,
    pub collisions: usize,
    pub omitted_entry_limit: usize,
    pub omitted_byte_limit: usize,
    pub selected_entries: usize,
    pub candidate_sha256: String,
    pub candidate_bytes: usize,
    pub seed_sha256: String,
}

#[derive(Debug)]
pub struct BuiltAllocationSeed {
    pub document: AllocationSeedDocument,
    pub report: SeedBuildReport,
    /// Exact bounded bytes; callers must not silently switch to larger pretty JSON.
    pub bytes: Vec<u8>,
}

/// Validate private candidates without consulting config, filesystem, network or
/// the live store. The result still requires human approval after import.
pub fn build_allocation_seed(bytes: &[u8]) -> Result<BuiltAllocationSeed, SeedBuildError> {
    if bytes.len() > MAX_ALLOCATION_CANDIDATE_BYTES {
        return Err(SeedBuildError::BoundExceeded);
    }
    let candidates: CandidateDocument = serde_json::from_slice(bytes).map_err(|error| {
        if error.to_string().starts_with("candidate_entry_limit") {
            SeedBuildError::BoundExceeded
        } else {
            SeedBuildError::InvalidCandidateDocument
        }
    })?;
    if candidates.candidate_schema_version != ALLOCATION_CANDIDATE_SCHEMA_VERSION {
        return Err(SeedBuildError::UnsupportedCandidateSchema);
    }
    let mut report = SeedBuildReport {
        input_entries: candidates.entries.len(),
        candidate_sha256: format!("{:x}", Sha256::digest(bytes)),
        candidate_bytes: bytes.len(),
        ..SeedBuildReport::default()
    };
    let mut source_counts = BTreeMap::new();
    for candidate in &candidates.entries {
        *source_counts.entry(candidate.source_id).or_insert(0usize) += 1;
    }
    let mut entries: BTreeMap<String, (u64, AllocationSeedEntry)> = BTreeMap::new();
    for candidate in candidates.entries {
        let source_id = candidate.source_id;
        let result = if source_counts[&source_id] > 1 {
            Err(SeedRejectionReason::DuplicateSource)
        } else {
            validate_candidate(
                candidate,
                candidates.generated_at,
                &mut report.claim_mismatches,
            )
        };
        let entry = match result {
            Ok(entry) => entry,
            Err(reason) => {
                report.rejected_candidates += 1;
                *report.rejection_reasons.entry(reason).or_default() += 1;
                continue;
            }
        };
        report.accepted_candidates += 1;
        match entries.entry(entry.id.clone()) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((source_id, entry));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                report.collisions += 1;
                let (existing_source, existing) = slot.get();
                if entry.verdict > existing.verdict
                    || (entry.verdict == existing.verdict && source_id < *existing_source)
                {
                    slot.insert((source_id, entry));
                }
            }
        }
    }
    let mut document = AllocationSeedDocument {
        seed_schema_version: ALLOCATION_SEED_SCHEMA_VERSION,
        normalizer_version: ALLOCATION_NORMALIZER_VERSION,
        generated_at: candidates.generated_at,
        entries: Vec::new(),
    };
    let mut encoded_bytes = serde_json::to_vec(&document)
        .map_err(|_| SeedBuildError::Serialization)?
        .len();
    let mut classes: [VecDeque<AllocationSeedEntry>; 3] = Default::default();
    for (_, entry) in entries.into_values() {
        let class = match entry.verdict {
            AllocationVerdict::Deny => 0,
            AllocationVerdict::Ask => 1,
            AllocationVerdict::Allow => 2,
        };
        classes[class].push_back(entry);
    }
    while classes.iter().any(|class| !class.is_empty()) {
        for class in &mut classes {
            let Some(entry) = class.pop_front() else {
                continue;
            };
            if document.entries.len() == MAX_ALLOCATION_ENTRIES {
                report.omitted_entry_limit += 1;
                continue;
            }
            let size = serde_json::to_vec(&entry)
                .map_err(|_| SeedBuildError::Serialization)?
                .len()
                + usize::from(!document.entries.is_empty());
            if size > MAX_ALLOCATION_DOCUMENT_BYTES.saturating_sub(encoded_bytes) {
                report.omitted_byte_limit += 1;
                continue;
            }
            encoded_bytes += size;
            document.entries.push(entry);
        }
    }
    let bytes = serde_json::to_vec(&document).map_err(|_| SeedBuildError::Serialization)?;
    if bytes.len() != encoded_bytes || bytes.len() > MAX_ALLOCATION_DOCUMENT_BYTES {
        return Err(SeedBuildError::BoundExceeded);
    }
    report.selected_entries = document.entries.len();
    report.seed_sha256 = format!("{:x}", Sha256::digest(&bytes));
    Ok(BuiltAllocationSeed {
        document,
        report,
        bytes,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateReceipt {
    receipt_schema_version: u32,
    generated_at: DateTime<Utc>,
    private_candidate: bool,
    importable: bool,
    validated_by_rust: bool,
    candidate_sha256: String,
    totals: CandidateReceiptTotals,
    rejection_reasons: BTreeMap<String, usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateReceiptTotals {
    source_rows: usize,
    candidate_entries: usize,
    rejected_rows: usize,
    serialized_candidate_bytes: usize,
}

/// Verify that both private producer outputs exist and describe the exact
/// candidate bytes. This is a consistency check, not a signature or trust grant.
pub fn verify_candidate_receipt(
    bytes: &[u8],
    seed: &BuiltAllocationSeed,
) -> Result<(), SeedBuildError> {
    if bytes.len() > MAX_ALLOCATION_CANDIDATE_RECEIPT_BYTES {
        return Err(SeedBuildError::BoundExceeded);
    }
    let receipt: CandidateReceipt =
        serde_json::from_slice(bytes).map_err(|_| SeedBuildError::InvalidCandidateReceipt)?;
    let rejected = receipt
        .rejection_reasons
        .values()
        .try_fold(0usize, |total, count| total.checked_add(*count));
    if receipt.receipt_schema_version != 1
        || !receipt.private_candidate
        || receipt.importable
        || receipt.validated_by_rust
        || receipt.generated_at != seed.document.generated_at
        || receipt.candidate_sha256 != seed.report.candidate_sha256
        || receipt.totals.candidate_entries != seed.report.input_entries
        || receipt.totals.serialized_candidate_bytes != seed.report.candidate_bytes
        || receipt.totals.source_rows > MAX_ALLOCATION_CANDIDATES
        || rejected != Some(receipt.totals.rejected_rows)
        || receipt
            .totals
            .candidate_entries
            .checked_add(receipt.totals.rejected_rows)
            != Some(receipt.totals.source_rows)
    {
        return Err(SeedBuildError::InvalidCandidateReceipt);
    }
    Ok(())
}

fn rejection(error: AllocationError) -> SeedRejectionReason {
    match error {
        AllocationError::HardSafetyFloor => SeedRejectionReason::HardSafetyFloor,
        AllocationError::NonParameterizableEngine => SeedRejectionReason::NonParameterizableEngine,
        AllocationError::BoundExceeded => SeedRejectionReason::ResourceLimit,
        _ => SeedRejectionReason::InvalidPattern,
    }
}

fn validate_candidate(
    candidate: Candidate,
    now: DateTime<Utc>,
    claims: &mut SeedClaimMismatches,
) -> Result<AllocationSeedEntry, SeedRejectionReason> {
    if candidate.source_id == 0
        || candidate.confidence > 100
        || candidate.risk_tier > 3
        || candidate.canonical_sha256.len() != 64
        || !candidate
            .canonical_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(SeedRejectionReason::InvalidMetadata);
    }
    // Collection occurrence counts do not establish observed runtime outcomes.
    let _collection_occurrences = candidate.occurrence_count;
    let pattern = candidate
        .suggested_pattern
        .as_deref()
        .unwrap_or(&candidate.raw_pattern);
    if candidate.raw_pattern.len() > MAX_ALLOCATION_PATTERN_BYTES
        || pattern.len() > MAX_ALLOCATION_PATTERN_BYTES
        || candidate.tool_name.len() > 256
    {
        return Err(SeedRejectionReason::ResourceLimit);
    }
    if crate::redaction::redact_text(&candidate.raw_pattern) != candidate.raw_pattern
        || crate::redaction::redact_text(pattern) != pattern
    {
        return Err(SeedRejectionReason::SensitiveContent);
    }
    if !distributable_seed_tool(&candidate.tool_name) {
        return Err(SeedRejectionReason::PrivateToolName);
    }
    let kind = if pattern.contains('{') || pattern.contains('}') {
        AllocationKind::Template
    } else {
        AllocationKind::Exact
    };
    let raw_engine =
        is_execution_engine(&candidate.raw_pattern, AllocationKind::Exact).map_err(rejection)?;
    let raw_floor =
        hard_safety_floor(&candidate.raw_pattern, AllocationKind::Exact).map_err(rejection)?;
    claims.execution_engine += usize::from(raw_engine != candidate.claimed_execution_engine);
    claims.hard_safety_floor += usize::from(raw_floor != candidate.claimed_hard_safety_floor);
    if candidate.verdict == AllocationVerdict::Allow && raw_floor {
        return Err(SeedRejectionReason::HardSafetyFloor);
    }
    canonicalize_pattern(pattern, kind).map_err(rejection)?;
    if !matches_pattern(
        pattern,
        kind,
        &candidate.raw_pattern,
        Path::new("/__allocation_seed_workspace__"),
    )
    .map_err(rejection)?
    {
        return Err(SeedRejectionReason::PatternMismatch);
    }
    if !distributable_seed_pattern(pattern, kind).map_err(rejection)? {
        return Err(SeedRejectionReason::PrivatePattern);
    }
    let allocation = store::admit(
        draft_entry(
            candidate.tool_name,
            kind,
            pattern.to_owned(),
            candidate.verdict,
            candidate.confidence as u8,
            candidate.risk_tier as u8,
            now,
        ),
        30,
    )
    .map_err(rejection)?;
    let execution_engine = is_execution_engine(&allocation.pattern, kind).map_err(rejection)?;
    Ok(AllocationSeedEntry {
        id: allocation.id,
        tool_name: allocation.tool_name,
        kind,
        pattern: allocation.pattern,
        verdict: allocation.verdict,
        confidence: allocation.confidence,
        risk_tier: allocation.risk_tier,
        source: AllocationSource::Harvest,
        provenance: AllocationProvenance::HarvestConsensus,
        execution_engine,
        hard_safety_floor: allocation.hard_safety_floor,
    })
}

fn draft_entry(
    tool_name: String,
    kind: AllocationKind,
    pattern: String,
    verdict: AllocationVerdict,
    confidence: u8,
    risk_tier: u8,
    now: DateTime<Utc>,
) -> AllocationEntry {
    AllocationEntry {
        id: String::new(),
        tool_name,
        kind,
        pattern,
        verdict,
        status: AllocationStatus::Pending,
        confidence,
        risk_tier,
        source: AllocationSource::Harvest,
        provenance: AllocationProvenance::HarvestConsensus,
        pinned: false,
        expires_at: None,
        dual_gate: None,
        counts: AllocationCounts::default(),
        first_seen_at: now,
        last_seen_at: now,
        lineage: Vec::new(),
        route_scope: None,
        context_scope: None,
        hard_safety_floor: false,
        flag_hits: 0,
    }
}

pub(super) fn import_rows(value: &Value) -> Result<&Vec<Value>, AllocationError> {
    let object = value.as_object().ok_or(AllocationError::InvalidDocument)?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "seed_schema_version" | "normalizer_version" | "generated_at" | "entries"
        )
    }) {
        return Err(AllocationError::InvalidDocument);
    }
    if object.get("seed_schema_version").and_then(Value::as_u64)
        != Some(u64::from(ALLOCATION_SEED_SCHEMA_VERSION))
        || object.get("normalizer_version").and_then(Value::as_u64)
            != Some(u64::from(ALLOCATION_NORMALIZER_VERSION))
    {
        return Err(AllocationError::UnsupportedSchema);
    }
    let _: DateTime<Utc> = serde_json::from_value(
        object
            .get("generated_at")
            .cloned()
            .ok_or(AllocationError::InvalidDocument)?,
    )
    .map_err(|_| AllocationError::InvalidDocument)?;
    let rows = object
        .get("entries")
        .and_then(Value::as_array)
        .ok_or(AllocationError::InvalidDocument)?;
    if rows.len() > MAX_ALLOCATION_ENTRIES {
        return Err(AllocationError::Capacity);
    }
    // The store also bounds the complete candidate before publication. Guard
    // seed envelopes before validation just as the sidecar path does.
    store::bounded_json(value)?;
    Ok(rows)
}

pub(super) fn import_entry(
    value: Value,
    ttl_days: u32,
    now: DateTime<Utc>,
) -> Result<AllocationEntry, AllocationError> {
    let seed: AllocationSeedEntry =
        serde_json::from_value(value).map_err(|_| AllocationError::InvalidEntry)?;
    if seed.source != AllocationSource::Harvest
        || seed.provenance != AllocationProvenance::HarvestConsensus
        || !distributable_seed_tool(&seed.tool_name)
        || !distributable_seed_pattern(&seed.pattern, seed.kind)?
    {
        return Err(AllocationError::InvalidEntry);
    }
    let engine = is_execution_engine(&seed.pattern, seed.kind)?;
    let entry = store::admit(
        draft_entry(
            seed.tool_name,
            seed.kind,
            seed.pattern,
            seed.verdict,
            seed.confidence,
            seed.risk_tier,
            now,
        ),
        ttl_days,
    )?;
    if seed.execution_engine != engine
        || seed.hard_safety_floor != entry.hard_safety_floor
        || seed.id != entry.id
    {
        return Err(AllocationError::InvalidEntry);
    }
    Ok(entry)
}
