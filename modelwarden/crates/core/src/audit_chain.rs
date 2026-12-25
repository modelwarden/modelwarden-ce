use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// The audit chain a signing-key check refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainName {
    /// The always-on baseline evidence chain (`audit_chain_evidence.jsonl`).
    Evidence,
    /// The paid history chain (`audit_chain.jsonl`).
    History,
}

impl AuditChainName {
    /// The chain's name in operator-facing messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::History => "history",
        }
    }

    /// The chain file this name refers to inside the audit directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Evidence => "audit_chain_evidence.jsonl",
            Self::History => "audit_chain.jsonl",
        }
    }

    /// The fixed fingerprint of the visible error for this chain.
    pub fn mismatch_fingerprint(self) -> String {
        format!("audit_chain_key_mismatch:{}", self.as_str())
    }

    /// The fixed fingerprint of the visible error for a chain whose signing
    /// key cannot be read.
    pub fn unreadable_fingerprint(self) -> String {
        format!("audit_chain_key_unreadable:{}", self.as_str())
    }
}

/// Why a chain cannot be continued under the key a configuration would use.
///
/// Both kinds leave an existing chain unloadable, and ModelWarden has no key
/// rotation, so a configuration that causes one is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainKeyConflict {
    /// The chain exists and its anchor does not verify under the key.
    ///
    /// `proven` says whether the chain's own later signed entries fail under
    /// the same key too. Then the chain is signed with another key. When no
    /// later entry carries a signature the key change cannot be proved: an
    /// altered first entry looks the same, and the refusal says so.
    KeyMismatch { chain: AuditChainName, proven: bool },
    /// The key the configuration would use cannot be read: the chain cannot
    /// be signed, and therefore cannot be continued.
    KeyUnreadable { chain: AuditChainName },
}

impl ChainKeyConflict {
    /// The chain that cannot be continued.
    pub fn chain(self) -> AuditChainName {
        match self {
            Self::KeyMismatch { chain, .. } | Self::KeyUnreadable { chain } => chain,
        }
    }
}

/// The internal marker an error carries when a chain's anchor does not verify
/// under the current signing key, and the chain's own later signed entries
/// fail under the same key too: the key change is proved. It names no key
/// material and no path.
pub const CHAIN_KEY_MISMATCH_MARKER: &str = "audit chain signing key mismatch";

/// The internal marker for the case where the key change cannot be proved:
/// the anchor does not verify and no later entry carries a signature, so an
/// altered first entry cannot be told apart from another key.
pub const CHAIN_KEY_MISMATCH_UNPROVEN_MARKER: &str = "audit chain signing key mismatch unproven";

/// The operator-facing refusal for a signing key that does not match an
/// existing chain. ModelWarden has no key rotation yet, so the only safe
/// options are keeping the current key or moving the chain away while the
/// proxy is stopped.
pub fn chain_key_mismatch_message(chain: AuditChainName) -> &'static str {
    match chain {
        AuditChainName::Evidence => {
            "The evidence audit chain is signed with a different key. Changing the signing key needs a key rotation, which ModelWarden doesn't support yet. Keep the current key, or stop the proxy and move that chain away first."
        }
        AuditChainName::History => {
            "The history audit chain is signed with a different key. Changing the signing key needs a key rotation, which ModelWarden doesn't support yet. Keep the current key, or stop the proxy and move that chain away first."
        }
    }
}

/// The operator-facing refusal for a chain whose first entry does not verify
/// and cannot be cross-checked: the chain is signed with another key, or its
/// first entry was altered. ModelWarden cannot tell the two apart, so the
/// refusal says both.
pub fn chain_key_mismatch_unproven_message(chain: AuditChainName) -> &'static str {
    match chain {
        AuditChainName::Evidence => {
            "The evidence audit chain is signed with a different key, or its first entry was altered. If you changed the signing key: keep the current key, or stop the proxy and move that chain away first — ModelWarden has no key rotation yet. If you didn't, keep the chain as it is and review Audit: it may have been altered."
        }
        AuditChainName::History => {
            "The history audit chain is signed with a different key, or its first entry was altered. If you changed the signing key: keep the current key, or stop the proxy and move that chain away first — ModelWarden has no key rotation yet. If you didn't, keep the chain as it is and review Audit: it may have been altered."
        }
    }
}

/// The operator-facing refusal for a signing key that cannot be read, so the
/// chain cannot be signed or continued. ModelWarden never generates or
/// replaces a key beside existing evidence, so the key file has to be
/// restored.
pub fn chain_key_unreadable_message(chain: AuditChainName) -> &'static str {
    match chain {
        AuditChainName::Evidence => {
            "The evidence audit chain can't be continued because the configured signing key can't be read. Keep the current key path, or restore its key file."
        }
        AuditChainName::History => {
            "The history audit chain can't be continued because the configured signing key can't be read. Keep the current key path, or restore its key file."
        }
    }
}

/// The operator-facing refusal for one conflict, in the sentence its kind
/// needs.
pub fn chain_key_conflict_message(conflict: ChainKeyConflict) -> &'static str {
    match conflict {
        ChainKeyConflict::KeyMismatch {
            chain,
            proven: true,
        } => chain_key_mismatch_message(chain),
        ChainKeyConflict::KeyMismatch {
            chain,
            proven: false,
        } => chain_key_mismatch_unproven_message(chain),
        ChainKeyConflict::KeyUnreadable { chain } => chain_key_unreadable_message(chain),
    }
}

/// The operator-facing refusals for the given conflicts, one per chain.
pub fn chain_key_conflict_messages(conflicts: &[ChainKeyConflict]) -> Vec<&'static str> {
    conflicts
        .iter()
        .map(|conflict| chain_key_conflict_message(*conflict))
        .collect()
}

/// Whether an error is the signing-key mismatch marker.
pub fn is_chain_key_mismatch(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData && error.to_string() == CHAIN_KEY_MISMATCH_MARKER
}

/// Whether an error is the marker for a key change that cannot be proved.
pub fn is_chain_key_mismatch_unproven(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData
        && error.to_string() == CHAIN_KEY_MISMATCH_UNPROVEN_MARKER
}

/// The result of checking one chain file against one verifying key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainKeyState {
    /// No chain file exists at this path.
    NoChain,
    /// The chain's anchor verifies under this key.
    Verifies,
    /// The chain exists, but its anchor does not verify under this key.
    ///
    /// `proven` is false when no later entry carries a signature: then the
    /// key change cannot be told apart from an altered first entry.
    KeyMismatch { proven: bool },
}

/// The largest chain line the key check, loader, verifier, and writer allow.
/// A chain line beyond this is an error on read and never emitted on write.
pub const MAX_CHAIN_LINE_BYTES: usize = 1024 * 1024;

/// Default maximum size of one active `FullEvent` chain segment before
/// size-based signed segment rotation (64 MiB).
pub const DEFAULT_FULL_EVENT_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Read one line, bounded, returning `(line_without_eol, ended_with_newline, raw_byte_len)`.
/// A line beyond `limit` is an error: readers never allocate unbounded lines.
fn read_bounded_line_with_meta(
    reader: &mut impl BufRead,
    limit: usize,
) -> io::Result<Option<(String, bool, usize)>> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut ended_with_newline = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if available.is_empty() {
            break;
        }
        match available.iter().position(|byte| *byte == b'\n') {
            Some(index) => {
                if buffer.len().saturating_add(index).saturating_add(1) > limit {
                    return Err(invalid_data("audit chain line is too long"));
                }
                buffer.extend_from_slice(&available[..=index]);
                reader.consume(index + 1);
                ended_with_newline = true;
                break;
            }
            None => {
                if buffer.len().saturating_add(available.len()) > limit {
                    return Err(invalid_data("audit chain line is too long"));
                }
                buffer.extend_from_slice(available);
                let taken = available.len();
                reader.consume(taken);
            }
        }
    }
    if buffer.is_empty() {
        return Ok(None);
    }
    let raw_len = buffer.len();
    while buffer
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        buffer.pop();
    }
    String::from_utf8(buffer)
        .map(|text| Some((text, ended_with_newline, raw_len)))
        .map_err(|error| invalid_data(format!("audit chain line is not valid UTF-8: {error}")))
}

/// Read one line, bounded. A line beyond the limit is an error: the check
/// never reads an unbounded line out of a chain file.
fn read_bounded_line(reader: &mut impl BufRead, limit: usize) -> io::Result<Option<String>> {
    read_bounded_line_with_meta(reader, limit).map(|opt| opt.map(|(line, _, _)| line))
}

/// What the chain's own later signed entries say about the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaterSigned {
    /// No later entry carries a signature: the key change cannot be proved,
    /// and an altered first entry cannot be told apart from another key.
    None,
    /// A later signed entry verifies under this key: the key is right and the
    /// chain itself is corrupt.
    Verifies,
    /// A later signed entry does not verify under this key: the chain is
    /// signed with another key.
    Fails,
}

/// The same rule for a chain read from a file: read on only as far as the
/// first later signed entry.
fn later_signed_entry_in_file(
    reader: &mut impl BufRead,
    verifying_key: Option<&VerifyingKey>,
) -> io::Result<LaterSigned> {
    loop {
        let Some(text) = read_bounded_line(reader, MAX_CHAIN_LINE_BYTES)? else {
            return Ok(LaterSigned::None);
        };
        if text.trim().is_empty() {
            continue;
        }
        let entry = serde_json::from_str::<ChainedAuditEntry>(&text).map_err(|error| {
            invalid_data(format!(
                "audit chain record is not a valid chain record: {error}"
            ))
        })?;
        let Some(signature) = entry.checkpoint_sig.as_deref() else {
            continue;
        };
        return Ok(
            if checkpoint_signature_valid(&entry, signature, verifying_key) {
                LaterSigned::Verifies
            } else {
                LaterSigned::Fails
            },
        );
    }
}

/// Check one chain file against one verifying key by its genesis anchor
/// alone, without loading the whole chain.
///
/// The rule is the one `load_state` applies: the first entry carries a signed
/// anchor, and that anchor must verify under this key. A file that cannot be
/// read, parsed or anchored is an error, never `Verifies`.
///
/// An anchor that does not verify is a key mismatch only when the chain's own
/// later signed entries do not verify either. A later signed entry that does
/// verify means the key is right and the chain is corrupt, which is an error.
pub fn classify_chain_key(path: &Path, verifying_key: &[u8; 32]) -> io::Result<ChainKeyState> {
    let verifying_key = VerifyingKey::from_bytes(verifying_key)
        .map_err(|_| invalid_data("audit chain verifying key is not a valid public key"))?;
    if !path.exists() {
        return Ok(ChainKeyState::NoChain);
    }
    let file = crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?;
    let mut reader = BufReader::new(file.into_file());
    let entry = loop {
        let Some(text) = read_bounded_line(&mut reader, MAX_CHAIN_LINE_BYTES)? else {
            // An empty chain file carries no anchor and no records yet.
            return Ok(ChainKeyState::NoChain);
        };
        if text.trim().is_empty() {
            continue;
        }
        break serde_json::from_str::<ChainedAuditEntry>(&text).map_err(|error| {
            invalid_data(format!("audit chain anchor is not a chain record: {error}"))
        })?;
    };
    let Some(signature) = entry.checkpoint_sig.as_deref() else {
        return Err(invalid_data("audit chain anchor carries no signature"));
    };
    if hex_decode_64(signature).is_none() {
        return Err(invalid_data("audit chain anchor signature is malformed"));
    }
    if checkpoint_signature_valid(&entry, signature, Some(&verifying_key)) {
        return Ok(ChainKeyState::Verifies);
    }
    match later_signed_entry_in_file(&mut reader, Some(&verifying_key))? {
        LaterSigned::Verifies => Err(invalid_data(
            "audit chain anchor does not verify under a key that signs the chain",
        )),
        LaterSigned::Fails => Ok(ChainKeyState::KeyMismatch { proven: true }),
        LaterSigned::None => Ok(ChainKeyState::KeyMismatch { proven: false }),
    }
}

/// Whether a chain file holds records. An absent or empty file holds none, so
/// no key change can break it.
fn chain_file_has_records(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0)
}

/// The audit chains a configuration cannot continue with the key it names.
///
/// A chain that exists and cannot be verified under the configuration's key is
/// a conflict: the chain is signed with another key, or the key itself cannot
/// be read. Either way the chain cannot be loaded again.
///
/// Only the chains the configuration would actually load are checked: the
/// always-on evidence chain when audit is enabled, and the paid history chain
/// when audit, paid persistence and the chain itself are enabled.
pub fn conflicting_audit_chains(
    config: &crate::config::ModelWardenConfig,
) -> Vec<ChainKeyConflict> {
    // The key the configuration would sign with. A key that cannot be read
    // leaves every existing chain unloadable, so it is a conflict of its own.
    let verifying_key =
        crate::audit::AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain)
            .ok();
    let log_dir = Path::new(&config.audit.log_dir);
    let mut conflicts = Vec::new();
    for (chain, used) in [
        (AuditChainName::Evidence, config.audit.enabled),
        (
            AuditChainName::History,
            config.audit.enabled && config.audit.persist_enabled && config.audit_chain.enabled,
        ),
    ] {
        if !used {
            continue;
        }
        let path = log_dir.join(chain.file_name());
        // An absent or empty chain file holds no signed record: there is
        // nothing a key change could break.
        if !chain_file_has_records(&path) {
            continue;
        }
        let Some(verifying_key) = verifying_key.as_ref() else {
            conflicts.push(ChainKeyConflict::KeyUnreadable { chain });
            continue;
        };
        // A chain that cannot be read is not a key conflict: the load time
        // check reports the unreadable chain.
        if let Ok(ChainKeyState::KeyMismatch { proven }) = classify_chain_key(&path, verifying_key)
        {
            conflicts.push(ChainKeyConflict::KeyMismatch { chain, proven });
        }
    }
    conflicts
}

/// Whether the candidate changes anything about the audit settings that decide
/// which chain files exist and which key signs them.
pub fn audit_settings_changed(
    candidate: &crate::config::ModelWardenConfig,
    baseline: &crate::config::ModelWardenConfig,
) -> bool {
    candidate.audit.enabled != baseline.audit.enabled
        || candidate.audit.retention_days != baseline.audit.retention_days
        || candidate.audit.compress_after_days != baseline.audit.compress_after_days
        || candidate.audit.log_dir != baseline.audit.log_dir
        || candidate.audit.log_allowed != baseline.audit.log_allowed
        || candidate.audit.log_denied != baseline.audit.log_denied
        || candidate.audit.persist_enabled != baseline.audit.persist_enabled
        || candidate.audit.fail_closed != baseline.audit.fail_closed
        || candidate.audit_chain.enabled != baseline.audit_chain.enabled
        || candidate.audit_chain.checkpoint_every != baseline.audit_chain.checkpoint_every
        || candidate.audit_chain.signing_key_path != baseline.audit_chain.signing_key_path
}

/// The chains a candidate configuration would break by signing them with a
/// different key, or with a key it cannot read.
///
/// The check runs only when the audit settings changed against the baseline:
/// an unchanged key keeps the chain it signed.
pub fn audit_chain_key_conflicts(
    candidate: &crate::config::ModelWardenConfig,
    baseline: &crate::config::ModelWardenConfig,
) -> Vec<ChainKeyConflict> {
    if !audit_settings_changed(candidate, baseline) {
        return Vec::new();
    }
    conflicting_audit_chains(candidate)
}

/// The fixed bound for one segment of the baseline Free evidence window.
/// Baseline evidence uses two rotating segments (compacting once per
/// `DEFAULT_BASELINE_MAX_ENTRIES` events back to `DEFAULT_BASELINE_MAX_ENTRIES`),
/// holding at most [`MAX_BASELINE_RETAINED_ENTRIES`] entries on disk.
pub const DEFAULT_BASELINE_MAX_ENTRIES: usize = 1024;
/// Upper bound on retained entries across the two rotating baseline segments.
pub const MAX_BASELINE_RETAINED_ENTRIES: usize = DEFAULT_BASELINE_MAX_ENTRIES * 2;

/// Signed monotonic high-water tip stored separately in `<chain_path>.tip` so
/// prefix (`1..N-1`) and suffix (`k..N`) truncation are detected by
/// [`ChainVerifier::verify`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChainHighWaterTip {
    pub chain_id: String,
    pub min_seq: u64,
    pub seq: u64,
    pub entry_hash: String,
    pub sig: String,
}

impl ChainHighWaterTip {
    fn payload(chain_id: &str, min_seq: u64, seq: u64, entry_hash: &str) -> String {
        format!("mw-audit-chain-tip/v1:{chain_id}:{min_seq}:{seq}:{entry_hash}")
    }

    fn sign(
        chain_id: String,
        min_seq: u64,
        seq: u64,
        entry_hash: String,
        signing_key: &SigningKey,
    ) -> Self {
        let payload = Self::payload(&chain_id, min_seq, seq, &entry_hash);
        let sig = signing_key.sign(payload.as_bytes());
        Self {
            chain_id,
            min_seq,
            seq,
            entry_hash,
            sig: hex_encode(&sig.to_bytes()),
        }
    }

    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> bool {
        let Some(sig_bytes) = hex_decode_64(&self.sig) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_bytes);
        let payload = Self::payload(&self.chain_id, self.min_seq, self.seq, &self.entry_hash);
        verifying_key
            .verify_strict(payload.as_bytes(), &sig)
            .is_ok()
    }
}

pub fn chain_tip_path(chain_path: &Path) -> PathBuf {
    let mut name = chain_path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(".tip");
    chain_path.with_file_name(name)
}

fn read_verified_tip(
    chain_path: &Path,
    verifying_key: &VerifyingKey,
) -> io::Result<Option<ChainHighWaterTip>> {
    let tip_path = chain_tip_path(chain_path);
    match crate::sensitive_file::read_sensitive_file_sync(&tip_path, 4096) {
        Ok(bytes) => {
            let tip = parse_tip_strict(bytes.as_slice())
                .map_err(|_| invalid_data("audit chain high-water tip is malformed"))?;
            if tip.chain_id.is_empty()
                || tip.min_seq == 0
                || tip.seq < tip.min_seq
                || !tip.verify_signature(verifying_key)
            {
                return Err(invalid_data(
                    "audit chain high-water tip signature verification failed",
                ));
            }
            Ok(Some(tip))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn write_high_water_tip(chain_path: &Path, tip: &ChainHighWaterTip) -> io::Result<()> {
    let tip_path = chain_tip_path(chain_path);
    let mut bytes = serde_json::to_vec(tip).map_err(io::Error::other)?;
    bytes.push(b'\n');
    crate::sensitive_file::write_protected_file_sync(&tip_path, &bytes)
        .map_err(|error| error.into_parts().1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainRecordMode {
    /// Keep the event body in the chain. This is the legacy paid/full-history
    /// representation and remains available to callers that explicitly select
    /// it.
    FullEvent,
    /// Keep only the event digest. This is the bounded baseline representation
    /// and never persists the audit event body in the evidence file.
    DigestOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChainedAuditEntry {
    pub seq: u64,
    pub chain_id: String,
    pub prev_hash: String,
    pub timestamp: String,
    /// `null` means the entry is digest-only. Audit events themselves are
    /// objects, so this marker is unambiguous for the baseline format.
    pub event: Value,
    /// The event's UUID, bound into `entry_hash` and so into the checkpoint
    /// signature. Digest-only entries carry it so a stored daily row can be
    /// associated with its signed digest without retaining the event body.
    /// Absent on entries written before this field existed and on events
    /// without a canonical UUID; an absent field keeps the original six-field
    /// canonical envelope byte for byte. Older binaries ignore the field and
    /// therefore reject an entry that carries it (documented rollback
    /// boundary): never strip it or re-sign evidence to go back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<Uuid>,
    pub event_hash: String,
    pub entry_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_sig: Option<String>,
}

impl ChainedAuditEntry {
    /// Compare a locally held event with its digest-only or full evidence.
    /// Signature verification is performed separately by `ChainVerifier`.
    pub fn matches_event(&self, event: &impl Serialize) -> bool {
        serde_json::to_value(event)
            .is_ok_and(|event| self.event_hash == hash_string(&canonical_json(&event)))
    }
    pub fn from_parts_for_test(
        seq: u64,
        chain_id: String,
        prev_hash: String,
        timestamp: String,
        event: Value,
        checkpoint_sig: Option<String>,
    ) -> Self {
        Self::from_parts(seq, chain_id, prev_hash, timestamp, event, checkpoint_sig)
    }

    fn from_parts(
        seq: u64,
        chain_id: String,
        prev_hash: String,
        timestamp: String,
        event: Value,
        checkpoint_sig: Option<String>,
    ) -> Self {
        let event_hash = hash_string(&canonical_json(&event));
        let mut entry = Self {
            seq,
            chain_id,
            prev_hash,
            timestamp,
            event,
            event_id: None,
            event_hash,
            entry_hash: String::new(),
            checkpoint_sig,
        };
        entry.entry_hash = hash_string(&entry.canonical_entry_string());
        entry
    }

    /// The canonical envelope that `entry_hash` commits to. `event_id` joins
    /// it only when present, so every entry written without an ID keeps the
    /// exact six-field form (and its hash and signature) it was written with.
    pub fn canonical_entry_string(&self) -> String {
        let mut envelope = serde_json::json!({
            "seq": self.seq,
            "chain_id": self.chain_id,
            "prev_hash": self.prev_hash,
            "timestamp": self.timestamp,
            "event_hash": self.event_hash,
            "event": self.event,
        });
        if let (Some(event_id), Some(fields)) = (self.event_id, envelope.as_object_mut()) {
            fields.insert("event_id".into(), Value::String(event_id.to_string()));
        }
        canonical_json(&envelope)
    }

    fn checkpoint_payload(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.chain_id, self.seq, self.prev_hash, self.entry_hash
        )
    }

    fn set_checkpoint_signature(&mut self, signing_key: &SigningKey) {
        let sig = signing_key.sign(self.checkpoint_payload().as_bytes());
        self.checkpoint_sig = Some(hex_encode(&sig.to_bytes()));
    }
}

struct AuditChainWriterState {
    path: PathBuf,
    checkpoint_every: u32,
    signing_key: SigningKey,
    mode: AuditChainRecordMode,
    max_entries: Option<usize>,
    segment_max_bytes: u64,
    chain_id: String,
    first_seq: u64,
    next_seq: u64,
    prev_hash: String,
    append_failed: bool,
    /// Only bounded writers retain entries in memory (at most `2 * max_entries`).
    /// Full paid history keeps O(1) state only, so the process never mirrors the log.
    retained_entries: Option<Vec<ChainedAuditEntry>>,
    /// The chain file's length after this writer's last load or write. Another
    /// process sharing the file changes it (see `lock_chain_file`).
    synced_len: u64,
    /// Full re-reads of the chain by `refresh_from_disk`. Tests pin that a
    /// writer continues from its own or another process's appends without one.
    #[cfg(test)]
    full_reloads: u64,
    /// Number of full-file rewrites performed by bounded compaction.
    #[cfg(test)]
    compaction_rewrites: u64,
}

/// A cloneable handle to one serialized chain state. The registry is process
/// local because the proxy's request pipeline is process local; every logger
/// created for an equivalent path receives this same handle while it is live.
#[derive(Clone)]
pub struct AuditChainWriter {
    state: Arc<Mutex<AuditChainWriterState>>,
    // Keep this path registered while any writer or initializer is alive.
    _registration: Arc<ChainRegistration>,
}

struct ChainRegistration {
    writer: Mutex<Weak<Mutex<AuditChainWriterState>>>,
}

type ChainRegistry = HashMap<PathBuf, Weak<ChainRegistration>>;

/// Keep path aliases and logger-per-event construction from producing
/// competing sequence snapshots. Weak values avoid retaining a chain after
/// its last logger is gone.
static WRITER_REGISTRY: OnceLock<Mutex<ChainRegistry>> = OnceLock::new();

fn writer_registry() -> &'static Mutex<ChainRegistry> {
    WRITER_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

impl AuditChainWriter {
    /// Construct the legacy full-event chain representation.
    pub fn new(path: &Path, checkpoint_every: u32, signing_key: SigningKey) -> io::Result<Self> {
        Self::new_with_mode(
            path,
            checkpoint_every,
            signing_key,
            AuditChainRecordMode::FullEvent,
            None,
        )
    }

    /// Construct the bounded baseline representation. Every record is signed
    /// so a mutation in the retained window is detectable even before the next
    /// configured checkpoint boundary.
    pub fn new_digest_only(path: &Path, signing_key: SigningKey) -> io::Result<Self> {
        Self::new_with_mode(
            path,
            1,
            signing_key,
            AuditChainRecordMode::DigestOnly,
            Some(DEFAULT_BASELINE_MAX_ENTRIES),
        )
    }

    /// Test and embedding seam for choosing a smaller bounded window. The
    /// production baseline constructor uses [`DEFAULT_BASELINE_MAX_ENTRIES`].
    pub fn new_bounded_digest_only(
        path: &Path,
        signing_key: SigningKey,
        max_entries: usize,
    ) -> io::Result<Self> {
        Self::new_with_mode(
            path,
            1,
            signing_key,
            AuditChainRecordMode::DigestOnly,
            Some(max_entries),
        )
    }

    pub fn new_with_mode(
        path: &Path,
        checkpoint_every: u32,
        signing_key: SigningKey,
        mode: AuditChainRecordMode,
        max_entries: Option<usize>,
    ) -> io::Result<Self> {
        Self::new_with_loader(
            path,
            checkpoint_every,
            &signing_key,
            mode,
            max_entries,
            |canonical| {
                let _cross_process = lock_chain_file(&canonical)?;
                load_state(
                    canonical,
                    checkpoint_every,
                    signing_key.clone(),
                    mode,
                    max_entries,
                )
            },
        )
    }

    fn new_with_loader(
        path: &Path,
        checkpoint_every: u32,
        signing_key: &SigningKey,
        mode: AuditChainRecordMode,
        max_entries: Option<usize>,
        load: impl FnOnce(PathBuf) -> io::Result<AuditChainWriterState>,
    ) -> io::Result<Self> {
        let canonical_path = canonical_chain_path(path)?;
        let registration = register_chain(&canonical_path)?;
        // Only this canonical path waits for history verification or a writer.
        // The process-wide registry never holds a lock across either operation.
        let mut registered = registration
            .writer
            .lock()
            .map_err(|_| io::Error::other("audit chain initialization lock poisoned"))?;

        if let Some(existing) = registered.upgrade() {
            let mut state = existing
                .lock()
                .map_err(|_| io::Error::other("audit chain writer lock poisoned"))?;
            if state.mode != mode {
                return Err(invalid_data(format!(
                    "audit chain record mode mismatch for {}",
                    canonical_path.display()
                )));
            }
            if state.signing_key.verifying_key().to_bytes()
                != signing_key.verifying_key().to_bytes()
            {
                // The marker carries no path and no key material: the caller
                // turns it into the operator-facing refusal that names the
                // chain.
                return Err(invalid_data(CHAIN_KEY_MISMATCH_MARKER));
            }
            if let (Some(existing_limit), Some(requested_limit)) = (state.max_entries, max_entries)
                && existing_limit != requested_limit.max(1)
            {
                return Err(invalid_data(format!(
                    "audit chain retention bound mismatch for {}",
                    canonical_path.display()
                )));
            }
            // If an earlier append failed, recover cleanly from disk (including
            // quarantining any torn crash tail) instead of permanently returning
            // a poisoned cached handle across reloads (Antinomy #012 Bug 6).
            if state.append_failed {
                let _cross_process = lock_chain_file(&canonical_path)?;
                let recovered = load_state(
                    canonical_path.clone(),
                    checkpoint_every,
                    signing_key.clone(),
                    mode,
                    max_entries,
                )?;
                *state = recovered;
            }
            // A config reload may change checkpoint cadence. The serialized
            // writer adopts it for subsequent entries without resetting the
            // sequence or predecessor hash.
            state.checkpoint_every = checkpoint_every.max(1);
            drop(state);
            drop(registered);
            return Ok(Self {
                state: existing,
                _registration: registration,
            });
        }

        let state = load(canonical_path)?;
        let state = Arc::new(Mutex::new(state));
        *registered = Arc::downgrade(&state);
        drop(registered);
        Ok(Self {
            state,
            _registration: registration,
        })
    }

    pub fn record_mode(&self) -> AuditChainRecordMode {
        lock_state_readonly(&self.state)
            .map(|state| state.mode)
            .unwrap_or(AuditChainRecordMode::FullEvent)
    }

    /// Override the `FullEvent` size-based rotation threshold (bytes).
    pub fn set_segment_max_bytes(&self, max_bytes: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.segment_max_bytes = max_bytes.max(4096);
        }
    }

    #[cfg(test)]
    pub(crate) fn compaction_rewrites_for_test(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.compaction_rewrites)
            .unwrap_or(0)
    }

    /// Append one event while holding the shared chain mutex. The method takes
    /// `&self` so independent logger instances can use the same handle safely;
    /// existing callers with `&mut self` continue to compile.
    pub fn append(&self, event: &impl Serialize) -> io::Result<ChainedAuditEntry> {
        let event = serde_json::to_value(event).map_err(io::Error::other)?;
        let mut entries = self.append_batch(&[event])?;
        entries
            .pop()
            .ok_or_else(|| io::Error::other("audit chain append returned no entry"))
    }

    /// Append a batch of events atomically under ONE cross-process lock, ONE
    /// write + `sync_data()`, and ONE signed high-water tip update. Used by the
    /// Tier-2 ordered group-commit actor and single-event [`Self::append`].
    pub fn append_batch(&self, events: &[Value]) -> io::Result<Vec<ChainedAuditEntry>> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let mut state = lock_state(self)?;
        let _cross_process = lock_chain_file(&state.path)?;
        if state.append_failed {
            recover_failed_writer(&mut state)?;
        }
        refresh_from_disk(&mut state)?;

        // For bounded `DigestOnly` chains with `limit > 1`, chunk large batches
        // to at most `limit - 1` entries per compaction step so the pre-committed
        // `.tip` always satisfies `new_first_seq <= old_last_seq` across crashes.
        if let Some(limit) = state.max_entries
            && limit > 1
            && events.len() >= limit
        {
            let chunk_size = limit.saturating_sub(1).max(1);
            let mut all_built = Vec::with_capacity(events.len());
            for chunk in events.chunks(chunk_size) {
                let mut built = Self::append_batch_locked(&mut state, chunk)?;
                all_built.append(&mut built);
            }
            return Ok(all_built);
        }

        Self::append_batch_locked(&mut state, events)
    }

    fn append_batch_locked(
        state: &mut AuditChainWriterState,
        events: &[Value],
    ) -> io::Result<Vec<ChainedAuditEntry>> {
        // Size-based signed segment rotation for unbounded `FullEvent` chains.
        if state.mode == AuditChainRecordMode::FullEvent
            && state.max_entries.is_none()
            && state.next_seq > 1
            && state.synced_len >= state.segment_max_bytes
        {
            let last_seq = state.next_seq.saturating_sub(1);
            rotate_full_event_segment(&state.path, state.first_seq, last_seq)?;
            state.synced_len = 0;
            state.first_seq = state.next_seq;
        }

        let mut next_seq = state.next_seq;
        let mut prev_hash = state.prev_hash.clone();
        let mut built = Vec::with_capacity(events.len());
        let mut serialized_lines: Vec<u8> = Vec::new();
        for event in events {
            let (stored_event, event_id, event_hash) = match state.mode {
                AuditChainRecordMode::FullEvent => {
                    let bounded = bound_full_event_for_chain(event, MAX_CHAIN_LINE_BYTES);
                    let digest = hash_string(&canonical_json(&bounded));
                    (bounded, None, digest)
                }
                AuditChainRecordMode::DigestOnly => (
                    Value::Null,
                    chain_event_id(event),
                    hash_string(&canonical_json(event)),
                ),
            };
            let mut entry = ChainedAuditEntry {
                seq: next_seq,
                chain_id: state.chain_id.clone(),
                prev_hash: prev_hash.clone(),
                timestamp: unix_timestamp_string(),
                event: stored_event,
                event_id,
                event_hash,
                entry_hash: String::new(),
                checkpoint_sig: None,
            };
            entry.entry_hash = hash_string(&entry.canonical_entry_string());
            // Sign every record (FullEvent and DigestOnly) so unkeyed writers
            // can never append forged suffixes that a later tip would cover.
            entry.set_checkpoint_signature(&state.signing_key);
            let line = serde_json::to_vec(&entry).map_err(io::Error::other)?;
            if line.len().saturating_add(1) > MAX_CHAIN_LINE_BYTES {
                return Err(invalid_data(
                    "serialized audit chain entry exceeds MAX_CHAIN_LINE_BYTES",
                ));
            }
            serialized_lines.extend_from_slice(&line);
            serialized_lines.push(b'\n');
            next_seq = next_seq.saturating_add(1);
            prev_hash = entry.entry_hash.clone();
            built.push(entry);
        }

        // Two rotating segments for `DigestOnly`: append O(1) until the active
        // file reaches `2 * max_entries`, then compact ONCE per `max_entries`
        // events back down to the newest `max_entries` entries (Bug 4).
        let needs_compaction = state.retained_entries.as_ref().is_some_and(|entries| {
            let limit = state.max_entries.unwrap_or(1).max(1);
            entries.len().saturating_add(built.len()) >= limit.saturating_mul(2)
        });

        let mut new_first_seq = if state.next_seq == 1 {
            1
        } else {
            state.first_seq
        };

        if needs_compaction {
            let mut retained = state.retained_entries.clone().unwrap_or_default();
            retained.extend(built.iter().cloned());
            let limit = state.max_entries.unwrap_or(1).max(1);
            let overflow = retained.len().saturating_sub(limit);
            if overflow > 0 {
                retained.drain(0..overflow);
            }
            if retained
                .first()
                .is_some_and(|first| first.prev_hash != "genesis")
                && retained
                    .first()
                    .and_then(|first| first.checkpoint_sig.as_ref())
                    .is_none()
            {
                return Err(invalid_data(
                    "bounded audit chain cannot trim without a signed anchor",
                ));
            }
            new_first_seq = retained.first().map(|e| e.seq).unwrap_or(new_first_seq);
            let old_last_seq = state.next_seq.saturating_sub(1);
            // Crash-safe compaction protocol (Antinomy #012 Bug 4 / Bug 6):
            // Pre-commit `.tip` with `(min_seq = new_first_seq, seq = old_last_seq)`
            // BEFORE replacing the chain file so crashing either before or after
            // `rewrite_entries` leaves disk state verifiable and recoverable.
            if old_last_seq > 0 && new_first_seq <= old_last_seq {
                let pre_tip = ChainHighWaterTip::sign(
                    state.chain_id.clone(),
                    new_first_seq,
                    old_last_seq,
                    state.prev_hash.clone(),
                    &state.signing_key,
                );
                write_high_water_tip(&state.path, &pre_tip)?;
            }
            match rewrite_entries(&state.path, &retained) {
                Ok(written) => state.synced_len = written,
                Err(error) => {
                    if error.was_replaced {
                        state.append_failed = true;
                    }
                    return Err(error.source);
                }
            }
            state.retained_entries = Some(retained);
            #[cfg(test)]
            {
                state.compaction_rewrites = state.compaction_rewrites.saturating_add(1);
            }
        } else {
            match append_raw_bytes(&state.path, &serialized_lines) {
                Ok(written) => state.synced_len = state.synced_len.saturating_add(written),
                Err(error) => {
                    state.append_failed = true;
                    return Err(error);
                }
            }
            if let Some(entries) = state.retained_entries.as_mut() {
                entries.extend(built.iter().cloned());
            }
        }

        state.first_seq = new_first_seq;
        state.next_seq = next_seq;
        state.prev_hash = prev_hash;

        if let Some(last) = built.last() {
            let tip = ChainHighWaterTip::sign(
                state.chain_id.clone(),
                state.first_seq,
                last.seq,
                last.entry_hash.clone(),
                &state.signing_key,
            );
            if let Err(error) = write_high_water_tip(&state.path, &tip) {
                state.append_failed = true;
                return Err(error);
            }
        }

        Ok(built)
    }
}

/// Cap a `FullEvent` JSON payload so the resulting `ChainedAuditEntry` line is
/// guaranteed `<= max_line_bytes` (never self-locking on oversized tool args).
fn bound_full_event_for_chain(event: &Value, max_line_bytes: usize) -> Value {
    // Reserve generous room for the `ChainedAuditEntry` envelope + signature.
    const ENVELOPE_OVERHEAD: usize = 2048;
    let max_event_bytes = max_line_bytes.saturating_sub(ENVELOPE_OVERHEAD);
    if serde_json::to_vec(event).is_ok_and(|bytes| bytes.len() <= max_event_bytes) {
        return event.clone();
    }
    let original_hash = hash_string(&canonical_json(event));
    let mut candidate = event.clone();
    if let Some(obj) = candidate.as_object_mut() {
        obj.insert("_chain_truncated".into(), Value::Bool(true));
        obj.insert(
            "_chain_original_event_hash".into(),
            Value::String(original_hash.clone()),
        );
        // First try replacing large fields (`tool_args_redacted`, `judge_reasoning`, etc.).
        for field in [
            "tool_args_redacted",
            "judge_reasoning",
            "judge_concerns",
            "extension_annotations",
        ] {
            if serde_json::to_vec(&*obj).is_ok_and(|b| b.len() <= max_event_bytes) {
                return candidate;
            }
            if obj.contains_key(field) {
                obj.insert(field.into(), serde_json::json!({"_chain_truncated": true}));
            }
        }
        if serde_json::to_vec(&*obj).is_ok_and(|b| b.len() <= max_event_bytes) {
            return candidate;
        }
        // Fallback: retain essential audit identity fields bounded cleanly.
        let mut minimal = serde_json::Map::new();
        for key in [
            "event_id",
            "timestamp",
            "session_id",
            "trace_id",
            "call_id",
            "provider",
            "model",
            "tool_name",
            "final_action",
            "decision_source",
            "risk_level",
            "approval_state",
            "approval_ref_event_id",
        ] {
            if let Some(val) = obj.get(key) {
                let val_str = val.to_string();
                if val_str.len() <= 4096 {
                    minimal.insert(key.into(), val.clone());
                }
            }
        }
        minimal.insert("_chain_truncated".into(), Value::Bool(true));
        minimal.insert(
            "_chain_original_event_hash".into(),
            Value::String(original_hash),
        );
        return Value::Object(minimal);
    }
    serde_json::json!({
        "_chain_truncated": true,
        "_chain_original_event_hash": original_hash,
    })
}

fn rotate_full_event_segment(path: &Path, first_seq: u64, last_seq: u64) -> io::Result<()> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit_chain");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("jsonl");
    let rotated = path.with_file_name(format!("{stem}.seg-{first_seq}-{last_seq}.{ext}"));
    if rotated.exists() {
        let rotated_unique = path.with_file_name(format!(
            "{stem}.seg-{first_seq}-{last_seq}-{}.{ext}",
            Uuid::new_v4()
        ));
        fs::rename(path, &rotated_unique)?;
        let _ = crate::sensitive_file::sync_protected_parent_sync(&rotated_unique);
    } else {
        fs::rename(path, &rotated)?;
        let _ = crate::sensitive_file::sync_protected_parent_sync(&rotated);
    }
    Ok(())
}

fn recover_failed_writer(state: &mut AuditChainWriterState) -> io::Result<()> {
    let reloaded = load_state(
        state.path.clone(),
        state.checkpoint_every,
        state.signing_key.clone(),
        state.mode,
        state.max_entries,
    )?;
    let moved_back = reloaded.next_seq < state.next_seq
        || (reloaded.next_seq == state.next_seq && reloaded.prev_hash != state.prev_hash);
    if state.next_seq > 1 && (reloaded.chain_id != state.chain_id || moved_back) {
        return Err(invalid_data(format!(
            "audit chain {} no longer continues this writer's chain; reload and verify the chain before resuming",
            state.path.display()
        )));
    }
    state.chain_id = reloaded.chain_id;
    state.first_seq = reloaded.first_seq;
    state.next_seq = reloaded.next_seq;
    state.prev_hash = reloaded.prev_hash;
    state.retained_entries = reloaded.retained_entries;
    state.synced_len = reloaded.synced_len;
    state.append_failed = false;
    Ok(())
}

fn lock_registry() -> io::Result<std::sync::MutexGuard<'static, ChainRegistry>> {
    writer_registry()
        .lock()
        .map_err(|_| io::Error::other("audit chain writer registry lock poisoned"))
}

fn register_chain(path: &Path) -> io::Result<Arc<ChainRegistration>> {
    let mut registry = lock_registry()?;
    if let Some(registration) = registry.get(path).and_then(Weak::upgrade) {
        return Ok(registration);
    }
    registry.retain(|_, registration| registration.strong_count() > 0);
    let registration = Arc::new(ChainRegistration {
        writer: Mutex::new(Weak::new()),
    });
    registry.insert(path.to_path_buf(), Arc::downgrade(&registration));
    Ok(registration)
}

fn lock_state(
    writer: &AuditChainWriter,
) -> io::Result<std::sync::MutexGuard<'_, AuditChainWriterState>> {
    writer
        .state
        .lock()
        .map_err(|_| io::Error::other("audit chain writer lock poisoned"))
}

fn lock_state_readonly(
    state: &Mutex<AuditChainWriterState>,
) -> io::Result<std::sync::MutexGuard<'_, AuditChainWriterState>> {
    state
        .lock()
        .map_err(|_| io::Error::other("audit chain writer lock poisoned"))
}

fn canonical_chain_path(path: &Path) -> io::Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(invalid_data("audit chain path must not be empty"));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::sensitive_file::create_private_directory(parent)?;

    match crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    ) {
        Ok(file) => return Ok(file.identity().final_path().to_path_buf()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| invalid_data("audit chain path must name a file"))?;
    Ok(fs::canonicalize(parent)?.join(file_name))
}

fn find_verified_rotated_segment(
    path: &Path,
    tip: &ChainHighWaterTip,
    verifying_key: &VerifyingKey,
) -> Option<VerifiedStreamOutcome> {
    let parent = path.parent()?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit_chain");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("jsonl");
    let mut candidates = Vec::new();
    let exact = path.with_file_name(format!("{stem}.seg-{}-{}.{ext}", tip.min_seq, tip.seq));
    if exact.is_file() {
        candidates.push(exact);
    }
    let prefix = format!("{stem}.seg-{}-{}-", tip.min_seq, tip.seq);
    let suffix = format!(".{ext}");
    for entry in fs::read_dir(parent).ok().into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with(&prefix) && name.ends_with(&suffix) && entry.path().is_file() {
            candidates.push(entry.path());
        }
    }
    let public_key = verifying_key.to_bytes();
    for candidate in candidates {
        let Ok(file) = crate::sensitive_file::open_protected_file(
            &candidate,
            crate::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) else {
            continue;
        };
        let outcome = ChainVerifier::verify_reader_streaming(
            BufReader::new(file.into_file()),
            &public_key,
            None,
            None,
            false,
        );
        if outcome.report.valid
            && let Some(summary) = outcome.summary.as_ref()
            && !summary.digest_only
            && summary.chain_id.as_deref() == Some(tip.chain_id.as_str())
            && summary.first_seq == Some(tip.min_seq)
            && summary.last_seq == Some(tip.seq)
            && summary.last_entry_hash.as_deref() == Some(tip.entry_hash.as_str())
        {
            return Some(outcome);
        }
    }
    None
}

fn has_verified_rotated_segment(
    path: &Path,
    tip: &ChainHighWaterTip,
    verifying_key: &VerifyingKey,
) -> bool {
    find_verified_rotated_segment(path, tip, verifying_key).is_some()
}

/// Authorizes the crash window where `FullEvent` rotated the prior segment to
/// `.seg-<min>-<seq>` and appended the next signed segment starting at
/// `tip.seq + 1` chained onto `tip.entry_hash`, before `.tip` was updated.
fn tip_allows_rotated_continuation(
    path: &Path,
    summary: &StreamChainSummary,
    tip: &ChainHighWaterTip,
    verifying_key: &VerifyingKey,
) -> bool {
    !summary.digest_only
        && summary.chain_id.as_deref() == Some(tip.chain_id.as_str())
        && summary.first_seq == Some(tip.seq.saturating_add(1))
        && summary.first_prev_hash.as_deref() == Some(tip.entry_hash.as_str())
        && has_verified_rotated_segment(path, tip, verifying_key)
}

/// Authorizes the single-step `DigestOnly` (`limit == 1`) compaction crash window
/// where `rewrite_entries` replaced the active file with the newly signed entry
/// `tip.seq + 1` chained directly onto `tip.entry_hash` before `.tip` updated.
fn tip_allows_digest_single_step_compaction(
    summary: &StreamChainSummary,
    tip: &ChainHighWaterTip,
    max_entries: Option<usize>,
) -> bool {
    max_entries == Some(1)
        && summary.digest_only
        && summary.chain_id.as_deref() == Some(tip.chain_id.as_str())
        && summary.first_seq == Some(tip.seq.saturating_add(1))
        && summary.first_prev_hash.as_deref() == Some(tip.entry_hash.as_str())
}

fn quarantine_torn_tail(path: &Path, valid_bytes: u64, torn_bytes: &[u8]) -> io::Result<()> {
    let stem = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("audit_chain.jsonl");
    let quarantine_path = path.with_file_name(format!(
        "{stem}.torn-{}-{}",
        unix_timestamp_string(),
        Uuid::new_v4()
    ));
    crate::sensitive_file::write_protected_file_sync(&quarantine_path, torn_bytes)
        .map_err(|error| error.into_parts().1)?;
    let file = crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadWrite,
    )?
    .into_file();
    file.set_len(valid_bytes)?;
    file.sync_all()?;
    let _ = crate::sensitive_file::sync_protected_parent_sync(path);
    tracing::warn!(
        quarantined_bytes = torn_bytes.len(),
        truncated_to = valid_bytes,
        "quarantined torn audit chain tail and recovered valid prefix"
    );
    Ok(())
}

fn load_state(
    path: PathBuf,
    checkpoint_every: u32,
    signing_key: SigningKey,
    mode: AuditChainRecordMode,
    max_entries: Option<usize>,
) -> io::Result<AuditChainWriterState> {
    let public_key = signing_key.verifying_key();
    let max_entries = max_entries.map(|limit| limit.max(1));
    let mut validator = StreamChainValidator::new(Some(public_key));
    let mut retained_ring: Option<std::collections::VecDeque<ChainedAuditEntry>> =
        max_entries.map(|limit| std::collections::VecDeque::with_capacity(limit.saturating_mul(2)));
    let retain_cap = max_entries.map(|limit| limit.saturating_mul(2));
    let mut synced_len = 0u64;
    let mut valid_bytes = 0u64;
    let mut torn_tail: Option<Vec<u8>> = None;

    match crate::sensitive_file::open_protected_file(
        &path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    ) {
        Ok(file) => {
            let file = file.into_file();
            synced_len = file.metadata()?.len();
            let mut reader = BufReader::new(file);
            let mut line_number = 0usize;
            while let Some((line, ended_with_newline, raw_len)) =
                read_bounded_line_with_meta(&mut reader, MAX_CHAIN_LINE_BYTES)?
            {
                line_number = line_number.saturating_add(1);
                if line.trim().is_empty() {
                    valid_bytes = valid_bytes.saturating_add(raw_len as u64);
                    continue;
                }
                match parse_chain_entry_strict(&line) {
                    Ok(entry) => {
                        if !ended_with_newline {
                            // R20-L-06: Reject/quarantine unterminated final records so
                            // subsequent appends never concatenate `}{...`.
                            if validator.records_checked > 0 {
                                torn_tail = Some(line.into_bytes());
                                break;
                            }
                            return Err(invalid_data(
                                "unterminated final audit chain record rejected",
                            ));
                        }
                        validator
                            .push(&entry)
                            .map_err(|(_, msg)| invalid_data(msg))?;
                        if let (Some(ring), Some(cap)) = (retained_ring.as_mut(), retain_cap) {
                            if ring.len() >= cap {
                                ring.pop_front();
                            }
                            ring.push_back(entry);
                        }
                        valid_bytes = valid_bytes.saturating_add(raw_len as u64);
                    }
                    Err(error) => {
                        // Unterminated corrupt bytes after at least one valid chain record
                        // represent a torn crash tail; quarantine and recover cleanly.
                        if !ended_with_newline && validator.records_checked > 0 {
                            torn_tail = Some(line.into_bytes());
                            break;
                        }
                        if serde_json::from_str::<Value>(&line).is_ok() {
                            return Err(invalid_data(format!(
                                "unsigned non-chain JSON record rejected at line {line_number}"
                            )));
                        }
                        return Err(invalid_data(format!(
                            "malformed audit chain line {line_number}: {error}"
                        )));
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let summary = validator.finish().map_err(|(_, msg)| invalid_data(msg))?;

    if let Some(torn) = torn_tail {
        quarantine_torn_tail(&path, valid_bytes, &torn)?;
        synced_len = valid_bytes;
    }

    let verified_tip = read_verified_tip(&path, &public_key)?;

    if summary.records_checked == 0 {
        if let Some(tip) = verified_tip {
            if mode == AuditChainRecordMode::FullEvent
                && has_verified_rotated_segment(&path, &tip, &public_key)
            {
                return Ok(AuditChainWriterState {
                    path,
                    checkpoint_every: checkpoint_every.max(1),
                    signing_key,
                    mode,
                    max_entries,
                    segment_max_bytes: DEFAULT_FULL_EVENT_SEGMENT_MAX_BYTES,
                    chain_id: tip.chain_id,
                    first_seq: tip.seq.saturating_add(1),
                    next_seq: tip.seq.saturating_add(1),
                    prev_hash: tip.entry_hash,
                    append_failed: false,
                    retained_entries: retained_ring.map(Vec::from),
                    synced_len: 0,
                    #[cfg(test)]
                    full_reloads: 0,
                    #[cfg(test)]
                    compaction_rewrites: 0,
                });
            }
            return Err(invalid_data(
                "audit chain file is missing or empty relative to signed high-water tip",
            ));
        }
        return Ok(AuditChainWriterState {
            path,
            checkpoint_every: checkpoint_every.max(1),
            signing_key,
            mode,
            max_entries,
            segment_max_bytes: DEFAULT_FULL_EVENT_SEGMENT_MAX_BYTES,
            chain_id: new_chain_id(),
            first_seq: 1,
            next_seq: 1,
            prev_hash: "genesis".into(),
            append_failed: false,
            retained_entries: retained_ring.map(Vec::from),
            synced_len,
            #[cfg(test)]
            full_reloads: 0,
            #[cfg(test)]
            compaction_rewrites: 0,
        });
    }

    let existing_mode = if summary.digest_only {
        AuditChainRecordMode::DigestOnly
    } else {
        AuditChainRecordMode::FullEvent
    };
    if existing_mode != mode {
        return Err(invalid_data(format!(
            "audit chain record mode mismatch for {}",
            path.display()
        )));
    }

    let chain_id = summary.chain_id.clone().unwrap_or_else(new_chain_id);
    let mut first_seq = summary.first_seq.unwrap_or(1);
    let last_seq = summary.last_seq.unwrap_or(0);
    let prev_hash = summary
        .last_entry_hash
        .clone()
        .unwrap_or_else(|| "genesis".into());

    if summary.full_event_non_genesis_anchor {
        let authorized = verified_tip.as_ref().is_some_and(|tip| {
            (tip.chain_id == chain_id && tip.min_seq == first_seq)
                || tip_allows_rotated_continuation(&path, &summary, tip, &public_key)
        });
        if !authorized {
            return Err(invalid_data("trimmed chain lacks a valid signed anchor"));
        }
    }

    if let Some(tip) = verified_tip.as_ref() {
        if tip.chain_id != chain_id {
            return Err(invalid_data(
                "audit chain id does not match signed high-water tip",
            ));
        }
        if last_seq < tip.seq || (last_seq == tip.seq && prev_hash != tip.entry_hash) {
            return Err(invalid_data(
                "audit chain suffix truncation or fork detected relative to signed high-water tip",
            ));
        }
        if summary.last_unsigned_seq.is_some_and(|u| u > tip.seq) {
            return Err(invalid_data(
                "unsigned audit chain suffix cannot be adopted or re-tipped",
            ));
        }
        let prefix_authorized = first_seq <= tip.min_seq
            || tip_allows_rotated_continuation(&path, &summary, tip, &public_key)
            || tip_allows_digest_single_step_compaction(&summary, tip, max_entries);
        if !prefix_authorized {
            return Err(invalid_data(
                "audit chain prefix truncation detected relative to signed high-water tip",
            ));
        }
    } else if summary.last_unsigned_seq.is_some() {
        return Err(invalid_data(
            "unsigned audit chain entries lack a signed high-water tip and cannot be re-tipped",
        ));
    }

    let mut retained_entries = retained_ring.map(Vec::from);
    if let (Some(limit), Some(retained)) = (max_entries, retained_entries.as_mut())
        && (summary.records_checked as usize >= limit.saturating_mul(2)
            || retained.len() >= limit.saturating_mul(2))
    {
        let overflow = retained.len().saturating_sub(limit);
        if overflow > 0 {
            retained.drain(0..overflow);
        }
        if retained
            .first()
            .is_some_and(|entry| entry.prev_hash != "genesis")
            && retained
                .first()
                .and_then(|entry| entry.checkpoint_sig.as_ref())
                .is_none()
        {
            return Err(invalid_data(
                "bounded audit chain cannot trim without a signed anchor",
            ));
        }
        let compacted_first_seq = retained.first().map(|e| e.seq).unwrap_or(first_seq);
        if last_seq > 0 && compacted_first_seq <= last_seq {
            let pre_tip = ChainHighWaterTip::sign(
                chain_id.clone(),
                compacted_first_seq,
                last_seq,
                prev_hash.clone(),
                &signing_key,
            );
            write_high_water_tip(&path, &pre_tip)?;
        }
        synced_len = rewrite_entries(&path, retained).map_err(|error| error.source)?;
        first_seq = compacted_first_seq;
    }

    let tip_needs_sync = verified_tip.as_ref().is_none_or(|tip| {
        tip.seq < last_seq || tip.min_seq != first_seq || tip.entry_hash != prev_hash
    });
    if tip_needs_sync {
        let tip = ChainHighWaterTip::sign(
            chain_id.clone(),
            first_seq,
            last_seq,
            prev_hash.clone(),
            &signing_key,
        );
        write_high_water_tip(&path, &tip)?;
    }

    Ok(AuditChainWriterState {
        path,
        checkpoint_every: checkpoint_every.max(1),
        signing_key,
        mode,
        max_entries,
        segment_max_bytes: DEFAULT_FULL_EVENT_SEGMENT_MAX_BYTES,
        chain_id,
        first_seq,
        next_seq: last_seq.saturating_add(1),
        prev_hash,
        append_failed: false,
        retained_entries,
        synced_len,
        #[cfg(test)]
        full_reloads: 0,
        #[cfg(test)]
        compaction_rewrites: 0,
    })
}

/// Append raw pre-serialized newline-terminated JSONL bytes and return the byte count written.
fn append_raw_bytes(path: &Path, bytes: &[u8]) -> io::Result<u64> {
    let mut file = crate::sensitive_file::open_protected_file_for_append(path)?.into_file();
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_data()?;
    Ok(bytes.len() as u64)
}

/// Append one line and return the number of bytes written.
#[cfg(test)]
fn append_entry(path: &Path, entry: &ChainedAuditEntry) -> io::Result<u64> {
    let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
    line.push(b'\n');
    append_raw_bytes(path, &line)
}

/// Two proxies can share one chain file: on Windows and macOS the default
/// audit directory is absolute, so instances started from default
/// configuration documents write the same evidence file. Each process keeps
/// `next_seq`/`prev_hash` in its own memory, so every load and append holds
/// this exclusive OS lock and re-reads the tail first. The lock file sits
/// beside the chain and is never replaced, unlike a bounded chain, which is
/// rewritten through a replace. Dropping the returned handle releases the lock.
fn lock_chain_file(chain_path: &Path) -> io::Result<fs::File> {
    let lock_path = chain_lock_path(chain_path);
    // Read-write: Windows byte-range locks need read or write access, which
    // an append-only handle does not have.
    let open = || {
        crate::sensitive_file::open_protected_file(
            &lock_path,
            crate::sensitive_file::ProtectedFileAccess::ReadWrite,
        )
    };
    let file = match open() {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match crate::sensitive_file::create_protected_file_for_append(&lock_path) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            open()?
        }
        Err(error) => return Err(error),
    }
    .into_file();
    file.lock()?;
    Ok(file)
}

fn chain_lock_path(chain_path: &Path) -> PathBuf {
    let mut name = chain_path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    chain_path.with_file_name(name)
}

/// Under the cross-process lock: keep the in-memory tail while the file still
/// ends with this writer's last entry. When another process appended, adopt
/// the appended entries after checking that they continue this chain. Any
/// other change (a bounded window rewritten by another process) reloads and
/// re-validates the whole file.
fn refresh_from_disk(state: &mut AuditChainWriterState) -> io::Result<()> {
    let (len, last_line) = chain_tail(&state.path)?;
    let tail_matches = match last_line.as_deref() {
        None => state.next_seq == 1,
        Some(line) => serde_json::from_str::<ChainedAuditEntry>(line).is_ok_and(|last| {
            last.seq.saturating_add(1) == state.next_seq && last.entry_hash == state.prev_hash
        }),
    };
    if len == state.synced_len && tail_matches {
        return Ok(());
    }
    let max_adopt = state
        .max_entries
        .map(|limit| limit.saturating_mul(2))
        .unwrap_or(10_000);
    if len > state.synced_len
        && let Some(appended) = read_appended_entries(&state.path, state.synced_len, max_adopt)?
        && !appended.is_empty()
        && continues_chain(state, &appended)
        && state.retained_entries.as_ref().is_none_or(|retained| {
            let cap = state.max_entries.unwrap_or(1).saturating_mul(2);
            retained.len().saturating_add(appended.len()) <= cap
        })
    {
        let last = appended.last().expect("not empty");
        state.next_seq = last.seq.saturating_add(1);
        state.prev_hash = last.entry_hash.clone();
        if let Some(retained) = state.retained_entries.as_mut() {
            retained.extend(appended);
        }
        state.synced_len = len;
        return Ok(());
    }
    let reloaded = load_state(
        state.path.clone(),
        state.checkpoint_every,
        state.signing_key.clone(),
        state.mode,
        state.max_entries,
    )?;
    // A writer that has appended may only stay or move forward on its own
    // chain (a bounded window may also lose its head). Another chain, a
    // shorter one or an equal sequence with another tail means the evidence
    // changed under this writer: refuse to continue.
    let moved_back = reloaded.next_seq < state.next_seq
        || (reloaded.next_seq == state.next_seq && reloaded.prev_hash != state.prev_hash);
    if state.next_seq > 1 && (reloaded.chain_id != state.chain_id || moved_back) {
        return Err(invalid_data(format!(
            "audit chain {} no longer continues this writer's chain; reload and verify the chain before resuming",
            state.path.display()
        )));
    }
    state.chain_id = reloaded.chain_id;
    state.first_seq = reloaded.first_seq;
    state.next_seq = reloaded.next_seq;
    state.prev_hash = reloaded.prev_hash;
    state.retained_entries = reloaded.retained_entries;
    state.synced_len = reloaded.synced_len;
    #[cfg(test)]
    {
        state.full_reloads += 1;
    }
    Ok(())
}

/// The chain file's length and its last non-empty line, read backwards from
/// the end so a long history is not re-read for every append. Bounded at
/// `MAX_CHAIN_LINE_BYTES + 16` so a newline-free file cannot OOM the writer.
fn chain_tail(path: &Path) -> io::Result<(u64, Option<String>)> {
    let mut file = match crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    ) {
        Ok(file) => file.into_file(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, None)),
        Err(error) => return Err(error),
    };
    let len = file.metadata()?.len();
    let max_scan = MAX_CHAIN_LINE_BYTES.saturating_add(16);
    let mut end = len;
    let mut tail: Vec<u8> = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(8192);
        let chunk_len = (end - start) as usize;
        if tail.len().saturating_add(chunk_len) > max_scan {
            return Err(invalid_data("audit chain line is too long"));
        }
        let mut chunk = vec![0u8; chunk_len];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut chunk)?;
        chunk.extend_from_slice(&tail);
        tail = chunk;
        end = start;
        let content = tail.trim_ascii_end();
        if let Some(newline) = content.iter().rposition(|byte| *byte == b'\n') {
            let line = String::from_utf8_lossy(&content[newline + 1..]).into_owned();
            return Ok((len, Some(line)));
        }
    }
    let content = tail.trim_ascii();
    Ok((
        len,
        (!content.is_empty()).then(|| String::from_utf8_lossy(content).into_owned()),
    ))
}

/// The chain records after `offset`, or `None` when that region is not whole
/// chain records (the file was replaced, a line is incomplete, or the burst
/// exceeds `max_adopt`). Uses bounded line reads.
fn read_appended_entries(
    path: &Path,
    offset: u64,
    max_adopt: usize,
) -> io::Result<Option<Vec<ChainedAuditEntry>>> {
    let mut file = crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?
    .into_file();
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    while let Some((line, ended_with_newline, _)) =
        read_bounded_line_with_meta(&mut reader, MAX_CHAIN_LINE_BYTES)?
    {
        if !ended_with_newline {
            return Ok(None);
        }
        if line.trim().is_empty() {
            continue;
        }
        if entries.len() >= max_adopt {
            return Ok(None);
        }
        match parse_chain_entry_strict(&line) {
            Ok(entry) => entries.push(entry),
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(entries))
}

/// Whether entries another process appended continue this writer's chain:
/// same chain and record mode, consecutive sequence numbers linked from this
/// writer's last hash, intact entry hashes and valid signatures.
fn continues_chain(state: &AuditChainWriterState, appended: &[ChainedAuditEntry]) -> bool {
    let key = state.signing_key.verifying_key();
    let digest_only = state.mode == AuditChainRecordMode::DigestOnly;
    let mut expected_seq = state.next_seq;
    let mut expected_prev = state.prev_hash.as_str();
    for entry in appended {
        if entry.chain_id != state.chain_id
            || entry.seq != expected_seq
            || entry.prev_hash != expected_prev
            || entry.event.is_null() != digest_only
            || entry.checkpoint_sig.is_none()
            || !entry_is_valid(entry)
            || entry
                .checkpoint_sig
                .as_deref()
                .is_some_and(|signature| !checkpoint_signature_valid(entry, signature, Some(&key)))
        {
            return false;
        }
        expected_seq = expected_seq.saturating_add(1);
        expected_prev = entry.entry_hash.as_str();
    }
    true
}

struct RewriteEntriesError {
    source: io::Error,
    was_replaced: bool,
}

/// Replace the file with `entries` and return the number of bytes written.
fn rewrite_entries(path: &Path, entries: &[ChainedAuditEntry]) -> Result<u64, RewriteEntriesError> {
    let mut bytes = Vec::new();
    for entry in entries {
        serde_json::to_writer(&mut bytes, entry).map_err(|error| RewriteEntriesError {
            source: io::Error::other(error),
            was_replaced: false,
        })?;
        bytes.push(b'\n');
    }
    crate::sensitive_file::write_protected_file_sync(path, &bytes)
        .map(|()| bytes.len() as u64)
        .map_err(|error| {
            let (was_replaced, source) = error.into_parts();
            RewriteEntriesError {
                source,
                was_replaced,
            }
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub first_invalid_seq: Option<u64>,
    pub records_checked: u64,
    pub checkpoints_verified: u64,
    pub trailing_corrupt_lines: u64,
    pub legacy_records: u64,
}

pub struct ChainVerifier;

struct VerifiedStreamOutcome {
    report: ChainVerificationReport,
    summary: Option<StreamChainSummary>,
    last_entry: Option<ChainedAuditEntry>,
    matched_checkpoint: Option<ChainedAuditEntry>,
    collected: Vec<ChainedAuditEntry>,
    verified_tip_anchor: bool,
    tip_hash_mismatch: bool,
}

impl ChainVerifier {
    /// Verify against a checkpoint held outside the mutable log directory.
    pub fn verify_against_checkpoint(
        path: &Path,
        public_key: &[u8; 32],
        checkpoint: &ChainedAuditEntry,
    ) -> ChainVerificationReport {
        let mut outcome = Self::verify_path_streaming(path, public_key, Some(checkpoint));
        let key = VerifyingKey::from_bytes(public_key).ok();
        let trusted = entry_is_valid(checkpoint)
            && checkpoint
                .checkpoint_sig
                .as_deref()
                .is_some_and(|signature| {
                    checkpoint_signature_valid(checkpoint, signature, key.as_ref())
                });
        if !trusted {
            outcome.report.valid = false;
            return outcome.report;
        }
        let genesis_anchored = outcome.summary.as_ref().is_some_and(|summary| {
            summary.first_seq == Some(1) && summary.first_prev_hash.as_deref() == Some("genesis")
        });
        if !genesis_anchored && !outcome.verified_tip_anchor {
            outcome.report.valid = false;
            outcome.report.first_invalid_seq = outcome
                .summary
                .as_ref()
                .and_then(|summary| summary.first_seq)
                .or(Some(checkpoint.seq));
            return outcome.report;
        }
        let Some(path_checkpoint) = outcome.matched_checkpoint.as_ref() else {
            // A valid suffix that starts after the pinned sequence cannot
            // establish continuity to that checkpoint.
            outcome.report.valid = false;
            outcome.report.first_invalid_seq = Some(checkpoint.seq);
            return outcome.report;
        };
        if path_checkpoint.entry_hash != checkpoint.entry_hash
            || path_checkpoint.checkpoint_sig.as_deref() != checkpoint.checkpoint_sig.as_deref()
        {
            outcome.report.valid = false;
            outcome.report.first_invalid_seq = Some(checkpoint.seq);
        }
        outcome.report
    }

    pub fn verify(path: &Path, public_key: &[u8; 32]) -> ChainVerificationReport {
        Self::verify_path_streaming(path, public_key, None).report
    }

    /// Verify one immutable snapshot and return the tip verified in that same
    /// read. Dashboard exports must never re-read a potentially replaced file
    /// after verifying a different snapshot.
    pub fn verify_snapshot(
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Option<ChainedAuditEntry>) {
        let mut outcome =
            Self::verify_reader_streaming(io::Cursor::new(bytes), public_key, None, None, false);
        if outcome
            .summary
            .as_ref()
            .is_some_and(|s| s.full_event_non_genesis_anchor)
        {
            outcome.report.valid = false;
            if outcome.report.first_invalid_seq.is_none() {
                outcome.report.first_invalid_seq =
                    outcome.summary.as_ref().and_then(|s| s.first_seq);
            }
        }
        let tip = outcome.report.valid.then_some(outcome.last_entry).flatten();
        (outcome.report, tip)
    }

    /// Verify one immutable snapshot against its companion `.tip` file (when
    /// present beside `path`) so suffix/prefix truncation or rollback to an
    /// older valid snapshot fails verification (`H16-02`).
    pub fn verify_snapshot_at_path(
        path: &Path,
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Option<ChainedAuditEntry>) {
        let outcome = Self::verify_snapshot_with_tip(path, bytes, public_key, false);
        let tip = outcome.report.valid.then_some(outcome.last_entry).flatten();
        (outcome.report, tip)
    }

    /// Verify one immutable snapshot and return the entries parsed from that
    /// same read, only when the whole snapshot verifies. Readers that index
    /// retained evidence use these entries; they never parse a second read or
    /// an unverified snapshot. An invalid snapshot yields no entries.
    pub fn verify_snapshot_entries(
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Vec<ChainedAuditEntry>) {
        let mut outcome =
            Self::verify_reader_streaming(io::Cursor::new(bytes), public_key, None, None, true);
        if outcome
            .summary
            .as_ref()
            .is_some_and(|s| s.full_event_non_genesis_anchor)
        {
            outcome.report.valid = false;
            if outcome.report.first_invalid_seq.is_none() {
                outcome.report.first_invalid_seq =
                    outcome.summary.as_ref().and_then(|s| s.first_seq);
            }
        }
        if outcome.report.valid {
            (outcome.report, outcome.collected)
        } else {
            (outcome.report, Vec::new())
        }
    }

    /// Verify one immutable snapshot against its companion `.tip` file (when
    /// present beside `path`) and return its parsed entries only when both the
    /// snapshot and high-water `.tip` check pass (`H16-02`).
    pub fn verify_snapshot_entries_at_path(
        path: &Path,
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Vec<ChainedAuditEntry>) {
        let outcome = Self::verify_snapshot_with_tip(path, bytes, public_key, true);
        if outcome.report.valid {
            (outcome.report, outcome.collected)
        } else {
            (outcome.report, Vec::new())
        }
    }

    fn verify_snapshot_with_tip(
        path: &Path,
        bytes: &[u8],
        public_key: &[u8; 32],
        collect_entries: bool,
    ) -> VerifiedStreamOutcome {
        let verifying_key = VerifyingKey::from_bytes(public_key).ok();
        let tip_result = verifying_key.as_ref().map(|vk| read_verified_tip(path, vk));
        let expected_tip = tip_result
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .and_then(Option::as_ref)
            .map(|tip| (tip.seq, tip.entry_hash.as_str()));
        let mut outcome = Self::verify_reader_streaming(
            io::Cursor::new(bytes),
            public_key,
            None,
            expected_tip,
            collect_entries,
        );
        let Some(verifying_key) = verifying_key else {
            outcome.report.valid = false;
            return outcome;
        };
        let tip = match tip_result.expect("verifying_key was Some") {
            Ok(tip) => tip,
            Err(_) => {
                outcome.report.valid = false;
                return outcome;
            }
        };
        Self::apply_tip_verification(path, &verifying_key, tip.as_ref(), false, &mut outcome);
        outcome
    }

    fn apply_tip_verification(
        path: &Path,
        verifying_key: &VerifyingKey,
        tip: Option<&ChainHighWaterTip>,
        path_missing: bool,
        outcome: &mut VerifiedStreamOutcome,
    ) -> Option<VerifiedStreamOutcome> {
        if let Some(summary) = outcome
            .summary
            .as_ref()
            .filter(|summary| summary.records_checked > 0)
        {
            if summary.full_event_non_genesis_anchor {
                let authorized = tip.is_some_and(|t| {
                    (summary.chain_id.as_deref() == Some(t.chain_id.as_str())
                        && summary.first_seq == Some(t.min_seq))
                        || tip_allows_rotated_continuation(path, summary, t, verifying_key)
                });
                if !authorized {
                    outcome.report.valid = false;
                    if outcome.report.first_invalid_seq.is_none() {
                        outcome.report.first_invalid_seq = summary.first_seq;
                    }
                }
            }
            if let Some(tip) = tip {
                let chain_matches = summary.chain_id.as_deref() == Some(tip.chain_id.as_str());
                let suffix_intact = !outcome.tip_hash_mismatch
                    && summary.last_seq.is_some_and(|last| {
                        last > tip.seq
                            || (last == tip.seq
                                && summary.last_entry_hash.as_deref()
                                    == Some(tip.entry_hash.as_str()))
                    });
                let unsigned_past_tip = summary.last_unsigned_seq.filter(|&seq| seq > tip.seq);
                let prefix_intact = summary.first_seq.is_some_and(|first| first <= tip.min_seq)
                    || tip_allows_rotated_continuation(path, summary, tip, verifying_key)
                    || tip_allows_digest_single_step_compaction(summary, tip, None);
                if !chain_matches || !suffix_intact || !prefix_intact || unsigned_past_tip.is_some()
                {
                    outcome.report.valid = false;
                    if outcome.report.first_invalid_seq.is_none() {
                        outcome.report.first_invalid_seq = if !prefix_intact {
                            Some(tip.min_seq)
                        } else if !chain_matches || !suffix_intact {
                            Some(tip.seq)
                        } else {
                            unsigned_past_tip
                        };
                    }
                } else {
                    outcome.verified_tip_anchor = true;
                }
            }
        } else if let Some(tip) = tip {
            if path_missing
                && let Some(mut rotated_outcome) =
                    find_verified_rotated_segment(path, tip, verifying_key)
            {
                rotated_outcome.verified_tip_anchor = true;
                return Some(rotated_outcome);
            }
            outcome.report.valid = false;
            if outcome.report.first_invalid_seq.is_none() {
                outcome.report.first_invalid_seq = Some(tip.seq);
            }
        }
        None
    }

    fn verify_path_streaming(
        path: &Path,
        public_key: &[u8; 32],
        checkpoint: Option<&ChainedAuditEntry>,
    ) -> VerifiedStreamOutcome {
        let verifying_key = VerifyingKey::from_bytes(public_key).ok();
        let tip_result = verifying_key.as_ref().map(|vk| read_verified_tip(path, vk));
        let expected_tip = tip_result
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .and_then(Option::as_ref)
            .map(|tip| (tip.seq, tip.entry_hash.as_str()));
        let mut path_missing = false;
        let mut outcome = match crate::sensitive_file::open_protected_file(
            path,
            crate::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            Ok(file) => Self::verify_reader_streaming(
                BufReader::new(file.into_file()),
                public_key,
                checkpoint,
                expected_tip,
                false,
            ),
            Err(error) => {
                path_missing = error.kind() == io::ErrorKind::NotFound;
                VerifiedStreamOutcome {
                    report: Self::invalid_report(),
                    summary: None,
                    last_entry: None,
                    matched_checkpoint: None,
                    collected: Vec::new(),
                    verified_tip_anchor: false,
                    tip_hash_mismatch: false,
                }
            }
        };
        let Some(verifying_key) = verifying_key else {
            outcome.report.valid = false;
            return outcome;
        };
        let tip = match tip_result.expect("verifying_key was Some") {
            Ok(tip) => tip,
            Err(_) => {
                outcome.report.valid = false;
                return outcome;
            }
        };
        if let Some(rotated) = Self::apply_tip_verification(
            path,
            &verifying_key,
            tip.as_ref(),
            path_missing,
            &mut outcome,
        ) {
            return rotated;
        }
        outcome
    }

    fn invalid_report() -> ChainVerificationReport {
        ChainVerificationReport {
            valid: false,
            first_invalid_seq: None,
            records_checked: 0,
            checkpoints_verified: 0,
            trailing_corrupt_lines: 0,
            legacy_records: 0,
        }
    }

    fn verify_reader_streaming(
        mut reader: impl BufRead,
        public_key: &[u8; 32],
        checkpoint: Option<&ChainedAuditEntry>,
        expected_tip: Option<(u64, &str)>,
        collect_entries: bool,
    ) -> VerifiedStreamOutcome {
        let verifying_key = VerifyingKey::from_bytes(public_key).ok();
        let mut report = Self::invalid_report();
        report.valid = true;
        let mut validator = StreamChainValidator::new(verifying_key);
        let mut validation_error: Option<u64> = None;
        let mut corrupt_seen = false;
        let mut corrupt_before_chain = false;
        let mut last_entry: Option<ChainedAuditEntry> = None;
        let mut matched_checkpoint: Option<ChainedAuditEntry> = None;
        let mut collected = Vec::new();
        let mut tip_hash_mismatch = false;

        loop {
            match read_bounded_line_with_meta(&mut reader, MAX_CHAIN_LINE_BYTES) {
                Ok(None) => break,
                Ok(Some((line, ended_with_newline, _))) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    if !ended_with_newline {
                        // R20-L-06: An unterminated final record is not a valid JSONL entry.
                        report.trailing_corrupt_lines =
                            report.trailing_corrupt_lines.saturating_add(1);
                        corrupt_seen = true;
                        continue;
                    }
                    match parse_chain_entry_strict(&line) {
                        Ok(entry) => {
                            if corrupt_seen {
                                corrupt_before_chain = true;
                            }
                            report.records_checked = report.records_checked.saturating_add(1);
                            if let Some((tip_seq, tip_hash)) = expected_tip
                                && entry.seq == tip_seq
                                && entry.entry_hash != tip_hash
                            {
                                tip_hash_mismatch = true;
                            }
                            if let Some(target) = checkpoint
                                && entry.chain_id == target.chain_id
                                && entry.seq == target.seq
                            {
                                matched_checkpoint = Some(entry.clone());
                            }
                            if validation_error.is_none()
                                && let Err((seq, _)) = validator.push(&entry)
                            {
                                validation_error = Some(seq);
                            }
                            if collect_entries {
                                collected.push(entry.clone());
                            }
                            last_entry = Some(entry);
                        }
                        Err(_) if serde_json::from_str::<Value>(&line).is_ok() => {
                            // Bug 6: reject arbitrary unsigned JSON anywhere in a chain file,
                            // including before genesis.
                            report.legacy_records = report.legacy_records.saturating_add(1);
                            report.valid = false;
                        }
                        Err(_) => {
                            report.trailing_corrupt_lines =
                                report.trailing_corrupt_lines.saturating_add(1);
                            corrupt_seen = true;
                        }
                    }
                }
                Err(_) => {
                    report.valid = false;
                    break;
                }
            }
        }

        if corrupt_before_chain
            || report.trailing_corrupt_lines > 0
            || verifying_key.is_none()
            || report.records_checked == 0
        {
            report.valid = false;
        }

        let summary = if let Some(seq) = validation_error {
            report.valid = false;
            report.first_invalid_seq = Some(seq);
            None
        } else {
            match validator.finish() {
                Ok(summary) => {
                    report.checkpoints_verified = summary.checkpoints_verified;
                    Some(summary)
                }
                Err((seq, _)) => {
                    report.valid = false;
                    report.first_invalid_seq = Some(seq);
                    None
                }
            }
        };

        VerifiedStreamOutcome {
            report,
            summary,
            last_entry,
            matched_checkpoint,
            collected,
            verified_tip_anchor: false,
            tip_hash_mismatch,
        }
    }
}

struct StreamChainSummary {
    chain_id: Option<String>,
    digest_only: bool,
    first_seq: Option<u64>,
    first_prev_hash: Option<String>,
    last_seq: Option<u64>,
    last_entry_hash: Option<String>,
    checkpoints_verified: u64,
    records_checked: u64,
    full_event_non_genesis_anchor: bool,
    last_unsigned_seq: Option<u64>,
}

/// O(1)-RAM streaming validator for audit chain entries. Preserves exact
/// key-mismatch vs anchor-corruption diagnostics without buffering the full log.
struct StreamChainValidator {
    verifying_key: Option<VerifyingKey>,
    chain_id: Option<String>,
    digest_only: bool,
    first_seq: Option<u64>,
    first_prev_hash: Option<String>,
    last_seq: Option<u64>,
    last_entry_hash: Option<String>,
    checkpoints_verified: u64,
    records_checked: u64,
    full_event_non_genesis_anchor: bool,
    last_unsigned_seq: Option<u64>,
    /// Set when the anchor carries a signature that did not verify under
    /// `verifying_key`; resolved once the first later signed entry is seen
    /// (or at EOF in `finish`).
    anchor_sig_failure: Option<(u64, bool)>,
}

impl StreamChainValidator {
    fn new(verifying_key: Option<VerifyingKey>) -> Self {
        Self {
            verifying_key,
            chain_id: None,
            digest_only: false,
            first_seq: None,
            first_prev_hash: None,
            last_seq: None,
            last_entry_hash: None,
            checkpoints_verified: 0,
            records_checked: 0,
            full_event_non_genesis_anchor: false,
            last_unsigned_seq: None,
            anchor_sig_failure: None,
        }
    }

    fn push(&mut self, entry: &ChainedAuditEntry) -> Result<(), (u64, String)> {
        if let Some((anchor_seq, is_genesis)) = self.anchor_sig_failure {
            self.records_checked = self.records_checked.saturating_add(1);
            if let Some(signature) = entry.checkpoint_sig.as_deref() {
                if checkpoint_signature_valid(entry, signature, self.verifying_key.as_ref()) {
                    let message = if is_genesis {
                        "genesis entry lacks a valid signed anchor"
                    } else {
                        "trimmed chain lacks a valid signed anchor"
                    };
                    return Err((anchor_seq, message.into()));
                }
                return Err((anchor_seq, CHAIN_KEY_MISMATCH_MARKER.into()));
            }
            return Ok(());
        }

        if self.records_checked == 0 {
            if entry.chain_id.is_empty() {
                return Err((entry.seq, "chain_id changed".into()));
            }
            self.chain_id = Some(entry.chain_id.clone());
            self.digest_only = entry.event.is_null();
            self.first_seq = Some(entry.seq);
            self.first_prev_hash = Some(entry.prev_hash.clone());
            if entry.prev_hash == "genesis" {
                if entry.seq != 1 {
                    return Err((entry.seq, "genesis entry must have sequence 1".into()));
                }
                match entry.checkpoint_sig.as_deref() {
                    None => {
                        return Err((
                            entry.seq,
                            "genesis entry lacks a valid signed anchor".into(),
                        ));
                    }
                    Some(signature)
                        if !checkpoint_signature_valid(
                            entry,
                            signature,
                            self.verifying_key.as_ref(),
                        ) =>
                    {
                        self.anchor_sig_failure = Some((entry.seq, true));
                        self.records_checked = 1;
                        return Ok(());
                    }
                    Some(_) => {}
                }
            } else {
                if !entry.event.is_null() {
                    self.full_event_non_genesis_anchor = true;
                }
                match entry.checkpoint_sig.as_deref() {
                    None => {
                        return Err((
                            entry.seq,
                            "trimmed chain lacks a valid signed anchor".into(),
                        ));
                    }
                    Some(signature)
                        if !checkpoint_signature_valid(
                            entry,
                            signature,
                            self.verifying_key.as_ref(),
                        ) =>
                    {
                        self.anchor_sig_failure = Some((entry.seq, false));
                        self.records_checked = 1;
                        return Ok(());
                    }
                    Some(_) => {}
                }
            }
        } else {
            if entry.chain_id.is_empty()
                || self.chain_id.as_deref() != Some(entry.chain_id.as_str())
            {
                return Err((entry.seq, "chain_id changed".into()));
            }
            if entry.event.is_null() != self.digest_only {
                return Err((entry.seq, "audit chain contains mixed record modes".into()));
            }
            let expected_seq = self.last_seq.unwrap_or(0).saturating_add(1);
            if entry.seq != expected_seq {
                return Err((entry.seq, "sequence gap".into()));
            }
            if self.last_entry_hash.as_deref() != Some(entry.prev_hash.as_str()) {
                return Err((entry.seq, "predecessor hash mismatch".into()));
            }
        }

        if self.digest_only && entry.checkpoint_sig.is_none() {
            return Err((
                entry.seq,
                "digest-only entry lacks a required checkpoint signature".into(),
            ));
        }
        if !entry_is_valid(entry) {
            return Err((entry.seq, "entry hash mismatch".into()));
        }
        if let Some(signature) = &entry.checkpoint_sig {
            if !checkpoint_signature_valid(entry, signature, self.verifying_key.as_ref()) {
                return Err((entry.seq, "checkpoint signature mismatch".into()));
            }
            self.checkpoints_verified = self.checkpoints_verified.saturating_add(1);
        } else {
            self.last_unsigned_seq = Some(entry.seq);
        }
        self.last_seq = Some(entry.seq);
        self.last_entry_hash = Some(entry.entry_hash.clone());
        self.records_checked = self.records_checked.saturating_add(1);
        Ok(())
    }

    fn finish(self) -> Result<StreamChainSummary, (u64, String)> {
        if let Some((anchor_seq, _)) = self.anchor_sig_failure {
            return Err((anchor_seq, CHAIN_KEY_MISMATCH_UNPROVEN_MARKER.into()));
        }
        Ok(StreamChainSummary {
            chain_id: self.chain_id,
            digest_only: self.digest_only,
            first_seq: self.first_seq,
            first_prev_hash: self.first_prev_hash,
            last_seq: self.last_seq,
            last_entry_hash: self.last_entry_hash,
            checkpoints_verified: self.checkpoints_verified,
            records_checked: self.records_checked,
            full_event_non_genesis_anchor: self.full_event_non_genesis_anchor,
            last_unsigned_seq: self.last_unsigned_seq,
        })
    }
}

fn entry_is_valid(entry: &ChainedAuditEntry) -> bool {
    if entry.event.is_null() {
        if !is_hex_digest(&entry.event_hash) {
            return false;
        }
    } else {
        if entry.event_hash != hash_string(&canonical_json(&entry.event)) {
            return false;
        }
        // A full-event envelope that also exposes a lookup ID must expose its
        // own body's ID; a mismatch would let a reader associate the wrong row.
        if entry.event_id.is_some() && entry.event_id != chain_event_id(&entry.event) {
            return false;
        }
    }
    entry.entry_hash == hash_string(&entry.canonical_entry_string())
}

fn checkpoint_signature_valid(
    entry: &ChainedAuditEntry,
    sig_hex: &str,
    verifying_key: Option<&VerifyingKey>,
) -> bool {
    let Some(verifying_key) = verifying_key else {
        return false;
    };
    let Some(sig_bytes) = hex_decode_64(sig_hex) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify(entry.checkpoint_payload().as_bytes(), &sig)
        .is_ok()
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn canonical_json(value: &Value) -> String {
    // Deep-sort by key: hashing must be order-independent regardless of the
    // underlying Map implementation (BTreeMap vs preserve_order IndexMap).
    let mut out = String::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(
                    &serde_json::to_string(key).expect("serializing String should not fail"),
                );
                out.push(':');
                write_canonical_json(&map[*key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        other => out.push_str(
            &serde_json::to_string(other).expect("serializing serde_json::Value should not fail"),
        ),
    }
}

fn hash_string(input: &str) -> String {
    hex_encode(&Sha256::digest(input.as_bytes()))
}

/// The digest an evidence entry stores in `event_hash`: lowercase hex SHA-256
/// of the event's canonical JSON (keys deep-sorted, array order kept, scalars
/// spelled by serde_json, no whitespace). This is the project's canonical
/// form, not RFC 8785. Readers that compare a stored row with evidence use
/// this helper instead of a second implementation.
pub fn canonical_event_digest(event: &Value) -> String {
    hash_string(&canonical_json(event))
}

/// The lookup ID an evidence envelope binds for `event`: its top-level
/// `event_id` string in canonical lowercase hyphenated form. Anything else
/// (absent, not a string, another spelling, the nil UUID) yields `None`, and
/// the envelope keeps its legacy six-field form.
pub fn chain_event_id(event: &Value) -> Option<Uuid> {
    let text = event.get("event_id")?.as_str()?;
    let id = Uuid::parse_str(text).ok()?;
    (!id.is_nil() && id.to_string() == text).then_some(id)
}

/// Why a stored row cannot be compared with signed evidence. Variants carry
/// no row content, so they are safe in logs, errors and UI reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawEventRowError {
    /// The row is larger than the caller's byte bound.
    TooLarge,
    /// Not JSON, nested past the parser's recursion limit, or trailing bytes.
    Malformed,
    /// An object repeats a key, so its meaning would depend on the parser.
    DuplicateKey,
    /// The top-level value is not a JSON object.
    NotObject,
}

/// The comparison facts of one stored row, taken from its raw bytes before any
/// typed projection or display redaction. Holds no row content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEventDigest {
    /// The row's own lookup ID under [`chain_event_id`] rules.
    pub event_id: Option<Uuid>,
    /// [`canonical_event_digest`] of the parsed row.
    pub digest: String,
}

fn parse_chain_entry_strict(line: &str) -> Result<ChainedAuditEntry, serde_json::Error> {
    let entry: ChainedAuditEntry = serde_json::from_str(line)?;
    let _: NoDuplicateKeys = serde_json::from_str(line)?;
    Ok(entry)
}

fn parse_tip_strict(bytes: &[u8]) -> Result<ChainHighWaterTip, serde_json::Error> {
    let tip: ChainHighWaterTip = serde_json::from_slice(bytes)?;
    let _: NoDuplicateKeys = serde_json::from_slice(bytes)?;
    Ok(tip)
}

/// Parse one stored JSON row strictly and return the parsed value with its
/// comparison facts. Rows over `max_bytes`, malformed rows, rows with a
/// repeated object key and non-object rows are rejected, never guessed.
/// Callers display a projection of the returned value and drop it promptly;
/// the digest is computed here so typed deserialization (which drops unknown
/// fields and inserts defaults) and current redaction cannot change it.
pub fn parse_raw_event_row(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(Value, RawEventDigest), RawEventRowError> {
    if bytes.len() > max_bytes {
        return Err(RawEventRowError::TooLarge);
    }
    // Parse with the ordinary Value deserializer so numbers keep the exact
    // representation the writer hashed, then run a structure-only pass over
    // the same bytes; it fails only on a repeated key.
    let value: Value = serde_json::from_slice(bytes).map_err(|_| RawEventRowError::Malformed)?;
    serde_json::from_slice::<NoDuplicateKeys>(bytes).map_err(|_| RawEventRowError::DuplicateKey)?;
    if !value.is_object() {
        return Err(RawEventRowError::NotObject);
    }
    let facts = RawEventDigest {
        event_id: chain_event_id(&value),
        digest: canonical_event_digest(&value),
    };
    Ok((value, facts))
}

/// Structure-only JSON walk that rejects a repeated key in any object. It
/// keeps no values, so it is independent of serde_json's number features.
struct NoDuplicateKeys;

impl<'de> Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDuplicateKeysVisitor)
    }
}

struct NoDuplicateKeysVisitor;

impl<'de> serde::de::Visitor<'de> for NoDuplicateKeysVisitor {
    type Value = NoDuplicateKeys;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        NoDuplicateKeys::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq.next_element::<NoDuplicateKeys>()?.is_some() {}
        Ok(NoDuplicateKeys)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            map.next_value::<NoDuplicateKeys>()?;
        }
        Ok(NoDuplicateKeys)
    }
}

fn is_hex_digest(input: &str) -> bool {
    input.len() == 64 && input.as_bytes().iter().all(|byte| byte.is_ascii_hexdigit())
}

fn unix_timestamp_string() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().to_string())
        .unwrap_or_else(|_| "0".into())
}

fn new_chain_id() -> String {
    format!("chain-{}", unix_timestamp_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_64(hex: &str) -> Option<[u8; 64]> {
    if hex.len() != 128 {
        return None;
    }
    let mut bytes = [0_u8; 64];
    for (idx, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(chunk[0])?;
        let low = hex_nibble(chunk[1])?;
        bytes[idx] = (high << 4) | low;
    }
    Some(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod initialization_tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn output_leakage_audit_chain_loading_is_single_flight_and_isolated_per_path() {
        let directory = crate::sensitive_file::private_test_tempdir().unwrap();
        let slow_path = directory.path().join("slow.jsonl");
        let fast_path = directory.path().join("fast.jsonl");
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let (entered, arrival) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let first_path = slow_path.clone();
        let first_key = key.clone();
        let slow = std::thread::spawn(move || {
            AuditChainWriter::new_with_loader(
                &first_path,
                1,
                &first_key,
                AuditChainRecordMode::FullEvent,
                None,
                |canonical| {
                    entered.send(()).unwrap();
                    gate.recv().unwrap();
                    load_state(
                        canonical,
                        1,
                        first_key.clone(),
                        AuditChainRecordMode::FullEvent,
                        None,
                    )
                },
            )
            .unwrap()
        });
        arrival.recv_timeout(Duration::from_secs(5)).unwrap();
        let second_path = slow_path.clone();
        let second_key = key.clone();
        let same =
            std::thread::spawn(move || AuditChainWriter::new(&second_path, 1, second_key).unwrap());
        let (ready, completion) = mpsc::channel();
        let fast_key = key.clone();
        let fast = std::thread::spawn(move || {
            let writer = AuditChainWriter::new(&fast_path, 1, fast_key).unwrap();
            ready.send(()).unwrap();
            writer
        });
        let independent = completion.recv_timeout(Duration::from_secs(1));
        release.send(()).unwrap();
        let first = slow.join().unwrap();
        let second = same.join().unwrap();
        let _fast = fast.join().unwrap();
        independent.expect("unrelated chain waited for held history loading");
        assert!(Arc::ptr_eq(&first.state, &second.state));
        let one = first.append(&serde_json::json!({"id":1})).unwrap();
        let two = second.append(&serde_json::json!({"id":2})).unwrap();
        assert_eq!(two.seq, one.seq + 1);
        assert_eq!(two.prev_hash, one.entry_hash);
        drop(first);
        drop(second);
        // Registration must not reset or retain stale state after the final
        // handle is gone; reopening verifies the actual persisted history.
        let reopened = AuditChainWriter::new(&slow_path, 1, key).unwrap();
        let three = reopened.append(&serde_json::json!({"id":3})).unwrap();
        assert_eq!(three.seq, two.seq + 1);
        assert_eq!(three.prev_hash, two.entry_hash);
    }

    #[test]
    fn pre_enforced_outcome_events_keep_their_chain_digest() {
        // Evidence written before `enforced_outcome` existed must still match
        // the same event after it is read back into the current AuditEvent.
        // The previous binary serialized every non-optional field; an event
        // with `enforced_outcome: None` serializes to exactly that object.
        let old = serde_json::to_value(crate::types::AuditEvent {
            timestamp: "2026-09-30T20:33:10.614927588+00:00".into(),
            session_id: "s".into(),
            provider: "hook:claude-code".into(),
            model: "hook:claude-code".into(),
            tool_name: "Bash".into(),
            tool_args_redacted: serde_json::json!({"command": "echo hi"}),
            heuristic_result: "flag:fixture".into(),
            final_action: "Ask".into(),
            risk_level: "medium".into(),
            latency_ms: 3,
            ..Default::default()
        })
        .unwrap();
        assert!(old.get("enforced_outcome").is_none());
        let entry = ChainedAuditEntry::from_parts_for_test(
            1,
            "chain".into(),
            "0".repeat(64),
            "2026-09-30T20:33:10Z".into(),
            old.clone(),
            None,
        );
        let event: crate::types::AuditEvent = serde_json::from_value(old).unwrap();
        assert!(entry.matches_event(&event));
        assert!(!entry.canonical_entry_string().contains("enforced_outcome"));

        let marked = crate::types::AuditEvent {
            enforced_outcome: Some(crate::types::EnforcedOutcome::BlockedApprovalsOff),
            ..event
        };
        assert!(!entry.matches_event(&marked));
    }

    #[test]
    fn pre_user04_events_keep_their_chain_digest() {
        // Evidence written before `client_identity` existed must still match
        // the same event read back into the current AuditEvent; a row stamped
        // with an identity hashes it, so the identity cannot be swapped later.
        let old = serde_json::to_value(crate::types::AuditEvent {
            timestamp: "2026-10-11T20:33:10.614927588+00:00".into(),
            session_id: "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b".into(),
            provider: "hook:claude-code".into(),
            model: "hook:claude-code".into(),
            tool_name: "Bash".into(),
            tool_args_redacted: serde_json::json!({"command": "echo mw-u04"}),
            heuristic_result: "none".into(),
            final_action: "Allow".into(),
            risk_level: "low".into(),
            wire_format: "hook".into(),
            call_id: Some("toolu_01".into()),
            ..Default::default()
        })
        .unwrap();
        assert!(old.get("client_identity").is_none());
        let entry = ChainedAuditEntry::from_parts_for_test(
            1,
            "chain".into(),
            "0".repeat(64),
            "2026-10-11T20:33:10Z".into(),
            old.clone(),
            None,
        );
        let event: crate::types::AuditEvent = serde_json::from_value(old.clone()).unwrap();
        assert!(entry.matches_event(&event));
        assert!(!entry.canonical_entry_string().contains("client_identity"));

        let mut stamped_value = old;
        stamped_value["client_identity"] = serde_json::json!({
            "client": "claude-code",
            "cwd": "/var/tmp/mw-u04/alpha",
            "host": "laptop-b",
            "source": "hook"
        });
        let stamped: crate::types::AuditEvent = serde_json::from_value(stamped_value).unwrap();
        assert!(
            !entry.matches_event(&stamped),
            "an identity added afterwards must not match the old digest"
        );
        let stamped_entry = ChainedAuditEntry::from_parts_for_test(
            2,
            "chain".into(),
            "0".repeat(64),
            "2026-10-11T20:33:11Z".into(),
            serde_json::to_value(&stamped).unwrap(),
            None,
        );
        assert!(stamped_entry.matches_event(&stamped));
        assert!(stamped_entry.canonical_entry_string().contains("laptop-b"));
        assert!(!stamped_entry.matches_event(&event));
    }
}

#[cfg(test)]
mod digest_identity_tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[41u8; 32])
    }

    fn audit_event(id: u128, tool: &str) -> crate::types::AuditEvent {
        crate::types::AuditEvent {
            event_id: Uuid::from_u128(id),
            timestamp: "2026-10-14T00:00:00Z".into(),
            session_id: "inline-digest-identity".into(),
            tool_name: tool.into(),
            tool_args_redacted: serde_json::json!({"command": "echo inline"}),
            final_action: "Allow".into(),
            heuristic_result: "allow".into(),
            ..Default::default()
        }
    }

    fn rows(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn absent_event_id_keeps_the_six_field_canonical_envelope() {
        let legacy = ChainedAuditEntry::from_parts_for_test(
            1,
            "chain".into(),
            "genesis".into(),
            "1".into(),
            Value::Null,
            None,
        );
        assert!(legacy.event_id.is_none());
        let canonical: Value = serde_json::from_str(&legacy.canonical_entry_string()).unwrap();
        assert_eq!(canonical.as_object().unwrap().len(), 6);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("event_id")
                .is_none(),
            "an absent ID is omitted, never written as null"
        );
        let mut bound = legacy.clone();
        bound.event_id = Some(Uuid::from_u128(7));
        let canonical: Value = serde_json::from_str(&bound.canonical_entry_string()).unwrap();
        assert_eq!(
            canonical["event_id"],
            Value::String(Uuid::from_u128(7).to_string())
        );
        assert_ne!(
            legacy.canonical_entry_string(),
            bound.canonical_entry_string()
        );
    }

    #[test]
    fn only_canonical_non_nil_uuid_strings_become_lookup_ids() {
        let id = Uuid::from_u128(0x0123_4567_89ab_4cde_8f01_2345_6789_abcd);
        assert_eq!(
            chain_event_id(&serde_json::json!({"event_id": id.to_string()})),
            Some(id)
        );
        for value in [
            serde_json::json!({}),
            serde_json::json!({"event_id": null}),
            serde_json::json!({"event_id": 7}),
            serde_json::json!({"event_id": id.to_string().to_uppercase()}),
            serde_json::json!({"event_id": id.simple().to_string()}),
            serde_json::json!({"event_id": Uuid::nil().to_string()}),
            serde_json::json!({"nested": {"event_id": id.to_string()}}),
        ] {
            assert_eq!(chain_event_id(&value), None, "{value}");
        }
    }

    #[test]
    fn digest_only_writer_binds_audit_event_ids_and_full_event_writer_does_not() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let event = audit_event(11, "inline-a");
        let digest =
            AuditChainWriter::new_digest_only(&dir.path().join("baseline.jsonl"), key()).unwrap();
        let entry = digest.append(&event).unwrap();
        assert_eq!(entry.event_id, Some(event.event_id));
        assert!(entry.event.is_null());
        assert!(entry.matches_event(&event));
        let full = AuditChainWriter::new(&dir.path().join("history.jsonl"), 1, key()).unwrap();
        let entry = full.append(&event).unwrap();
        assert_eq!(entry.event_id, None, "the full body already carries the ID");
        assert!(!entry.event.is_null());
        let generic = digest
            .append(&serde_json::json!({"fixture": "no-id"}))
            .unwrap();
        assert_eq!(
            generic.event_id, None,
            "events without an ID stay legacy-form"
        );
    }

    #[test]
    fn full_event_entry_must_expose_its_own_body_id() {
        let event = serde_json::to_value(audit_event(21, "inline-b")).unwrap();
        let mut entry = ChainedAuditEntry::from_parts_for_test(
            1,
            "chain".into(),
            "genesis".into(),
            "1".into(),
            event.clone(),
            None,
        );
        assert!(entry_is_valid(&entry));
        entry.event_id = chain_event_id(&event);
        entry.entry_hash = hash_string(&entry.canonical_entry_string());
        assert!(entry_is_valid(&entry), "a matching exposed ID is valid");
        entry.event_id = Some(Uuid::from_u128(22));
        entry.entry_hash = hash_string(&entry.canonical_entry_string());
        assert!(
            !entry_is_valid(&entry),
            "an exposed ID must equal the body ID"
        );
    }

    #[test]
    fn changed_or_stripped_lookup_id_fails_even_with_a_recomputed_entry_hash() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("baseline.jsonl");
        let writer = AuditChainWriter::new_digest_only(&path, key()).unwrap();
        writer.append(&audit_event(31, "inline-c")).unwrap();
        drop(writer);
        let line = rows(&path).remove(0);
        let public = key().verifying_key().to_bytes();
        assert!(
            ChainVerifier::verify_snapshot(format!("{line}\n").as_bytes(), &public)
                .0
                .valid
        );
        for replacement in [Some(Uuid::from_u128(32)), None] {
            let mut forged: ChainedAuditEntry = serde_json::from_str(&line).unwrap();
            forged.event_id = replacement;
            // Only the public entry hash is recomputed; the signature is kept.
            forged.entry_hash = hash_string(&forged.canonical_entry_string());
            let mut bytes = serde_json::to_vec(&forged).unwrap();
            bytes.push(b'\n');
            let (report, tip) = ChainVerifier::verify_snapshot(&bytes, &public);
            assert!(!report.valid, "{replacement:?}");
            assert!(tip.is_none());
        }
    }

    #[test]
    fn mixed_legacy_and_bound_entries_survive_rotation_and_reopen() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("baseline.jsonl");
        {
            // Legacy-form records: events without a canonical UUID.
            let writer = AuditChainWriter::new_bounded_digest_only(&path, key(), 4).unwrap();
            writer
                .append(&serde_json::json!({"fixture": "legacy-1"}))
                .unwrap();
            writer
                .append(&serde_json::json!({"fixture": "legacy-2"}))
                .unwrap();
        }
        let legacy = rows(&path);
        for index in 0..6u128 {
            // Reopen for every append: persisted sequence, key and mode recovery.
            // Two-segment compaction fires once retained entries reach 2 * limit (8),
            // compacting back down to the newest 4 entries [5..=8].
            let writer = AuditChainWriter::new_bounded_digest_only(&path, key(), 4).unwrap();
            writer.append(&audit_event(41 + index, "inline-d")).unwrap();
        }
        let retained = rows(&path);
        assert_eq!(retained.len(), 4);
        assert_eq!(legacy.len(), 2);
        let entries: Vec<ChainedAuditEntry> = retained
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            vec![5, 6, 7, 8]
        );
        for (offset, entry) in (2u128..).zip(&entries) {
            assert_eq!(entry.event_id, Some(Uuid::from_u128(41 + offset)));
            assert!(entry.event.is_null());
        }
        let bytes = fs::read(&path).unwrap();
        let (report, verified) =
            ChainVerifier::verify_snapshot_entries(&bytes, &key().verifying_key().to_bytes());
        assert!(report.valid);
        assert_eq!(report.checkpoints_verified, 4);
        assert_eq!(verified, entries);
    }

    #[test]
    fn invalid_snapshot_yields_no_index_entries() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("baseline.jsonl");
        let writer = AuditChainWriter::new_digest_only(&path, key()).unwrap();
        writer.append(&audit_event(61, "inline-f")).unwrap();
        writer.append(&audit_event(62, "inline-f")).unwrap();
        drop(writer);
        let mut lines = rows(&path);
        let mut second: Value = serde_json::from_str(&lines[1]).unwrap();
        second["event_hash"] = Value::String("00".repeat(32));
        lines[1] = serde_json::to_string(&second).unwrap();
        let bytes = (lines.join("\n") + "\n").into_bytes();
        let (report, entries) =
            ChainVerifier::verify_snapshot_entries(&bytes, &key().verifying_key().to_bytes());
        assert!(!report.valid);
        assert!(
            entries.is_empty(),
            "no reference may come from invalid evidence"
        );
    }

    #[test]
    fn canonical_digest_ignores_whitespace_and_key_order_only() {
        let compact = br#"{"b":1,"a":{"y":[1,2],"x":"v"}}"#;
        let spaced = b"{ \"a\" : { \"x\" : \"v\", \"y\" : [ 1, 2 ] }, \"b\" : 1 }\n";
        let (_, left) = parse_raw_event_row(compact, 1024).unwrap();
        let (_, right) = parse_raw_event_row(spaced, 1024).unwrap();
        assert_eq!(left.digest, right.digest);
        let changed: [&[u8]; 4] = [
            br#"{"b":1,"a":{"y":[2,1],"x":"v"}}"#,
            br#"{"b":1,"a":{"y":[1,2],"x":"v"},"c":null}"#,
            br#"{"b":1,"a":{"y":[1,2]}}"#,
            br#"{"b":"1","a":{"y":[1,2],"x":"v"}}"#,
        ];
        for row in changed {
            assert_ne!(
                parse_raw_event_row(row, 1024).unwrap().1.digest,
                left.digest,
                "{}",
                String::from_utf8_lossy(row)
            );
        }
    }

    #[test]
    fn raw_rows_are_strict_about_duplicates_size_shape_and_trailing_bytes() {
        let cases: [(&[u8], RawEventRowError); 7] = [
            (br#"{"a":1,"a":2}"#, RawEventRowError::DuplicateKey),
            (br#"{"a":{"b":1,"b":1}}"#, RawEventRowError::DuplicateKey),
            (br#"[{"a":1,"a":1}]"#, RawEventRowError::DuplicateKey),
            (br#"{"a":1} {"b":2}"#, RawEventRowError::Malformed),
            (b"{\"a\":", RawEventRowError::Malformed),
            (b"", RawEventRowError::Malformed),
            (b"[1,2]", RawEventRowError::NotObject),
        ];
        for (row, expected) in cases {
            assert_eq!(
                parse_raw_event_row(row, 1024).unwrap_err(),
                expected,
                "{}",
                String::from_utf8_lossy(row)
            );
        }
        assert_eq!(
            parse_raw_event_row(br#"{"a":1}"#, 6).unwrap_err(),
            RawEventRowError::TooLarge
        );
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(200), "]".repeat(200));
        assert_eq!(
            parse_raw_event_row(deep.as_bytes(), 1 << 20).unwrap_err(),
            RawEventRowError::Malformed
        );
    }

    #[test]
    fn stored_audit_row_digest_matches_the_signed_digest_until_a_raw_field_changes() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let event = audit_event(51, "inline-e");
        let writer =
            AuditChainWriter::new_digest_only(&dir.path().join("baseline.jsonl"), key()).unwrap();
        let entry = writer.append(&event).unwrap();
        let line = serde_json::to_string(&event).unwrap() + "\n";
        let (_, facts) = parse_raw_event_row(line.as_bytes(), 1 << 20).unwrap();
        assert_eq!(facts.event_id, Some(event.event_id));
        assert_eq!(facts.digest, entry.event_hash);
        let mut extra: Value = serde_json::from_str(&line).unwrap();
        extra["unknown_fixture_field"] = Value::String("changed".into());
        let changed_line = serde_json::to_string(&extra).unwrap();
        let (_, changed) = parse_raw_event_row(changed_line.as_bytes(), 1 << 20).unwrap();
        assert_eq!(changed.event_id, facts.event_id);
        assert_ne!(changed.digest, entry.event_hash);
        // The typed projection silently drops the unknown field; the raw
        // digest above is what keeps the change visible.
        let typed: crate::types::AuditEvent = serde_json::from_value(extra).unwrap();
        assert!(entry.matches_event(&typed));
    }

    /// Row 44b, mixed versions (review #5161): a row written before
    /// `route_canonical` existed serialises byte-identically on this binary,
    /// so its signed digest holds; a new row that carries the field ties to
    /// its signed digest through the stored JSON, which is what an older
    /// reader checks (its typed view would just drop the field).
    #[test]
    fn route_canonical_keeps_old_rows_identical_and_new_rows_verifiable() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let writer =
            AuditChainWriter::new_digest_only(&dir.path().join("mixed.jsonl"), key()).unwrap();

        let old = audit_event(61, "pre-change-row");
        let old_line = serde_json::to_string(&old).unwrap();
        assert!(!old_line.contains("route_canonical"));
        let old_entry = writer.append(&old).unwrap();
        let reread: crate::types::AuditEvent = serde_json::from_str(&old_line).unwrap();
        assert_eq!(serde_json::to_string(&reread).unwrap(), old_line);
        let (_, old_facts) = parse_raw_event_row(old_line.as_bytes(), 1 << 20).unwrap();
        assert_eq!(old_facts.digest, old_entry.event_hash);

        let mut new = audit_event(62, "new-row");
        new.route_canonical = "surveyor".to_string();
        let new_entry = writer.append(&new).unwrap();
        let new_line = serde_json::to_string(&new).unwrap();
        assert!(new_line.contains(r#""route_canonical":"surveyor""#));
        let (_, new_facts) = parse_raw_event_row(new_line.as_bytes(), 1 << 20).unwrap();
        assert_eq!(new_facts.digest, new_entry.event_hash);
        assert_ne!(new_facts.digest, old_facts.digest);
    }
}

#[cfg(test)]
mod cross_process_tests {
    //! Another process sharing the chain file is modelled by a second writer
    //! that bypasses this process's registry, as a separate process would.
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[57u8; 32])
    }

    fn other_process_writer(
        path: &Path,
        mode: AuditChainRecordMode,
        max_entries: Option<usize>,
    ) -> AuditChainWriter {
        let canonical = canonical_chain_path(path).unwrap();
        let state = {
            let _lock = lock_chain_file(&canonical).unwrap();
            load_state(canonical, 3, key(), mode, max_entries).unwrap()
        };
        AuditChainWriter {
            state: Arc::new(Mutex::new(state)),
            _registration: Arc::new(ChainRegistration {
                writer: Mutex::new(Weak::new()),
            }),
        }
    }

    fn verify(path: &Path) -> (ChainVerificationReport, Option<u64>) {
        let bytes = fs::read(path).unwrap();
        let (report, tip) =
            ChainVerifier::verify_snapshot(&bytes, &key().verifying_key().to_bytes());
        (report, tip.map(|entry| entry.seq))
    }

    #[test]
    fn interleaved_writers_continue_each_others_tail() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new(&path, 3, key()).unwrap();
        let b = other_process_writer(&path, AuditChainRecordMode::FullEvent, None);
        for (step, writer) in [&a, &b, &a, &a, &b, &b, &a].into_iter().enumerate() {
            let entry = writer.append(&serde_json::json!({"step": step})).unwrap();
            assert_eq!(entry.seq, step as u64 + 1, "step {step}");
        }
        let (report, tip) = verify(&path);
        assert!(report.valid, "{report:?}");
        assert_eq!((report.records_checked, tip), (7, Some(7)));
        assert!(
            chain_lock_path(&path).is_file(),
            "the lock file sits beside the chain"
        );
    }

    #[test]
    fn appends_continue_without_rereading_the_whole_chain() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new(&path, 3, key()).unwrap();
        let b = other_process_writer(&path, AuditChainRecordMode::FullEvent, None);
        for (step, writer) in [&a, &a, &b, &a, &b, &b, &a].into_iter().enumerate() {
            writer.append(&serde_json::json!({"step": step})).unwrap();
        }
        let reloads = |writer: &AuditChainWriter| writer.state.lock().unwrap().full_reloads;
        assert_eq!(
            (reloads(&a), reloads(&b)),
            (0, 0),
            "own appends use the fast path and another writer's appends are adopted, never a full re-read"
        );
        assert!(verify(&path).0.valid);
    }

    #[test]
    fn interleaved_bounded_writers_keep_one_window() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new_bounded_digest_only(&path, key(), 3).unwrap();
        let b = other_process_writer(&path, AuditChainRecordMode::DigestOnly, Some(3));
        for (step, writer) in [&a, &b, &b, &a, &b, &a, &a, &b].into_iter().enumerate() {
            let entry = writer.append(&serde_json::json!({"step": step})).unwrap();
            assert_eq!(entry.seq, step as u64 + 1, "step {step}");
        }
        let (report, tip) = verify(&path);
        assert!(report.valid, "{report:?}");
        // Two-segment rotating bound (limit=3, compacts at 2*limit=6 back to 3):
        // after 8 appends (6 compacted -> 3, +2 = 5), retained count is in [3, 6).
        assert!(
            (3..6).contains(&report.records_checked),
            "records_checked={} out of 2-segment window [3, 6): {report:?}",
            report.records_checked
        );
        assert_eq!(tip, Some(8));
    }

    #[test]
    fn an_appended_line_that_does_not_continue_the_chain_is_refused() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new(&path, 3, key()).unwrap();
        let first = a.append(&serde_json::json!({"n": 1})).unwrap();
        // A forged second record: right sequence, wrong predecessor.
        let mut forged = ChainedAuditEntry::from_parts(
            2,
            first.chain_id.clone(),
            "0".repeat(64),
            "1".into(),
            serde_json::json!({"n": "forged"}),
            None,
        );
        forged.event_hash = hash_string(&canonical_json(&forged.event));
        forged.entry_hash = hash_string(&forged.canonical_entry_string());
        append_entry(&path, &forged).unwrap();
        let before = fs::read(&path).unwrap();
        let error = a.append(&serde_json::json!({"n": 3})).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert_eq!(
            fs::read(&path).unwrap(),
            before,
            "nothing appended after a refused tail"
        );
    }

    #[test]
    fn unauthorized_head_trim_without_tip_update_is_rejected_and_authorized_compaction_continues() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new_bounded_digest_only(&path, key(), 4).unwrap();
        for n in 0..4 {
            a.append(&serde_json::json!({"n": n})).unwrap();
        }
        // An external process tampering with the head without updating the signed
        // high-water tip must be detected and refused (Antinomy #012 Bug 6).
        let text = fs::read_to_string(&path).unwrap();
        let kept: Vec<&str> = text.lines().skip(2).collect();
        crate::sensitive_file::write_protected_file_sync(
            &path,
            format!("{}\n", kept.join("\n")).as_bytes(),
        )
        .unwrap();
        assert!(
            !ChainVerifier::verify(&path, &key().verifying_key().to_bytes()).valid,
            "unauthorized prefix truncation must fail verification"
        );
        let err = a.append(&serde_json::json!({"n": 4})).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");

        // By contrast, a legitimate bounded compaction by another writer updates
        // the signed tip and lets `a` continue cleanly.
        let path2 = dir.path().join("audit_chain_evidence_compacted.jsonl");
        let w1 = AuditChainWriter::new_bounded_digest_only(&path2, key(), 2).unwrap();
        let w2 = other_process_writer(&path2, AuditChainRecordMode::DigestOnly, Some(2));
        for n in 0..4 {
            w2.append(&serde_json::json!({"n": n})).unwrap();
        }
        let entry = w1.append(&serde_json::json!({"n": 4})).unwrap();
        assert_eq!(entry.seq, 5);
        assert!(ChainVerifier::verify(&path2, &key().verifying_key().to_bytes()).valid);
    }

    #[test]
    fn r20_l06_unterminated_final_record_is_rejected_and_quarantined() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_unterm.jsonl");
        let w = AuditChainWriter::new(&path, 1, key()).unwrap();
        w.append(&serde_json::json!({"n": 1})).unwrap();
        w.append(&serde_json::json!({"n": 2})).unwrap();
        drop(w);

        // Append an untipped unterminated tail after the committed tip record.
        let mut with_tail = fs::read(&path).unwrap();
        with_tail.extend_from_slice(br#"{"seq":99,"corrupt_unterminated":true}"#);
        crate::sensitive_file::write_protected_file_sync(&path, &with_tail).unwrap();

        // Streaming verifier must reject the unterminated trailing record.
        let report = ChainVerifier::verify(&path, &key().verifying_key().to_bytes());
        assert!(!report.valid);
        assert_eq!(report.trailing_corrupt_lines, 1);

        // Re-opening quarantines the untipped unterminated tail cleanly so the
        // next append never concatenates `}{...`.
        let w2 = AuditChainWriter::new(&path, 1, key()).unwrap();
        let e3 = w2.append(&serde_json::json!({"n": 3})).unwrap();
        assert_eq!(e3.seq, 3);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("}{"), "must not glue JSON lines: {text}");
        let report2 = ChainVerifier::verify(&path, &key().verifying_key().to_bytes());
        assert!(report2.valid);
        drop(w2);

        // Stripping the newline from the already-tipped final signed record
        // must fail verification AND refuse writer reopen (no silent rollback).
        let mut bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.pop(), Some(b'\n'));
        crate::sensitive_file::write_protected_file_sync(&path, &bytes).unwrap();
        let report3 = ChainVerifier::verify(&path, &key().verifying_key().to_bytes());
        assert!(!report3.valid);
        assert_eq!(report3.trailing_corrupt_lines, 1);
        let err = AuditChainWriter::new(&path, 1, key())
            .err()
            .expect("must refuse rolling back a signed high-water tip record");
        assert!(
            err.to_string().contains("suffix truncation"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_chain_that_moved_backwards_under_the_writer_is_refused() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let a = AuditChainWriter::new(&path, 3, key()).unwrap();
        for n in 0..3 {
            a.append(&serde_json::json!({"n": n})).unwrap();
        }
        let first_line = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_owned();
        crate::sensitive_file::write_protected_file_sync(
            &path,
            format!("{first_line}\n").as_bytes(),
        )
        .unwrap();
        let error = a.append(&serde_json::json!({"n": 4})).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("suffix truncation")
                || message.contains("no longer continues this writer's chain"),
            "{error}"
        );
        assert_eq!(a.compaction_rewrites_for_test(), 0);
    }
}

#[cfg(test)]
mod chain_key_tests {
    //! The signing-key check: a chain that exists must verify under the key a
    //! configuration would use, or the configuration is refused.
    use super::*;
    use crate::config::ModelWardenConfig;

    fn key(bytes: u8) -> SigningKey {
        SigningKey::from_bytes(&[bytes; 32])
    }

    fn write_chain(path: &Path, signing_key: SigningKey) {
        let writer = AuditChainWriter::new_digest_only(path, signing_key).unwrap();
        writer.append(&serde_json::json!({"step": 1})).unwrap();
    }

    fn write_key_file(path: &Path, signing_key: &SigningKey) {
        crate::sensitive_file::write_sensitive_file_sync(path, &signing_key.to_bytes()).unwrap();
    }

    fn config_for(directory: &Path, key_path: &Path) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.audit.enabled = true;
        config.audit.persist_enabled = true;
        config.audit.log_dir = directory.display().to_string();
        config.audit_chain.enabled = true;
        config.audit_chain.signing_key_path = key_path.display().to_string();
        config
    }

    #[test]
    fn classify_reports_no_chain_verifies_and_key_mismatch() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join(AuditChainName::Evidence.file_name());
        let first = key(11);
        let second = key(22);
        assert_eq!(
            classify_chain_key(&path, &first.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::NoChain
        );
        write_chain(&path, first.clone());
        assert_eq!(
            classify_chain_key(&path, &first.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::Verifies
        );
        // A one-entry chain carries no later signed entry, so the key change
        // cannot be proved.
        assert_eq!(
            classify_chain_key(&path, &second.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::KeyMismatch { proven: false }
        );
    }

    #[test]
    fn classify_never_reports_an_unreadable_chain_as_verifying() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let broken = dir.path().join("broken.jsonl");
        std::fs::write(&broken, b"not a chain record\n").unwrap();
        assert!(
            classify_chain_key(&broken, &key(11).verifying_key().to_bytes()).is_err(),
            "a chain file that cannot be parsed is an error"
        );
        let unsigned = dir.path().join("unsigned.jsonl");
        let mut entry = ChainedAuditEntry::from_parts(
            1,
            "chain-1".into(),
            "genesis".into(),
            "1970-01-01T00:00:00Z".into(),
            Value::Null,
            None,
        );
        entry.event_hash = hash_string(&canonical_json(&Value::Null));
        entry.entry_hash = hash_string(&entry.canonical_entry_string());
        // The anchor is written as JSON, not as Debug output: a Debug line
        // fails to parse and the "no signature" branch would never be reached.
        crate::sensitive_file::write_sensitive_file_sync(
            &unsigned,
            format!("{}\n", serde_json::to_string(&entry).unwrap()).as_bytes(),
        )
        .unwrap();
        let error = classify_chain_key(&unsigned, &key(11).verifying_key().to_bytes())
            .expect_err("a chain without an anchor is an error");
        assert!(
            error.to_string().contains("carries no signature"),
            "the anchor carries no signature, so that is the reported cause: {error}"
        );
        assert!(
            !error.to_string().contains("not a chain record"),
            "the anchor parses, so the parse failure is not the cause: {error}"
        );
    }

    #[test]
    fn conflicting_audit_chains_names_each_chain_against_its_own_records() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let first = key(11);
        let second = key(22);
        let first_key = dir.path().join("key-a");
        let second_key = dir.path().join("key-b");
        write_key_file(&first_key, &first);
        write_key_file(&second_key, &second);
        write_chain(
            &dir.path().join(AuditChainName::Evidence.file_name()),
            first.clone(),
        );
        write_chain(
            &dir.path().join(AuditChainName::History.file_name()),
            first.clone(),
        );

        // The key that signed both chains conflicts with both of them. Both
        // chains carry one entry, so the key change cannot be proved.
        let candidate = config_for(dir.path(), &second_key);
        assert_eq!(
            conflicting_audit_chains(&candidate),
            vec![
                ChainKeyConflict::KeyMismatch {
                    chain: AuditChainName::Evidence,
                    proven: false,
                },
                ChainKeyConflict::KeyMismatch {
                    chain: AuditChainName::History,
                    proven: false,
                },
            ]
        );
        // The key that signed them conflicts with neither.
        let signed_with = config_for(dir.path(), &first_key);
        assert!(conflicting_audit_chains(&signed_with).is_empty());
    }

    #[test]
    fn the_same_key_at_a_new_path_is_not_a_conflict() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let first = key(11);
        let original = dir.path().join("key-a");
        let moved = dir.path().join("key-b");
        write_key_file(&original, &first);
        write_key_file(&moved, &first);
        write_chain(
            &dir.path().join(AuditChainName::Evidence.file_name()),
            first.clone(),
        );
        // The same key at another path signs the same chain: only the key
        // matters, not where it lives.
        let candidate = config_for(dir.path(), &moved);
        assert!(conflicting_audit_chains(&candidate).is_empty());
        let baseline = config_for(dir.path(), &original);
        assert!(audit_chain_key_conflicts(&candidate, &baseline).is_empty());
    }

    #[test]
    fn the_check_runs_only_when_the_audit_settings_changed() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let first = key(11);
        let second = key(22);
        let first_key = dir.path().join("key-a");
        let second_key = dir.path().join("key-b");
        write_key_file(&first_key, &first);
        write_key_file(&second_key, &second);
        write_chain(
            &dir.path().join(AuditChainName::Evidence.file_name()),
            first.clone(),
        );
        let baseline = config_for(dir.path(), &first_key);
        let mut candidate = baseline.clone();
        candidate.audit.log_allowed = !candidate.audit.log_allowed;
        assert!(audit_chain_key_conflicts(&candidate, &baseline).is_empty());
        let mut candidate = baseline.clone();
        candidate.audit_chain.signing_key_path = second_key.display().to_string();
        assert_eq!(
            audit_chain_key_conflicts(&candidate, &baseline),
            vec![ChainKeyConflict::KeyMismatch {
                chain: AuditChainName::Evidence,
                proven: false,
            }]
        );
    }

    #[test]
    fn the_refusal_message_names_the_chain_and_carries_no_key_material() {
        let first = key(11);
        let second = key(22);
        for chain in [AuditChainName::Evidence, AuditChainName::History] {
            let message = chain_key_mismatch_message(chain);
            assert!(message.contains(chain.as_str()));
            assert!(message.contains("key rotation"));
            let hex = hex_encode(&first.to_bytes());
            assert!(!message.contains(&hex));
            assert!(!message.contains(&hex_encode(&second.to_bytes())));
            assert!(!message.contains("/"), "the message names no path");
        }
    }

    #[test]
    fn the_unreadable_refusal_names_the_chain_and_carries_no_path() {
        for chain in [AuditChainName::Evidence, AuditChainName::History] {
            let message = chain_key_unreadable_message(chain);
            assert!(message.contains(chain.as_str()));
            assert!(message.contains("can't be read"));
            assert!(!message.contains("/"), "the message names no path");
            assert_eq!(
                chain_key_conflict_message(ChainKeyConflict::KeyUnreadable { chain }),
                message
            );
            assert_eq!(
                chain_key_conflict_message(ChainKeyConflict::KeyMismatch {
                    chain,
                    proven: true,
                }),
                chain_key_mismatch_message(chain),
                "the proved mismatch sentence is unchanged"
            );
            assert_eq!(
                chain_key_conflict_message(ChainKeyConflict::KeyMismatch {
                    chain,
                    proven: false,
                }),
                chain_key_mismatch_unproven_message(chain),
                "the unproved mismatch has its own sentence"
            );
        }
    }

    /// The unproved refusal names the chain, says what cannot be told apart,
    /// and carries no path.
    #[test]
    fn the_unproved_refusal_names_the_chain_and_carries_no_path() {
        for chain in [AuditChainName::Evidence, AuditChainName::History] {
            let message = chain_key_mismatch_unproven_message(chain);
            assert!(message.contains(chain.as_str()));
            assert!(message.contains("or its first entry was altered"));
            assert!(message.contains("key rotation"));
            // Moving the chain away is advice for a real key change only: if
            // the key did not change, the chain may be altered evidence
            // (Reviewer, Worker/Settings-All #3684).
            assert!(message.contains("If you changed the signing key:"));
            assert!(
                message.ends_with(
                    "If you didn't, keep the chain as it is and review Audit: it may have been altered."
                ),
                "the hedged refusal ends by keeping the chain: {message}"
            );
            assert!(!message.contains("/"), "the message names no path");
        }
    }

    /// A key that cannot be read leaves an existing chain unloadable, so it
    /// is refused the same way a key that does not match is. One case per
    /// cause, each with a chain present.
    #[test]
    fn an_unreadable_key_conflicts_with_every_existing_chain() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let first = key(11);
        let first_key = dir.path().join("key-a");
        write_key_file(&first_key, &first);
        write_chain(
            &dir.path().join(AuditChainName::Evidence.file_name()),
            first.clone(),
        );

        // Cause one: a key file that is not there at all.
        let missing = dir.path().join("key-missing");
        let candidate = config_for(dir.path(), &missing);
        assert_eq!(
            conflicting_audit_chains(&candidate),
            vec![ChainKeyConflict::KeyUnreadable {
                chain: AuditChainName::Evidence
            }]
        );

        // Cause two: a key file that is the wrong size.
        let short = dir.path().join("key-short");
        crate::sensitive_file::write_sensitive_file_sync(&short, &[3u8; 31]).unwrap();
        let candidate = config_for(dir.path(), &short);
        assert_eq!(
            conflicting_audit_chains(&candidate),
            vec![ChainKeyConflict::KeyUnreadable {
                chain: AuditChainName::Evidence
            }]
        );

        // Cause three: the implicit key, cleared by an empty path, with no key
        // file beside the chain: the chain cannot be continued either.
        let mut implicit = config_for(dir.path(), &first_key);
        implicit.audit_chain.signing_key_path = String::new();
        assert_eq!(
            conflicting_audit_chains(&implicit),
            vec![ChainKeyConflict::KeyUnreadable {
                chain: AuditChainName::Evidence
            }]
        );
    }

    /// Without a chain there is nothing a broken key could break.
    #[test]
    fn an_unreadable_key_without_a_chain_is_not_a_conflict() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let missing = dir.path().join("key-missing");
        let candidate = config_for(dir.path(), &missing);
        assert!(conflicting_audit_chains(&candidate).is_empty());

        // An empty chain file holds no signed record either.
        let empty = dir.path().join(AuditChainName::Evidence.file_name());
        std::fs::write(&empty, b"").unwrap();
        assert!(conflicting_audit_chains(&candidate).is_empty());
    }

    /// A tampered anchor under the correct key is a corrupt chain, not a key
    /// change: the chain's own later signed entries still verify.
    #[test]
    fn a_tampered_anchor_is_a_corrupt_chain_and_not_a_key_mismatch() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join(AuditChainName::Evidence.file_name());
        let first = key(11);
        let second = key(22);
        let writer = AuditChainWriter::new_digest_only(&path, first.clone()).unwrap();
        writer.append(&serde_json::json!({"step": 1})).unwrap();
        writer.append(&serde_json::json!({"step": 2})).unwrap();
        writer.append(&serde_json::json!({"step": 3})).unwrap();
        drop(writer);

        // One hex digit of the anchor's signature is changed.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut anchor: Value = serde_json::from_str(&lines[0]).unwrap();
        let signature = anchor["checkpoint_sig"].as_str().unwrap().to_string();
        let mut changed = signature.clone();
        let first_digit = changed.remove(0);
        changed.insert(0, if first_digit == '0' { '1' } else { '0' });
        anchor["checkpoint_sig"] = Value::String(changed);
        lines[0] = serde_json::to_string(&anchor).unwrap();
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        // Under the key that signed the chain, the chain itself is corrupt.
        let error = AuditChainWriter::new_digest_only(&path, first.clone())
            .err()
            .expect("a tampered anchor cannot be loaded");
        assert!(
            error
                .to_string()
                .contains("genesis entry lacks a valid signed anchor"),
            "the chain's own corruption is reported: {error}"
        );
        assert!(
            !error.to_string().contains(CHAIN_KEY_MISMATCH_MARKER),
            "a tampered anchor is not a key change: {error}"
        );
        assert!(
            classify_chain_key(&path, &first.verifying_key().to_bytes()).is_err(),
            "the chain is corrupt, not a key mismatch"
        );

        // Under another key it is a proved key mismatch: the later signed
        // entries fail under that key too.
        let error = AuditChainWriter::new_digest_only(&path, second.clone())
            .err()
            .expect("another key cannot load the chain");
        assert_eq!(error.to_string(), CHAIN_KEY_MISMATCH_MARKER);
        assert_eq!(
            classify_chain_key(&path, &second.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::KeyMismatch { proven: true }
        );
    }

    /// The same for a full (history) chain, whose genesis entry carries its
    /// first event: a tampered anchor under the right key is reported as the
    /// genesis corruption it is (reviewer's review of r2).
    #[test]
    fn a_tampered_full_chain_anchor_is_reported_as_its_genesis() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join(AuditChainName::History.file_name());
        let first = key(11);
        let writer = AuditChainWriter::new(&path, 1, first.clone()).unwrap();
        writer.append(&serde_json::json!({"step": 1})).unwrap();
        writer.append(&serde_json::json!({"step": 2})).unwrap();
        writer.append(&serde_json::json!({"step": 3})).unwrap();
        drop(writer);

        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut anchor: Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(
            !anchor["event"].is_null(),
            "a full chain's genesis carries its event"
        );
        let signature = anchor["checkpoint_sig"].as_str().unwrap().to_string();
        let mut changed = signature.clone();
        let first_digit = changed.remove(0);
        changed.insert(0, if first_digit == '0' { '1' } else { '0' });
        anchor["checkpoint_sig"] = Value::String(changed);
        lines[0] = serde_json::to_string(&anchor).unwrap();
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let error = AuditChainWriter::new(&path, 1, first.clone())
            .err()
            .expect("a tampered anchor cannot be loaded");
        assert!(
            error
                .to_string()
                .contains("genesis entry lacks a valid signed anchor"),
            "a full chain's genesis corruption is named as such: {error}"
        );
    }

    /// A one-entry chain carries no later signed entry, so a foreign key
    /// cannot be told apart from an altered first entry: the refusal hedges.
    #[test]
    fn a_one_entry_chain_under_another_key_is_an_unproved_key_mismatch() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join(AuditChainName::Evidence.file_name());
        let first = key(11);
        let second = key(22);
        write_chain(&path, first.clone());
        assert_eq!(
            classify_chain_key(&path, &second.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::KeyMismatch { proven: false }
        );
        let error = AuditChainWriter::new_digest_only(&path, second.clone())
            .err()
            .expect("another key cannot load the chain");
        assert_eq!(error.to_string(), CHAIN_KEY_MISMATCH_UNPROVEN_MARKER);
    }

    /// A real key change on a chain with later signed entries is proved, and
    /// the save paths see the proved conflict.
    #[test]
    fn a_multi_entry_chain_under_another_key_is_a_proved_key_mismatch() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join(AuditChainName::Evidence.file_name());
        let first = key(11);
        let second = key(22);
        let writer = AuditChainWriter::new_digest_only(&path, first.clone()).unwrap();
        writer.append(&serde_json::json!({"step": 1})).unwrap();
        writer.append(&serde_json::json!({"step": 2})).unwrap();
        drop(writer);
        assert_eq!(
            classify_chain_key(&path, &second.verifying_key().to_bytes()).unwrap(),
            ChainKeyState::KeyMismatch { proven: true }
        );
        let second_key = dir.path().join("key-b");
        write_key_file(&second_key, &second);
        let candidate = config_for(dir.path(), &second_key);
        assert_eq!(
            conflicting_audit_chains(&candidate),
            vec![ChainKeyConflict::KeyMismatch {
                chain: AuditChainName::Evidence,
                proven: true,
            }]
        );
    }

    /// Simulates crashes both before and after `rewrite_entries` during
    /// `DigestOnly` 2-segment compaction (stale pre-commit `.tip`), verifying
    /// `ChainVerifier::verify`, writer reload, and subsequent appends succeed.
    #[test]
    fn digest_only_compaction_crash_before_or_after_rewrite_remains_verifiable_and_resumable() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("digest-crash.jsonl");
        let signing = key(41);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new_bounded_digest_only(&path, signing.clone(), 4).unwrap();
        let mut last_before_compact = None;
        for i in 1..=7 {
            last_before_compact = Some(writer.append(&serde_json::json!({"n": i})).unwrap());
        }
        let last_before = last_before_compact.unwrap();
        let pre_rewrite_bytes = fs::read(&path).unwrap();

        // Trigger compaction on #8 (`retained` becomes seq 5..=8).
        let eighth = writer.append(&serde_json::json!({"n": 8})).unwrap();
        assert_eq!(eighth.seq, 8);
        let post_rewrite_bytes = fs::read(&path).unwrap();
        drop(writer);

        // Build the exact pre-commit `.tip` that sits on disk right before `rewrite_entries`:
        // `(min_seq = 5, seq = 7, entry_hash = last_before.entry_hash)`.
        let pre_tip = ChainHighWaterTip::sign(
            last_before.chain_id.clone(),
            5,
            last_before.seq,
            last_before.entry_hash.clone(),
            &signing,
        );

        // Case A: Crash AFTER pre-commit `.tip`, BEFORE `rewrite_entries` (old file [1..=7] still on disk).
        crate::sensitive_file::write_sensitive_file_sync(&path, &pre_rewrite_bytes).unwrap();
        write_high_water_tip(&path, &pre_tip).unwrap();
        let report_a = ChainVerifier::verify(&path, &public);
        assert!(
            report_a.valid && report_a.records_checked == 7,
            "crash between pre-commit .tip and rewrite_entries must verify: {report_a:?}"
        );
        let reloaded_a =
            AuditChainWriter::new_bounded_digest_only(&path, signing.clone(), 4).unwrap();
        let resumed_a = reloaded_a.append(&serde_json::json!({"n": 80})).unwrap();
        assert_eq!(resumed_a.seq, 8);
        assert!(ChainVerifier::verify(&path, &public).valid);
        drop(reloaded_a);

        // Case B: Crash AFTER `rewrite_entries` (new compacted file [5..=8] on disk),
        // BEFORE final `.tip` update (pre-commit `.tip` `(min_seq=5, seq=7)` still on disk).
        crate::sensitive_file::write_sensitive_file_sync(&path, &post_rewrite_bytes).unwrap();
        write_high_water_tip(&path, &pre_tip).unwrap();
        let report_b = ChainVerifier::verify(&path, &public);
        assert!(
            report_b.valid && report_b.records_checked == 4,
            "crash between rewrite_entries and final .tip update must verify: {report_b:?}"
        );
        let reloaded_b =
            AuditChainWriter::new_bounded_digest_only(&path, signing.clone(), 4).unwrap();
        let resumed_b = reloaded_b.append(&serde_json::json!({"n": 9})).unwrap();
        assert_eq!(resumed_b.seq, 9);
        assert!(ChainVerifier::verify(&path, &public).valid);
        let synced_tip = read_verified_tip(&path, &signing.verifying_key())
            .unwrap()
            .expect("synced .tip");
        assert_eq!(synced_tip.min_seq, 5);
        assert_eq!(synced_tip.seq, 9);
    }

    /// Simulates a crash after `FullEvent` segment rotation + writing the new
    /// segment's signed anchor before `.tip` updates, AND ensures a forged empty
    /// `.seg-*` file cannot bypass prefix-truncation detection.
    #[test]
    fn full_event_rotation_crash_before_tip_update_verifies_and_reloads_while_forged_seg_fails() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("full-rotate-crash.jsonl");
        let signing = key(42);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new(&path, 4, signing.clone()).unwrap();
        writer.set_segment_max_bytes(4096);
        let e1 = writer
            .append(&serde_json::json!({"step": 1, "pad": "x".repeat(4200)}))
            .unwrap();
        let stale_tip_bytes = fs::read(chain_tip_path(&path)).unwrap();

        // Second append triggers segment rotation (`seg-1-1.jsonl`) and writes seq 2 to active file.
        let e2 = writer.append(&serde_json::json!({"step": 2})).unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert!(
            dir.path().join("full-rotate-crash.seg-1-1.jsonl").is_file(),
            "FullEvent segment rotation must create .seg-1-1.jsonl"
        );
        drop(writer);

        // Simulate crash right after writing seq 2, before `.tip` updated (restore stale `.tip` from seq 1).
        crate::sensitive_file::write_sensitive_file_sync(&chain_tip_path(&path), &stale_tip_bytes)
            .unwrap();
        let report = ChainVerifier::verify(&path, &public);
        assert!(
            report.valid && report.records_checked == 1,
            "FullEvent crash between rotation+append and .tip update must verify: {report:?}"
        );

        let reloaded = AuditChainWriter::new(&path, 4, signing.clone()).unwrap();
        let e3 = reloaded.append(&serde_json::json!({"step": 3})).unwrap();
        assert_eq!(e3.seq, 3);
        let synced_tip = read_verified_tip(&path, &signing.verifying_key())
            .unwrap()
            .expect("synced .tip");
        assert_eq!(synced_tip.min_seq, 2);
        assert_eq!(synced_tip.seq, 3);
        drop(reloaded);

        // Forgery test: delete the active file's prefix on a fresh non-rotated chain and
        // plant an empty fake `.seg-*` file -> MUST fail verification & load!
        let forged_path = dir.path().join("forged-prefix.jsonl");
        let w2 = AuditChainWriter::new(&forged_path, 1, signing.clone()).unwrap();
        w2.append(&serde_json::json!({"n": 1})).unwrap();
        w2.append(&serde_json::json!({"n": 2})).unwrap();
        drop(w2);
        let lines: Vec<String> = fs::read_to_string(&forged_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        crate::sensitive_file::write_sensitive_file_sync(
            &forged_path,
            format!("{}\n", lines[1]).as_bytes(),
        )
        .unwrap();
        let fake_seg = dir.path().join("forged-prefix.seg-1-2.jsonl");
        crate::sensitive_file::write_sensitive_file_sync(&fake_seg, b"").unwrap();
        assert!(
            !ChainVerifier::verify(&forged_path, &public).valid,
            "forged empty .seg file must not authorize prefix truncation"
        );
        assert!(AuditChainWriter::new(&forged_path, 1, signing).is_err());
    }

    /// `.tip` write errors must NEVER be silently swallowed; once `.tip` becomes
    /// writable again, the writer recovers cleanly without bricking the chain.
    #[test]
    fn high_water_tip_write_failure_is_propagated_and_recovers_cleanly() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("tip-error.jsonl");
        let signing = key(43);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new(&path, 2, signing.clone()).unwrap();
        writer.append(&serde_json::json!({"n": 1})).unwrap();

        // Replace `.tip` with a non-empty directory so `write_high_water_tip` fails.
        let tip_path = chain_tip_path(&path);
        let saved_tip = fs::read(&tip_path).unwrap();
        fs::remove_file(&tip_path).unwrap();
        fs::create_dir(&tip_path).unwrap();
        fs::write(tip_path.join("blocker"), b"fail-tip").unwrap();

        assert!(
            writer.append(&serde_json::json!({"n": 2})).is_err(),
            "write_high_water_tip failure must be returned, never silently swallowed"
        );

        // Restore `.tip` to the pre-failure valid `.tip` and verify recovery on next append.
        fs::remove_dir_all(&tip_path).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(&tip_path, &saved_tip).unwrap();

        let third = writer.append(&serde_json::json!({"n": 3})).unwrap();
        assert_eq!(third.seq, 3);
        let report = ChainVerifier::verify(&path, &public);
        assert!(
            report.valid && report.records_checked == 3,
            "writer must recover cleanly after .tip write failure: {report:?}"
        );
    }

    #[test]
    fn w7_1_limit_4_stale_tip_prefix_deletion_is_rejected() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("limit4.jsonl");
        let signing = key(44);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new_bounded_digest_only(&path, signing.clone(), 4).unwrap();
        let mut stale_tip = None;
        let mut last = None;
        for n in 1..=7 {
            let entry = writer.append(&serde_json::json!({"n": n})).unwrap();
            if n == 6 {
                stale_tip = Some(fs::read(chain_tip_path(&path)).unwrap());
            }
            last = Some(entry);
        }
        drop(writer);

        let last_entry = last.unwrap();
        let line7 = format!("{}\n", serde_json::to_string(&last_entry).unwrap());
        crate::sensitive_file::write_sensitive_file_sync(&path, line7.as_bytes()).unwrap();
        crate::sensitive_file::write_sensitive_file_sync(
            &chain_tip_path(&path),
            &stale_tip.unwrap(),
        )
        .unwrap();

        assert!(
            !ChainVerifier::verify(&path, &public).valid,
            "stale tip must not authorize prefix deletion for limit-4 digest chain"
        );
        assert!(
            AuditChainWriter::new_bounded_digest_only(&path, signing, 4).is_err(),
            "load_state must reject stale tip prefix deletion when max_entries > 1"
        );
    }

    #[test]
    fn w7_2_verify_against_checkpoint_rejects_deleted_prefix_without_tip() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("pin-prefix.jsonl");
        let signing = key(45);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new_digest_only(&path, signing).unwrap();
        writer.append(&serde_json::json!({"n": 1})).unwrap();
        writer.append(&serde_json::json!({"n": 2})).unwrap();
        let pin3 = writer.append(&serde_json::json!({"n": 3})).unwrap();
        drop(writer);

        assert!(ChainVerifier::verify_against_checkpoint(&path, &public, &pin3).valid);

        let line3 = format!("{}\n", serde_json::to_string(&pin3).unwrap());
        crate::sensitive_file::write_sensitive_file_sync(&path, line3.as_bytes()).unwrap();
        fs::remove_file(chain_tip_path(&path)).unwrap();

        assert!(
            !ChainVerifier::verify_against_checkpoint(&path, &public, &pin3).valid,
            "deleting prefix and .tip must fail verify_against_checkpoint"
        );
    }

    #[test]
    fn w7_3_unsigned_full_event_suffix_is_rejected_by_writer_and_continues_chain() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("unsigned-suffix.jsonl");
        let signing = key(46);

        let writer = AuditChainWriter::new(&path, 100, signing.clone()).unwrap();
        let e1 = writer.append(&serde_json::json!({"n": 1})).unwrap();
        assert!(e1.checkpoint_sig.is_some());
        let e2 = writer.append(&serde_json::json!({"n": 2})).unwrap();
        assert!(
            e2.checkpoint_sig.is_some(),
            "FullEvent writer must sign every entry"
        );

        let forged = ChainedAuditEntry::from_parts(
            3,
            e2.chain_id.clone(),
            e2.entry_hash.clone(),
            unix_timestamp_string(),
            serde_json::json!({"n": 3, "forged": true}),
            None,
        );
        {
            let state = writer.state.lock().unwrap();
            assert!(!continues_chain(&state, std::slice::from_ref(&forged)));
        }
        drop(writer);

        let line = format!("{}\n", serde_json::to_string(&forged).unwrap());
        append_raw_bytes(&path, line.as_bytes()).unwrap();
        assert!(
            AuditChainWriter::new(&path, 100, signing).is_err(),
            "load_state must refuse to adopt or re-tip unsigned FullEvent suffix"
        );
    }

    #[test]
    fn w7_4_unknown_fields_and_duplicate_keys_fail_chain_verification() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("strict-parse.jsonl");
        let signing = key(47);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new(&path, 10, signing).unwrap();
        writer
            .append(&serde_json::json!({"tool_name": "safe"}))
            .unwrap();
        drop(writer);

        let original = fs::read_to_string(&path).unwrap();
        let unknown_line = original.trim_end().strip_suffix('}').unwrap().to_string()
            + r#","extra_uncommitted":1}"#
            + "\n";
        crate::sensitive_file::write_sensitive_file_sync(&path, unknown_line.as_bytes()).unwrap();
        assert!(
            !ChainVerifier::verify(&path, &public).valid,
            "unknown top-level field must fail chain verification"
        );

        let dup_line = original.replace(
            r#""tool_name":"safe""#,
            r#""tool_name":"evil","tool_name":"safe""#,
        );
        assert_ne!(dup_line, original);
        crate::sensitive_file::write_sensitive_file_sync(&path, dup_line.as_bytes()).unwrap();
        assert!(
            !ChainVerifier::verify(&path, &public).valid,
            "duplicate key inside event must fail chain verification"
        );
    }

    #[test]
    fn h16_02_snapshot_verification_at_path_enforces_high_water_tip_and_detects_truncation() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("snapshot-tip.jsonl");
        let signing = key(48);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new_digest_only(&path, signing).unwrap();
        writer.append(&serde_json::json!({"n": 1})).unwrap();
        writer.append(&serde_json::json!({"n": 2})).unwrap();
        let third = writer.append(&serde_json::json!({"n": 3})).unwrap();
        drop(writer);

        let full_bytes = fs::read(&path).unwrap();
        let (report, entries) =
            ChainVerifier::verify_snapshot_entries_at_path(&path, &full_bytes, &public);
        assert!(report.valid, "{report:?}");
        assert_eq!(entries.len(), 3);
        let (tip_report, tip_entry) =
            ChainVerifier::verify_snapshot_at_path(&path, &full_bytes, &public);
        assert!(tip_report.valid);
        assert_eq!(tip_entry.as_ref().map(|e| e.seq), Some(third.seq));

        let lines: Vec<String> = std::str::from_utf8(&full_bytes)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();

        // Suffix truncation / rollback to [1..=2] while `.tip` records seq 3 MUST fail.
        let suffix_truncated = format!("{}\n{}\n", lines[0], lines[1]);
        let (report, entries) = ChainVerifier::verify_snapshot_entries_at_path(
            &path,
            suffix_truncated.as_bytes(),
            &public,
        );
        assert!(!report.valid);
        assert_eq!(report.first_invalid_seq, Some(3));
        assert!(entries.is_empty());
        let (tip_report, tip_entry) =
            ChainVerifier::verify_snapshot_at_path(&path, suffix_truncated.as_bytes(), &public);
        assert!(!tip_report.valid);
        assert_eq!(tip_report.first_invalid_seq, Some(3));
        assert!(tip_entry.is_none());

        // Prefix truncation to [2..=3] while `.tip` records min_seq 1 MUST fail.
        let prefix_truncated = format!("{}\n{}\n", lines[1], lines[2]);
        let (report, entries) = ChainVerifier::verify_snapshot_entries_at_path(
            &path,
            prefix_truncated.as_bytes(),
            &public,
        );
        assert!(!report.valid);
        assert_eq!(report.first_invalid_seq, Some(1));
        assert!(entries.is_empty());

        // Full truncation to empty bytes while `.tip` exists MUST fail with tip seq.
        let (report, entries) = ChainVerifier::verify_snapshot_entries_at_path(&path, b"", &public);
        assert!(!report.valid);
        assert_eq!(report.first_invalid_seq, Some(3));
        assert!(entries.is_empty());

        // Without a `.tip` file, valid snapshots continue to verify cleanly.
        fs::remove_file(chain_tip_path(&path)).unwrap();
        let (report, entries) =
            ChainVerifier::verify_snapshot_entries_at_path(&path, &full_bytes, &public);
        assert!(report.valid, "{report:?}");
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn h16_02_bounded_compaction_updates_tip_and_verifies_snapshot_at_path() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("bounded-snapshot-tip.jsonl");
        let signing = key(50);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new_bounded_digest_only(&path, signing, 2).unwrap();
        for n in 1..=4 {
            writer.append(&serde_json::json!({"n": n})).unwrap();
        }
        drop(writer);

        let bytes = fs::read(&path).unwrap();
        let (report, entries) =
            ChainVerifier::verify_snapshot_entries_at_path(&path, &bytes, &public);
        assert!(report.valid, "{report:?}");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].seq, 3);
        assert_eq!(entries[1].seq, 4);
        let (tip_report, tip_entry) =
            ChainVerifier::verify_snapshot_at_path(&path, &bytes, &public);
        assert!(tip_report.valid, "{tip_report:?}");
        assert_eq!(tip_entry.as_ref().map(|e| e.seq), Some(4));
    }

    #[test]
    fn h63_02_chain_verifier_rejects_unsigned_suffix_past_signed_tip() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("signed-tip-unsigned-suffix.jsonl");
        let signing = key(49);
        let public = signing.verifying_key().to_bytes();

        let writer = AuditChainWriter::new(&path, 100, signing).unwrap();
        let e1 = writer.append(&serde_json::json!({"n": 1})).unwrap();
        let e2 = writer.append(&serde_json::json!({"n": 2})).unwrap();
        assert!(e1.checkpoint_sig.is_some() && e2.checkpoint_sig.is_some());
        drop(writer);

        // Append a hash-chained unsigned FullEvent entry beyond tip.seq (2).
        let forged = ChainedAuditEntry::from_parts(
            3,
            e2.chain_id.clone(),
            e2.entry_hash.clone(),
            unix_timestamp_string(),
            serde_json::json!({"n": 3, "forged": true}),
            None,
        );
        let line = format!("{}\n", serde_json::to_string(&forged).unwrap());
        append_raw_bytes(&path, line.as_bytes()).unwrap();

        let report = ChainVerifier::verify(&path, &public);
        assert!(
            !report.valid,
            "ChainVerifier::verify must reject unsigned FullEvent rows appended past tip.seq: {report:?}"
        );
        assert_eq!(report.first_invalid_seq, Some(3));

        let bytes = fs::read(&path).unwrap();
        let (snap_report, snap_tip) =
            ChainVerifier::verify_snapshot_at_path(&path, &bytes, &public);
        assert!(!snap_report.valid, "{snap_report:?}");
        assert_eq!(snap_report.first_invalid_seq, Some(3));
        assert!(snap_tip.is_none());

        let (entries_report, entries) =
            ChainVerifier::verify_snapshot_entries_at_path(&path, &bytes, &public);
        assert!(!entries_report.valid, "{entries_report:?}");
        assert_eq!(entries_report.first_invalid_seq, Some(3));
        assert!(entries.is_empty());

        // Without a signed `.tip` file, a legacy chain with a signed genesis
        // anchor and unsigned FullEvent tail continues to verify cleanly.
        fs::remove_file(chain_tip_path(&path)).unwrap();
        let no_tip_report = ChainVerifier::verify(&path, &public);
        assert!(no_tip_report.valid, "{no_tip_report:?}");
    }
}
