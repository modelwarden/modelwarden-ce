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
}

impl AuditChainName {
    /// The chain's name in operator-facing messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
        }
    }

    /// The chain file this name refers to inside the audit directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Evidence => "audit_chain_evidence.jsonl",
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

/// The largest chain line the key check reads. A chain line beyond this is an
/// error, never a verification.
const MAX_CHAIN_LINE_BYTES: usize = 1024 * 1024;

/// Read one line, bounded. A line beyond the limit is an error: the check
/// never reads an unbounded line out of a chain file.
fn read_bounded_line(reader: &mut impl BufRead, limit: usize) -> io::Result<Option<String>> {
    let mut buffer: Vec<u8> = Vec::new();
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
    while buffer
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        buffer.pop();
    }
    String::from_utf8(buffer)
        .map(Some)
        .map_err(|error| invalid_data(format!("audit chain line is not valid UTF-8: {error}")))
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

/// The first later entry that carries a checkpoint signature, and what its
/// signature says about this key.
fn later_signed_entry(
    entries: &[ChainedAuditEntry],
    verifying_key: Option<&VerifyingKey>,
) -> LaterSigned {
    let Some(entry) = entries
        .iter()
        .skip(1)
        .find(|entry| entry.checkpoint_sig.is_some())
    else {
        return LaterSigned::None;
    };
    let signature = entry.checkpoint_sig.as_deref().unwrap_or_default();
    if checkpoint_signature_valid(entry, signature, verifying_key) {
        LaterSigned::Verifies
    } else {
        LaterSigned::Fails
    }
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
    for (chain, used) in [(AuditChainName::Evidence, config.audit.enabled)] {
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
        || candidate.audit.log_dir != baseline.audit.log_dir
        || candidate.audit.log_allowed != baseline.audit.log_allowed
        || candidate.audit.log_denied != baseline.audit.log_denied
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

/// The fixed bound for the baseline Free evidence window. Baseline evidence
/// contains digests and signatures, rather than retained audit event bodies,
/// so it can remain available without granting the paid JSONL history feature.
pub const DEFAULT_BASELINE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainRecordMode {
    /// Keep only the event digest. This is the bounded baseline representation
    /// and never persists the audit event body in the evidence file.
    DigestOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
    chain_id: String,
    next_seq: u64,
    prev_hash: String,
    append_failed: bool,
    /// Only bounded writers retain entries in memory. Full paid history keeps
    /// the last hash/sequence only, so the process does not mirror the log.
    retained_entries: Option<Vec<ChainedAuditEntry>>,
    /// The chain file's length after this writer's last load or write. Another
    /// process sharing the file changes it (see `lock_chain_file`).
    synced_len: u64,
    /// Full re-reads of the chain by `refresh_from_disk`. Tests pin that a
    /// writer continues from its own or another process's appends without one.
    #[cfg(test)]
    full_reloads: u64,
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
        let max_entries = Some(max_entries.unwrap_or(DEFAULT_BASELINE_MAX_ENTRIES).max(1));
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
            .unwrap_or(AuditChainRecordMode::DigestOnly)
    }

    /// Append one event while holding the shared chain mutex. The method takes
    /// `&self` so independent logger instances can use the same handle safely;
    /// existing callers with `&mut self` continue to compile.
    pub fn append(&self, event: &impl Serialize) -> io::Result<ChainedAuditEntry> {
        let event = serde_json::to_value(event).map_err(io::Error::other)?;
        let mut state = lock_state(self)?;
        if state.append_failed {
            return Err(io::Error::other(
                "audit chain append previously failed; reload and verify the chain before resuming",
            ));
        }
        // Another process may share this chain file. Hold the cross-process
        // lock across the tail check, the write and its sync, and continue
        // from the file if that process appended since this writer's last
        // entry. Dropping the guard at the end of this call releases it.
        let _cross_process = lock_chain_file(&state.path)?;
        refresh_from_disk(&mut state)?;
        // Take the lookup ID from the event being hashed, before the body is
        // dropped. Only digest-only evidence needs it: a full-event entry
        // already carries the ID inside its body.
        let (stored_event, event_id) = (Value::Null, chain_event_id(&event));
        let mut entry = ChainedAuditEntry::from_parts(
            state.next_seq,
            state.chain_id.clone(),
            state.prev_hash.clone(),
            unix_timestamp_string(),
            stored_event,
            None,
        );
        // Digest-only evidence commits to the original event, not the null
        // placeholder used to omit its body from retained Free history. The
        // entry hash, and so the signature below, also binds the lookup ID.
        entry.event_id = event_id;
        entry.event_hash = hash_string(&canonical_json(&event));
        entry.entry_hash = hash_string(&entry.canonical_entry_string());

        // Always sign the genesis-linked first record. Besides providing an
        // anchor for verification, this lets a later independently
        // constructed writer reject a changed signing key even when the
        // configured checkpoint cadence is larger than one.
        if entry.seq == 1
            || state.mode == AuditChainRecordMode::DigestOnly
            || entry.seq.is_multiple_of(u64::from(state.checkpoint_every))
        {
            entry.set_checkpoint_signature(&state.signing_key);
        }

        let needs_rewrite = state
            .retained_entries
            .as_ref()
            .is_some_and(|entries| entries.len() >= state.max_entries.unwrap_or(1));

        if needs_rewrite {
            let mut retained = state.retained_entries.clone().unwrap_or_default();
            retained.push(entry.clone());
            let limit = state.max_entries.unwrap_or(1).max(1);
            let overflow = retained.len().saturating_sub(limit);
            if overflow > 0 {
                retained.drain(0..overflow);
            }
            // The first retained digest-only entry is signed, so the trimmed
            // file has a verifiable anchor to the omitted predecessor.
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
            match rewrite_entries(&state.path, &retained) {
                Ok(written) => state.synced_len = written,
                Err(error) => {
                    if error.was_replaced {
                        // The new bounded window may already be current even
                        // though its parent durability could not be confirmed.
                        // Refuse to reuse the old in-memory sequence snapshot.
                        state.append_failed = true;
                    }
                    return Err(error.source);
                }
            }
            state.retained_entries = Some(retained);
        } else {
            match append_entry(&state.path, &entry) {
                // The lock is held, so this line landed at the synced end.
                Ok(written) => state.synced_len = state.synced_len.saturating_add(written),
                Err(error) => {
                    // A write/flush failure can leave a partial or complete
                    // line. Never continue using an unchanged sequence after
                    // that uncertain append. A new writer must validate disk
                    // first.
                    state.append_failed = true;
                    return Err(error);
                }
            }
            if let Some(entries) = state.retained_entries.as_mut() {
                entries.push(entry.clone());
            }
        }

        state.next_seq = state.next_seq.saturating_add(1);
        state.prev_hash = entry.entry_hash.clone();
        Ok(entry)
    }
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

fn load_state(
    path: PathBuf,
    checkpoint_every: u32,
    signing_key: SigningKey,
    mode: AuditChainRecordMode,
    max_entries: Option<usize>,
) -> io::Result<AuditChainWriterState> {
    let mut entries = Vec::new();
    let mut saw_chain_record = false;
    let mut synced_len = 0u64;
    match crate::sensitive_file::open_protected_file(
        &path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    ) {
        Ok(file) => {
            let file = file.into_file();
            synced_len = file.metadata()?.len();
            for (line_number, line) in BufReader::new(file).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<ChainedAuditEntry>(&line) {
                    Ok(entry) => {
                        saw_chain_record = true;
                        entries.push(entry);
                    }
                    Err(error) if serde_json::from_str::<Value>(&line).is_ok() => {
                        // Legacy audit rows are tolerated before the first chain
                        // record for compatibility with the old chain path. A
                        // JSON object that looks like a partial chain record is
                        // an initialization error instead of being skipped.
                        if saw_chain_record {
                            return Err(invalid_data(format!(
                                "legacy audit record after chain record at line {}",
                                line_number + 1
                            )));
                        }
                        if looks_like_chain_record(&line) {
                            return Err(invalid_data(format!(
                                "invalid audit chain record at line {}: {}",
                                line_number + 1,
                                error
                            )));
                        }
                    }
                    Err(error) => {
                        return Err(invalid_data(format!(
                            "malformed audit chain line {}: {}",
                            line_number + 1,
                            error
                        )));
                    }
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    if !entries.is_empty() {
        let public_key = signing_key.verifying_key();
        validate_entries(&entries, Some(&public_key)).map_err(|(_, error)| invalid_data(error))?;
        if entries.iter().any(|entry| !entry.event.is_null()) {
            return Err(invalid_data(
                "Free evidence must contain only signed digests",
            ));
        }
    }

    let chain_id = entries
        .first()
        .map(|entry| entry.chain_id.clone())
        .unwrap_or_else(new_chain_id);
    let (next_seq, prev_hash) = entries
        .last()
        .map(|entry| (entry.seq.saturating_add(1), entry.entry_hash.clone()))
        .unwrap_or((1, "genesis".into()));

    let retained_entries = max_entries.map(|limit| {
        let limit = limit.max(1);
        let start = entries.len().saturating_sub(limit);
        entries[start..].to_vec()
    });

    if let Some(retained) = retained_entries.as_ref()
        && retained.len() < entries.len()
    {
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
        synced_len = rewrite_entries(&path, retained).map_err(|error| error.source)?;
    }

    Ok(AuditChainWriterState {
        path,
        checkpoint_every: checkpoint_every.max(1),
        signing_key,
        mode,
        max_entries: max_entries.map(|limit| limit.max(1)),
        chain_id,
        next_seq,
        prev_hash,
        append_failed: false,
        retained_entries,
        synced_len,
        #[cfg(test)]
        full_reloads: 0,
    })
}

/// Append one line and return the number of bytes written.
fn append_entry(path: &Path, entry: &ChainedAuditEntry) -> io::Result<u64> {
    let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
    line.push(b'\n');
    let mut file = crate::sensitive_file::open_protected_file_for_append(path)?.into_file();
    file.write_all(&line)?;
    file.flush()?;
    file.sync_data()?;
    Ok(line.len() as u64)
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
    if len > state.synced_len
        && let Some(appended) = read_appended_entries(&state.path, state.synced_len)?
        && !appended.is_empty()
        && continues_chain(state, &appended)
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
/// the end so a long history is not re-read for every append.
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
    let mut end = len;
    let mut tail: Vec<u8> = Vec::new();
    while end > 0 {
        let start = end.saturating_sub(8192);
        let mut chunk = vec![0u8; (end - start) as usize];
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
/// chain records (the file was replaced, or a line is incomplete).
fn read_appended_entries(path: &Path, offset: u64) -> io::Result<Option<Vec<ChainedAuditEntry>>> {
    let mut file = crate::sensitive_file::open_protected_file(
        path,
        crate::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?
    .into_file();
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if !bytes.ends_with(b"\n") {
        return Ok(None);
    }
    let mut entries = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice::<ChainedAuditEntry>(line) {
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
            || (digest_only && entry.checkpoint_sig.is_none())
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

impl ChainVerifier {
    /// Verify against a checkpoint held outside the mutable log directory.
    /// Plain chain verification cannot detect removal of a valid suffix.
    pub fn verify_against_checkpoint(
        path: &Path,
        public_key: &[u8; 32],
        checkpoint: &ChainedAuditEntry,
    ) -> ChainVerificationReport {
        let (mut report, entries) = Self::read_path(path, public_key);
        let key = VerifyingKey::from_bytes(public_key).ok();
        let trusted = entry_is_valid(checkpoint)
            && checkpoint
                .checkpoint_sig
                .as_deref()
                .is_some_and(|signature| {
                    checkpoint_signature_valid(checkpoint, signature, key.as_ref())
                });
        if !trusted {
            report.valid = false;
            return report;
        }
        let Some(path_checkpoint) = entries
            .iter()
            .find(|entry| entry.chain_id == checkpoint.chain_id && entry.seq == checkpoint.seq)
        else {
            // A valid suffix that starts after the pinned sequence cannot
            // establish continuity to that checkpoint. This is expected for
            // bounded rotation when the old pin has fallen out of the window.
            report.valid = false;
            report.first_invalid_seq = Some(checkpoint.seq);
            return report;
        };
        if path_checkpoint.entry_hash != checkpoint.entry_hash
            // `checkpoint_sig` is excluded from entry_hash by design so a
            // full-history unsigned tail remains representable. A pinned
            // checkpoint, however, must still be present and signed in the
            // inspected file; otherwise stripping its signature would leave
            // the same hash and falsely claim continuity.
            || path_checkpoint.checkpoint_sig.as_deref()
                != checkpoint.checkpoint_sig.as_deref()
        {
            report.valid = false;
            report.first_invalid_seq = Some(checkpoint.seq);
        }
        report
    }

    pub fn verify(path: &Path, public_key: &[u8; 32]) -> ChainVerificationReport {
        Self::read_path(path, public_key).0
    }

    /// Verify one immutable snapshot and return the tip verified in that same
    /// read. Dashboard exports must never re-read a potentially replaced file
    /// after verifying a different snapshot.
    pub fn verify_snapshot(
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Option<ChainedAuditEntry>) {
        let (report, mut entries) = Self::verify_reader(io::Cursor::new(bytes), public_key);
        let tip = report.valid.then(|| entries.pop()).flatten();
        (report, tip)
    }

    /// Verify one immutable snapshot and return the entries parsed from that
    /// same read, only when the whole snapshot verifies. Readers that index
    /// retained evidence use these entries; they never parse a second read or
    /// an unverified snapshot. An invalid snapshot yields no entries.
    pub fn verify_snapshot_entries(
        bytes: &[u8],
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Vec<ChainedAuditEntry>) {
        let (report, entries) = Self::verify_reader(io::Cursor::new(bytes), public_key);
        if report.valid {
            (report, entries)
        } else {
            (report, Vec::new())
        }
    }

    fn read_path(
        path: &Path,
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Vec<ChainedAuditEntry>) {
        match crate::sensitive_file::open_protected_file(
            path,
            crate::sensitive_file::ProtectedFileAccess::ReadOnly,
        ) {
            Ok(file) => Self::verify_reader(BufReader::new(file.into_file()), public_key),
            Err(_) => (Self::invalid_report(), Vec::new()),
        }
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

    fn verify_reader(
        reader: impl BufRead,
        public_key: &[u8; 32],
    ) -> (ChainVerificationReport, Vec<ChainedAuditEntry>) {
        let verifying_key = VerifyingKey::from_bytes(public_key).ok();
        let mut report = Self::invalid_report();
        report.valid = true;
        let mut entries = Vec::new();
        let mut corrupt_seen = false;
        let mut corrupt_before_chain = false;
        for line in reader.lines() {
            let Ok(line) = line else {
                report.valid = false;
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<ChainedAuditEntry>(&line) {
                Ok(entry) => {
                    if corrupt_seen {
                        corrupt_before_chain = true;
                    }
                    entries.push(entry);
                }
                Err(_) if serde_json::from_str::<Value>(&line).is_ok() => {
                    report.legacy_records = report.legacy_records.saturating_add(1);
                    if !entries.is_empty() || looks_like_chain_record(&line) {
                        report.valid = false;
                    }
                }
                Err(_) => {
                    report.trailing_corrupt_lines = report.trailing_corrupt_lines.saturating_add(1);
                    corrupt_seen = true;
                }
            }
        }
        report.records_checked = entries.len() as u64;
        if corrupt_before_chain
            || report.trailing_corrupt_lines > 0
            || verifying_key.is_none()
            || entries.is_empty()
        {
            report.valid = false;
        }
        match validate_entries(&entries, verifying_key.as_ref()) {
            Ok(checkpoints) => report.checkpoints_verified = checkpoints,
            Err((seq, _)) => {
                report.valid = false;
                report.first_invalid_seq = Some(seq);
            }
        }
        (report, entries)
    }
}

/// The failure of a chain's own anchor.
///
/// A later signed entry that verifies under the same key means the key is
/// right and the chain is corrupt: the chain's own corruption is reported, not
/// a key change. A later signed entry that fails under the same key proves the
/// key change. Without any later signed entry the key change cannot be proved
/// and the refusal says so.
fn anchor_failure(
    entries: &[ChainedAuditEntry],
    verifying_key: Option<&VerifyingKey>,
    anchor: &ChainedAuditEntry,
) -> &'static str {
    match later_signed_entry(entries, verifying_key) {
        LaterSigned::Verifies => {
            // A full (history) chain's genesis carries its first event, so the
            // genesis label keys on the anchor's place, not its record mode.
            if anchor.prev_hash == "genesis" {
                "genesis entry lacks a valid signed anchor"
            } else {
                "trimmed chain lacks a valid signed anchor"
            }
        }
        LaterSigned::Fails => CHAIN_KEY_MISMATCH_MARKER,
        LaterSigned::None => CHAIN_KEY_MISMATCH_UNPROVEN_MARKER,
    }
}

fn validate_entries(
    entries: &[ChainedAuditEntry],
    verifying_key: Option<&VerifyingKey>,
) -> Result<u64, (u64, String)> {
    let Some(first) = entries.first() else {
        return Ok(0);
    };
    let mut checkpoints = 0u64;
    let mut expected_seq = first.seq;
    let mut chain_id = first.chain_id.as_str();
    let digest_only = first.event.is_null();
    if !digest_only {
        return Err((
            first.seq,
            "Free evidence must contain only signed digests".into(),
        ));
    }

    for (index, entry) in entries.iter().enumerate() {
        if entry.chain_id.is_empty() || entry.chain_id != chain_id {
            return Err((entry.seq, "chain_id changed".into()));
        }
        if entry.event.is_null() != digest_only {
            return Err((entry.seq, "audit chain contains mixed record modes".into()));
        }
        if index == 0 {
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
                    // A present anchor that does not verify under this key is
                    // a signing-key mismatch, not a corrupt chain: the caller
                    // reports it as such, without the key or the path. A later
                    // signed entry that does verify means the key is right and
                    // the chain itself is corrupt.
                    Some(signature)
                        if !checkpoint_signature_valid(entry, signature, verifying_key) =>
                    {
                        return Err((
                            entry.seq,
                            anchor_failure(entries, verifying_key, entry).into(),
                        ));
                    }
                    Some(_) => {}
                }
            } else if !entry.event.is_null() {
                return Err((
                    entry.seq,
                    "trimmed chain lacks a valid signed anchor".into(),
                ));
            } else {
                match entry.checkpoint_sig.as_deref() {
                    None => {
                        return Err((
                            entry.seq,
                            "trimmed chain lacks a valid signed anchor".into(),
                        ));
                    }
                    Some(signature)
                        if !checkpoint_signature_valid(entry, signature, verifying_key) =>
                    {
                        return Err((
                            entry.seq,
                            anchor_failure(entries, verifying_key, entry).into(),
                        ));
                    }
                    Some(_) => {}
                }
            }
            expected_seq = entry.seq;
        } else {
            expected_seq = expected_seq.saturating_add(1);
            if entry.seq != expected_seq {
                return Err((entry.seq, "sequence gap".into()));
            }
            if entry.prev_hash != entries[index - 1].entry_hash {
                return Err((entry.seq, "predecessor hash mismatch".into()));
            }
        }
        if digest_only && entry.checkpoint_sig.is_none() {
            return Err((
                entry.seq,
                "digest-only entry lacks a required checkpoint signature".into(),
            ));
        }
        if !entry_is_valid(entry) {
            return Err((entry.seq, "entry hash mismatch".into()));
        }
        if let Some(signature) = &entry.checkpoint_sig {
            if !checkpoint_signature_valid(entry, signature, verifying_key) {
                return Err((entry.seq, "checkpoint signature mismatch".into()));
            }
            checkpoints = checkpoints.saturating_add(1);
        }
        chain_id = first.chain_id.as_str();
    }
    Ok(checkpoints)
}

fn entry_is_valid(entry: &ChainedAuditEntry) -> bool {
    entry.event.is_null()
        && is_hex_digest(&entry.event_hash)
        && entry.entry_hash == hash_string(&entry.canonical_entry_string())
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

fn looks_like_chain_record(line: &str) -> bool {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|value| value.as_object().cloned())
        .is_some_and(|object| {
            [
                "seq",
                "chain_id",
                "prev_hash",
                "event_hash",
                "entry_hash",
                "checkpoint_sig",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
        })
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
    fn changed_or_stripped_lookup_id_fails_even_with_a_recomputed_entry_hash() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("baseline.jsonl");
        let writer = AuditChainWriter::new_digest_only(&path, key()).unwrap();
        writer.append(&audit_event(31, "inline-c")).unwrap();
        drop(writer);
        let line = rows(&path).remove(0);
        let public = key().verifying_key().to_bytes();
        assert!(
            ChainVerifier::verify_snapshot(line.as_bytes(), &public)
                .0
                .valid
        );
        for replacement in [Some(Uuid::from_u128(32)), None] {
            let mut forged: ChainedAuditEntry = serde_json::from_str(&line).unwrap();
            forged.event_id = replacement;
            // Only the public entry hash is recomputed; the signature is kept.
            forged.entry_hash = hash_string(&forged.canonical_entry_string());
            let bytes = serde_json::to_vec(&forged).unwrap();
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
        for index in 0..3u128 {
            // Reopen for every append: persisted sequence, key and mode recovery.
            let writer = AuditChainWriter::new_bounded_digest_only(&path, key(), 4).unwrap();
            writer.append(&audit_event(41 + index, "inline-d")).unwrap();
        }
        let retained = rows(&path);
        assert_eq!(retained.len(), 4);
        assert_eq!(
            retained[0], legacy[1],
            "the retained legacy record keeps its exact bytes"
        );
        let entries: Vec<ChainedAuditEntry> = retained
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            vec![2, 3, 4, 5]
        );
        assert!(entries[0].event_id.is_none());
        for (offset, entry) in (0u128..).zip(&entries[1..]) {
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

    /// A row written before `route_canonical` existed serialises
    /// byte-identically on this binary, so its signed digest holds; a new row
    /// that carries the field ties to its signed digest through the stored
    /// JSON, which is what an older reader checks (its typed view would just
    /// drop the field).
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
