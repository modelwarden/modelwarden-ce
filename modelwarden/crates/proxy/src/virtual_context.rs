//! Virtual Context (`pi-vctx`) core engine: empty-tool-result wrapping,
//! prompt-cache-aware batch L3 paging, monotonic warm-prefix stub replay,
//! and private `0600` session-isolated observation recall (`mw_read_ref`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mw_core::sensitive_file::{
    create_private_directory_tree, read_sensitive_file_sync, remove_non_symlink_owned_file_sync,
    write_protected_file_sync,
};
use mw_core::types::ProviderFormat;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Explicit replacement envelope for silent empty tool results (`""`,
/// whitespace-only strings, `[]`, `{}`).
pub const EMPTY_TOOL_RESULT_ENVELOPE: &str = "[EMPTY_RESULT: tool returned empty output (0 bytes)]";

/// Tool name advertised in paged-out observation stubs for line-sliced recall.
pub const MW_READ_REF_TOOL_NAME: &str = "mw_read_ref";

/// Prefix carried by every paged-out observation stub.
pub const PAGED_OUT_STUB_PREFIX: &str = "[Paged out #obs_";

/// Maximum monotonic stub table entries retained per session to bound memory.
const MAX_PAGED_TABLE_ENTRIES_PER_SESSION: usize = 4096;

/// Maximum sessions tracked in memory by a [`VirtualContextStore`].
const MAX_TRACKED_SESSIONS: usize = 1024;

/// Default bytes-per-token heuristic matching `context_gate.rs`.
const APPROX_BYTES_PER_TOKEN: usize = 4;

pub use mw_core::config::VirtualContextPolicy;

/// Telemetry returned by [`VirtualContextStore::apply_to_request`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualContextStats {
    pub empty_results_wrapped: usize,
    pub previously_paged_reapplied: usize,
    pub newly_evicted_refs: usize,
    pub evicted_bytes: usize,
    pub estimated_total_tokens: usize,
    pub estimated_evictable_tokens: usize,
    pub estimated_surviving_prefix_tokens: usize,
    pub batch_eviction_triggered: bool,
    pub paged_ref_ids: Vec<String>,
}

/// Pure cloud break-even and local fixed-KV high-water eviction predicate.
///
/// - Cloud prompt-cached providers: evict a cold batch iff
///   `R * c * B > (w - c) * S`, where `R = remaining_turns_estimate`,
///   `c = cache_read_weight`, `w = cache_write_weight`,
///   `B = evictable_tokens`, and `S = surviving_prefix_tokens`.
/// - Local fixed-KV providers (`is_local_fixed_kv == true`): evict iff
///   `total_tokens >= local_kv_high_water_tokens`.
pub fn should_evict_batch(
    evictable_tokens: usize,
    surviving_prefix_tokens: usize,
    total_tokens: usize,
    is_local_fixed_kv: bool,
    policy: &VirtualContextPolicy,
) -> bool {
    if !policy.paging_enabled || evictable_tokens == 0 {
        return false;
    }
    if is_local_fixed_kv {
        return total_tokens >= policy.local_kv_high_water_tokens as usize;
    }
    let r = policy.remaining_turns_estimate;
    let c = policy.cache_read_weight;
    let w = policy.cache_write_weight;
    if !r.is_finite() || !c.is_finite() || !w.is_finite() || r <= 0.0 || c < 0.0 || w < 0.0 {
        return false;
    }
    let b = evictable_tokens as f64;
    let s = surviving_prefix_tokens as f64;
    let savings = r * c * b;
    let rewrite_penalty = (w - c) * s;
    savings > rewrite_penalty
}

/// Normalize silent empty tool outputs (`""`, whitespace-only, `[]`, `{}`) in
/// place across OpenAI Chat, OpenAI Responses, Anthropic Messages, and Gemini
/// request bodies without touching any non-empty turn.
///
/// Returns the exact number of empty tool results wrapped.
pub fn wrap_empty_tool_results(body: &mut Value, format: ProviderFormat) -> usize {
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => wrap_openai_chat_empty(body),
        ProviderFormat::OpenAIResponses => wrap_openai_responses_empty(body),
        ProviderFormat::Anthropic | ProviderFormat::Bedrock => wrap_anthropic_empty(body),
        ProviderFormat::Gemini => wrap_gemini_empty(body),
        ProviderFormat::Mcp => 0,
    }
}

fn is_empty_tool_payload(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(items)) => {
            items.is_empty()
                || items.iter().all(|item| {
                    item.as_object().is_some_and(|obj| {
                        let kind = obj.get("type").and_then(Value::as_str);
                        matches!(kind, Some("text" | "input_text" | "output_text"))
                            && obj
                                .get("text")
                                .and_then(Value::as_str)
                                .is_some_and(|text| text.trim().is_empty())
                    })
                })
        }
        Some(Value::Object(map)) => map.is_empty(),
        Some(Value::Bool(_) | Value::Number(_)) => false,
    }
}

fn wrap_openai_chat_empty(body: &mut Value) -> usize {
    let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut wrapped = 0;
    for msg in messages {
        let Some(obj) = msg.as_object_mut() else {
            continue;
        };
        if obj.get("role").and_then(Value::as_str) != Some("tool") {
            continue;
        }
        if is_empty_tool_payload(obj.get("content")) {
            obj.insert(
                "content".to_string(),
                Value::String(EMPTY_TOOL_RESULT_ENVELOPE.to_string()),
            );
            wrapped += 1;
        }
    }
    wrapped
}

fn wrap_openai_responses_empty(body: &mut Value) -> usize {
    let Some(input) = body.get_mut("input").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut wrapped = 0;
    for item in input {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) != Some("function_call_output") {
            continue;
        }
        if is_empty_tool_payload(obj.get("output")) {
            obj.insert(
                "output".to_string(),
                Value::String(EMPTY_TOOL_RESULT_ENVELOPE.to_string()),
            );
            wrapped += 1;
        }
    }
    wrapped
}

fn wrap_anthropic_empty(body: &mut Value) -> usize {
    let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut wrapped = 0;
    for msg in messages {
        let Some(content) = msg.get_mut("content").and_then(Value::as_array_mut) else {
            continue;
        };
        for block in content {
            let Some(obj) = block.as_object_mut() else {
                continue;
            };
            if obj.get("type").and_then(Value::as_str) != Some("tool_result") {
                continue;
            }
            if is_empty_tool_payload(obj.get("content")) {
                obj.insert(
                    "content".to_string(),
                    Value::String(EMPTY_TOOL_RESULT_ENVELOPE.to_string()),
                );
                wrapped += 1;
            }
        }
    }
    wrapped
}

fn wrap_gemini_empty(body: &mut Value) -> usize {
    let Some(contents) = body.get_mut("contents").and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut wrapped = 0;
    for content in contents {
        let Some(parts) = content.get_mut("parts").and_then(Value::as_array_mut) else {
            continue;
        };
        for part in parts {
            let Some(part_obj) = part.as_object_mut() else {
                continue;
            };
            let fr_key = if part_obj.contains_key("functionResponse") {
                "functionResponse"
            } else if part_obj.contains_key("function_response") {
                "function_response"
            } else {
                continue;
            };
            let Some(fr) = part_obj.get_mut(fr_key).and_then(Value::as_object_mut) else {
                continue;
            };
            let resp = fr.get("response");
            if is_empty_tool_payload(resp) {
                fr.insert(
                    "response".to_string(),
                    json!({ "result": EMPTY_TOOL_RESULT_ENVELOPE }),
                );
                wrapped += 1;
                continue;
            }
            if let Some(Value::Object(resp_map)) = fr.get_mut("response")
                && !resp_map.is_empty()
                && resp_map
                    .values()
                    .all(|val| is_empty_tool_payload(Some(val)))
            {
                if resp_map.len() == 1 {
                    if let Some((_, val)) = resp_map.iter_mut().next() {
                        *val = Value::String(EMPTY_TOOL_RESULT_ENVELOPE.to_string());
                    }
                } else {
                    *resp_map = serde_json::Map::from_iter([(
                        "result".to_string(),
                        Value::String(EMPTY_TOOL_RESULT_ENVELOPE.to_string()),
                    )]);
                }
                wrapped += 1;
            }
        }
    }
    wrapped
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PagedSlotKey {
    call_id: Option<String>,
    content_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
struct StoredRefMeta {
    owner_session: String,
    path: PathBuf,
    byte_len: u64,
    line_count: usize,
    created_at_unix_secs: u64,
    ttl_secs: u64,
}

#[derive(Debug, Default)]
struct SessionContextState {
    /// Monotonic mapping from `(call_id, content_sha256)` to the exact stub
    /// string already sent to the upstream model so warm KV prefixes stay
    /// byte-exact on subsequent turns.
    paged_stubs: HashMap<PagedSlotKey, String>,
    paged_stub_order: VecDeque<PagedSlotKey>,
    /// Currently live on-disk observation refs owned by this session.
    refs: HashMap<String, StoredRefMeta>,
    ref_order: VecDeque<String>,
    disk_bytes: u64,
}

#[derive(Debug, Default)]
struct StoreInner {
    sessions: HashMap<String, SessionContextState>,
    session_order: VecDeque<String>,
}

/// Session-scoped private `0600` observation store for virtual context L3
/// paging and `mw_read_ref` recall.
pub struct VirtualContextStore {
    root_dir: PathBuf,
    inner: Mutex<StoreInner>,
}

impl std::fmt::Debug for VirtualContextStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualContextStore")
            .field("root_dir", &self.root_dir)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct ExtractedSlot {
    container_idx: usize,
    block_idx: Option<usize>,
    turn_index: usize,
    slot_key: PagedSlotKey,
    text: String,
}

impl VirtualContextStore {
    /// Create a store rooted at `root_dir`, creating the private (`0700`)
    /// directory tree if absent.
    pub fn new(root_dir: PathBuf) -> io::Result<Self> {
        create_private_directory_tree(&root_dir)?;
        Ok(Self {
            root_dir,
            inner: Mutex::new(StoreInner::default()),
        })
    }

    /// Create a store rooted at `root_dir` without creating directories until
    /// the first observation eviction writes a ref file (keeps test fixtures
    /// and zero-eviction runs free of empty temp directories).
    pub fn new_lazy(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            inner: Mutex::new(StoreInner::default()),
        }
    }

    /// Root directory under which session-scoped `0600` observation files live.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Convenience wrapper around [`wrap_empty_tool_results`].
    pub fn wrap_empty_tool_results(body: &mut Value, format: ProviderFormat) -> usize {
        wrap_empty_tool_results(body, format)
    }

    /// Convenience wrapper around [`should_evict_batch`].
    pub fn should_evict_batch(
        evictable_tokens: usize,
        surviving_prefix_tokens: usize,
        total_tokens: usize,
        is_local_fixed_kv: bool,
        policy: &VirtualContextPolicy,
    ) -> bool {
        should_evict_batch(
            evictable_tokens,
            surviving_prefix_tokens,
            total_tokens,
            is_local_fixed_kv,
            policy,
        )
    }

    /// Apply virtual-context normalization, monotonic warm-prefix stub replay,
    /// and optional batch L3 paging to a single outbound provider request body.
    pub fn apply_to_request(
        &self,
        session_key: &str,
        body: &mut Value,
        format: ProviderFormat,
        is_local_fixed_kv: bool,
        policy: &VirtualContextPolicy,
    ) -> VirtualContextStats {
        let now_unix = now_unix_secs();
        self.apply_to_request_at(
            session_key,
            body,
            format,
            is_local_fixed_kv,
            policy,
            now_unix,
        )
    }

    /// Deterministic-clock entry point used by [`Self::apply_to_request`] and
    /// unit tests.
    pub fn apply_to_request_at(
        &self,
        session_key: &str,
        body: &mut Value,
        format: ProviderFormat,
        is_local_fixed_kv: bool,
        policy: &VirtualContextPolicy,
        now_unix_secs: u64,
    ) -> VirtualContextStats {
        let mut stats = VirtualContextStats::default();

        if policy.empty_result_wrapping {
            stats.empty_results_wrapped = wrap_empty_tool_results(body, format.clone());
        }

        if !policy.paging_enabled || session_key.trim().is_empty() {
            stats.estimated_total_tokens = estimate_json_tokens(body);
            return stats;
        }

        let slots = extract_tool_slots(body, &format);
        if slots.is_empty() {
            stats.estimated_total_tokens = estimate_json_tokens(body);
            return stats;
        }

        let total_turns = slots
            .iter()
            .map(|slot| slot.turn_index)
            .max()
            .map_or(0, |max_turn| max_turn + 1);

        // Phase 1: monotonically re-apply previously issued stubs so warm KV
        // prefixes remain byte-exact on subsequent turns.
        let mut unpaged_indices: Vec<usize> = Vec::new();
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(session) = inner.sessions.get_mut(session_key) {
                prune_session_expired(session, now_unix_secs);
                for (slot_idx, slot) in slots.iter().enumerate() {
                    if let Some(stub) = session.paged_stubs.get(&slot.slot_key) {
                        replace_tool_slot(body, &format, slot, stub);
                        stats.previously_paged_reapplied += 1;
                    } else {
                        unpaged_indices.push(slot_idx);
                    }
                }
            } else {
                unpaged_indices.extend(0..slots.len());
            }
        }

        // Phase 2: evaluate cold unpaged bulky tool results against break-even
        // or local fixed-KV high-water math.
        let total_bytes = serialized_len(body);
        let total_tokens = total_bytes / APPROX_BYTES_PER_TOKEN;
        stats.estimated_total_tokens = total_tokens;

        let mut cold_candidates: Vec<usize> = Vec::new();
        let mut evictable_bytes: usize = 0;
        let mut first_cold_container_idx: Option<usize> = None;

        for slot_idx in unpaged_indices {
            let slot = &slots[slot_idx];
            if is_already_wrapped_or_paged(&slot.text) {
                continue;
            }
            let is_cold = slot.turn_index.saturating_add(policy.hot_recent_turns) < total_turns;
            if !is_cold {
                continue;
            }
            if slot.text.chars().count() < policy.min_evict_chars {
                continue;
            }
            let est_stub_len = 104usize;
            if slot.text.len() <= est_stub_len {
                continue;
            }
            evictable_bytes =
                evictable_bytes.saturating_add(slot.text.len().saturating_sub(est_stub_len));
            first_cold_container_idx = Some(match first_cold_container_idx {
                Some(prev) => prev.min(slot.container_idx),
                None => slot.container_idx,
            });
            cold_candidates.push(slot_idx);
        }

        let evictable_tokens = evictable_bytes / APPROX_BYTES_PER_TOKEN;
        stats.estimated_evictable_tokens = evictable_tokens;

        let surviving_prefix_tokens = if let Some(first_idx) = first_cold_container_idx {
            let unchanged_prefix_bytes = estimate_unchanged_prefix_bytes(body, &format, first_idx);
            total_bytes
                .saturating_sub(unchanged_prefix_bytes)
                .saturating_sub(evictable_bytes)
                / APPROX_BYTES_PER_TOKEN
        } else {
            0
        };
        stats.estimated_surviving_prefix_tokens = surviving_prefix_tokens;

        if !should_evict_batch(
            evictable_tokens,
            surviving_prefix_tokens,
            total_tokens,
            is_local_fixed_kv,
            policy,
        ) {
            return stats;
        }

        stats.batch_eviction_triggered = true;

        let session_dir = self.session_dir_path(session_key);
        if let Err(err) = create_private_directory_tree(&session_dir) {
            tracing::warn!(
                error = %err,
                "virtual_context failed to create private session directory; skipping eviction"
            );
            stats.batch_eviction_triggered = false;
            return stats;
        }

        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        touch_session_lru(&mut inner, session_key);
        let session = inner.sessions.entry(session_key.to_string()).or_default();
        prune_session_expired(session, now_unix_secs);

        for slot_idx in cold_candidates {
            let slot = &slots[slot_idx];
            let byte_len = slot.text.len() as u64;
            if byte_len > policy.max_session_bytes {
                continue;
            }
            let line_count = count_lines(&slot.text);
            let ref_id = deterministic_ref_id(session_key, &slot.slot_key);
            let file_path = session_dir.join(format!("{ref_id}.txt"));

            // Enforce per-session disk quota before writing the new file.
            if !session.refs.contains_key(&ref_id) {
                while session.disk_bytes.saturating_add(byte_len) > policy.max_session_bytes {
                    let Some(oldest_ref) = session.ref_order.pop_front() else {
                        break;
                    };
                    if let Some(removed) = session.refs.remove(&oldest_ref) {
                        session.disk_bytes = session.disk_bytes.saturating_sub(removed.byte_len);
                        let _ = remove_non_symlink_owned_file_sync(&removed.path);
                    }
                }
            }

            if let Err(err) = write_protected_file_sync(&file_path, slot.text.as_bytes()) {
                tracing::warn!(
                    ref_id = %ref_id,
                    error = %err,
                    "virtual_context failed to write protected 0600 ref file; keeping raw output"
                );
                continue;
            }

            if let Some(prev) = session.refs.remove(&ref_id) {
                session.disk_bytes = session.disk_bytes.saturating_sub(prev.byte_len);
                session.ref_order.retain(|id| id != &ref_id);
            }
            session.disk_bytes = session.disk_bytes.saturating_add(byte_len);
            session.ref_order.push_back(ref_id.clone());
            session.refs.insert(
                ref_id.clone(),
                StoredRefMeta {
                    owner_session: session_key.to_string(),
                    path: file_path,
                    byte_len,
                    line_count,
                    created_at_unix_secs: now_unix_secs,
                    ttl_secs: policy.ttl_secs,
                },
            );

            let stub = format_paged_stub(&ref_id, slot.text.len(), line_count);
            record_monotonic_stub(session, slot.slot_key.clone(), stub.clone());
            replace_tool_slot(body, &format, slot, &stub);

            stats.newly_evicted_refs += 1;
            stats.evicted_bytes = stats.evicted_bytes.saturating_add(slot.text.len());
            stats.paged_ref_ids.push(ref_id);
        }

        stats
    }

    /// Recall a line slice (`offset_lines`, `limit_lines`) from a paged-out
    /// observation owned by `session_key`.
    ///
    /// Strictly enforces:
    /// - valid `obs_<hex>` ref syntax (rejecting path traversal / control chars)
    /// - session ownership (rejecting cross-session ref access)
    /// - TTL expiration
    /// - `0600` owner-only protected reads via `mw_core::sensitive_file`
    pub fn read_ref(
        &self,
        session_key: &str,
        ref_id: &str,
        offset_lines: usize,
        limit_lines: usize,
    ) -> Result<String, String> {
        self.read_ref_at(
            session_key,
            ref_id,
            offset_lines,
            limit_lines,
            now_unix_secs(),
        )
    }

    /// Deterministic-clock variant of [`Self::read_ref`].
    pub fn read_ref_at(
        &self,
        session_key: &str,
        ref_id: &str,
        offset_lines: usize,
        limit_lines: usize,
        now_unix_secs: u64,
    ) -> Result<String, String> {
        if session_key.trim().is_empty() {
            return Err("session_key is required to read a virtual context reference".to_string());
        }
        if !is_valid_ref_id(ref_id) {
            return Err(format!(
                "invalid ref_id '{ref_id}': expected format 'obs_<hex>' with no path separators"
            ));
        }

        let meta = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(session) = inner.sessions.get_mut(session_key) else {
                return Err(format!(
                    "reference '{ref_id}' not found or not owned by this session"
                ));
            };
            prune_session_expired(session, now_unix_secs);
            let Some(meta) = session.refs.get(ref_id).cloned() else {
                return Err(format!(
                    "reference '{ref_id}' not found, expired, or not owned by this session"
                ));
            };
            if meta.owner_session != session_key {
                return Err(format!(
                    "reference '{ref_id}' not found or not owned by this session"
                ));
            }
            if is_expired(meta.created_at_unix_secs, meta.ttl_secs, now_unix_secs) {
                if let Some(removed) = session.refs.remove(ref_id) {
                    session.disk_bytes = session.disk_bytes.saturating_sub(removed.byte_len);
                    session.ref_order.retain(|id| id != ref_id);
                    let _ = remove_non_symlink_owned_file_sync(&removed.path);
                }
                return Err(format!(
                    "reference '{ref_id}' has expired and been evicted; re-run the originating tool if still needed"
                ));
            }
            meta
        };

        let max_bytes = usize::try_from(meta.byte_len)
            .unwrap_or(usize::MAX)
            .saturating_add(1024);
        let bytes = read_sensitive_file_sync(&meta.path, max_bytes).map_err(|err| {
            format!(
                "failed to read protected reference '{ref_id}' (file missing, expired, or unsafe permissions): {err}"
            )
        })?;
        let content = std::str::from_utf8(bytes.as_slice())
            .map_err(|err| format!("reference '{ref_id}' is not valid UTF-8: {err}"))?;
        if content.is_empty() {
            return Ok(EMPTY_TOOL_RESULT_ENVELOPE.to_string());
        }
        if limit_lines == 0 {
            return Ok(format!(
                "[EMPTY_RESULT: limit_lines=0 requested for {ref_id} (total_lines={})]",
                meta.line_count
            ));
        }

        let lines: Vec<&str> = content.lines().collect();
        if offset_lines >= lines.len() {
            return Ok(format!(
                "[EMPTY_RESULT: offset_lines={offset_lines} is beyond end of {ref_id} (total_lines={})]",
                lines.len()
            ));
        }
        let end = offset_lines.saturating_add(limit_lines).min(lines.len());
        Ok(lines[offset_lines..end].join("\n"))
    }

    /// Purge all expired observation files across all tracked sessions and
    /// return the number of evicted refs.
    pub fn prune_expired(&self, now_unix_secs: u64) -> usize {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut evicted = 0;
        for session in inner.sessions.values_mut() {
            evicted += prune_session_expired(session, now_unix_secs);
        }
        evicted
    }

    /// Inspect the on-disk path of a live ref for `session_key` (useful for
    /// diagnostics and permission verification tests).
    pub fn ref_file_path(&self, session_key: &str, ref_id: &str) -> Option<PathBuf> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .sessions
            .get(session_key)?
            .refs
            .get(ref_id)
            .map(|meta| meta.path.clone())
    }

    fn session_dir_path(&self, session_key: &str) -> PathBuf {
        let digest = sha256_hex(session_key.as_bytes());
        self.root_dir.join(format!("sess_{}", &digest[..32]))
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

fn is_expired(created_at: u64, ttl_secs: u64, now: u64) -> bool {
    now.saturating_sub(created_at) >= ttl_secs
}

fn prune_session_expired(session: &mut SessionContextState, now_unix_secs: u64) -> usize {
    let expired_ids: Vec<String> = session
        .refs
        .iter()
        .filter(|(_, meta)| is_expired(meta.created_at_unix_secs, meta.ttl_secs, now_unix_secs))
        .map(|(id, _)| id.clone())
        .collect();
    for id in &expired_ids {
        if let Some(removed) = session.refs.remove(id) {
            session.disk_bytes = session.disk_bytes.saturating_sub(removed.byte_len);
            let _ = remove_non_symlink_owned_file_sync(&removed.path);
        }
    }
    if !expired_ids.is_empty() {
        session.ref_order.retain(|id| session.refs.contains_key(id));
    }
    expired_ids.len()
}

fn touch_session_lru(inner: &mut StoreInner, session_key: &str) {
    inner.session_order.retain(|key| key != session_key);
    inner.session_order.push_back(session_key.to_string());
    while inner.session_order.len() > MAX_TRACKED_SESSIONS {
        if let Some(oldest) = inner.session_order.pop_front()
            && let Some(evicted) = inner.sessions.remove(&oldest)
        {
            for (_, meta) in evicted.refs {
                let _ = remove_non_symlink_owned_file_sync(&meta.path);
            }
        }
    }
}

fn record_monotonic_stub(session: &mut SessionContextState, key: PagedSlotKey, stub: String) {
    if session.paged_stubs.contains_key(&key) {
        return;
    }
    session.paged_stub_order.push_back(key.clone());
    session.paged_stubs.insert(key, stub);
    while session.paged_stub_order.len() > MAX_PAGED_TABLE_ENTRIES_PER_SESSION {
        if let Some(oldest) = session.paged_stub_order.pop_front() {
            session.paged_stubs.remove(&oldest);
        }
    }
}

fn is_valid_ref_id(ref_id: &str) -> bool {
    let Some(hex) = ref_id.strip_prefix("obs_") else {
        return false;
    };
    !hex.is_empty()
        && hex.len() <= 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn deterministic_ref_id(session_key: &str, slot_key: &PagedSlotKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_key.as_bytes());
    hasher.update([0u8]);
    if let Some(call_id) = &slot_key.call_id {
        hasher.update(call_id.as_bytes());
    }
    hasher.update([0u8]);
    hasher.update(slot_key.content_sha256);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("obs_{hex}")
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

fn format_paged_stub(ref_id: &str, byte_len: usize, line_count: usize) -> String {
    format!(
        "[Paged out #{ref_id} | bytes={byte_len} lines={line_count} | recall via {MW_READ_REF_TOOL_NAME}(ref_id=\"{ref_id}\")]"
    )
}

fn is_already_wrapped_or_paged(text: &str) -> bool {
    text == EMPTY_TOOL_RESULT_ENVELOPE || text.starts_with(PAGED_OUT_STUB_PREFIX)
}

fn serialized_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(0, |bytes| bytes.len())
}

fn estimate_json_tokens(value: &Value) -> usize {
    serialized_len(value) / APPROX_BYTES_PER_TOKEN
}

fn extract_pure_text_content(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => {
            if items.is_empty() {
                return None;
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                let obj = item.as_object()?;
                let kind = obj.get("type").and_then(Value::as_str)?;
                if !matches!(kind, "text" | "input_text" | "output_text") {
                    return None;
                }
                let text = obj.get("text").and_then(Value::as_str)?;
                parts.push(text);
            }
            Some(parts.join("\n"))
        }
        _ => None,
    }
}

fn extract_tool_slots(body: &Value, format: &ProviderFormat) -> Vec<ExtractedSlot> {
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => extract_openai_chat_slots(body),
        ProviderFormat::OpenAIResponses => extract_openai_responses_slots(body),
        ProviderFormat::Anthropic | ProviderFormat::Bedrock => extract_anthropic_slots(body),
        ProviderFormat::Gemini => extract_gemini_slots(body),
        ProviderFormat::Mcp => Vec::new(),
    }
}

fn extract_openai_chat_slots(body: &Value) -> Vec<ExtractedSlot> {
    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    let mut turn_index: usize = 0;
    let mut has_started_turn = false;
    let mut in_assistant_turn = false;

    for (idx, msg) in messages.iter().enumerate() {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or_default();
        match role {
            "system" | "developer" => {}
            "user" => {
                if has_started_turn {
                    turn_index += 1;
                }
                has_started_turn = true;
                in_assistant_turn = false;
            }
            "assistant" => {
                if has_started_turn {
                    turn_index += 1;
                }
                has_started_turn = true;
                in_assistant_turn = true;
            }
            "tool" => {
                if !in_assistant_turn {
                    if has_started_turn {
                        turn_index += 1;
                    }
                    has_started_turn = true;
                }
                if let Some(text) = extract_pure_text_content(msg.get("content")) {
                    let call_id = msg
                        .get("tool_call_id")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| Some(format!("chat_tool:{idx}")));
                    let content_sha256 = sha256_bytes(text.as_bytes());
                    slots.push(ExtractedSlot {
                        container_idx: idx,
                        block_idx: None,
                        turn_index,
                        slot_key: PagedSlotKey {
                            call_id,
                            content_sha256,
                        },
                        text,
                    });
                }
            }
            _ => {}
        }
    }
    slots
}

fn extract_openai_responses_slots(body: &Value) -> Vec<ExtractedSlot> {
    let Some(input) = body.get("input").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    let mut turn_index: usize = 0;
    let mut has_started_turn = false;
    let mut in_call_group = false;
    let mut saw_output_in_group = false;

    for (idx, item) in input.iter().enumerate() {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
        let role = item.get("role").and_then(Value::as_str).unwrap_or_default();
        if item_type == "function_call" {
            if !in_call_group || saw_output_in_group {
                if has_started_turn {
                    turn_index += 1;
                }
                has_started_turn = true;
                in_call_group = true;
                saw_output_in_group = false;
            }
        } else if item_type == "function_call_output" {
            if !in_call_group {
                if has_started_turn {
                    turn_index += 1;
                }
                has_started_turn = true;
            } else {
                saw_output_in_group = true;
            }
            if let Some(text) = extract_pure_text_content(item.get("output")) {
                let call_id = item
                    .get("call_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| Some(format!("resp_tool:{idx}")));
                let content_sha256 = sha256_bytes(text.as_bytes());
                slots.push(ExtractedSlot {
                    container_idx: idx,
                    block_idx: None,
                    turn_index,
                    slot_key: PagedSlotKey {
                        call_id,
                        content_sha256,
                    },
                    text,
                });
            }
        } else if matches!(role, "user" | "assistant") || item_type == "message" {
            if has_started_turn {
                turn_index += 1;
            }
            has_started_turn = true;
            in_call_group = false;
            saw_output_in_group = false;
        }
    }
    slots
}

fn extract_anthropic_slots(body: &Value) -> Vec<ExtractedSlot> {
    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    let mut turn_index: usize = 0;
    let mut has_started_turn = false;
    let mut in_assistant_turn = false;

    for (idx, msg) in messages.iter().enumerate() {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or_default();
        let is_tool_result_msg =
            msg.get("content")
                .and_then(Value::as_array)
                .is_some_and(|blocks| {
                    !blocks.is_empty()
                        && blocks
                            .iter()
                            .all(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
                });

        if role == "assistant" {
            if has_started_turn {
                turn_index += 1;
            }
            has_started_turn = true;
            in_assistant_turn = true;
            continue;
        }
        if role == "user" {
            if !is_tool_result_msg || !in_assistant_turn {
                if has_started_turn {
                    turn_index += 1;
                }
                has_started_turn = true;
            }
            in_assistant_turn = false;
        }

        let Some(blocks) = msg.get("content").and_then(Value::as_array) else {
            continue;
        };
        for (block_idx, block) in blocks.iter().enumerate() {
            if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                continue;
            }
            if let Some(text) = extract_pure_text_content(block.get("content")) {
                let call_id = block
                    .get("tool_use_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| Some(format!("anthropic_tool:{idx}:{block_idx}")));
                let content_sha256 = sha256_bytes(text.as_bytes());
                slots.push(ExtractedSlot {
                    container_idx: idx,
                    block_idx: Some(block_idx),
                    turn_index,
                    slot_key: PagedSlotKey {
                        call_id,
                        content_sha256,
                    },
                    text,
                });
            }
        }
    }
    slots
}

fn extract_gemini_response_text(fr: &serde_json::Map<String, Value>) -> Option<String> {
    let resp = fr.get("response")?;
    match resp {
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => {
            if map.contains_key("inlineData") || map.contains_key("inline_data") {
                return None;
            }
            if map.len() == 1
                && let Some(Value::String(s)) = map
                    .get("result")
                    .or_else(|| map.get("output"))
                    .or_else(|| map.get("content"))
            {
                return Some(s.clone());
            }
            serde_json::to_string(resp).ok()
        }
        _ => None,
    }
}

fn extract_gemini_slots(body: &Value) -> Vec<ExtractedSlot> {
    let Some(contents) = body.get("contents").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut slots = Vec::new();
    let mut turn_index: usize = 0;
    let mut has_started_turn = false;
    let mut in_model_turn = false;
    let mut fn_ordinals: HashMap<String, usize> = HashMap::new();

    for (idx, content) in contents.iter().enumerate() {
        let role = content
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let parts = content
            .get("parts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let is_fr_only = !parts.is_empty()
            && parts.iter().all(|p| {
                p.get("functionResponse").is_some() || p.get("function_response").is_some()
            });

        if role == "model" {
            if has_started_turn {
                turn_index += 1;
            }
            has_started_turn = true;
            in_model_turn = true;
            continue;
        }
        if !is_fr_only || !in_model_turn {
            if has_started_turn {
                turn_index += 1;
            }
            has_started_turn = true;
        }
        in_model_turn = false;

        for (part_idx, part) in parts.iter().enumerate() {
            let Some(fr) = part
                .get("functionResponse")
                .or_else(|| part.get("function_response"))
                .and_then(Value::as_object)
            else {
                continue;
            };
            let Some(text) = extract_gemini_response_text(fr) else {
                continue;
            };
            let name = fr
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("function")
                .to_string();
            let ordinal = {
                let entry = fn_ordinals.entry(name.clone()).or_insert(0);
                let current = *entry;
                *entry += 1;
                current
            };
            let call_id = fr
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| Some(format!("gemini:{name}:{ordinal}")));
            let content_sha256 = sha256_bytes(text.as_bytes());
            slots.push(ExtractedSlot {
                container_idx: idx,
                block_idx: Some(part_idx),
                turn_index,
                slot_key: PagedSlotKey {
                    call_id,
                    content_sha256,
                },
                text,
            });
        }
    }
    slots
}

fn replace_tool_slot(body: &mut Value, format: &ProviderFormat, slot: &ExtractedSlot, stub: &str) {
    match format {
        ProviderFormat::OpenAI | ProviderFormat::Ollama => {
            if let Some(msg) = body
                .get_mut("messages")
                .and_then(Value::as_array_mut)
                .and_then(|arr| arr.get_mut(slot.container_idx))
                .and_then(Value::as_object_mut)
            {
                msg.insert("content".to_string(), Value::String(stub.to_string()));
            }
        }
        ProviderFormat::OpenAIResponses => {
            if let Some(item) = body
                .get_mut("input")
                .and_then(Value::as_array_mut)
                .and_then(|arr| arr.get_mut(slot.container_idx))
                .and_then(Value::as_object_mut)
            {
                item.insert("output".to_string(), Value::String(stub.to_string()));
            }
        }
        ProviderFormat::Anthropic | ProviderFormat::Bedrock => {
            if let Some(block_idx) = slot.block_idx
                && let Some(block) = body
                    .get_mut("messages")
                    .and_then(Value::as_array_mut)
                    .and_then(|arr| arr.get_mut(slot.container_idx))
                    .and_then(|m| m.get_mut("content"))
                    .and_then(Value::as_array_mut)
                    .and_then(|blocks| blocks.get_mut(block_idx))
                    .and_then(Value::as_object_mut)
            {
                block.insert("content".to_string(), Value::String(stub.to_string()));
            }
        }
        ProviderFormat::Gemini => {
            if let Some(part_idx) = slot.block_idx
                && let Some(part_obj) = body
                    .get_mut("contents")
                    .and_then(Value::as_array_mut)
                    .and_then(|arr| arr.get_mut(slot.container_idx))
                    .and_then(|c| c.get_mut("parts"))
                    .and_then(Value::as_array_mut)
                    .and_then(|parts| parts.get_mut(part_idx))
                    .and_then(Value::as_object_mut)
            {
                let fr_key = if part_obj.contains_key("functionResponse") {
                    "functionResponse"
                } else {
                    "function_response"
                };
                if let Some(fr) = part_obj.get_mut(fr_key).and_then(Value::as_object_mut) {
                    fr.insert("response".to_string(), json!({ "result": stub }));
                }
            }
        }
        ProviderFormat::Mcp => {}
    }
}

fn estimate_unchanged_prefix_bytes(
    body: &Value,
    format: &ProviderFormat,
    first_cold_container_idx: usize,
) -> usize {
    let array_key = match format {
        ProviderFormat::OpenAI
        | ProviderFormat::Ollama
        | ProviderFormat::Anthropic
        | ProviderFormat::Bedrock => "messages",
        ProviderFormat::OpenAIResponses => "input",
        ProviderFormat::Gemini => "contents",
        ProviderFormat::Mcp => return 0,
    };
    let mut prefix_bytes = 0usize;
    if let Some(obj) = body.as_object() {
        for (key, value) in obj {
            if key != array_key {
                prefix_bytes = prefix_bytes.saturating_add(serialized_len(value));
            }
        }
    }
    if let Some(items) = body.get(array_key).and_then(Value::as_array) {
        for item in items.iter().take(first_cold_container_idx) {
            prefix_bytes = prefix_bytes.saturating_add(serialized_len(item));
        }
    }
    prefix_bytes
}

#[derive(Debug, Deserialize)]
struct VirtualContextReadRefRequest {
    session_id: String,
    ref_id: String,
    #[serde(default)]
    offset_lines: usize,
    #[serde(default = "default_read_ref_limit_lines")]
    limit_lines: usize,
}

fn default_read_ref_limit_lines() -> usize {
    200
}

/// Authenticated hook endpoint `POST /v1/hooks/virtual-context/read-ref` for
/// session-isolated line-sliced recall of L3 paged-out observations (`mw_read_ref`).
pub(crate) async fn handle_hook_virtual_context_read_ref(
    axum::extract::State(state): axum::extract::State<crate::server::AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::Json;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    if state.kill_switch.is_active().await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "error": crate::pipeline::capacity::KILL_SWITCH_DENY_REASON,
            })),
        )
            .into_response();
    }

    {
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        if !crate::auth::validate_hook_client_key(&headers, &config, &client_key) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "Invalid API key" })),
            )
                .into_response();
        }
    }

    let req: VirtualContextReadRefRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Invalid virtual-context read-ref JSON body" })),
            )
                .into_response();
        }
    };

    let principal = crate::response::authenticated_principal_key(&headers);
    let scoped_session = scoped_virtual_context_session_key(&principal, &req.session_id);
    let limit = req.limit_lines.min(2_000);
    let result =
        state
            .virtual_context
            .read_ref(&scoped_session, &req.ref_id, req.offset_lines, limit);

    match result {
        Ok(content) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "ref_id": req.ref_id,
                "offset_lines": req.offset_lines,
                "limit_lines": limit,
                "content": content,
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Virtual context reference not found" })),
        )
            .into_response(),
    }
}

/// Namespace virtual-context session keys by authenticated principal so two
/// clients sharing a session label cannot access each other's `0600` refs.
pub(crate) fn scoped_virtual_context_session_key(principal: &str, session_id: &str) -> String {
    let trimmed = session_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if principal.is_empty() {
        trimmed.to_string()
    } else {
        format!("{principal}:{trimmed}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_store() -> (tempfile::TempDir, VirtualContextStore) {
        let dir = mw_core::sensitive_file::private_test_tempdir().expect("private tempdir");
        let store = VirtualContextStore::new(dir.path().join("vctx")).expect("store");
        (dir, store)
    }

    #[test]
    fn policy_defaults_and_serde_roundtrip() {
        let policy = VirtualContextPolicy::default();
        assert!(policy.empty_result_wrapping);
        assert!(policy.paging_enabled);
        assert_eq!(policy.hot_recent_turns, 6);
        assert_eq!(policy.min_evict_chars, 4096);
        assert_eq!(policy.local_kv_high_water_tokens, 120_000);
        assert!((policy.remaining_turns_estimate - 8.0).abs() < f64::EPSILON);
        assert!((policy.cache_read_weight - 0.1).abs() < f64::EPSILON);
        assert!((policy.cache_write_weight - 1.25).abs() < f64::EPSILON);
        assert_eq!(policy.ttl_secs, 86_400);
        assert_eq!(policy.max_session_bytes, 64 * 1024 * 1024);
        assert!(policy.is_default());
        assert!(policy.validate().is_empty());

        let parsed: VirtualContextPolicy = serde_json::from_str("{}").expect("empty json");
        assert_eq!(parsed, policy);
    }

    #[test]
    fn wrap_empty_tool_results_across_all_four_wire_formats_preserves_non_empty() {
        // 1. OpenAI Chat
        let mut chat = json!({
            "messages": [
                {"role": "user", "content": ""},
                {"role": "tool", "tool_call_id": "t1", "content": ""},
                {"role": "tool", "tool_call_id": "t2", "content": "   \n\t "},
                {"role": "tool", "tool_call_id": "t3", "content": []},
                {"role": "tool", "tool_call_id": "t4", "content": {}},
                {"role": "tool", "tool_call_id": "t5", "content": "real output"}
            ]
        });
        assert_eq!(
            wrap_empty_tool_results(&mut chat, ProviderFormat::OpenAI),
            4
        );
        assert_eq!(chat["messages"][0]["content"], "");
        assert_eq!(chat["messages"][1]["content"], EMPTY_TOOL_RESULT_ENVELOPE);
        assert_eq!(chat["messages"][2]["content"], EMPTY_TOOL_RESULT_ENVELOPE);
        assert_eq!(chat["messages"][3]["content"], EMPTY_TOOL_RESULT_ENVELOPE);
        assert_eq!(chat["messages"][4]["content"], EMPTY_TOOL_RESULT_ENVELOPE);
        assert_eq!(chat["messages"][5]["content"], "real output");
        // Idempotent second pass changes nothing.
        assert_eq!(
            wrap_empty_tool_results(&mut chat, ProviderFormat::OpenAI),
            0
        );

        // 2. OpenAI Responses
        let mut responses = json!({
            "input": [
                {"type": "function_call_output", "call_id": "c1", "output": ""},
                {"type": "function_call_output", "call_id": "c2", "output": "   "},
                {"type": "function_call_output", "call_id": "c3", "output": []},
                {"type": "function_call_output", "call_id": "c4", "output": {}},
                {"type": "function_call_output", "call_id": "c5", "output": "ok"}
            ]
        });
        assert_eq!(
            wrap_empty_tool_results(&mut responses, ProviderFormat::OpenAIResponses),
            4
        );
        for idx in 0..4 {
            assert_eq!(
                responses["input"][idx]["output"],
                EMPTY_TOOL_RESULT_ENVELOPE
            );
        }
        assert_eq!(responses["input"][4]["output"], "ok");

        // 3. Anthropic Messages
        let mut anthropic = json!({
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "a1", "content": ""},
                        {"type": "tool_result", "tool_use_id": "a2", "content": " \n "},
                        {"type": "tool_result", "tool_use_id": "a3", "content": []},
                        {"type": "tool_result", "tool_use_id": "a4", "content": {}},
                        {"type": "tool_result", "tool_use_id": "a5", "content": "non-empty"},
                        {"type": "text", "text": ""}
                    ]
                }
            ]
        });
        assert_eq!(
            wrap_empty_tool_results(&mut anthropic, ProviderFormat::Anthropic),
            4
        );
        for idx in 0..4 {
            assert_eq!(
                anthropic["messages"][0]["content"][idx]["content"],
                EMPTY_TOOL_RESULT_ENVELOPE
            );
        }
        assert_eq!(
            anthropic["messages"][0]["content"][4]["content"],
            "non-empty"
        );
        assert_eq!(anthropic["messages"][0]["content"][5]["text"], "");

        // 4. Gemini
        let mut gemini = json!({
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {"functionResponse": {"name": "f1", "response": {}}},
                        {"functionResponse": {"name": "f2", "response": {"result": "   "}}},
                        {"functionResponse": {"name": "f3", "response": []}},
                        {"functionResponse": {"name": "f4", "response": {"result": "real"}}}
                    ]
                }
            ]
        });
        assert_eq!(
            wrap_empty_tool_results(&mut gemini, ProviderFormat::Gemini),
            3
        );
        assert_eq!(
            gemini["contents"][0]["parts"][0]["functionResponse"]["response"]["result"],
            EMPTY_TOOL_RESULT_ENVELOPE
        );
        assert_eq!(
            gemini["contents"][0]["parts"][1]["functionResponse"]["response"]["result"],
            EMPTY_TOOL_RESULT_ENVELOPE
        );
        assert_eq!(
            gemini["contents"][0]["parts"][2]["functionResponse"]["response"]["result"],
            EMPTY_TOOL_RESULT_ENVELOPE
        );
        assert_eq!(
            gemini["contents"][0]["parts"][3]["functionResponse"]["response"]["result"],
            "real"
        );
    }

    #[test]
    fn break_even_and_local_fixed_kv_boundary_math() {
        let policy = VirtualContextPolicy::default();
        // Defaults: R = 8.0, c = 0.1, w = 1.25 -> R*c = 0.8, w-c = 1.15.
        // At S = 10_000: (w - c) * S = 11_500.
        // B = 14_375 -> 0.8 * 14_375 = 11_500.0 (exact tie -> strictly greater is false).
        assert!(!should_evict_batch(14_375, 10_000, 30_000, false, &policy));
        // B = 14_376 -> 0.8 * 14_376 = 11_500.8 > 11_500.0 -> true.
        assert!(should_evict_batch(14_376, 10_000, 30_000, false, &policy));
        // Zero evictable tokens never evicts.
        assert!(!should_evict_batch(0, 0, 200_000, false, &policy));
        assert!(!should_evict_batch(0, 0, 200_000, true, &policy));

        // Local fixed-KV high-water mark: 120_000.
        assert!(!should_evict_batch(5_000, 100_000, 119_999, true, &policy));
        assert!(should_evict_batch(5_000, 100_000, 120_000, true, &policy));

        // Disabled paging never evicts.
        let disabled = VirtualContextPolicy {
            paging_enabled: false,
            ..policy
        };
        assert!(!should_evict_batch(50_000, 0, 200_000, false, &disabled));
        assert!(!should_evict_batch(50_000, 0, 200_000, true, &disabled));
    }

    #[test]
    fn warm_prefix_stays_byte_exact_and_recall_slices_lines_across_formats() {
        let (_dir, store) = private_store();
        let policy = VirtualContextPolicy {
            hot_recent_turns: 2,
            min_evict_chars: 128,
            ..VirtualContextPolicy::default()
        };

        let bulky = (1..=30)
            .map(|i| format!("line-{i:02}: {}", "x".repeat(40)))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(bulky.len() > 1000);

        let build_chat = |extra_turn: Option<&str>| {
            let mut msgs = vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "assistant", "content": "calling tool 1"}),
                json!({"role": "tool", "tool_call_id": "call_cold", "content": bulky}),
                json!({"role": "assistant", "content": "calling tool 2"}),
                json!({"role": "tool", "tool_call_id": "call_hot_1", "content": "small-1"}),
                json!({"role": "assistant", "content": "calling tool 3"}),
                json!({"role": "tool", "tool_call_id": "call_hot_2", "content": "small-2"}),
            ];
            if let Some(next_text) = extra_turn {
                msgs.push(json!({"role": "assistant", "content": "calling tool 4"}));
                msgs.push(
                    json!({"role": "tool", "tool_call_id": "call_hot_3", "content": next_text}),
                );
            }
            json!({"messages": msgs})
        };

        let mut req1 = build_chat(None);
        let stats1 = store.apply_to_request(
            "sess-alpha",
            &mut req1,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert!(stats1.batch_eviction_triggered);
        assert_eq!(stats1.newly_evicted_refs, 1);
        assert_eq!(stats1.paged_ref_ids.len(), 1);
        let ref_id = stats1.paged_ref_ids[0].clone();
        let stub_turn_1 = req1["messages"][2]["content"].as_str().unwrap().to_string();
        assert!(stub_turn_1.starts_with(&format!("[Paged out #{ref_id} | bytes=")));
        assert!(stub_turn_1.contains(&format!("recall via mw_read_ref(ref_id=\"{ref_id}\")")));
        let prefix_turn_1 =
            serde_json::to_vec(&req1["messages"].as_array().unwrap()[0..7]).unwrap();

        // Turn 2 resends the full raw conversation plus a new small hot turn.
        // Monotonic re-application MUST keep messages 0..7 byte-exact!
        let mut req2 = build_chat(Some("fresh-small-turn"));
        let stats2 = store.apply_to_request(
            "sess-alpha",
            &mut req2,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(stats2.previously_paged_reapplied, 1);
        assert_eq!(stats2.newly_evicted_refs, 0);
        assert!(!stats2.batch_eviction_triggered);
        let prefix_turn_2 =
            serde_json::to_vec(&req2["messages"].as_array().unwrap()[0..7]).unwrap();
        assert_eq!(
            prefix_turn_1, prefix_turn_2,
            "warm KV prefix messages must remain byte-exact on subsequent turns"
        );

        // Recall sliced lines cleanly.
        let slice = store
            .read_ref("sess-alpha", &ref_id, 4, 3)
            .expect("read slice");
        let slice_lines: Vec<&str> = slice.lines().collect();
        assert_eq!(slice_lines.len(), 3);
        assert!(slice_lines[0].starts_with("line-05: "));
        assert!(slice_lines[2].starts_with("line-07: "));

        // Out-of-range offset returns explicit EMPTY_RESULT envelope.
        let oob = store.read_ref("sess-alpha", &ref_id, 999, 10).expect("oob");
        assert!(oob.starts_with("[EMPTY_RESULT:"));

        // Verify Anthropic, OpenAI Responses, and Gemini paging too.
        let mut resp_body = json!({
            "input": [
                {"type": "function_call", "call_id": "rc1", "name": "read", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "rc1", "output": bulky},
                {"type": "function_call", "call_id": "rc2", "name": "read", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "rc2", "output": "ok2"},
                {"type": "function_call", "call_id": "rc3", "name": "read", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "rc3", "output": "ok3"}
            ]
        });
        let r_stats = store.apply_to_request(
            "sess-resp",
            &mut resp_body,
            ProviderFormat::OpenAIResponses,
            false,
            &policy,
        );
        assert_eq!(r_stats.newly_evicted_refs, 1);
        assert!(
            resp_body["input"][1]["output"]
                .as_str()
                .unwrap()
                .starts_with(PAGED_OUT_STUB_PREFIX)
        );

        let mut anth_body = json!({
            "messages": [
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu1", "name": "read", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": bulky}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu2", "name": "read", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu2", "content": "ok2"}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "tu3", "name": "read", "input": {}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu3", "content": "ok3"}]}
            ]
        });
        let a_stats = store.apply_to_request(
            "sess-anth",
            &mut anth_body,
            ProviderFormat::Anthropic,
            false,
            &policy,
        );
        assert_eq!(a_stats.newly_evicted_refs, 1);
        assert!(
            anth_body["messages"][1]["content"][0]["content"]
                .as_str()
                .unwrap()
                .starts_with(PAGED_OUT_STUB_PREFIX)
        );

        let mut gem_body = json!({
            "contents": [
                {"role": "model", "parts": [{"functionCall": {"name": "read", "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "read", "response": {"result": bulky}}}]},
                {"role": "model", "parts": [{"functionCall": {"name": "read", "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "read", "response": {"result": "ok2"}}}]},
                {"role": "model", "parts": [{"functionCall": {"name": "read", "args": {}}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "read", "response": {"result": "ok3"}}}]}
            ]
        });
        let g_stats = store.apply_to_request(
            "sess-gem",
            &mut gem_body,
            ProviderFormat::Gemini,
            false,
            &policy,
        );
        assert_eq!(g_stats.newly_evicted_refs, 1);
        assert!(
            gem_body["contents"][1]["parts"][0]["functionResponse"]["response"]["result"]
                .as_str()
                .unwrap()
                .starts_with(PAGED_OUT_STUB_PREFIX)
        );
    }

    #[cfg(unix)]
    #[test]
    fn paged_files_have_0600_mode_and_enforce_cross_session_and_traversal_isolation() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = private_store();
        let policy = VirtualContextPolicy {
            hot_recent_turns: 1,
            min_evict_chars: 64,
            ttl_secs: 60,
            ..VirtualContextPolicy::default()
        };
        let secret_payload = format!("top-secret-token-alpha\n{}", "z".repeat(1200));
        let mut req = json!({
            "messages": [
                {"role": "assistant", "content": "a1"},
                {"role": "tool", "tool_call_id": "t1", "content": secret_payload},
                {"role": "assistant", "content": "a2"},
                {"role": "tool", "tool_call_id": "t2", "content": "hot"}
            ]
        });
        let stats = store.apply_to_request_at(
            "session-owner-A",
            &mut req,
            ProviderFormat::OpenAI,
            false,
            &policy,
            1_000,
        );
        assert_eq!(stats.newly_evicted_refs, 1);
        let ref_id = &stats.paged_ref_ids[0];

        // File mode MUST be strictly 0600 (no group/other bits).
        let file_path = store
            .ref_file_path("session-owner-A", ref_id)
            .expect("ref path exists");
        let mode = std::fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "paged ref file must be 0600, got {mode:o}");

        // Owner reads cleanly.
        let recalled = store
            .read_ref_at("session-owner-A", ref_id, 0, 10, 1_010)
            .expect("owner can read");
        assert!(recalled.contains("top-secret-token-alpha"));

        // Different session MUST be rejected.
        let cross = store.read_ref_at("session-attacker-B", ref_id, 0, 10, 1_010);
        assert!(cross.is_err(), "cross-session recall must be rejected");

        // Path traversal / malformed ref IDs MUST be rejected.
        for bad in [
            "../etc/passwd",
            "obs_../../secret",
            "obs_/etc/passwd",
            "obs_GHIJ",
            "obs_",
            "not_obs_1234",
        ] {
            assert!(
                store
                    .read_ref_at("session-owner-A", bad, 0, 10, 1_010)
                    .is_err(),
                "malformed ref_id '{bad}' must be rejected"
            );
        }

        // TTL expiration removes the file and returns an actionable error.
        let expired = store.read_ref_at("session-owner-A", ref_id, 0, 10, 1_061);
        assert!(expired.is_err(), "expired ref must be rejected");
        assert!(!file_path.exists(), "expired ref file should be unlinked");
    }

    #[test]
    fn session_disk_quota_evicts_oldest_refs_without_failing() {
        let (_dir, store) = private_store();
        let payload_a = "A".repeat(1200);
        let payload_b = "B".repeat(1200);
        let policy = VirtualContextPolicy {
            hot_recent_turns: 1,
            min_evict_chars: 100,
            max_session_bytes: 1600, // fits 1 payload (1200B) but not 2 (2400B)
            ..VirtualContextPolicy::default()
        };

        let mut req1 = json!({
            "messages": [
                {"role": "assistant", "content": "a1"},
                {"role": "tool", "tool_call_id": "t1", "content": payload_a},
                {"role": "assistant", "content": "a2"},
                {"role": "tool", "tool_call_id": "t2", "content": "hot"}
            ]
        });
        let s1 = store.apply_to_request(
            "sess-quota",
            &mut req1,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(s1.newly_evicted_refs, 1);
        let ref_a = s1.paged_ref_ids[0].clone();

        let mut req2 = json!({
            "messages": [
                {"role": "assistant", "content": "a1"},
                {"role": "tool", "tool_call_id": "t1", "content": payload_a},
                {"role": "assistant", "content": "a2"},
                {"role": "tool", "tool_call_id": "t2", "content": payload_b},
                {"role": "assistant", "content": "a3"},
                {"role": "tool", "tool_call_id": "t3", "content": "hot2"}
            ]
        });
        let s2 = store.apply_to_request(
            "sess-quota",
            &mut req2,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(s2.previously_paged_reapplied, 1);
        assert_eq!(s2.newly_evicted_refs, 1);
        let ref_b = s2.paged_ref_ids[0].clone();

        // Newest ref survives; oldest ref was evicted to honor 400-byte quota.
        assert!(store.read_ref("sess-quota", &ref_b, 0, 5).is_ok());
        assert!(store.read_ref("sess-quota", &ref_a, 0, 5).is_err());
    }

    #[tokio::test]
    async fn phase3b_read_ref_hook_recalls_paged_slice_and_isolates_sessions() {
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.api_key = "vctx-key".into();
        let state = crate::server::test_state(cfg);

        let policy = VirtualContextPolicy {
            empty_result_wrapping: false,
            paging_enabled: true,
            hot_recent_turns: 1,
            min_evict_chars: 120,
            remaining_turns_estimate: 100.0,
            cache_read_weight: 0.1,
            cache_write_weight: 0.2,
            ..Default::default()
        };
        let payload = (0..20)
            .map(|i| format!("line-{i}: payload-content-padding-text"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut req = json!({
            "messages": [
                {"role": "assistant", "content": "a1"},
                {"role": "tool", "tool_call_id": "t1", "content": payload},
                {"role": "assistant", "content": "a2"},
                {"role": "tool", "tool_call_id": "t2", "content": "hot"}
            ]
        });
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("authorization", "Bearer vctx-key".parse().unwrap());
        let principal = crate::response::authenticated_principal_key(&headers);
        let scoped_session = scoped_virtual_context_session_key(&principal, "sess-hook-vctx");
        let stats = state.virtual_context.apply_to_request(
            &scoped_session,
            &mut req,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(stats.newly_evicted_refs, 1);
        let ref_id = stats.paged_ref_ids[0].clone();

        let ok_resp = handle_hook_virtual_context_read_ref(
            axum::extract::State(state.clone()),
            headers.clone(),
            axum::body::Bytes::from(
                json!({
                    "session_id": "sess-hook-vctx",
                    "ref_id": ref_id,
                    "offset_lines": 2,
                    "limit_lines": 3,
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(ok_resp.status(), axum::http::StatusCode::OK);
        let ok_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_body["ok"], true);
        let slice = ok_body["content"].as_str().unwrap();
        assert!(slice.contains("line-2:"));
        assert!(slice.contains("line-4:"));
        assert!(!slice.contains("line-5:"));

        let cross_resp = handle_hook_virtual_context_read_ref(
            axum::extract::State(state),
            headers,
            axum::body::Bytes::from(
                json!({
                    "session_id": "other-session",
                    "ref_id": ref_id,
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(cross_resp.status(), axum::http::StatusCode::NOT_FOUND);
        let cross_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(cross_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(cross_body["error"], "Virtual context reference not found");
    }

    #[tokio::test]
    async fn read_ref_hook_blocks_cross_principal_scoped_key_spoofing_and_kill_switch() {
        let mut cfg = mw_core::config::ModelWardenConfig::default_valid();
        cfg.api_key = "principal-a-key".into();
        let state = crate::server::test_state(cfg);

        let policy = VirtualContextPolicy {
            empty_result_wrapping: false,
            paging_enabled: true,
            hot_recent_turns: 1,
            min_evict_chars: 120,
            remaining_turns_estimate: 100.0,
            cache_read_weight: 0.1,
            cache_write_weight: 0.2,
            ..Default::default()
        };
        let payload = (0..20)
            .map(|i| format!("victim-line-{i}: confidential-payload-padding"))
            .collect::<Vec<_>>()
            .join("\n");
        let make_req = || {
            json!({
                "messages": [
                    {"role": "assistant", "content": "a1"},
                    {"role": "tool", "tool_call_id": "t1", "content": payload},
                    {"role": "assistant", "content": "a2"},
                    {"role": "tool", "tool_call_id": "t2", "content": "hot"}
                ]
            })
        };

        let victim_key_scoped =
            scoped_virtual_context_session_key("key:0123456789abcdef", "victim-sid");
        let mut victim_req = make_req();
        let victim_stats = state.virtual_context.apply_to_request(
            &victim_key_scoped,
            &mut victim_req,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(victim_stats.newly_evicted_refs, 1);
        let victim_ref = victim_stats.paged_ref_ids[0].clone();

        let keyless_scoped = scoped_virtual_context_session_key("keyless", "victim-sid");
        let mut keyless_req = make_req();
        let keyless_stats = state.virtual_context.apply_to_request(
            &keyless_scoped,
            &mut keyless_req,
            ProviderFormat::OpenAI,
            false,
            &policy,
        );
        assert_eq!(keyless_stats.newly_evicted_refs, 1);
        let keyless_ref = keyless_stats.paged_ref_ids[0].clone();

        let mut attacker_headers = axum::http::HeaderMap::new();
        attacker_headers.insert("authorization", "Bearer principal-a-key".parse().unwrap());

        for (spoofed_session, target_ref) in [
            (victim_key_scoped.as_str(), victim_ref.as_str()),
            (keyless_scoped.as_str(), keyless_ref.as_str()),
            ("victim-sid", victim_ref.as_str()),
        ] {
            let resp = handle_hook_virtual_context_read_ref(
                axum::extract::State(state.clone()),
                attacker_headers.clone(),
                axum::body::Bytes::from(
                    json!({
                        "session_id": spoofed_session,
                        "ref_id": target_ref,
                    })
                    .to_string(),
                ),
            )
            .await;
            assert_eq!(
                resp.status(),
                axum::http::StatusCode::NOT_FOUND,
                "principal A must not read principal B ref via session_id={spoofed_session}"
            );
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(body["ok"], false);
            assert_eq!(body["error"], "Virtual context reference not found");
        }

        // Kill switch active returns 503 Service Unavailable before reading refs.
        state
            .kill_switch
            .set_source(mw_core::kill_switch::KillSwitchSource::Dashboard, true)
            .await;
        let ks_resp = handle_hook_virtual_context_read_ref(
            axum::extract::State(state),
            attacker_headers,
            axum::body::Bytes::from(
                json!({
                    "session_id": "any-session",
                    "ref_id": victim_ref,
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(
            ks_resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let ks_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(ks_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ks_body["ok"], false);
    }
}
