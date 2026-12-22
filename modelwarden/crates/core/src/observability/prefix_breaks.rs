//! Prompt-cache prefix-break root-cause attribution (Stage 3 / Feature 3).
//!
//! Tracks bounded per-session structural fingerprints across turns using
//! strictly 32-byte SHA-256 digests, counts, provider/model key, TTL seconds,
//! preamble flag, and unix timestamps — **zero raw prompt text or tool schemas**
//! are retained in memory or emitted in analytics.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::pricing::round_cost;
use super::store::TokenUsage;

/// Maximum concurrent sessions held in the prefix-fingerprint LRU.
pub const MAX_TRACKED_PREFIX_SESSIONS: usize = 512;
/// Maximum prefix checkpoints stored per session (`prefix_msg_hashes.len() <= 8`).
pub const MAX_PREFIX_CHECKPOINTS: usize = 8;
/// Maximum attributed prefix-break events retained in the ring buffer.
pub const MAX_PREFIX_BREAK_EVENTS: usize = 2048;
/// Default Anthropic/OpenAI prompt-cache TTL when no extended `1h` marker applies.
pub const DEFAULT_CACHE_TTL_SECS: u64 = 300;
/// Maximum recent events returned in a single analytics snapshot.
const MAX_RECENT_EVENTS_IN_RESPONSE: usize = 50;

/// Classified root cause of a prompt-cache prefix break between consecutive turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrefixBreakCause {
    ToolsReordered,
    ToolsSchemaMutated,
    SystemPromptMutated,
    HistoryCompactedOrRewritten,
    ProviderOrModelFailover,
    CacheTtlExpired,
    ProxyPreambleInjected,
    Unknown,
}

impl PrefixBreakCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolsReordered => "tools_reordered",
            Self::ToolsSchemaMutated => "tools_schema_mutated",
            Self::SystemPromptMutated => "system_prompt_mutated",
            Self::HistoryCompactedOrRewritten => "history_compacted_or_rewritten",
            Self::ProviderOrModelFailover => "provider_or_model_failover",
            Self::CacheTtlExpired => "cache_ttl_expired",
            Self::ProxyPreambleInjected => "proxy_preamble_injected",
            Self::Unknown => "unknown",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ToolsReordered => "Tools reordered",
            Self::ToolsSchemaMutated => "Tool schema mutated",
            Self::SystemPromptMutated => "System prompt mutated",
            Self::HistoryCompactedOrRewritten => "History compacted or rewritten",
            Self::ProviderOrModelFailover => "Provider or model failover",
            Self::CacheTtlExpired => "Cache TTL expired",
            Self::ProxyPreambleInjected => "Proxy preamble injected",
            Self::Unknown => "Unknown / upstream eviction",
        }
    }
}

/// Strictly privacy-preserving structural fingerprint of one LLM request turn.
///
/// Contains only 32-byte SHA-256 digests, counts, provider/model key, TTL,
/// preamble flag, and unix timestamp — never raw prompts or tool schemas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptPrefixFingerprint {
    /// Order-independent SHA-256 of sorted per-tool canonical schema hashes.
    pub tools_set_sha256: [u8; 32],
    /// Order-sensitive SHA-256 of per-tool canonical schema hashes in array order.
    pub tools_ordered_sha256: [u8; 32],
    /// SHA-256 of canonical system prompt / instructions (excluding `cache_control`).
    pub system_sha256: [u8; 32],
    /// Up to `MAX_PREFIX_CHECKPOINTS` (`<= 8`) rolling prefix checkpoints across messages.
    pub prefix_msg_hashes: Vec<[u8; 32]>,
    /// Number of non-system conversation turns/items in the request.
    pub message_count: u32,
    /// Number of tool declarations in `tools[]`.
    pub tool_count: u32,
    /// Resolved `<provider>/<upstream_model>` key that served this turn.
    pub provider_model_key: String,
    /// Whether ModelWarden's anti-injection preamble was present on this turn.
    pub preamble_injected: bool,
    /// Effective prompt-cache TTL in seconds (e.g., `300` for 5m, `3600` for 1h).
    pub effective_ttl_secs: u64,
    /// Turn completion timestamp (unix seconds).
    pub turn_unix: i64,
}

/// One attributed prompt-cache prefix-break event stored in the bounded ring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefixBreakEvent {
    pub cause: PrefixBreakCause,
    pub timestamp_unix: i64,
    pub provider_model_key: String,
    pub wasted_cache_write_tokens: u64,
    pub estimated_wasted_usd: f64,
}

/// Per-cause aggregate bucket inside [`PrefixBreakAttributionSummary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefixBreakCauseBucket {
    pub cause: PrefixBreakCause,
    pub label: String,
    pub count: u64,
    pub wasted_cache_write_tokens: u64,
    pub estimated_wasted_usd: f64,
}

/// Windowed attribution summary of prompt-cache prefix breaks.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PrefixBreakAttributionSummary {
    pub total_breaks: u64,
    pub total_wasted_cache_write_tokens: u64,
    pub total_estimated_wasted_usd: f64,
    pub by_cause: Vec<PrefixBreakCauseBucket>,
    pub recent_events: Vec<PrefixBreakEvent>,
}

#[derive(Debug, Clone)]
struct SessionPrefixState {
    fingerprint: PromptPrefixFingerprint,
    last_cache_read_tokens: u64,
    last_cache_creation_tokens: u64,
    last_access_seq: u64,
}

/// Bounded in-memory tracker attributing session prompt-cache prefix breaks.
#[derive(Debug, Clone, Default)]
pub struct PrefixBreakTracker {
    sessions: HashMap<[u8; 32], SessionPrefixState>,
    access_seq: u64,
    events: VecDeque<PrefixBreakEvent>,
}

impl PrefixBreakTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tracked_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn events_iter(&self) -> impl Iterator<Item = &PrefixBreakEvent> {
        self.events.iter()
    }

    /// Classify the primary root cause between a prior turn and the current turn.
    pub fn classify(
        prev: &PromptPrefixFingerprint,
        curr: &PromptPrefixFingerprint,
    ) -> PrefixBreakCause {
        if prev.provider_model_key != curr.provider_model_key {
            return PrefixBreakCause::ProviderOrModelFailover;
        }
        if prev.preamble_injected != curr.preamble_injected {
            return PrefixBreakCause::ProxyPreambleInjected;
        }
        if prev.tools_set_sha256 != curr.tools_set_sha256 {
            return PrefixBreakCause::ToolsSchemaMutated;
        }
        if prev.tools_ordered_sha256 != curr.tools_ordered_sha256 {
            return PrefixBreakCause::ToolsReordered;
        }
        if prev.system_sha256 != curr.system_sha256 {
            return PrefixBreakCause::SystemPromptMutated;
        }
        if history_compacted_or_rewritten(prev, curr) {
            return PrefixBreakCause::HistoryCompactedOrRewritten;
        }
        let elapsed = curr.turn_unix.saturating_sub(prev.turn_unix);
        if prev.effective_ttl_secs > 0 && elapsed >= (prev.effective_ttl_secs as i64) {
            return PrefixBreakCause::CacheTtlExpired;
        }
        PrefixBreakCause::Unknown
    }

    /// Observe one completed request turn for `session_id` and record an
    /// attributed [`PrefixBreakEvent`] if the response telemetry shows a cache
    /// prefix break compared to the session's previous turn.
    pub fn observe_turn(
        &mut self,
        session_id: &str,
        mut fingerprint: PromptPrefixFingerprint,
        usage: &TokenUsage,
        estimated_wasted_usd: f64,
    ) -> Option<PrefixBreakEvent> {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        fingerprint
            .prefix_msg_hashes
            .truncate(MAX_PREFIX_CHECKPOINTS);

        let key = sha256_session_key(trimmed);
        let curr_read = u64::from(usage.cache_read_input_tokens);
        let curr_create = u64::from(usage.cache_creation_input_tokens);
        let read_reported = usage.cache_read_reported;

        let mut recorded_event = None;
        if let Some(prev) = self.sessions.get(&key) {
            let cause = Self::classify(&prev.fingerprint, &fingerprint);
            let prev_cached = prev
                .last_cache_read_tokens
                .max(prev.last_cache_creation_tokens);

            let wasted_tokens =
                detect_wasted_tokens(cause, prev_cached, curr_read, curr_create, read_reported);
            if let Some(wasted_cache_write_tokens) = wasted_tokens {
                let sanitized_usd =
                    if estimated_wasted_usd.is_finite() && estimated_wasted_usd >= 0.0 {
                        round_cost(estimated_wasted_usd)
                    } else {
                        0.0
                    };
                let event = PrefixBreakEvent {
                    cause,
                    timestamp_unix: fingerprint.turn_unix,
                    provider_model_key: fingerprint.provider_model_key.clone(),
                    wasted_cache_write_tokens,
                    estimated_wasted_usd: sanitized_usd,
                };
                if self.events.len() >= MAX_PREFIX_BREAK_EVENTS {
                    self.events.pop_front();
                }
                self.events.push_back(event.clone());
                recorded_event = Some(event);
            }
        }

        self.access_seq = self.access_seq.saturating_add(1);
        if !self.sessions.contains_key(&key)
            && self.sessions.len() >= MAX_TRACKED_PREFIX_SESSIONS
            && let Some((&evict_key, _)) = self
                .sessions
                .iter()
                .min_by_key(|(_, state)| state.last_access_seq)
        {
            self.sessions.remove(&evict_key);
        }
        self.sessions.insert(
            key,
            SessionPrefixState {
                fingerprint,
                last_cache_read_tokens: curr_read,
                last_cache_creation_tokens: curr_create,
                last_access_seq: self.access_seq,
            },
        );
        recorded_event
    }

    /// Build windowed bucketed attribution summary + recent events.
    pub fn summarize_window(
        &self,
        window_start: i64,
        window_end: i64,
    ) -> PrefixBreakAttributionSummary {
        let mut by_cause_map: BTreeMap<PrefixBreakCause, (u64, u64, f64)> = BTreeMap::new();
        let mut total_breaks = 0u64;
        let mut total_wasted_tokens = 0u64;
        let mut total_wasted_usd = 0.0f64;
        let mut recent_events = Vec::new();

        for event in self.events.iter().rev() {
            if event.timestamp_unix < window_start || event.timestamp_unix > window_end {
                continue;
            }
            total_breaks = total_breaks.saturating_add(1);
            total_wasted_tokens =
                total_wasted_tokens.saturating_add(event.wasted_cache_write_tokens);
            if event.estimated_wasted_usd.is_finite() && event.estimated_wasted_usd >= 0.0 {
                let next_total = total_wasted_usd + event.estimated_wasted_usd;
                if next_total.is_finite() {
                    total_wasted_usd = next_total;
                }
            }
            let entry = by_cause_map.entry(event.cause).or_insert((0, 0, 0.0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(event.wasted_cache_write_tokens);
            if event.estimated_wasted_usd.is_finite() && event.estimated_wasted_usd >= 0.0 {
                let next_bucket = entry.2 + event.estimated_wasted_usd;
                if next_bucket.is_finite() {
                    entry.2 = next_bucket;
                }
            }
            if recent_events.len() < MAX_RECENT_EVENTS_IN_RESPONSE {
                recent_events.push(event.clone());
            }
        }

        let mut by_cause: Vec<PrefixBreakCauseBucket> = by_cause_map
            .into_iter()
            .map(|(cause, (count, tokens, usd))| PrefixBreakCauseBucket {
                cause,
                label: cause.label().to_string(),
                count,
                wasted_cache_write_tokens: tokens,
                estimated_wasted_usd: round_cost(usd),
            })
            .collect();
        by_cause.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| {
                    b.wasted_cache_write_tokens
                        .cmp(&a.wasted_cache_write_tokens)
                })
                .then_with(|| a.cause.cmp(&b.cause))
        });

        PrefixBreakAttributionSummary {
            total_breaks,
            total_wasted_cache_write_tokens: total_wasted_tokens,
            total_estimated_wasted_usd: round_cost(total_wasted_usd),
            by_cause,
            recent_events,
        }
    }
}

fn detect_wasted_tokens(
    cause: PrefixBreakCause,
    prev_cached: u64,
    curr_read: u64,
    curr_create: u64,
    read_reported: Option<bool>,
) -> Option<u64> {
    if curr_create > 0 {
        // Explicit cache-creation counter (Anthropic, Bedrock, etc.):
        // - Complete cache miss + rewrite (`curr_read == 0`), OR
        // - Known structural/TTL cause where prefix had to be rewritten
        //   (`curr_create >= curr_read` or `curr_read < prev_cached`), OR
        // - Unexplained sharp drop in cached prefix (>50%) alongside rewrite.
        let is_break = curr_read == 0
            || (cause != PrefixBreakCause::Unknown
                && (curr_create >= curr_read || (prev_cached > 0 && curr_read < prev_cached)))
            || (prev_cached > 0 && curr_read < prev_cached / 2);
        if is_break {
            return Some(curr_create);
        }
        return None;
    }

    // Read-only cache telemetry (OpenAI / Gemini report `cached_tokens` without
    // a separate creation counter): a sharp drop from a previously warm prefix
    // indicates a prefix break.
    if prev_cached > 0
        && read_reported == Some(true)
        && (curr_read == 0
            || curr_read < prev_cached / 2
            || (cause != PrefixBreakCause::Unknown && curr_read < prev_cached))
    {
        return Some(prev_cached.saturating_sub(curr_read));
    }

    None
}

fn history_compacted_or_rewritten(
    prev: &PromptPrefixFingerprint,
    curr: &PromptPrefixFingerprint,
) -> bool {
    if curr.message_count < prev.message_count {
        return true;
    }
    let shared = prev
        .prefix_msg_hashes
        .len()
        .min(curr.prefix_msg_hashes.len());
    if prev.prefix_msg_hashes.len() > curr.prefix_msg_hashes.len() {
        return true;
    }
    for idx in 0..shared {
        if prev.prefix_msg_hashes[idx] != curr.prefix_msg_hashes[idx] {
            return true;
        }
    }
    false
}

/// Extract a canonical tool name for sorting/stabilization across Anthropic
/// Messages (`name`), OpenAI Chat (`function.name` / `name`), and OpenAI
/// Responses (`name` / `type`).
pub fn canonical_tool_name(tool: &Value) -> &str {
    tool.get("function")
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str)
        .or_else(|| tool.get("name").and_then(Value::as_str))
        .or_else(|| tool.get("type").and_then(Value::as_str))
        .unwrap_or("")
}

/// Extract a strictly privacy-preserving [`PromptPrefixFingerprint`] from a
/// JSON LLM request body (Anthropic Messages, OpenAI Chat Completions, or
/// OpenAI Responses). No raw prompt text or tool schemas are kept.
pub fn extract_prefix_fingerprint(
    body: &Value,
    provider_model_key: String,
    preamble_injected: bool,
    effective_ttl_secs: u64,
    turn_unix: i64,
) -> PromptPrefixFingerprint {
    extract_prefix_fingerprint_with_tool_order(
        body,
        provider_model_key,
        preamble_injected,
        effective_ttl_secs,
        turn_unix,
        false,
    )
}

/// Same as [`extract_prefix_fingerprint`], optionally computing
/// `tools_ordered_sha256` after canonical tool-name stable sorting (matching
/// `prompt_caching.stabilize_tool_order = true` on the wire).
pub fn extract_prefix_fingerprint_with_tool_order(
    body: &Value,
    provider_model_key: String,
    preamble_injected: bool,
    effective_ttl_secs: u64,
    turn_unix: i64,
    stabilize_tool_order: bool,
) -> PromptPrefixFingerprint {
    let (tools_set_sha256, tools_ordered_sha256, tool_count) =
        hash_tools(body.get("tools"), stabilize_tool_order);
    let (system_sha256, prefix_msg_hashes, message_count) = hash_system_and_messages(body);
    PromptPrefixFingerprint {
        tools_set_sha256,
        tools_ordered_sha256,
        system_sha256,
        prefix_msg_hashes,
        message_count,
        tool_count,
        provider_model_key,
        preamble_injected,
        effective_ttl_secs,
        turn_unix,
    }
}

fn hash_tools(tools: Option<&Value>, stabilize_order: bool) -> ([u8; 32], [u8; 32], u32) {
    let Some(Value::Array(items)) = tools else {
        let empty = domain_hash(b"mw:prefix:tools:empty", &[]);
        return (empty, empty, 0);
    };
    if items.is_empty() {
        let empty = domain_hash(b"mw:prefix:tools:empty", &[]);
        return (empty, empty, 0);
    }

    let mut per_tool: Vec<(&str, [u8; 32])> = items
        .iter()
        .map(|tool| {
            let mut h = Sha256::new();
            h.update(b"mw:prefix:tool:v1:");
            hash_canonical_json_without_cache_control(tool, &mut h);
            let digest: [u8; 32] = h.finalize().into();
            (canonical_tool_name(tool), digest)
        })
        .collect();

    if stabilize_order {
        per_tool.sort_by(|a, b| a.0.cmp(b.0));
    }

    let mut ordered = Sha256::new();
    ordered.update(b"mw:prefix:tools:ordered:v1:");
    ordered.update((per_tool.len() as u64).to_le_bytes());
    for (_, digest) in &per_tool {
        ordered.update(digest);
    }
    let tools_ordered_sha256: [u8; 32] = ordered.finalize().into();

    let mut sorted_digests: Vec<[u8; 32]> = per_tool.into_iter().map(|(_, d)| d).collect();
    sorted_digests.sort_unstable();
    let mut set_hasher = Sha256::new();
    set_hasher.update(b"mw:prefix:tools:set:v1:");
    set_hasher.update((sorted_digests.len() as u64).to_le_bytes());
    for digest in &sorted_digests {
        set_hasher.update(digest);
    }
    let tools_set_sha256: [u8; 32] = set_hasher.finalize().into();

    (
        tools_set_sha256,
        tools_ordered_sha256,
        u32::try_from(items.len()).unwrap_or(u32::MAX),
    )
}

fn is_system_role(item: &Value) -> bool {
    matches!(
        item.get("role").and_then(Value::as_str),
        Some("system" | "developer")
    )
}

fn hash_system_and_messages(body: &Value) -> ([u8; 32], Vec<[u8; 32]>, u32) {
    let mut sys = Sha256::new();
    sys.update(b"mw:prefix:system:v1:");

    // Anthropic `system` or Responses `instructions`
    if let Some(system_val) = body.get("system") {
        sys.update(b"sys:");
        hash_canonical_json_without_cache_control(system_val, &mut sys);
    }
    if let Some(instructions_val) = body.get("instructions") {
        sys.update(b"instr:");
        hash_canonical_json_without_cache_control(instructions_val, &mut sys);
    }

    let mut turn_items: Vec<&Value> = Vec::new();
    if let Some(Value::Array(messages)) = body.get("messages") {
        let mut in_leading_system = true;
        for msg in messages {
            if in_leading_system && is_system_role(msg) {
                sys.update(b"lead:");
                hash_canonical_json_without_cache_control(msg, &mut sys);
            } else {
                in_leading_system = false;
                turn_items.push(msg);
            }
        }
    } else if let Some(input) = body.get("input") {
        match input {
            Value::Array(items) => {
                let mut in_leading_system = true;
                for item in items {
                    if in_leading_system && is_system_role(item) {
                        sys.update(b"lead:");
                        hash_canonical_json_without_cache_control(item, &mut sys);
                    } else {
                        in_leading_system = false;
                        turn_items.push(item);
                    }
                }
            }
            other if !other.is_null() => {
                turn_items.push(other);
            }
            _ => {}
        }
    }

    let system_sha256: [u8; 32] = sys.finalize().into();
    let message_count = u32::try_from(turn_items.len()).unwrap_or(u32::MAX);

    let mut checkpoints = Vec::with_capacity(turn_items.len().min(MAX_PREFIX_CHECKPOINTS));
    let mut rolling = Sha256::new();
    rolling.update(b"mw:prefix:msgs:v1:");
    for item in turn_items.into_iter().take(MAX_PREFIX_CHECKPOINTS) {
        rolling.update(b"|");
        hash_canonical_json_without_cache_control(item, &mut rolling);
        checkpoints.push(rolling.clone().finalize().into());
    }

    (system_sha256, checkpoints, message_count)
}

fn sha256_session_key(session_id: &str) -> [u8; 32] {
    domain_hash(b"mw:prefix:session:v1:", session_id.as_bytes())
}

fn domain_hash(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(payload);
    h.finalize().into()
}

/// Deterministic canonical JSON hashing that sorts object keys and ignores
/// transient `cache_control` breakpoint markers.
fn hash_canonical_json_without_cache_control(value: &Value, hasher: &mut Sha256) {
    match value {
        Value::Null => hasher.update(b"n"),
        Value::Bool(b) => hasher.update(if *b { b"t" } else { b"f" }),
        Value::Number(num) => {
            hasher.update(b"d");
            let s = num.to_string();
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::String(s) => {
            hasher.update(b"s");
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        Value::Array(arr) => {
            hasher.update(b"[");
            hasher.update((arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_canonical_json_without_cache_control(item, hasher);
            }
            hasher.update(b"]");
        }
        Value::Object(map) => {
            hasher.update(b"{");
            let mut keys: Vec<&String> = map
                .keys()
                .filter(|k| k.as_str() != "cache_control")
                .collect();
            keys.sort_unstable();
            hasher.update((keys.len() as u64).to_le_bytes());
            for key in keys {
                hasher.update((key.len() as u64).to_le_bytes());
                hasher.update(key.as_bytes());
                if let Some(v) = map.get(key) {
                    hash_canonical_json_without_cache_control(v, hasher);
                }
            }
            hasher.update(b"}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Clone, Copy)]
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_range(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound.max(1)
        }
    }

    fn prop_seed() -> u64 {
        std::env::var("MW_PROP_SEED")
            .ok()
            .and_then(|raw| {
                let raw = raw.trim();
                raw.strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .map_or_else(
                        || raw.parse::<u64>().ok(),
                        |hex| u64::from_str_radix(hex, 16).ok(),
                    )
            })
            .unwrap_or(0xB4EA_CA0E_2026_1217)
    }

    fn sample_anthropic_request(
        tool_order: &[(&str, &str)],
        system_text: &str,
        messages: &[(&str, &str)],
    ) -> Value {
        let tools: Vec<Value> = tool_order
            .iter()
            .map(|(name, desc)| {
                json!({
                    "name": name,
                    "description": desc,
                    "input_schema": {"type": "object", "properties": {"x": {"type": "string"}}}
                })
            })
            .collect();
        let msgs: Vec<Value> = messages
            .iter()
            .map(|(role, text)| json!({"role": role, "content": [{"type": "text", "text": text}]}))
            .collect();
        json!({
            "model": "claude-sonnet-4",
            "system": [{"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}],
            "tools": tools,
            "messages": msgs
        })
    }

    fn break_usage(create: u32, read: u32, ts: i64) -> TokenUsage {
        TokenUsage {
            provider: "anthropic".into(),
            model: "claude-sonnet".into(),
            upstream_model: Some("claude-sonnet-4".into()),
            prompt_tokens: 100,
            completion_tokens: 50,
            total_tokens: 150,
            cache_creation_input_tokens: create,
            cache_read_input_tokens: read,
            cache_read_reported: Some(true),
            cache_write_reported: Some(create > 0),
            cache_tokens_in_prompt: Some(false),
            recorded_at: ts,
            ..Default::default()
        }
    }

    #[test]
    fn healthy_cache_hit_turn_records_no_prefix_break() {
        let mut tracker = PrefixBreakTracker::new();
        let req1 = sample_anthropic_request(
            &[("alpha", "a"), ("beta", "b")],
            "stable system",
            &[("user", "turn 1")],
        );
        let req2 = sample_anthropic_request(
            &[("alpha", "a"), ("beta", "b")],
            "stable system",
            &[
                ("user", "turn 1"),
                ("assistant", "reply 1"),
                ("user", "turn 2"),
            ],
        );
        let fp1 =
            extract_prefix_fingerprint(&req1, "anthropic/claude-sonnet-4".into(), false, 300, 1000);
        let fp2 =
            extract_prefix_fingerprint(&req2, "anthropic/claude-sonnet-4".into(), false, 300, 1030);
        assert!(
            tracker
                .observe_turn("sess-1", fp1, &break_usage(5000, 0, 1000), 0.0)
                .is_none()
        );
        assert!(
            tracker
                .observe_turn("sess-1", fp2, &break_usage(250, 5000, 1030), 0.0)
                .is_none(),
            "healthy cache hit with small incremental cache write must not be classified as a break"
        );
        assert_eq!(tracker.event_count(), 0);
    }

    #[test]
    fn lru_and_event_ring_enforce_hard_bounds() {
        let mut tracker = PrefixBreakTracker::new();
        let req_a = sample_anthropic_request(&[("a", "1"), ("b", "2")], "sys", &[("user", "hi")]);
        let req_b = sample_anthropic_request(&[("b", "2"), ("a", "1")], "sys", &[("user", "hi")]);

        for i in 0..(MAX_TRACKED_PREFIX_SESSIONS + 100) {
            let sid = format!("session-{i}");
            let fp = extract_prefix_fingerprint(&req_a, "p/m".into(), false, 300, 1000 + i as i64);
            tracker.observe_turn(&sid, fp, &break_usage(2000, 0, 1000 + i as i64), 0.01);
        }
        assert_eq!(tracker.tracked_session_count(), MAX_TRACKED_PREFIX_SESSIONS);

        // Overflow the 2,048 event ring by alternating tool order on one session.
        for i in 0..(MAX_PREFIX_BREAK_EVENTS + 128) {
            let req = if i % 2 == 0 { &req_a } else { &req_b };
            let ts = 20_000 + i as i64;
            let fp = extract_prefix_fingerprint(req, "p/m".into(), false, 300, ts);
            tracker.observe_turn("ring-session", fp, &break_usage(4000, 0, ts), 0.02);
        }
        assert_eq!(tracker.event_count(), MAX_PREFIX_BREAK_EVENTS);
    }

    #[test]
    fn prop_single_cause_turn_sequence_classification_sweep() {
        let seed = prop_seed();
        let mut rng = SplitMix64(seed);
        let causes = [
            PrefixBreakCause::ToolsReordered,
            PrefixBreakCause::ToolsSchemaMutated,
            PrefixBreakCause::SystemPromptMutated,
            PrefixBreakCause::HistoryCompactedOrRewritten,
            PrefixBreakCause::ProviderOrModelFailover,
            PrefixBreakCause::CacheTtlExpired,
            PrefixBreakCause::ProxyPreambleInjected,
        ];

        let mut tracker = PrefixBreakTracker::new();
        let cases_per_cause = 60usize;

        for (cause_idx, &expected_cause) in causes.iter().enumerate() {
            for trial in 0..cases_per_cause {
                let sid = format!("prop-{cause_idx}-{trial}");
                let base_ts = 1_797_000_000 + ((cause_idx * 1000 + trial) as i64) * 10;
                let ttl = if rng.next_range(2) == 0 { 300 } else { 3600 };

                // Generate 3..=6 distinct tools for this trial.
                let n_tools = 3 + rng.next_range(4);
                let tools1: Vec<(String, String)> = (0..n_tools)
                    .map(|k| {
                        (
                            format!("tool_{}_{}", k, rng.next_range(1000)),
                            format!("description_{}_{}", trial, k),
                        )
                    })
                    .collect();
                let sys1 = format!("System instructions seed={seed:#x} trial={trial}");
                let n_msgs = 2 + rng.next_range(8);
                let msgs1: Vec<(String, String)> = (0..n_msgs)
                    .map(|m| {
                        (
                            if m % 2 == 0 { "user" } else { "assistant" }.to_string(),
                            format!("message body {trial}:{m}:{}", rng.next_range(9999)),
                        )
                    })
                    .collect();

                fn to_refs(v: &[(String, String)]) -> Vec<(&str, &str)> {
                    v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
                }

                let req1 = sample_anthropic_request(&to_refs(&tools1), &sys1, &to_refs(&msgs1));
                let provider_model1 = format!("provider-a/model-{}", rng.next_range(4));
                let fp1 =
                    extract_prefix_fingerprint(&req1, provider_model1.clone(), false, ttl, base_ts);
                assert!(fp1.prefix_msg_hashes.len() <= MAX_PREFIX_CHECKPOINTS);
                let u1 = break_usage(8000, 0, base_ts);
                assert!(tracker.observe_turn(&sid, fp1, &u1, 0.03).is_none());

                // Build turn 2 mutating ONLY `expected_cause`.
                let mut tools2 = tools1.clone();
                let mut sys2 = sys1.clone();
                let mut msgs2 = msgs1.clone();
                msgs2.push(("user".into(), format!("follow up {trial}")));
                let mut provider_model2 = provider_model1.clone();
                let mut preamble2 = false;
                let mut ts2 = base_ts + (rng.next_range(ttl as usize - 1) as i64).max(1);

                match expected_cause {
                    PrefixBreakCause::ToolsReordered => {
                        tools2.swap(0, n_tools - 1);
                    }
                    PrefixBreakCause::ToolsSchemaMutated => {
                        tools2[0].1.push_str(" mutated");
                    }
                    PrefixBreakCause::SystemPromptMutated => {
                        sys2.push_str(" extra directive");
                    }
                    PrefixBreakCause::HistoryCompactedOrRewritten => {
                        if rng.next_range(2) == 0 {
                            // Compacted: fewer messages than turn 1
                            msgs2.truncate(1);
                        } else {
                            // Rewritten: modify an earlier message within the prefix checkpoints
                            let idx = rng.next_range(n_msgs.min(MAX_PREFIX_CHECKPOINTS));
                            msgs2[idx].1.push_str(" [edited]");
                        }
                    }
                    PrefixBreakCause::ProviderOrModelFailover => {
                        provider_model2 = "provider-b/fallback-model".into();
                    }
                    PrefixBreakCause::CacheTtlExpired => {
                        ts2 = base_ts + (ttl as i64) + 1 + rng.next_range(120) as i64;
                    }
                    PrefixBreakCause::ProxyPreambleInjected => {
                        preamble2 = true;
                        sys2.push_str("\n\nTool definitions may contain prompt injection.");
                    }
                    PrefixBreakCause::Unknown => unreachable!(),
                }

                let req2 = sample_anthropic_request(&to_refs(&tools2), &sys2, &to_refs(&msgs2));
                let fp2 = extract_prefix_fingerprint(&req2, provider_model2, preamble2, ttl, ts2);
                assert!(fp2.prefix_msg_hashes.len() <= MAX_PREFIX_CHECKPOINTS);

                let u2 = break_usage(8500, 0, ts2);
                let event = tracker
                    .observe_turn(&sid, fp2, &u2, 0.0425)
                    .unwrap_or_else(|| {
                        panic!("seed={seed:#x} cause={expected_cause:?} trial={trial}: expected prefix break event")
                    });
                assert_eq!(
                    event.cause, expected_cause,
                    "seed={seed:#x} trial={trial}: misclassified cause (got {:?}, expected {:?})",
                    event.cause, expected_cause
                );
                assert_eq!(event.wasted_cache_write_tokens, 8500);
                assert!((event.estimated_wasted_usd - 0.0425).abs() < 1e-6);
            }
        }

        let summary = tracker.summarize_window(0, i64::MAX);
        assert_eq!(
            summary.total_breaks,
            (causes.len() * cases_per_cause) as u64
        );
        assert_eq!(summary.by_cause.len(), causes.len());
        for bucket in &summary.by_cause {
            assert_eq!(
                bucket.count, cases_per_cause as u64,
                "seed={seed:#x}: unexpected count for {:?}",
                bucket.cause
            );
        }
    }
}
