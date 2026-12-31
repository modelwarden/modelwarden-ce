//! Persisted learned wire transports (megaplan W6.1).
//!
//! When an upstream answers a chat-family call with an Anthropic-format
//! error body (or a messages-family call with an OpenAI-format one), the
//! resolved transport was wrong. The bridge retries once with the flipped
//! family and records the fact here, so FUTURE requests pick the right
//! wire family without another failed attempt (precedence: explicit
//! authored transport > learned > inferred > hint — the learned layer
//! NEVER overrides an explicit operator choice).
//!
//! Mirrors `mw_core::thinking_learned` (LRU-256 order Vec, corruption-
//! tolerant hydration, atomic 0600 persist via `mw_core::sensitive_file`).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Maximum learned models kept; beyond this, least-recently-learned entries
/// are evicted (learn events are rare).
pub const MAX_LEARNED_MODELS: usize = 256;

pub const FILE_NAME: &str = "learned-transports.json";

/// The two flip-eligible wire families (megaplan W6.1: exactly two flip
/// signatures — chat-family call answered in Anthropic format, messages-
/// family call answered in OpenAI format). Tool-specific operation
/// preferences are independent and never change this model-wide choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnedTransport {
    /// OpenAI Chat Completions wire family.
    ChatCompletions,
    /// Anthropic Messages wire family.
    Messages,
}

impl LearnedTransport {
    pub fn label(self) -> &'static str {
        match self {
            Self::ChatCompletions => "chat completions",
            Self::Messages => "messages",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScopedTransportRecord {
    endpoint: String,
    model: String,
    transport: LearnedTransport,
}

/// Schema version for `scoped` entries. Version 2 keys entries by canonical
/// scheme, host, effective port, path, and SHA-256 digests of query/userinfo.
const SCOPED_SCHEMA_VERSION: u32 = 2;

/// A successful correction to a rejected function-tool request. Kept apart
/// from the model-wide Chat/Messages family hints: text traffic stays put.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolWire {
    Chat,
    Responses,
    #[serde(other)]
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ToolRoute {
    scope: String,
    wire: ToolWire,
}

/// Include the account and deployed model but never persist user arguments,
/// prompts, identifiers or auth material. Length framing avoids aliasing.
pub(crate) fn tool_scope(
    endpoint: &str,
    account: &str,
    provider: &str,
    model: &str,
    effort: &str,
    stream: bool,
) -> String {
    let identity = serde_json::to_vec(&(
        "tools-v1",
        scope_endpoint(endpoint),
        account,
        provider,
        model.trim(),
        effort,
        stream,
    ))
    .expect("tool scope contains only strings and a flag");
    sha256_hex(&identity)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LearnedFile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool_routes_v1: Vec<ToolRoute>,
    #[serde(rename = "models", default)]
    models: HashMap<String, LearnedTransport>,
    /// Persisted recency order (oldest-first), included so hydration
    /// preserves LRU ordering across restarts. Legacy files without this
    /// field fall back to HashMap-key order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    order: Vec<String>,
    /// Version of `scoped` endpoint keys. Legacy origin-only entries (< 2)
    /// are ignored on load so distinct path/query variants never collide.
    #[serde(default)]
    scoped_schema_version: u32,
    /// Endpoint-scoped learned transports (oldest-first). Scoped entries are
    /// isolated per canonical `(endpoint_scope, model)` so learning on one
    /// gateway or path/query variant never mutates another.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scoped: Vec<ScopedTransportRecord>,
}

#[derive(Default)]
struct LearningStateInner {
    tool_routes: Vec<ToolRoute>,
    transports: HashMap<String, LearnedTransport>,
    /// Recency order (oldest first); last item = most recently learned.
    order: Vec<String>,
    scoped: HashMap<(String, String), LearnedTransport>,
    /// Scoped recency order (oldest first); last item = most recently learned.
    scoped_order: Vec<(String, String)>,
    path: Option<PathBuf>,
}

/// Process-global learned wire-transport registry.
#[derive(Default)]
pub struct LearnedTransportStore {
    inner: Mutex<LearningStateInner>,
}

static STORE: OnceLock<LearnedTransportStore> = OnceLock::new();

pub fn global_learned_transports() -> &'static LearnedTransportStore {
    STORE.get_or_init(|| LearnedTransportStore {
        inner: Mutex::new(LearningStateInner::default()),
    })
}

fn normalize_model(model: &str) -> String {
    model.trim().to_ascii_lowercase()
}

fn sha256_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn scope_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        let path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        let mut scoped = match parsed.port_or_known_default().or_else(|| parsed.port()) {
            Some(port) => format!("{scheme}://{host}:{port}{path}"),
            None => format!("{scheme}://{host}{path}"),
        };
        if let Some(query) = parsed.query() {
            scoped.push_str("?qsha256=");
            scoped.push_str(&sha256_hex(query.as_bytes()));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let mut userinfo = Vec::new();
            userinfo.extend_from_slice(parsed.username().as_bytes());
            userinfo.push(0);
            if let Some(pw) = parsed.password() {
                userinfo.extend_from_slice(pw.as_bytes());
            }
            scoped.push_str("#usha256=");
            scoped.push_str(&sha256_hex(&userinfo));
        }
        return scoped;
    }
    trimmed.to_ascii_lowercase()
}

fn is_64_lower_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn normalize_persisted_scoped_endpoint(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let query = match parsed.query() {
        None => None,
        Some(q) => {
            let hex = q.strip_prefix("qsha256=")?;
            if !is_64_lower_hex(hex) {
                return None;
            }
            Some(q)
        }
    };
    let fragment = match parsed.fragment() {
        None => None,
        Some(f) => {
            let hex = f.strip_prefix("usha256=")?;
            if !is_64_lower_hex(hex) {
                return None;
            }
            Some(f)
        }
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let mut scoped = match parsed.port_or_known_default().or_else(|| parsed.port()) {
        Some(port) => format!("{scheme}://{host}:{port}{path}"),
        None => format!("{scheme}://{host}{path}"),
    };
    if let Some(q) = query {
        scoped.push('?');
        scoped.push_str(q);
    }
    if let Some(f) = fragment {
        scoped.push('#');
        scoped.push_str(f);
    }
    Some(scoped)
}

struct ParsedLearnedFile {
    tool_routes: Vec<ToolRoute>,
    models: HashMap<String, LearnedTransport>,
    order: Vec<String>,
    scoped: HashMap<(String, String), LearnedTransport>,
    scoped_order: Vec<(String, String)>,
}

fn parse_file(content: &str) -> Result<ParsedLearnedFile, String> {
    let file: LearnedFile =
        serde_json::from_str(content).map_err(|error| format!("parse: {error}"))?;
    let mut order = if file.order.is_empty() {
        file.models.keys().cloned().collect()
    } else {
        file.order.clone()
    };
    // Append any keys discovered to be missing from the persisted order
    // (defensive against hand-edits or bugs).
    let known: std::collections::HashSet<String> = order.iter().cloned().collect();
    for key in file.models.keys() {
        if !known.contains(key) {
            order.push(key.clone());
        }
    }
    // Defensive compaction (same blind-review hardening as the thinking
    // store): duplicate order keys keep the LAST occurrence (recency-
    // authoritative); the cap keeps the MOST RECENT tail.
    {
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        order.reverse();
        order.retain(|key| seen.insert(key.clone()));
        order.reverse();
    }
    let mut models = file.models;
    if order.len() > MAX_LEARNED_MODELS {
        let keep_from = order.len() - MAX_LEARNED_MODELS;
        let evicted: std::collections::HashSet<String> =
            order[..keep_from].iter().cloned().collect();
        order.drain(..keep_from);
        for key in &evicted {
            models.remove(key);
        }
    }

    let mut scoped = HashMap::new();
    let mut scoped_order = Vec::new();
    if file.scoped_schema_version >= SCOPED_SCHEMA_VERSION {
        for record in file.scoped {
            let Some(endpoint) = normalize_persisted_scoped_endpoint(&record.endpoint) else {
                continue;
            };
            let model = normalize_model(&record.model);
            if model.is_empty() {
                continue;
            }
            let key = (endpoint, model);
            scoped_order.retain(|existing| existing != &key);
            scoped_order.push(key.clone());
            scoped.insert(key, record.transport);
        }
    } else if !file.scoped.is_empty() {
        tracing::info!(
            version = file.scoped_schema_version,
            dropped = file.scoped.len(),
            "ignoring legacy origin-only learned transport entries"
        );
    }
    if scoped_order.len() > MAX_LEARNED_MODELS {
        let keep_from = scoped_order.len() - MAX_LEARNED_MODELS;
        let evicted: std::collections::HashSet<(String, String)> =
            scoped_order[..keep_from].iter().cloned().collect();
        scoped_order.drain(..keep_from);
        for key in &evicted {
            scoped.remove(key);
        }
    }

    let mut tool_routes = Vec::new();
    for row in file
        .tool_routes_v1
        .into_iter()
        .rev()
        .take(MAX_LEARNED_MODELS)
    {
        if row.wire != ToolWire::Unknown
            && row.scope.len() == 64
            && row.scope.bytes().all(|b| b.is_ascii_hexdigit())
            && !tool_routes
                .iter()
                .any(|existing: &ToolRoute| existing.scope == row.scope)
        {
            tool_routes.push(row);
        }
    }
    tool_routes.reverse();
    Ok(ParsedLearnedFile {
        tool_routes,
        models,
        order,
        scoped,
        scoped_order,
    })
}

impl LearnedTransportStore {
    pub(crate) fn tool_wire(&self, scope: &str) -> Option<ToolWire> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .tool_routes
            .iter()
            .rev()
            .find(|r| r.scope == scope)
            .map(|r| r.wire)
    }

    pub(crate) fn set_tool_wire(&self, scope: String, wire: ToolWire) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner
            .tool_routes
            .iter()
            .any(|r| r.scope == scope && r.wire == wire)
        {
            return;
        }
        inner.tool_routes.retain(|r| r.scope != scope);
        if inner.tool_routes.len() >= MAX_LEARNED_MODELS {
            inner.tool_routes.remove(0);
        }
        inner.tool_routes.push(ToolRoute { scope, wire });
        Self::persist_locked(&inner);
    }

    pub(crate) fn forget_tool_wire(&self, scope: &str, wire: ToolWire) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let count = inner.tool_routes.len();
        inner
            .tool_routes
            .retain(|r| r.scope != scope || r.wire != wire);
        if count != inner.tool_routes.len() {
            Self::persist_locked(&inner);
        }
    }

    pub fn tool_route_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tool_routes
            .len()
    }

    /// Attach the persistence path and hydrate existing state. First call
    /// wins; later calls are no-ops (startup-only contract). Corrupt or
    /// truncated files log a warning and start empty — never a panic.
    pub fn load_from_path(&self, path: &Path) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.path.is_some() {
            return;
        }
        inner.path = Some(path.to_path_buf());
        match mw_core::sensitive_file::read_sensitive_file_sync(
            path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        ) {
            Ok(bytes) => match std::str::from_utf8(bytes.as_slice())
                .map_err(|error| format!("invalid UTF-8: {error}"))
                .and_then(parse_file)
            {
                Ok(parsed) => {
                    inner.tool_routes = parsed.tool_routes;
                    inner.order = parsed.order;
                    inner.transports = parsed.models;
                    inner.scoped = parsed.scoped;
                    inner.scoped_order = parsed.scoped_order;
                }
                Err(error) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %error,
                        "learned transports file unreadable; starting empty"
                    );
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %error,
                    "failed reading learned transports; starting empty"
                );
            }
        }
    }

    /// The learned wire family scoped strictly to `(endpoint, model)`, bumping
    /// its recency. Never falls back to unscoped entries so gateway A never
    /// poisons gateway B serving the same model ID.
    pub fn lookup_for_endpoint(&self, endpoint: &str, model: &str) -> Option<LearnedTransport> {
        let ep = scope_endpoint(endpoint);
        let model = normalize_model(model);
        if ep.is_empty() || model.is_empty() {
            return None;
        }
        let key = (ep, model);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&transport) = inner.scoped.get(&key) {
            inner.scoped_order.retain(|existing| existing != &key);
            inner.scoped_order.push(key);
            Some(transport)
        } else {
            None
        }
    }

    /// Learn (insert or replace) the wire family `(endpoint, model)` speaks;
    /// persists atomically. Returns `true` when the scoped store changed.
    pub fn learn_for_endpoint(
        &self,
        endpoint: &str,
        model: &str,
        transport: LearnedTransport,
    ) -> bool {
        let ep = scope_endpoint(endpoint);
        let model = normalize_model(model);
        if ep.is_empty() || model.is_empty() {
            return false;
        }
        let key = (ep, model);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let changed = inner.scoped.get(&key) != Some(&transport);
        inner.scoped_order.retain(|existing| existing != &key);
        inner.scoped_order.push(key.clone());
        if changed {
            tracing::info!(
                endpoint = %key.0,
                model = %key.1,
                transport = transport.label(),
                "learned wire transport from upstream error-body family"
            );
            inner.scoped.insert(key, transport);
            while inner.scoped_order.len() > MAX_LEARNED_MODELS {
                let oldest = inner.scoped_order.remove(0);
                inner.scoped.remove(&oldest);
            }
            Self::persist_locked(&inner);
        }
        changed
    }

    /// The learned wire family for `model`, bumping its recency. `None`
    /// when nothing was learned.
    pub fn lookup(&self, model: &str) -> Option<LearnedTransport> {
        let key = normalize_model(model);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let found = inner.transports.contains_key(&key);
        if found {
            // Use-recency bump (in-memory only; persists on next learn()).
            inner.order.retain(|m| m != &key);
            inner.order.push(key.clone());
        }
        inner.transports.get(&key).copied()
    }

    /// Learn (insert or replace) the wire family a model speaks; persists
    /// atomically. Returns `true` when the store changed — the caller
    /// emits the audit-worthy event only for NEW/CHANGED facts. Merge
    /// semantics for a two-value domain: newest evidence wins on conflict
    /// (a flip error body is authoritative about the CURRENT family);
    /// equal values are a no-op. Concurrent identical learns dedupe under
    /// the store mutex (second caller observes no change).
    pub fn learn(&self, model: &str, transport: LearnedTransport) -> bool {
        let key = normalize_model(model);
        if key.is_empty() {
            return false;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let changed = inner.transports.get(&key) != Some(&transport);
        inner.order.retain(|m| m != &key);
        inner.order.push(key.clone());
        if changed {
            tracing::info!(
                model = %key,
                transport = transport.label(),
                "learned wire transport from upstream error-body family"
            );
            inner.transports.insert(key, transport);
            while inner.order.len() > MAX_LEARNED_MODELS {
                let oldest = inner.order.remove(0);
                inner.transports.remove(&oldest);
            }
            Self::persist_locked(&inner);
        }
        changed
    }

    /// Drop every learned entry (admin DELETE); returns the number of
    /// entries removed and persists the empty store.
    pub fn clear(&self) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cleared = inner.transports.len() + inner.scoped.len() + inner.tool_routes.len();
        inner.tool_routes.clear();
        inner.transports.clear();
        inner.order.clear();
        inner.scoped.clear();
        inner.scoped_order.clear();
        if cleared > 0 {
            Self::persist_locked(&inner);
        }
        cleared
    }

    /// Recency-ordered unscoped snapshot (legacy helper).
    pub fn list(&self) -> Vec<(String, LearnedTransport)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .order
            .iter()
            .rev()
            .filter_map(|model| {
                inner
                    .transports
                    .get(model)
                    .map(|transport| (model.clone(), *transport))
            })
            .collect()
    }

    /// Recency-ordered snapshot for admin display (scoped entries plus any
    /// unscoped entries), most recently learned first.
    pub fn list_detailed(&self) -> Vec<(Option<String>, String, LearnedTransport)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries: Vec<(Option<String>, String, LearnedTransport)> = inner
            .scoped_order
            .iter()
            .rev()
            .filter_map(|key| {
                inner
                    .scoped
                    .get(key)
                    .map(|transport| (Some(key.0.clone()), key.1.clone(), *transport))
            })
            .collect();
        entries.extend(inner.order.iter().rev().filter_map(|model| {
            inner
                .transports
                .get(model)
                .map(|transport| (None, model.clone(), *transport))
        }));
        entries
    }

    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.transports.len() + inner.scoped.len() + inner.tool_routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn persist_locked(inner: &LearningStateInner) {
        let Some(path) = &inner.path else {
            return; // store used without init (tests / non-persistent mode)
        };
        let models = inner
            .order
            .iter()
            .filter_map(|model| {
                inner
                    .transports
                    .get(model)
                    .map(|transport| (model.clone(), *transport))
            })
            .collect::<HashMap<_, _>>();
        let scoped = inner
            .scoped_order
            .iter()
            .filter_map(|key| {
                inner
                    .scoped
                    .get(key)
                    .map(|transport| ScopedTransportRecord {
                        endpoint: key.0.clone(),
                        model: key.1.clone(),
                        transport: *transport,
                    })
            })
            .collect();
        let file = LearnedFile {
            tool_routes_v1: inner.tool_routes.clone(),
            models,
            order: inner.order.clone(),
            scoped_schema_version: SCOPED_SCHEMA_VERSION,
            scoped,
        };
        let serialized = match serde_json::to_string_pretty(&file) {
            Ok(s) => s,
            Err(error) => {
                tracing::warn!(error = %error, "failed serializing learned transports");
                return;
            }
        };
        // Sensitive-file writer (0600, atomic tmp+rename): the sync variant
        // of `write_sensitive_file_async` — identical hardening, callable
        // under the store mutex. The file holds model names + wire-family
        // labels (no credentials) but lives beside config.json, so it gets
        // the same owner-only treatment.
        if let Err(error) =
            mw_core::sensitive_file::write_sensitive_file_sync(path, serialized.as_bytes())
        {
            tracing::warn!(error = %error, path = %path.display(), "failed persisting learned transports");
        }
    }
}

/// Anthropic error envelope: top-level `"type":"error"` plus an `error`
/// object. The top-level discriminator is unambiguous — OpenAI error
/// envelopes never carry it.
pub(crate) fn body_is_anthropic_error(body: &[u8]) -> bool {
    let window = &body[..body.len().min(8 * 1024)];
    let value: serde_json::Value = match serde_json::from_slice(window) {
        Ok(value) => value,
        Err(_) => return false,
    };
    value.get("type").and_then(|t| t.as_str()) == Some("error")
        && value
            .get("error")
            .map(|error| error.is_object())
            .unwrap_or(false)
}

/// OpenAI error envelope: top-level object with an `error` object carrying
/// a string `message` — and NOT the Anthropic envelope (whose top-level
/// `"type":"error"` is the discriminator), so the two predicates are
/// mutually exclusive and an ambiguous body matches neither.
pub(crate) fn body_is_openai_error(body: &[u8]) -> bool {
    let window = &body[..body.len().min(8 * 1024)];
    let value: serde_json::Value = match serde_json::from_slice(window) {
        Ok(value) => value,
        Err(_) => return false,
    };
    value.get("type").and_then(|t| t.as_str()) != Some("error")
        && value
            .get("error")
            .is_some_and(|error| error.get("message").is_some_and(|m| m.is_string()))
}

/// Whether an error body says the request had the wrong format or went to an
/// unknown endpoint: its error type is `invalid_request_error` or
/// `not_found_error`, and neither its message nor its code is about a session,
/// credentials, quota, billing or the context length. A gateway answers those
/// in its own envelope whatever the model speaks (OpenCode Go's
/// `MissingSessionID` is Anthropic-shaped on every path), and a context
/// overflow is the model's real answer, so none of them names the wire family.
pub(crate) fn error_names_wrong_format(body: &[u8]) -> bool {
    let window = &body[..body.len().min(8 * 1024)];
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(window) else {
        return false;
    };
    let Some(error) = value.get("error") else {
        return false;
    };
    let kind = error
        .get("type")
        .and_then(|kind| kind.as_str())
        .unwrap_or("");
    if !matches!(kind, "invalid_request_error" | "not_found_error") {
        return false;
    }
    if error.get("code").and_then(|code| code.as_str()) == Some("context_length_exceeded") {
        return false;
    }
    let message = error
        .get("message")
        .and_then(|message| message.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ![
        "session",
        "api key",
        "api_key",
        "apikey",
        "auth",
        "credential",
        "quota",
        "rate limit",
        "billing",
        "credit",
        "permission",
        "context length",
        "context window",
        "maximum context",
        "too many tokens",
        "too long",
    ]
    .iter()
    .any(|word| message.contains(word))
}

/// Whether an error body is about credentials (`authentication_error`,
/// `permission_error` or an `invalid_api_key` code). The flipped family can use
/// another auth header, so such an answer says nothing reliable about the key.
pub(crate) fn error_is_about_credentials(body: &[u8]) -> bool {
    let window = &body[..body.len().min(8 * 1024)];
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(window) else {
        return false;
    };
    let Some(error) = value.get("error") else {
        return false;
    };
    matches!(
        error.get("type").and_then(|kind| kind.as_str()),
        Some("authentication_error" | "permission_error")
    ) || error.get("code").and_then(|code| code.as_str()) == Some("invalid_api_key")
}

/// The flip signature for an error body received on a call prepared for
/// `prepared_protocol` (megaplan W6.1 — exactly two):
/// - Anthropic-format body on a chat-family call → the model speaks Messages.
/// - OpenAI-format body on a messages-family call → the model speaks Chat.
///
/// Only a wrong-format error qualifies ([`error_names_wrong_format`]).
/// Ambiguous/foreign bodies (HTML, plain text, unrelated JSON) and session,
/// auth or quota errors match nothing → `None`, and the original failure
/// surfaces verbatim.
pub(crate) fn detect_family_flip(
    prepared_protocol: crate::protocol_bridge::WireProtocol,
    body: &[u8],
) -> Option<LearnedTransport> {
    if !error_names_wrong_format(body) {
        return None;
    }
    match prepared_protocol {
        crate::protocol_bridge::WireProtocol::ChatCompletions if body_is_anthropic_error(body) => {
            Some(LearnedTransport::Messages)
        }
        crate::protocol_bridge::WireProtocol::Messages if body_is_openai_error(body) => {
            Some(LearnedTransport::ChatCompletions)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The learned-transport file inside its own private temporary directory.
    /// The directory is removed when this is dropped, also when the test
    /// panics, so test runs leave nothing behind in /tmp.
    struct TempStorePath {
        _temporary: tempfile::TempDir,
        file: PathBuf,
    }

    impl std::ops::Deref for TempStorePath {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.file
        }
    }

    impl AsRef<Path> for TempStorePath {
        fn as_ref(&self) -> &Path {
            &self.file
        }
    }

    fn temp_path(tag: &str) -> TempStorePath {
        let temporary = mw_core::sensitive_file::private_test_tempdir().expect("tempdir");
        let dir = temporary
            .path()
            .join(format!("mw-learned-transports-{tag}"));
        mw_core::sensitive_file::create_private_directory(&dir).expect("private learned directory");
        TempStorePath {
            _temporary: temporary,
            file: dir.join(FILE_NAME),
        }
    }

    #[test]
    fn learned_tool_wires_are_scoped_persistent_bounded_and_clearable() {
        let path = temp_path("tools");
        let new_store = || LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        let store = new_store();
        store.load_from_path(path.as_ref());
        let scope = |acct, model, effort, stream| {
            tool_scope(
                "https://upstream.example.test/v1",
                acct,
                "route-model",
                model,
                effort,
                stream,
            )
        };
        let id = scope("account-a", "future-model", "medium", true);
        store.set_tool_wire(id.clone(), ToolWire::Responses);
        assert!(store.lookup("future-model").is_none());
        for miss in [
            scope("account-b", "future-model", "medium", true),
            scope("account-a", "another", "medium", true),
            scope("account-a", "future-model", "low", true),
            scope("account-a", "future-model", "medium", false),
        ] {
            assert_eq!(store.tool_wire(&miss), None);
        }
        let text = std::fs::read_to_string(path.as_ref()).unwrap();
        assert!(!text.contains("account-a") && !text.contains("future-model"));
        let restored = new_store();
        restored.load_from_path(path.as_ref());
        assert_eq!(restored.tool_wire(&id), Some(ToolWire::Responses));
        restored.set_tool_wire(id.clone(), ToolWire::Chat);
        restored.forget_tool_wire(&id, ToolWire::Responses);
        assert_eq!(restored.tool_wire(&id), Some(ToolWire::Chat));
        assert_eq!(restored.clear(), 1);
        assert!(restored.tool_wire(&id).is_none());
        let cold = new_store();
        cold.load_from_path(path.as_ref());
        assert_eq!(cold.tool_route_count(), 0);
        let nonpersistent = new_store();
        for n in 0..=MAX_LEARNED_MODELS {
            nonpersistent.set_tool_wire(sha256_hex(&n.to_le_bytes()), ToolWire::Responses);
        }
        assert_eq!(nonpersistent.tool_route_count(), MAX_LEARNED_MODELS);
        assert!(
            nonpersistent
                .tool_wire(&sha256_hex(&0_usize.to_le_bytes()))
                .is_none()
        );
    }

    #[test]
    fn learn_lookup_and_conflict_replace() {
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        assert!(store.is_empty());
        assert!(store.learn("Model-X", LearnedTransport::Messages));
        assert_eq!(
            store.lookup("model-x"),
            Some(LearnedTransport::Messages),
            "key normalized (trim + lowercase)"
        );
        assert!(
            !store.learn("model-x", LearnedTransport::Messages),
            "dedupe"
        );
        assert!(store.learn("model-x", LearnedTransport::ChatCompletions));
        assert_eq!(
            store.lookup("model-x"),
            Some(LearnedTransport::ChatCompletions),
            "newest evidence wins on conflict"
        );
        assert_eq!(store.lookup("  other "), None);
        assert!(!store.learn("   ", LearnedTransport::Messages), "blank key");
    }

    #[test]
    fn persists_and_reloads_across_restart() {
        let path = temp_path("persist");
        let _ = std::fs::remove_file(&path);
        {
            let store = LearnedTransportStore {
                inner: Mutex::new(LearningStateInner::default()),
            };
            store.load_from_path(&path);
            store.learn("alpha", LearnedTransport::Messages);
            store.learn("beta", LearnedTransport::ChatCompletions);
        }
        // "Restart": a fresh store hydrating the same file.
        let restarted = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        restarted.load_from_path(&path);
        assert_eq!(restarted.len(), 2);
        // List BEFORE any lookup: lookup() bumps recency as a side effect.
        let listed = restarted.list();
        assert_eq!(listed[0].0, "beta", "most recently learned first");
        assert_eq!(listed[1].0, "alpha");
        assert_eq!(restarted.lookup("alpha"), Some(LearnedTransport::Messages));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_and_truncated_files_start_empty() {
        let path = temp_path("corrupt");
        mw_core::sensitive_file::write_protected_file_sync(&path, b"{{{ not json").unwrap();
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        store.load_from_path(&path);
        assert!(store.is_empty(), "corrupt file tolerated, no panic");
        // Truncated JSON (partial write) likewise.
        mw_core::sensitive_file::write_protected_file_sync(&path, br#"{"models":{"alpha":"mess"#)
            .unwrap();
        let truncated = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        truncated.load_from_path(&path);
        assert!(truncated.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_learned_sidecar_permissions_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("unsafe-permissions");
        mw_core::sensitive_file::write_protected_file_sync(
            &path,
            br#"{"models":{"alpha":"messages"}}"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        store.load_from_path(&path);
        assert!(store.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn clear_empties_and_persists() {
        let path = temp_path("clear");
        let _ = std::fs::remove_file(&path);
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        store.load_from_path(&path);
        store.learn("alpha", LearnedTransport::Messages);
        assert_eq!(store.clear(), 1);
        assert!(store.is_empty());
        // The empty store is persisted: a reload sees nothing.
        let reloaded = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        reloaded.load_from_path(&path);
        assert!(reloaded.is_empty());
        assert_eq!(store.clear(), 0, "clearing an empty store is a no-op");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn lru_eviction_caps_the_store() {
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        for index in 0..MAX_LEARNED_MODELS as u32 {
            store.learn(&format!("m{index}"), LearnedTransport::Messages);
        }
        store.learn("m0", LearnedTransport::Messages); // recency bump, no change
        store.learn("overflow", LearnedTransport::ChatCompletions);
        assert_eq!(store.len(), MAX_LEARNED_MODELS);
        assert_eq!(
            store.lookup("overflow"),
            Some(LearnedTransport::ChatCompletions)
        );
        // The m0 re-learn BUMPED it to the recency tail, so the eviction
        // dropped the new head (m1), not m0.
        assert_eq!(
            store.lookup("m0"),
            Some(LearnedTransport::Messages),
            "recency bump protects m0 from the eviction"
        );
        assert_eq!(
            store.lookup("m1"),
            None,
            "the true least-recently-learned entry is evicted"
        );
    }

    /// Found 2026-10-17: OpenCode Go answers a request without a session id
    /// with this Anthropic-shaped 400 on its Chat path, which taught
    /// glm-5.3-flash "messages" on 3758. Session, auth and quota errors never
    /// flip; a wrong-format error still does.
    #[test]
    fn only_a_wrong_format_error_flips() {
        use crate::protocol_bridge::WireProtocol;
        let missing_session = br#"{"type":"error","error":{"type":"MissingSessionID","message":"Request is missing x-opencode-session and cannot be routed efficiently."}}"#;
        assert_eq!(
            detect_family_flip(WireProtocol::ChatCompletions, missing_session),
            None
        );
        for body in [
            &br#"{"type":"error","error":{"type":"invalid_request_error","message":"Missing session id"}}"#[..],
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"invalid api key"}}"#,
            br#"{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}"#,
            br#"{"type":"error","error":{"type":"authentication_error","message":"bad key"}}"#,
            br#"{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}"#,
            br#"{"error":{"message":"This model's maximum context length is 8192 tokens.","type":"invalid_request_error","code":"context_length_exceeded"}}"#,
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 210000 tokens > 200000 maximum"}}"#,
        ] {
            assert_eq!(detect_family_flip(WireProtocol::ChatCompletions, body), None);
            assert_eq!(detect_family_flip(WireProtocol::Messages, body), None);
        }
        assert_eq!(
            detect_family_flip(
                WireProtocol::ChatCompletions,
                br#"{"type":"error","error":{"type":"invalid_request_error","message":"use messages"}}"#
            ),
            Some(LearnedTransport::Messages)
        );
        assert_eq!(
            detect_family_flip(
                WireProtocol::Messages,
                br#"{"error":{"type":"invalid_request_error","message":"Invalid URL (POST /v1/messages)"}}"#
            ),
            Some(LearnedTransport::ChatCompletions)
        );
        assert_eq!(
            detect_family_flip(
                WireProtocol::ChatCompletions,
                br#"{"type":"error","error":{"type":"not_found_error","message":"Not Found"}}"#
            ),
            Some(LearnedTransport::Messages)
        );
    }

    #[test]
    fn flip_predicates_are_mutually_exclusive() {
        let anthropic =
            br#"{"type":"error","error":{"type":"not_found_error","message":"not found"}}"#;
        let openai = br#"{"error":{"message":"Invalid model","type":"invalid_request_error","code":"model_not_found"}}"#;
        assert!(body_is_anthropic_error(anthropic));
        assert!(!body_is_openai_error(anthropic));
        assert!(body_is_openai_error(openai));
        assert!(!body_is_anthropic_error(openai));
        // Ambiguous/foreign bodies match neither → no learn.
        assert!(!body_is_anthropic_error(b"<html>boom</html>"));
        assert!(!body_is_openai_error(b"<html>boom</html>"));
        assert!(!body_is_anthropic_error(b""));
        assert!(!body_is_openai_error(b"plain text failure"));
        assert!(!body_is_openai_error(br#"{"error":"bare string"}"#));
        // Detection pairs the family evidence with the prepared protocol.
        assert_eq!(
            detect_family_flip(
                crate::protocol_bridge::WireProtocol::ChatCompletions,
                anthropic
            ),
            Some(LearnedTransport::Messages)
        );
        assert_eq!(
            detect_family_flip(crate::protocol_bridge::WireProtocol::Messages, openai),
            Some(LearnedTransport::ChatCompletions)
        );
        assert_eq!(
            detect_family_flip(crate::protocol_bridge::WireProtocol::Messages, anthropic),
            None,
            "same-family body is not a flip signal"
        );
        assert_eq!(
            detect_family_flip(
                crate::protocol_bridge::WireProtocol::ChatCompletions,
                openai
            ),
            None
        );
    }

    #[test]
    fn scope_endpoint_isolates_path_query_and_userinfo_without_raw_secrets() {
        let store = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        let ep_a = "https://api.example.test/v1/chat?tenant=secret-a";
        let ep_b = "https://api.example.test/v1/chat?tenant=secret-b";
        let ep_c = "https://api.example.test/v2/messages?tenant=secret-a";
        let ep_u = "https://user-a:pass-a@api.example.test/v1/chat?tenant=secret-a";

        for ep in [ep_a, ep_b, ep_c, ep_u] {
            let scoped = scope_endpoint(ep);
            assert!(!scoped.contains("secret-a"), "{scoped}");
            assert!(!scoped.contains("secret-b"), "{scoped}");
            assert!(!scoped.contains("user-a"), "{scoped}");
            assert!(!scoped.contains("pass-a"), "{scoped}");
        }
        assert_ne!(scope_endpoint(ep_a), scope_endpoint(ep_b));
        assert_ne!(scope_endpoint(ep_a), scope_endpoint(ep_c));
        assert_ne!(scope_endpoint(ep_a), scope_endpoint(ep_u));
        assert_eq!(
            scope_endpoint("HTTPS://API.EXAMPLE.TEST:443/v1/chat?tenant=secret-a"),
            scope_endpoint(ep_a)
        );

        assert!(store.learn_for_endpoint(ep_a, "shared-model", LearnedTransport::Messages));
        assert_eq!(
            store.lookup_for_endpoint(ep_a, "shared-model"),
            Some(LearnedTransport::Messages)
        );
        assert_eq!(store.lookup_for_endpoint(ep_b, "shared-model"), None);
        assert_eq!(store.lookup_for_endpoint(ep_c, "shared-model"), None);
        assert_eq!(store.lookup_for_endpoint(ep_u, "shared-model"), None);

        // Legacy origin-only scoped entries (< v2) are ignored on load.
        let legacy = r#"{"models":{},"scoped":[{"endpoint":"https://api.example.test","model":"shared-model","transport":"messages"}]}"#;
        let parsed = parse_file(legacy).unwrap();
        assert!(parsed.scoped.is_empty());

        // Current v2 entries round-trip.
        let path = temp_path("scoped-v2");
        let _ = std::fs::remove_file(&path);
        let writer = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        writer.load_from_path(&path);
        writer.learn_for_endpoint(ep_a, "shared-model", LearnedTransport::Messages);
        writer.learn_for_endpoint(ep_u, "shared-model", LearnedTransport::ChatCompletions);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("secret-a"), "{raw}");
        assert!(!raw.contains("user-a"), "{raw}");
        assert!(!raw.contains("pass-a"), "{raw}");
        let reader = LearnedTransportStore {
            inner: Mutex::new(LearningStateInner::default()),
        };
        reader.load_from_path(&path);
        assert_eq!(
            reader.lookup_for_endpoint(ep_a, "shared-model"),
            Some(LearnedTransport::Messages)
        );
        assert_eq!(
            reader.lookup_for_endpoint(ep_u, "shared-model"),
            Some(LearnedTransport::ChatCompletions)
        );
        assert_eq!(reader.lookup_for_endpoint(ep_b, "shared-model"), None);

        // Tampered v2 entries carrying raw userinfo/query or malformed digests are rejected.
        let tampered = r#"{"models":{},"scoped_schema_version":2,"scoped":[{"endpoint":"https://api.example.test:443/v1/chat?tenant=secret-a","model":"m","transport":"messages"},{"endpoint":"https://user-a:pass-a@api.example.test:443/v1/chat","model":"m","transport":"messages"},{"endpoint":"https://api.example.test:443/v1/chat?qsha256=not-hex","model":"m","transport":"messages"},{"endpoint":"https://api.example.test:443/v1/chat#usha256=ABCDEF","model":"m","transport":"messages"}]}"#;
        let parsed_tampered = parse_file(tampered).unwrap();
        assert!(parsed_tampered.scoped.is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
