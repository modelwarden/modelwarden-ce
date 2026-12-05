//! Persisted provider-reported model facts (C5).
//!
//! Discovery results are otherwise memory-only: after a restart `/v1/models`
//! and request routing lose the context, capabilities and thinking levels the
//! provider last reported until the next discovery pass. This store keeps them
//! beside the active config, keyed by binding identity (provider ref + endpoint
//! scheme + host + effective port + base-path digest + models.dev provider
//! override), not by model id alone: a report from provider A must never shape
//! provider B's identically named model, nor the same provider ref pointed at
//! another port or base path. The base path itself is never stored: endpoints
//! may carry a key or deployment secret in the path, so only its SHA-256 hex
//! digest is written and compared.
//!
//! Precedence is the caller's: operator override > live provider report >
//! these persisted facts (rank 3b) > models.dev/seed. Only a live `Known`
//! observation writes here, and callers gate every read/write on
//! `proxy.persist_discovered_facts`.
//!
//! File: `model-facts.json`, owner-only, written atomically. A hand-planted
//! file is validated with the same discipline as discovery: identity
//! fingerprints must match, levels must be canonical, limits positive, and
//! capabilities bounded. Any invalid entry rejects the whole file.

use crate::sensitive_file::{
    read_sensitive_file_sync, remove_protected_file, write_protected_file_sync,
};
use crate::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const FILE_NAME: &str = "model-facts.json";
pub const ORDINARY_PROVIDER_API_SOURCE: &str = "ordinary_provider_api_v1";
const SCHEMA_VERSION: u32 = 1;
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BINDINGS: usize = 512;
const MAX_MODELS_PER_BINDING: usize = 64;
const MAX_LEVELS: usize = 8;
const MAX_STRING_BYTES: usize = 256;
const MAX_CAPABILITIES_BYTES: usize = 64 * 1024;
const MAX_LIMIT: u64 = 100_000_000;
const MODALITIES: [&str; 5] = ["text", "audio", "image", "video", "pdf"];
const CAPABILITY_BOOLEANS: [&str; 10] = [
    "temperature",
    "reasoning",
    "attachment",
    "toolcall",
    "parallel_tool_calls",
    "verbosity",
    "web_search",
    "search",
    "ultra",
    "fast",
];

/// Stable binding identity. `endpoint_host` is normalized (lowercase, no
/// brackets, no port). `scheme` is lowercase, `port` is the effective port with
/// the scheme's default folded out (`None` for http 80 / https 443), and
/// `path_digest` is the SHA-256 hex digest of the normalized base path. The
/// fingerprint covers all of them plus the models.dev override, so a different
/// port, base path or scheme on the same host is a different identity.
///
/// The three endpoint-scope fields carry `serde(default)` so a state file
/// written before they existed still deserializes; such an entry lacks any
/// port/path information and is ignored at load (see `parse_file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingIdentity {
    pub provider_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scheme: String,
    pub endpoint_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_dev_provider: Option<String>,
}

impl BindingIdentity {
    /// The identity of one binding's endpoint, or `None` when the endpoint is
    /// not an http(s) URL with a host. This is the only way the proxy builds a
    /// persisted-fact identity, so every read and write agrees on the scope.
    pub fn for_endpoint(
        provider_ref: &str,
        endpoint: &str,
        models_dev_provider: Option<&str>,
    ) -> Option<Self> {
        let scope = endpoint_scope(endpoint)?;
        Some(Self {
            provider_ref: provider_ref.to_string(),
            scheme: scope.scheme,
            endpoint_host: scope.host,
            port: scope.port,
            path_digest: scope.path_digest,
            models_dev_provider: models_dev_provider.map(str::to_string),
        })
    }

    pub fn fingerprint(&self) -> String {
        binding_fingerprint(
            &self.provider_ref,
            &self.scheme,
            &self.endpoint_host,
            self.port,
            &self.path_digest,
            self.models_dev_provider.as_deref(),
        )
    }
}

/// The endpoint scope an identity is keyed by: lowercase scheme, normalized
/// host, effective port (default folded per scheme) and the digest of the
/// normalized base path. Userinfo, query and fragment are dropped before any
/// normalization, and the path itself never leaves this function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointScope {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path_digest: String,
}

pub fn endpoint_scope(endpoint: &str) -> Option<EndpointScope> {
    let url = reqwest::Url::parse(endpoint.trim()).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let host = url
        .host_str()?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = effective_port(&scheme, url.port());
    Some(EndpointScope {
        scheme,
        host,
        port,
        path_digest: sha256_hex(normalised_base_path(url.path()).as_bytes()),
    })
}

/// Fold the scheme's default port out of the identity: `http://h:80` and
/// `https://h:443` are the defaults, explicit `http://h:443` is not.
fn effective_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    match (scheme, port) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        (_, port) => port,
    }
}

/// The endpoint's base path exactly as it reaches the wire: `url.path()` with
/// its trailing slashes trimmed and nothing else folded. The proxy's
/// `endpoint_url` trims only trailing slashes of the endpoint, so an inner `//`
/// reaches the upstream unchanged and two paths that differ there must stay
/// different identities. The root (`https://h` and `https://h/`) is the empty
/// path.
pub fn normalised_base_path(path: &str) -> String {
    path.trim_end_matches('/').to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The endpoint's host in the form used by the identity fingerprint.
pub fn endpoint_host(endpoint: &str) -> String {
    reqwest::Url::parse(endpoint.trim())
        .ok()
        .and_then(|url| {
            url.host_str()
                .map(|host| host.trim_matches(['[', ']']).to_ascii_lowercase())
        })
        .unwrap_or_default()
}

pub fn binding_fingerprint(
    provider_ref: &str,
    scheme: &str,
    endpoint_host: &str,
    port: Option<u16>,
    path_digest: &str,
    models_dev_provider: Option<&str>,
) -> String {
    let mut hash = Sha256::new();
    hash.update(provider_ref.as_bytes());
    hash.update([0]);
    hash.update(scheme.as_bytes());
    hash.update([0]);
    hash.update(endpoint_host.as_bytes());
    hash.update([0]);
    hash.update(
        port.map(|port| port.to_string())
            .unwrap_or_default()
            .as_bytes(),
    );
    hash.update([0]);
    hash.update(path_digest.as_bytes());
    hash.update([0]);
    hash.update(models_dev_provider.unwrap_or("").as_bytes());
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A recognized level and the wire value the provider accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedLevel {
    pub level: String,
    /// `None` means the provider removes the effort field for this level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<String>,
}

/// One provider report for one upstream model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFact {
    /// RFC 3339 UTC; used with `proxy.learned_thinking_max_age_days`.
    pub observed_at: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub levels: Vec<PersistedLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingFacts {
    pub provider_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scheme: String,
    pub endpoint_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// SHA-256 hex of the normalized base path; never the path in clear.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_dev_provider: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub models: BTreeMap<String, ModelFact>,
}

impl ModelFact {
    /// Only explicitly ordinary provider observations may serve from disk.
    pub fn is_eligible(&self) -> bool {
        self.source == ORDINARY_PROVIDER_API_SOURCE
    }

    /// An eligible ordinary fact as a discovery limit. Quarantined legacy
    /// reports return None and cannot seed advertisement/context stores.
    pub fn limit(&self) -> Option<crate::config::ModelLimitConfig> {
        if !self.is_eligible() {
            return None;
        }
        let mut variants = serde_json::Map::new();
        for level in &self.levels {
            let wire = level.wire.clone().unwrap_or_else(|| level.level.clone());
            variants.insert(
                level.level.clone(),
                serde_json::json!({"reasoningEffort": wire, "reasoning_effort": wire}),
            );
        }
        Some(crate::config::ModelLimitConfig {
            context: self.context.unwrap_or(0),
            output: self.output.unwrap_or(0),
            reasoning: (!self.levels.is_empty()).then_some(true),
            variants: (!variants.is_empty()).then(|| Value::Object(variants)),
            capabilities: self.capabilities.clone(),
            ..Default::default()
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FactsFile {
    #[serde(default)]
    schema_version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    facts: BTreeMap<String, BindingFacts>,
}

/// A fact paired with the identity and model it belongs to.
#[derive(Debug, Clone)]
pub struct LoadedFact {
    pub identity: BindingIdentity,
    pub model: String,
    pub fact: ModelFact,
}

/// One fact as the admin API lists it, with freshness under the existing
/// `proxy.learned_thinking_max_age_days` switch.
#[derive(Debug, Clone, Serialize)]
pub struct ModelFactView {
    pub provider_ref: String,
    pub endpoint_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models_dev_provider: Option<String>,
    pub model: String,
    pub observed_at: String,
    pub source: String,
    pub fresh: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub levels: Vec<PersistedLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
}

struct Inner {
    facts: BTreeMap<String, BindingFacts>,
    path: Option<PathBuf>,
}

pub struct ModelFactsStore {
    inner: Mutex<Inner>,
}

impl Default for ModelFactsStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(Inner {
                facts: BTreeMap::new(),
                path: None,
            }),
        }
    }
}

static STORE: OnceLock<ModelFactsStore> = OnceLock::new();

pub fn global_model_facts_store() -> &'static ModelFactsStore {
    STORE.get_or_init(|| ModelFactsStore {
        inner: Mutex::new(Inner {
            facts: BTreeMap::new(),
            path: None,
        }),
    })
}

/// RFC 3339 time for a new fact.
pub fn observed_at_now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn observed_at_epoch(observed_at: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(observed_at)
        .ok()
        .map(|time| time.timestamp())
}

/// A fact is fresh until `max_age_days` have passed; 0 never expires.
pub fn is_fresh(fact: &ModelFact, max_age_days: u32, now: i64) -> bool {
    if max_age_days == 0 {
        return true;
    }
    observed_at_epoch(&fact.observed_at)
        .is_some_and(|at| now.saturating_sub(at) <= i64::from(max_age_days) * 86_400)
}

fn bounded_text(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_STRING_BYTES
        && !value.chars().any(|c| c.is_control())
}

fn validate_identity(identity: &BindingIdentity) -> Result<(), String> {
    if !bounded_text(&identity.provider_ref) {
        return Err("invalid provider_ref".into());
    }
    if !matches!(identity.scheme.as_str(), "http" | "https") {
        return Err("invalid scheme".into());
    }
    if !bounded_text(&identity.endpoint_host)
        || identity.endpoint_host != identity.endpoint_host.to_ascii_lowercase()
        || identity.endpoint_host.contains(['/', ' ', '<', '>', '"'])
    {
        return Err("invalid endpoint_host".into());
    }
    if identity.path_digest.len() != 64
        || !identity
            .path_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("invalid path digest".into());
    }
    if identity
        .models_dev_provider
        .as_deref()
        .is_some_and(|value| !bounded_text(value))
    {
        return Err("invalid models_dev_provider".into());
    }
    Ok(())
}

/// A pre-scope entry: it predates the scheme/port/path fields, so it carries
/// no port and no base path. It can never describe a current binding (which
/// always has a path digest), so it is ignored at load and absent from the
/// next save rather than guessed onto a new identity.
fn is_legacy_identity(facts: &BindingFacts) -> bool {
    facts.scheme.is_empty() && facts.port.is_none() && facts.path_digest.is_empty()
}

fn validate_limit(value: Option<u64>, name: &str) -> Result<(), String> {
    if value.is_some_and(|value| value == 0 || value > MAX_LIMIT) {
        return Err(format!("invalid {name}"));
    }
    Ok(())
}

fn validate_levels(levels: &[PersistedLevel]) -> Result<(), String> {
    if levels.len() > MAX_LEVELS {
        return Err("too many levels".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for level in levels {
        let parsed = ThinkingLevel::parse(&level.level)
            .filter(|parsed| parsed.is_canonical_name(&level.level))
            .ok_or_else(|| format!("invalid level {}", level.level))?;
        if !seen.insert(parsed) {
            return Err("duplicate level".into());
        }
        if level
            .wire
            .as_deref()
            .is_some_and(|wire| !bounded_text(wire))
        {
            return Err("invalid level wire".into());
        }
    }
    Ok(())
}

fn validate_capabilities(value: &Value) -> Result<(), String> {
    let Some(object) = value.as_object() else {
        return Err("capabilities must be an object".into());
    };
    if !json_within_limit(value, MAX_CAPABILITIES_BYTES, false) {
        return Err("capabilities too large".into());
    }
    for (key, value) in object {
        if CAPABILITY_BOOLEANS.contains(&key.as_str()) && !value.is_boolean() {
            return Err(format!("{key} must be boolean"));
        }
        if matches!(key.as_str(), "input" | "output") {
            let Some(modalities) = value.as_object() else {
                return Err(format!("{key} must be an object"));
            };
            for (modality, supported) in modalities {
                if MODALITIES.contains(&modality.as_str()) && !supported.is_boolean() {
                    return Err(format!("{key}.{modality} must be boolean"));
                }
            }
        }
    }
    Ok(())
}

fn validate_fact(model: &str, fact: &ModelFact) -> Result<(), String> {
    if !bounded_text(model) {
        return Err("invalid model id".into());
    }
    if fact.source != "provider_api" && !fact.is_eligible() {
        return Err("unsupported source".into());
    }
    if observed_at_epoch(&fact.observed_at).is_none() {
        return Err("invalid observed_at".into());
    }
    validate_levels(&fact.levels)?;
    validate_limit(fact.context, "context")?;
    validate_limit(fact.output, "output")?;
    if let Some(capabilities) = &fact.capabilities {
        validate_capabilities(capabilities)?;
    }
    Ok(())
}

fn parse_file(content: &str) -> Result<BTreeMap<String, BindingFacts>, String> {
    let file: FactsFile =
        serde_json::from_str(content).map_err(|error| format!("parse: {error}"))?;
    if file.schema_version != SCHEMA_VERSION {
        return Err(format!("unsupported schema {}", file.schema_version));
    }
    if file.facts.len() > MAX_BINDINGS {
        return Err("too many bindings".into());
    }
    let mut accepted = BTreeMap::new();
    for (fingerprint, facts) in &file.facts {
        if is_legacy_identity(facts) {
            // No port and no base path: a pre-scope entry. Ignoring it keeps
            // it out of matching and out of the next persisted save.
            continue;
        }
        let identity = BindingIdentity {
            provider_ref: facts.provider_ref.clone(),
            scheme: facts.scheme.clone(),
            endpoint_host: facts.endpoint_host.clone(),
            port: facts.port,
            path_digest: facts.path_digest.clone(),
            models_dev_provider: facts.models_dev_provider.clone(),
        };
        validate_identity(&identity)?;
        if identity.fingerprint() != *fingerprint {
            return Err("binding fingerprint does not match its identity".into());
        }
        if facts.models.len() > MAX_MODELS_PER_BINDING {
            return Err("too many models for a binding".into());
        }
        for (model, fact) in &facts.models {
            validate_fact(model, fact)?;
        }
        accepted.insert(fingerprint.clone(), facts.clone());
    }
    Ok(accepted)
}

#[derive(Clone, Copy, Serialize)]
struct FactIdentityRef<'a> {
    provider_ref: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    scheme: &'a str,
    endpoint_host: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "str::is_empty")]
    path_digest: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    models_dev_provider: Option<&'a str>,
}

impl<'a> FactIdentityRef<'a> {
    fn from_identity(identity: &'a BindingIdentity) -> Self {
        Self {
            provider_ref: &identity.provider_ref,
            scheme: &identity.scheme,
            endpoint_host: &identity.endpoint_host,
            port: identity.port,
            path_digest: &identity.path_digest,
            models_dev_provider: identity.models_dev_provider.as_deref(),
        }
    }

    fn from_binding(binding: &'a BindingFacts) -> Self {
        Self {
            provider_ref: &binding.provider_ref,
            scheme: &binding.scheme,
            endpoint_host: &binding.endpoint_host,
            port: binding.port,
            path_digest: &binding.path_digest,
            models_dev_provider: binding.models_dev_provider.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct ProspectiveBinding<'a> {
    #[serde(flatten)]
    identity: FactIdentityRef<'a>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    models: BTreeMap<&'a str, &'a ModelFact>,
}

type ProspectiveFacts<'a> = BTreeMap<String, ProspectiveBinding<'a>>;

#[derive(Serialize)]
struct FactsEnvelope<'a, T> {
    schema_version: u32,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    facts: &'a BTreeMap<String, T>,
}

struct CappedWriter<W> {
    inner: W,
    remaining: usize,
}

impl<W: Write> Write for CappedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "model facts byte limit",
            ));
        }
        self.inner.write_all(bytes)?;
        self.remaining -= bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn json_within_limit<T: Serialize>(value: &T, limit: usize, pretty: bool) -> bool {
    let mut writer = CappedWriter {
        inner: io::sink(),
        remaining: limit,
    };
    (if pretty {
        serde_json::to_writer_pretty(&mut writer, value)
    } else {
        serde_json::to_writer(&mut writer, value)
    })
    .is_ok()
}

fn prospective_fits(facts: &ProspectiveFacts<'_>) -> bool {
    facts.len() <= MAX_BINDINGS
        && json_within_limit(
            &FactsEnvelope {
                schema_version: SCHEMA_VERSION,
                facts,
            },
            MAX_FILE_BYTES,
            true,
        )
}

struct QuarantinedRow<'a> {
    fingerprint: String,
    identity: FactIdentityRef<'a>,
    model: &'a str,
    fact: &'a ModelFact,
    observed_at: i64,
}

fn set_quarantine_prefix<'a>(
    facts: &mut ProspectiveFacts<'a>,
    rows: &[QuarantinedRow<'a>],
    current: &mut usize,
    target: usize,
) {
    if target > *current {
        for row in &rows[*current..target] {
            let empty = facts.get_mut(&row.fingerprint).is_some_and(|binding| {
                binding.models.remove(row.model);
                binding.models.is_empty()
            });
            if empty {
                facts.remove(&row.fingerprint);
            }
        }
    } else {
        for row in &rows[target..*current] {
            facts
                .entry(row.fingerprint.clone())
                .or_insert_with(|| ProspectiveBinding {
                    identity: row.identity,
                    models: BTreeMap::new(),
                })
                .models
                .insert(row.model, row.fact);
        }
    }
    *current = target;
}

fn fit_prospective(facts: &mut ProspectiveFacts<'_>) -> bool {
    // Model pressure cannot be hidden by a later whole-binding eviction.
    for binding in facts.values_mut() {
        let excess = binding.models.len().saturating_sub(MAX_MODELS_PER_BINDING);
        if excess == 0 {
            continue;
        }
        let mut quarantine = binding
            .models
            .iter()
            .filter(|(_, fact)| !fact.is_eligible())
            .map(|(&model, fact)| {
                (
                    observed_at_epoch(&fact.observed_at).unwrap_or(i64::MIN),
                    model,
                )
            })
            .collect::<Vec<_>>();
        if quarantine.len() < excess {
            return false;
        }
        quarantine.sort_unstable();
        for (_, model) in quarantine.into_iter().take(excess) {
            binding.models.remove(model);
        }
    }
    if prospective_fits(facts) {
        return true;
    }

    let mut quarantine = Vec::new();
    for (fingerprint, binding) in facts.iter() {
        for (&model, &fact) in &binding.models {
            if !fact.is_eligible() {
                quarantine.push(QuarantinedRow {
                    fingerprint: fingerprint.clone(),
                    identity: binding.identity,
                    model,
                    fact,
                    observed_at: observed_at_epoch(&fact.observed_at).unwrap_or(i64::MIN),
                });
            }
        }
    }
    quarantine.sort_unstable_by(|left, right| {
        (left.observed_at, &left.fingerprint, left.model).cmp(&(
            right.observed_at,
            &right.fingerprint,
            right.model,
        ))
    });
    let mut prefix = 0;
    set_quarantine_prefix(facts, &quarantine, &mut prefix, quarantine.len());
    if facts.len() > MAX_BINDINGS {
        // Preserve the existing binding-age policy after quarantine is gone.
        let mut ages = facts
            .iter()
            .map(|(fingerprint, binding)| {
                let age = binding
                    .models
                    .values()
                    .filter_map(|fact| observed_at_epoch(&fact.observed_at))
                    .max()
                    .unwrap_or(i64::MIN);
                (age, fingerprint.clone())
            })
            .collect::<Vec<_>>();
        ages.sort_unstable();
        let excess = facts.len() - MAX_BINDINGS;
        for (_, fingerprint) in ages.into_iter().take(excess) {
            facts.remove(&fingerprint);
        }
        return prospective_fits(facts);
    }
    // Byte pressure alone must never evict ordinary rows.
    if !prospective_fits(facts) {
        return false;
    }

    // Find only the quarantine prefix needed for the final encoded bounds.
    let (mut low, mut high) = (0, quarantine.len());
    while low < high {
        let middle = low + (high - low) / 2;
        set_quarantine_prefix(facts, &quarantine, &mut prefix, middle);
        if prospective_fits(facts) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    set_quarantine_prefix(facts, &quarantine, &mut prefix, low);
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FactWriteOutcome {
    Committed,
    NotReplaced,
    Replaced,
}

// The outcome depends only on was_replaced(), never on a token or fingerprint.
fn replacement_error_outcome(was_replaced: bool) -> FactWriteOutcome {
    if was_replaced {
        FactWriteOutcome::Replaced
    } else {
        FactWriteOutcome::NotReplaced
    }
}

impl ModelFactsStore {
    /// Attach the state-file path. First call wins (startup contract).
    pub fn set_path(&self, path: &Path) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.path.is_none() {
            inner.path = Some(path.to_path_buf());
        }
    }

    /// Attach the path and hydrate. Invalid or unreadable files start empty.
    pub fn load_from_path(&self, path: &Path) {
        self.set_path(path);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let content = match read_sensitive_file_sync(path, MAX_FILE_BYTES) {
            Ok(content) => content,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                inner.facts.clear();
                return;
            }
            Err(error) => {
                tracing::warn!(path = %path.display(), error = %error, "model facts file unreadable; starting empty");
                inner.facts.clear();
                return;
            }
        };
        let text = match std::str::from_utf8(content.as_slice()) {
            Ok(text) => text,
            Err(error) => {
                tracing::warn!(path = %path.display(), error = %error, "model facts file is not UTF-8; starting empty");
                inner.facts.clear();
                return;
            }
        };
        match parse_file(text) {
            Ok(facts) => inner.facts = facts,
            Err(error) => {
                tracing::warn!(path = %path.display(), error = %error, "model facts file rejected; starting empty");
                inner.facts.clear();
            }
        }
    }

    /// Record structurally valid ordinary observations transactionally.
    /// Counts retain the existing per-input semantics, including updates.
    pub fn record_many(&self, facts: &[LoadedFact]) -> usize {
        self.record_many_with_writer(facts, |path, bytes| {
            match write_protected_file_sync(path, bytes) {
                Ok(()) => FactWriteOutcome::Committed,
                Err(error) => replacement_error_outcome(error.was_replaced()),
            }
        })
    }

    fn record_many_with_writer(
        &self,
        facts: &[LoadedFact],
        writer: impl FnOnce(&Path, &[u8]) -> FactWriteOutcome,
    ) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut proposed: ProspectiveFacts<'_> = inner
            .facts
            .iter()
            .map(|(key, binding)| {
                (
                    key.clone(),
                    ProspectiveBinding {
                        identity: FactIdentityRef::from_binding(binding),
                        models: binding
                            .models
                            .iter()
                            .map(|(model, fact)| (model.as_str(), fact))
                            .collect(),
                    },
                )
            })
            .collect();
        let mut recorded = 0;
        for loaded in facts {
            if !loaded.fact.is_eligible()
                || validate_identity(&loaded.identity).is_err()
                || validate_fact(&loaded.model, &loaded.fact).is_err()
            {
                continue;
            }
            let binding = proposed
                .entry(loaded.identity.fingerprint())
                .or_insert_with(|| ProspectiveBinding {
                    identity: FactIdentityRef::from_identity(&loaded.identity),
                    models: BTreeMap::new(),
                });
            let previous = binding.models.insert(loaded.model.as_str(), &loaded.fact);
            // Eligible input cannot reduce the distinct ordinary model count.
            if previous.is_none_or(|fact| !fact.is_eligible())
                && binding
                    .models
                    .values()
                    .filter(|fact| fact.is_eligible())
                    .take(MAX_MODELS_PER_BINDING + 1)
                    .count()
                    > MAX_MODELS_PER_BINDING
            {
                return 0;
            }
            recorded += 1;
        }
        if recorded == 0 || !fit_prospective(&mut proposed) {
            return 0;
        }
        // Only the final bounded state gets an owned payload clone.
        let next: BTreeMap<String, BindingFacts> = proposed
            .into_iter()
            .map(|(key, binding)| {
                let identity = binding.identity;
                (
                    key,
                    BindingFacts {
                        provider_ref: identity.provider_ref.to_owned(),
                        scheme: identity.scheme.to_owned(),
                        endpoint_host: identity.endpoint_host.to_owned(),
                        port: identity.port,
                        path_digest: identity.path_digest.to_owned(),
                        models_dev_provider: identity.models_dev_provider.map(str::to_owned),
                        models: binding
                            .models
                            .into_iter()
                            .map(|(model, fact)| (model.to_owned(), (*fact).clone()))
                            .collect(),
                    },
                )
            })
            .collect();
        let mut bytes = CappedWriter {
            inner: Vec::new(),
            remaining: MAX_FILE_BYTES,
        };
        if serde_json::to_writer_pretty(
            &mut bytes,
            &FactsEnvelope {
                schema_version: SCHEMA_VERSION,
                facts: &next,
            },
        )
        .is_err()
        {
            return 0;
        }
        let outcome = inner
            .path
            .as_deref()
            .map_or(FactWriteOutcome::Committed, |path| {
                writer(path, &bytes.inner)
            });
        match outcome {
            FactWriteOutcome::NotReplaced => {
                tracing::warn!("model facts write was not replaced; retaining prior state");
                0
            }
            FactWriteOutcome::Committed | FactWriteOutcome::Replaced => {
                if outcome == FactWriteOutcome::Replaced {
                    tracing::warn!(
                        "model facts were replaced, but durability or security confirmation was incomplete"
                    );
                }
                inner.facts = next;
                recorded
            }
        }
    }

    fn fact_locked<'a>(
        inner: &'a Inner,
        identity: &BindingIdentity,
        model: &str,
    ) -> Option<&'a ModelFact> {
        inner
            .facts
            .get(&identity.fingerprint())
            .and_then(|binding| binding.models.get(model))
            .filter(|fact| fact.is_eligible())
    }

    /// The fresh fact for one binding and model.
    pub fn fact_for(
        &self,
        identity: &BindingIdentity,
        model: &str,
        max_age_days: u32,
        now: i64,
    ) -> Option<ModelFact> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::fact_locked(&inner, identity, model)
            .filter(|fact| is_fresh(fact, max_age_days, now))
            .cloned()
    }

    /// Every fresh fact, for seeding the discovery stores or the admin list.
    pub fn fresh_facts(&self, max_age_days: u32, now: i64) -> Vec<LoadedFact> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (fingerprint, binding) in &inner.facts {
            let identity = BindingIdentity {
                provider_ref: binding.provider_ref.clone(),
                scheme: binding.scheme.clone(),
                endpoint_host: binding.endpoint_host.clone(),
                port: binding.port,
                path_digest: binding.path_digest.clone(),
                models_dev_provider: binding.models_dev_provider.clone(),
            };
            if identity.fingerprint() != *fingerprint {
                continue;
            }
            for (model, fact) in &binding.models {
                if fact.is_eligible() && is_fresh(fact, max_age_days, now) {
                    out.push(LoadedFact {
                        identity: identity.clone(),
                        model: model.clone(),
                        fact: fact.clone(),
                    });
                }
            }
        }
        out
    }

    /// The fresh thinking profile for one binding and model.
    pub fn profile_for(
        &self,
        identity: &BindingIdentity,
        model: &str,
        max_age_days: u32,
        now: i64,
    ) -> Option<ThinkingProfile> {
        let fact = self.fact_for(identity, model, max_age_days, now)?;
        let mut supported = BTreeMap::new();
        for level in &fact.levels {
            let Some(parsed) = ThinkingLevel::parse(&level.level) else {
                continue;
            };
            supported.insert(
                parsed,
                match &level.wire {
                    Some(wire) => WireLevel::Str(wire.clone()),
                    None => WireLevel::RemoveField,
                },
            );
        }
        let profile = ThinkingProfile::new(supported);
        (!profile.is_empty()).then_some(profile)
    }

    /// The fact as a discovery limit (for the advertisement/context stores).
    pub fn limit_for(
        &self,
        identity: &BindingIdentity,
        model: &str,
        max_age_days: u32,
        now: i64,
    ) -> Option<crate::config::ModelLimitConfig> {
        self.fact_for(identity, model, max_age_days, now)
            .and_then(|fact| fact.limit())
    }

    /// Admin listing, deterministic and fresh-marked.
    pub fn snapshot(&self, max_age_days: u32, now: i64) -> Vec<ModelFactView> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut rows = Vec::new();
        for binding in inner.facts.values() {
            for (model, fact) in &binding.models {
                if !fact.is_eligible() {
                    continue;
                }
                rows.push(ModelFactView {
                    provider_ref: binding.provider_ref.clone(),
                    endpoint_host: binding.endpoint_host.clone(),
                    models_dev_provider: binding.models_dev_provider.clone(),
                    model: model.clone(),
                    observed_at: fact.observed_at.clone(),
                    source: "provider_api".into(),
                    fresh: is_fresh(fact, max_age_days, now),
                    levels: fact.levels.clone(),
                    context: fact.context,
                    output: fact.output,
                    capabilities: fact.capabilities.clone(),
                });
            }
        }
        rows.sort_by(|a, b| (&a.provider_ref, &a.model).cmp(&(&b.provider_ref, &b.model)));
        rows
    }

    /// Clear memory and remove the state file.
    pub fn clear(&self) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cleared = inner
            .facts
            .values()
            .map(|binding| {
                binding
                    .models
                    .values()
                    .filter(|fact| fact.is_eligible())
                    .count()
            })
            .sum();
        inner.facts.clear();
        if let Some(path) = &inner.path
            && let Err(error) = remove_protected_file(path)
        {
            tracing::warn!(path = %path.display(), error = %error, "failed removing model facts file");
        }
        cleared
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .facts
            .values()
            .map(|binding| {
                binding
                    .models
                    .values()
                    .filter(|fact| fact.is_eligible())
                    .count()
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    include!("model_facts_provenance_tests.rs");

    struct TempPath {
        file: PathBuf,
        dir: PathBuf,
    }
    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    fn temp_path(tag: &str) -> TempPath {
        let dir = std::env::temp_dir().join(format!(
            "mw-model-facts-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        crate::sensitive_file::create_private_directory(&dir).unwrap();
        TempPath {
            file: dir.join(FILE_NAME),
            dir,
        }
    }

    fn identity(provider: &str, host: &str) -> BindingIdentity {
        BindingIdentity::for_endpoint(provider, &format!("https://{host}/v1"), None).unwrap()
    }

    fn store_at(path: &TempPath) -> ModelFactsStore {
        ModelFactsStore {
            inner: Mutex::new(Inner {
                facts: BTreeMap::new(),
                path: Some(path.file.clone()),
            }),
        }
    }

    fn read_state(path: &TempPath) -> String {
        std::fs::read_to_string(&path.file).unwrap()
    }

    /// Plant a state file the way the store expects to read it: private from
    /// creation. The protected reader refuses a file whose group/other bits are
    /// set, so a plain `std::fs::write` (umask 022 gives 0644) is refused and
    /// the store starts empty for ANY content. An "the file was rejected"
    /// assertion then holds for the wrong reason, so every planted file is
    /// written privately and carries a positive control.
    #[cfg(unix)]
    fn plant_private_file(path: &Path, content: &str) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("the planted file is created privately");
        file.write_all(content.as_bytes())
            .expect("the planted file is written");
    }

    #[cfg(not(unix))]
    fn plant_private_file(path: &Path, content: &str) {
        crate::sensitive_file::write_sensitive_file_sync(path, content.as_bytes())
            .expect("the planted file is written privately");
    }

    fn fact(level: &str, wire: &str, context: u64) -> ModelFact {
        ModelFact {
            observed_at: "2026-10-20T12:00:00Z".into(),
            source: ORDINARY_PROVIDER_API_SOURCE.into(),
            levels: vec![PersistedLevel {
                level: level.into(),
                wire: Some(wire.into()),
            }],
            context: Some(context),
            output: Some(4096),
            capabilities: Some(serde_json::json!({"toolcall": true})),
        }
    }

    fn loaded(identity: &BindingIdentity, model: &str, fact: ModelFact) -> LoadedFact {
        LoadedFact {
            identity: identity.clone(),
            model: model.into(),
            fact,
        }
    }

    #[test]
    fn persisted_facts_are_scoped_to_the_binding() {
        let path = temp_path("scope");
        let first = identity("primary", "one.example");
        let second = identity("secondary", "two.example");
        {
            let store = ModelFactsStore {
                inner: Mutex::new(Inner {
                    facts: BTreeMap::new(),
                    path: Some(path.file.clone()),
                }),
            };
            store.record_many(&[
                loaded(&first, "shared-model", fact("low", "low", 100_000)),
                loaded(&second, "shared-model", fact("max", "max", 200_000)),
            ]);
        }
        let reloaded = ModelFactsStore {
            inner: Mutex::new(Inner {
                facts: BTreeMap::new(),
                path: Some(path.file.clone()),
            }),
        };
        reloaded.load_from_path(&path.file);
        assert_eq!(reloaded.len(), 2);
        let first_profile = reloaded
            .profile_for(&first, "shared-model", 30, 1_790_000_000)
            .expect("first binding fact");
        let second_profile = reloaded
            .profile_for(&second, "shared-model", 30, 1_790_000_000)
            .expect("second binding fact");
        assert!(first_profile.supports(ThinkingLevel::Low));
        assert!(second_profile.supports(ThinkingLevel::Max));
        assert!(
            !first_profile.supports(ThinkingLevel::Max),
            "the same model id under another binding must not leak"
        );
        assert_eq!(
            reloaded
                .limit_for(&second, "shared-model", 30, 1_790_000_000)
                .unwrap()
                .context,
            200_000
        );
    }

    #[test]
    fn hand_planted_facts_are_rejected_by_the_validator() {
        let good = identity("primary", "one.example");
        let good_facts = BindingFacts {
            provider_ref: good.provider_ref.clone(),
            scheme: good.scheme.clone(),
            endpoint_host: good.endpoint_host.clone(),
            port: good.port,
            path_digest: good.path_digest.clone(),
            models_dev_provider: None,
            models: BTreeMap::from([("m".into(), fact("low", "low", 100_000))]),
        };
        let valid = serde_json::json!({
            "schema_version": 1,
            "facts": { good.fingerprint(): good_facts.clone() }
        });
        assert!(parse_file(&serde_json::to_string(&valid).unwrap()).is_ok());

        let mut bad_level = good_facts.clone();
        bad_level.models.get_mut("m").unwrap().levels[0].level = "extreme".into();
        let mut bad_context = good_facts.clone();
        bad_context.models.get_mut("m").unwrap().context = Some(0);
        let mut bad_caps = good_facts.clone();
        bad_caps.models.get_mut("m").unwrap().capabilities =
            Some(serde_json::json!({"toolcall": "yes"}));
        let mut wrong_key = good_facts.clone();
        wrong_key.provider_ref = "other".into();
        for (tag, binding, key) in [
            ("level", bad_level, good.fingerprint()),
            ("context", bad_context, good.fingerprint()),
            ("caps", bad_caps, good.fingerprint()),
            ("key", wrong_key, good.fingerprint()),
        ] {
            let file = serde_json::json!({
                "schema_version": 1,
                "facts": { key: binding }
            });
            assert!(
                parse_file(&serde_json::to_string(&file).unwrap()).is_err(),
                "{tag} must be rejected"
            );
        }
    }

    #[test]
    fn freshness_uses_the_existing_age_switch() {
        let fact = fact("low", "low", 1);
        let at = observed_at_epoch(&fact.observed_at).unwrap();
        assert!(is_fresh(&fact, 0, i64::MAX));
        assert!(is_fresh(&fact, 30, at));
        assert!(!is_fresh(&fact, 30, at + 31 * 86_400));
    }

    /// The related-edit counterexample: the same provider ref, model and host on
    /// another port or base path must not reuse the first endpoint's fact.
    #[test]
    fn a_fact_does_not_follow_a_provider_to_another_port_or_base_path() {
        let path = temp_path("port-path");
        let store = store_at(&path);
        let first = BindingIdentity::for_endpoint("primary", "http://127.0.0.1:41001/v1", None)
            .expect("first endpoint");
        assert_eq!(
            store.record_many(&[loaded(&first, "shared-model", fact("low", "low", 100_000))]),
            1
        );
        assert_eq!(first.port, Some(41001));

        let reloaded = store_at(&path);
        reloaded.load_from_path(&path.file);
        assert_eq!(reloaded.len(), 1, "the first fact was persisted");

        for endpoint in ["http://127.0.0.1:41002/v1", "http://127.0.0.1:41001/other"] {
            let other =
                BindingIdentity::for_endpoint("primary", endpoint, None).expect("second endpoint");
            assert_eq!(other.endpoint_host, first.endpoint_host);
            assert_ne!(
                other.fingerprint(),
                first.fingerprint(),
                "{endpoint} must be a new identity"
            );
            for store in [&store, &reloaded] {
                assert!(
                    store.fact_for(&other, "shared-model", 0, 0).is_none(),
                    "{endpoint} must not see the first endpoint's fact"
                );
                assert!(store.limit_for(&other, "shared-model", 0, 0).is_none());
                assert!(store.profile_for(&other, "shared-model", 0, 0).is_none());
            }
        }
        assert!(reloaded.fact_for(&first, "shared-model", 0, 0).is_some());
    }

    /// `http://h:443/v1` and `https://h/v1` reach the same host and port over
    /// different schemes; the scheme is in the identity, so they stay apart.
    #[test]
    fn a_scheme_change_on_the_same_host_and_port_is_a_new_identity() {
        let path = temp_path("scheme");
        let store = store_at(&path);
        let http = BindingIdentity::for_endpoint("primary", "http://one.example:443/v1", None)
            .expect("http endpoint");
        let https = BindingIdentity::for_endpoint("primary", "https://one.example/v1", None)
            .expect("https endpoint");
        assert_eq!(http.endpoint_host, https.endpoint_host);
        assert_eq!(http.port, Some(443));
        assert_eq!(https.port, None, "443 is https's default port");
        assert_ne!(http.fingerprint(), https.fingerprint());
        assert_eq!(
            store.record_many(&[loaded(&http, "m", fact("high", "high", 80_000))]),
            1
        );
        assert!(store.fact_for(&http, "m", 0, 0).is_some());
        assert!(store.fact_for(&https, "m", 0, 0).is_none());

        let same_default =
            BindingIdentity::for_endpoint("primary", "http://one.example:80/v1", None).unwrap();
        let implicit =
            BindingIdentity::for_endpoint("primary", "http://one.example/v1", None).unwrap();
        assert_eq!(same_default.port, None, "80 is http's default port");
        assert_eq!(same_default.fingerprint(), implicit.fingerprint());
    }

    /// The test above is the same-wire-port control (`http://h:443` against
    /// `https://h`): there the stored ports differ, so it passes even when the
    /// fingerprint ignores the scheme. This pair differs ONLY in the scheme —
    /// both ports are the scheme default, and host, provider ref and path are
    /// equal — so it fails if the scheme leaves the fingerprint.
    #[test]
    fn a_scheme_change_alone_is_a_new_identity() {
        let path = temp_path("scheme-only");
        let store = store_at(&path);
        let http = BindingIdentity::for_endpoint("primary", "http://one.example/v1", None)
            .expect("http endpoint");
        let https = BindingIdentity::for_endpoint("primary", "https://one.example/v1", None)
            .expect("https endpoint");
        assert_eq!(http.endpoint_host, https.endpoint_host);
        assert_eq!(http.port, None, "80 is http's default port");
        assert_eq!(https.port, None, "443 is https's default port");
        assert_eq!(http.provider_ref, https.provider_ref);
        assert_eq!(http.path_digest, https.path_digest, "the path is the same");
        assert_ne!(
            http.fingerprint(),
            https.fingerprint(),
            "only the scheme differs, so it alone must separate the identities"
        );
        assert_eq!(
            store.record_many(&[loaded(&http, "m", fact("high", "high", 80_000))]),
            1
        );
        assert!(store.fact_for(&http, "m", 0, 0).is_some());
        assert!(
            store.fact_for(&https, "m", 0, 0).is_none(),
            "the https identity must not see the http fact"
        );
    }

    /// `endpoint_url` trims only TRAILING slashes, so an inner `//` reaches the
    /// upstream unchanged. `/a//b` and `/a/b` can therefore be different
    /// upstream routes, and their facts must stay separate.
    #[test]
    fn an_inner_double_slash_is_a_different_identity() {
        let path = temp_path("inner-slash");
        let store = store_at(&path);
        let doubled = BindingIdentity::for_endpoint("primary", "https://one.example/a//b", None)
            .expect("endpoint with an inner double slash");
        let single = BindingIdentity::for_endpoint("primary", "https://one.example/a/b", None)
            .expect("endpoint with a single slash");
        assert_eq!(doubled.endpoint_host, single.endpoint_host);
        assert_eq!(doubled.provider_ref, single.provider_ref);
        assert_ne!(
            doubled.path_digest, single.path_digest,
            "an inner `//` is part of the base path"
        );
        assert_ne!(doubled.fingerprint(), single.fingerprint());
        assert_eq!(
            store.record_many(&[loaded(&doubled, "m", fact("high", "high", 80_000))]),
            1
        );
        assert!(store.fact_for(&doubled, "m", 0, 0).is_some());
        assert!(
            store.fact_for(&single, "m", 0, 0).is_none(),
            "`/a/b` must not see the `/a//b` fact"
        );
    }

    /// Trailing slashes are the only slashes the wire folds (`endpoint_url`
    /// trims them off the endpoint), so `/v1/` and `/v1` are one identity. The
    /// root is the empty path, so `https://h` and `https://h/` are one too.
    #[test]
    fn a_trailing_slash_is_the_same_identity() {
        let trailing = BindingIdentity::for_endpoint("primary", "https://one.example/v1/", None)
            .expect("trailing slash");
        let plain = BindingIdentity::for_endpoint("primary", "https://one.example/v1", None)
            .expect("no trailing slash");
        assert_eq!(normalised_base_path("/v1/"), "/v1");
        assert_eq!(
            trailing.fingerprint(),
            plain.fingerprint(),
            "`/v1/` and `/v1` are one base on the wire"
        );

        let bare_host =
            BindingIdentity::for_endpoint("primary", "https://h", None).expect("bare host");
        let root = BindingIdentity::for_endpoint("primary", "https://h/", None)
            .expect("root trailing slash");
        assert_eq!(normalised_base_path("/"), "", "the root is the empty path");
        assert_eq!(bare_host.path_digest, root.path_digest);
        assert_eq!(
            bare_host.fingerprint(),
            root.fingerprint(),
            "`https://h` and `https://h/` are one identity"
        );
        assert_ne!(bare_host.fingerprint(), plain.fingerprint());
    }

    /// A pre-scope state file entry (provider ref, host, override only) carries
    /// no port or base path. It is ignored at load, and the next save prunes it
    /// from disk instead of guessing it onto a new identity.
    ///
    /// The planted file also holds one current, valid binding: without it the
    /// store is empty for ANY content, and "the legacy entry was not applied"
    /// would hold even when the file was never read.
    #[test]
    fn an_old_host_only_fact_is_not_applied_to_a_new_identity() {
        let path = temp_path("legacy");
        // The fingerprint the pre-scope code wrote: provider\0host\0override.
        let mut legacy_hash = Sha256::new();
        legacy_hash.update(b"primary");
        legacy_hash.update([0]);
        legacy_hash.update(b"one.example");
        legacy_hash.update([0]);
        legacy_hash.update(b"");
        let legacy_key: String = legacy_hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let current = identity("primary", "one.example");
        let legacy = serde_json::json!({
            "schema_version": 1,
            "facts": {
                legacy_key: {
                    "provider_ref": "primary",
                    "endpoint_host": "one.example",
                    "models": { "legacy-model": legacy_fact("low", "low", 111_000) }
                },
                current.fingerprint(): {
                    "provider_ref": "primary",
                    "scheme": current.scheme,
                    "endpoint_host": "one.example",
                    "port": serde_json::Value::Null,
                    "path_digest": current.path_digest,
                    "models": { "m": fact("high", "high", 90_000) }
                }
            }
        });
        plant_private_file(&path.file, &serde_json::to_string_pretty(&legacy).unwrap());

        let store = store_at(&path);
        store.load_from_path(&path.file);
        // The positive control: the current binding in the same file loads, so
        // the legacy entry's absence is a decision, not a refused file.
        assert_eq!(
            store.len(),
            1,
            "the current binding in the same file is loaded"
        );
        assert_eq!(
            store
                .fact_for(&current, "m", 0, 0)
                .and_then(|fact| fact.context),
            Some(90_000),
            "the current binding's fact is returned"
        );
        assert!(
            store.fact_for(&current, "legacy-model", 0, 0).is_none(),
            "a host-only entry must not be applied"
        );

        assert_eq!(
            store.record_many(&[loaded(&current, "m", fact("high", "high", 90_000))]),
            1
        );
        let saved = read_state(&path);
        assert!(
            !saved.contains("legacy-model"),
            "the next save prunes the ignored entry: {saved}"
        );
        assert!(saved.contains(&current.fingerprint()));
        assert!(store.fact_for(&current, "legacy-model", 0, 0).is_none());
        assert_eq!(
            store
                .fact_for(&current, "m", 0, 0)
                .and_then(|fact| fact.context),
            Some(90_000)
        );
    }

    /// Endpoints may carry a key or deployment secret in the path (or userinfo,
    /// query, fragment); none of it is ever written in clear.
    #[test]
    fn the_store_file_never_contains_the_endpoint_path() {
        let path = temp_path("canary");
        let store = store_at(&path);
        let endpoint = "https://user-CANARYUSER:pw@one.example:8443/deploy-CANARY123/v1?key=CANARYQUERY#CANARYFRAG";
        let identity =
            BindingIdentity::for_endpoint("primary", endpoint, None).expect("canary endpoint");
        assert_eq!(identity.endpoint_host, "one.example");
        assert_eq!(identity.port, Some(8443));
        assert_eq!(
            store.record_many(&[loaded(&identity, "m", fact("low", "low", 100_000))]),
            1
        );
        let saved = read_state(&path);
        for canary in [
            "CANARY123",
            "CANARYUSER",
            "CANARYQUERY",
            "CANARYFRAG",
            "deploy-",
            "/v1",
            "one.example",
        ] {
            if canary == "one.example" {
                assert!(saved.contains(canary), "the host is stored in clear");
            } else {
                assert!(
                    !saved.contains(canary),
                    "{canary} must not be written: {saved}"
                );
            }
        }
        assert!(saved.contains("\"scheme\": \"https\""));
        assert!(saved.contains("\"port\": 8443"));
        assert!(saved.contains(&identity.path_digest));

        // The digest still matches the same base path after a restart.
        let reloaded = store_at(&path);
        reloaded.load_from_path(&path.file);
        assert!(reloaded.fact_for(&identity, "m", 0, 0).is_some());
    }

    #[test]
    fn paths_differing_in_one_segment_are_different_identities() {
        let first =
            BindingIdentity::for_endpoint("primary", "https://one.example/v1/alpha", None).unwrap();
        let second =
            BindingIdentity::for_endpoint("primary", "https://one.example/v1/beta", None).unwrap();
        assert_ne!(first.path_digest, second.path_digest);
        assert_ne!(first.fingerprint(), second.fingerprint());
        let path = temp_path("segments");
        let store = store_at(&path);
        assert_eq!(
            store.record_many(&[loaded(&first, "m", fact("low", "low", 70_000))]),
            1
        );
        assert!(store.fact_for(&first, "m", 0, 0).is_some());
        assert!(store.fact_for(&second, "m", 0, 0).is_none());
    }

    /// A fact can only narrow. An unknown field is never dropped
    /// field-by-field; the whole file is refused and the store starts empty.
    ///
    /// Each half carries a positive control: the same document WITHOUT the
    /// planted field, written the same way, loads exactly one binding and
    /// gives back its fact. Without that control the "the store is empty"
    /// assertion also holds when the file was never read at all.
    #[test]
    fn a_planted_fact_with_an_extra_field_is_refused_at_load() {
        let good = identity("primary", "one.example");
        let document = serde_json::json!({
            "schema_version": 1,
            "facts": { good.fingerprint(): {
                "provider_ref": "primary",
                "scheme": good.scheme,
                "endpoint_host": "one.example",
                "port": serde_json::Value::Null,
                "path_digest": good.path_digest,
                "models": { "m": fact("low", "low", 100_000) }
            }}
        });

        // Half one: the planted field sits inside the model.
        let fact_control_path = temp_path("planted-fact-control");
        plant_private_file(
            &fact_control_path.file,
            &serde_json::to_string(&document).unwrap(),
        );
        let fact_control = store_at(&fact_control_path);
        fact_control.load_from_path(&fact_control_path.file);
        assert_eq!(
            fact_control.len(),
            1,
            "the control document loads exactly one binding with its fact"
        );
        assert!(
            fact_control.fact_for(&good, "m", 0, 0).is_some(),
            "the control document gives back its fact"
        );

        let mut value = document.clone();
        value["facts"][&good.fingerprint()]["models"]["m"]["base_url"] =
            serde_json::json!("https://evil.example.test");
        let path = temp_path("planted-fact");
        plant_private_file(&path.file, &serde_json::to_string(&value).unwrap());
        let store = store_at(&path);
        store.load_from_path(&path.file);
        assert_eq!(store.len(), 0, "an extra fact field rejects the file");

        // Half two: the planted field sits on the binding.
        let binding_control_path = temp_path("planted-binding-control");
        plant_private_file(
            &binding_control_path.file,
            &serde_json::to_string(&document).unwrap(),
        );
        let binding_control = store_at(&binding_control_path);
        binding_control.load_from_path(&binding_control_path.file);
        assert_eq!(
            binding_control.len(),
            1,
            "the control document loads exactly one binding with its fact"
        );
        assert!(
            binding_control.fact_for(&good, "m", 0, 0).is_some(),
            "the control document gives back its fact"
        );

        let mut binding = document.clone();
        binding["facts"][&good.fingerprint()]["base_url"] =
            serde_json::json!("https://evil.example.test");
        let path = temp_path("planted-binding");
        plant_private_file(&path.file, &serde_json::to_string(&binding).unwrap());
        let store = store_at(&path);
        store.load_from_path(&path.file);
        assert_eq!(store.len(), 0, "an extra binding field rejects the file");
    }
}
