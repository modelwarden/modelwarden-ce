//! models.dev catalog import/store.
//!
//! Fetches the public models.dev provider/model catalog, distills it into a
//! small advisory store, persists it beside the learned-thinking-profiles
//! file, and re-validates it at startup hydration.
//!
//! # TRUST BOUNDARY
//!
//! Everything in this module downstream of the HTTP fetch is **UNTRUSTED
//! third-party community data**. The catalog is advisory, advertisement-only
//! metadata (thinking levels, context/output limits, cost hints) for the
//! `/v1/models` advertisement path. It must **never** be used for security
//! decisions, never reaches forward-time wire mapping, and never bypasses
//! [`validate_catalog`]: both the import path and the startup hydration path
//! run the identical validator, so a hand-planted store file cannot contain
//! anything a live import would have rejected.

use crate::sensitive_file::{read_sensitive_file_sync, write_protected_file_sync};
use crate::thinking::ThinkingLevel;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
#[cfg(test)]
use std::time::UNIX_EPOCH;
use std::time::{Duration, SystemTime};

/// Persisted envelope schema version. Loaders reject unknown versions.
pub const SCHEMA_VERSION: u64 = 1;

/// Which bindings may take their thinking levels from the models.dev catalog
/// (owner decision, S5/Q5, 2026-10-20).
///
/// The catalog is the default source for levels, context limits and
/// capabilities; a provider's own report and the operator's declaration
/// outrank it, and a custom user override outranks the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelsDevLevels {
    /// The catalog never shapes a level.
    Off,
    /// The catalog shapes levels only for OpenAI-style bindings (the
    /// pre-2026-10-20 behaviour, kept for back-compat with the boolean
    /// `models_dev_effort_mapping: true`).
    OpenAi,
    /// The catalog shapes levels for every binding format that has a legal
    /// wire form for a level. Anthropic Messages bindings are the one
    /// residual: a level there has no wire form until the budget work lands
    /// (C6/C7), so they keep their own sources.
    #[default]
    All,
}

impl<'de> Deserialize<'de> for ModelsDevLevels {
    /// Accepts the three names and, for back-compat, the old boolean
    /// `models_dev_effort_mapping`: `true` means `openai` (what the boolean
    /// did) and `false` means `off`.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Name(String),
            Flag(bool),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Name(name) => match name.trim().to_ascii_lowercase().as_str() {
                "off" | "false" => Ok(Self::Off),
                "openai" | "open_ai" | "true" => Ok(Self::OpenAi),
                "all" => Ok(Self::All),
                other => Err(serde::de::Error::custom(format!(
                    "models_dev_levels must be one of off, openai, all (got {other:?})"
                ))),
            },
            Raw::Flag(true) => Ok(Self::OpenAi),
            Raw::Flag(false) => Ok(Self::Off),
        }
    }
}

impl ModelsDevLevels {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::OpenAi => "openai",
            Self::All => "all",
        }
    }

    /// Whether the catalog may shape levels for a binding of this format.
    ///
    /// `openai` covers only the OpenAI-style formats; `all` covers every
    /// format except Anthropic Messages bindings, whose thinking levels had no
    /// wire form until C7. `thinking_profiles::catalog_applies` closes that
    /// residual when `proxy.native_thinking_budgets` is on, because the level
    /// is then sent as `output_config.effort` or as a thinking budget; this
    /// format scope itself stays config-only.
    pub fn covers(self, format: crate::types::ProviderFormat) -> bool {
        use crate::types::ProviderFormat;
        match self {
            Self::Off => false,
            Self::OpenAi => matches!(
                format,
                ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
            ),
            // RESIDUAL (C6/C7): an Anthropic Messages binding has no wire
            // form for a catalog level until thinking budgets exist, so a
            // catalog level there is not sent.
            Self::All => !matches!(format, ProviderFormat::Anthropic),
        }
    }
}

/// Hardcoded upstream URL (no SSRF surface: callers cannot redirect the fetch).
pub const MODELS_DEV_URL: &str = "https://models.dev/api.json";

/// Suggested store file name; the config-dir path is resolved by the caller.
pub const FILE_NAME: &str = "models-dev-catalog.json";

const MAX_PROVIDERS: usize = 1024;
const MAX_MODELS_PER_PROVIDER: usize = 1024;
const MAX_TOTAL_ENTRIES: usize = 15_000;
const MAX_LIMIT_VALUE: u64 = 50_000_000;
const MAX_EFFORT_CHARS: usize = 48;
const MAX_NAME_CHARS: usize = 256;
/// Content-Length pre-read abort threshold.
const MAX_CONTENT_LENGTH_BYTES: u64 = 16 * 1024 * 1024;
/// Hard mid-read accumulation cap (protects against missing/lying lengths).
const MAX_BODY_BYTES: usize = 24 * 1024 * 1024;
/// Refuse to persist a serialized catalog larger than this.
const MAX_PERSIST_BYTES: usize = 8 * 1024 * 1024;
/// Hydration read guard: legit persisted files are ≤ 8 MiB (`MAX_PERSIST_BYTES`)
/// but the load cap stays at the transport ceiling (24 MiB) so a future
/// schema growth never wedges hydration; anything larger is rejected before
/// it can be read into memory.
const MAX_LOAD_FILE_BYTES: u64 = MAX_BODY_BYTES as u64;
const TMP_SWEEP_AGE: Duration = Duration::from_secs(3600);
const IMPORT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IMPORT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Distilled, validated models.dev catalog.
///
/// # TRUST BOUNDARY
///
/// Contents originate from UNTRUSTED third-party community data. Advisory,
/// display-only metadata (limit advertisement and cost estimates for unpriced
/// models) and, only when the operator turns it on, a bound on client
/// reasoning efforts (I042.4); never for security decisions; every hydration path must re-run
/// [`validate_catalog`] (never bypass it).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    pub schema_version: u64,
    pub source: String,
    /// RFC 3339 timestamp of the last successful import.
    pub fetched_at: String,
    pub providers: BTreeMap<String, ProviderEntry>,
}

/// Per-provider distilled entry (upstream name/npm/api/env/doc are ignored).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderEntry {
    #[serde(default)]
    pub models: BTreeMap<String, ModelEntry>,
}

/// A single distilled model entry.
///
/// # TRUST BOUNDARY
///
/// Deserialized from UNTRUSTED third-party data. Advisory metadata: never for
/// security decisions. Forward-time effort use goes only through the proxy's
/// bounded mapping (`thinking_profiles::catalog_profile`, I042.4): canonical
/// levels to fixed wire tokens, never above the client's level. Never bypass
/// `validate_catalog` when loading from disk.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelEntry {
    /// Raw verbatim vendor effort vocabulary (charset-gated, order kept).
    /// `canonical_levels` is the `ThinkingLevel::parse` fold of this list.
    #[serde(default)]
    pub efforts: Vec<String>,
    /// Canonical levels after synonym folding, same order, deduplicated.
    #[serde(default)]
    pub canonical_levels: Vec<String>,
    /// Reasoning-capable signal: `reasoning == true` OR non-empty efforts OR
    /// a toggle option present. `true` with empty `efforts` is the
    /// capable-no-levels state (toggle-only / bare reasoning flag).
    #[serde(default)]
    pub reasoning_capable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<u64>,
    /// Per-million USD pricing. Fills usage costs the pricing table leaves
    /// unpriced (display only, see [`usable_cost`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<CostEntry>,
    /// Validated capability hints (point 5, C8): the last fallback for the
    /// advertisement when neither the operator's declaration nor the
    /// provider's discovery says anything.
    ///
    /// Every field is `Option`: a missing hint means "the catalog says
    /// nothing", never "false". The hints are UNTRUSTED community data and
    /// only ever fill a gap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<CapabilityHints>,
}

/// Validated capability hints distilled from one models.dev model entry.
///
/// The upstream payload names them `tool_call`, `attachment` and
/// `modalities`; the distilled names match the proxy's capability shape
/// (`toolcall`, `attachment`, `input`/`output` modality sets). Only booleans
/// and known modality names survive validation: a hint that is not a boolean
/// or not a known modality is dropped, and the entry survives without it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CapabilityHints {
    /// The model accepts tool calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolcall: Option<bool>,
    /// The model accepts file/image attachments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<bool>,
    /// Accepted input modalities, e.g. `{"text": true, "image": true}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<BTreeMap<String, bool>>,
    /// Produced output modalities, e.g. `{"text": true}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<BTreeMap<String, bool>>,
}

/// The modality names a capability hint may carry. Anything else is dropped.
const HINT_MODALITIES: &[&str] = &["text", "audio", "image", "video", "pdf"];

impl CapabilityHints {
    /// The hints as the proxy's capability object: the same shape the
    /// discovery path produces (`toolcall`, `attachment`, `input`/`output`
    /// modality sets).
    ///
    /// A hint that is absent stays absent: the caller sees "unknown", not
    /// "false". An empty object means the catalog said nothing usable.
    pub fn to_capabilities_json(&self) -> serde_json::Value {
        let mut capabilities = serde_json::Map::new();
        if let Some(toolcall) = self.toolcall {
            capabilities.insert("toolcall".into(), serde_json::Value::Bool(toolcall));
        }
        if let Some(attachment) = self.attachment {
            capabilities.insert("attachment".into(), serde_json::Value::Bool(attachment));
        }
        if let Some(input) = &self.input {
            capabilities.insert("input".into(), modalities_json(input));
        }
        if let Some(output) = &self.output {
            capabilities.insert("output".into(), modalities_json(output));
        }
        serde_json::Value::Object(capabilities)
    }
}

/// One direction's modality set as a JSON object of booleans.
fn modalities_json(modalities: &BTreeMap<String, bool>) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    for (name, flag) in modalities {
        object.insert(name.clone(), serde_json::Value::Bool(*flag));
    }
    serde_json::Value::Object(object)
}

/// Per-million USD pricing hints (display only).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostEntry {
    pub input: f64,
    pub output: f64,
    /// Prompt-cache read and (default-lifetime) write prices, when listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<f64>,
    /// Long-prompt price tiers, ascending, when the catalog lists a usable
    /// set (models.dev `cost.tiers` of type `context`, and the older
    /// `cost.context_over_200k`).
    #[serde(default, skip_serializing_if = "CostTiers::is_empty")]
    pub tiers: CostTiers,
    /// The catalog listed long-prompt tiers that could not be used (a bad
    /// price or size, a duplicate, too many): the smallest threshold it
    /// named, or 0 when none was readable. A request above it has no known
    /// long-prompt price, so its cost is an estimate, never exact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tiers_unusable_above: Option<u64>,
}

/// The most long-prompt tiers kept for one model; a longer list is unusable.
pub const MAX_COST_TIERS: usize = 4;

/// One long-prompt price tier: per-million USD prices for a request whose
/// prompt is strictly longer than `above_tokens`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostTier {
    pub above_tokens: u64,
    pub input: f64,
    pub output: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<f64>,
}

/// Up to [`MAX_COST_TIERS`] tiers in ascending `above_tokens`, kept `Copy`
/// like the rest of [`CostEntry`]; serialized as a plain list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "Vec<CostTier>", into = "Vec<CostTier>")]
pub struct CostTiers([Option<CostTier>; MAX_COST_TIERS]);

impl CostTiers {
    pub fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }

    pub fn iter(&self) -> impl Iterator<Item = &CostTier> {
        self.0.iter().map_while(Option::as_ref)
    }
}

impl From<Vec<CostTier>> for CostTiers {
    /// Only for already validated lists (the persisted catalog): extra
    /// entries beyond [`MAX_COST_TIERS`] are not kept.
    fn from(tiers: Vec<CostTier>) -> Self {
        let mut set = [None; MAX_COST_TIERS];
        for (slot, tier) in set.iter_mut().zip(tiers) {
            *slot = Some(tier);
        }
        Self(set)
    }
}

impl From<CostTiers> for Vec<CostTier> {
    fn from(tiers: CostTiers) -> Self {
        tiers.iter().copied().collect()
    }
}

/// Drop/duplicate counters accumulated by [`validate_catalog`].
///
/// `dropped_entries` (entry-level removals) is the numerator of the >5%
/// abort rule; `total_entries` (all model entries examined, plus providers
/// dropped at provider level) is the denominator. Field-level drops
/// (limits, effort strings, cost) are counted separately and never remove
/// their entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DropStats {
    pub total_entries: usize,
    pub dropped_entries: usize,
    pub dropped_limit_fields: usize,
    pub dropped_effort_strings: usize,
    pub malformed_fields: usize,
    pub key_charset_violations: usize,
    pub name_drops: usize,
    pub duplicate_drops: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("http error: {0}")]
    Http(String),
    #[error("response Content-Length {bytes} exceeds {max} byte pre-read cap")]
    ResponseTooLarge { bytes: u64, max: u64 },
    #[error("download accumulated {bytes} bytes, exceeding the {max} byte mid-read cap")]
    BodyTooLarge { bytes: usize, max: usize },
    #[error("json parse error: {0}")]
    Parse(String),
    #[error("catalog validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, thiserror::Error)]
pub enum PersistError {
    #[error("serialized catalog is {len} bytes, exceeding the {max} byte persist cap")]
    TooLarge { len: usize, max: usize },
    #[error("serialization error: {0}")]
    Serialize(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate (and distill) a providers payload against all trust-boundary
/// gates. Runs IDENTICALLY at import time and at startup hydration — the
/// hydration path must never bypass it (it is what rejects hand-planted
/// store files).
///
/// Input: a JSON object keyed by provider id, whose values contain a
/// `models` object. Model objects may be raw upstream shape (`name`,
/// `reasoning`, `reasoning_options`, `limit`, `cost`) or the distilled
/// persisted shape (`efforts`, `canonical_levels`, `reasoning_capable`,
/// direct `context`/`output`, `cost`); a persisted `efforts` field selects
/// distilled mode. Model identity is the map key; the redundant inner `id`
/// field is ignored, as is everything else not consumed here.
///
/// Gates (entry-level drops feed the >5% abort rule):
/// - providers <= 1024, models/provider <= 1024, total entries <= 15,000
///   (any overshoot aborts the whole payload);
/// - provider/model keys must match `^[a-z0-9][a-z0-9._-]{0,127}$` after
///   trim + lowercase (homoglyphs/control chars dropped-and-counted);
/// - integer limits must be 0..=50_000_000 (else the field is dropped and
///   counted, the entry survives);
/// - effort strings must be <= 48 chars over the allowlist
///   `[a-z0-9 ._-]` (dropped-and-counted, entry survives);
/// - display names over 256 chars drop the whole entry (counted);
/// - duplicate keys after normalization reject-and-count;
/// - more than 5% of entries dropped aborts the payload.
///
/// Returns the distilled providers map plus drop stats, or the abort
/// reasons.
pub fn validate_catalog(
    providers_value: &Value,
) -> Result<(BTreeMap<String, ProviderEntry>, DropStats), Vec<String>> {
    let mut stats = DropStats::default();
    let Some(provider_map) = providers_value.as_object() else {
        return Err(vec!["providers payload is not a JSON object".to_string()]);
    };
    if provider_map.len() > MAX_PROVIDERS {
        return Err(vec![format!(
            "provider count {} exceeds cap {MAX_PROVIDERS}",
            provider_map.len()
        )]);
    }
    let mut providers = BTreeMap::new();
    let mut seen_providers: HashSet<String> = HashSet::new();
    for (raw_key, provider_value) in provider_map {
        let key = raw_key.trim().to_ascii_lowercase();
        if !key_allowed(&key, false) {
            stats.dropped_entries += 1;
            stats.total_entries += 1;
            stats.key_charset_violations += 1;
            continue;
        }
        if !seen_providers.insert(key.clone()) {
            stats.dropped_entries += 1;
            stats.total_entries += 1;
            stats.duplicate_drops += 1;
            continue;
        }
        let Some(models_value) = provider_value.get("models").and_then(Value::as_object) else {
            stats.dropped_entries += 1;
            stats.total_entries += 1;
            stats.malformed_fields += 1;
            continue;
        };
        if models_value.len() > MAX_MODELS_PER_PROVIDER {
            return Err(vec![format!(
                "provider {key} has {} models exceeding cap {MAX_MODELS_PER_PROVIDER}",
                models_value.len()
            )]);
        }
        let mut models = BTreeMap::new();
        let mut seen_models: HashSet<String> = HashSet::new();
        for (raw_model_key, model_value) in models_value {
            stats.total_entries += 1;
            if stats.total_entries > MAX_TOTAL_ENTRIES {
                return Err(vec![format!(
                    "total model entries exceed cap {MAX_TOTAL_ENTRIES}"
                )]);
            }
            let model_key = raw_model_key.trim().to_ascii_lowercase();
            if !key_allowed(&model_key, true) {
                stats.dropped_entries += 1;
                stats.key_charset_violations += 1;
                continue;
            }
            if !seen_models.insert(model_key.clone()) {
                stats.dropped_entries += 1;
                stats.duplicate_drops += 1;
                continue;
            }
            match distill_model(model_value, &mut stats) {
                Some(entry) => {
                    models.insert(model_key, entry);
                }
                None => {
                    stats.dropped_entries += 1;
                }
            }
        }
        providers.insert(key, ProviderEntry { models });
    }
    // >5% dropped (including provider-level drops) aborts the payload.
    if stats.dropped_entries * 20 > stats.total_entries {
        return Err(vec![format!(
            "too many entries dropped: {}/{} exceeds the 5% threshold",
            stats.dropped_entries, stats.total_entries
        )]);
    }
    Ok((providers, stats))
}

/// Fetch and distill the models.dev catalog.
///
/// Hardcoded [`MODELS_DEV_URL`], 10s connect + 30s total timeouts,
/// Content-Length pre-check (abort over 16 MiB before reading), then a
/// streamed `chunk()` loop with a hard 24 MiB mid-read accumulation cap.
/// The body is never handed to `.json()`; it is parsed once with
/// `serde_json::from_slice`, under serde_json's default 128-level recursion
/// limit (never enable `unbounded_depth`). The distilled result is then run
/// through the identical [`validate_catalog`] gates.
pub async fn import() -> Result<Catalog, ImportError> {
    let (url, client) = crate::egress::global_client_factory()
        .client_for_url(
            MODELS_DEV_URL,
            crate::egress::ClientSpec::new(crate::egress::TrustZone::PublicStrict)
                .with_connect_timeout(IMPORT_CONNECT_TIMEOUT)
                .with_total_timeout(IMPORT_TOTAL_TIMEOUT),
        )
        .map_err(|error| ImportError::Http(sanitize_import_error(&error.to_string())))?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| ImportError::Http(crate::egress::format_reqwest_error(error)))?;
    let response = response
        .error_for_status()
        .map_err(|error| ImportError::Http(crate::egress::format_reqwest_error(error)))?;
    if let Some(len) = response.content_length()
        && len > MAX_CONTENT_LENGTH_BYTES
    {
        return Err(ImportError::ResponseTooLarge {
            bytes: len,
            max: MAX_CONTENT_LENGTH_BYTES,
        });
    }
    let mut response = response;
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| ImportError::Http(crate::egress::format_reqwest_error(error)))?
    {
        accumulate_chunk(&mut body, &chunk, MAX_BODY_BYTES)?;
    }
    let payload: Value =
        serde_json::from_slice(&body).map_err(|error| ImportError::Parse(error.to_string()))?;
    let (providers, stats) =
        validate_catalog(&payload).map_err(|errors| ImportError::Validation(errors.join("; ")))?;
    tracing::info!(
        providers = providers.len(),
        entries = stats.total_entries,
        dropped = stats.dropped_entries,
        "models.dev catalog imported"
    );
    Ok(Catalog {
        schema_version: SCHEMA_VERSION,
        source: MODELS_DEV_URL.to_string(),
        fetched_at: Utc::now().to_rfc3339(),
        providers,
    })
}

/// Persist a catalog atomically to `path` (store path supplied by caller;
/// this module performs no config-dir resolution).
///
/// The serialized payload is refused above 8 MiB. Writes go through the
/// shared protected-file backend, which uses a unique same-directory temp,
/// validates native access metadata and atomically replaces the destination.
/// Stale sibling `*.tmp` files
/// matching this file's prefix and older than one hour are swept
/// best-effort.
pub fn persist(catalog: &Catalog, path: &Path) -> Result<(), PersistError> {
    let serialized = serde_json::to_string_pretty(catalog)
        .map_err(|error| PersistError::Serialize(error.to_string()))?;
    if serialized.len() > MAX_PERSIST_BYTES {
        return Err(PersistError::TooLarge {
            len: serialized.len(),
            max: MAX_PERSIST_BYTES,
        });
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("persist path has no file name"))?
        .to_string_lossy()
        .to_string();
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    sweep_stale_tmps(&parent, &file_name);
    write_protected_file_sync(path, serialized.as_bytes())
        .map_err(|error| PersistError::Io(error.into_parts().1))?;
    Ok(())
}

/// Hydrate the catalog from its store file.
///
/// # TRUST BOUNDARY — RE-VALIDATION REQUIRED
///
/// The store file lives on a user-writable disk and must be treated as
/// UNTRUSTED third-party data. This loader MUST re-run the identical
/// [`validate_catalog`] used at import (never bypass it): that is what
/// rejects hand-planted oversized/charset-violating files. Read sizes are
/// capped before read, the envelope `schema_version` must match, and any
/// corrupt/invalid file is logged and replaced with an EMPTY catalog —
/// hydration never panics and never partially trusts a bad file.
pub fn load_from_path(path: &Path) -> Catalog {
    match try_load(path) {
        Ok(catalog) => catalog,
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                error = %error,
                "models.dev catalog unreadable or invalid; starting empty"
            );
            Catalog::empty()
        }
    }
}

impl Catalog {
    /// Empty catalog for the "no data yet" state (`fetched_at` empty).
    pub fn empty() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            source: MODELS_DEV_URL.to_string(),
            fetched_at: String::new(),
            providers: BTreeMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }
}

static GLOBAL_CATALOG: OnceLock<RwLock<Catalog>> = OnceLock::new();

/// Process-global catalog consumed by the advertisement path (Wave 3.2).
///
/// Follows the `thinking_learned`/`judge_learning` process-global precedent.
/// Startup hydration and the dashboard import swap the value in place;
/// this accessor performs no persistence of its own (callers persist via
/// [`persist`] before swapping). The catalog is UNTRUSTED third-party data
/// and feeds only display-only advertisement and the bounded client effort
/// mapping (I042.4), never security decisions.
pub fn global_models_dev_catalog() -> &'static RwLock<Catalog> {
    GLOBAL_CATALOG.get_or_init(|| RwLock::new(Catalog::empty()))
}

/// The highest per-million price a catalog entry may carry before it is
/// ignored: catalog data is untrusted, so an absurd value never reaches a cost.
pub const MAX_CATALOG_PRICE_PER_MILLION: f64 = 10_000.0;

fn sanitize_import_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(256));
    for ch in raw.chars().take(256) {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// The catalog's per-million USD prices for one model, when it lists usable
/// ones: both finite, not negative and at most
/// [`MAX_CATALOG_PRICE_PER_MILLION`]. A cache price outside that bound is
/// dropped on its own.
///
/// Display only (review #4873): these prices fill the dashboard's Costs for
/// models without a configured price and are reported as catalog estimates.
/// No enforcement reads them. A cost-based cap, if one is ever added, must let
/// a configured price win, name a catalog price as estimated in its reason,
/// and never count an unknown price as 0.
pub fn usable_cost(catalog: &Catalog, provider_id: &str, model: &str) -> Option<CostEntry> {
    let cost = catalog
        .providers
        .get(provider_id)?
        .models
        .get(&catalog_model_key(model))?
        .cost?;
    let usable = |value: f64| {
        value.is_finite()
            && (0.0..=MAX_CATALOG_PRICE_PER_MILLION).contains(&value)
            && (value == 0.0 || (value / 1000.0).is_finite() && value / 1000.0 > 0.0)
    };
    (usable(cost.input) && usable(cost.output)).then_some(CostEntry {
        cache_read: cost.cache_read.filter(|value| usable(*value)),
        cache_write: cost.cache_write.filter(|value| usable(*value)),
        ..cost
    })
}

/// The models.dev provider id for a binding: its `models_dev_provider`
/// override (lowercased) when set, else the endpoint host's static map.
pub fn provider_id_for(provider: &crate::config::ProviderConfig) -> Option<String> {
    if let Some(override_id) = provider.models_dev_provider.as_deref() {
        let trimmed = override_id.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    provider_for_endpoint(&provider.endpoint).map(str::to_string)
}

/// The catalog's context window for one binding's model, when the loaded
/// catalog lists a usable one (S11).
///
/// The catalog is community data, so this is the LAST source for a context
/// window: the operator's declaration, the provider's own report and
/// ModelWarden's own discovery all outrank it.
/// It affects availability, not safety (review #4873): a wrong value refuses or
/// compacts a request early, or passes one the upstream then refuses. A dated import is required, and
/// the value must be a positive integer within the import's validated bounds.
fn is_valid_rfc3339_timestamp(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty() && chrono::DateTime::parse_from_rfc3339(trimmed).is_ok()
}

pub fn context_window_for(
    catalog: &Catalog,
    provider: &crate::config::ProviderConfig,
) -> Option<u64> {
    if !is_valid_rfc3339_timestamp(&catalog.fetched_at) {
        return None;
    }
    let provider_id = provider_id_for(provider)?;
    let entry = catalog
        .providers
        .get(&provider_id)?
        .models
        .get(&catalog_model_key(&provider.model))?;
    let context = entry.context?;
    (context > 0 && context <= MAX_LIMIT_VALUE).then_some(context)
}

/// The catalog's key for a binding's upstream model: trimmed, lowercase, and
/// without the `models/` prefix Google's model list puts on Gemini ids (older
/// bindings keep it; the catalog lists the bare id).
pub fn catalog_model_key(model: &str) -> String {
    let model = model.trim();
    model
        .strip_prefix("models/")
        .unwrap_or(model)
        .to_ascii_lowercase()
}

/// Static endpoint-host → models.dev provider-id map (≤15 entries,
/// test-pinned in the proxy's advertisement tests). `opencode.ai` is
/// host+path matched: `/zen/go` and `/inference/go` select the opencode-go
/// provider, `/zen` selects opencode, and any other path fails closed (warn)
/// because the intended provider is ambiguous.
pub fn provider_for_endpoint(endpoint: &str) -> Option<&'static str> {
    let url = reqwest::Url::parse(endpoint.trim()).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    match host.as_str() {
        "openrouter.ai" => Some("openrouter"),
        "api.deepseek.com" => Some("deepseek"),
        "api.moonshot.ai" => Some("moonshotai"),
        "open.bigmodel.cn" => Some("zhipuai"),
        "api.openai.com" => Some("openai"),
        "api.anthropic.com" => Some("anthropic"),
        "api.synthetic.new" => Some("synthetic"),
        "ollama.com" => Some("ollama-cloud"),
        // Command Code's own API and Google AI Studio's Gemini API (owner
        // 2026-10-31, route `mini`: capabilities filled automatically).
        "api.commandcode.ai" => Some("commandcode"),
        "generativelanguage.googleapis.com" => Some("google"),
        "opencode.ai" => {
            let path = url.path();
            // Segment-aware matching so `/zen/goat` is not mistaken for
            // `/zen/go` and `/zenfoo` for `/zen`.
            let is_zen_go = path == "/zen/go"
                || path.starts_with("/zen/go/")
                || path == "/inference/go"
                || path.starts_with("/inference/go/");
            let is_zen = path == "/zen" || path.starts_with("/zen/");
            if is_zen_go {
                Some("opencode-go")
            } else if is_zen {
                Some("opencode")
            } else {
                tracing::warn!(
                    endpoint,
                    "opencode.ai endpoint has no /zen path; models.dev advertisement disabled for this binding"
                );
                None
            }
        }
        _ => None,
    }
}

fn try_load(path: &Path) -> Result<Catalog, String> {
    // Open + bounded read (NOT stat-then-read): a file swapped in between a
    // metadata check and the read could defeat the pre-read cap (TOCTOU).
    // `.take(MAX + 1)` reads at most one byte past the cap so oversize is
    // detectable without unbounded allocation.
    let bytes = read_sensitive_file_sync(path, MAX_LOAD_FILE_BYTES as usize)
        .map_err(|error| format!("protected read: {error}"))?;
    let envelope: Value =
        serde_json::from_slice(bytes.as_slice()).map_err(|error| format!("parse: {error}"))?;
    let version = envelope
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or("missing or invalid schema_version")?;
    if version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {version} (expected {SCHEMA_VERSION})"
        ));
    }
    let providers_value = envelope
        .get("providers")
        .ok_or("missing providers payload")?;
    let (providers, _stats) = validate_catalog(providers_value)
        .map_err(|errors| format!("validation: {}", errors.join("; ")))?;
    let raw_fetched_at = envelope
        .get("fetched_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if !raw_fetched_at.is_empty() && !is_valid_rfc3339_timestamp(raw_fetched_at) {
        return Err("invalid RFC3339 fetched_at timestamp".to_string());
    }
    let fetched_at = raw_fetched_at.to_string();
    let source = envelope
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or(MODELS_DEV_URL)
        .to_string();
    Ok(Catalog {
        schema_version: SCHEMA_VERSION,
        source,
        fetched_at,
        providers,
    })
}

/// Distill one raw-or-distilled model object into a [`ModelEntry`].
/// Returns `None` (caller counts an entry drop) only for non-object values
/// and over-long display names; everything else degrades field-by-field.
fn distill_model(raw: &Value, stats: &mut DropStats) -> Option<ModelEntry> {
    if !raw.is_object() {
        stats.malformed_fields += 1;
        return None;
    }
    // Display names over 256 chars drop the whole entry.
    if let Some(name) = raw.get("name") {
        let ok = name
            .as_str()
            .is_some_and(|name| name.chars().count() <= MAX_NAME_CHARS);
        if !ok {
            stats.name_drops += 1;
            return None;
        }
    }
    let mut efforts: Vec<String> = Vec::new();
    let mut toggle_seen = false;
    let mut stored_capable: Option<bool> = None;
    if raw.get("efforts").is_some() {
        // Distilled (persisted) mode: efforts are stored verbatim.
        if let Some(values) = raw.get("efforts").and_then(Value::as_array) {
            for value in values {
                match value.as_str().map(str::trim) {
                    Some(effort) if effort_allowed(effort) => efforts.push(effort.to_string()),
                    _ => stats.dropped_effort_strings += 1,
                }
            }
        } else {
            stats.malformed_fields += 1;
        }
        stored_capable = raw.get("reasoning_capable").and_then(Value::as_bool);
    } else if let Some(options) = raw.get("reasoning_options").and_then(Value::as_array) {
        // Raw upstream mode: extract effort values / toggle markers.
        for option in options {
            let Some(object) = option.as_object() else {
                stats.malformed_fields += 1;
                continue;
            };
            match object.get("type").and_then(Value::as_str) {
                Some("effort") => match object.get("values").and_then(Value::as_array) {
                    Some(values) => {
                        for value in values {
                            match value.as_str().map(str::trim) {
                                Some(effort) if effort_allowed(effort) => {
                                    efforts.push(effort.to_string());
                                }
                                _ => stats.dropped_effort_strings += 1,
                            }
                        }
                    }
                    None => stats.malformed_fields += 1,
                },
                Some("toggle") => toggle_seen = true,
                // budget_tokens carries numeric budgets, not foldable level
                // names; ignored this round (not a capable signal).
                Some("budget_tokens") => {}
                _ => stats.malformed_fields += 1,
            }
        }
    }
    let reasoning = raw
        .get("reasoning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let canonical_levels = canonical_fold(&efforts);
    let reasoning_capable = match stored_capable {
        Some(capable) => capable || !canonical_levels.is_empty(),
        None => reasoning || !efforts.is_empty() || toggle_seen,
    };
    let context = extract_limit_field(raw, "context", stats);
    let output = extract_limit_field(raw, "output", stats);
    let cost = extract_cost(raw, stats);
    let capabilities = extract_capability_hints(raw, stats);
    Some(ModelEntry {
        efforts,
        canonical_levels,
        reasoning_capable,
        context,
        output,
        cost,
        capabilities,
    })
}

/// Read a limit field: raw upstream nests it under `limit`, the distilled
/// shape stores it directly. Values must be integers in 0..=50_000_000;
/// present-but-invalid values are dropped and counted (entry survives).
fn extract_limit_field(raw: &Value, field: &str, stats: &mut DropStats) -> Option<u64> {
    let value = raw
        .get("limit")
        .and_then(|limit| limit.get(field))
        .or_else(|| raw.get(field))?;
    match value.as_u64() {
        Some(limit) if limit <= MAX_LIMIT_VALUE => Some(limit),
        _ => {
            stats.dropped_limit_fields += 1;
            None
        }
    }
}

fn extract_cost(raw: &Value, stats: &mut DropStats) -> Option<CostEntry> {
    let cost = raw.get("cost")?;
    let in_price_range =
        |price: f64| price.is_finite() && (0.0..=MAX_CATALOG_PRICE_PER_MILLION).contains(&price);
    let input = cost.get("input").and_then(Value::as_f64);
    let output = cost.get("output").and_then(Value::as_f64);
    // A cache price outside the finite non-negative cap is dropped on its own;
    // the input and output prices still stand.
    let mut optional = |key: &str| {
        let value = cost.get(key)?;
        let price = value.as_f64().filter(|price| in_price_range(*price));
        if price.is_none() {
            stats.malformed_fields += 1;
        }
        price
    };
    let cache_read = optional("cache_read");
    let cache_write = optional("cache_write");
    // The distilled catalog stores an unusable list as its threshold; a
    // reload keeps it unusable rather than reading "no tiers".
    let persisted_unusable = cost
        .get("tiers_unusable_above")
        .and_then(Value::as_u64)
        .filter(|above| *above <= MAX_LIMIT_VALUE);
    let (tiers, tiers_unusable_above) = match (persisted_unusable, extract_cost_tiers(cost)) {
        (Some(unusable_above), _) => (CostTiers::default(), Some(unusable_above)),
        (None, Ok(tiers)) => (tiers, None),
        (None, Err(unusable_above)) => {
            stats.malformed_fields += 1;
            (CostTiers::default(), Some(unusable_above))
        }
    };
    match (input, output) {
        (Some(input), Some(output)) if in_price_range(input) && in_price_range(output) => {
            Some(CostEntry {
                input,
                output,
                cache_read,
                cache_write,
                tiers,
                tiers_unusable_above,
            })
        }
        _ => {
            stats.malformed_fields += 1;
            None
        }
    }
}

/// The long-prompt tiers of one `cost` object: models.dev's `tiers` (only
/// entries of type `context`, whose `tier.size` is the threshold), the older
/// `context_over_200k` (threshold 200000), and the distilled shape this
/// module persists (`above_tokens`). A list is used whole or not at all:
/// every price finite and within [`MAX_CATALOG_PRICE_PER_MILLION`], every
/// threshold above 0 and at most [`MAX_LIMIT_VALUE`], no two at one
/// threshold unless identical, at most [`MAX_COST_TIERS`]. An unusable list
/// gives `Err` with the smallest threshold it named (0 if none was readable).
fn extract_cost_tiers(cost: &Value) -> Result<CostTiers, u64> {
    let mut named: Vec<u64> = Vec::new();
    let mut tiers: Vec<CostTier> = Vec::new();
    let mut usable = true;
    let mut take = |result: Result<CostTier, Option<u64>>| match result {
        Ok(tier) => {
            named.push(tier.above_tokens);
            tiers.push(tier);
        }
        Err(above) => {
            named.extend(above);
            usable = false;
        }
    };
    match cost.get("tiers") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for raw in list {
                if let Some(above) = raw.get("above_tokens") {
                    take(read_cost_tier(raw, above.as_u64()));
                    continue;
                }
                let tier = raw.get("tier");
                match tier
                    .and_then(|tier| tier.get("type"))
                    .and_then(Value::as_str)
                {
                    // Another kind of tier is not a long-prompt price.
                    Some(kind) if kind != "context" => {}
                    _ => take(read_cost_tier(
                        raw,
                        tier.and_then(|tier| tier.get("size"))
                            .and_then(Value::as_u64),
                    )),
                }
            }
        }
        Some(_) => take(Err(None)),
    }
    match cost.get("context_over_200k") {
        None | Some(Value::Null) => {}
        Some(raw @ Value::Object(_)) => take(read_cost_tier(raw, Some(200_000))),
        Some(_) => take(Err(Some(200_000))),
    }
    tiers.sort_by_key(|tier| tier.above_tokens);
    tiers.dedup_by(|later, earlier| later == earlier);
    let distinct = tiers
        .windows(2)
        .all(|pair| pair[0].above_tokens < pair[1].above_tokens);
    if usable && distinct && tiers.len() <= MAX_COST_TIERS {
        Ok(CostTiers::from(tiers))
    } else {
        Err(named.into_iter().min().unwrap_or(0))
    }
}

/// One long-prompt tier above `above` tokens, or `Err` with the threshold
/// when it was readable. Every price must be finite and within
/// [`MAX_CATALOG_PRICE_PER_MILLION`]; a cache price may be absent but not bad.
fn read_cost_tier(raw: &Value, above: Option<u64>) -> Result<CostTier, Option<u64>> {
    let above = above.filter(|above| (1..=MAX_LIMIT_VALUE).contains(above));
    let price = |value: Option<&Value>| {
        value.and_then(Value::as_f64).filter(|price| {
            price.is_finite() && (0.0..=MAX_CATALOG_PRICE_PER_MILLION).contains(price)
        })
    };
    let optional = |key: &str| match raw.get(key) {
        None | Some(Value::Null) => Ok(None),
        value => price(value).map(Some).ok_or(()),
    };
    match (
        above,
        price(raw.get("input")),
        price(raw.get("output")),
        optional("cache_read"),
        optional("cache_write"),
    ) {
        (Some(above_tokens), Some(input), Some(output), Ok(cache_read), Ok(cache_write)) => {
            Ok(CostTier {
                above_tokens,
                input,
                output,
                cache_read,
                cache_write,
            })
        }
        _ => Err(above),
    }
}

/// Distil the capability hints of one model entry (point 5, C8).
///
/// The upstream payload names them `tool_call`, `attachment` and
/// `modalities` (an array of input modality names); the distilled shape uses
/// the proxy's own names (`toolcall`, `attachment`, `input`/`output`
/// objects). A hint that is not a boolean, or a modality name ModelWarden
/// does not know, is DROPPED — the entry survives without it, and a dropped
/// hint never becomes a "false".
///
/// The two modes never mix: the distilled (persisted) mode reads the
/// `capabilities` object, the raw upstream mode reads the upstream names.
/// In raw mode the top-level `input` is a LIMIT (max input tokens), never a
/// modality set, so it is never read as one.
fn extract_capability_hints(raw: &Value, stats: &mut DropStats) -> Option<CapabilityHints> {
    if let Some(capabilities) = raw.get("capabilities") {
        // Distilled (persisted) mode.
        let toolcall = hint_bool(capabilities, "toolcall", stats);
        let attachment = hint_bool(capabilities, "attachment", stats);
        let input = hint_modalities(capabilities, "input", stats);
        let output = hint_modalities(capabilities, "output", stats);
        if toolcall.is_none() && attachment.is_none() && input.is_none() && output.is_none() {
            return None;
        }
        return Some(CapabilityHints {
            toolcall,
            attachment,
            input,
            output,
        });
    }
    // Raw upstream mode.
    let toolcall = hint_bool(raw, "tool_call", stats);
    let attachment = hint_bool(raw, "attachment", stats);
    let input = hint_modality_names(raw, "modalities", stats);
    if toolcall.is_none() && attachment.is_none() && input.is_none() {
        return None;
    }
    Some(CapabilityHints {
        toolcall,
        attachment,
        input,
        output: None,
    })
}

/// One boolean hint: present and a boolean, else dropped.
fn hint_bool(source: &Value, name: &str, stats: &mut DropStats) -> Option<bool> {
    let value = source.get(name)?;
    match value.as_bool() {
        Some(flag) => Some(flag),
        None => {
            stats.malformed_fields += 1;
            None
        }
    }
}

/// One direction's modality set as an object of booleans.
fn hint_modalities(
    source: &Value,
    name: &str,
    stats: &mut DropStats,
) -> Option<BTreeMap<String, bool>> {
    let value = source.get(name)?;
    let Some(object) = value.as_object() else {
        stats.malformed_fields += 1;
        return None;
    };
    let mut modalities = BTreeMap::new();
    for (field, value) in object {
        let Some(flag) = value.as_bool() else {
            stats.malformed_fields += 1;
            continue;
        };
        if HINT_MODALITIES.contains(&field.as_str()) {
            modalities.insert(field.clone(), flag);
        } else {
            stats.malformed_fields += 1;
        }
    }
    // A present-but-empty direction says nothing.
    (!modalities.is_empty()).then_some(modalities)
}

/// One direction's modality set as a list of names (the raw upstream shape).
fn hint_modality_names(
    source: &Value,
    name: &str,
    stats: &mut DropStats,
) -> Option<BTreeMap<String, bool>> {
    let value = source.get(name)?;
    let Some(names) = value.as_array() else {
        stats.malformed_fields += 1;
        return None;
    };
    let mut modalities = BTreeMap::new();
    for name in names {
        let Some(name) = name.as_str().map(str::trim) else {
            stats.malformed_fields += 1;
            continue;
        };
        if HINT_MODALITIES.contains(&name) {
            modalities.insert(name.to_string(), true);
        } else {
            stats.malformed_fields += 1;
        }
    }
    (!modalities.is_empty()).then_some(modalities)
}

/// Synonym-fold gated efforts onto canonical level names, preserving order,
/// deduplicating. Unknown names are skipped (raw vocab stays in `efforts`).
fn canonical_fold(efforts: &[String]) -> Vec<String> {
    let mut canonical: Vec<String> = Vec::new();
    for effort in efforts {
        if let Some(level) = ThinkingLevel::parse(effort) {
            let name = level.as_str();
            if !canonical.iter().any(|existing| existing == name) {
                canonical.push(name.to_string());
            }
        }
    }
    canonical
}

/// Key charset gate, equivalent to `^[a-z0-9][a-z0-9._-]{0,127}$` for
/// provider keys and `^[a-z0-9][a-z0-9._/:~-]{0,127}$` for model keys
/// (applied to the trim+lowercased key by the caller). Model ids in the real
/// models.dev catalog are path-style (`deepseek/deepseek-v4-pro`,
/// `hf:moonshotai/Kimi-K2.7-Code`) and include OpenRouter alias prefixes
/// (`~anth...`), so model keys additionally admit the ASCII separators
/// `/`, `:`, `~` after the leading character. Both variants reject
/// homoglyphs, control chars, uppercase, and leading separators.
fn key_allowed(key: &str, allow_path_separators: bool) -> bool {
    let length = key.chars().count();
    if length == 0 || length > 128 {
        return false;
    }
    key.chars()
        .enumerate()
        .all(|(index, character)| match character {
            'a'..='z' | '0'..='9' => true,
            '.' | '_' | '-' => index > 0,
            '/' | ':' | '~' => allow_path_separators && index > 0,
            _ => false,
        })
}

/// Effort-string allowlist: <= 48 chars over `[a-z0-9 ._-]` (lowercase
/// vendor vocab like "minimal"/"xhigh" passes; uppercase/foreign scripts do
/// not — the caller keeps the trimmed string verbatim when this returns
/// true).
fn effort_allowed(effort: &str) -> bool {
    let length = effort.chars().count();
    length > 0
        && length <= MAX_EFFORT_CHARS
        && effort
            .chars()
            .all(|character| matches!(character, 'a'..='z' | '0'..='9' | ' ' | '.' | '_' | '-'))
}

/// Pure mid-read accumulation helper with a hard byte cap. Used by
/// [`import`] with [`MAX_BODY_BYTES`]; unit-testable offline with a small
/// cap.
fn accumulate_chunk(buffer: &mut Vec<u8>, chunk: &[u8], cap: usize) -> Result<(), ImportError> {
    let projected = buffer.len().saturating_add(chunk.len());
    if projected > cap {
        return Err(ImportError::BodyTooLarge {
            bytes: projected,
            max: cap,
        });
    }
    buffer.extend_from_slice(chunk);
    Ok(())
}

/// Best-effort sweep of stale sibling `*.tmp` files belonging to this store
/// file (`{file_name}.*.tmp`) older than one hour. Never touches other
/// files' temp files.
fn sweep_stale_tmps(dir: &Path, file_name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{file_name}.");
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !(name.starts_with(&prefix) && name.ends_with(".tmp")) {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok());
        let Some(modified) = modified else {
            continue;
        };
        let age_ok = SystemTime::now()
            .duration_since(modified)
            .ok()
            .is_some_and(|age| age > TMP_SWEEP_AGE);
        if age_ok {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The catalog lists bare, lowercase model ids; Google's model list names
    /// Gemini models `models/…`, and older bindings keep that prefix.
    #[test]
    fn catalog_model_key_strips_the_gemini_listing_prefix_once() {
        assert_eq!(
            catalog_model_key("models/gemini-3.8-flash"),
            "gemini-3.8-flash"
        );
        assert_eq!(catalog_model_key("  Gemini-3.8-Flash "), "gemini-3.8-flash");
        assert_eq!(
            catalog_model_key("deepseek/deepseek-v4.1-flash"),
            "deepseek/deepseek-v4.1-flash"
        );
        assert_eq!(catalog_model_key("models/models/x"), "models/x");
        // Only the lowercase listing prefix is Google's; the rest is lowercased.
        assert_eq!(catalog_model_key("Models/X"), "models/x");
    }

    /// The two hosts the owner's `mini` route uses map to their catalog
    /// providers, and a Gemini binding saved with the prefix finds its entry.
    #[test]
    fn commandcode_and_ai_studio_endpoints_find_their_catalog_entries() {
        assert_eq!(
            provider_for_endpoint("https://api.commandcode.ai/provider/v1/chat/completions"),
            Some("commandcode")
        );
        assert_eq!(
            provider_for_endpoint("https://generativelanguage.googleapis.com/v1beta"),
            Some("google")
        );
        let catalog: Catalog = serde_json::from_value(json!({
            "schema_version": SCHEMA_VERSION,
            "source": MODELS_DEV_URL,
            "fetched_at": "2026-10-31T15:32:12Z",
            "providers": {"google": {"models": {"gemini-3.8-flash": {"context": 1_048_576}}}}
        }))
        .unwrap();
        let binding = crate::config::ProviderConfig {
            endpoint: "https://generativelanguage.googleapis.com/v1beta".into(),
            model: "models/gemini-3.8-flash".into(),
            ..Default::default()
        };
        assert_eq!(context_window_for(&catalog, &binding), Some(1_048_576));
    }

    /// A test directory under the system temp dir that is removed when it is
    /// dropped, also when the test panics. These fixtures reach 24 MiB, and
    /// before this guard every run left them in /tmp.
    struct TempDir(PathBuf);

    impl std::ops::Deref for TempDir {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> TempDir {
        #[cfg(target_os = "macos")]
        let parent = std::env::temp_dir().canonicalize().unwrap();
        #[cfg(not(target_os = "macos"))]
        let parent = std::env::temp_dir();
        let dir = parent.join(format!(
            "mw-models-dev-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        ));
        crate::sensitive_file::create_private_directory(&dir).expect("private mkdir");
        TempDir(dir)
    }

    #[test]
    fn temp_dir_is_removed_when_dropped() {
        let dir = temp_dir("drop");
        let path = dir.to_path_buf();
        write_fixture(&dir.join(FILE_NAME), b"{}");
        assert!(path.is_dir());
        drop(dir);
        assert!(
            !path.exists(),
            "the test directory must not outlive its guard"
        );
    }

    fn write_fixture(path: &Path, bytes: &[u8]) {
        write_protected_file_sync(path, bytes).expect("protected fixture write");
    }

    fn validate_json(
        value: &Value,
    ) -> Result<(BTreeMap<String, ProviderEntry>, DropStats), Vec<String>> {
        validate_catalog(value)
    }

    #[test]
    fn fixture_effort_fold_preserves_raw_vocabulary() {
        let fixture = json!({
            "zen": {
                "name": "Zenity",
                "npm": "@ai-sdk/zen",
                "models": {
                    "glm-5.3-flash": {
                        "id": "glm-5.3-flash",
                        "name": "GLM 5.3 Flash",
                        "reasoning": true,
                        "reasoning_options": [
                            {"type": "effort", "values": ["none", "minimal", "low", "medium", "high", "max"]},
                            {"type": "toggle"}
                        ],
                        "limit": {"context": 200000, "output": 8192, "input": 1000},
                        "cost": {"input": 0.55, "output": 2.19, "cache_read": 0.1}
                    }
                }
            }
        });
        let (providers, stats) = validate_json(&fixture).expect("valid fixture");
        assert_eq!(stats.dropped_entries, 0);
        assert_eq!(stats.total_entries, 1);
        let entry = &providers["zen"].models["glm-5.3-flash"];
        // Raw verbatim vocabulary preserved ("max" NOT canonicalized here).
        assert_eq!(
            entry.efforts,
            ["none", "minimal", "low", "medium", "high", "max"]
        );
        // Canonical fold: none->off, minimal->low, and max remains the
        // distinct strongest API level; deduplicate while preserving order.
        assert_eq!(
            entry.canonical_levels,
            ["off", "low", "medium", "high", "max"]
        );
        assert!(entry.reasoning_capable);
        assert_eq!(entry.context, Some(200_000));
        assert_eq!(entry.output, Some(8_192));
        // Extra upstream limit keys ignored; cost stored, with its cache read.
        assert_eq!(
            entry.cost,
            Some(CostEntry {
                input: 0.55,
                output: 2.19,
                cache_read: Some(0.1),
                cache_write: None,
                tiers: CostTiers::default(),
                tiers_unusable_above: None,
            })
        );
    }

    /// Point 5 (C8): the capability hints survive the import as VALIDATED
    /// hints. A hint that is not a boolean, or a modality ModelWarden does
    /// not know, is dropped; the entry survives without it.
    #[test]
    fn capability_hints_are_distilled_and_validated() {
        let fixture = json!({
            "zen": {"models": {"fixture-capability-model": {
                "name": "Fixture Capability Model",
                "reasoning": true,
                "tool_call": true,
                "attachment": false,
                "modalities": ["text", "image", "hologram"],
                "limit": {"context": 200000, "output": 8192}
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_entries, 0);
        let entry = &providers["zen"].models["fixture-capability-model"];
        let hints = entry.capabilities.as_ref().expect("hints");
        assert_eq!(hints.toolcall, Some(true));
        assert_eq!(hints.attachment, Some(false));
        let input = hints.input.as_ref().expect("input modalities");
        assert_eq!(input.get("text"), Some(&true));
        assert_eq!(input.get("image"), Some(&true));
        // An unknown modality is dropped, never kept.
        assert_eq!(input.get("hologram"), None);
        // The raw upstream mode has no output direction.
        assert_eq!(hints.output, None);
    }

    /// A malformed hint is dropped and the entry survives: a bad value never
    /// becomes a "false".
    #[test]
    fn a_malformed_capability_hint_is_dropped_and_the_entry_survives() {
        let fixture = json!({
            "zen": {"models": {"fixture-bad-hint-model": {
                "name": "Fixture Bad Hint Model",
                "tool_call": "yes",
                "limit": {"context": 200000}
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_entries, 0, "the entry survives");
        assert!(stats.malformed_fields > 0, "the bad hint is counted");
        let entry = &providers["zen"].models["fixture-bad-hint-model"];
        // The bad boolean is dropped; nothing is fabricated.
        assert_eq!(entry.capabilities, None);
    }

    /// The distilled (persisted) mode round-trips the hints under the
    /// proxy's own names.
    #[test]
    fn distilled_capability_hints_round_trip() {
        let fixture = json!({
            "zen": {"models": {"fixture-round-trip-model": {
                "name": "Fixture Round Trip Model",
                "efforts": ["low", "high"],
                "reasoning_capable": true,
                "capabilities": {
                    "toolcall": true,
                    "attachment": true,
                    "input": {"text": true, "image": true},
                    "output": {"text": true}
                },
                "context": 128000,
                "output": 4096
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_entries, 0);
        let entry = &providers["zen"].models["fixture-round-trip-model"];
        let hints = entry.capabilities.as_ref().expect("hints");
        assert_eq!(hints.toolcall, Some(true));
        assert_eq!(hints.attachment, Some(true));
        assert_eq!(
            hints.input.as_ref().and_then(|input| input.get("image")),
            Some(&true)
        );
        assert_eq!(
            hints.output.as_ref().and_then(|output| output.get("text")),
            Some(&true)
        );
        // The proxy's capability shape.
        let json = hints.to_capabilities_json();
        assert_eq!(json["toolcall"], true);
        assert_eq!(json["input"]["image"], true);
        assert_eq!(json["output"]["text"], true);
    }

    #[test]
    fn toggle_only_entry_is_capable_without_levels() {
        let fixture = json!({
            "zen": {"models": {"kimi-k2.7-code": {
                "name": "Kimi K2.7 Code",
                "reasoning_options": [{"type": "toggle"}],
                "limit": {"context": 262144, "output": 16384}
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_entries, 0);
        let entry = &providers["zen"].models["kimi-k2.7-code"];
        assert!(entry.reasoning_capable, "toggle alone is a capable signal");
        assert!(entry.efforts.is_empty(), "capable-no-levels");
        assert!(entry.canonical_levels.is_empty());
        assert_eq!(entry.context, Some(262_144));
        assert_eq!(entry.cost, None);
    }

    #[test]
    fn budget_tokens_alone_not_capable() {
        let fixture = json!({
            "zen": {"models": {"qwen3.7-max": {
                "name": "Qwen 3.7 Max",
                "reasoning": false,
                "reasoning_options": [{"type": "budget_tokens", "max_tokens": 32000}]
            }}}
        });
        let (providers, _) = validate_json(&fixture).expect("valid");
        let entry = &providers["zen"].models["qwen3.7-max"];
        assert!(!entry.reasoning_capable);
        assert!(entry.efforts.is_empty());
    }

    #[test]
    fn homoglyph_model_id_rejected() {
        // Cyrillic 'а' in the model key must be dropped-and-counted.
        let fixture = json!({
            "zen": {"models": {"gl\u{0430}m": {"reasoning": true}}}
        });
        let errors = validate_json(&fixture).expect_err("homoglyph key must abort (100% dropped)");
        assert!(errors[0].contains("dropped"), "{errors:?}");
    }

    #[test]
    fn homoglyph_drop_counted_below_threshold() {
        let mut models = serde_json::Map::new();
        for i in 0..100 {
            models.insert(format!("model-{i}"), json!({"reasoning": true}));
        }
        models.insert("gl\u{0430}m".to_string(), json!({"reasoning": true}));
        let fixture = json!({"zen": {"models": models}});
        let (providers, stats) = validate_json(&fixture).expect("1/101 drops is under 5%");
        assert_eq!(stats.dropped_entries, 1);
        assert_eq!(stats.key_charset_violations, 1);
        assert_eq!(providers["zen"].models.len(), 100);
    }

    #[test]
    fn over_five_percent_drops_abort() {
        let mut models = serde_json::Map::new();
        for i in 0..10 {
            models.insert(format!("model-{i}"), json!({"reasoning": true}));
        }
        models.insert("bad key!".to_string(), json!({"reasoning": true}));
        let fixture = json!({"zen": {"models": models}});
        let errors = validate_json(&fixture).expect_err("1/11 > 5% must abort");
        assert!(errors[0].contains("5%"), "{errors:?}");
    }

    #[test]
    fn limit_out_of_range_field_dropped_entry_kept() {
        let fixture = json!({
            "zen": {"models": {
                "huge": {"reasoning": true, "limit": {"context": 99_999_999, "output": 4096}},
                "negative": {"reasoning": true, "limit": {"context": -5}}
            }}
        });
        let (providers, stats) = validate_json(&fixture).expect("field drops do not abort");
        assert_eq!(stats.dropped_limit_fields, 2);
        assert_eq!(stats.dropped_entries, 0);
        assert_eq!(providers["zen"].models["huge"].context, None);
        assert_eq!(providers["zen"].models["huge"].output, Some(4_096));
        assert_eq!(providers["zen"].models["negative"].context, None);
    }

    #[test]
    fn effort_charset_gate_drops_bad_strings() {
        let fixture = json!({
            "zen": {"models": {"m": {
                "reasoning": true,
                "reasoning_options": [{"type": "effort", "values": ["MAX", "xhigh", "ultra"]}]
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_effort_strings, 1, "uppercase MAX rejected");
        let entry = &providers["zen"].models["m"];
        assert_eq!(entry.efforts, ["xhigh", "ultra"]);
        assert_eq!(
            entry.canonical_levels,
            ["xhigh", "max"],
            "xhigh and max remain distinct; ultra aliases max"
        );
        assert!(entry.reasoning_capable);
    }

    #[test]
    fn effort_over_48_chars_dropped() {
        let long = "a".repeat(49);
        let fixture = json!({
            "zen": {"models": {"m": {
                "reasoning": true,
                "reasoning_options": [{"type": "effort", "values": [long, "low"]}]
            }}}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid");
        assert_eq!(stats.dropped_effort_strings, 1);
        assert_eq!(providers["zen"].models["m"].efforts, ["low"]);
    }

    #[test]
    fn name_too_long_drops_entry() {
        let mut models = serde_json::Map::new();
        for i in 0..100 {
            models.insert(
                format!("model-{i}"),
                json!({"name": "ok", "reasoning": true}),
            );
        }
        models.insert(
            "bad-name".to_string(),
            json!({"name": "x".repeat(257), "reasoning": true}),
        );
        let fixture = json!({"zen": {"models": models}});
        let (providers, stats) = validate_json(&fixture).expect("1/101 drops is under 5%");
        assert_eq!(stats.dropped_entries, 1);
        assert_eq!(stats.name_drops, 1);
        assert!(!providers["zen"].models.contains_key("bad-name"));
    }

    #[test]
    fn duplicate_normalized_keys_rejected() {
        let mut models = serde_json::Map::new();
        for i in 0..20 {
            models.insert(format!("model-{i}"), json!({"reasoning": true}));
        }
        models.insert("Model-X".to_string(), json!({"reasoning": true}));
        models.insert("model-x".to_string(), json!({"reasoning": false}));
        let fixture = json!({"zen": {"models": models}});
        let (providers, stats) = validate_json(&fixture).expect("1/22 drops is under 5%");
        assert_eq!(stats.duplicate_drops, 1);
        assert_eq!(providers["zen"].models.len(), 21);
    }

    #[test]
    fn provider_count_cap_aborts() {
        let mut root = serde_json::Map::new();
        for i in 0..=MAX_PROVIDERS {
            root.insert(format!("p{i}"), json!({"models": {}}));
        }
        let errors = validate_json(&Value::Object(root)).expect_err("providers cap");
        assert!(errors[0].contains("provider count"), "{errors:?}");
    }

    #[test]
    fn models_per_provider_cap_aborts() {
        let mut models = serde_json::Map::new();
        for i in 0..=MAX_MODELS_PER_PROVIDER {
            models.insert(format!("m{i}"), json!({"reasoning": true}));
        }
        let fixture = json!({"zen": {"models": models}});
        let errors = validate_json(&fixture).expect_err("models cap");
        assert!(errors[0].contains("models exceeding cap"), "{errors:?}");
    }

    #[test]
    fn total_entries_cap_aborts() {
        let mut root = serde_json::Map::new();
        // 16 providers x 1000 models = 16,000 total; each provider stays
        // under the per-provider cap so the TOTAL cap is what trips.
        for p in 0..16 {
            let mut models = serde_json::Map::new();
            for i in 0..1000 {
                models.insert(format!("m{p}-{i}"), json!({"reasoning": true}));
            }
            root.insert(format!("p{p}"), json!({"models": models}));
        }
        let errors = validate_json(&Value::Object(root)).expect_err("total cap");
        assert!(errors[0].contains("total model entries"), "{errors:?}");
    }

    #[test]
    fn corrupt_file_starts_empty() {
        let dir = temp_dir("corrupt");
        let path = dir.join(FILE_NAME);
        write_fixture(&path, b"{ not json");
        let catalog = load_from_path(&path);
        assert!(catalog.is_empty(), "corrupt file must yield empty catalog");
    }

    #[test]
    fn schema_version_mismatch_rejected() {
        let dir = temp_dir("schema");
        let path = dir.join(FILE_NAME);
        let envelope = json!({
            "schema_version": 99,
            "source": MODELS_DEV_URL,
            "fetched_at": "2026-01-01T00:00:00Z",
            "providers": {}
        });
        write_fixture(&path, &serde_json::to_vec(&envelope).expect("serialize"));
        let catalog = load_from_path(&path);
        assert!(
            catalog.is_empty(),
            "unknown schema_version must start empty"
        );
    }

    #[test]
    fn load_rejects_hand_planted_oversized_id() {
        let dir = temp_dir("plant");
        let path = dir.join(FILE_NAME);
        let planted = json!({
            "schema_version": SCHEMA_VERSION,
            "source": MODELS_DEV_URL,
            "fetched_at": "2026-01-01T00:00:00Z",
            "providers": {"evil": {"models": {"a".repeat(200): {"reasoning": true}}}}
        });
        write_fixture(&path, &serde_json::to_vec(&planted).expect("serialize"));
        let catalog = load_from_path(&path);
        assert!(
            catalog.is_empty(),
            "hand-planted 200-char model id must be rejected at hydration"
        );
    }

    #[test]
    fn oversized_planted_file_rejected_before_read() {
        let dir = temp_dir("huge");
        let path = dir.join(FILE_NAME);
        // A sparse-looking giant file: write > 24MiB of whitespace.
        write_fixture(&path, &vec![b' '; MAX_LOAD_FILE_BYTES as usize + 1]);
        let catalog = load_from_path(&path);
        assert!(catalog.is_empty(), "over-cap file must not be read");
    }

    #[test]
    fn accumulate_chunk_enforces_cap() {
        let mut buffer = Vec::new();
        accumulate_chunk(&mut buffer, b"0123456789", 16).expect("under cap");
        accumulate_chunk(&mut buffer, b"012345", 16).expect("exactly at cap");
        assert_eq!(buffer.len(), 16);
        let error = accumulate_chunk(&mut buffer, b"x", 16).expect_err("over cap");
        assert!(matches!(
            error,
            ImportError::BodyTooLarge { bytes: 17, max: 16 }
        ));
    }

    #[test]
    fn accumulate_chunk_detects_24mib_overflow_math() {
        // Cap math must saturate, not wrap, and a single chunk alone may
        // exceed the cap.
        let mut buffer = Vec::new();
        let error = accumulate_chunk(&mut buffer, &vec![0_u8; 2048], 1024)
            .expect_err("2KiB chunk over 1KiB cap");
        assert!(matches!(
            error,
            ImportError::BodyTooLarge {
                bytes: 2048,
                max: 1024
            }
        ));
    }

    #[test]
    fn persist_cap_trips_and_writes_nothing() {
        let dir = temp_dir("persist-cap");
        let path = dir.join(FILE_NAME);
        let mut models = BTreeMap::new();
        let effort = "a".repeat(MAX_EFFORT_CHARS);
        for i in 0..9000 {
            models.insert(
                format!("model-{i}"),
                ModelEntry {
                    efforts: vec![effort.clone(); 24],
                    canonical_levels: vec!["low".into()],
                    reasoning_capable: true,
                    context: Some(1000),
                    output: Some(2000),
                    cost: Some(CostEntry {
                        input: 1.0,
                        output: 2.0,
                        cache_read: None,
                        cache_write: None,
                        tiers: CostTiers::default(),
                        tiers_unusable_above: None,
                    }),
                    capabilities: None,
                },
            );
        }
        let mut providers = BTreeMap::new();
        providers.insert("zen".to_string(), ProviderEntry { models });
        let catalog = Catalog {
            schema_version: SCHEMA_VERSION,
            source: MODELS_DEV_URL.to_string(),
            fetched_at: "2026-01-01T00:00:00Z".to_string(),
            providers,
        };
        let error = persist(&catalog, &path).expect_err("over 8MiB must refuse");
        assert!(matches!(error, PersistError::TooLarge { .. }), "{error:?}");
        assert!(!path.exists(), "oversized catalog must not be written");
    }

    #[test]
    fn persist_round_trip_through_hydration_revalidation() {
        let dir = temp_dir("round-trip");
        let path = dir.join(FILE_NAME);
        let fixture = json!({
            "zen": {"models": {
                "glm-5.3-flash": {
                    "name": "GLM 5.3 Flash",
                    "reasoning": true,
                    "reasoning_options": [{"type": "effort", "values": ["low", "max"]}],
                    "limit": {"context": 200000, "output": 8192},
                    "cost": {"input": 0.55, "output": 2.19}
                },
                "kimi-k2.7-code": {
                    "name": "Kimi K2.7 Code",
                    "reasoning_options": [{"type": "toggle"}]
                }
            }}
        });
        let (providers, _) = validate_json(&fixture).expect("valid");
        let original = Catalog {
            schema_version: SCHEMA_VERSION,
            source: MODELS_DEV_URL.to_string(),
            fetched_at: "2026-01-01T00:00:00Z".to_string(),
            providers,
        };
        persist(&original, &path).expect("persist");
        let hydrated = load_from_path(&path);
        assert_eq!(hydrated, original, "round-trip must be lossless");
        // Entry-level checks through the distilled parse path.
        let glm = &hydrated.providers["zen"].models["glm-5.3-flash"];
        assert_eq!(glm.efforts, ["low", "max"]);
        assert_eq!(glm.canonical_levels, ["low", "max"]);
        let kimi = &hydrated.providers["zen"].models["kimi-k2.7-code"];
        assert!(kimi.reasoning_capable && kimi.efforts.is_empty());
    }

    /// Long-prompt tiers: models.dev's `tiers` (type `context`) and the older
    /// `context_over_200k` both become ascending tiers; another tier type is
    /// not a long-prompt price and is ignored.
    #[test]
    fn catalog_long_prompt_tiers_parse_from_both_formats() {
        let fixture = json!({
            "anthropic": {"models": {
                "claude-haiku-5-5": {"cost": {
                    "input": 0.1, "output": 0.5, "cache_read": 0.01, "cache_write": 0.125,
                    "tiers": [
                        {"input": 0.5, "output": 2.5, "cache_read": 0.05, "cache_write": 0.625,
                         "tier": {"type": "context", "size": 100000}},
                        {"input": 9.0, "output": 9.0, "tier": {"type": "batch", "size": 1}}
                    ]
                }},
                "older-model": {"cost": {
                    "input": 1.0, "output": 2.0,
                    "context_over_200k": {"input": 2.0, "output": 4.0}
                }}
            }}
        });
        let (providers, stats) = validate_json(&fixture).expect("valid fixture");
        assert_eq!(stats.malformed_fields, 0);
        let haiku = providers["anthropic"].models["claude-haiku-5-5"]
            .cost
            .unwrap();
        assert_eq!(haiku.tiers_unusable_above, None);
        assert_eq!(
            haiku.tiers.iter().copied().collect::<Vec<_>>(),
            [CostTier {
                above_tokens: 100_000,
                input: 0.5,
                output: 2.5,
                cache_read: Some(0.05),
                cache_write: Some(0.625),
            }]
        );
        let older = providers["anthropic"].models["older-model"].cost.unwrap();
        assert_eq!(
            older.tiers.iter().copied().collect::<Vec<_>>(),
            [CostTier {
                above_tokens: 200_000,
                input: 2.0,
                output: 4.0,
                cache_read: None,
                cache_write: None,
            }]
        );
    }

    /// A tier list is used whole or not at all. An unusable one keeps the base
    /// prices, is counted, and remembers the smallest threshold it named, so a
    /// request above it can never be priced as exact flat pricing.
    #[test]
    fn an_unusable_tier_list_is_dropped_whole_and_its_threshold_kept() {
        let good =
            json!({"input": 0.5, "output": 2.5, "tier": {"type": "context", "size": 100000}});
        let cases = [
            ("bad-price", json!([good, {"input": -1.0, "output": 2.5, "tier": {"type": "context", "size": 300000}}]), Some(100_000)),
            ("bad-cache", json!([{"input": 0.5, "output": 2.5, "cache_read": "x", "tier": {"type": "context", "size": 150000}}]), Some(150_000)),
            ("no-size", json!([{"input": 0.5, "output": 2.5, "tier": {"type": "context"}}]), Some(0)),
            ("zero-size", json!([{"input": 0.5, "output": 2.5, "tier": {"type": "context", "size": 0}}]), Some(0)),
            ("not-a-list", json!({"input": 0.5}), Some(0)),
            ("same-threshold", json!([good, {"input": 0.6, "output": 2.5, "tier": {"type": "context", "size": 100000}}]), Some(100_000)),
            ("too-many", json!((1..=5).map(|step| json!({"input": 0.5, "output": 2.5, "tier": {"type": "context", "size": step * 100_000}})).collect::<Vec<_>>()), Some(100_000)),
        ];
        for (name, tiers, expected) in cases {
            let fixture = json!({"p": {"models": {"m": {"cost": {"input": 0.1, "output": 0.5, "tiers": tiers}}}}});
            let (providers, stats) = validate_json(&fixture).expect("valid fixture");
            let cost = providers["p"].models["m"]
                .cost
                .unwrap_or_else(|| panic!("{name}: base kept"));
            assert_eq!(
                (cost.input, cost.output),
                (0.1, 0.5),
                "{name}: base prices stand"
            );
            assert!(cost.tiers.is_empty(), "{name}: no partial list");
            assert_eq!(cost.tiers_unusable_above, expected, "{name}");
            assert_eq!(stats.malformed_fields, 1, "{name}: counted once");
        }
        // An exact duplicate is one tier, not a conflict.
        let fixture = json!({"p": {"models": {"m": {"cost": {"input": 0.1, "output": 0.5, "tiers": [good, good]}}}}});
        let (providers, _) = validate_json(&fixture).expect("valid fixture");
        let cost = providers["p"].models["m"].cost.unwrap();
        assert_eq!(
            (cost.tiers.iter().count(), cost.tiers_unusable_above),
            (1, None)
        );
        // A bad `context_over_200k` names its fixed threshold.
        let fixture = json!({"p": {"models": {"m": {"cost": {"input": 0.1, "output": 0.5, "context_over_200k": 3}}}}});
        let (providers, _) = validate_json(&fixture).expect("valid fixture");
        assert_eq!(
            providers["p"].models["m"]
                .cost
                .unwrap()
                .tiers_unusable_above,
            Some(200_000)
        );
    }

    /// Both the tiers and an unusable list's threshold survive persist and the
    /// revalidating reload.
    #[test]
    fn long_prompt_tiers_survive_persist_and_reload() {
        let dir = temp_dir("tiers-round-trip");
        let path = dir.join(FILE_NAME);
        let fixture = json!({"anthropic": {"models": {
            "claude-haiku-5-5": {"cost": {"input": 0.1, "output": 0.5, "tiers": [
                {"input": 0.5, "output": 2.5, "cache_read": 0.05, "tier": {"type": "context", "size": 100000}}
            ]}},
            "broken": {"cost": {"input": 0.1, "output": 0.5, "tiers": [
                {"input": "x", "output": 2.5, "tier": {"type": "context", "size": 120000}}
            ]}}
        }}});
        let (providers, _) = validate_json(&fixture).expect("valid");
        let original = Catalog {
            schema_version: SCHEMA_VERSION,
            source: MODELS_DEV_URL.to_string(),
            fetched_at: "2026-01-01T00:00:00Z".to_string(),
            providers,
        };
        persist(&original, &path).expect("persist");
        let hydrated = load_from_path(&path);
        assert_eq!(hydrated, original, "round-trip must be lossless");
        let models = &hydrated.providers["anthropic"].models;
        assert_eq!(
            models["claude-haiku-5-5"]
                .cost
                .unwrap()
                .tiers
                .iter()
                .count(),
            1
        );
        assert_eq!(
            models["broken"].cost.unwrap().tiers_unusable_above,
            Some(120_000)
        );
    }

    #[test]
    fn empty_providers_payload_is_valid() {
        let (providers, stats) = validate_json(&json!({})).expect("empty is valid");
        assert!(providers.is_empty());
        assert_eq!(stats.total_entries, 0);
        assert_eq!(stats.dropped_entries, 0);
    }

    #[test]
    fn key_charset_gate_rejects_edge_shapes() {
        assert!(key_allowed("a", false));
        assert!(key_allowed("glm-5.3-flash_v2", false));
        assert!(!key_allowed("", false));
        assert!(!key_allowed("-leading", false));
        assert!(!key_allowed(".leading", false));
        assert!(!key_allowed("_leading", false));
        assert!(!key_allowed("has space", false));
        assert!(!key_allowed("UPPER", false));
        assert!(!key_allowed("gl\u{0430}m", false), "Cyrillic а rejected");
        assert!(!key_allowed("a".repeat(129).as_str(), false));
        assert!(key_allowed("a".repeat(128).as_str(), false));
        assert!(!key_allowed("control\u{0007}char", false));
        // Model-key variant admits ASCII path separators after the first char
        // (real models.dev ids are path-style) but never in provider keys.
        assert!(key_allowed("deepseek/deepseek-v4-pro", true));
        assert!(key_allowed("hf:moonshotai/kimi-k2.7-code", true));
        assert!(!key_allowed("deepseek/deepseek-v4-pro", false));
        assert!(!key_allowed("/leading", true));
        assert!(!key_allowed("~leading", true));
    }

    #[test]
    fn r75_b1_b2_fetched_at_cost_bounds_and_error_sanitization() {
        // R75-B1: invalid RFC3339 fetched_at fails hydration and context_window_for.
        let dir = temp_dir("bad-fetched-at");
        let bad_path = dir.join(FILE_NAME);
        let bad_json = json!({
            "schema_version": SCHEMA_VERSION,
            "source": MODELS_DEV_URL,
            "fetched_at": "not-a-timestamp",
            "providers": {"google": {"models": {"gemini-3.8-flash": {"context": 128000}}}}
        });
        write_fixture(&bad_path, &serde_json::to_vec(&bad_json).unwrap());
        assert!(load_from_path(&bad_path).is_empty());

        let spoofed: Catalog = serde_json::from_value(bad_json).unwrap();
        let binding = crate::config::ProviderConfig {
            endpoint: "https://generativelanguage.googleapis.com/v1beta".into(),
            model: "gemini-3.8-flash".into(),
            ..Default::default()
        };
        assert_eq!(context_window_for(&spoofed, &binding), None);

        // R75-B2: base and cache prices are range-bounded consistently with tiers.
        let cost_fixture = json!({
            "p": {"models": {
                "neg-base": {"cost": {"input": -1.0, "output": 1.0}},
                "huge-base": {"cost": {"input": MAX_CATALOG_PRICE_PER_MILLION + 1.0, "output": 1.0}},
                "bad-cache": {"cost": {"input": 1.0, "output": 2.0, "cache_read": -0.5, "cache_write": MAX_CATALOG_PRICE_PER_MILLION + 1.0}}
            }}
        });
        let (providers, stats) = validate_json(&cost_fixture).expect("field drops survive");
        assert_eq!(providers["p"].models["neg-base"].cost, None);
        assert_eq!(providers["p"].models["huge-base"].cost, None);
        let ok_base = providers["p"].models["bad-cache"].cost.unwrap();
        assert_eq!((ok_base.input, ok_base.output), (1.0, 2.0));
        assert_eq!((ok_base.cache_read, ok_base.cache_write), (None, None));
        assert_eq!(stats.malformed_fields, 4);

        let sanitized = sanitize_import_error(&format!("err\r\n\t\x1b{}", "a".repeat(400)));
        assert!(
            !sanitized.contains('\n') && !sanitized.contains('\r') && !sanitized.contains('\x1b')
        );
        assert!(sanitized.chars().count() <= 256);
    }
}
