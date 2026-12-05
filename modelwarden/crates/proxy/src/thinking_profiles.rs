//! Per-binding thinking-profile resolution.
//!
//! Precedence (highest first):
//! 1. Config override (`ProviderConfig.thinking`)
//! 2. Learned profiles (persisted from upstream enumerations;
//!    `mw_core::thinking_learned`)
//! 3. Discovery-derived levels (`model_discovered_limits`, keyed by upstream
//!    model name)
//! 4. The models.dev catalog, when `proxy.models_dev_levels` allows it and
//!    `proxy.catalog_over_guess` is on (S5/S6: a real catalog beats a guess)
//! 5. Built-in known-model table (this file)
//! 6. Stale learned profiles
//! 7. The models.dev catalog again, as the lowest source, when
//!    `proxy.catalog_over_guess` is off
//!
//! The operator's declaration, the learned levels and the provider's own
//! report outrank the catalog in every case. The judge resolves through
//! [`profile_for_provider`] and never reaches the catalog.
//!
//! Every source rounds by the same operator rule (`proxy.thinking_rounding`),
//! so catalog levels are no longer bounded below the client's request. A
//! binding with no profile anywhere is unknown: effort fields pass through
//! untouched at forward time.

use mw_core::config::{ModelLimitConfig, ThinkingOverride};
use mw_core::thinking::{ThinkingLevel, ThinkingProfile, WireLevel};
use mw_core::types::ThinkingSource;

/// Evidence citation for every built-in seed row. Kept as data so a test can
/// assert coverage mechanically; each row must point at repo-verifiable
/// behavior (fixture, test, or shipped config shape).
///
/// FIXTURE: rows cite the exact test/fixture that pins their wire mapping.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const ROW_CITATIONS: &[(&str, &str)] = &[
    (
        "glm-5.2",
        "crates/proxy/src/forward.rs tests: xhigh rounds up to the distinct max slot (provider_request_body tests)",
    ),
    (
        "deepseek-v4-pro",
        "crates/proxy/src/forward.rs tests: xhigh rounds up to the distinct max slot",
    ),
    (
        "kimi-k2.7-code",
        "crates/proxy/src/forward.rs tests: xhigh and max clamp to high when unsupported",
    ),
    (
        "mimo-v2.5-pro",
        "crates/proxy/src/forward.rs tests: xhigh and max clamp to high when unsupported",
    ),
    (
        "chatgpt-subscription",
        "crates/proxy/src/handlers/admin.rs chatgpt_subscription_limit variants fixture (low/medium/high/xhigh/max/none wire values)",
    ),
    (
        "kimi-k3",
        "ollama.com captured 400 fixture: 'invalid reasoning value: xhigh (must be high/medium/low/max/none)' (2026-08-26 live probe; see discovered_limit tests + notes)",
    ),
    (
        "glm-5.3-flash",
        "opencode zen captured 400 fixture: '[1210] This model always engages in thinking and cannot be disabled; please use low, high, or max' (2026-08-26 live probe; vocabulary low/high/max, no off, no medium)",
    ),
];

/// OpenAI-compatible `reasoning_effort` accepts these names on every seeded
/// reasoning model; they pass through unchanged today (verified by the
/// existing normalization tests, which preserve distinct xhigh/max requests).
fn profile_with_levels(levels: &[(&'static str, &'static str)]) -> ThinkingProfile {
    ThinkingProfile::from_pairs(
        levels
            .iter()
            .map(|(name, wire)| (*name, WireLevel::Str((*wire).to_string()))),
    )
}

/// Built-in known-model table. `chatgpt_subscription` selects the
/// subscription-backend row (wire vocabulary `none/low/medium/high/xhigh/max`)
/// regardless of display slug.
///
/// Off slots are intentionally omitted from provider rows where "off" support
/// is not repo-verifiable: an `off` request then rounds up to the lowest
/// supported level instead of sending a possibly-invalid wire value.
pub fn known_thinking_profile(model: &str, chatgpt_subscription: bool) -> Option<ThinkingProfile> {
    if chatgpt_subscription {
        return Some(profile_with_levels(&[
            ("none", "none"),
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("xhigh", "xhigh"),
            ("max", "max"),
        ]));
    }
    match model.trim().to_ascii_lowercase().as_str() {
        // These models expose max but not xhigh. The ordered resolver maps an
        // xhigh request up to the distinct max slot.
        "glm-5.2" | "deepseek-v4-pro" => Some(profile_with_levels(&[
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("max", "max"),
        ])),
        // No max support: xhigh/max requests clamp down to high.
        "kimi-k2.7-code" | "mimo-v2.5-pro" => Some(profile_with_levels(&[
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
        ])),
        // ollama.com host: accepts none/low/medium/high/max (verified via its
        // own 400 message enumerating the supported values).
        "kimi-k3" => Some(profile_with_levels(&[
            ("none", "none"),
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("max", "max"),
        ])),
        // opencode zen host: ALWAYS-thinking model with low/high/max only —
        // no off, no medium (verified via its own [1210] error message).
        "glm-5.3-flash" => Some(profile_with_levels(&[
            ("low", "low"),
            ("high", "high"),
            ("max", "max"),
        ])),
        _ => None,
    }
}

/// Derive a profile from discovery metadata (`variants` keys are level names,
/// possibly synonyms; `reasoningEffort`/`reasoning_effort` inside each variant
/// is the wire value, falling back to the key itself).
///
/// Returns `None` when the limit does not advertise reasoning or yields no
/// parsable levels.
pub fn profile_from_discovered_limit(limit: &ModelLimitConfig) -> Option<ThinkingProfile> {
    if limit.reasoning != Some(true) {
        return None;
    }
    let variants = limit.variants.as_ref()?.as_object()?;
    let mut pairs = Vec::new();
    for (name, settings) in variants {
        if ThinkingLevel::parse(name).is_none() {
            continue;
        }
        let wire = settings
            .get("reasoningEffort")
            .or_else(|| settings.get("reasoning_effort"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(name);
        pairs.push((name.as_str(), WireLevel::Str(wire.to_string())));
    }
    let profile = ThinkingProfile::from_pairs(pairs);
    if profile.is_empty() {
        return None;
    }
    Some(profile)
}

/// Resolve the effective [`ThinkingProfile`] for one provider binding.
///
/// Precedence: config override → learned (fresh) → discovery limit → known
/// table → learned (stale) → `None`.
pub fn profile_for_provider(
    config_override: Option<&ThinkingOverride>,
    model: &str,
    chatgpt_subscription: bool,
    discovered: Option<&ModelLimitConfig>,
    learned_max_age_days: u32,
) -> Option<ThinkingProfile> {
    profile_for_provider_resolved(
        config_override,
        model,
        chatgpt_subscription,
        discovered.and_then(profile_from_discovered_limit).as_ref(),
        learned_max_age_days,
    )
}

/// Same precedence, but with the discovery stage already resolved into a
/// [`ThinkingProfile`] (lets callers avoid holding store locks across
/// `await` points by precomputing owned profiles first).
pub fn profile_for_provider_resolved(
    config_override: Option<&ThinkingOverride>,
    model: &str,
    chatgpt_subscription: bool,
    discovered_profile: Option<&ThinkingProfile>,
    learned_max_age_days: u32,
) -> Option<ThinkingProfile> {
    resolve_profile_with_source(
        config_override,
        model,
        chatgpt_subscription,
        discovered_profile.map(|profile| (profile, ThinkingSource::Provider)),
        learned_max_age_days,
        // The judge never reaches the models.dev catalog.
        false,
        || None,
    )
    .map(|resolved| resolved.profile)
}

/// A resolved profile and the source that supplied it. The source is for the
/// read-only Routing view; it never changes request behavior.
#[derive(Debug, Clone)]
pub struct ResolvedThinking {
    pub profile: ThinkingProfile,
    pub source: ThinkingSource,
}

/// The one precedence chain behind both the request path and the Routing
/// snapshot. The last source is C7's built-in model table
/// ([`ThinkingSource::Kinds`]), which names the levels a Messages model takes
/// and the source of that claim. `discovered` carries the source because the
/// caller knows whether
/// it came from the private catalog, live discovery or remembered facts.
///
/// `catalog` is the models.dev catalog, consulted BETWEEN the
/// provider-sourced levels and the guess tier: with `catalog_over_guess`
/// a real catalog beats the curated seed table and the inferred levels; with
/// the switch off it stays the lowest source, as it was before 2026-10-20.
fn resolve_profile_with_source(
    config_override: Option<&ThinkingOverride>,
    model: &str,
    chatgpt_subscription: bool,
    discovered: Option<(&ThinkingProfile, ThinkingSource)>,
    learned_max_age_days: u32,
    catalog_over_guess: bool,
    models_dev_catalog: impl FnOnce() -> Option<ThinkingProfile>,
) -> Option<ResolvedThinking> {
    if let Some(override_) = config_override {
        match override_.to_profile() {
            Ok(profile) if !profile.is_empty() => {
                return Some(ResolvedThinking {
                    profile,
                    source: ThinkingSource::Operator,
                });
            }
            _ => {}
        }
    }
    // Learned profiles (persisted from provider error enumerations) outrank
    // discovery + seed table while fresh: they come from THIS provider
    // rejecting THIS exact model id at runtime. A stale one yields to
    // discovery and the seed, so a vendor that changed its levels is tried
    // again, and still beats nothing.
    let learned = learned_profile(model, learned_max_age_days);
    if let Some((profile, mw_core::thinking_learned::LearnedFreshness::Fresh)) = &learned {
        return Some(ResolvedThinking {
            profile: profile.clone(),
            source: ThinkingSource::Learned,
        });
    }
    if let Some((profile, source)) = discovered {
        return Some(ResolvedThinking {
            profile: profile.clone(),
            source,
        });
    }
    // The models.dev catalog, above the guess tier.
    let catalog_profile = models_dev_catalog();
    if catalog_over_guess && let Some(profile) = catalog_profile.clone() {
        return Some(ResolvedThinking {
            profile,
            source: ThinkingSource::Catalog,
        });
    }
    if let Some(profile) = known_thinking_profile(model, chatgpt_subscription) {
        return Some(ResolvedThinking {
            profile,
            source: ThinkingSource::Seed,
        });
    }
    // The guess tier is exhausted; the catalog answers last (S6 off).
    if let Some(profile) = learned.map(|(profile, _)| profile) {
        return Some(ResolvedThinking {
            profile,
            source: ThinkingSource::Learned,
        });
    }
    if let Some(profile) = catalog_profile {
        return Some(ResolvedThinking {
            profile,
            source: ThinkingSource::Catalog,
        });
    }
    // C7: the last source, the cited built-in model table (a Messages model
    // such as Claude, or Gemini, has no discovery to speak of). It never
    // outranks an operator map, a learned list, a provider report, a persisted
    // fact or the catalog; it only fills the gap they leave.
    crate::thinking_wire::row_profile(model).map(|profile| ResolvedThinking {
        profile,
        source: ThinkingSource::Kinds,
    })
}

/// Resolve one client binding through the same precedence the forward path
/// uses. The private (ChatGPT) catalog stands in for discovery, as it does in
/// `route.rs`; the models.dev catalog is the ranked source (S5/S6). Keeping
/// the choices here means the Routing page and the request path cannot drift.
///
/// Source rank (design §2): the operator's declaration, the learned levels
/// and the provider's own report outrank the catalog. With
/// `catalog_over_guess` the catalog outranks the curated seed table and the
/// inferred levels — a real catalog beats a guess — and the guess tier is the
/// last source before nothing. Without it the catalog stays the lowest source,
/// as it was before 2026-10-20.
#[allow(clippy::too_many_arguments)]
pub fn client_binding_thinking(
    config_override: Option<&ThinkingOverride>,
    model: &str,
    chatgpt_subscription: bool,
    private_catalog: Option<&ThinkingProfile>,
    live: Option<&ThinkingProfile>,
    stored: Option<&ThinkingProfile>,
    learned_max_age_days: u32,
    catalog_over_guess: bool,
    models_dev_catalog: impl FnOnce() -> Option<ThinkingProfile>,
) -> Option<ResolvedThinking> {
    let discovered = private_catalog
        .map(|profile| (profile, ThinkingSource::Catalog))
        .or_else(|| live.map(|profile| (profile, ThinkingSource::Provider)))
        .or_else(|| stored.map(|profile| (profile, ThinkingSource::Stored)));
    resolve_profile_with_source(
        config_override,
        model,
        chatgpt_subscription,
        discovered,
        learned_max_age_days,
        catalog_over_guess,
        models_dev_catalog,
    )
}

/// The learned profile for a model, with its freshness.
fn learned_profile(
    model: &str,
    learned_max_age_days: u32,
) -> Option<(ThinkingProfile, mw_core::thinking_learned::LearnedFreshness)> {
    mw_core::thinking_learned::global_learned_thinking_store()
        .lookup_with_freshness(
            model,
            learned_max_age_days,
            mw_core::thinking_learned::now_secs(),
        )
        .filter(|(profile, _)| !profile.is_empty())
}

/// The catalog source for one binding: only when the operator allows it
/// (`proxy.models_dev_levels`) and the binding's format has a legal wire
/// form for a level. Anthropic Messages used to be the residual (C8): a level
/// there had no wire form until C7, so the catalog never shaped one. With
/// `proxy.native_thinking_budgets` on, C7 sends a level as
/// `output_config.effort` (or as a thinking budget), so the catalog covers
/// Messages bindings too.
pub fn catalog_profile_for_binding(
    config: &mw_core::config::ModelWardenConfig,
    provider: &mw_core::config::ProviderConfig,
) -> Option<ThinkingProfile> {
    if !catalog_applies(config, provider) {
        return None;
    }
    let provider_id = mw_core::models_dev::provider_id_for(provider)?;
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    catalog_profile(&catalog, &provider_id, provider.model.trim())
}

fn catalog_applies(
    config: &mw_core::config::ModelWardenConfig,
    provider: &mw_core::config::ProviderConfig,
) -> bool {
    if config
        .proxy
        .models_dev_levels
        .covers(provider.format.clone())
    {
        return true;
    }
    // C7 closes C8's Messages residual: once the proxy may send a level on an
    // Anthropic wire (`output_config.effort` or a thinking budget), a catalog
    // level has a wire form there. Without the switch it still does not, and
    // the binding keeps its own sources.
    // `all` is the scope that means "every format"; `openai` stays the
    // narrower opt-in it always was.
    config.proxy.native_thinking_budgets
        && matches!(
            config.proxy.models_dev_levels,
            mw_core::models_dev::ModelsDevLevels::All
        )
        && matches!(provider.format, mw_core::types::ProviderFormat::Anthropic)
}

/// Build the catalog profile for one model. Only the catalog's
/// canonical level names count, never its raw vendor strings, and each maps to
/// a fixed wire token. `off` is left out: its wire form differs by provider, so
/// the catalog never turns reasoning off (an `off` request rounds onto the
/// quote's weakest listed level under the nearest rule). `None` without a dated
/// import, without a usable level, or once an upstream rejected this mapping
/// for the current import.
pub fn catalog_profile(
    catalog: &mw_core::models_dev::Catalog,
    provider_id: &str,
    model: &str,
) -> Option<ThinkingProfile> {
    if catalog.fetched_at.is_empty() {
        return None;
    }
    let entry = catalog
        .providers
        .get(provider_id)?
        .models
        .get(&mw_core::models_dev::catalog_model_key(model))?;
    let mapping = mw_core::thinking::CatalogMapping {
        provider: provider_id.to_string(),
        fetched_at: catalog.fetched_at.clone(),
    };
    if catalog_mapping_is_bad(&mapping, model) {
        return None;
    }
    let supported: std::collections::BTreeMap<_, _> = entry
        .canonical_levels
        .iter()
        .filter_map(|name| ThinkingLevel::parse(name).filter(|level| level.is_canonical_name(name)))
        .filter(|level| *level != ThinkingLevel::Off)
        .map(|level| (level, WireLevel::Str(level.as_str().to_string())))
        .collect();
    if supported.is_empty() {
        return None;
    }
    let mut profile = ThinkingProfile::new(supported);
    profile.catalog = Some(mapping);
    Some(profile)
}

/// The catalog's canonical level names for one binding (C7 classification
/// input). `None` when the catalog has no dated entry for this model.
pub fn catalog_levels_for_binding(
    config: &mw_core::config::ModelWardenConfig,
    provider: &mw_core::config::ProviderConfig,
) -> Option<Vec<String>> {
    if !catalog_applies(config, provider) {
        return None;
    }
    let provider_id = mw_core::models_dev::provider_id_for(provider)?;
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if catalog.fetched_at.is_empty() {
        return None;
    }
    catalog
        .providers
        .get(&provider_id)?
        .models
        .get(&mw_core::models_dev::catalog_model_key(&provider.model))
        .map(|entry| entry.canonical_levels.clone())
}

/// The catalog's output limit for one binding (C7 budget sizing input).
///
/// Availability, not safety: this limit only ever lowers a request's output
/// budget (the clamp), as the last source after discovery and persisted facts;
/// a wrong catalog value can make a request fail or end early, never let one
/// past a check.
pub fn catalog_output_for_binding(
    config: &mw_core::config::ModelWardenConfig,
    provider: &mw_core::config::ProviderConfig,
) -> Option<u64> {
    if !catalog_applies(config, provider) {
        return None;
    }
    let provider_id = mw_core::models_dev::provider_id_for(provider)?;
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    catalog
        .providers
        .get(&provider_id)?
        .models
        .get(&mw_core::models_dev::catalog_model_key(&provider.model))?
        .output
}

/// Catalog mappings an upstream rejected, as (provider, model, import). Keyed
/// by the import, so the next import clears them with no cleanup code.
fn bad_catalog_mappings()
-> &'static std::sync::Mutex<std::collections::HashSet<(String, String, String)>> {
    static MARKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<(String, String, String)>>,
    > = std::sync::OnceLock::new();
    MARKS.get_or_init(Default::default)
}

const MAX_BAD_CATALOG_MAPPINGS: usize = 1024;

/// Stop using a catalog mapping until the next import, after an upstream
/// rejected a request it shaped.
pub(crate) fn mark_catalog_mapping_bad(mapping: &mw_core::thinking::CatalogMapping, model: &str) {
    let mut marks = bad_catalog_mappings()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Marks from an older import can never match again.
    marks.retain(|(_, _, fetched_at)| *fetched_at == mapping.fetched_at);
    if marks.len() < MAX_BAD_CATALOG_MAPPINGS {
        marks.insert((
            mapping.provider.clone(),
            model.to_string(),
            mapping.fetched_at.clone(),
        ));
    }
}

fn catalog_mapping_is_bad(mapping: &mw_core::thinking::CatalogMapping, model: &str) -> bool {
    bad_catalog_mappings()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(&(
            mapping.provider.clone(),
            model.to_string(),
            mapping.fetched_at.clone(),
        ))
}

/// Parse a provider error body for an enumerated supported-values list and
/// resolve it to a canonical [`ThinkingProfile`] (wire = token as given).
///
/// Matches cue phrases (`must be`, `please use`, `supported values`,
/// `valid values`) followed by a comma/`or`-separated list of level tokens.
/// Returns `None` when no enumeration is present or fewer than two tokens
/// parse as canonical levels.
pub fn parse_supported_levels(body: &[u8]) -> Option<ThinkingProfile> {
    use regex::Regex;
    use std::sync::OnceLock;

    static CUE: OnceLock<Regex> = OnceLock::new();
    let cue = CUE.get_or_init(|| {
        Regex::new(r"(?i)(?:must be|please use|supported values(?:\s+are)?|valid values(?:\s+are)?)[:\s]+([^\.]{2,200})")
            .expect("static regex")
    });
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let captured = cue.captures(&text)?.get(1)?;
    let list = captured.as_str();

    // Also treat "always engages in thinking" / "cannot be disabled" cues:
    // the model has NO off slot even if the list omitted saying so.
    let always_thinking = {
        static ALWAYS: OnceLock<Regex> = OnceLock::new();
        ALWAYS.get_or_init(|| {
            Regex::new(r"(?i)(?:always\s+(?:engages in\s+)?thinking|cannot be disabled)")
                .expect("static regex")
        })
    }
    .is_match(&text);

    let mut pairs = Vec::new();
    static WORD: OnceLock<Regex> = OnceLock::new();
    let word_re = WORD.get_or_init(|| Regex::new(r"[a-zA-Z][a-zA-Z0-9_-]*").expect("static regex"));
    // Word-run extraction is immune to JSON-escape sequences and trailing
    // punctuation (braces/quotes/backslashes around tokens).
    for matched in word_re.find_iter(list) {
        let token = matched.as_str();
        if ThinkingLevel::parse(token).is_some() {
            // Every enumerated token maps to itself as its own wire value.
            // `ThinkingProfile::from_pairs` preserves distinct xhigh/max and
            // prefers exact canonical names over aliases such as ultra.
            let wire = token.to_ascii_lowercase();
            pairs.push((token.to_ascii_lowercase(), WireLevel::Str(wire)));
        }
    }
    let mut supported = ThinkingProfile::from_pairs(pairs).supported;
    if always_thinking {
        supported.remove(&ThinkingLevel::Off);
    }
    if supported.len() < 2 {
        return None;
    }
    Some(ThinkingProfile::new(supported))
}

/// Evidence that an unsupported thinking field was stripped and the request
/// retried. Surfaced on the forwarded response so handler loops can log it
/// without any AppState/AuditLogger plumbing into the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripRetryInfo {
    pub provider_entry: String,
    pub model: String,
    /// Canonical spelling(s) removed from the request body.
    pub removed_fields: Vec<String>,
    /// True when the retry ALSO parsed the provider's enumerated supported
    /// values into a persisted learned profile.
    pub profile_learned: bool,
}

/// Effort-field spellings recognized across the engine (pre-peek, matcher,
/// stripping). Single source of truth — extend here only.
pub(crate) const EFFORT_FIELD_TOKENS: [&[u8]; 5] = [
    b"reasoning_effort",
    b"reasoningEffort",
    b"\"effort\"",
    b"reasoning value",
    b"reasoning level",
];

/// Conservative attribution matcher: did this upstream rejection provably
/// name a thinking parameter?
///
/// Requires ALL of:
/// - HTTP 400
/// - the body names one of our effort spellings (`reasoning_effort`,
///   `reasoningEffort`, `"effort"` as a JSON key)
/// - the body carries at least one rejection cue (`unknown`, `unrecognized`,
///   `unsupported`, `unexpected`, `not supported`, `invalid value`,
///   `additional propert`)
///
/// Both "field unsupported" and "value invalid" bodies qualify. Anything
/// else returns false so unrelated failures pass through untouched.
pub fn should_strip_retry_thinking_field(status: u16, body: &[u8]) -> bool {
    if status != 400 {
        return false;
    }
    const CUES: [&str; 8] = [
        "unknown",
        "unrecognized",
        "unsupported",
        "unexpected",
        "not supported",
        "invalid value",
        "invalid reasoning value",
        "additional propert",
    ];
    // Bound the scan window: rejection bodies are small.
    let window = &body[..body.len().min(64 * 1024)];
    let lowered: Vec<u8> = window.to_ascii_lowercase();
    let names_field = EFFORT_FIELD_TOKENS.iter().any(|token| {
        lowered
            .windows(token.len())
            .any(|candidate| candidate == *token)
    });
    if !names_field {
        return false;
    }
    let haystack = String::from_utf8_lossy(&lowered);
    CUES.iter().any(|cue| haystack.contains(cue))
}

/// Remove every effort-field spelling from a request body object.
/// Returns the canonical names actually removed.
pub fn strip_effort_fields(object: &mut serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut removed = Vec::new();
    for key in ["reasoning_effort", "reasoningEffort"] {
        if object.remove(key).is_some() {
            removed.push(key.to_string());
        }
    }
    if let Some(reasoning) = object.get_mut("reasoning").and_then(|v| v.as_object_mut())
        && reasoning.remove("effort").is_some()
    {
        removed.push("reasoning.effort".to_string());
    }
    if object
        .get("reasoning")
        .and_then(serde_json::Value::as_object)
        .is_some_and(serde_json::Map::is_empty)
    {
        object.remove("reasoning");
    }
    removed
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use mw_core::thinking::resolve as resolve_level;
    use serde_json::json;

    #[test]
    fn seed_table_rows_have_citations() {
        assert!(ROW_CITATIONS.len() >= 5, "seed table lost rows");
        for (model, citation) in ROW_CITATIONS {
            assert!(!model.trim().is_empty(), "row with empty model");
            assert!(
                citation.contains("crates/") || citation.contains("fixture"),
                "citation for {model} must point at repo evidence: {citation}"
            );
        }
    }

    #[test]
    fn max_capable_models_keep_max_distinct_and_round_xhigh_up() {
        for model in ["glm-5.2", "deepseek-v4-pro"] {
            let profile = known_thinking_profile(model, false).expect("known row");
            let (applied, xhigh_wire) =
                resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh resolves");
            assert_eq!(applied, ThinkingLevel::Max, "{model}");
            assert_eq!(xhigh_wire, WireLevel::Str("max".into()), "{model}");
            let (applied, max_wire) =
                resolve_level(ThinkingLevel::Max, &profile).expect("max resolves");
            assert_eq!(applied, ThinkingLevel::Max, "{model}");
            assert_eq!(max_wire, WireLevel::Str("max".into()), "{model}");
        }
    }

    #[test]
    fn non_max_models_clamp_xhigh_and_max_to_high() {
        for model in ["kimi-k2.7-code", "mimo-v2.5-pro"] {
            let profile = known_thinking_profile(model, false).expect("known row");
            for desired in [ThinkingLevel::XHigh, ThinkingLevel::Max] {
                let (_, wire) = resolve_level(desired, &profile).expect("clamp lands below");
                assert_eq!(wire, WireLevel::Str("high".into()), "{model}");
            }
        }
    }

    #[test]
    fn passthrough_levels_keep_standard_wires() {
        let profile = known_thinking_profile("glm-5.2", false).expect("known row");
        for desired in [
            ThinkingLevel::Low,
            ThinkingLevel::Medium,
            ThinkingLevel::High,
        ] {
            let (level, wire) = resolve_level(desired, &profile).expect("resolves");
            assert_eq!(level, desired);
            assert_eq!(wire, WireLevel::Str(desired.as_str().into()));
        }
    }

    #[test]
    fn chatgpt_subscription_row_uses_none_low_medium_high_xhigh_max() {
        let profile = known_thinking_profile("whatever-slug", true).expect("sub row");
        const WIRES: [(&str, &str); 5] = [
            ("off", "none"),
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("xhigh", "xhigh"),
        ];
        for (name, expected_wire) in WIRES {
            let level = ThinkingLevel::parse(name).expect("canonical name");
            let (resolved, wire) = resolve_level(level, &profile).expect("full row");
            assert_eq!(resolved, level);
            assert_eq!(wire, WireLevel::Str(expected_wire.into()));
        }
        let (resolved, wire) = resolve_level(ThinkingLevel::Max, &profile).expect("max resolves");
        assert_eq!(resolved, ThinkingLevel::Max);
        assert_eq!(wire, WireLevel::Str("max".into()));
    }

    #[test]
    fn unknown_model_has_no_known_profile() {
        assert!(known_thinking_profile("totally-unknown", false).is_none());
    }

    #[test]
    fn ollama_kimi_k3_row_maps_distinct_max_and_off_to_none() {
        let profile = known_thinking_profile("kimi-k3", false).expect("known row");
        let (_, xhigh_wire) = resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh");
        assert_eq!(xhigh_wire, WireLevel::Str("max".into()));
        let (max_level, max_wire) = resolve_level(ThinkingLevel::Max, &profile).expect("max");
        assert_eq!(max_level, ThinkingLevel::Max);
        assert_eq!(max_wire, WireLevel::Str("max".into()));
        let (_, off_wire) = resolve_level(ThinkingLevel::Off, &profile).expect("off");
        assert_eq!(off_wire, WireLevel::Str("none".into()));
    }

    #[test]
    fn discovered_limit_variants_fold_through_synonyms() {
        let limit: ModelLimitConfig = serde_json::from_value(json!({
            "context": 400000,
            "output": 0,
            "reasoning": true,
            "options": {"reasoning_effort": "high"},
            "variants": {
                "low": {"reasoning_effort": "low"},
                "high": {"reasoning_effort": "high"},
                "xhigh": {"reasoning_effort": "xhigh"},
                "max": {"reasoning_effort": "max"},
                "ultra": {"reasoning_effort": "ultra"}
            }
        }))
        .expect("limit parses");

        let profile = profile_from_discovered_limit(&limit).expect("profile");
        let (_, xhigh_wire) = resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh");
        assert_eq!(xhigh_wire, WireLevel::Str("xhigh".into()));
        let (_, max_wire) = resolve_level(ThinkingLevel::Max, &profile).expect("max");
        assert_eq!(max_wire, WireLevel::Str("max".into()));
        assert!(profile.supports(ThinkingLevel::Low));
    }

    #[test]
    fn discovered_limit_without_reasoning_is_none() {
        let limit: ModelLimitConfig = serde_json::from_value(json!({
            "context": 1000,
            "output": 0,
            "reasoning": false
        }))
        .expect("limit parses");
        assert!(profile_from_discovered_limit(&limit).is_none());
    }

    #[test]
    fn precedence_config_beats_discovery_beats_table() {
        let override_: ThinkingOverride =
            serde_json::from_value(json!({"medium": "custom"})).expect("override");
        let discovered: ModelLimitConfig = serde_json::from_value(json!({
            "context": 1, "output": 0, "reasoning": true,
            "variants": {"low": {"reasoning_effort": "low"}}
        }))
        .expect("limit");

        // Config wins even against discovery + known model.
        let profile =
            profile_for_provider(Some(&override_), "glm-5.2", false, Some(&discovered), 30)
                .expect("config profile");
        assert_eq!(profile.supported.len(), 1);
        assert!(profile.supports(ThinkingLevel::Medium));

        // No override: discovery beats known table.
        let profile = profile_for_provider(None, "glm-5.2", false, Some(&discovered), 30)
            .expect("discovery profile");
        assert_eq!(profile.supported.len(), 1);
        assert!(profile.supports(ThinkingLevel::Low));

        // Neither override nor discovery: known table.
        let profile = profile_for_provider(None, "glm-5.2", false, None, 30).expect("table");
        assert!(profile.supports(ThinkingLevel::Max));
        let (resolved, wire) =
            resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh rounds up");
        assert_eq!(resolved, ThinkingLevel::Max);
        assert_eq!(wire, WireLevel::Str("max".into()));
    }

    #[test]
    fn learned_profile_beats_discovery_but_not_config() {
        use mw_core::thinking_learned::global_learned_thinking_store;
        global_learned_thinking_store().learn(
            "precedence-model",
            ThinkingProfile::from_pairs([("low", WireLevel::Str("only-learned".into()))]),
        );
        let discovered: ModelLimitConfig = serde_json::from_value(json!({
            "context": 1, "output": 0, "reasoning": true,
            "variants": {"high": {"reasoning_effort": "high"}}
        }))
        .expect("limit");

        // Learned beats discovery.
        let profile = profile_for_provider(None, "precedence-model", false, Some(&discovered), 30)
            .expect("learned wins");
        assert!(profile.supports(ThinkingLevel::Low));

        // …but a config override still wins over learned.
        let override_: ThinkingOverride =
            serde_json::from_value(json!({"medium": "config-wire"})).expect("override");
        let profile = profile_for_provider(
            Some(&override_),
            "precedence-model",
            false,
            Some(&discovered),
            30,
        )
        .expect("config wins");
        assert_eq!(profile.supported.len(), 1);
        assert!(profile.supports(ThinkingLevel::Medium));
    }

    #[test]
    fn parse_supported_levels_handles_ollama_and_always_thinking_bodies() {
        // Live-captured ollama kimi-k3 rejection (2026-08-26).
        let body = br#"{"error":{"message":"invalid reasoning value: 'xhigh' (must be \"high\", \"medium\", \"low\", \"max\", or \"none\")"}}"#;
        let profile = parse_supported_levels(body).expect("parses");
        for level in [
            ThinkingLevel::Off,
            ThinkingLevel::Low,
            ThinkingLevel::Medium,
            ThinkingLevel::High,
        ] {
            assert!(profile.supports(level), "{level:?} missing");
        }
        // A distinct max slot is learned; xhigh rounds up to it.
        let (_, wire) = resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh");
        assert_eq!(wire, WireLevel::Str("max".into()));
        let (_, max_wire) = resolve_level(ThinkingLevel::Max, &profile).expect("max");
        assert_eq!(max_wire, WireLevel::Str("max".into()));

        // Live-captured opencode glm-5.3-flash rejection: always-thinking,
        // vocabulary low/high/max only.
        let body = br#"{"error":{"message":"Error from provider (Console Go): Upstream request failed: [1210] This model always engages in thinking and cannot be disabled; please use low, high, or max"}}"#;
        let profile = parse_supported_levels(body).expect("parses");
        assert!(
            !profile.supports(ThinkingLevel::Off),
            "always-thinking: no off"
        );
        assert!(!profile.supports(ThinkingLevel::Medium), "no medium listed");
        let (_, wire) = resolve_level(ThinkingLevel::XHigh, &profile).expect("xhigh");
        assert_eq!(wire, WireLevel::Str("max".into()));
        // off requested rounds up to low.
        let (_, off_wire) = resolve_level(ThinkingLevel::Off, &profile).expect("off");
        assert_eq!(off_wire, WireLevel::Str("low".into()));
    }

    #[test]
    fn parser_rejects_prose_without_enumeration() {
        assert!(parse_supported_levels(b"Internal server error, try later").is_none());
        assert!(parse_supported_levels(b"reasoning unavailable in this region").is_none());
    }

    /// I042.2: a stale learned profile yields to discovery and the seed table
    /// but still beats nothing; 0 days keeps it in front.
    #[test]
    fn stale_learned_profile_falls_back_to_discovery_and_seed() {
        use mw_core::thinking_learned::{global_learned_thinking_store, now_secs};
        let forty_days_ago = now_secs() - 40 * 86_400;
        let learned =
            || ThinkingProfile::from_pairs([("low", WireLevel::Str("stale-learned".into()))]);
        // glm-5.2 is in the seed table.
        global_learned_thinking_store().learn_at("glm-5.2-decay-seeded", learned(), forty_days_ago);
        global_learned_thinking_store().learn_at("glm-5.2", learned(), forty_days_ago);
        let profile = profile_for_provider(None, "glm-5.2", false, None, 30).expect("seed");
        assert!(
            profile.supports(ThinkingLevel::Max),
            "the seed wins over a stale learned profile"
        );
        let profile = profile_for_provider(None, "glm-5.2", false, None, 0).expect("learned");
        assert_eq!(
            profile.supported.len(),
            1,
            "0 days keeps the learned profile in front"
        );
        let discovered: ModelLimitConfig = serde_json::from_value(json!({
            "context": 1, "output": 0, "reasoning": true,
            "variants": {"high": {"reasoning_effort": "high"}}
        }))
        .expect("limit");
        global_learned_thinking_store().learn_at("decay-unknown-model", learned(), forty_days_ago);
        let profile =
            profile_for_provider(None, "decay-unknown-model", false, Some(&discovered), 30)
                .expect("discovery");
        assert!(profile.supports(ThinkingLevel::High) && !profile.supports(ThinkingLevel::Low));
        let profile = profile_for_provider(None, "decay-unknown-model", false, None, 30)
            .expect("stale learned beats nothing");
        assert!(profile.supports(ThinkingLevel::Low));
        // A fresh one still wins over the seed.
        global_learned_thinking_store().learn("glm-5.2", learned());
        let profile =
            profile_for_provider(None, "glm-5.2", false, None, 30).expect("fresh learned");
        assert_eq!(profile.supported.len(), 1);
    }

    #[test]
    fn empty_or_invalid_override_falls_through() {
        let empty: ThinkingOverride = serde_json::from_value(json!({})).expect("empty override");
        let bad: ThinkingOverride =
            serde_json::from_value(json!({"bogus": "x"})).expect("bad override");
        let discovered: ModelLimitConfig = serde_json::from_value(json!({
            "context": 1, "output": 0, "reasoning": true,
            "variants": {"low": {"reasoning_effort": "low"}}
        }))
        .expect("limit");
        assert!(profile_for_provider(Some(&empty), "unknown-model", false, None, 30).is_none());
        // Invalid override cannot validate to a profile → falls to next source.
        let profile =
            profile_for_provider(Some(&bad), "unknown-model", false, Some(&discovered), 30)
                .expect("falls through to discovery");
        assert!(profile.supports(ThinkingLevel::Low));
    }

    #[test]
    fn matcher_hits_openai_unrecognized_argument_body() {
        let body = br#"{"error":{"type":"invalid_request_error","message":"Unrecognized request argument supplied: reasoning_effort"}}"#;
        assert!(should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_hits_gemini_unknown_name_body() {
        let body = br#"{"error":{"code":400,"message":"Invalid JSON payload received. Unknown name \"reasoning_effort\": Cannot bind field"}}"#;
        assert!(should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_hits_invalid_value_body_naming_field() {
        let body = br#"{"error":{"message":"Invalid value: 'turbo'. Supported values for reasoning_effort are: low, medium, high."}}"#;
        assert!(should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_ignores_generic_400() {
        let body = br#"{"error":{"message":"'messages' is a required property"}}"#;
        assert!(!should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_ignores_reasoning_prose_without_effort_token() {
        // Mentions reasoning but never an effort field token.
        let body = br#"{"error":{"message":"reasoning unavailable in this region"}}"#;
        assert!(!should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_hits_invalid_reasoning_value_family() {
        // Live-captured schema from an ollama.com 400 (2026-08-26).
        let body = br#"{"error":{"message":"invalid reasoning value: 'xhigh' (must be \"high\", \"medium\", \"low\", \"max\", or \"none\") (ref: abc)","type":"invalid_request_error"}}"#;
        assert!(should_strip_retry_thinking_field(400, body));
    }

    #[test]
    fn matcher_requires_400_status() {
        let body = br#"Unrecognized request argument supplied: reasoning_effort"#;
        assert!(!should_strip_retry_thinking_field(500, body));
        assert!(!should_strip_retry_thinking_field(429, body));
    }

    #[test]
    fn strip_removes_all_spellings_and_empty_parent() {
        let mut object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(json!({
                "model": "m",
                "reasoning_effort": "medium",
                "reasoningEffort": "medium",
                "reasoning": {"effort": "high", "summary": "auto"}
            }))
            .unwrap();
        let removed = strip_effort_fields(&mut object);
        assert_eq!(
            removed,
            vec![
                "reasoning_effort".to_string(),
                "reasoningEffort".to_string(),
                "reasoning.effort".to_string()
            ]
        );
        assert!(
            object.get("reasoning").is_some(),
            "summary keeps parent alive"
        );
        assert!(object.get("reasoning_effort").is_none());

        let mut object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(json!({
                "model": "m",
                "reasoning": {"effort": "high"}
            }))
            .unwrap();
        strip_effort_fields(&mut object);
        assert!(object.get("reasoning").is_none(), "empty parent must go");
    }

    // ---- I042.4: catalog effort mapping ----

    /// Shared by every test that marks a mapping bad: a mark drops marks from
    /// other imports, so concurrent tests must agree on the import stamp.
    pub(crate) const TEST_CATALOG_IMPORT: &str = "2026-10-19T00:00:00Z";

    pub(crate) fn catalog_with(
        provider: &str,
        model: &str,
        levels: &[&str],
        fetched_at: &str,
    ) -> mw_core::models_dev::Catalog {
        let mut catalog = mw_core::models_dev::Catalog::empty();
        catalog.fetched_at = fetched_at.into();
        let entry = mw_core::models_dev::ModelEntry {
            // Raw vendor strings must never reach a request.
            efforts: vec!["VENDOR-RAW-EFFORT".into()],
            canonical_levels: levels.iter().map(|level| level.to_string()).collect(),
            reasoning_capable: true,
            ..Default::default()
        };
        catalog
            .providers
            .entry(provider.into())
            .or_default()
            .models
            .insert(model.into(), entry);
        catalog
    }

    #[test]
    fn catalog_profile_maps_canonical_levels_to_fixed_wire_tokens() {
        let catalog = catalog_with(
            "example",
            "gap-model",
            &["low", "high", "max"],
            TEST_CATALOG_IMPORT,
        );
        let profile = catalog_profile(&catalog, "example", "gap-model").expect("profile");
        assert_eq!(
            profile.supported.keys().copied().collect::<Vec<_>>(),
            [ThinkingLevel::Low, ThinkingLevel::High, ThinkingLevel::Max]
        );
        for (level, wire) in &profile.supported {
            assert_eq!(wire, &WireLevel::Str(level.as_str().to_string()));
        }
        assert_eq!(
            profile.catalog,
            Some(mw_core::thinking::CatalogMapping {
                provider: "example".into(),
                fetched_at: TEST_CATALOG_IMPORT.into(),
            })
        );
        assert!(catalog_profile(&catalog, "example", "other-model").is_none());
        assert!(catalog_profile(&catalog, "other-provider", "gap-model").is_none());
    }

    /// A Gemini binding saved with Google's `models/` prefix finds the
    /// catalog's bare id, case and surrounding space aside (route `mini`).
    #[test]
    fn catalog_profile_finds_a_gemini_model_saved_with_the_listing_prefix() {
        let catalog = catalog_with(
            "google",
            "gemini-3.8-flash",
            &["low", "medium", "high"],
            TEST_CATALOG_IMPORT,
        );
        for model in [
            "models/gemini-3.8-flash",
            "gemini-3.8-flash",
            "Gemini-3.8-Flash",
        ] {
            assert!(
                catalog_profile(&catalog, "google", model).is_some(),
                "{model}"
            );
        }
        assert!(catalog_profile(&catalog, "google", "models/models/gemini-3.8-flash").is_none());
    }

    /// Poisoned entries: unknown strings, numbers shaped like budgets, aliases
    /// instead of canonical names, and `off` give no mapping. A clean entry
    /// resolves like every other source: the owner's nearest rule (2026-10-20,
    /// S9) supersedes I042.4's "the catalog never raises".
    #[test]
    fn catalog_profile_ignores_poisoned_entries_and_rounds_like_every_source() {
        for levels in [
            &["turbo", "think-harder"][..],
            &["32768", "1000000000"][..],
            &["minimal", "ultra", "none"][..],
            &["off"][..],
            &[][..],
        ] {
            let catalog = catalog_with("example", "poisoned", levels, TEST_CATALOG_IMPORT);
            assert!(
                catalog_profile(&catalog, "example", "poisoned").is_none(),
                "{levels:?} must not map"
            );
        }
        let undated = catalog_with("example", "undated", &["low"], "");
        assert!(catalog_profile(&undated, "example", "undated").is_none());

        let catalog = catalog_with("example", "raise-attempt", &["xhigh"], TEST_CATALOG_IMPORT);
        let profile = catalog_profile(&catalog, "example", "raise-attempt").expect("profile");
        // One level only: everything lands on it, exactly as a learned or
        // seeded single-level profile would.
        for client in [
            ThinkingLevel::Off,
            ThinkingLevel::Low,
            ThinkingLevel::Medium,
            ThinkingLevel::High,
            ThinkingLevel::XHigh,
            ThinkingLevel::Max,
        ] {
            assert_eq!(
                resolve_level(client, &profile),
                Some((ThinkingLevel::XHigh, WireLevel::Str("xhigh".into()))),
                "{client:?} rounds to the only listed level"
            );
        }
    }

    #[test]
    fn rejected_catalog_mapping_is_skipped_until_the_next_import() {
        let catalog = catalog_with(
            "example",
            "rejected-model",
            &["low", "medium"],
            TEST_CATALOG_IMPORT,
        );
        let profile = catalog_profile(&catalog, "example", "rejected-model").expect("profile");
        mark_catalog_mapping_bad(profile.catalog.as_ref().unwrap(), "rejected-model");
        assert!(catalog_profile(&catalog, "example", "rejected-model").is_none());
        let next = catalog_with(
            "example",
            "rejected-model",
            &["low", "medium"],
            "2026-10-20T00:00:00Z",
        );
        assert!(catalog_profile(&next, "example", "rejected-model").is_some());
    }

    /// Precedence with `catalog_over_guess` on: override > fresh learned
    /// > discovered > catalog > seed > stale learned > pass-through.
    ///
    /// The catalog outranks the curated seed table and the inferred levels
    /// (a real catalog beats a guess), while the operator's declaration, the
    /// learned levels and the provider's own report outrank it.
    #[test]
    fn client_chain_puts_the_catalog_above_the_guess_tier() {
        use mw_core::thinking_learned::{global_learned_thinking_store, now_secs};
        use std::cell::Cell;
        // The catalog knows "m" only, as the real lookup does: the closure is
        // built per model, mirroring `catalog_profile_for_binding`, which
        // looks up the binding's OWN model.
        let calls = Cell::new(0);
        // The catalog knows "m" and "chain-unknown", as the real lookup does:
        // the closure is given the model being resolved and answers only for
        // a model it knows.
        let catalog = {
            let calls = &calls;
            move |model: &str| {
                calls.set(calls.get() + 1);
                if model != "m" && model != "chain-unknown" {
                    return None;
                }
                catalog_profile(
                    &catalog_with("example", model, &["low"], TEST_CATALOG_IMPORT),
                    "example",
                    model,
                )
            }
        };
        // The catalog-marked profile (the models.dev catalog records the
        // import it came from) is not the same thing as the SOURCE: the
        // source says which tier answered.
        let is_catalog = |resolved: &Option<ResolvedThinking>| {
            resolved
                .as_ref()
                .is_some_and(|resolved| resolved.profile.catalog.is_some())
        };

        // The chain is the one behind the request path and the Routing
        // snapshot, and it returns the SOURCE as well: the source the view
        // shows is the source the request path used.
        // The catalog closure is bound to the binding's OWN model, as the
        // real lookup is: a catalog that does not know the model answers
        // nothing for it.
        let resolve = |config_override: Option<&ThinkingOverride>,
                       model: &str,
                       private_catalog: Option<&ThinkingProfile>,
                       live: Option<&ThinkingProfile>,
                       stored: Option<&ThinkingProfile>,
                       catalog_over_guess: bool,
                       catalog: &dyn Fn(&str) -> Option<ThinkingProfile>| {
            client_binding_thinking(
                config_override,
                model,
                false,
                private_catalog,
                live,
                stored,
                30,
                catalog_over_guess,
                || catalog(model),
            )
        };
        let source_of =
            |resolved: &Option<ResolvedThinking>| resolved.as_ref().map(|resolved| resolved.source);

        let override_: ThinkingOverride =
            serde_json::from_value(json!({"medium": "config-wire"})).expect("override");
        let chosen = resolve(
            Some(&override_),
            "chain-unknown",
            None,
            None,
            None,
            true,
            &catalog,
        );
        assert!(!is_catalog(&chosen));
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Operator));
        assert!(
            chosen.unwrap().profile.supports(ThinkingLevel::Medium),
            "the operator's declaration wins"
        );

        global_learned_thinking_store().learn(
            "chain-fresh-learned",
            ThinkingProfile::from_pairs([("high", WireLevel::Str("high".into()))]),
        );
        let chosen = resolve(
            None,
            "chain-fresh-learned",
            None,
            None,
            None,
            true,
            &catalog,
        );
        assert!(!is_catalog(&chosen));
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Learned));
        assert!(chosen.unwrap().profile.supports(ThinkingLevel::High));

        let discovered = ThinkingProfile::from_pairs([("xhigh", WireLevel::Str("xhigh".into()))]);
        let chosen = resolve(
            None,
            "chain-unknown",
            None,
            Some(&discovered),
            None,
            true,
            &catalog,
        );
        assert!(!is_catalog(&chosen));
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Provider));
        assert!(chosen.unwrap().profile.supports(ThinkingLevel::XHigh));

        // A persisted provider report (C5) is a provider report: it outranks
        // the catalog too.
        let chosen = resolve(
            None,
            "chain-unknown",
            None,
            None,
            Some(&discovered),
            true,
            &catalog,
        );
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Stored));

        // The seed tier still fills a model the catalog does not know: the
        // catalog closure only has "m".
        let chosen = resolve(None, "glm-5.2", None, None, None, true, &catalog);
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Seed));
        assert!(chosen.unwrap().profile.supports(ThinkingLevel::Max));
        // But when the catalog DOES know the seed model, the catalog wins.
        let catalog_seed = |_model: &str| {
            catalog_profile(
                &catalog_with("example", "glm-5.2", &["low"], TEST_CATALOG_IMPORT),
                "example",
                "glm-5.2",
            )
        };
        let chosen = resolve(None, "glm-5.2", None, None, None, true, &catalog_seed);
        assert_eq!(
            source_of(&chosen),
            Some(ThinkingSource::Catalog),
            "a catalog that knows the model outranks the seed table"
        );
        assert!(chosen.unwrap().profile.supports(ThinkingLevel::Low));

        global_learned_thinking_store().learn_at(
            "chain-stale-learned",
            ThinkingProfile::from_pairs([("medium", WireLevel::Str("medium".into()))]),
            now_secs() - 40 * 86_400,
        );
        let chosen = resolve(
            None,
            "chain-stale-learned",
            None,
            None,
            None,
            true,
            &catalog,
        );
        assert!(!is_catalog(&chosen));
        assert!(chosen.unwrap().profile.supports(ThinkingLevel::Medium));
        // S6: the catalog is consulted only AFTER the operator's declaration,
        // the learned levels and the provider's own report. It runs before the
        // guess tier (the seed table and a stale learned profile), so a
        // catalog that knows the model wins over them.
        assert_eq!(
            calls.get(),
            2,
            "the catalog runs only once the provider-sourced levels failed to resolve"
        );

        let chosen = resolve(None, "chain-unknown", None, None, None, true, &catalog);
        assert!(is_catalog(&chosen));
        assert_eq!(source_of(&chosen), Some(ThinkingSource::Catalog));
        assert_eq!(calls.get(), 3);
        assert!(
            resolve(None, "chain-unknown", None, None, None, true, &|_| None).is_none(),
            "nothing anywhere passes through"
        );
    }

    /// S5: `models_dev_levels` decides which formats the catalog may shape.
    /// `off` never; `openai` only the OpenAI-style ones; `all` every format
    /// except Anthropic Messages bindings, whose levels have no wire form
    /// until the budget work lands (C6/C7).
    #[test]
    /// C8's residual, closed by C7: a catalog level has a wire form on an
    /// Anthropic Messages binding once `native_thinking_budgets` is on. With
    /// the switch off (the shipped default) the residual stays.
    fn catalog_levels_cover_messages_only_with_native_thinking_budgets() {
        use mw_core::models_dev::ModelsDevLevels;
        use mw_core::types::ProviderFormat;
        let mut config = mw_core::config::ModelWardenConfig::default_valid();
        let mut provider = mw_core::config::ProviderConfig {
            model: "gap-model".into(),
            format: ProviderFormat::OpenAI,
            ..Default::default()
        };
        // `off`: never.
        config.proxy.models_dev_levels = ModelsDevLevels::Off;
        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Anthropic,
            ProviderFormat::Gemini,
            ProviderFormat::Bedrock,
            ProviderFormat::Ollama,
            ProviderFormat::Mcp,
        ] {
            provider.format = format.clone();
            assert!(!catalog_applies(&config, &provider), "off: {format:?}");
        }
        // `openai`: the OpenAI-style formats only.
        config.proxy.models_dev_levels = ModelsDevLevels::OpenAi;
        provider.format = ProviderFormat::OpenAI;
        assert!(catalog_applies(&config, &provider));
        provider.format = ProviderFormat::OpenAIResponses;
        assert!(catalog_applies(&config, &provider));
        for format in [
            ProviderFormat::Anthropic,
            ProviderFormat::Gemini,
            ProviderFormat::Bedrock,
            ProviderFormat::Ollama,
            ProviderFormat::Mcp,
        ] {
            provider.format = format.clone();
            assert!(!catalog_applies(&config, &provider), "openai: {format:?}");
        }
        // `all`: every format except Anthropic Messages bindings.
        config.proxy.models_dev_levels = ModelsDevLevels::All;
        for format in [
            ProviderFormat::OpenAI,
            ProviderFormat::OpenAIResponses,
            ProviderFormat::Gemini,
            ProviderFormat::Bedrock,
            ProviderFormat::Ollama,
            ProviderFormat::Mcp,
        ] {
            provider.format = format.clone();
            assert!(catalog_applies(&config, &provider), "all: {format:?}");
        }
        // The residual, while the switch is off: an Anthropic Messages binding
        // has no wire form for a catalog level yet.
        provider.format = ProviderFormat::Anthropic;
        assert!(
            !catalog_applies(&config, &provider),
            "Anthropic Messages bindings keep their own sources until budgets exist"
        );

        // C7: with native budgets on, `all` covers Messages too (the level is
        // sent as output_config.effort or as a thinking budget).
        config.proxy.native_thinking_budgets = true;
        assert!(
            catalog_applies(&config, &provider),
            "with native_thinking_budgets on, a catalog level has a Messages wire form"
        );
        // `openai` still means OpenAI-style only, and `off` still means never.
        config.proxy.models_dev_levels = ModelsDevLevels::OpenAi;
        assert!(
            !catalog_applies(&config, &provider),
            "openai stays OpenAI-only"
        );
        config.proxy.models_dev_levels = ModelsDevLevels::Off;
        assert!(!catalog_applies(&config, &provider), "off stays off");
    }

    /// S5 back-compat: the old boolean `models_dev_effort_mapping: true`
    /// loads as `openai`, `false` as `off`.
    #[test]
    fn old_boolean_maps_to_openai() {
        use mw_core::config::ModelWardenConfig;
        // A configuration document that carries only the legacy boolean, on
        // top of a valid default.
        let load = |proxy: serde_json::Value| -> ModelWardenConfig {
            let mut document =
                serde_json::to_value(ModelWardenConfig::default_valid()).expect("default config");
            document["proxy"] = proxy;
            serde_json::from_value(document).expect("config loads")
        };
        let old_true = load(json!({"models_dev_effort_mapping": true}));
        assert_eq!(
            old_true.proxy.models_dev_levels,
            mw_core::models_dev::ModelsDevLevels::OpenAi,
            "the old boolean true means openai"
        );
        let old_false = load(json!({"models_dev_effort_mapping": false}));
        assert_eq!(
            old_false.proxy.models_dev_levels,
            mw_core::models_dev::ModelsDevLevels::Off,
            "the old boolean false means off"
        );
        // The new names load as themselves.
        for (name, expected) in [
            ("off", mw_core::models_dev::ModelsDevLevels::Off),
            ("openai", mw_core::models_dev::ModelsDevLevels::OpenAi),
            ("all", mw_core::models_dev::ModelsDevLevels::All),
        ] {
            let config = load(json!({"models_dev_levels": name}));
            assert_eq!(config.proxy.models_dev_levels, expected, "{name}");
        }
    }

    /// C7: the built-in model table is the last source in the one chain, and
    /// the Routing view sees it as `ThinkingSource::Kinds`. Everything else
    /// outranks it, and it is what gives a Messages model (Claude, Gemini) the
    /// levels its wire takes when no other source knows them.
    #[test]
    fn built_in_model_table_is_the_last_source_and_reports_kinds() {
        let none = || None;
        let resolve = |model: &str| {
            client_binding_thinking(None, model, false, None, None, None, 30, true, none)
        };
        let chosen = resolve("claude-opus-4-6").expect("the table knows this model");
        assert_eq!(chosen.source, ThinkingSource::Kinds);
        assert!(chosen.profile.supports(ThinkingLevel::High));
        assert!(
            !chosen.profile.supports(ThinkingLevel::XHigh),
            "Opus 4.6 has no xhigh; C1 rounds an xhigh request to max"
        );

        // A model the table does not name stays unknown.
        assert!(resolve("fixture-not-a-model").is_none());

        // An operator map still outranks the table.
        let operator: ThinkingOverride =
            serde_json::from_value(json!({"medium": "operator-wire"})).expect("override");
        let chosen = client_binding_thinking(
            Some(&operator),
            "claude-opus-4-6",
            false,
            None,
            None,
            None,
            30,
            true,
            none,
        )
        .expect("resolved");
        assert_eq!(chosen.source, ThinkingSource::Operator);

        // A provider report outranks the table too.
        let report = ThinkingProfile::from_pairs([("low", WireLevel::Str("reported".into()))]);
        let chosen = client_binding_thinking(
            None,
            "claude-opus-4-6",
            false,
            None,
            Some(&report),
            None,
            30,
            true,
            none,
        )
        .expect("resolved");
        assert_eq!(chosen.source, ThinkingSource::Provider);
        assert_eq!(chosen.profile.supported.len(), 1);
    }

    /// S6: with `catalog_over_guess` the catalog outranks the curated seed
    /// table; without it the seed wins and the catalog stays the lowest
    /// source.
    ///
    /// The seed model is one no other test learns for, so the global learned
    /// store cannot make this test flaky.
    #[test]
    fn a_catalog_beats_the_seed_table_only_when_catalog_over_guess_is_on() {
        let catalog = || {
            catalog_profile(
                &catalog_with("example", "kimi-k2.7-code", &["low"], TEST_CATALOG_IMPORT),
                "example",
                "kimi-k2.7-code",
            )
        };
        // The seed table knows kimi-k2.7-code (levels up to high).
        let seed = client_binding_thinking(
            None,
            "kimi-k2.7-code",
            false,
            None,
            None,
            None,
            30,
            false,
            || None,
        )
        .expect("seed profile");
        assert_eq!(seed.source, ThinkingSource::Seed);
        assert!(seed.profile.supports(ThinkingLevel::High));
        // Without the switch the seed wins.
        let without = client_binding_thinking(
            None,
            "kimi-k2.7-code",
            false,
            None,
            None,
            None,
            30,
            false,
            catalog,
        )
        .expect("a profile");
        assert_eq!(
            without.source,
            ThinkingSource::Seed,
            "without catalog_over_guess the seed table comes first"
        );
        assert!(without.profile.supports(ThinkingLevel::High));
        // With the switch the catalog wins.
        let with = client_binding_thinking(
            None,
            "kimi-k2.7-code",
            false,
            None,
            None,
            None,
            30,
            true,
            catalog,
        )
        .expect("a profile");
        assert_eq!(
            with.source,
            ThinkingSource::Catalog,
            "with catalog_over_guess the catalog outranks the seed table"
        );
        assert!(with.profile.catalog.is_some());
        assert!(with.profile.supports(ThinkingLevel::Low));
    }

    /// S6: the operator's declaration and the provider's own report still
    /// outrank the catalog, whatever the switch says.
    #[test]
    fn an_operator_declaration_beats_the_catalog() {
        let catalog = || {
            catalog_profile(
                &catalog_with("example", "declared-model", &["low"], TEST_CATALOG_IMPORT),
                "example",
                "declared-model",
            )
        };
        let override_: ThinkingOverride =
            serde_json::from_value(json!({"medium": "config-wire"})).expect("override");
        let chosen = client_binding_thinking(
            Some(&override_),
            "declared-model",
            false,
            None,
            None,
            None,
            30,
            true,
            catalog,
        )
        .expect("a profile");
        assert_eq!(
            chosen.source,
            ThinkingSource::Operator,
            "the operator's declaration outranks the catalog"
        );
        assert!(chosen.profile.supports(ThinkingLevel::Medium));
        // A provider report outranks it too.
        let discovered = ThinkingProfile::from_pairs([("xhigh", WireLevel::Str("xhigh".into()))]);
        let chosen = client_binding_thinking(
            None,
            "declared-model",
            false,
            None,
            Some(&discovered),
            None,
            30,
            true,
            catalog,
        )
        .expect("a profile");
        assert_eq!(
            chosen.source,
            ThinkingSource::Provider,
            "the provider's own report outranks the catalog"
        );
        assert!(chosen.profile.supports(ThinkingLevel::XHigh));
    }
}
