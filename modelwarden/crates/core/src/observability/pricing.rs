use std::borrow::Cow;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::pricing_tiers::{self, PromptLength};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingTable {
    #[serde(default)]
    pub default_unknown_model_price: Option<ModelPrice>,
    #[serde(default)]
    pub models: Vec<ModelPriceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_per_1k_tokens: f64,
    pub output_per_1k_tokens: f64,
    pub currency: String,
    /// Prompt-cache prices; a missing one falls back as `cache_rates` says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CachePrice>,
    /// Long-prompt rates, ascending by threshold (at most
    /// [`pricing_tiers::MAX_PRICE_TIERS`]): a request whose prompt is longer
    /// than a tier's threshold is priced at that tier's rates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tiers: Vec<PriceTier>,
}

fn is_valid_price_rate(rate: f64) -> bool {
    rate.is_finite()
        && (0.0..=crate::config::MAX_PRICE_PER_1K_TOKENS).contains(&rate)
        && (rate == 0.0 || ((rate / 1000.0).is_finite() && rate / 1000.0 > 0.0))
}

impl ModelPrice {
    /// Validate base input/output rates and optional prompt-cache rates.
    pub fn rate_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !is_valid_price_rate(self.input_per_1k_tokens) {
            errors.push("input_per_1k_tokens is negative, non-finite, or out of range".to_string());
        }
        if !is_valid_price_rate(self.output_per_1k_tokens) {
            errors
                .push("output_per_1k_tokens is negative, non-finite, or out of range".to_string());
        }
        if let Some(cache) = self.cache {
            for (field, rate) in [
                ("cache.read_per_1k_tokens", cache.read_per_1k_tokens),
                ("cache.write_per_1k_tokens", cache.write_per_1k_tokens),
                ("cache.write_1h_per_1k_tokens", cache.write_1h_per_1k_tokens),
            ] {
                if let Some(value) = rate
                    && !is_valid_price_rate(value)
                {
                    errors.push(format!("{field} is negative, non-finite, or out of range"));
                }
            }
        }
        errors
    }

    /// What is wrong with this price's base, cache, and long-prompt tier rates:
    /// at most [`pricing_tiers::MAX_PRICE_TIERS`] tiers, thresholds above 0 and
    /// strictly ascending, and every rate finite, non-negative, and in range.
    pub fn tier_errors(&self) -> Vec<String> {
        let mut errors = self.rate_errors();
        let thresholds: Vec<u64> = self
            .tiers
            .iter()
            .map(|tier| tier.above_prompt_tokens)
            .collect();
        if !pricing_tiers::usable_thresholds(&thresholds) {
            errors.push(format!(
                "tiers: at most {} tiers, each above_prompt_tokens above 0 and strictly ascending",
                pricing_tiers::MAX_PRICE_TIERS
            ));
        }
        for (index, tier) in self.tiers.iter().enumerate() {
            let cache = tier.cache.unwrap_or_default();
            let rates = [
                Some(tier.input_per_1k_tokens),
                Some(tier.output_per_1k_tokens),
                cache.read_per_1k_tokens,
                cache.write_per_1k_tokens,
                cache.write_1h_per_1k_tokens,
            ];
            if rates
                .into_iter()
                .flatten()
                .any(|rate| !is_valid_price_rate(rate))
            {
                errors.push(format!(
                    "tiers[{index}] has a negative, non-finite, or out-of-range rate"
                ));
            }
        }
        errors
    }
}

/// One long-prompt price tier, per 1k tokens in its price's currency: the
/// rates for a request whose prompt is longer than `above_prompt_tokens`
/// (Anthropic counts cache writes and reads in the prompt; OpenAI and Gemini
/// count the cached part once, inside it). A tier without its own cache
/// prices derives them from its input rate, as the base price does.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PriceTier {
    pub above_prompt_tokens: u64,
    pub input_per_1k_tokens: f64,
    pub output_per_1k_tokens: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<CachePrice>,
}

/// Prompt-cache token prices, per 1k tokens in the price's currency.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CachePrice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_per_1k_tokens: Option<f64>,
    /// A cache write with the default lifetime (Anthropic: 5 minutes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_per_1k_tokens: Option<f64>,
    /// An Anthropic cache write with the 1-hour lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_1h_per_1k_tokens: Option<f64>,
}

/// Anthropic's documented cache prices as multiples of the input price
/// (platform.claude.com/docs/en/about-claude/pricing, read 2026-10-31):
/// 5-minute writes 1.25x and 1-hour writes 2x on every listed model, reads
/// 0.1x except where [`anthropic_cache_read_multiple`] lists otherwise. Used
/// only for a binding Anthropic itself serves; other Messages-wire endpoints
/// price caching their own way.
const ANTHROPIC_CACHE_READ: f64 = 0.1;
const ANTHROPIC_CACHE_WRITE_5M: f64 = 1.25;
const ANTHROPIC_CACHE_WRITE_1H: f64 = 2.0;

/// The documented cache-read multiple of an Anthropic upstream model id; a
/// dated snapshot id (`-YYYYMMDD`) counts as its model. `None` for a model
/// not listed here with a confirmed id: its cache cost is then estimated at
/// the standard multiples, never shown as exact. Fable 5.1 and Mythos 5.1
/// read at 0.025x, Opus 5.5 and Sonnet 5.5 at 0.05x (Mythos has no
/// documented id, so it stays an estimate).
fn anthropic_cache_read_multiple(model: &str) -> Option<f64> {
    let model = match model.rsplit_once('-') {
        Some((base, date)) if date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => model,
    };
    match model {
        "claude-fable-5-1" => Some(0.025),
        "claude-opus-5-5" | "claude-sonnet-5-5" => Some(0.05),
        "claude-haiku-5-5" | "claude-haiku-4-5" | "claude-opus-5" | "claude-opus-4-8"
        | "claude-opus-4-7" | "claude-opus-4-6" | "claude-sonnet-5" | "claude-sonnet-4-6"
        | "claude-sonnet-4-5" => Some(ANTHROPIC_CACHE_READ),
        _ => None,
    }
}

/// The prompt-cache tokens of one usage record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheTokens {
    /// `Some(true)`: the cached tokens are part of the prompt count (OpenAI
    /// `cached_tokens`, Gemini `cachedContentTokenCount`). `Some(false)`:
    /// they are counted beside it (Anthropic). `None`: a record from before
    /// cache pricing, whose cache tokens stay unpriced.
    pub in_prompt: Option<bool>,
    /// Tokens written to the cache, all lifetimes.
    pub write: u64,
    /// The 1-hour part of `write`; the rest are default-lifetime writes.
    pub write_1h: u64,
    pub read: u64,
}

/// More cache tokens than any model's context window holds in one request.
/// An upstream count above it is not priced (the record shows its cache as
/// unpriced), so one bad or hostile usage object cannot inflate the cost.
pub const MAX_CACHE_TOKENS_PER_REQUEST: u64 = 10_000_000;

impl CacheTokens {
    pub fn any(&self) -> bool {
        self.write > 0 || self.read > 0
    }

    /// How these counts can be priced: `Some(in_prompt)` when the record says
    /// how they were counted and none exceeds
    /// [`MAX_CACHE_TOKENS_PER_REQUEST`], otherwise `None` (left unpriced).
    pub fn priceable(&self) -> Option<bool> {
        if self.write > MAX_CACHE_TOKENS_PER_REQUEST || self.read > MAX_CACHE_TOKENS_PER_REQUEST {
            return None;
        }
        self.in_prompt
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPriceEntry {
    pub provider: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<String>,
    #[serde(flatten)]
    pub price: ModelPrice,
}

fn sanitize_effective_from_for_error(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars().take(64) {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Parse an optional historical pricing `effective_from` boundary (`YYYY-MM-DD` UTC midnight
/// or RFC3339 timestamp) into Unix epoch seconds.
pub fn parse_effective_from_unix(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("effective_from is empty".to_string());
    }
    let safe_input = sanitize_effective_from_for_error(trimmed);
    if trimmed.len() == 10
        && trimmed.as_bytes().get(4) == Some(&b'-')
        && trimmed.as_bytes().get(7) == Some(&b'-')
    {
        let date = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
            .map_err(|err| format!("invalid YYYY-MM-DD date '{safe_input}': {err}"))?;
        let naive = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| format!("invalid midnight timestamp for '{safe_input}'"))?;
        return Ok(naive.and_utc().timestamp());
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| dt.timestamp())
        .map_err(|err| format!("invalid RFC3339 timestamp '{safe_input}': {err}"))
}

/// Where a price came from (I042): the operator's pricing table, or the
/// imported models.dev catalog for a binding the table leaves unpriced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceSource {
    Configured,
    Catalog,
}

/// Catalog prices for the bindings the pricing table leaves unpriced, keyed
/// by binding name (the provider a usage record names), in USD. Display only;
/// built by the dashboard from the imported models.dev catalog.
#[derive(Debug, Clone, Default)]
pub struct CatalogPrices {
    pub by_provider: HashMap<String, ModelPrice>,
    /// Binding names Anthropic itself serves (models.dev provider id
    /// `anthropic`), with the upstream model every binding of the name serves
    /// (`None` when they differ). A cache price no table or catalog gives
    /// uses Anthropic's documented multiples of the input price for that
    /// model; the record's own model is a route name and is never used.
    pub anthropic_bindings: HashMap<String, Option<String>>,
    /// Catalog prices by binding name and the upstream model a usage record
    /// says it was sent to (row 44). A record that names its model is priced
    /// at that model's catalog price, so a later model edit on the binding
    /// cannot reprice it; `by_provider` (the binding's current model) prices
    /// only records that do not say, as an estimate.
    pub by_binding_model: HashMap<(String, String), ModelPrice>,
    /// The catalog lists long-prompt tiers for this binding and model (`None`:
    /// the binding's current model) that could not be used: the smallest
    /// threshold it named, 0 when none was readable. A request over it has no
    /// known long-prompt price and is marked as an estimate.
    pub long_prompt_unpriced: HashMap<(String, Option<String>), u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelCostRow {
    pub provider: String,
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub prompt_cost: f64,
    pub completion_cost: f64,
    /// Prompt-cache writes and reads; part of `total_cost`.
    pub cache_cost: f64,
    pub total_cost: f64,
    pub unpriced: bool,
    pub currency: Option<String>,
    pub captured_count: u64,
    pub priced_count: u64,
    pub unpriced_count: u64,
    pub incomplete_usage_count: u64,
    /// Priced records whose cache tokens used a fallback rate.
    pub cache_estimated_count: u64,
    /// Priced records from before cache pricing that carry cache tokens.
    pub cache_unpriced_count: u64,
    /// Catalog-priced records priced at the binding's current model, because
    /// they do not say which model served them.
    pub model_estimated_count: u64,
    /// Priced records that may be over a long-prompt threshold with no known
    /// price, or whose tier is uncertain.
    pub long_prompt_estimated_count: u64,
    /// Where this row's price came from; absent while nothing is priced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price_source: Option<PriceSource>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequestCostRecord {
    pub provider: String,
    pub model: String,
    pub recorded_at: i64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub prompt_cost: f64,
    pub completion_cost: f64,
    pub cache_cost: f64,
    pub total_cost: f64,
    pub unpriced: bool,
    pub currency: Option<String>,
    pub incomplete_usage: bool,
    /// Some cache tokens were priced at a fallback rate (no cache price known).
    pub cache_estimated: bool,
    /// The record predates cache pricing and its cache tokens are not priced.
    pub cache_unpriced: bool,
    /// A catalog price from the binding's current model: the record predates
    /// the capture of the model that served it.
    pub model_estimated: bool,
    /// The request may be over a long-prompt threshold with no known price,
    /// or its tier is uncertain; priced at the lower tier's rates.
    pub long_prompt_estimated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price_source: Option<PriceSource>,
    /// Where this read's cost came from. Never serialized; B6 may report it.
    #[serde(skip)]
    pub price_basis: PriceBasis,
}

/// Which cost branch produced a [`RequestCostRecord`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum PriceBasis {
    /// The price frozen at record time; the table is not consulted.
    Frozen,
    /// Written with no usable price; permanently unpriced.
    Unpriced,
    /// A pre-B record, priced at read from today's table/catalog.
    #[default]
    Legacy,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CostCurrencyTotal {
    pub currency: String,
    pub total_cost: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CostTrendsDay {
    pub date: String,
    pub total_cost: Option<f64>,
    pub by_currency: Vec<CostCurrencyTotal>,
    pub by_model: Vec<ModelCostRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CostTrendsResponse {
    pub window_start: i64,
    pub window_end: i64,
    pub currency: Option<String>,
    pub total_cost: Option<f64>,
    pub by_currency: Vec<CostCurrencyTotal>,
    pub captured_count: u64,
    pub priced_count: u64,
    pub unpriced_count: u64,
    pub incomplete_usage_count: u64,
    /// Priced records whose price came from the models.dev catalog (I042).
    pub catalog_priced_count: u64,
    /// Priced records whose cache tokens used a fallback rate.
    pub cache_estimated_count: u64,
    /// Priced records from before cache pricing that carry cache tokens.
    pub cache_unpriced_count: u64,
    /// Catalog-priced records that do not say which model served them,
    /// priced at the binding's current model.
    pub model_estimated_count: u64,
    /// Priced records that may be over a long-prompt threshold with no known
    /// price, or whose tier is uncertain.
    pub long_prompt_estimated_count: u64,
    pub trends: Vec<CostTrendsDay>,
}

#[derive(Debug, Clone)]
pub struct ComputedCost {
    pub prompt_cost: f64,
    pub completion_cost: f64,
    pub cache_cost: f64,
    pub total_cost: f64,
    pub unpriced: bool,
    pub currency: Option<String>,
    pub source: Option<PriceSource>,
    /// Some cache tokens were priced at a fallback rate.
    pub cache_estimated: bool,
    /// A catalog price taken from the binding's current model, because the
    /// record does not say which model served it.
    pub model_estimated: bool,
    /// The request may be over a long-prompt threshold with no known price
    /// for it, or its cache counting leaves its tier uncertain: priced at the
    /// rates of the lower tier.
    pub long_prompt_estimated: bool,
}

/// Per-1k cache rates for one price, and whether each is a fallback.
struct CacheRates {
    read: (f64, bool),
    write: (f64, bool),
    write_1h: (f64, bool),
}

/// The price's own cache rates. A missing one is Anthropic's documented
/// multiple of the input price on a binding Anthropic itself serves, and
/// otherwise the input price (a 1-hour write: the default write rate),
/// flagged as an estimate. The Anthropic multiples are exact only for the
/// record's own upstream model with a listed read multiple: the binding's
/// model is today's, and may not be the model an older record was served by,
/// so a rate taken from it (or from no listed model) is an estimate.
fn cache_rates(
    price: &ModelPrice,
    anthropic: Option<&Option<String>>,
    record_model: Option<&str>,
) -> CacheRates {
    let input = price.input_per_1k_tokens;
    let cache = price.cache.unwrap_or_default();
    // (read multiple, exact) for an Anthropic binding.
    let anthropic = anthropic.map(|binding_model| match record_model {
        Some(model) => anthropic_cache_read_multiple(model)
            .map_or((ANTHROPIC_CACHE_READ, false), |read| (read, true)),
        None => (
            binding_model
                .as_deref()
                .and_then(anthropic_cache_read_multiple)
                .unwrap_or(ANTHROPIC_CACHE_READ),
            false,
        ),
    });
    let rate = |own: Option<f64>, multiple: f64, fallback: f64| match (own, anthropic) {
        (Some(rate), _) => (rate, false),
        (None, Some((_, exact))) => (input * multiple, !exact),
        (None, None) => (fallback, true),
    };
    let read_multiple = anthropic.map_or(ANTHROPIC_CACHE_READ, |(read, _)| read);
    let read = rate(cache.read_per_1k_tokens, read_multiple, input);
    let write = rate(cache.write_per_1k_tokens, ANTHROPIC_CACHE_WRITE_5M, input);
    let write_1h = rate(
        cache.write_1h_per_1k_tokens,
        ANTHROPIC_CACHE_WRITE_1H,
        write.0,
    );
    CacheRates {
        read,
        write,
        write_1h,
    }
}

/// The rates one request is priced at, and whether its long-prompt tier is an
/// estimate. A price with its own tiers uses them (strict `>` threshold; an
/// ambiguous length is an estimate). A flat price keeps its rates, and is an
/// estimate when the request may be over a threshold some source knows for
/// the model with no price here: the catalog's tiers for the record's model,
/// an unusable catalog list, or the provider's documented threshold. A tier
/// never erases another flag: its cache prices, if absent, are derived from
/// its input rate with their own provenance.
fn long_prompt_price<'a>(
    price: &'a ModelPrice,
    catalog: &CatalogPrices,
    provider: &str,
    upstream_model: Option<&str>,
    limits_model: Option<&str>,
    length: PromptLength,
) -> (Cow<'a, ModelPrice>, bool) {
    if !price.tiers.is_empty() {
        let thresholds: Vec<u64> = price
            .tiers
            .iter()
            .map(|tier| tier.above_prompt_tokens)
            .collect();
        if !pricing_tiers::usable_thresholds(&thresholds) {
            // Never silently flat-exact: the lowest threshold it names.
            let lowest = thresholds.iter().copied().min().unwrap_or(0);
            return (
                Cow::Borrowed(price),
                pricing_tiers::may_cross(Some(lowest), length),
            );
        }
        let selection = pricing_tiers::select_tier(&thresholds, length);
        let rates = match selection.index {
            Some(index) => {
                let tier = price.tiers[index];
                let cache = match (tier.cache, price.cache) {
                    (Some(tier_cache), Some(base_cache)) => Some(CachePrice {
                        read_per_1k_tokens: tier_cache
                            .read_per_1k_tokens
                            .or(base_cache.read_per_1k_tokens),
                        write_per_1k_tokens: tier_cache
                            .write_per_1k_tokens
                            .or(base_cache.write_per_1k_tokens),
                        write_1h_per_1k_tokens: tier_cache
                            .write_1h_per_1k_tokens
                            .or(base_cache.write_1h_per_1k_tokens),
                    }),
                    (Some(tier_cache), None) => Some(tier_cache),
                    (None, base_cache) => base_cache,
                };
                Cow::Owned(ModelPrice {
                    input_per_1k_tokens: tier.input_per_1k_tokens,
                    output_per_1k_tokens: tier.output_per_1k_tokens,
                    currency: price.currency.clone(),
                    cache,
                    tiers: Vec::new(),
                })
            }
            None => Cow::Borrowed(price),
        };
        return (rates, selection.ambiguous);
    }
    let catalog_entry = match upstream_model {
        Some(model) => catalog
            .by_binding_model
            .get(&(provider.to_string(), model.to_string())),
        None => catalog.by_provider.get(provider),
    };
    let threshold = [
        catalog_entry
            .and_then(|entry| entry.tiers.first())
            .map(|tier| tier.above_prompt_tokens),
        catalog
            .long_prompt_unpriced
            .get(&(provider.to_string(), upstream_model.map(str::to_string)))
            .copied(),
        limits_model.and_then(pricing_tiers::documented_threshold),
    ]
    .into_iter()
    .flatten()
    .min();
    (
        Cow::Borrowed(price),
        pricing_tiers::may_cross(threshold, length),
    )
}

/// Smallest positive rounded cost quantum ($0.000001) so a positive rate
/// with nonzero tokens never rounds down to zero while still claiming `unpriced: false`.
const MIN_POSITIVE_COST_QUANTUM: f64 = 1e-6;

fn safe_round_cost(v: f64) -> Option<f64> {
    if !v.is_finite() || v < 0.0 {
        return None;
    }
    let rounded = (v * 1_000_000.0).round() / 1_000_000.0;
    (rounded.is_finite() && rounded >= 0.0).then_some(rounded)
}

fn checked_raw_per_1k_cost(tokens: u64, rate: f64) -> Option<f64> {
    if !rate.is_finite() || rate < 0.0 {
        return None;
    }
    if tokens == 0 || rate == 0.0 {
        return Some(0.0);
    }
    let per_token = rate / 1000.0;
    if !per_token.is_finite() || per_token == 0.0 {
        return None;
    }
    let raw = (tokens as f64) * per_token;
    (raw.is_finite() && raw >= 0.0).then_some(raw)
}

fn round_bucket_cost(raw: f64) -> Option<f64> {
    let rounded = safe_round_cost(raw)?;
    if raw > 0.0 && rounded == 0.0 {
        Some(MIN_POSITIVE_COST_QUANTUM)
    } else {
        Some(rounded)
    }
}

fn checked_per_1k_cost(tokens: u64, rate: f64) -> Option<f64> {
    round_bucket_cost(checked_raw_per_1k_cost(tokens, rate)?)
}

fn checked_add_raw_costs(parts: &[f64]) -> Option<f64> {
    let mut sum = 0.0f64;
    for &part in parts {
        if !part.is_finite() || part < 0.0 {
            return None;
        }
        sum += part;
        if !sum.is_finite() || sum < 0.0 {
            return None;
        }
    }
    Some(sum)
}

fn checked_add_costs(parts: &[f64]) -> Option<f64> {
    round_bucket_cost(checked_add_raw_costs(parts)?)
}

pub(crate) fn round_cost(v: f64) -> f64 {
    safe_round_cost(v).unwrap_or(0.0)
}

impl PricingTable {
    fn resolve_candidate_at<'a>(
        &'a self,
        provider: &str,
        model: &str,
        at_unix: i64,
    ) -> Option<&'a ModelPrice> {
        let mut best: Option<(i64, &'a ModelPrice)> = None;
        for entry in &self.models {
            if entry.provider != provider || entry.model != model {
                continue;
            }
            let effective_ts = match entry.effective_from.as_deref() {
                None => i64::MIN,
                Some(raw) => match parse_effective_from_unix(raw) {
                    Ok(ts) => ts,
                    Err(_) => continue,
                },
            };
            if effective_ts <= at_unix {
                match best {
                    None => best = Some((effective_ts, &entry.price)),
                    Some((best_ts, _)) if effective_ts >= best_ts => {
                        best = Some((effective_ts, &entry.price));
                    }
                    _ => {}
                }
            }
        }
        best.map(|(_, price)| price)
    }

    pub fn lookup(&self, provider: &str, model: &str) -> Option<&ModelPrice> {
        let now_unix = chrono::Utc::now().timestamp();
        self.lookup_at(provider, model, now_unix)
    }

    /// Resolve configured pricing active at `at_unix` (latest `effective_from <= at_unix`,
    /// preferring exact `(provider, model)` over `(provider, "*")`, then `default_unknown_model_price`).
    pub fn lookup_at(&self, provider: &str, model: &str, at_unix: i64) -> Option<&ModelPrice> {
        self.resolve_candidate_at(provider, model, at_unix)
            .or_else(|| self.resolve_candidate_at(provider, "*", at_unix))
            .or(self.default_unknown_model_price.as_ref())
    }

    /// The configured price (exact model, provider `*`, unknown-model
    /// default), else the catalog's price for the binding. A configured price
    /// always wins.
    pub fn lookup_with_catalog<'a>(
        &'a self,
        catalog: &'a CatalogPrices,
        provider: &str,
        model: &str,
    ) -> Option<(&'a ModelPrice, PriceSource)> {
        self.lookup_with_catalog_at(catalog, provider, model, chrono::Utc::now().timestamp())
    }

    pub fn lookup_with_catalog_at<'a>(
        &'a self,
        catalog: &'a CatalogPrices,
        provider: &str,
        model: &str,
        at_unix: i64,
    ) -> Option<(&'a ModelPrice, PriceSource)> {
        self.lookup_at(provider, model, at_unix)
            .map(|price| (price, PriceSource::Configured))
            .or_else(|| {
                catalog
                    .by_provider
                    .get(provider)
                    .map(|price| (price, PriceSource::Catalog))
            })
    }

    /// The price for one usage record and where it came from. A configured
    /// price wins and does not depend on the model (the operator's own
    /// semantics). A catalog price is the record's own upstream model's when
    /// the record names one; otherwise the binding's current model's, marked
    /// as an estimate (the third value), since that model may have changed
    /// since the record was captured (Coordinator #4493).
    pub fn lookup_for_record<'a>(
        &'a self,
        catalog: &'a CatalogPrices,
        provider: &str,
        model: &str,
        upstream_model: Option<&str>,
    ) -> Option<(&'a ModelPrice, PriceSource, bool)> {
        self.lookup_for_record_at(
            catalog,
            provider,
            model,
            upstream_model,
            chrono::Utc::now().timestamp(),
        )
    }

    pub fn lookup_for_record_at<'a>(
        &'a self,
        catalog: &'a CatalogPrices,
        provider: &str,
        model: &str,
        upstream_model: Option<&str>,
        at_unix: i64,
    ) -> Option<(&'a ModelPrice, PriceSource, bool)> {
        if let Some(price) = self
            .resolve_candidate_at(provider, model, at_unix)
            .or_else(|| {
                upstream_model.and_then(|up| self.resolve_candidate_at(provider, up, at_unix))
            })
            .or_else(|| self.resolve_candidate_at(provider, "*", at_unix))
            .or(self.default_unknown_model_price.as_ref())
        {
            return Some((price, PriceSource::Configured, false));
        }
        match upstream_model {
            Some(upstream) => catalog
                .by_binding_model
                .get(&(provider.to_string(), upstream.to_string()))
                .map(|price| (price, PriceSource::Catalog, false)),
            None => catalog
                .by_provider
                .get(provider)
                .map(|price| (price, PriceSource::Catalog, true)),
        }
    }

    pub fn compute_cost(
        &self,
        provider: &str,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> ComputedCost {
        self.compute_cost_with_catalog(
            &CatalogPrices::default(),
            provider,
            model,
            prompt_tokens,
            completion_tokens,
        )
    }

    pub fn compute_cost_with_catalog(
        &self,
        catalog: &CatalogPrices,
        provider: &str,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> ComputedCost {
        self.compute_cost_with_cache(
            catalog,
            provider,
            model,
            prompt_tokens,
            completion_tokens,
            CacheTokens::default(),
            None,
        )
    }

    /// The cost with prompt-cache tokens priced where the record says how
    /// they were counted. Beside the prompt (Anthropic): writes and reads are
    /// added at their own rates, a 1-hour part never above the write total.
    /// Inside the prompt (OpenAI, Gemini): the cached part of the prompt moves
    /// to the read rate. A record that does not say, or whose counts exceed
    /// [`MAX_CACHE_TOKENS_PER_REQUEST`], is priced as before: cache unpriced.
    /// `upstream_model` is the model the record itself says served it, when
    /// it says; `model` is the route name the record carries. That one model
    /// choice decides the catalog price and the Anthropic cache multiple
    /// ([`Self::lookup_for_record`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "one usage record's identity and counts, priced in one place"
    )]
    pub fn compute_cost_with_cache(
        &self,
        catalog: &CatalogPrices,
        provider: &str,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cache: CacheTokens,
        upstream_model: Option<&str>,
    ) -> ComputedCost {
        self.compute_cost_with_cache_at(
            catalog,
            provider,
            model,
            prompt_tokens,
            completion_tokens,
            cache,
            upstream_model,
            chrono::Utc::now().timestamp(),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "one usage record's identity, timestamp, and counts, priced in one place"
    )]
    pub fn compute_cost_with_cache_at(
        &self,
        catalog: &CatalogPrices,
        provider: &str,
        model: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cache: CacheTokens,
        upstream_model: Option<&str>,
        at_unix: i64,
    ) -> ComputedCost {
        let unpriced_cost = || ComputedCost {
            prompt_cost: 0.0,
            completion_cost: 0.0,
            cache_cost: 0.0,
            total_cost: 0.0,
            unpriced: true,
            currency: None,
            source: None,
            cache_estimated: false,
            model_estimated: false,
            long_prompt_estimated: false,
        };
        let Some((price, source, model_estimated)) =
            self.lookup_for_record_at(catalog, provider, model, upstream_model, at_unix)
        else {
            return unpriced_cost();
        };
        // Long-prompt tiers (#4379): the same model choice as the base price
        // decides the list and any threshold, per request.
        let length = pricing_tiers::prompt_length(prompt_tokens, &cache);
        // A provider's documented threshold covers its own API only, like its
        // cache multiples: Anthropic's for a binding Anthropic itself serves,
        // for the record's model, else the binding's.
        let limits_model = catalog
            .anthropic_bindings
            .get(provider)
            .and_then(|binding_model| upstream_model.or(binding_model.as_deref()));
        let (price, long_prompt_estimated) = long_prompt_price(
            price,
            catalog,
            provider,
            upstream_model,
            limits_model,
            length,
        );
        let price = price.as_ref();
        // R50-A2: Reject non-finite or negative base rates as unpriced.
        if !price.input_per_1k_tokens.is_finite()
            || price.input_per_1k_tokens < 0.0
            || !price.output_per_1k_tokens.is_finite()
            || price.output_per_1k_tokens < 0.0
        {
            return unpriced_cost();
        }
        let rates = cache_rates(
            price,
            catalog.anthropic_bindings.get(provider),
            upstream_model,
        );
        let input = price.input_per_1k_tokens;
        let (prompt_cost, cache_cost, cache_estimated) = match cache.priceable() {
            Some(in_prompt) => {
                let write_1h = cache.write_1h.min(cache.write);
                let write_default = cache.write - write_1h;
                let (billable_prompt, cached_read) = if in_prompt {
                    let cached = cache.read.min(prompt_tokens);
                    (prompt_tokens - cached, cached)
                } else {
                    (prompt_tokens, cache.read)
                };
                let (Some(wd_raw), Some(w1h_raw), Some(r_raw), Some(p_raw)) = (
                    checked_raw_per_1k_cost(write_default, rates.write.0),
                    checked_raw_per_1k_cost(write_1h, rates.write_1h.0),
                    checked_raw_per_1k_cost(cached_read, rates.read.0),
                    checked_raw_per_1k_cost(billable_prompt, input),
                ) else {
                    return unpriced_cost();
                };
                let (Some(p_cost), Some(c_cost)) = (
                    round_bucket_cost(p_raw),
                    checked_add_raw_costs(&[wd_raw, w1h_raw, r_raw]).and_then(round_bucket_cost),
                ) else {
                    return unpriced_cost();
                };
                let estimated = (write_default > 0 && rates.write.1)
                    || (write_1h > 0 && rates.write_1h.1)
                    || (cached_read > 0 && rates.read.1);
                (p_cost, c_cost, estimated)
            }
            None => {
                let Some(p_cost) = checked_per_1k_cost(prompt_tokens, input) else {
                    return unpriced_cost();
                };
                (p_cost, 0.0, false)
            }
        };
        let Some(completion_cost) =
            checked_per_1k_cost(completion_tokens, price.output_per_1k_tokens)
        else {
            return unpriced_cost();
        };
        let Some(total_cost) = checked_add_costs(&[prompt_cost, completion_cost, cache_cost])
        else {
            return unpriced_cost();
        };
        ComputedCost {
            prompt_cost,
            completion_cost,
            cache_cost,
            total_cost,
            unpriced: false,
            currency: Some(price.currency.clone()),
            source: Some(source),
            cache_estimated,
            model_estimated,
            long_prompt_estimated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// I042: the catalog fills only what no configured price covers, and the
    /// result says where the price came from.
    #[test]
    fn catalog_prices_fill_only_unpriced_models_and_report_their_source() {
        let catalog = CatalogPrices {
            by_provider: HashMap::from([
                (
                    "ds".to_string(),
                    ModelPrice {
                        input_per_1k_tokens: 0.00027,
                        output_per_1k_tokens: 0.0011,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                ),
                (
                    "openai".to_string(),
                    ModelPrice {
                        input_per_1k_tokens: 9.0,
                        output_per_1k_tokens: 9.0,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                ),
            ]),
            anthropic_bindings: Default::default(),
            by_binding_model: Default::default(),
            long_prompt_unpriced: Default::default(),
        };
        let mut table = test_pricing_table();
        // A configured exact model price wins over the catalog.
        let (price, source) = table
            .lookup_with_catalog(&catalog, "openai", "gpt-4o")
            .unwrap();
        assert_eq!(
            (price.input_per_1k_tokens, source),
            (0.0025, PriceSource::Configured)
        );
        // The configured unknown-model default wins too.
        let (_, source) = table
            .lookup_with_catalog(&catalog, "ds", "deepseek-chat")
            .unwrap();
        assert_eq!(source, PriceSource::Configured);
        // Without it, the catalog fills the unpriced binding.
        table.default_unknown_model_price = None;
        let cost = table.compute_cost_with_catalog(&catalog, "ds", "route-name", 1000, 1000);
        assert_eq!(cost.source, Some(PriceSource::Catalog));
        assert!(!cost.unpriced);
        assert_eq!(cost.currency.as_deref(), Some("USD"));
        assert_eq!(cost.total_cost, round_cost(0.00027 + 0.0011));
        // Nothing anywhere: unpriced, no source.
        let none = table.compute_cost_with_catalog(&catalog, "other", "m", 10, 10);
        assert!(none.unpriced);
        assert_eq!(none.source, None);
        // The plain call never consults a catalog.
        assert!(table.compute_cost("ds", "route-name", 10, 10).unpriced);
    }

    /// Round per-1k prices so each cache formula is checkable by hand:
    /// input 1.0, output 2.0. `claude` (Haiku 5.5), `opus55`, `fable51`,
    /// `mythos` (no listed read multiple) and `mixed` (bindings of the name
    /// serve different models) are bindings Anthropic serves; `gateway` is
    /// another Messages-wire endpoint; `priced` carries its own cache prices.
    fn cache_fixture() -> (PricingTable, CatalogPrices) {
        let price = |cache: Option<CachePrice>| ModelPrice {
            input_per_1k_tokens: 1.0,
            output_per_1k_tokens: 2.0,
            currency: "USD".to_string(),
            cache,
            tiers: Vec::new(),
        };
        let mut catalog = CatalogPrices {
            by_provider: HashMap::from([
                ("claude".to_string(), price(None)),
                ("opus55".to_string(), price(None)),
                ("fable51".to_string(), price(None)),
                ("mythos".to_string(), price(None)),
                ("mixed".to_string(), price(None)),
                ("gateway".to_string(), price(None)),
                (
                    "priced".to_string(),
                    price(Some(CachePrice {
                        read_per_1k_tokens: Some(0.5),
                        write_per_1k_tokens: Some(1.5),
                        write_1h_per_1k_tokens: Some(3.0),
                    })),
                ),
            ]),
            anthropic_bindings: HashMap::from([
                ("claude".to_string(), Some("claude-haiku-5-5".to_string())),
                ("opus55".to_string(), Some("claude-opus-5-5".to_string())),
                ("fable51".to_string(), Some("claude-fable-5-1".to_string())),
                ("mythos".to_string(), Some("claude-mythos-5-1".to_string())),
                ("mixed".to_string(), None),
            ]),
            by_binding_model: Default::default(),
            long_prompt_unpriced: Default::default(),
        };
        // The catalog lists each binding's price for every model a record in
        // these tests names (row 44 prices a record by its own model).
        let record_models = [
            "claude-haiku-5-5",
            "claude-opus-5-5",
            "claude-fable-5-1",
            "claude-mythos-5-1",
        ];
        catalog.by_binding_model = catalog
            .by_provider
            .iter()
            .flat_map(|(binding, price)| {
                record_models
                    .iter()
                    .map(move |model| ((binding.clone(), model.to_string()), price.clone()))
            })
            .collect();
        let mut table = test_pricing_table();
        table.default_unknown_model_price = None;
        (table, catalog)
    }

    fn beside(write: u64, write_1h: u64, read: u64) -> CacheTokens {
        CacheTokens {
            in_prompt: Some(false),
            write,
            write_1h,
            read,
        }
    }

    #[test]
    fn anthropic_cache_tokens_are_priced_beside_the_prompt_at_documented_multiples() {
        let (table, catalog) = cache_fixture();
        // 600 default-lifetime writes x 1.25, 400 one-hour writes x 2,
        // 2000 reads x 0.1, all of the 1.0 input price per 1k.
        let cost = table.compute_cost_with_cache(
            &catalog,
            "claude",
            "m",
            100,
            10,
            beside(1000, 400, 2000),
            Some("claude-haiku-5-5"),
        );
        assert_eq!(cost.prompt_cost, 0.1);
        assert_eq!(cost.completion_cost, 0.02);
        assert_eq!(cost.cache_cost, round_cost(0.75 + 0.8 + 0.2));
        assert_eq!(cost.total_cost, round_cost(0.1 + 0.02 + 1.75));
        assert!(!cost.cache_estimated);
        // A 1-hour part above the write total is clamped to it.
        let clamped =
            table.compute_cost_with_cache(&catalog, "claude", "m", 0, 0, beside(100, 900, 0), None);
        assert_eq!(clamped.cache_cost, 0.2, "all 100 writes at the 1-hour 2x");
    }

    #[test]
    fn cache_read_multiples_follow_the_records_own_upstream_model() {
        let (table, catalog) = cache_fixture();
        // 10,000 cache reads of the 1.0 input price per 1k, under a route
        // name that names yet another model: the route name is never used.
        let reads = |binding: &str, upstream: Option<&str>| {
            let cost = table.compute_cost_with_cache(
                &catalog,
                binding,
                "claude-sonnet-5-5",
                0,
                0,
                beside(0, 0, 10_000),
                upstream,
            );
            (cost.cache_cost, cost.cache_estimated)
        };
        // The record's own listed model: exact, at its documented multiple.
        assert_eq!(reads("claude", Some("claude-haiku-5-5")), (1.0, false));
        assert_eq!(reads("opus55", Some("claude-opus-5-5")), (0.5, false));
        assert_eq!(reads("fable51", Some("claude-fable-5-1")), (0.25, false));
        // The binding now serves Haiku, but this record says Opus 5.5 served
        // it: the record wins, exactly; a later binding edit cannot reprice it.
        assert_eq!(reads("claude", Some("claude-opus-5-5")), (0.5, false));
        // No upstream model on the record: the binding's current model is the
        // best estimate, never exact, because it may not be the old one.
        assert_eq!(reads("claude", None), (1.0, true));
        assert_eq!(reads("opus55", None), (0.5, true));
        // An unlisted model, on the record or the binding, or a name whose
        // bindings serve different models: the standard multiples, estimated,
        // reads and writes alike.
        assert_eq!(reads("mythos", Some("claude-mythos-5-1")), (1.0, true));
        for unknown in ["mythos", "mixed"] {
            assert_eq!(reads(unknown, None), (1.0, true), "{unknown}");
            let write = table.compute_cost_with_cache(
                &catalog,
                unknown,
                "m",
                0,
                0,
                beside(1000, 0, 0),
                None,
            );
            assert_eq!(
                (write.cache_cost, write.cache_estimated),
                (1.25, true),
                "{unknown}"
            );
        }
        // Off Anthropic the record's model changes nothing: the input rate,
        // estimated.
        assert_eq!(reads("gateway", Some("claude-haiku-5-5")), (10.0, true));
        // A dated snapshot id counts as its model; nothing else is stripped.
        assert_eq!(
            anthropic_cache_read_multiple("claude-haiku-4-5-20251001"),
            Some(ANTHROPIC_CACHE_READ)
        );
        assert_eq!(
            anthropic_cache_read_multiple("claude-sonnet-5-5"),
            Some(0.05)
        );
        assert_eq!(
            anthropic_cache_read_multiple("claude-opus-5-5-preview"),
            None
        );
        assert_eq!(anthropic_cache_read_multiple("claude-opus-5-5-2026"), None);
        assert_eq!(anthropic_cache_read_multiple("haiku"), None);
    }

    fn flat(input: f64, tiers: Vec<PriceTier>) -> ModelPrice {
        ModelPrice {
            input_per_1k_tokens: input,
            output_per_1k_tokens: input * 5.0,
            currency: "USD".to_string(),
            cache: None,
            tiers,
        }
    }

    fn long_tier(above: u64, input: f64) -> PriceTier {
        PriceTier {
            above_prompt_tokens: above,
            input_per_1k_tokens: input,
            output_per_1k_tokens: input * 5.0,
            cache: None,
        }
    }

    /// An Anthropic binding `claude` serving Haiku 5.5, whose catalog price
    /// for each named model is `price`.
    fn haiku_catalog(price: ModelPrice) -> CatalogPrices {
        CatalogPrices {
            by_provider: HashMap::from([("claude".to_string(), price.clone())]),
            anthropic_bindings: HashMap::from([(
                "claude".to_string(),
                Some("claude-haiku-5-5".to_string()),
            )]),
            by_binding_model: HashMap::from([
                (
                    ("claude".to_string(), "claude-haiku-5-5".to_string()),
                    price.clone(),
                ),
                (
                    ("claude".to_string(), "claude-opus-5-5".to_string()),
                    flat(4.0, Vec::new()),
                ),
            ]),
            long_prompt_unpriced: Default::default(),
        }
    }

    fn no_table() -> PricingTable {
        PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        }
    }

    /// #4379: Anthropic counts cache reads and writes in the prompt length,
    /// strictly over the threshold; the selected tier prices the prompt, the
    /// output and the cache (1-hour writes at 2x the tier's input).
    #[test]
    fn a_long_prompt_is_priced_at_its_tier_with_cache_counted_beside_it() {
        let catalog = haiku_catalog(flat(1.0, vec![long_tier(100_000, 5.0)]));
        let cost = |prompt: u64, cache: CacheTokens| {
            no_table().compute_cost_with_cache(
                &catalog,
                "claude",
                "fast",
                prompt,
                0,
                cache,
                Some("claude-haiku-5-5"),
            )
        };
        let base = cost(60_000, beside(0, 0, 40_000));
        assert_eq!((base.prompt_cost, base.cache_cost), (60.0, 4.0));
        assert!(!base.long_prompt_estimated && !base.cache_estimated);
        let tier = cost(60_000, beside(0, 0, 40_001));
        assert_eq!(tier.prompt_cost, 300.0);
        assert_eq!(tier.cache_cost, round_cost(40_001.0 * 0.1 * 5.0 / 1000.0));
        assert!(!tier.long_prompt_estimated && !tier.cache_estimated);
        // 1-hour writes in the selected tier: 2x its input rate.
        let writes = cost(1, beside(1000, 1000, 100_000));
        assert_eq!(writes.cache_cost, round_cost(10.0 + 50.0));
        assert!(!writes.long_prompt_estimated);
        // The output is at the tier's rate too.
        let output = no_table().compute_cost_with_cache(
            &catalog,
            "claude",
            "fast",
            100_001,
            1000,
            beside(0, 0, 0),
            Some("claude-haiku-5-5"),
        );
        assert_eq!(output.completion_cost, 25.0);
    }

    /// An operator's own tiers are used, exactly; an operator's flat price is
    /// kept over a threshold the catalog knows, and marked as an estimate,
    /// never given the vendor's tier.
    #[test]
    fn operator_prices_keep_their_semantics_over_a_long_prompt() {
        let catalog = haiku_catalog(flat(1.0, vec![long_tier(100_000, 5.0)]));
        let table = |price: ModelPrice| PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "claude".to_string(),
                model: "fast".to_string(),
                effective_from: None,
                price,
            }],
        };
        let at = |table: &PricingTable, prompt: u64| {
            table.compute_cost_with_cache(
                &catalog,
                "claude",
                "fast",
                prompt,
                0,
                beside(0, 0, 0),
                Some("claude-haiku-5-5"),
            )
        };
        let flat_table = table(flat(2.0, Vec::new()));
        let over = at(&flat_table, 150_000);
        assert_eq!(
            (over.prompt_cost, over.long_prompt_estimated),
            (300.0, true)
        );
        assert_eq!(over.source, Some(PriceSource::Configured));
        let under = at(&flat_table, 100_000);
        assert!(!under.long_prompt_estimated);
        let tiered = table(flat(2.0, vec![long_tier(120_000, 3.0)]));
        let exact = at(&tiered, 150_000);
        assert_eq!(
            (exact.prompt_cost, exact.long_prompt_estimated),
            (450.0, false)
        );
        // The operator's own threshold decides, not the vendor's: 110000 is
        // base for this operator.
        let own_base = at(&tiered, 110_000);
        assert_eq!(
            (own_base.prompt_cost, own_base.long_prompt_estimated),
            (220.0, false)
        );
        // An unusable operator list is never exact flat pricing over its
        // lowest threshold.
        let broken = table(flat(
            2.0,
            vec![long_tier(200_000, 3.0), long_tier(120_000, 4.0)],
        ));
        assert!(at(&broken, 150_000).long_prompt_estimated);
        assert!(!at(&broken, 100_000).long_prompt_estimated);
    }

    /// A flat catalog price on a model with a documented threshold, or with
    /// an unusable catalog tier list, is an estimate over it; the record's own
    /// model decides, so a binding later moved to Haiku does not mark an old
    /// Opus record, and a record without a model uses the binding's.
    #[test]
    fn a_known_threshold_without_a_price_marks_the_request_estimated() {
        let mut catalog = haiku_catalog(flat(1.0, Vec::new()));
        let cost = |catalog: &CatalogPrices, prompt: u64, model: Option<&str>| {
            no_table().compute_cost_with_cache(
                catalog,
                "claude",
                "fast",
                prompt,
                0,
                beside(0, 0, 0),
                model,
            )
        };
        let documented = cost(&catalog, 100_001, Some("claude-haiku-5-5"));
        assert_eq!(
            (documented.prompt_cost, documented.long_prompt_estimated),
            (100.001, true)
        );
        assert!(!cost(&catalog, 100_000, Some("claude-haiku-5-5")).long_prompt_estimated);
        let opus = cost(&catalog, 150_000, Some("claude-opus-5-5"));
        assert_eq!(
            (opus.prompt_cost, opus.long_prompt_estimated),
            (600.0, false)
        );
        let unknown_model = cost(&catalog, 150_000, None);
        assert!(unknown_model.long_prompt_estimated && unknown_model.model_estimated);
        // Off Anthropic's own API the documented threshold does not apply
        // (a gateway serving the same model id prices on its own); a
        // malformed catalog list remembered at its threshold still does.
        catalog.anthropic_bindings.clear();
        assert!(!cost(&catalog, 150_000, Some("claude-haiku-5-5")).long_prompt_estimated);
        catalog.long_prompt_unpriced.insert(
            ("claude".to_string(), Some("claude-haiku-5-5".to_string())),
            120_000,
        );
        assert!(cost(&catalog, 130_000, Some("claude-haiku-5-5")).long_prompt_estimated);
        assert!(!cost(&catalog, 110_000, Some("claude-haiku-5-5")).long_prompt_estimated);
    }

    /// A record from before cache pricing whose cache tokens may or may not
    /// count is priced at the lower tier and marked when a threshold lies
    /// between; other flags stay as they are.
    #[test]
    fn an_uncertain_tier_is_priced_low_and_marked() {
        let catalog = haiku_catalog(flat(1.0, vec![long_tier(100_000, 5.0)]));
        let legacy = CacheTokens {
            in_prompt: None,
            write: 20_000,
            write_1h: 0,
            read: 0,
        };
        let cost = no_table().compute_cost_with_cache(
            &catalog,
            "claude",
            "fast",
            90_000,
            0,
            legacy,
            Some("claude-haiku-5-5"),
        );
        assert_eq!((cost.prompt_cost, cost.long_prompt_estimated), (90.0, true));
        assert_eq!(cost.cache_cost, 0.0, "legacy cache stays unpriced");
    }

    #[test]
    fn an_own_cache_price_wins_and_a_missing_one_off_anthropic_is_an_estimate() {
        let (table, catalog) = cache_fixture();
        let own = table.compute_cost_with_cache(
            &catalog,
            "priced",
            "m",
            0,
            0,
            beside(1000, 400, 2000),
            None,
        );
        assert_eq!(
            own.cache_cost,
            round_cost(0.6 * 1.5 + 0.4 * 3.0 + 2.0 * 0.5)
        );
        assert!(!own.cache_estimated);
        // Another Messages-wire endpoint with no cache price: the input rate,
        // flagged as an estimate rather than given Anthropic's multipliers.
        let guessed = table.compute_cost_with_cache(
            &catalog,
            "gateway",
            "m",
            0,
            0,
            beside(1000, 400, 2000),
            None,
        );
        assert_eq!(
            guessed.cache_cost, 3.0,
            "all 3000 cache tokens at the 1.0 input rate"
        );
        assert!(guessed.cache_estimated);
        // No cache tokens: nothing estimated.
        let none =
            table.compute_cost_with_cache(&catalog, "gateway", "m", 10, 0, beside(0, 0, 0), None);
        assert!(!none.cache_estimated);
        assert_eq!(none.cache_cost, 0.0);
    }

    #[test]
    fn cached_tokens_inside_the_prompt_move_to_the_read_rate() {
        let (table, catalog) = cache_fixture();
        let inside = |read| CacheTokens {
            in_prompt: Some(true),
            write: 0,
            write_1h: 0,
            read,
        };
        let cost =
            table.compute_cost_with_cache(&catalog, "priced", "m", 1000, 0, inside(400), None);
        assert_eq!(cost.prompt_cost, 0.6, "600 uncached prompt tokens");
        assert_eq!(cost.cache_cost, 0.2, "400 cached at 0.5 per 1k");
        // A cached count above the prompt is clamped to it: no token twice,
        // and no negative prompt.
        let clamped =
            table.compute_cost_with_cache(&catalog, "priced", "m", 1000, 0, inside(5000), None);
        assert_eq!((clamped.prompt_cost, clamped.cache_cost), (0.0, 0.5));
    }

    #[test]
    fn unknown_counting_and_absurd_counts_leave_the_cache_unpriced() {
        let (table, catalog) = cache_fixture();
        let plain = table.compute_cost_with_catalog(&catalog, "claude", "m", 100, 10);
        // A record from before cache pricing: priced exactly as before.
        let legacy = CacheTokens {
            in_prompt: None,
            ..beside(1000, 0, 2000)
        };
        let old = table.compute_cost_with_cache(&catalog, "claude", "m", 100, 10, legacy, None);
        assert_eq!(old.total_cost, plain.total_cost);
        assert_eq!(old.cache_cost, 0.0);
        assert_eq!(legacy.priceable(), None);
        // More cache tokens than any context holds: not priced at all.
        for absurd in [
            beside(MAX_CACHE_TOKENS_PER_REQUEST + 1, 0, 0),
            beside(0, 0, MAX_CACHE_TOKENS_PER_REQUEST + 1),
            beside(u32::MAX as u64, u32::MAX as u64, u32::MAX as u64),
        ] {
            let cost =
                table.compute_cost_with_cache(&catalog, "claude", "m", 100, 10, absurd, None);
            assert_eq!(cost.cache_cost, 0.0, "{absurd:?}");
            assert_eq!(cost.total_cost, plain.total_cost, "{absurd:?}");
            assert_eq!(absurd.priceable(), None);
        }
        // At the ceiling it is still priced.
        assert_eq!(
            beside(
                MAX_CACHE_TOKENS_PER_REQUEST,
                0,
                MAX_CACHE_TOKENS_PER_REQUEST
            )
            .priceable(),
            Some(false)
        );
    }

    fn test_pricing_table() -> PricingTable {
        PricingTable {
            default_unknown_model_price: Some(ModelPrice {
                input_per_1k_tokens: 0.01,
                output_per_1k_tokens: 0.03,
                currency: "USD".to_string(),
                cache: None,
                tiers: Vec::new(),
            }),
            models: vec![
                ModelPriceEntry {
                    provider: "openai".to_string(),
                    model: "gpt-4o".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.0025,
                        output_per_1k_tokens: 0.01,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "openai".to_string(),
                    model: "gpt-4o-mini".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.00015,
                        output_per_1k_tokens: 0.0006,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "anthropic".to_string(),
                    model: "claude-sonnet-4".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.003,
                        output_per_1k_tokens: 0.015,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
                ModelPriceEntry {
                    provider: "anthropic".to_string(),
                    model: "*".to_string(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 0.005,
                        output_per_1k_tokens: 0.02,
                        currency: "USD".to_string(),
                        cache: None,
                        tiers: Vec::new(),
                    },
                },
            ],
        }
    }

    #[test]
    fn test_pricing_roundtrip() {
        let table = test_pricing_table();
        let json = serde_json::to_string(&table).unwrap();
        let deserialized: PricingTable = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.models.len(), 4);
        assert!(deserialized.default_unknown_model_price.is_some());
    }

    #[test]
    fn test_lookup_exact_match() {
        let table = test_pricing_table();
        let price = table.lookup("openai", "gpt-4o").unwrap();
        assert!((price.input_per_1k_tokens - 0.0025).abs() < 1e-10);
        assert!((price.output_per_1k_tokens - 0.01).abs() < 1e-10);
    }

    #[test]
    fn test_lookup_wildcard_match() {
        let table = test_pricing_table();
        let price = table.lookup("anthropic", "claude-opus-4").unwrap();
        assert!((price.input_per_1k_tokens - 0.005).abs() < 1e-10);
    }

    #[test]
    fn test_lookup_default() {
        let table = test_pricing_table();
        let price = table.lookup("ollama", "llama-3.1-70b").unwrap();
        assert!((price.input_per_1k_tokens - 0.01).abs() < 1e-10);
    }

    #[test]
    fn test_compute_cost_gpt4o() {
        let table = test_pricing_table();
        let result = table.compute_cost("openai", "gpt-4o", 5000, 1000);
        assert!((result.prompt_cost - 0.0125).abs() < 1e-10);
        assert!((result.completion_cost - 0.01).abs() < 1e-10);
        assert!((result.total_cost - 0.0225).abs() < 1e-10);
        assert_eq!(result.currency.as_deref(), Some("USD"));
        assert!(!result.unpriced);
    }

    #[test]
    fn test_compute_cost_zero_tokens() {
        let table = test_pricing_table();
        let result = table.compute_cost("openai", "gpt-4o", 0, 0);
        assert!((result.total_cost - 0.0).abs() < 1e-10);
        assert!(!result.unpriced);
    }

    #[test]
    fn test_compute_cost_rounding() {
        let table = test_pricing_table();
        let result = table.compute_cost("openai", "gpt-4o", 3, 0);
        assert!((result.prompt_cost - 0.000008).abs() < 1e-10);
        assert!((result.completion_cost - 0.0).abs() < 1e-10);
    }

    #[test]
    fn test_lookup_none_with_no_default() {
        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        };
        assert!(table.lookup("unknown", "model").is_none());
    }

    #[test]
    fn test_compute_cost_unpriced() {
        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![],
        };
        let result = table.compute_cost("unknown", "model", 1000, 500);
        assert!((result.total_cost - 0.0).abs() < 1e-10);
        assert!(result.unpriced);
        assert_eq!(result.currency, None);
    }

    #[test]
    fn seeded_property_long_prompt_tier_preserves_base_cache_and_non_negative_cost() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0x018_0005_C057);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(200);
        let mut s = seed;
        let mut next_u64 = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for case in 0..cases {
            let base_in = ((next_u64() % 50) + 1) as f64 * 0.001;
            let base_out = ((next_u64() % 100) + 1) as f64 * 0.001;
            let base_cache_read = base_in * 0.1;
            let base_cache_write = base_in * 1.25;
            let base_cache_1h = base_in * 2.0;
            let tier_in = base_in * 2.0;
            let tier_out = base_out * 1.5;
            let tier_has_explicit_cache = (next_u64() & 1) == 1;
            let threshold = 200_000u64;
            let price = ModelPrice {
                input_per_1k_tokens: base_in,
                output_per_1k_tokens: base_out,
                currency: "USD".into(),
                cache: Some(CachePrice {
                    read_per_1k_tokens: Some(base_cache_read),
                    write_per_1k_tokens: Some(base_cache_write),
                    write_1h_per_1k_tokens: Some(base_cache_1h),
                }),
                tiers: vec![PriceTier {
                    above_prompt_tokens: threshold,
                    input_per_1k_tokens: tier_in,
                    output_per_1k_tokens: tier_out,
                    cache: tier_has_explicit_cache.then_some(CachePrice {
                        read_per_1k_tokens: Some(base_cache_read * 2.0),
                        write_per_1k_tokens: None,
                        write_1h_per_1k_tokens: None,
                    }),
                }],
            };
            let table = PricingTable {
                default_unknown_model_price: None,
                models: vec![ModelPriceEntry {
                    provider: "p".into(),
                    model: "tiered-m".into(),
                    effective_from: None,
                    price,
                }],
            };

            let prompt_tokens = (next_u64() % 450_000) + 1;
            let completion_tokens = next_u64() % 8_000;
            let cache_read = next_u64() % 50_000;
            let cache_write_5m = next_u64() % 20_000;
            let cache_write_1h = next_u64() % 10_000;

            let computed = table.compute_cost_with_cache(
                &CatalogPrices::default(),
                "p",
                "tiered-m",
                prompt_tokens,
                completion_tokens,
                CacheTokens {
                    in_prompt: Some(false),
                    read: cache_read,
                    write: cache_write_5m + cache_write_1h,
                    write_1h: cache_write_1h,
                },
                Some("tiered-m"),
            );
            assert!(
                !computed.unpriced,
                "seed={seed:#x} case={case}: priced tiered record must not be unpriced"
            );
            assert!(
                computed.total_cost.is_finite() && computed.total_cost >= 0.0,
                "seed={seed:#x} case={case}: invalid total_cost={}",
                computed.total_cost
            );

            // Base price explicitly specifies all 3 cache rates; whether or not we cross the
            // long-prompt threshold and whether or not the tier sets partial/omitted cache rates,
            // every missing tier cache field must fall back to base `price.cache` (`cache_estimated == false`).
            assert!(
                !computed.cache_estimated,
                "seed={seed:#x} case={case}: base price.cache must satisfy omitted tier cache rates without falling back to estimate"
            );
            let full_prompt = prompt_tokens + cache_read + cache_write_5m + cache_write_1h;
            if full_prompt > threshold
                && (cache_read > 0 || cache_write_5m > 0 || cache_write_1h > 0)
            {
                let expected_read_rate = if tier_has_explicit_cache {
                    base_cache_read * 2.0
                } else {
                    base_cache_read
                };
                let expected_cache_cost = round_cost(
                    (cache_write_5m as f64) * (base_cache_write / 1000.0)
                        + (cache_write_1h as f64) * (base_cache_1h / 1000.0)
                        + (cache_read as f64) * (expected_read_rate / 1000.0),
                );
                assert!(
                    (computed.cache_cost - expected_cache_cost).abs() < 1e-12,
                    "seed={seed:#x} case={case}: expected cache_cost={expected_cache_cost}, got {} (tier_has_explicit_cache={tier_has_explicit_cache})",
                    computed.cache_cost
                );
            }
        }
    }

    #[test]
    fn prop_historical_effective_from_pricing_resolution() {
        const SEED: u64 = 0xEFFE_C71E_2026_1213;
        let mut s = SEED;
        let mut next = || -> u64 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        let table = PricingTable {
            default_unknown_model_price: None,
            models: vec![
                ModelPriceEntry {
                    provider: "p".into(),
                    model: "m".into(),
                    effective_from: Some("2026-06-01".into()),
                    price: ModelPrice {
                        input_per_1k_tokens: 2.0,
                        output_per_1k_tokens: 4.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
                ModelPriceEntry {
                    provider: "p".into(),
                    model: "m".into(),
                    effective_from: Some("2026-10-15T12:00:00Z".into()),
                    price: ModelPrice {
                        input_per_1k_tokens: 3.0,
                        output_per_1k_tokens: 6.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
                ModelPriceEntry {
                    provider: "p".into(),
                    model: "m".into(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 1.0,
                        output_per_1k_tokens: 2.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
            ],
        };

        let t_jun = parse_effective_from_unix("2026-06-01").unwrap();
        let t_oct = parse_effective_from_unix("2026-10-15T12:00:00Z").unwrap();

        for case in 0..256usize {
            let delta = (next() % 40_000_000) as i64;
            let ts = t_jun - 10_000_000 + delta;
            let resolved = table
                .lookup_at("p", "m", ts)
                .unwrap_or_else(|| panic!("seed={SEED:#x} case={case}: missing baseline fallback"));
            let expected_rate = if ts >= t_oct {
                3.0
            } else if ts >= t_jun {
                2.0
            } else {
                1.0
            };
            assert_eq!(
                resolved.input_per_1k_tokens, expected_rate,
                "seed={SEED:#x} case={case} ts={ts}: wrong historical rate"
            );
        }

        // Table without baseline returns None before first effective_from date.
        let dated_only = PricingTable {
            default_unknown_model_price: None,
            models: vec![table.models[0].clone()],
        };
        assert!(dated_only.lookup_at("p", "m", t_jun - 1).is_none());
        assert_eq!(
            dated_only
                .lookup_at("p", "m", t_jun)
                .unwrap()
                .input_per_1k_tokens,
            2.0
        );
    }

    #[test]
    fn r17_o1_tiny_and_overflowing_rates_never_collapse_to_zero_priced() {
        let huge_table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "p1".into(),
                model: "m1".into(),
                price: ModelPrice {
                    input_per_1k_tokens: 1e305,
                    output_per_1k_tokens: 0.002,
                    currency: "USD".into(),
                    cache: None,
                    tiers: Vec::new(),
                },
                effective_from: None,
            }],
        };
        let huge = huge_table.compute_cost_with_cache_at(
            &CatalogPrices::default(),
            "p1",
            "m1",
            1000,
            1000,
            CacheTokens::default(),
            None,
            1_797_200_000,
        );
        assert!(huge.unpriced);
        assert_eq!(huge.currency, None);

        let tiny_table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "p1".into(),
                model: "m1".into(),
                price: ModelPrice {
                    input_per_1k_tokens: 1e-9,
                    output_per_1k_tokens: 1e-9,
                    currency: "USD".into(),
                    cache: None,
                    tiers: Vec::new(),
                },
                effective_from: None,
            }],
        };
        let tiny = tiny_table.compute_cost_with_cache_at(
            &CatalogPrices::default(),
            "p1",
            "m1",
            1000,
            1000,
            CacheTokens::default(),
            None,
            1_797_200_000,
        );
        assert!(!tiny.unpriced);
        assert!(tiny.prompt_cost > 0.0);
        assert!(tiny.completion_cost > 0.0);
        assert!(tiny.total_cost > 0.0);

        let free_table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "p1".into(),
                model: "m1".into(),
                price: ModelPrice {
                    input_per_1k_tokens: 0.0,
                    output_per_1k_tokens: 0.0,
                    currency: "USD".into(),
                    cache: None,
                    tiers: Vec::new(),
                },
                effective_from: None,
            }],
        };
        let free = free_table.compute_cost_with_cache_at(
            &CatalogPrices::default(),
            "p1",
            "m1",
            1000,
            1000,
            CacheTokens::default(),
            None,
            1_797_200_000,
        );
        assert!(!free.unpriced);
        assert_eq!(free.total_cost, 0.0);
    }

    #[test]
    fn r75_a1_a2_a3_rate_validation_refuses_invalid_costs_clamps_savings_and_sanitizes_errors() {
        let bad_price = ModelPrice {
            input_per_1k_tokens: -0.01,
            output_per_1k_tokens: f64::NAN,
            currency: "USD".into(),
            cache: Some(CachePrice {
                read_per_1k_tokens: Some(f64::INFINITY),
                write_per_1k_tokens: Some(-1.0),
                write_1h_per_1k_tokens: None,
            }),
            tiers: Vec::new(),
        };
        let errs = bad_price.tier_errors();
        assert!(
            errs.len() >= 4,
            "expected base and cache rate errors: {errs:?}"
        );

        let bad_table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "p".into(),
                model: "m".into(),
                effective_from: None,
                price: bad_price,
            }],
        };
        assert!(
            bad_table
                .compute_cost_with_cache_at(
                    &CatalogPrices::default(),
                    "p",
                    "m",
                    1000,
                    1000,
                    CacheTokens::default(),
                    None,
                    1_797_200_000,
                )
                .unpriced
        );

        let err =
            parse_effective_from_unix(&format!("bad\r\n\t\x1b{}", "z".repeat(120))).unwrap_err();
        assert!(!err.contains('\n') && !err.contains('\r') && !err.contains('\x1b'));
        assert!(err.len() < 160, "error message too long: {err}");

        // Subnormal positive rate that underflows rate/1000.0 to 0.0 is unpriced.
        let subnormal_table = PricingTable {
            default_unknown_model_price: None,
            models: vec![ModelPriceEntry {
                provider: "p".into(),
                model: "m".into(),
                effective_from: None,
                price: ModelPrice {
                    input_per_1k_tokens: f64::from_bits(1),
                    output_per_1k_tokens: 1.0,
                    currency: "USD".into(),
                    cache: None,
                    tiers: Vec::new(),
                },
            }],
        };
        assert!(
            subnormal_table
                .compute_cost_with_cache_at(
                    &CatalogPrices::default(),
                    "p",
                    "m",
                    1000,
                    1000,
                    CacheTokens::default(),
                    None,
                    1_797_200_000,
                )
                .unpriced
        );
    }
}
