//! Catalogue prices for route bindings, built from the config and the imported models.dev catalogue.
//! Moved from the dashboard (usage journal A2a) so the proxy can price a record when it records it.

use crate::config::{ModelWardenConfig, ProviderAuthStyle, ProviderConfig};
use crate::observability::pricing::{CatalogPrices, ModelPrice, PriceSource, PricingTable};
use crate::observability::usage_journal::{StoredPriceParts, StoredPriceSource};
use std::collections::{HashMap, HashSet};

/// A subscription pass-through binding forwards the calling client's own
/// subscription login (Claude.ai or trusted ChatGPT OAuth) rather than billing
/// per-token API credits, so catalog API rates do not reflect what the
/// operator pays (U4). Explicit per-model configured prices in [`PricingTable`]
/// still win if set by the operator.
fn is_subscription_passthrough(
    config: &ModelWardenConfig,
    binding: &ProviderConfig,
    resolved: &ProviderConfig,
) -> bool {
    if binding.auth_style == Some(ProviderAuthStyle::ClaudeClientLogin)
        || resolved.auth_style == Some(ProviderAuthStyle::ClaudeClientLogin)
    {
        return true;
    }
    let uses_openai_oauth = matches!(
        resolved.auth.as_ref().or(binding.auth.as_ref()),
        Some(crate::types::ProviderAuthConfig::OpenAiOAuth { .. })
    );
    resolved.format == crate::types::ProviderFormat::OpenAIResponses
        && resolved.auth_style != Some(ProviderAuthStyle::None)
        && uses_openai_oauth
        && config
            .provider_security
            .is_trusted_chatgpt_endpoint(&resolved.endpoint)
}

fn base_catalog_prices(
    config: &ModelWardenConfig,
    table: &PricingTable,
    catalog: &crate::models_dev::Catalog,
) -> (CatalogPrices, HashMap<String, Option<String>>) {
    let mut prices = CatalogPrices::default();
    // Per binding name: whether Anthropic serves every binding of it, and the
    // upstream model they share.
    let mut anthropic_by_name: HashMap<String, (bool, Option<String>)> = HashMap::new();
    for binding in config.route.values().flatten() {
        let Ok(resolved) = config.resolve_provider_metadata(binding) else {
            continue;
        };
        let anthropic = !is_subscription_passthrough(config, binding, &resolved)
            && crate::models_dev::provider_id_for(binding)
                .or_else(|| crate::models_dev::provider_id_for(&resolved))
                .is_some_and(|id| id == "anthropic");
        let (all, model) = anthropic_by_name
            .entry(resolved.name)
            .or_insert_with(|| (anthropic, Some(resolved.model.clone())));
        *all &= anthropic;
        if model.as_deref() != Some(resolved.model.as_str()) {
            *model = None;
        }
    }
    prices.anthropic_bindings = anthropic_by_name
        .into_iter()
        .filter_map(|(name, (all, model))| all.then_some((name, model)))
        .collect();
    if table.default_unknown_model_price.is_some() || catalog.is_empty() {
        return (prices, HashMap::new());
    }
    // Per binding name, its catalog price; a name whose bindings disagree
    // (another model, another provider, or no catalog price) stays unpriced,
    // because no price beats a wrong one.
    let mut by_name: HashMap<String, Option<crate::models_dev::CostEntry>> = HashMap::new();
    let mut provider_ids: HashMap<String, Option<String>> = HashMap::new();
    for binding in config.route.values().flatten() {
        let Ok(resolved) = config.resolve_provider_metadata(binding) else {
            continue;
        };
        let subscription = is_subscription_passthrough(config, binding, &resolved);
        let id = if subscription {
            None
        } else {
            crate::models_dev::provider_id_for(binding)
                .or_else(|| crate::models_dev::provider_id_for(&resolved))
        };
        let cost = if subscription {
            None
        } else {
            id.as_deref().and_then(|provider_id| {
                crate::models_dev::usable_cost(catalog, provider_id, &resolved.model)
            })
        };
        match by_name.get(&resolved.name) {
            None => {
                by_name.insert(resolved.name.clone(), cost);
            }
            Some(previous) if *previous != cost => {
                by_name.insert(resolved.name.clone(), None);
            }
            Some(_) => {}
        }
        match provider_ids.get(&resolved.name) {
            None => {
                provider_ids.insert(resolved.name.clone(), id);
            }
            Some(previous) if *previous != id => {
                provider_ids.insert(resolved.name.clone(), None);
            }
            Some(_) => {}
        }
    }
    for (name, cost) in by_name {
        let Some(cost) = cost else {
            continue;
        };
        if let Some(above) = cost.tiers_unusable_above {
            prices
                .long_prompt_unpriced
                .insert((name.clone(), None), above);
        }
        prices.by_provider.insert(name, catalog_model_price(cost));
    }
    (prices, provider_ids)
}

fn populate_record_model_prices(
    prices: &mut CatalogPrices,
    provider_ids: &HashMap<String, Option<String>>,
    catalog: &crate::models_dev::Catalog,
    record_models: &HashSet<(String, String)>,
) {
    for (binding, model) in record_models {
        let Some(Some(id)) = provider_ids.get(binding) else {
            continue;
        };
        if let Some(cost) = crate::models_dev::usable_cost(catalog, id, model) {
            if let Some(above) = cost.tiers_unusable_above {
                prices
                    .long_prompt_unpriced
                    .insert((binding.clone(), Some(model.clone())), above);
            }
            prices
                .by_binding_model
                .insert((binding.clone(), model.clone()), catalog_model_price(cost));
        }
    }
}

/// Catalog prices for the route bindings (I042): the binding's models.dev
/// provider (its override, else the endpoint map) and its upstream model,
/// keyed by the binding name usage records carry. Configured prices still win
/// per record (`PricingTable::lookup_with_catalog`); a configured unknown-model
/// default prices every model, so then none apply.
///
/// Also the binding names Anthropic itself serves (models.dev provider id
/// `anthropic`, by override or endpoint host, for every binding of the name),
/// with the upstream model they all serve (`None` when they differ): a missing
/// cache price follows Anthropic's documented multiples for that model.
pub fn catalog_prices(
    config: &ModelWardenConfig,
    table: &PricingTable,
    catalog: &crate::models_dev::Catalog,
    record_models: &HashSet<(String, String)>,
) -> CatalogPrices {
    let (mut prices, provider_ids) = base_catalog_prices(config, table, catalog);
    if !provider_ids.is_empty() {
        populate_record_model_prices(&mut prices, &provider_ids, catalog, record_models);
    }
    prices
}

pub fn current_catalog_prices(
    config: &ModelWardenConfig,
    table: &PricingTable,
    record_models: &HashSet<(String, String)>,
) -> CatalogPrices {
    let catalog = crate::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(|error| error.into_inner());
    catalog_prices(config, table, &catalog, record_models)
}

/// The catalog's per-1k USD price for one model's per-million entry,
/// with its long-prompt tiers.
pub fn catalog_model_price(cost: crate::models_dev::CostEntry) -> ModelPrice {
    let cache = |read: Option<f64>, write: Option<f64>| {
        (read.is_some() || write.is_some()).then(|| crate::observability::pricing::CachePrice {
            read_per_1k_tokens: read.map(|price| price / 1000.0),
            write_per_1k_tokens: write.map(|price| price / 1000.0),
            write_1h_per_1k_tokens: None,
        })
    };
    ModelPrice {
        input_per_1k_tokens: cost.input / 1000.0,
        output_per_1k_tokens: cost.output / 1000.0,
        currency: "USD".into(),
        cache: cache(cost.cache_read, cost.cache_write),
        tiers: cost
            .tiers
            .iter()
            .map(|tier| crate::observability::pricing::PriceTier {
                above_prompt_tokens: tier.above_tokens,
                input_per_1k_tokens: tier.input / 1000.0,
                output_per_1k_tokens: tier.output / 1000.0,
                cache: cache(tier.cache_read, tier.cache_write),
            })
            .collect(),
    }
}

pub fn empty_pricing_table() -> PricingTable {
    PricingTable {
        default_unknown_model_price: None,
        models: vec![],
    }
}

/// One coherent pricing snapshot (config, pricing table and models.dev catalogue taken together) for
/// pricing a usage record when it is recorded. Built off the request path whenever the config or the
/// catalogue changes, and swapped whole; `price` takes no lock and does no I/O.
///
/// Its `Debug` never prints the config: the config's derived `Debug` reaches plain `api_key` fields,
/// and this value lives for a long time beside the journal (review #7320).
#[derive(Clone)]
pub struct RecordPricing {
    route_count: usize,
    table: PricingTable,
    catalog: crate::models_dev::Catalog,
    base_prices: CatalogPrices,
    provider_ids: HashMap<String, Option<String>>,
}

impl std::fmt::Debug for RecordPricing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordPricing")
            .field("routes", &self.route_count)
            .field("table_models", &self.table.models.len())
            .field("catalog_fetched_at", &self.catalog.fetched_at)
            .finish_non_exhaustive()
    }
}

impl RecordPricing {
    /// Build a snapshot around a config and a catalogue, taking the table the config carries (the
    /// empty table the dashboard uses when it carries none).
    pub fn new(config: ModelWardenConfig, catalog: crate::models_dev::Catalog) -> Self {
        let table = config
            .pricing
            .table
            .clone()
            .unwrap_or_else(empty_pricing_table);
        let (base_prices, provider_ids) = base_catalog_prices(&config, &table, &catalog);
        Self {
            route_count: config.route.len(),
            table,
            catalog,
            base_prices,
            provider_ids,
        }
    }

    /// Build a snapshot from a config and the process-wide models.dev catalogue as it stands now.
    pub fn current(config: &ModelWardenConfig) -> Self {
        let catalog = crate::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        Self::new(config.clone(), catalog)
    }

    /// Price one usage record exactly as the dashboard prices it when reading it back: the configured
    /// price wins, the catalogue fills what it leaves unpriced, keyed by the record's own
    /// `(binding, upstream model)` pair. `None` when the record is unpriced or has incomplete usage.
    pub fn price(
        &self,
        usage: &crate::observability::TokenUsage,
    ) -> Option<crate::observability::usage_journal::StoredPrice> {
        let prices = match usage.upstream_model.as_ref() {
            Some(model) if !self.provider_ids.is_empty() => {
                let mut cloned = self.base_prices.clone();
                let record_models = HashSet::from([(usage.provider.clone(), model.clone())]);
                populate_record_model_prices(
                    &mut cloned,
                    &self.provider_ids,
                    &self.catalog,
                    &record_models,
                );
                std::borrow::Cow::Owned(cloned)
            }
            _ => std::borrow::Cow::Borrowed(&self.base_prices),
        };
        let cost = crate::observability::store::cost_record(usage, &self.table, &prices);
        if cost.unpriced || cost.incomplete_usage {
            return None;
        }
        let source = match cost.price_source {
            Some(PriceSource::Configured) => StoredPriceSource::Configured,
            Some(PriceSource::Catalog) => StoredPriceSource::Catalog,
            None => StoredPriceSource::None,
        };
        let parts = StoredPriceParts {
            prompt_cost: cost.prompt_cost,
            completion_cost: cost.completion_cost,
            cache_cost: cost.cache_cost,
            total_cost: cost.total_cost,
            currency: cost.currency.unwrap_or_default(),
            source,
            catalog_fetched_at: (source == StoredPriceSource::Catalog)
                .then(|| self.catalog.fetched_at.clone()),
            unpriced: cost.unpriced,
            model_estimated: cost.model_estimated,
            cache_estimated: cost.cache_estimated,
            cache_unpriced: cost.cache_unpriced,
            long_prompt_estimated: cost.long_prompt_estimated,
            incomplete_usage: cost.incomplete_usage,
        };
        crate::observability::usage_journal::StoredPrice::from_parts(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::pricing::RequestCostRecord;

    fn catalog_with(
        provider: &str,
        model: &str,
        input: f64,
        output: f64,
    ) -> crate::models_dev::Catalog {
        let mut catalog = crate::models_dev::Catalog::empty();
        catalog.fetched_at = "2026-10-17T00:00:00Z".into();
        let mut entry = crate::models_dev::ProviderEntry::default();
        entry.models.insert(
            model.into(),
            crate::models_dev::ModelEntry {
                cost: Some(crate::models_dev::CostEntry {
                    input,
                    output,
                    cache_read: None,
                    cache_write: None,
                    tiers: Default::default(),
                    tiers_unusable_above: None,
                }),
                ..Default::default()
            },
        );
        catalog.providers.insert(provider.into(), entry);
        catalog
    }

    fn config_with_binding(
        name: &str,
        endpoint: &str,
        model: &str,
        override_id: Option<&str>,
    ) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.route.insert(
            "costs".into(),
            vec![crate::config::ProviderConfig {
                name: name.into(),
                endpoint: endpoint.into(),
                model: model.into(),
                models_dev_provider: override_id.map(str::to_string),
                ..crate::config::ProviderConfig::default()
            }],
        );
        config
    }

    /// What the dashboard does when reading the record back: the table from the config, catalogue
    /// prices for a window holding the record's own pair and one unrelated pair, then `cost_record`.
    fn read_time(
        config: &ModelWardenConfig,
        catalog: &crate::models_dev::Catalog,
        usage: &crate::observability::TokenUsage,
        window: &[(&str, &str)],
    ) -> RequestCostRecord {
        let table = config
            .pricing
            .table
            .clone()
            .unwrap_or_else(empty_pricing_table);
        let window: HashSet<(String, String)> = window
            .iter()
            .map(|(binding, model)| (binding.to_string(), model.to_string()))
            .collect();
        let prices = catalog_prices(config, &table, catalog, &window);
        crate::observability::store::cost_record(usage, &table, &prices)
    }

    fn assert_matches_read_time(
        stored: &crate::observability::usage_journal::StoredPrice,
        read: &RequestCostRecord,
    ) {
        assert_eq!(
            (
                stored.prompt_cost,
                stored.completion_cost,
                stored.cache_cost,
                stored.total_cost
            ),
            (
                read.prompt_cost,
                read.completion_cost,
                read.cache_cost,
                read.total_cost
            ),
            "stored costs must equal the read-time costs"
        );
        assert_eq!(
            (
                stored.unpriced,
                stored.model_estimated,
                stored.cache_estimated,
                stored.cache_unpriced,
                stored.long_prompt_estimated,
                stored.incomplete_usage
            ),
            (
                read.unpriced,
                read.model_estimated,
                read.cache_estimated,
                read.cache_unpriced,
                read.long_prompt_estimated,
                read.incomplete_usage
            ),
            "stored flags must equal the read-time flags"
        );
    }

    #[test]
    fn catalog_priced_record_matches_the_read_time_price() {
        let config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "route-model",
            Some("deepseek"),
        );
        let catalog = catalog_with("deepseek", "deepseek-chat", 0.27, 1.1);
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("deepseek-chat".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored = RecordPricing::new(config.clone(), catalog.clone())
            .price(&usage)
            .expect("a catalog-priced record stores its price");
        let read = read_time(
            &config,
            &catalog,
            &usage,
            &[("alpha", "deepseek-chat"), ("beta", "unrelated-model")],
        );
        assert_matches_read_time(&stored, &read);
        assert_eq!(stored.source, StoredPriceSource::Catalog);
        assert_eq!(
            stored.catalog_fetched_at.as_deref(),
            Some("2026-10-17T00:00:00Z")
        );
    }

    #[test]
    fn configured_price_wins_and_carries_no_catalogue_stamp() {
        let mut config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "route-model",
            Some("deepseek"),
        );
        config.pricing.table = Some(PricingTable {
            default_unknown_model_price: None,
            models: vec![crate::observability::pricing::ModelPriceEntry {
                provider: "alpha".into(),
                model: "route-model".into(),
                effective_from: None,
                price: ModelPrice {
                    input_per_1k_tokens: 0.5,
                    output_per_1k_tokens: 2.0,
                    currency: "USD".into(),
                    cache: None,
                    tiers: vec![],
                },
            }],
        });
        let catalog = catalog_with("deepseek", "deepseek-chat", 0.27, 1.1);
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("deepseek-chat".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored = RecordPricing::new(config.clone(), catalog.clone())
            .price(&usage)
            .expect("a configured-priced record stores its price");
        let read = read_time(
            &config,
            &catalog,
            &usage,
            &[("alpha", "deepseek-chat"), ("beta", "unrelated-model")],
        );
        assert_matches_read_time(&stored, &read);
        assert_eq!(stored.source, StoredPriceSource::Configured);
        assert_eq!(stored.catalog_fetched_at, None);
    }

    #[test]
    fn a_record_without_its_upstream_model_is_priced_as_an_estimate() {
        let config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "deepseek-chat",
            Some("deepseek"),
        );
        let catalog = catalog_with("deepseek", "deepseek-chat", 0.27, 1.1);
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1200,
            completion_tokens: 300,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: None,
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored = RecordPricing::new(config.clone(), catalog.clone())
            .price(&usage)
            .expect("the binding's current model still prices the record");
        let read = read_time(
            &config,
            &catalog,
            &usage,
            &[("alpha", "deepseek-chat"), ("beta", "unrelated-model")],
        );
        assert_matches_read_time(&stored, &read);
        assert_eq!(stored.source, StoredPriceSource::Catalog);
        assert!(stored.model_estimated);
    }

    /// review #7320: the snapshot's `Debug` names no key, whichever config field holds one.
    #[test]
    fn debug_output_never_contains_a_configured_key() {
        let mut config =
            config_with_binding("alpha", "https://api.openai.com/v1", "gpt-4o-mini", None);
        config.api_key = "sk-top-level-debug-canary".into();
        for binding in config.route.values_mut().flatten() {
            binding.api_key = "sk-binding-debug-canary".into();
        }
        let pricing = RecordPricing::new(config, catalog_with("openai", "gpt-4o-mini", 0.15, 0.6));
        let shown = format!("{pricing:?} {pricing:#?}");
        assert!(!shown.contains("debug-canary"), "{shown}");
        assert!(shown.contains("2026-10-17T00:00:00Z"), "{shown}");
    }

    #[test]
    fn an_unpriced_record_has_no_stored_price() {
        let config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "mystery-model",
            Some("veridian"),
        );
        let catalog = crate::models_dev::Catalog::empty();
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 10,
            completion_tokens: 5,
            total_tokens: 15,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("mystery-model".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored = RecordPricing::new(config.clone(), catalog.clone()).price(&usage);
        let read = read_time(
            &config,
            &catalog,
            &usage,
            &[("alpha", "mystery-model"), ("beta", "unrelated-model")],
        );
        assert!(read.unpriced);
        assert_eq!(stored, None);
    }

    #[test]
    fn thinking_tokens_are_priced_at_the_output_rate() {
        let config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "gemini-3-pro",
            Some("gemini"),
        );
        let catalog = catalog_with("gemini", "gemini-3-pro", 1.0, 10.0);
        // Gemini counts thinking tokens inside the completion count (review #7137), so 1000
        // completion tokens at 10 per million must cost 1000 output-rate tokens.
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 2000,
            completion_tokens: 1000,
            total_tokens: 3000,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("gemini-3-pro".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored = RecordPricing::new(config.clone(), catalog.clone())
            .price(&usage)
            .expect("a catalog-priced record stores its price");
        let read = read_time(
            &config,
            &catalog,
            &usage,
            &[("alpha", "gemini-3-pro"), ("beta", "unrelated-model")],
        );
        assert_matches_read_time(&stored, &read);
        assert_eq!(stored.completion_cost, read.completion_cost);
        assert!(
            (stored.completion_cost - 1000.0 * (10.0 / 1_000_000.0)).abs() < 1e-12,
            "1000 completion tokens at 10 per million, got {}",
            stored.completion_cost
        );
        assert_eq!(stored.total_cost, read.total_cost);
    }

    #[test]
    fn a_later_catalogue_or_config_change_does_not_reprice_the_stored_price() {
        let config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "route-model",
            Some("deepseek"),
        );
        let catalog_a = catalog_with("deepseek", "deepseek-chat", 0.27, 1.1);
        let catalog_b = catalog_with("deepseek", "deepseek-chat", 0.27, 5.0);
        let usage = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(true),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("deepseek-chat".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };
        let stored_a = RecordPricing::new(config.clone(), catalog_a.clone())
            .price(&usage)
            .expect("priced under the first catalogue");
        let stored_b = RecordPricing::new(config.clone(), catalog_b.clone())
            .price(&usage)
            .expect("priced under the second catalogue");
        let read_a = read_time(
            &config,
            &catalog_a,
            &usage,
            &[("alpha", "deepseek-chat"), ("beta", "unrelated-model")],
        );
        let read_b = read_time(
            &config,
            &catalog_b,
            &usage,
            &[("alpha", "deepseek-chat"), ("beta", "unrelated-model")],
        );
        assert_eq!(stored_a.total_cost, read_a.total_cost);
        assert_eq!(stored_b.total_cost, read_b.total_cost);
        assert_ne!(stored_a.completion_cost, stored_b.completion_cost);
        assert_ne!(stored_a, stored_b, "storing freezes the price");
    }

    /// U4: a Claude subscription pass-through binding (`claude_client_login`)
    /// must not be falsely priced at models.dev per-token API rates, while an
    /// ordinary API-key Anthropic binding on the same model still prices.
    #[test]
    fn claude_client_login_binding_skips_catalog_api_pricing() {
        let mut config = config_with_binding(
            "claude_login_opus",
            "https://api.anthropic.com/v1",
            "claude-opus-4-6",
            None,
        );
        config
            .route
            .get_mut("costs")
            .unwrap()
            .first_mut()
            .unwrap()
            .auth_style = Some(ProviderAuthStyle::ClaudeClientLogin);
        let api_binding = config_with_binding(
            "anthropic_api_opus",
            "https://api.anthropic.com/v1",
            "claude-opus-4-6",
            None,
        );
        config
            .route
            .insert("api-opus".into(), api_binding.route["costs"].clone());

        let catalog = catalog_with("anthropic", "claude-opus-4-6", 15.0, 75.0);
        let base_usage = crate::observability::TokenUsage {
            provider: "claude_login_opus".into(),
            model: "claude-opus-4-6".into(),
            prompt_tokens: 1000,
            completion_tokens: 500,
            total_tokens: 1500,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_tokens_in_prompt: Some(false),
            cache_read_reported: None,
            cache_write_reported: None,
            recorded_at: 1_700_000_000,
            input_output_complete: Some(true),
            upstream_model: Some("claude-opus-4-6".into()),
            reasoning_tokens: None,
            client_harness: None,
            purpose: crate::observability::UsagePurpose::Request,
            record_price: Default::default(),
        };

        let pricing = RecordPricing::new(config.clone(), catalog.clone());
        assert!(
            pricing.price(&base_usage).is_none(),
            "subscription pass-through binding should stay unpriced by models.dev catalog"
        );
        let api_usage = crate::observability::TokenUsage {
            provider: "anthropic_api_opus".into(),
            model: "api-opus".into(),
            ..base_usage
        };
        let priced = pricing
            .price(&api_usage)
            .expect("API-key Anthropic binding should still price from catalog");
        assert!(priced.total_cost > 0.0);
    }

    #[test]
    fn record_pricing_respects_historical_effective_from_by_usage_timestamp() {
        let mut config = config_with_binding(
            "alpha",
            "https://gateway.example.test/v1",
            "route-model",
            None,
        );
        config.pricing.table = Some(PricingTable {
            default_unknown_model_price: None,
            models: vec![
                crate::observability::pricing::ModelPriceEntry {
                    provider: "alpha".into(),
                    model: "route-model".into(),
                    effective_from: None,
                    price: ModelPrice {
                        input_per_1k_tokens: 1.0,
                        output_per_1k_tokens: 2.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
                crate::observability::pricing::ModelPriceEntry {
                    provider: "alpha".into(),
                    model: "route-model".into(),
                    effective_from: Some("2026-06-01".into()),
                    price: ModelPrice {
                        input_per_1k_tokens: 3.0,
                        output_per_1k_tokens: 6.0,
                        currency: "USD".into(),
                        cache: None,
                        tiers: vec![],
                    },
                },
            ],
        });
        let pricing = RecordPricing::new(config, crate::models_dev::Catalog::empty());
        let t_jun = crate::observability::pricing::parse_effective_from_unix("2026-06-01").unwrap();
        let before = crate::observability::TokenUsage {
            provider: "alpha".into(),
            model: "route-model".into(),
            prompt_tokens: 1000,
            completion_tokens: 0,
            total_tokens: 1000,
            recorded_at: t_jun - 1,
            input_output_complete: Some(true),
            ..Default::default()
        };
        let after = crate::observability::TokenUsage {
            recorded_at: t_jun,
            ..before.clone()
        };
        assert_eq!(pricing.price(&before).unwrap().total_cost, 1.0);
        assert_eq!(pricing.price(&after).unwrap().total_cost, 3.0);
    }
}
