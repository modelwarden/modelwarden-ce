//! Read-only Routing view of each binding's effective thinking levels.
//!
//! The forward path and this module call the same
//! [`crate::thinking_profiles::client_binding_thinking`] helper. The snapshot
//! only adds the source label and the route/binding identity; it does not
//! re-implement precedence.

use std::collections::HashMap;

use mw_core::config::{ModelLimitConfig, ModelWardenConfig};
use mw_core::types::RouteProviderThinkingSnapshot;

use crate::dashboard_catalog::CatalogStore;
use crate::route::persisted_thinking_profile;
use crate::thinking_profiles::{client_binding_thinking, profile_from_discovered_limit};

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn snapshots_for_config(
    config: &ModelWardenConfig,
    live_limits: &HashMap<String, ModelLimitConfig>,
    catalogs: &CatalogStore,
) -> Vec<RouteProviderThinkingSnapshot> {
    let mut rows = Vec::new();
    let mut route_keys: Vec<&String> = config
        .route
        .keys()
        .filter(|key| !key.starts_with('_'))
        .collect();
    route_keys.sort();

    for route_key in route_keys {
        let Some(providers) = config.route.get(route_key) else {
            continue;
        };
        let Some(provider) = providers.first() else {
            continue;
        };
        let binding_index = 0;
        {
            let Ok(resolved) = config.resolve_provider_metadata(provider) else {
                rows.push(RouteProviderThinkingSnapshot {
                    route_key: route_key.clone(),
                    binding_index,
                    provider_ref: provider
                        .provider_ref
                        .clone()
                        .unwrap_or_else(|| provider.name.clone()),
                    priority: provider.priority,
                    levels: Vec::new(),
                    source: None,
                    default_only: false,
                });
                continue;
            };
            let provider_ref = provider
                .provider_ref
                .clone()
                .unwrap_or_else(|| provider.name.clone());
            let model = resolved.model.trim();
            let live_limit = live_limits.get(&model.to_ascii_lowercase());
            let live_profile = live_limit.and_then(profile_from_discovered_limit);
            let catalog_metadata =
                catalogs.binding_metadata(&config.provider_security, &resolved, live_limits);
            let private_catalog_limit = catalog_metadata.owner_limit_for(&resolved).cloned();
            let private_catalog = private_catalog_limit
                .as_ref()
                .and_then(profile_from_discovered_limit);
            let stored = persisted_thinking_profile(
                config,
                &resolved,
                &provider_ref,
                &resolved.endpoint,
                provider.models_dev_provider.as_deref(),
                model,
            );
            let synthetic_allowed = catalog_metadata.allows_synthetic_for_provider(&resolved);

            let effective = if config.enabled {
                client_binding_thinking(
                    provider.thinking.as_ref(),
                    model,
                    synthetic_allowed,
                    private_catalog.as_ref(),
                    live_profile.as_ref(),
                    stored.as_ref(),
                    config.proxy.learned_thinking_max_age_days,
                    // The same rank the request path uses, so the source
                    // this view shows is the source the request path picked.
                    config.proxy.catalog_over_guess,
                    || crate::thinking_profiles::catalog_profile_for_binding(config, &resolved),
                )
            } else {
                None
            };
            let declared_reasoning = config
                .provider_models
                .get(&provider_ref)
                .and_then(|model| model.capabilities.as_ref())
                .and_then(|capabilities| capabilities.reasoning);
            let reasoning = declared_reasoning
                .or_else(|| live_limit.and_then(|limit| limit.reasoning))
                .or_else(|| {
                    private_catalog_limit
                        .as_ref()
                        .and_then(|limit| limit.reasoning)
                });
            let levels = effective
                .as_ref()
                .map(|resolved| {
                    resolved
                        .profile
                        .supported
                        .keys()
                        .map(|level| level.as_str().to_string())
                        .collect()
                })
                .unwrap_or_default();

            rows.push(RouteProviderThinkingSnapshot {
                route_key: route_key.clone(),
                binding_index,
                provider_ref,
                priority: provider.priority,
                levels,
                source: effective.as_ref().map(|resolved| resolved.source),
                default_only: effective.is_none() && reasoning == Some(true),
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::{ProviderConfig, ThinkingOverride};
    use mw_core::types::{ProviderFormat, ThinkingSource};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn provider(name: &str, model: &str, priority: u32) -> ProviderConfig {
        ProviderConfig {
            name: name.into(),
            endpoint: "https://one.example/v1".into(),
            model: model.into(),
            format: ProviderFormat::OpenAI,
            priority,
            ..ProviderConfig::default()
        }
    }

    fn thinking(levels: &[&str]) -> Option<ThinkingOverride> {
        Some(ThinkingOverride {
            levels: levels
                .iter()
                .map(|level| ((*level).to_string(), (*level).to_string()))
                .collect::<BTreeMap<_, _>>(),
        })
    }

    fn discovered_limit(levels: &[&str], reasoning: bool) -> ModelLimitConfig {
        let variants = levels.iter().map(|level| {
            (
                (*level).to_string(),
                json!({"reasoning_effort": *level, "reasoningEffort": *level}),
            )
        });
        ModelLimitConfig {
            context: 200_000,
            output: 8_192,
            reasoning: Some(reasoning),
            variants: Some(serde_json::Value::Object(variants.collect())),
            ..ModelLimitConfig::default()
        }
    }

    fn fixture() -> (ModelWardenConfig, HashMap<String, ModelLimitConfig>) {
        let mut config = ModelWardenConfig::default_valid();
        let mut operator = provider("operator-binding", "c9-operator-model", 0);
        operator.thinking = thinking(&["low", "high"]);
        let discovery = provider("discovery-binding", "c9-discovery-model", 0);
        let none = provider("none-binding", "c9-none-model", 0);
        config
            .route
            .insert("c9-operator-route".into(), vec![operator]);
        config
            .route
            .insert("c9-discovery-route".into(), vec![discovery]);
        config.route.insert("c9-none-route".into(), vec![none]);

        let live = HashMap::from([(
            "c9-discovery-model".to_string(),
            discovered_limit(&["medium", "high"], true),
        )]);
        (config, live)
    }

    #[test]
    fn snapshot_reports_operator_discovery_and_no_source_per_binding() {
        let (config, live) = fixture();
        let snapshots = snapshots_for_config(&config, &live, &CatalogStore::default());

        assert_eq!(snapshots.len(), 3);
        let operator = snapshots
            .iter()
            .find(|row| row.provider_ref == "operator-binding")
            .expect("operator row");
        assert_eq!(operator.levels, vec!["low".to_string(), "high".to_string()]);
        assert_eq!(operator.source, Some(ThinkingSource::Operator));

        let discovery = snapshots
            .iter()
            .find(|row| row.provider_ref == "discovery-binding")
            .expect("discovery row");
        assert_eq!(
            discovery.levels,
            vec!["medium".to_string(), "high".to_string()]
        );
        assert_eq!(discovery.source, Some(ThinkingSource::Provider));

        let none = snapshots
            .iter()
            .find(|row| row.provider_ref == "none-binding")
            .expect("none row");
        assert!(none.levels.is_empty());
        assert_eq!(none.source, None);
        assert!(!none.default_only);
    }

    #[test]
    fn snapshot_marks_default_only_when_reasoning_has_no_levels() {
        let mut config = ModelWardenConfig::default_valid();
        config.route.insert(
            "c9-default".into(),
            vec![provider("default-binding", "c9-default-model", 0)],
        );
        let live = HashMap::from([(
            "c9-default-model".to_string(),
            ModelLimitConfig {
                context: 200_000,
                output: 8_192,
                reasoning: Some(true),
                ..ModelLimitConfig::default()
            },
        )]);

        let snapshots = snapshots_for_config(&config, &live, &CatalogStore::default());

        assert_eq!(snapshots.len(), 1);
        assert!(snapshots[0].levels.is_empty());
        assert_eq!(snapshots[0].source, None);
        assert!(snapshots[0].default_only);
    }

    /// The Routing page now shows this snapshot's levels for a binding without
    /// an operator map, so the catalog's levels must reach the snapshot only
    /// where the request path would apply them: with `proxy.models_dev_levels`
    /// covering the binding's format, never once an upstream rejected the
    /// mapping for this import, and never over an operator map. A model in the
    /// built-in table is labelled as such.
    #[test]
    fn snapshot_takes_catalog_levels_only_where_the_request_path_would() {
        use crate::thinking_profiles::tests::{TEST_CATALOG_IMPORT, catalog_with};
        let _guard = crate::handlers::admin::tests::MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let model = "fixture-surface-levels-model";
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = catalog_with(
            "deepseek",
            model,
            &["low", "high", "max"],
            TEST_CATALOG_IMPORT,
        );

        let config_with = |levels: mw_core::models_dev::ModelsDevLevels,
                           thinking_map: Option<ThinkingOverride>| {
            let mut config = ModelWardenConfig::default_valid();
            config.proxy.models_dev_levels = levels;
            let mut catalog_binding = provider("catalog-binding", model, 0);
            catalog_binding.endpoint = "https://api.deepseek.com/v1".into();
            catalog_binding.thinking = thinking_map;
            let table_binding = provider("table-binding", "gemini-3-flash", 0);
            config
                .route
                .insert("levels-catalog-route".into(), vec![catalog_binding]);
            config
                .route
                .insert("levels-table-route".into(), vec![table_binding]);
            config
        };
        let row = |snapshots: &[RouteProviderThinkingSnapshot], name: &str| {
            snapshots
                .iter()
                .find(|row| row.provider_ref == name)
                .cloned()
                .expect("row")
        };

        let on = snapshots_for_config(
            &config_with(mw_core::models_dev::ModelsDevLevels::All, None),
            &HashMap::new(),
            &CatalogStore::default(),
        );
        let catalog = row(&on, "catalog-binding");
        assert_eq!(catalog.source, Some(ThinkingSource::Catalog));
        assert_eq!(catalog.levels, vec!["low", "high", "max"]);
        assert_eq!(
            row(&on, "table-binding").source,
            Some(ThinkingSource::Kinds)
        );

        let off = snapshots_for_config(
            &config_with(mw_core::models_dev::ModelsDevLevels::Off, None),
            &HashMap::new(),
            &CatalogStore::default(),
        );
        let gated = row(&off, "catalog-binding");
        assert!(gated.levels.is_empty(), "{gated:?}");
        assert_eq!(gated.source, None);

        let operator = snapshots_for_config(
            &config_with(
                mw_core::models_dev::ModelsDevLevels::All,
                thinking(&["medium"]),
            ),
            &HashMap::new(),
            &CatalogStore::default(),
        );
        let mapped = row(&operator, "catalog-binding");
        assert_eq!(mapped.source, Some(ThinkingSource::Operator));
        assert_eq!(mapped.levels, vec!["medium"]);

        crate::thinking_profiles::mark_catalog_mapping_bad(
            &mw_core::thinking::CatalogMapping {
                provider: "deepseek".into(),
                fetched_at: TEST_CATALOG_IMPORT.into(),
            },
            model,
        );
        let rejected = snapshots_for_config(
            &config_with(mw_core::models_dev::ModelsDevLevels::All, None),
            &HashMap::new(),
            &CatalogStore::default(),
        );
        let bad = row(&rejected, "catalog-binding");
        assert!(bad.levels.is_empty(), "{bad:?}");
        assert_eq!(bad.source, None);

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = saved;
    }
}
