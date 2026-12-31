use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::HashMap;

use mw_core::config::{
    ConfigError, ModelLimitConfig, ModelWardenConfig, ProviderConfig, validate_config,
};
use mw_core::observability::error_monitoring::{ErrorCategory, ErrorReport, ErrorSeverity};
use serde_json::json;

use crate::auth::sha256_hex;
use crate::operator_api::auth::{
    AuthenticationRequired, require_retained_bearer, require_retained_bearer_mutation,
};
use crate::server::AppState;

/// Tells a catalog client whether inference requires the client key, so a
/// client that sent no key can detect a key-requiring proxy before its first
/// turn.
pub(crate) const CLIENT_AUTH_HEADER: &str = "x-modelwarden-client-auth";

/// `GET /v1/models`. The catalog stays readable without a credential, but a
/// presented key must be valid when a client key is configured, so a stale or
/// wrong key fails here (401) rather than only at the first turn.
pub async fn handle_list_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let key_required = {
        // H685-04: read `(config, client_key)` snapshot without acquiring the
        // global `config_write_lock` pre-auth.
        let config = state.config.read().await;
        let client_key = state.client_key.snapshot();
        let presented = headers.contains_key(header::AUTHORIZATION)
            || headers.contains_key("x-api-key")
            || headers.contains_key(crate::auth::CLIENT_KEY_HEADER);
        let key_required = !matches!(client_key.key_for_config(&config), Ok(None));
        if presented && !crate::auth::validate_catalog_client_key(&headers, &config, &client_key) {
            return (
                StatusCode::UNAUTHORIZED,
                [(CLIENT_AUTH_HEADER, "required")],
                "Invalid API key",
            )
                .into_response();
        }
        key_required
    };
    let auth = if key_required { "required" } else { "none" };
    let Json(body) = list_models(State(state)).await;
    ([(CLIENT_AUTH_HEADER, auth)], Json(body)).into_response()
}

pub(crate) async fn list_models(State(state): State<AppState>) -> Json<serde_json::Value> {
    let config = state.config.read().await;
    // Community Edition only uses each route's raw first binding. An invalid or
    // unavailable first entry cannot borrow a successor's catalog identity.
    let resolved_route = config
        .route
        .iter()
        .map(|(route_name, providers)| {
            (
                route_name.clone(),
                providers
                    .iter()
                    .filter(|provider| provider.enabled)
                    .filter_map(|provider| config.resolve_provider_metadata(provider).ok())
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<HashMap<_, _>>();
    // A route with no usable binding cannot serve a request (the route key
    // matches exactly, so no glob takes over): a client that picked it from
    // this list only got a routing failure.
    let routable = |route: &str| {
        resolved_route
            .get(route)
            .is_some_and(|providers| !providers.is_empty())
    };
    let mut models: Vec<String> = config
        .route
        .keys()
        .filter(|k| !k.starts_with('_') && routable(k.as_str()))
        .cloned()
        .collect();

    // Merge alias IDs into the listing. The state map is the sanitized view
    // refreshed by `on_config_applied`, so it stays consistent with the
    // request path. Defend anyway against collisions with route keys and
    // hidden/dangling targets in case a config was applied without
    // sanitization.
    let effective_aliases = state
        .effective_model_aliases
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    for (alias, target) in &effective_aliases {
        if alias.starts_with('_')
            || target.starts_with('_')
            || !config.route.contains_key(target)
            || !routable(target.as_str())
            || config.route.contains_key(alias)
        {
            continue;
        }
        models.push(alias.clone());
    }
    models.sort();
    models.dedup();

    let configured = config.model_limits.clone();
    let route_discovered = state
        .discovery
        .current(&config, &state.provider_credentials)
        .limits;
    let model_discovered = state
        .model_discovered_limits
        .read()
        .map(|d| d.clone())
        .unwrap_or_default();

    let effective_efforts = crate::thinking_surface::snapshots_for_config(
        &config,
        &model_discovered,
        &state.dashboard_catalogs,
    );
    let data = models
        .iter()
        .map(|model| {
            // Alias entries resolve limits/metadata via their TARGET route key
            // (so discovered/configured limits come from the parent route),
            // then get `id`/`name` rewritten to the alias string.
            let lookup_key = effective_aliases
                .get(model)
                .map(String::as_str)
                .unwrap_or(model.as_str());
            let scoped_metadata = state.dashboard_catalogs.route_metadata(
                &config.provider_security,
                resolved_route
                    .get(lookup_key)
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
                &model_discovered,
            );
            let allow_subscription_fallback = resolved_route
                .get(lookup_key)
                .and_then(|providers| providers.first())
                .is_some_and(|provider| {
                    state
                        .dashboard_catalogs
                        .allows_subscription_fallback(&config.provider_security, provider)
                });
            let mut entry = model_metadata_with_vocabulary_and_fallback(
                lookup_key,
                &configured,
                &route_discovered,
                &scoped_metadata,
                &resolved_route,
                &config.provider_security,
                config.proxy.thinking_vocabulary,
                allow_subscription_fallback,
            );
            inherit_route_efforts(
                &mut entry,
                &config,
                lookup_key,
                &scoped_metadata,
                &effective_efforts,
                &state.dashboard_catalogs,
            );
            // Both native and OpenAI-style catalogs must say the same thing.
            if let Some(reasoning) = entry.get("reasoning").and_then(serde_json::Value::as_bool)
                && let Some(cap) = entry
                    .get_mut("capabilities")
                    .and_then(serde_json::Value::as_object_mut)
                && cap.contains_key("reasoning")
            {
                cap.insert("reasoning".into(), json!(reasoning));
            }
            if lookup_key != model.as_str() {
                entry["id"] = serde_json::json!(model);
                entry["name"] = serde_json::json!(model);
            }
            entry
        })
        .collect::<Vec<_>>();
    let codex_models = models
        .iter()
        .zip(&data)
        .enumerate()
        .map(|(index, (model, metadata))| codex_model_metadata(model, metadata, index as i32 + 1))
        .collect::<Vec<_>>();
    debug_assert_eq!(
        data.len(),
        codex_models.len(),
        "data and models arrays must stay index-aligned"
    );

    Json(serde_json::json!({
        "object": "list",
        "data": data,
        "models": codex_models
    }))
}

const CODEX_BASE_INSTRUCTIONS: &str = "You are Codex, a coding agent running in the Codex CLI. You share a workspace with the user. Follow the user's instructions, applicable AGENTS.md files, and tool safety policies. Use tools to inspect and modify files, keep the user informed, make focused changes, and verify your work before finishing.";

fn codex_model_metadata(
    model: &str,
    metadata: &serde_json::Value,
    priority: i32,
) -> serde_json::Value {
    let reasoning = metadata
        .get("reasoning")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let supported_reasoning_levels = codex_reasoning_levels(metadata, reasoning);
    let default_reasoning_level =
        codex_default_reasoning_level(metadata, reasoning, &supported_reasoning_levels);
    let capabilities = metadata.get("capabilities");
    let supports_image = capability_bool(capabilities, &["input", "image"]).unwrap_or(false);
    // Missing selected metadata does not establish tool support.
    // Keep the native Codex projection conservative.
    let supports_tools = capability_bool(capabilities, &["toolcall"]).unwrap_or(false);
    let supports_parallel_tools =
        capability_bool(capabilities, &["parallel_tool_calls"]).unwrap_or(false);
    let supports_verbosity = capability_bool(capabilities, &["verbosity"]).unwrap_or(false);
    let supports_search = capability_bool(capabilities, &["web_search"])
        .or_else(|| capability_bool(capabilities, &["search"]))
        .unwrap_or(false);
    let web_search_tool_type = capabilities
        .and_then(|value| value.pointer("/codex/web_search_tool_type"))
        .and_then(serde_json::Value::as_str)
        .filter(|value| matches!(*value, "text" | "text_and_image"))
        .unwrap_or(if supports_image {
            "text_and_image"
        } else {
            "text"
        });
    let supports_fast = capability_bool(capabilities, &["codex", "fast"]).unwrap_or(false);
    let supports_image_detail_original =
        capability_bool(capabilities, &["codex", "image_detail_original"])
            .unwrap_or(supports_image);
    let multi_agent_version =
        if capability_bool(capabilities, &["codex", "multi_agent_v2"]) == Some(true) {
            Some("v2")
        } else if capability_bool(capabilities, &["codex", "multi_agent_v1"]) == Some(true) {
            Some("v1")
        } else {
            None
        };
    // Codex deserializes these as Option<i64>. A present zero is a real
    // context limit, so it makes the client's usable window and derived
    // auto-compaction limit zero. Keep provider-unknown/non-positive values
    // unknown in the native projection; the generic model record retains the
    // provider's source-of-truth capability/limit semantics.
    let context_window = metadata
        .get("context")
        .and_then(serde_json::Value::as_u64)
        .filter(|context| *context > 0);
    // The route's `context` is the limit enforced by request preflight after
    // configured limits and the selected binding have been applied.
    // A provider catalog can expose a larger optional/native maximum, but
    // advertising that value to Codex would let a custom profile grow beyond
    // the proxy's accepted window and then fail hard at request time.
    let max_context_window = context_window;
    let display_name = metadata
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(model);
    let description = metadata
        .get("description")
        .and_then(serde_json::Value::as_str)
        .filter(|description| !description.trim().is_empty())
        .unwrap_or("ModelWarden route");
    // Codex's native catalog accepts text/image/audio input kinds, while the
    // generic OpenAI model record above remains the source of truth for every
    // provider capability. Do not advertise upstream video as a Codex input
    // modality until the stock client accepts that enum.
    let mut input_modalities = Vec::new();
    if capability_bool(capabilities, &["input", "text"]).unwrap_or(true) {
        input_modalities.push("text");
    }
    if supports_image {
        input_modalities.push("image");
    }
    if capability_bool(capabilities, &["input", "audio"]) == Some(true) {
        input_modalities.push("audio");
    }
    let additional_speed_tiers = if supports_fast {
        serde_json::json!(["fast"])
    } else {
        serde_json::json!([])
    };
    let service_tiers = if supports_fast {
        serde_json::json!([{
            "id": "priority",
            "name": "Fast",
            "description": "Faster responses, increased usage"
        }])
    } else {
        serde_json::json!([])
    };

    serde_json::json!({
        "slug": model,
        "display_name": display_name,
        "description": description,
        "default_reasoning_level": default_reasoning_level,
        "supported_reasoning_levels": supported_reasoning_levels,
        "shell_type": "shell_command",
        "visibility": "list",
        "supported_in_api": true,
        "priority": priority,
        "additional_speed_tiers": additional_speed_tiers,
        "service_tiers": service_tiers,
        "default_service_tier": null,
        "availability_nux": null,
        "upgrade": null,
        "base_instructions": CODEX_BASE_INSTRUCTIONS,
        "model_messages": null,
        "include_skills_usage_instructions": false,
        "supports_reasoning_summaries": reasoning,
        "supports_reasoning_summary_parameter": reasoning,
        "default_reasoning_summary": if reasoning { "auto" } else { "none" },
        "support_verbosity": supports_verbosity,
        "default_verbosity": if supports_verbosity { Some("medium") } else { None },
        "apply_patch_tool_type": if supports_tools { Some("freeform") } else { None },
        "web_search_tool_type": web_search_tool_type,
        "truncation_policy": {"mode": "tokens", "limit": 10_000},
        "supports_parallel_tool_calls": supports_parallel_tools,
        "supports_image_detail_original": supports_image_detail_original,
        "context_window": context_window,
        "max_context_window": max_context_window,
        "auto_compact_token_limit": null,
        "comp_hash": format!(
            "modelwarden:{model}:{}",
            context_window.unwrap_or_default()
        ),
        "effective_context_window_percent": 95,
        "experimental_supported_tools": [],
        "input_modalities": input_modalities,
        "supports_search_tool": supports_search,
        "use_responses_lite": false,
        "auto_review_model_override": null,
        "tool_mode": null,
        "multi_agent_version": multi_agent_version
    })
}

fn capability_bool(capabilities: Option<&serde_json::Value>, path: &[&str]) -> Option<bool> {
    let mut value = capabilities?;
    for segment in path {
        value = value.get(*segment)?;
    }
    value.as_bool()
}

fn codex_reasoning_levels(metadata: &serde_json::Value, reasoning: bool) -> Vec<serde_json::Value> {
    if !reasoning {
        return Vec::new();
    }

    // `default` (a model that reports no levels) is not a Codex effort: it is
    // filtered out here so Codex never offers it and never sends the literal
    // string "default" as a reasoning effort.
    let canonical_variants = metadata
        .get("variants")
        .map(canonical_api_reasoning_variants);
    let variants = canonical_variants
        .as_ref()
        .and_then(serde_json::Value::as_object);
    let mut levels = mw_core::thinking::ThinkingLevel::ALL
        .into_iter()
        .filter(|level| variants.is_some_and(|variants| variants.contains_key(level.as_str())))
        .map(|level| {
            serde_json::json!({
                "description": reasoning_effort_description(level.as_str()),
                "effort": level.as_str()
            })
        })
        .collect::<Vec<_>>();
    let supports_ultra = capability_bool(metadata.get("capabilities"), &["codex", "ultra"])
        == Some(true)
        && (capability_bool(metadata.get("capabilities"), &["codex", "multi_agent_v1"])
            == Some(true)
            || capability_bool(metadata.get("capabilities"), &["codex", "multi_agent_v2"])
                == Some(true))
        && levels.iter().any(|level| level["effort"] == "max");
    if supports_ultra {
        levels.push(serde_json::json!({
            "description": reasoning_effort_description("ultra"),
            "effort": "ultra"
        }));
    }
    levels
}

fn codex_default_reasoning_level(
    metadata: &serde_json::Value,
    reasoning: bool,
    supported: &[serde_json::Value],
) -> Option<String> {
    if !reasoning {
        return None;
    }
    let supports = |effort: &str| {
        supported
            .iter()
            .any(|item| item.get("effort").and_then(serde_json::Value::as_str) == Some(effort))
    };
    let configured = metadata
        .get("options")
        .and_then(|options| {
            options
                .get("reasoningEffort")
                .or_else(|| options.get("reasoning_effort"))
        })
        .and_then(serde_json::Value::as_str)
        .and_then(mw_core::thinking::ThinkingLevel::parse)
        .map(mw_core::thinking::ThinkingLevel::as_str)
        .filter(|effort| supports(effort));
    if let Some(configured) = configured {
        return Some(configured.into());
    }
    if supports("medium") {
        Some("medium".into())
    } else {
        supported
            .iter()
            .find_map(|item| item.get("effort").and_then(serde_json::Value::as_str))
            .filter(|effort| *effort != "ultra")
            .map(str::to_string)
    }
}

fn reasoning_effort_description(effort: &str) -> &'static str {
    match effort {
        "off" => "No additional reasoning",
        "low" => "Fast responses with lighter reasoning",
        "medium" => "Balances speed and reasoning depth for everyday tasks",
        "high" => "Greater reasoning depth for complex problems",
        "xhigh" => "Extra high reasoning depth for complex problems",
        "max" => "Maximum API reasoning depth for supported models",
        "ultra" => "Maximum reasoning with automatic task delegation",
        _ => "Provider-defined reasoning level",
    }
}

/// Test-facing convenience wrapper: the shipped default vocabulary.
#[cfg(test)]
fn model_metadata(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
) -> serde_json::Value {
    model_metadata_with_vocabulary(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        mw_core::thinking::ThinkingVocabulary::default(),
    )
}

#[cfg(test)]
fn model_metadata_with_vocabulary(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
) -> serde_json::Value {
    model_metadata_with_vocabulary_and_fallback(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        vocabulary,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn model_metadata_with_vocabulary_and_fallback(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
    allow_subscription_fallback: bool,
) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "id": model,
        "object": "model",
        "created": 0,
        "owned_by": "modelwarden",
        // Default display name to the route key so `/v1/models` exposes unique
        // labels. Upstream and configured model display names are intentionally
        // not applied to route entries because multiple routes can share a model.
        "name": model
    });

    if let Some(limit) = resolve_model_limit_with_vocabulary_and_fallback(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        vocabulary,
        allow_subscription_fallback,
    ) {
        apply_limit(&mut entry, &limit);
    }

    entry
}

/// Test-facing convenience wrapper: the shipped default vocabulary.
#[cfg(test)]
pub(crate) fn resolve_model_limit(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
) -> Option<ModelLimitConfig> {
    resolve_model_limit_with_vocabulary(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        mw_core::thinking::ThinkingVocabulary::default(),
    )
}

#[cfg(test)]
pub(crate) fn resolve_model_limit_with_vocabulary(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
) -> Option<ModelLimitConfig> {
    resolve_model_limit_with_vocabulary_and_fallback(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        vocabulary,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_model_limit_with_vocabulary_and_fallback(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
    allow_subscription_fallback: bool,
) -> Option<ModelLimitConfig> {
    // Explicit route-keyed config wins for the fields it states. An entry that
    // states no variants (and does not declare `reasoning: false`) is a
    // limits-only override, so reasoning/options/variants fall through to the
    // lower tiers instead of silently erasing the provider's efforts.
    if let Some((key, entry)) = find_limit_entry_for_model(model, configured) {
        let mut limit = entry.clone();
        inherit_missing_metadata(&mut limit, model_discovered.get(model));
        let route_source = route_discovered.get(model).filter(|candidate| {
            allow_subscription_fallback
                || capability_bool(
                    candidate.capabilities.as_ref(),
                    &["codex", "discovery_fallback"],
                ) != Some(true)
        });
        inherit_missing_metadata(&mut limit, route_source);
        // Resolve the lower tiers without the explicit entry itself so a
        // route named like its upstream model cannot shadow the discovered
        // metadata it is meant to inherit.
        let lower_configured = configured
            .iter()
            .filter(|(candidate, _)| candidate.as_str() != key)
            .map(|(candidate, value)| (candidate.clone(), value.clone()))
            .collect::<HashMap<_, _>>();
        if let Some(inherited) = resolve_lower_tier_limit(
            model,
            &lower_configured,
            route_discovered,
            model_discovered,
            route,
            provider_security,
            vocabulary,
            allow_subscription_fallback,
        ) {
            // Limits, named efforts and modalities are independent. Changing a
            // route's effort set must not erase the provider's image or tool flags.
            inherit_public_capabilities(&mut limit, inherited.capabilities.as_ref());
            if limit.variants.is_some()
                || limit.reasoning == Some(false)
                || inherited.variants.is_none()
            {
                return Some(limit);
            }
            if limit.reasoning.is_none() {
                limit.reasoning = inherited.reasoning;
            }
            // An explicit default effort that the inherited variants do
            // not offer (hand-edited config) must not survive: fall back
            // to the inherited default instead.
            let stale_default = limit
                .options
                .as_ref()
                .and_then(|options| {
                    options
                        .get("reasoningEffort")
                        .or_else(|| options.get("reasoning_effort"))
                })
                .and_then(serde_json::Value::as_str)
                .and_then(mw_core::thinking::ThinkingLevel::parse)
                .is_some_and(|default| {
                    !inherited
                        .variants
                        .as_ref()
                        .and_then(serde_json::Value::as_object)
                        .is_some_and(|variants| {
                            variants.keys().any(|name| {
                                mw_core::thinking::ThinkingLevel::parse(name) == Some(default)
                            })
                        })
                });
            if limit.options.is_none() || stale_default {
                limit.options = inherited.options;
            }
            limit.variants = inherited.variants;
        }
        return Some(limit);
    }

    resolve_lower_tier_limit(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        vocabulary,
        allow_subscription_fallback,
    )
}

/// Normalize a route-discovered limit for Community Edition: unknown context
/// cannot advertise output-only token counts, and reasoning variants expand to
/// the configured thinking vocabulary with a valid canonical default.
fn normalize_route_discovered_limit(
    mut limit: ModelLimitConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
) -> Option<ModelLimitConfig> {
    if limit.context == 0 {
        limit.output = 0;
    }
    if let Some(variants) = limit
        .variants
        .as_ref()
        .and_then(serde_json::Value::as_object)
    {
        let levels = variants
            .keys()
            .filter(|name| !name.eq_ignore_ascii_case("ultra"))
            .filter_map(|name| mw_core::thinking::ThinkingLevel::parse(name))
            .collect::<std::collections::BTreeSet<_>>();
        if !levels.is_empty() {
            let advertised: std::collections::BTreeSet<_> = if vocabulary.presents_user_vocabulary()
            {
                mw_core::thinking::ThinkingLevel::ALL.into_iter().collect()
            } else {
                levels
            };
            let default = limit
                .options
                .as_ref()
                .and_then(|options| {
                    options
                        .get("reasoningEffort")
                        .or_else(|| options.get("reasoning_effort"))
                })
                .and_then(serde_json::Value::as_str)
                .and_then(mw_core::thinking::ThinkingLevel::parse)
                .filter(|level| advertised.contains(level))
                .or_else(|| {
                    advertised
                        .contains(&mw_core::thinking::ThinkingLevel::Medium)
                        .then_some(mw_core::thinking::ThinkingLevel::Medium)
                })
                .or_else(|| advertised.iter().next().copied());
            let canonical_variants = advertised
                .iter()
                .map(|level| {
                    (
                        level.as_str().to_string(),
                        serde_json::json!({
                            "reasoningEffort": level.as_str(),
                            "reasoning_effort": level.as_str()
                        }),
                    )
                })
                .collect::<serde_json::Map<_, _>>();
            limit.variants = Some(serde_json::Value::Object(canonical_variants));
            limit.options = default.map(|level| {
                serde_json::json!({
                    "reasoningEffort": level.as_str(),
                    "reasoning_effort": level.as_str()
                })
            });
        }
    }
    let has_content = limit.context > 0
        || limit.output > 0
        || limit.input.is_some()
        || limit.reasoning.is_some()
        || limit.options.is_some()
        || limit.variants.is_some()
        || limit.capabilities.is_some()
        || limit.description.is_some();
    has_content.then_some(limit)
}

/// Route-aggregate discovery, then primary-binding configured/discovered
/// metadata, then fallbacks. Everything below an explicit route-keyed entry.
#[allow(clippy::too_many_arguments)]
fn resolve_lower_tier_limit(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
    allow_subscription_fallback: bool,
) -> Option<ModelLimitConfig> {
    let mut limit = resolve_lower_tier_limit_inner(
        model,
        configured,
        route_discovered,
        model_discovered,
        route,
        provider_security,
        vocabulary,
        allow_subscription_fallback,
    )?;
    if let Some(primary) = primary_route_provider(model, route)
        && let Some(hints) = models_dev_catalog_capabilities(primary, &primary.model)
    {
        inherit_public_capabilities(&mut limit, Some(&hints));
    }
    Some(limit)
}

/// The models.dev catalog's capability hints for a route's primary binding,
/// when the loaded catalog lists usable ones.
fn models_dev_catalog_capabilities(
    primary: &ProviderConfig,
    primary_model: &str,
) -> Option<serde_json::Value> {
    let provider_id = models_dev_provider_id(primary)?;
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(|error| error.into_inner());
    let entry = catalog
        .providers
        .get(&provider_id)?
        .models
        .get(&mw_core::models_dev::catalog_model_key(primary_model))?;
    let capabilities = entry.capabilities.as_ref()?.to_capabilities_json();
    // An empty hint object says nothing usable.
    let object = capabilities.as_object()?;
    (!object.is_empty()).then_some(capabilities)
}

#[allow(clippy::too_many_arguments)]
fn resolve_lower_tier_limit_inner(
    model: &str,
    configured: &HashMap<String, ModelLimitConfig>,
    route_discovered: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
    allow_subscription_fallback: bool,
) -> Option<ModelLimitConfig> {
    if let Some(limit) = route_discovered.get(model).cloned() {
        let is_synthetic_fallback = capability_bool(
            limit.capabilities.as_ref(),
            &["codex", "discovery_fallback"],
        ) == Some(true);
        if is_synthetic_fallback {
            if allow_subscription_fallback {
                if let Some(current) =
                    scoped_chatgpt_route_limit(model, model_discovered, route, provider_security)
                {
                    return normalize_route_discovered_limit(current, vocabulary);
                }
                return normalize_route_discovered_limit(limit, vocabulary);
            }
            // Authority revoked/removed: ignore cached synthetic fallback and
            // fall through to public model discovery / explicit overrides.
        } else if let Some(normalized) = normalize_route_discovered_limit(limit, vocabulary) {
            return Some(normalized);
        }
        // An empty discovery result carries no metadata. Keep looking for
        // binding declarations or catalog hints just as for an absent result.
    }

    let primary = primary_route_provider(model, route)?;
    let primary_model = primary.model.trim();
    let single_binding = std::slice::from_ref(primary);

    if !primary_model.is_empty() {
        if let Some(mut limit) = find_limit_for_model(primary_model, configured).cloned() {
            inherit_missing_metadata(&mut limit, model_discovered.get(primary_model));
            let route_source = route_discovered.get(model).filter(|candidate| {
                allow_subscription_fallback
                    || capability_bool(
                        candidate.capabilities.as_ref(),
                        &["codex", "discovery_fallback"],
                    ) != Some(true)
            });
            inherit_missing_metadata(&mut limit, route_source);
            constrain_fallback_reasoning(
                &mut limit,
                Some(single_binding),
                configured,
                model_discovered,
                provider_security,
                vocabulary,
                allow_subscription_fallback,
            );
            return Some(limit);
        }
        if let Some(mut limit) = model_discovered.get(primary_model).cloned() {
            constrain_fallback_reasoning(
                &mut limit,
                Some(single_binding),
                configured,
                model_discovered,
                provider_security,
                vocabulary,
                allow_subscription_fallback,
            );
            return Some(limit);
        }
    }

    if allow_subscription_fallback && is_chatgpt_subscription_provider(primary, provider_security) {
        let mut limit = chatgpt_subscription_limit();
        constrain_fallback_reasoning(
            &mut limit,
            Some(single_binding),
            configured,
            model_discovered,
            provider_security,
            vocabulary,
            allow_subscription_fallback,
        );
        return Some(limit);
    }

    if let Some(mut limit) = explicit_route_thinking_limit(Some(single_binding), vocabulary) {
        if let Some(catalog) = models_dev_advertisement_limit(primary, primary_model) {
            if limit.context == 0 {
                limit.context = catalog.context;
            }
            if limit.output == 0 {
                limit.output = catalog.output;
            }
        }
        return Some(limit);
    }

    if let Some(mut limit) = models_dev_advertisement_limit(primary, primary_model) {
        constrain_fallback_reasoning(
            &mut limit,
            Some(single_binding),
            configured,
            model_discovered,
            provider_security,
            vocabulary,
            allow_subscription_fallback,
        );
        return Some(limit);
    }

    None
}

/// Advertisement-only models.dev consumption (display tier).
fn models_dev_advertisement_limit(
    primary: &ProviderConfig,
    primary_model: &str,
) -> Option<ModelLimitConfig> {
    let provider_id = models_dev_provider_id(primary)?;
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(|error| error.into_inner());
    let entry = catalog
        .providers
        .get(&provider_id)?
        .models
        .get(&mw_core::models_dev::catalog_model_key(primary_model))?;
    let context = entry.context.unwrap_or(0);
    let output = entry.output.unwrap_or(0);
    let capabilities = entry
        .capabilities
        .as_ref()
        .map(|hints| hints.to_capabilities_json());
    let usable_capabilities = capabilities
        .as_ref()
        .and_then(|capabilities| capabilities.as_object())
        .is_some_and(|object| !object.is_empty());
    if context > 0 || output > 0 || entry.reasoning_capable || usable_capabilities {
        return Some(ModelLimitConfig {
            context,
            output,
            capabilities: usable_capabilities.then(|| capabilities.expect("usable")),
            ..Default::default()
        });
    }
    None
}

/// Resolve the primary binding's models.dev provider id: the per-binding
/// `models_dev_provider` override (lowercased) if set, else the static
/// host→provider-id map on the binding's endpoint host.
fn models_dev_provider_id(provider: &ProviderConfig) -> Option<String> {
    mw_core::models_dev::provider_id_for(provider)
}

#[cfg(test)]
fn models_dev_provider_for_endpoint(endpoint: &str) -> Option<&'static str> {
    mw_core::models_dev::provider_for_endpoint(endpoint)
}

/// Require a profile for every participating binding. The official API
/// contract is scoped to its exact origin. A model name alone is insufficient.
fn explicit_route_thinking_limit(
    bindings: Option<&[ProviderConfig]>,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
) -> Option<ModelLimitConfig> {
    let bindings: Vec<&ProviderConfig> = bindings?
        .iter()
        .filter(|provider| provider.enabled)
        .collect();
    if bindings.is_empty() {
        return None;
    }
    let mut common: Option<std::collections::BTreeSet<mw_core::thinking::ThinkingLevel>> = None;
    for provider in bindings {
        let profile = match provider.thinking.as_ref() {
            Some(override_) => override_.to_profile().ok()?,
            None => crate::thinking_profiles::public_openai_profile(provider)?.profile,
        };
        if profile.is_empty() {
            return None;
        }
        let levels = profile
            .supported
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        common = Some(match common {
            None => levels,
            Some(previous) => previous.intersection(&levels).copied().collect(),
        });
    }
    let common = common.filter(|levels| !levels.is_empty())?;
    let common = if vocabulary.presents_user_vocabulary() {
        mw_core::thinking::ThinkingLevel::ALL.into_iter().collect()
    } else {
        common
    };
    let variants = common
        .iter()
        .map(|level| {
            (
                level.as_str().to_string(),
                json!({
                    "reasoningEffort": level.as_str(),
                    "reasoning_effort": level.as_str()
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let default = common
        .contains(&mw_core::thinking::ThinkingLevel::Medium)
        .then_some(mw_core::thinking::ThinkingLevel::Medium)
        .or_else(|| common.iter().next().copied())?;
    Some(ModelLimitConfig {
        reasoning: Some(true),
        options: Some(json!({
            "reasoningEffort": default.as_str(),
            "reasoning_effort": default.as_str()
        })),
        variants: Some(serde_json::Value::Object(variants)),
        ..Default::default()
    })
}

/// Constrain fallback reasoning levels to the common set every failover
/// binding can honor.
#[allow(clippy::too_many_arguments)]
fn constrain_fallback_reasoning(
    limit: &mut ModelLimitConfig,
    bindings: Option<&[ProviderConfig]>,
    configured: &HashMap<String, ModelLimitConfig>,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
    vocabulary: mw_core::thinking::ThinkingVocabulary,
    allow_subscription_fallback: bool,
) {
    let Some(bindings) = bindings else {
        disable_reasoning_advertisement(limit);
        return;
    };
    let enabled_bindings: Vec<&ProviderConfig> = bindings
        .iter()
        .filter(|provider| provider.enabled)
        .collect();
    if enabled_bindings.is_empty() {
        disable_reasoning_advertisement(limit);
        return;
    }
    // Per binding: `Some(levels)` when it names the levels it accepts,
    // `None` when it supports reasoning but names none (it then offers only
    // `default` on its own). A veto (not reasoning, or no contract at all)
    // disables the route advertisement below either way.
    let mut per_binding: Vec<Option<std::collections::BTreeSet<mw_core::thinking::ThinkingLevel>>> =
        Vec::with_capacity(enabled_bindings.len());
    for provider in enabled_bindings {
        let binding_model = provider.model.trim();
        if binding_model.is_empty() {
            disable_reasoning_advertisement(limit);
            return;
        }
        let chatgpt = is_chatgpt_subscription_provider(provider, provider_security);
        let profile = provider
            .thinking
            .as_ref()
            .and_then(|thinking| thinking.to_profile().ok());
        let discovered = find_limit_for_model(binding_model, configured)
            .or_else(|| model_discovered.get(binding_model));
        let levels = if let Some(profile) = profile {
            let levels = profile
                .supported
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            (!levels.is_empty()).then_some(levels)
        } else if let Some(binding_limit) = discovered {
            if binding_limit.reasoning != Some(true) {
                disable_reasoning_advertisement(limit);
                return;
            }
            if let Some(variants) = binding_limit
                .variants
                .as_ref()
                .and_then(serde_json::Value::as_object)
            {
                let levels = variants
                    .keys()
                    .filter(|name| !name.eq_ignore_ascii_case("ultra"))
                    .filter_map(|name| mw_core::thinking::ThinkingLevel::parse(name))
                    .collect::<std::collections::BTreeSet<_>>();
                (!levels.is_empty()).then_some(levels)
            } else {
                None
            }
        } else if let Some(api) = crate::thinking_profiles::public_openai_profile(provider) {
            Some(api.profile.supported.keys().copied().collect())
        } else if chatgpt && allow_subscription_fallback {
            Some(mw_core::thinking::ThinkingLevel::ALL.into_iter().collect())
        } else {
            disable_reasoning_advertisement(limit);
            return;
        };
        per_binding.push(levels);
    }
    let any_levels = per_binding.iter().any(Option::is_some);
    let advertised = if vocabulary.presents_user_vocabulary() {
        if any_levels {
            mw_core::thinking::ThinkingLevel::ALL.into_iter().collect()
        } else {
            limit.reasoning = Some(true);
            limit.variants = None;
            limit.options = None;
            return;
        }
    } else {
        let mut common: Option<std::collections::BTreeSet<mw_core::thinking::ThinkingLevel>> = None;
        for levels in per_binding {
            let Some(levels) = levels else {
                disable_reasoning_advertisement(limit);
                return;
            };
            common = Some(match common {
                None => levels,
                Some(previous) => previous.intersection(&levels).copied().collect(),
            });
        }
        let common = common.unwrap_or_default();
        if common.is_empty() {
            disable_reasoning_advertisement(limit);
            return;
        }
        common
    };
    let default = limit
        .options
        .as_ref()
        .and_then(|options| {
            options
                .get("reasoningEffort")
                .or_else(|| options.get("reasoning_effort"))
        })
        .and_then(serde_json::Value::as_str)
        .and_then(mw_core::thinking::ThinkingLevel::parse)
        .filter(|level| advertised.contains(level))
        .or_else(|| {
            advertised
                .contains(&mw_core::thinking::ThinkingLevel::Medium)
                .then_some(mw_core::thinking::ThinkingLevel::Medium)
        })
        .or_else(|| advertised.iter().next().copied());
    let variants = advertised
        .iter()
        .map(|level| {
            (
                level.as_str().to_string(),
                serde_json::json!({
                    "reasoningEffort": level.as_str(),
                    "reasoning_effort": level.as_str()
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    limit.reasoning = Some(true);
    limit.variants = Some(serde_json::Value::Object(variants));
    limit.options = default.map(|level| {
        serde_json::json!({
            "reasoningEffort": level.as_str(),
            "reasoning_effort": level.as_str()
        })
    });
}

fn disable_reasoning_advertisement(limit: &mut ModelLimitConfig) {
    limit.reasoning = Some(false);
    limit.options = None;
    limit.variants = None;
}

/// Fill missing public capability leaves only. Explicit false, unknown
/// provider-specific sections and malformed shapes must never be overwritten.
/// Do not propagate private catalog metadata or nested account attributes.
fn inherit_public_capabilities(limit: &mut ModelLimitConfig, source: Option<&serde_json::Value>) {
    use serde_json::Value;
    let Some(source) = source.and_then(Value::as_object) else {
        return;
    };
    let mut additions = serde_json::Map::new();
    for field in ["attachment", "toolcall", "temperature"] {
        if let Some(value) = source.get(field).and_then(Value::as_bool) {
            additions.insert(field.to_owned(), Value::Bool(value));
        }
    }
    for direction in ["input", "output"] {
        let Some(values) = source.get(direction).and_then(Value::as_object) else {
            continue;
        };
        let mut flags = serde_json::Map::new();
        for field in ["text", "image", "audio", "video", "pdf"] {
            if let Some(value) = values.get(field).and_then(Value::as_bool) {
                flags.insert(field.to_owned(), Value::Bool(value));
            }
        }
        if !flags.is_empty() {
            additions.insert(direction.to_owned(), Value::Object(flags));
        }
    }
    if additions.is_empty() {
        return;
    }
    let Some(existing) = limit
        .capabilities
        .get_or_insert_with(|| json!({}))
        .as_object_mut()
    else {
        return;
    };
    for (field, value) in additions {
        if let Some(current) = existing.get_mut(&field) {
            if let (Some(leaves), Value::Object(defaults)) = (current.as_object_mut(), value) {
                for (key, supported) in defaults {
                    leaves.entry(key).or_insert(supported);
                }
            }
        } else {
            existing.insert(field, value);
        }
    }
}

fn inherit_missing_metadata(limit: &mut ModelLimitConfig, source: Option<&ModelLimitConfig>) {
    let Some(source) = source else {
        return;
    };
    if limit.description.is_none() && source.description.is_some() {
        limit.description = source.description.clone();
    }
    if limit.capabilities.is_none() && source.capabilities.is_some() {
        limit.capabilities = source.capabilities.clone();
    } else {
        inherit_public_capabilities(limit, source.capabilities.as_ref());
    }
}

fn primary_route_provider<'a>(
    model: &str,
    route: &'a HashMap<String, Vec<ProviderConfig>>,
) -> Option<&'a ProviderConfig> {
    route
        .get(model)?
        .iter()
        .filter(|provider| provider.enabled)
        .min_by_key(|provider| provider.priority)
}

fn scoped_chatgpt_route_limit(
    model: &str,
    model_discovered: &HashMap<String, ModelLimitConfig>,
    route: &HashMap<String, Vec<ProviderConfig>>,
    provider_security: &mw_core::config::ProviderSecurityConfig,
) -> Option<ModelLimitConfig> {
    let providers: Vec<&ProviderConfig> = route
        .get(model)?
        .iter()
        .filter(|provider| provider.enabled)
        .collect();
    let first_model = providers.first()?.model.trim();
    if first_model.is_empty()
        || providers.iter().any(|provider| {
            provider.model.trim() != first_model
                || !is_chatgpt_subscription_provider(provider, provider_security)
        })
    {
        return None;
    }
    model_discovered.get(first_model).cloned()
}

fn is_chatgpt_subscription_provider(
    provider: &ProviderConfig,
    provider_security: &mw_core::config::ProviderSecurityConfig,
) -> bool {
    crate::dashboard_catalog::is_trusted_chatgpt_provider(provider_security, provider)
}

fn chatgpt_subscription_limit() -> ModelLimitConfig {
    crate::model_discovery::chatgpt_subscription_fallback_limit()
}

// `enrich_known_model_limit` and `default_reasoning_variants` were removed:
// canonical level advertisement is derived solely from the ThinkingLevel set
// (see codex_reasoning_levels), and per-model wire mapping lives in
// crates/proxy/src/thinking_profiles.rs.

/// Publish the same binding-scoped efforts used for dispatch and on the
/// Routing page. A size-only response from /models is not an effort list.
/// Operator choices and explicit negative capabilities still win. An
/// unknown binding cannot borrow another endpoint's profile.
fn inherit_route_efforts(
    entry: &mut serde_json::Value,
    config: &ModelWardenConfig,
    key: &str,
    limits: &HashMap<String, ModelLimitConfig>,
    profiles: &[mw_core::types::RouteProviderThinkingSnapshot],
    catalogs: &crate::dashboard_catalog::CatalogStore,
) {
    use crate::model_discovery::{ProviderObservation, aggregate_route_limits_with_diagnostics};
    use mw_core::types::ThinkingSource;
    let Some(bindings) = config.route.get(key) else {
        return;
    };
    let explicit = find_limit_entry_for_model(key, &config.model_limits).map(|(_, limit)| limit);
    if !config.enabled
        || explicit.is_some_and(|l| {
            l.reasoning == Some(false)
                || l.variants.is_some()
                || capability_bool(l.capabilities.as_ref(), &["reasoning"]) == Some(false)
        })
        || advertises_any_level(entry.get("variants"))
    {
        return;
    }
    let mut observed = Vec::new();
    for (index, binding) in bindings.iter().enumerate().filter(|(_, b)| b.enabled) {
        let Some(row) = profiles
            .iter()
            .find(|r| r.route_key == key && r.binding_index == index)
        else {
            return;
        };
        let Ok(resolved) = config.resolve_provider_metadata(binding) else {
            return;
        };
        // The same account and generation must still authorize this
        // provider. Missing or invalidated private evidence is not a
        // license to borrow another account's advertised levels.
        let subscription = is_chatgpt_subscription_provider(&resolved, &config.provider_security);
        if subscription
            && !catalogs.allows_subscription_fallback(&config.provider_security, &resolved)
        {
            return;
        }
        let declared = config
            .provider_models
            .get(&row.provider_ref)
            .and_then(|m| m.capabilities.as_ref())
            .and_then(|c| c.reasoning);
        if declared == Some(false) {
            return;
        }
        let discovered = find_limit_for_model(resolved.model.trim(), limits);
        if binding.thinking.is_none()
            && declared != Some(true)
            && discovered.is_some_and(|l| {
                l.reasoning == Some(false)
                    || capability_bool(l.capabilities.as_ref(), &["reasoning"]) == Some(false)
            })
        {
            return;
        }
        let reliable = match row.source {
            Some(
                ThinkingSource::Operator
                | ThinkingSource::Stored
                | ThinkingSource::Provider
                | ThinkingSource::Catalog,
            ) => true,
            Some(ThinkingSource::Seed) => {
                subscription || crate::thinking_profiles::public_openai_profile(&resolved).is_some()
            }
            Some(ThinkingSource::Kinds) => {
                config.proxy.native_thinking_budgets
                    && resolved.format == mw_core::types::ProviderFormat::Anthropic
            }
            _ => false,
        };
        if !reliable || row.levels.is_empty() {
            return;
        }
        let variants = row
            .levels
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    json!({
                        "reasoningEffort": name, "reasoning_effort":name
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let limit = ModelLimitConfig {
            reasoning: Some(true),
            variants: Some(serde_json::Value::Object(variants)),
            ..Default::default()
        };
        observed.push((
            binding.priority,
            ProviderObservation::Known(Box::new(limit)),
        ));
    }
    if let Some(mut efforts) = aggregate_route_limits_with_diagnostics(
        key,
        &observed,
        config.proxy.thinking_vocabulary,
        false,
    ) && advertises_any_level(efforts.variants.as_ref())
    {
        if let Some(options) = explicit.and_then(|l| l.options.as_ref()) {
            efforts.options = Some(options.clone());
        }
        apply_limit(entry, &efforts);
    }
}

fn apply_limit(entry: &mut serde_json::Value, limit: &ModelLimitConfig) {
    if let Some(description) = &limit.description {
        entry["description"] = serde_json::json!(description);
    }
    let mut token_limits = serde_json::Map::new();
    if limit.context > 0 {
        entry["context"] = serde_json::json!(limit.context);
        token_limits.insert("context".into(), serde_json::json!(limit.context));
    }
    if limit.output > 0 {
        entry["output"] = serde_json::json!(limit.output);
        token_limits.insert("output".into(), serde_json::json!(limit.output));
    }
    if let Some(input) = limit.input {
        entry["input"] = serde_json::json!(input);
        token_limits.insert("input".into(), serde_json::json!(input));
    }
    if !token_limits.is_empty() {
        entry["limit"] = serde_json::Value::Object(token_limits);
    }
    if let Some(reasoning) = limit.reasoning {
        entry["reasoning"] = serde_json::json!(reasoning);
    }
    if let Some(options) = &limit.options {
        entry["options"] = options.clone();
    }
    if let Some(variants) = &limit.variants {
        // Canonicalize API levels while retaining the actual discovered set.
        // Ultra is catalog-only orchestration metadata and never appears in
        // this upstream/wire map.
        entry["variants"] = canonical_api_reasoning_variants(variants);
    }
    // A reasoning-capable model that reports no levels from any source gets
    // exactly one choice: "default", the model's own default. Its settings
    // object is empty, so selecting it sends no effort field and nothing named
    // "default" can ever reach a provider. A configured default effort
    // (`options`) is an operator statement about a real level, so it keeps
    // today's shape.
    if limit.reasoning == Some(true)
        && limit.options.is_none()
        && !advertises_any_level(entry.get("variants"))
    {
        entry["variants"] = mw_core::thinking::default_only_variants();
    }
    if let Some(capabilities) = &limit.capabilities {
        entry["capabilities"] = capabilities.clone();
    }
}

/// Whether an advertised `variants` object names at least one canonical level.
fn advertises_any_level(variants: Option<&serde_json::Value>) -> bool {
    variants
        .and_then(serde_json::Value::as_object)
        .is_some_and(|variants| {
            variants
                .keys()
                .any(|name| mw_core::thinking::ThinkingLevel::parse(name).is_some())
        })
}

fn canonical_api_reasoning_variants(variants: &serde_json::Value) -> serde_json::Value {
    let Some(variants) = variants.as_object() else {
        return variants.clone();
    };
    // The "default" choice has no wire value; it passes through unchanged.
    let default_only = variants
        .keys()
        .any(|name| name.eq_ignore_ascii_case(mw_core::thinking::DEFAULT_LEVEL_KEY));
    let profile = mw_core::thinking::ThinkingProfile::from_pairs(variants.iter().filter_map(
        |(name, settings)| {
            if name.eq_ignore_ascii_case("ultra")
                || name.eq_ignore_ascii_case(mw_core::thinking::DEFAULT_LEVEL_KEY)
            {
                return None;
            }
            mw_core::thinking::ThinkingLevel::parse(name)?;
            let wire = settings
                .get("reasoningEffort")
                .or_else(|| settings.get("reasoning_effort"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or(name);
            Some((
                name.as_str(),
                mw_core::thinking::WireLevel::Str(wire.to_string()),
            ))
        },
    ));
    let mut canonical = serde_json::Map::new();
    for (level, wire) in profile.supported {
        let mw_core::thinking::WireLevel::Str(wire) = wire else {
            continue;
        };
        canonical.insert(
            level.as_str().into(),
            serde_json::json!({
                "reasoningEffort": wire,
                "reasoning_effort": wire
            }),
        );
    }
    if default_only && canonical.is_empty() {
        // Keep "default" only when it is the whole choice: mixed with real
        // levels it would be ambiguous, and a real level always wins.
        return mw_core::thinking::default_only_variants();
    }
    serde_json::Value::Object(canonical)
}

fn find_limit_for_model<'a>(
    model: &str,
    limits: &'a HashMap<String, ModelLimitConfig>,
) -> Option<&'a ModelLimitConfig> {
    find_limit_entry_for_model(model, limits).map(|(_, limit)| limit)
}

fn find_limit_entry_for_model<'a>(
    model: &str,
    limits: &'a HashMap<String, ModelLimitConfig>,
) -> Option<(&'a str, &'a ModelLimitConfig)> {
    if let Some((key, limit)) = limits.get_key_value(model) {
        return Some((key.as_str(), limit));
    }
    for (key, limit) in limits {
        if crate::route::glob_match(key, model) {
            return Some((key.as_str(), limit));
        }
        if crate::route::glob_match(model, key) {
            return Some((key.as_str(), limit));
        }
    }
    None
}

/// GET /admin/api/v1/failovers?limit=N — recent failover-reason records
/// (newest first), for post-hoc "why did this request hop" diagnosis.
pub async fn handle_list_failovers(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Query(params): Query<FailoverQuery>,
) -> Response {
    if let Err(rejection) = require_retained_bearer(&headers, &state) {
        return rejection;
    }
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let records = state.failover_log.recent(limit);
    Json(serde_json::json!({ "failovers": records })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct FailoverQuery {
    pub limit: Option<usize>,
}

/// GET /admin/api/v1/learned-transports — the persisted learned wire-transport
/// registry, most recently learned first. Model names and
/// wire-family labels only — no credentials, no body content.
pub async fn handle_list_learned_transports(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Err(rejection) = require_retained_bearer(&headers, &state) {
        return rejection;
    }
    let entries: Vec<_> = crate::learned_transports::global_learned_transports()
        .list()
        .into_iter()
        .map(|(model, transport)| json!({ "model": model, "transport": transport.label() }))
        .collect();
    Json(serde_json::json!({"learned_transports":entries,
        "learned_tool_routes":crate::learned_transports::global_learned_transports().tool_route_count()
    })).into_response()
}

/// GET /admin/api/v1/learned-thinking-profiles — learned effort-level
/// profiles with when they were learned and whether they are still fresh
/// under `proxy.learned_thinking_max_age_days`. Model names and level
/// names only; no credentials, no body content.
pub async fn handle_list_learned_thinking_profiles(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Err(rejection) = require_retained_bearer(&headers, &state) {
        return rejection;
    }
    let max_age_days = state
        .config
        .read()
        .await
        .proxy
        .learned_thinking_max_age_days;
    let profiles = mw_core::thinking_learned::global_learned_thinking_store()
        .snapshot(max_age_days, mw_core::thinking_learned::now_secs());
    Json(json!({ "max_age_days": max_age_days, "learned_thinking_profiles": profiles }))
        .into_response()
}

/// GET /admin/api/v1/model-facts — remembered provider facts per binding
/// (C5): levels, context/output and capabilities with their observation time
/// and freshness under `proxy.learned_thinking_max_age_days`. No credentials,
/// endpoint paths or body content.
pub async fn handle_list_model_facts(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Err(rejection) = require_retained_bearer(&headers, &state) {
        return rejection;
    }
    let (max_age_days, persisting) = {
        let config = state.config.read().await;
        (
            config.proxy.learned_thinking_max_age_days,
            config.proxy.persist_discovered_facts,
        )
    };
    let facts = mw_core::model_facts::global_model_facts_store()
        .snapshot(max_age_days, mw_core::thinking_learned::now_secs());
    Json(json!({
        "max_age_days": max_age_days,
        "persisting": persisting,
        "model_facts": facts
    }))
    .into_response()
}

/// DELETE /admin/api/v1/model-facts — forget every remembered provider fact.
pub async fn handle_clear_model_facts(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let _writer = state.config_write_lock.lock().await;
    if let Err(rejection) = require_retained_bearer_mutation(&headers, &state) {
        return rejection;
    }
    let cleared = mw_core::model_facts::global_model_facts_store().clear();
    Json(json!({"cleared": cleared})).into_response()
}

/// DELETE /admin/api/v1/learned-transports — clear the registry (after a
/// clear, the next wrong-family error re-learns).
pub async fn handle_clear_learned_transports(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let _writer = state.config_write_lock.lock().await;
    if let Err(rejection) = require_retained_bearer_mutation(&headers, &state) {
        return rejection;
    }
    let cleared = crate::learned_transports::global_learned_transports().clear();
    Json(serde_json::json!({ "cleared": cleared })).into_response()
}

/// POST /admin/api/v1/models-dev/import
///
/// Fetches the models.dev catalog, validates it, persists it beside the
/// config file, and swaps the process-global advertisement store.
///
/// # TRUST BOUNDARY
///
/// The fetched data is UNTRUSTED third-party community metadata:
/// advertisement-only, never used for security decisions, never wired
/// forward. Persist happens before the in-memory swap, so a failed import
/// or persist leaves the previously loaded catalog untouched.
///
/// - Auth: dashboard password / api-key bearer like `handle_list_failovers`
///   (401-JSON, never a redirect).
/// - Single-flight: a process-global `try_lock` forbids concurrent imports
///   (409); the lock is held across fetch → persist → swap.
/// - Cooldown: imports within 60s of the loaded catalog's `fetched_at` are
///   refused (429); the single-flight lock is NOT held while checking it.
const MODELS_DEV_IMPORT_COOLDOWN_SECS: i64 = 60;

// tokio Mutex (not std) so the guard is Send: it is held across an `.await`
// in handle_models_dev_import and axum handlers require Send futures.
static IMPORT_IN_FLIGHT: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

pub async fn handle_models_dev_import(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let grant = match require_retained_bearer_mutation(&headers, &state) {
        Ok(grant) => grant,
        Err(rejection) => return rejection,
    };
    let Some(catalog_path) = state
        .config_file_path
        .as_deref()
        .map(models_dev_catalog_path)
    else {
        record_models_dev_import_failure(
            &state.component_logger,
            "config_path",
            "models.dev catalog path is unavailable because no config file path is active",
            None,
        )
        .await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "config_path_unavailable"})),
        )
            .into_response();
    };
    if let Some(retry_after_seconds) = models_dev_import_cooldown_remaining() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "import_cooldown",
                "retry_after_seconds": retry_after_seconds,
            })),
        )
            .into_response();
    }
    let Ok(_guard) = IMPORT_IN_FLIGHT.try_lock() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "import_already_running"})),
        )
            .into_response();
    };
    let fetched = mw_core::models_dev::import().await;
    let _writer = state.config_write_lock.lock().await;
    if !state.authentication.is_current_grant(&grant) {
        return AuthenticationRequired::StaleOrMissing.into_response();
    }
    perform_models_dev_import(catalog_path, fetched, &state.component_logger).await
}

/// GET /admin/api/v1/models-dev: the loaded catalog and the scheduled refresh
/// (I042.3), read-only, dashboard bearer only like the import. A failed import
/// is reported on the Errors page through the component logger.
pub async fn handle_models_dev_status(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Err(rejection) = require_retained_bearer(&headers, &state) {
        return rejection;
    }
    let refresh_hours = state.config.read().await.proxy.models_dev_refresh_hours;
    let (fetched_at, source, providers, models) = {
        let catalog = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner());
        (
            catalog.fetched_at.clone(),
            catalog.source.clone(),
            catalog.providers.len(),
            catalog
                .providers
                .values()
                .map(|entry| entry.models.len())
                .sum::<usize>(),
        )
    };
    let next_refresh_at = (refresh_hours != 0)
        .then(|| DateTime::parse_from_rfc3339(fetched_at.trim()).ok())
        .flatten()
        .map(|fetched| {
            (fetched.with_timezone(&Utc) + chrono::Duration::hours(i64::from(refresh_hours)))
                .to_rfc3339()
        });
    Json(json!({
        "catalog": {
            "fetched_at": (!fetched_at.trim().is_empty()).then_some(fetched_at.clone()),
            "source": source,
            "providers": providers,
            "models": models,
        },
        "refresh_hours": refresh_hours,
        "refresh_due": models_dev_refresh_due(refresh_hours, &fetched_at, Utc::now()),
        "next_refresh_at": next_refresh_at,
    }))
    .into_response()
}

async fn record_models_dev_import_failure(
    logger: &mw_core::ComponentLogger,
    stage: &'static str,
    error: &str,
    path: Option<&std::path::Path>,
) {
    let mut data = json!({
        "operation": "models_dev_import",
        "stage": stage,
        "error": error,
        "terminal": true,
    });
    if let Some(path) = path {
        data["path"] = json!(path.display().to_string());
    }
    // ComponentLogger writes the component Log and, through its production
    // ErrorStore attachment, one redacted structured Error with the stable
    // `component:models_dev.import.failed` fingerprint; await delivery so
    // immediate post-failure inspection sees the durable JSONL row.
    logger
        .log_event_with_delivery("models_dev.import.failed", &data)
        .await;
}

/// Externalized import-result → persist → swap step. The import result is
/// passed in so tests can inject a pre-fetched failure and assert the
/// existing catalog stays untouched (the single-flight lock and cooldown
/// live in the HTTP entry point above).
async fn perform_models_dev_import(
    catalog_path: std::path::PathBuf,
    fetched: Result<mw_core::models_dev::Catalog, mw_core::models_dev::ImportError>,
    logger: &mw_core::ComponentLogger,
) -> Response {
    let catalog = match fetched {
        Ok(catalog) => catalog,
        Err(error) => {
            record_models_dev_import_failure(logger, "fetch", &error.to_string(), None).await;
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": "import_failed",
                    "details": [error.to_string()],
                })),
            )
                .into_response();
        }
    };
    if let Err(error) = mw_core::models_dev::persist(&catalog, &catalog_path) {
        record_models_dev_import_failure(
            logger,
            "persist",
            &error.to_string(),
            Some(&catalog_path),
        )
        .await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": "import_persist_failed",
                "details": [error.to_string()],
            })),
        )
            .into_response();
    }
    let providers = catalog.providers.len();
    let models = catalog
        .providers
        .values()
        .map(|entry| entry.models.len())
        .sum::<usize>();
    *mw_core::models_dev::global_models_dev_catalog()
        .write()
        .unwrap_or_else(|error| error.into_inner()) = catalog.clone();
    (
        StatusCode::OK,
        Json(json!({
            "imported": {
                "providers": providers,
                "models": models,
                "fetched_at": catalog.fetched_at,
            }
        })),
    )
        .into_response()
}

/// Seconds until the next import is allowed, based on the currently loaded
/// catalog's `fetched_at` (RFC 3339). No `fetched_at` (empty catalog) or an
/// unparseable timestamp means no cooldown.
fn models_dev_import_cooldown_remaining() -> Option<i64> {
    let catalog = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(|error| error.into_inner());
    let fetched_at = catalog.fetched_at.trim();
    if fetched_at.is_empty() {
        return None;
    }
    let fetched = DateTime::parse_from_rfc3339(fetched_at).ok()?;
    let elapsed = Utc::now()
        .signed_duration_since(fetched.with_timezone(&Utc))
        .num_seconds();
    // A fetched_at in the future (clock skew or hand-edited file) must not
    // wedge the import endpoint behind a long cooldown: treat it as expired.
    // (elapsed == 0 — a just-imported catalog — still enforces the cooldown.)
    if elapsed < 0 {
        return None;
    }
    let remaining = MODELS_DEV_IMPORT_COOLDOWN_SECS - elapsed;
    (remaining > 0).then_some(remaining)
}

/// Keep the imported catalog beside the active configuration.
fn models_dev_catalog_path(config_path: &std::path::Path) -> std::path::PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(mw_core::models_dev::FILE_NAME)
}

/// What one scheduled models.dev refresh tick did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScheduledImport {
    /// `proxy.models_dev_refresh_hours` is 0.
    Off,
    /// The loaded catalog is younger than the interval.
    NotDue,
    /// No config file path, so there is nowhere to keep the catalog.
    NoConfigPath,
    /// A manual import holds the single-flight lock.
    Busy,
    Imported,
    Failed,
}

/// Whether a catalog fetched at `fetched_at` (RFC 3339) is due for a refresh
/// every `refresh_hours`. 0 is never due. An empty or unreadable stamp is due
/// (nothing usable is loaded), and so is one in the future, so clock skew
/// cannot postpone refreshes indefinitely.
pub(crate) fn models_dev_refresh_due(
    refresh_hours: u32,
    fetched_at: &str,
    now: DateTime<Utc>,
) -> bool {
    if refresh_hours == 0 {
        return false;
    }
    let Ok(fetched) = DateTime::parse_from_rfc3339(fetched_at.trim()) else {
        return true;
    };
    let elapsed = now.signed_duration_since(fetched.with_timezone(&Utc));
    elapsed < chrono::Duration::zero()
        || elapsed >= chrono::Duration::hours(i64::from(refresh_hours))
}

/// One scheduled refresh tick, through the manual import's own path:
/// the same catalog location, single-flight lock, result handling, persist and
/// swap. The import endpoint's 60 s cooldown cannot apply, since a refresh is
/// due only 6 hours or more after the last import. `fetch` runs only when the
/// tick imports; production passes `mw_core::models_dev::import`.
pub(crate) async fn run_scheduled_models_dev_import<F, Fut>(
    refresh_hours: u32,
    config_file_path: Option<&std::path::Path>,
    logger: &mw_core::ComponentLogger,
    fetch: F,
) -> ScheduledImport
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<
            Output = Result<mw_core::models_dev::Catalog, mw_core::models_dev::ImportError>,
        >,
{
    if refresh_hours == 0 {
        return ScheduledImport::Off;
    }
    let fetched_at = mw_core::models_dev::global_models_dev_catalog()
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .fetched_at
        .clone();
    if !models_dev_refresh_due(refresh_hours, &fetched_at, Utc::now()) {
        return ScheduledImport::NotDue;
    }
    let Some(catalog_path) = config_file_path.map(models_dev_catalog_path) else {
        return ScheduledImport::NoConfigPath;
    };
    let Ok(_guard) = IMPORT_IN_FLIGHT.try_lock() else {
        return ScheduledImport::Busy;
    };
    let response = perform_models_dev_import(catalog_path, fetch().await, logger).await;
    if response.status().is_success() {
        ScheduledImport::Imported
    } else {
        ScheduledImport::Failed
    }
}

#[cfg(test)]
#[allow(
    clippy::items_after_test_module,
    reason = "metadata tests stay adjacent to the private metadata helpers they exercise"
)]
pub(crate) mod tests {
    use super::*;
    use mw_core::types::ProviderFormat;

    /// The raw config write tells a password re-entry refusal apart from the
    /// owner-only 403 instead of answering 403 with an empty settings list.
    #[test]
    fn a_step_up_refusal_keeps_its_own_status_code_and_guarded_list() {
        use crate::owner_only::{OWNER_ONLY_CODE, OwnerOnlyRefusal};
        use crate::step_up::{StepUpAction, StepUpRefusal, StepUpRefusalKind};
        let removal = |kind| OwnerOnlyRefusal {
            settings: Vec::new(),
            step_up: Some(StepUpRefusal {
                kind,
                action: StepUpAction::DeleteProviderItems,
                settings: vec!["model_aliases.fast".to_owned()],
                labels: vec!["Alias fast".to_owned()],
            }),
        };
        assert_eq!(
            config_write_refusal(removal(StepUpRefusalKind::BearerRefused)),
            (
                StatusCode::UNAUTHORIZED,
                "bearer_refused",
                vec!["model_aliases.fast".to_owned()]
            )
        );
        assert_eq!(
            config_write_refusal(removal(StepUpRefusalKind::Required)),
            (
                StatusCode::PRECONDITION_REQUIRED,
                "step_up_required",
                vec!["model_aliases.fast".to_owned()]
            )
        );
        let owner_only = OwnerOnlyRefusal {
            settings: vec!["kill_switch".to_owned()],
            step_up: None,
        };
        assert_eq!(
            config_write_refusal(owner_only),
            (
                StatusCode::FORBIDDEN,
                OWNER_ONLY_CODE,
                vec!["kill_switch".to_owned()]
            )
        );
    }

    fn default_security() -> mw_core::config::ProviderSecurityConfig {
        mw_core::config::ProviderSecurityConfig::default()
    }

    fn limit(context: u64, output: u64, reasoning: Option<bool>) -> ModelLimitConfig {
        ModelLimitConfig {
            context,
            input: None,
            output,
            reasoning,
            options: reasoning.map(|_| serde_json::json!({"reasoning_effort": "medium"})),
            variants: reasoning.map(|_| {
                serde_json::json!({
                    "low": {"reasoning_effort": "low"},
                    "medium": {"reasoning_effort": "medium"},
                    "high": {"reasoning_effort": "high"},
                    "none": {"reasoning_effort": "none"}
                })
            }),
            name: None,
            description: None,
            capabilities: None,
        }
    }

    fn provider(
        name: &str,
        model: &str,
        priority: u32,
        endpoint: &str,
        format: ProviderFormat,
    ) -> ProviderConfig {
        ProviderConfig {
            name: name.into(),
            endpoint: endpoint.into(),
            api_key: "key".into(),
            auth: None,
            format,
            priority,
            model: model.into(),
            ..ProviderConfig::default()
        }
    }

    #[test]
    fn public_openai_efforts_follow_the_model_and_the_endpoint() {
        let config = HashMap::new();
        let name = "any-public-alias";
        let mk = |host: &str| {
            provider(
                "any-account",
                "gpt-6.3-astra",
                1,
                host,
                ProviderFormat::OpenAI,
            )
        };
        let upstream = mk("https://api.openai.com/v1");
        let relay = mk("https://provider.example.test/v1");
        let read = |bindings| {
            model_metadata_with_vocabulary(
                name,
                &config,
                &HashMap::new(),
                &HashMap::new(),
                &HashMap::from([(name.to_owned(), bindings)]),
                &default_security(),
                mw_core::thinking::ThinkingVocabulary::Intersection,
            )
        };
        let meta = read(vec![upstream.clone()]);
        assert_eq!(meta["reasoning"], true);
        for effort in ["low", "medium", "high", "xhigh", "max"] {
            assert!(meta["variants"].get(effort).is_some(), "{effort}");
        }
        assert!(meta["variants"].get("off").is_none());
        assert_ne!(read(vec![relay.clone()])["reasoning"], true);
        // A shared advertisement requires every participating binding to
        // supply a contract. The Community resolver selects its primary only.
        let both = vec![upstream, relay];
        assert!(
            explicit_route_thinking_limit(
                Some(&both),
                mw_core::thinking::ThinkingVocabulary::Intersection
            )
            .is_none()
        );
        assert_eq!(read(both)["reasoning"], true);
    }

    #[test]
    fn configured_route_key_beats_discovered_route_aggregate() {
        let mut configured = HashMap::new();
        configured.insert("glm-5.2".into(), limit(900_000, 64_000, None));
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 524_288,
                output: 8192,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "glm-5.2".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "glm-5.2",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 900_000);
        assert_eq!(metadata["output"], 64_000);
    }

    fn effort_variants(levels: &[&str]) -> serde_json::Value {
        serde_json::Value::Object(
            levels
                .iter()
                .map(|level| {
                    (
                        (*level).to_string(),
                        serde_json::json!({"reasoningEffort": level, "reasoning_effort": level}),
                    )
                })
                .collect(),
        )
    }

    fn effort_limit(context: u64, output: u64, levels: &[&str]) -> ModelLimitConfig {
        ModelLimitConfig {
            context,
            output,
            reasoning: Some(true),
            options: Some(serde_json::json!({"reasoningEffort": "medium"})),
            variants: Some(effort_variants(levels)),
            ..Default::default()
        }
    }

    fn single_binding_route(route_name: &str, model: &str) -> HashMap<String, Vec<ProviderConfig>> {
        let mut route = HashMap::new();
        route.insert(
            route_name.to_string(),
            vec![provider(
                "primary",
                model,
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        route
    }

    #[test]
    fn explicit_route_variants_win_over_discovered_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            effort_limit(900_000, 64_000, &["low", "high"]),
        );
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            effort_limit(524_288, 8192, &["low", "medium", "high", "xhigh"]),
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &route_discovered,
            &HashMap::new(),
            &single_binding_route("r", "m"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        assert_eq!(resolved.variants, Some(effort_variants(&["low", "high"])));
    }

    #[test]
    fn context_only_explicit_route_limit_inherits_route_discovered_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            effort_limit(524_288, 8192, &["low", "medium", "high"]),
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &route_discovered,
            &HashMap::new(),
            &single_binding_route("r", "m"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        assert_eq!(resolved.output, 64_000);
        assert_eq!(resolved.reasoning, Some(true));
        // The real selected projection normalizes the reported levels into
        // the configured user vocabulary before this tier inherits it.
        assert_eq!(
            resolved.variants,
            Some(effort_variants(&[
                "off", "low", "medium", "high", "xhigh", "max"
            ]))
        );
        assert_eq!(
            resolved.options,
            Some(serde_json::json!({"reasoningEffort": "medium", "reasoning_effort": "medium"}))
        );
    }

    #[test]
    fn context_only_explicit_route_limit_inherits_primary_model_discovered_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "upstream".to_string(),
            effort_limit(400_000, 32_000, &["low", "high"]),
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &single_binding_route("r", "upstream"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        assert_eq!(resolved.reasoning, Some(true));
        // S8: the primary binding's discovery supplies reasoning; the route
        // presents the user's six levels and the binding rounds them.
        assert_eq!(
            resolved.variants,
            Some(effort_variants(&[
                "off", "low", "medium", "high", "xhigh", "max"
            ]))
        );
    }

    #[test]
    fn context_only_explicit_limit_is_not_shadowed_by_same_named_upstream_model() {
        // Route name == upstream model name: the explicit entry must not be
        // found again as the "primary model configured" tier, which would
        // disable the discovered efforts it is meant to inherit.
        let mut configured = HashMap::new();
        configured.insert(
            "same".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "same".to_string(),
            effort_limit(400_000, 32_000, &["low", "high"]),
        );
        let resolved = resolve_model_limit(
            "same",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &single_binding_route("same", "same"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        // S8: the discovered levels prove the route reasons, and the route then
        // presents the user's six levels; the binding rounds each of them.
        assert_eq!(
            resolved.variants,
            Some(effort_variants(&[
                "off", "low", "medium", "high", "xhigh", "max"
            ]))
        );
        // The opt-in keeps the older contract: only what both sources share.
        let intersected = resolve_model_limit_with_vocabulary(
            "same",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &single_binding_route("same", "same"),
            &default_security(),
            mw_core::thinking::ThinkingVocabulary::Intersection,
        )
        .expect("explicit limit");
        assert_eq!(
            intersected.variants,
            Some(effort_variants(&["low", "high"]))
        );
    }

    #[test]
    fn explicit_options_default_outside_inherited_variants_is_replaced() {
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            effort_limit(524_288, 8192, &["low", "medium", "high"]),
        );
        let resolve = |default: &str| {
            let mut configured = HashMap::new();
            configured.insert(
                "r".to_string(),
                ModelLimitConfig {
                    context: 900_000,
                    output: 64_000,
                    options: Some(serde_json::json!({"reasoningEffort": default})),
                    ..Default::default()
                },
            );
            resolve_model_limit_with_vocabulary(
                "r",
                &configured,
                &route_discovered,
                &HashMap::new(),
                &single_binding_route("r", "m"),
                &default_security(),
                mw_core::thinking::ThinkingVocabulary::Intersection,
            )
            .expect("explicit limit")
        };
        // Intersection advertises the reported three levels, so xhigh is stale.
        assert_eq!(
            resolve("xhigh").options,
            Some(serde_json::json!({"reasoningEffort": "medium", "reasoning_effort": "medium"}))
        );
        // A default the inherited variants offer is kept.
        assert_eq!(
            resolve("high").options,
            Some(serde_json::json!({"reasoningEffort": "high"}))
        );
    }

    #[test]
    fn context_only_explicit_route_limit_inherits_the_route_vocabulary() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        configured.insert(
            "up-a".to_string(),
            effort_limit(400_000, 32_000, &["low", "medium", "high"]),
        );
        configured.insert(
            "up-b".to_string(),
            effort_limit(400_000, 32_000, &["low", "high"]),
        );
        let mut route = HashMap::new();
        route.insert(
            "r".to_string(),
            vec![
                provider("a", "up-a", 1, "https://a.test/v1", ProviderFormat::OpenAI),
                provider("b", "up-b", 2, "https://b.test/v1", ProviderFormat::OpenAI),
            ],
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        // S8: a limits-only route entry inherits the bindings' reasoning
        // capability, and the route presents the user's six levels.
        assert_eq!(
            resolved.variants,
            Some(effort_variants(&[
                "off", "low", "medium", "high", "xhigh", "max"
            ]))
        );
        // Intersection advertises the selected first model's own levels.
        // The second entry cannot remove medium from that contract.
        let intersected = resolve_model_limit_with_vocabulary(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
            mw_core::thinking::ThinkingVocabulary::Intersection,
        )
        .expect("explicit limit");
        assert_eq!(
            intersected.variants,
            Some(effort_variants(&["low", "medium", "high"]))
        );
    }

    #[test]
    fn glob_keyed_explicit_limit_inherits_discovered_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "orch-*".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "orch-fast".to_string(),
            effort_limit(524_288, 8192, &["low", "high"]),
        );
        let resolved = resolve_model_limit(
            "orch-fast",
            &configured,
            &route_discovered,
            &HashMap::new(),
            &single_binding_route("orch-fast", "m"),
            &default_security(),
        )
        .expect("glob limit");
        assert_eq!(resolved.context, 900_000);
        // The keyed selected fixture applies the user vocabulary; glob
        // override inheritance preserves that authorized projection.
        assert_eq!(
            resolved.variants,
            Some(effort_variants(&[
                "off", "low", "medium", "high", "xhigh", "max"
            ]))
        );
    }

    #[test]
    fn explicit_reasoning_false_wins_over_discovered_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                reasoning: Some(false),
                ..Default::default()
            },
        );
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            effort_limit(524_288, 8192, &["low", "medium", "high"]),
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &route_discovered,
            &HashMap::new(),
            &single_binding_route("r", "m"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.reasoning, Some(false));
        assert!(resolved.variants.is_none());
        assert!(resolved.options.is_none());
    }

    #[test]
    fn context_only_explicit_limit_without_any_source_advertises_no_variants() {
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &single_binding_route("r", "m"),
            &default_security(),
        )
        .expect("explicit limit");
        assert_eq!(resolved.context, 900_000);
        assert!(resolved.variants.is_none());
        assert!(resolved.options.is_none());
        assert_eq!(resolved.reasoning, None);
    }

    #[test]
    fn discovered_route_aggregate_beats_primary_config() {
        let mut configured = HashMap::new();
        configured.insert("glm-5.2".into(), limit(900_000, 64_000, None));
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "primary-route".into(),
            ModelLimitConfig {
                context: 524_288,
                output: 0,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 524_288);
    }

    #[test]
    fn discovered_route_name_does_not_override_route_key() {
        let configured = HashMap::new();
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "primary-route".into(),
            ModelLimitConfig {
                context: 272_000,
                name: Some("GPT-5.6-Sol".into()),
                ..Default::default()
            },
        );
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "chatgpt_sol",
                "gpt-5.6-sol",
                1,
                "https://upstream.example.test/v1",
                ProviderFormat::OpenAIResponses,
            )],
        );

        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(metadata["name"], "primary-route");
        assert_eq!(metadata["context"], 272_000);
    }

    #[test]
    fn configured_primary_model_beats_discovered_primary_model() {
        let mut configured = HashMap::new();
        configured.insert("glm-5.2".into(), limit(900_000, 64_000, None));
        let route_discovered = HashMap::new();
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 400_000,
                output: 32_000,
                ..Default::default()
            },
        );
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 900_000);
        assert_eq!(metadata["output"], 64_000);
    }

    #[test]
    fn configured_primary_inherits_discovered_metadata_except_name() {
        let mut configured = HashMap::new();
        configured.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                ..Default::default()
            },
        );
        let route_discovered = HashMap::new();
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 400_000,
                output: 32_000,
                name: Some("GLM-5.2".into()),
                description: Some("Test model".into()),
                capabilities: Some(serde_json::json!({"toolcall": true})),
                ..Default::default()
            },
        );
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        // Name falls back to the route key; upstream display name is NOT
        // inherited (route-key labels are unique per route).
        assert_eq!(metadata["name"], "primary-route");
        assert_eq!(metadata["description"], "Test model");
        assert_eq!(metadata["capabilities"]["toolcall"], true);
        assert_eq!(metadata["context"], 900_000);
    }

    #[test]
    fn configured_primary_preserves_own_numeric_and_options() {
        let mut configured = HashMap::new();
        configured.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 900_000,
                output: 64_000,
                reasoning: Some(true),
                options: Some(serde_json::json!({"reasoning_effort": "high"})),
                variants: Some(serde_json::json!({"high": {"reasoning_effort": "high"}})),
                ..Default::default()
            },
        );
        let route_discovered = HashMap::new();
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "glm-5.2".into(),
            ModelLimitConfig {
                context: 400_000,
                output: 32_000,
                reasoning: None,
                options: Some(serde_json::json!({"reasoning_effort": "low"})),
                variants: Some(serde_json::json!({"low": {"reasoning_effort": "low"}})),
                ..Default::default()
            },
        );
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 900_000);
        assert_eq!(metadata["reasoning"], true);
        assert_eq!(
            metadata["options"]["reasoning_effort"].as_str(),
            Some("high")
        );
    }

    #[test]
    fn no_config_no_discovery_plain_entry() {
        let configured = HashMap::new();
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "unknown".into(),
            vec![provider(
                "primary",
                "unknown-model",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "unknown",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert!(metadata.get("context").is_none());
        assert!(metadata.get("output").is_none());
    }

    /// S8 (2026-10-20): a route whose bindings carry different explicit maps
    /// presents the user's six levels — each binding rounds the chosen level to
    /// its own at forward time — while `intersection` keeps the older shared
    /// subset. Wire names stay per binding; only canonical names are advertised.
    #[test]
    fn route_with_explicit_binding_profiles_offers_the_user_vocabulary() {
        let mut configured = HashMap::new();
        configured.insert("glm-5.2".into(), limit(1_000_000, 131_072, Some(true)));

        configured.insert("kimi-k2.7-code".into(), limit(500_000, 32_768, Some(true)));
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        let mut fallback = provider(
            "fallback",
            "kimi-k2.7-code",
            2,
            "https://fallback.test/v1",
            ProviderFormat::OpenAI,
        );
        fallback.thinking = Some(mw_core::config::ThinkingOverride {
            levels: [
                ("low".into(), "minimal".into()),
                ("medium".into(), "normal".into()),
                ("high".into(), "strong".into()),
            ]
            .into_iter()
            .collect(),
        });
        let mut primary = provider(
            "primary",
            "glm-5.2",
            1,
            "https://primary.test/v1",
            ProviderFormat::OpenAI,
        );
        primary.thinking = Some(mw_core::config::ThinkingOverride {
            levels: [
                ("low".into(), "low".into()),
                ("medium".into(), "medium".into()),
                ("high".into(), "high".into()),
                ("max".into(), "max".into()),
            ]
            .into_iter()
            .collect(),
        });
        route.insert("primary-route".into(), vec![fallback, primary]);

        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(metadata["context"], 1_000_000);
        assert_eq!(metadata["output"], 131_072);
        assert_eq!(metadata["reasoning"], true);
        assert_eq!(
            metadata["variants"]
                .as_object()
                .expect("variants")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["off", "low", "medium", "high", "xhigh", "max"]
        );
        // Canonical names are advertised; the provider's own wire names stay in
        // its binding profile (the fallback maps low to "minimal", for example).
        assert_eq!(metadata["variants"]["low"]["reasoning_effort"], "low");

        // The highest-priority enabled entry (`primary`, priority 1) supplies CE's
        // single active route binding; intersection keeps that binding's named levels.
        let intersected = resolve_model_limit_with_vocabulary(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
            mw_core::thinking::ThinkingVocabulary::Intersection,
        )
        .expect("explicit limit");
        assert_eq!(
            intersected.variants,
            Some(effort_variants(&["low", "medium", "high", "max"]))
        );
    }

    /// The lead's question, pinned: `mini` carries the same explicit operator
    /// map (low/high/max) on every binding. An operator map is that binding's
    /// rounding target — it still outranks discovery, learned and catalog
    /// sources for the binding — but it does not narrow what the route
    /// presents, so `off`, `low`, `medium`, `high`, `xhigh` and `max` are all
    /// offered and the binding rounds each to low/high/max.
    #[test]
    fn explicit_operator_maps_do_not_narrow_the_route_vocabulary() {
        let low_high_max = || mw_core::config::ThinkingOverride {
            levels: [
                ("low".into(), "low".into()),
                ("high".into(), "high".into()),
                ("max".into(), "max".into()),
            ]
            .into_iter()
            .collect(),
        };
        let mut minimax = provider(
            "minimax",
            "fixture-minimax",
            1,
            "https://ollama.example.test/v1",
            ProviderFormat::OpenAI,
        );
        minimax.thinking = Some(low_high_max());
        let mut deepseek = provider(
            "deepseek",
            "fixture-deepseek",
            2,
            "https://opencode.example.test/zen/go",
            ProviderFormat::OpenAI,
        );
        deepseek.thinking = Some(low_high_max());
        let mut route = HashMap::new();
        route.insert("mini".into(), vec![minimax, deepseek]);

        let metadata = model_metadata(
            "mini",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert_eq!(metadata["reasoning"], true);
        assert_eq!(
            metadata["variants"]
                .as_object()
                .expect("variants")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["off", "low", "medium", "high", "xhigh", "max"]
        );
        // Every offered level rounds onto the operator map, which is still the
        // binding's own contract.
        let profile = low_high_max().to_profile().expect("profile");
        for (level, expected) in [
            ("off", "low"),
            ("low", "low"),
            ("medium", "high"),
            ("high", "high"),
            ("xhigh", "max"),
            ("max", "max"),
        ] {
            let level = mw_core::thinking::ThinkingLevel::parse(level).expect("level");
            let (_, wire) = mw_core::thinking::resolve_with(
                level,
                &profile,
                mw_core::thinking::RoundingPolicy::NEAREST,
            )
            .expect("rounds onto the operator map");
            assert_eq!(wire, mw_core::thinking::WireLevel::Str(expected.into()));
        }
        // The operator map still wins as the rounding target: `intersection`
        // narrows the route to exactly what every map lists.
        let intersected = resolve_model_limit_with_vocabulary(
            "mini",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
            mw_core::thinking::ThinkingVocabulary::Intersection,
        )
        .expect("explicit limit");
        assert_eq!(
            intersected.variants,
            Some(effort_variants(&["low", "high", "max"]))
        );
    }

    #[test]
    fn non_thinking_primary_vetoes_reasoning_for_thinking_fallback() {
        // Route-level aggregation produced nothing; metadata falls back to the
        // primary provider's per-model limits. The route cannot advertise
        // reasoning because the primary cannot honor it.
        let mut configured = HashMap::new();
        configured.insert("plain-model".into(), limit(500_000, 32_768, Some(false)));
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "thinking-fallback".into(),
            ModelLimitConfig {
                context: 200_000,
                output: 8_192,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let mut route = HashMap::new();
        route.insert(
            "shadowed-route".into(),
            vec![
                provider(
                    "primary-plain",
                    "plain-model",
                    1,
                    "https://plain.test/v1",
                    ProviderFormat::OpenAI,
                ),
                provider(
                    "fallback-thinking",
                    "thinking-fallback",
                    2,
                    "https://thinky.test/v1",
                    ProviderFormat::OpenAI,
                ),
            ],
        );

        let metadata = model_metadata(
            "shadowed-route",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(metadata["reasoning"], false);
        assert!(metadata.get("variants").is_none());
        assert!(metadata.get("options").is_none());
    }

    #[test]
    fn fallback_reasoning_guard_is_route_scoped_not_global() {
        // An unrelated route's thinking binding must NOT promote a
        // non-thinking model's advertisement.
        let mut configured = HashMap::new();
        configured.insert("plain-model".into(), limit(500_000, 32_768, Some(false)));
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "thinking-elsewhere".into(),
            ModelLimitConfig {
                context: 200_000,
                output: 8_192,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let mut route = HashMap::new();
        route.insert(
            "plain-route".into(),
            vec![provider(
                "only-plain",
                "plain-model",
                1,
                "https://plain.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        route.insert(
            "unrelated-thinking-route".into(),
            vec![provider(
                "thinky",
                "thinking-elsewhere",
                1,
                "https://thinky.test/v1",
                ProviderFormat::OpenAI,
            )],
        );

        let metadata = model_metadata(
            "plain-route",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_ne!(
            metadata["reasoning"], true,
            "guard must not leak thinking support across unrelated routes"
        );
    }

    // Contract changed 2026-10-04 by user decision: an explicit route limit
    // wins for the fields it states; unstated efforts are inherited from the
    // primary provider model instead of being erased (see
    // `docs/plans/route-model-limits-api-2026-10-04.md`).
    #[test]
    fn explicit_route_metadata_overrides_primary_limits_and_inherits_its_efforts() {
        let mut configured = HashMap::new();
        configured.insert("glm-5.2".into(), limit(1_000_000, 131_072, Some(true)));
        configured.insert("primary-route".into(), limit(42_000, 8_000, None));

        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );

        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(metadata["context"], 42_000);
        assert_eq!(metadata["output"], 8_000);
        assert_eq!(metadata["reasoning"], true);
        assert_eq!(metadata["variants"]["high"]["reasoning_effort"], "high");
    }

    #[test]
    fn chatgpt_subscription_route_gets_safe_context_floor_and_reasoning() {
        let configured = HashMap::new();
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        let mut chatgpt = provider(
            "chatgpt",
            "gpt-5.5",
            1,
            "https://chatgpt.com/backend-api",
            ProviderFormat::OpenAIResponses,
        );
        chatgpt.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "chatgpt".into(),
        });
        route.insert("chatgpt".into(), vec![chatgpt]);

        let metadata = model_metadata(
            "chatgpt",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(
            metadata["context"],
            crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
        );
        assert!(metadata.get("output").is_none());
        assert_eq!(
            metadata["limit"]["context"],
            crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
        );
        assert_eq!(metadata["reasoning"], true);
        // Canonical subscription advertisement preserves both API levels.
        assert_eq!(
            metadata["variants"]["xhigh"]["reasoning_effort"].as_str(),
            Some("xhigh")
        );
        assert_eq!(
            metadata["variants"]["max"]["reasoning_effort"].as_str(),
            Some("max")
        );

        let codex = codex_model_metadata("chatgpt", &metadata, 1);
        assert_eq!(codex["slug"], "chatgpt");
        assert_eq!(codex["default_reasoning_level"], "medium");
        assert_eq!(
            codex["context_window"],
            crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
        );
        assert_eq!(
            codex["max_context_window"],
            crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
        );
        assert_eq!(codex["supports_reasoning_summaries"], true);
        assert_eq!(codex["support_verbosity"], true);
        assert_eq!(codex["supports_image_detail_original"], true);
        assert_eq!(
            codex["input_modalities"],
            serde_json::json!(["text", "image"])
        );
        assert_eq!(codex["apply_patch_tool_type"], "freeform");
        assert_eq!(codex["multi_agent_version"], serde_json::Value::Null);
        assert!(codex["service_tiers"].as_array().unwrap().is_empty());
        assert!(
            codex["supported_reasoning_levels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|level| level["effort"] == "xhigh")
        );
        assert!(
            codex["supported_reasoning_levels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|level| level["effort"] == "max")
        );
    }

    #[test]
    fn discovered_chatgpt_metadata_is_exposed_for_route_alias() {
        let mut configured = HashMap::new();
        configured.insert(
            "gpt-5.5".into(),
            ModelLimitConfig {
                context: 400_000,
                output: 128_000,
                reasoning: Some(true),
                name: Some("GPT-5.5".into()),
                description: Some("Primary coding model".into()),
                capabilities: Some(serde_json::json!({
                    "reasoning": true,
                    "attachment": true,
                    "toolcall": true
                })),
                variants: Some(serde_json::json!({
                    "high": {"reasoning_effort": "high"},
                    "max": {"reasoning_effort": "max"}
                })),
                ..Default::default()
            },
        );
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "chatgpt".into(),
            vec![provider(
                "chatgpt_gpt_5_5",
                "gpt-5.5",
                1,
                "https://chatgpt.com/backend-api",
                ProviderFormat::OpenAIResponses,
            )],
        );

        let metadata = model_metadata(
            "chatgpt",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert_eq!(metadata["name"], "chatgpt");
        assert_eq!(metadata["description"], "Primary coding model");
        assert_eq!(metadata["context"], 400_000);
        assert_eq!(metadata["capabilities"]["reasoning"], true);
        // S8: the binding's own map (high/max) proves reasoning, and the route
        // presents the user's six levels; the binding rounds the rest. Ultra
        // stays metadata-only.
        assert_eq!(
            metadata["variants"]
                .as_object()
                .expect("variants")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["off", "low", "medium", "high", "xhigh", "max"]
        );
        assert_eq!(metadata["variants"]["xhigh"]["reasoning_effort"], "xhigh");
        assert!(metadata["variants"].get("ultra").is_none());
    }

    #[test]
    fn payload_contains_only_canonical_level_names() {
        let metadata = serde_json::json!({
            "reasoning": true,
            "options": {"reasoning_effort": "medium"},
            // Legacy discovery-shaped input with synonyms:
            "variants": {
                "none": {"reasoning_effort": "none"},
                "max": {"reasoning_effort": "max"},
                "ultra": {"reasoning_effort": "ultra"}
            }
        });
        let codex = codex_model_metadata("legacy-model", &metadata, 1);
        let levels: Vec<String> = codex["supported_reasoning_levels"]
            .as_array()
            .expect("levels")
            .iter()
            .filter_map(|item| item["effort"].as_str().map(str::to_string))
            .collect();
        assert_eq!(levels, vec!["off", "max"]);
        for legacy in ["none", "minimal", "ultra"] {
            assert!(
                !levels.iter().any(|level| level == legacy),
                "legacy level {legacy} leaked into advertisement"
            );
        }
    }

    #[test]
    fn non_thinking_model_has_no_reasoning_levels() {
        let metadata = serde_json::json!({"reasoning": false});
        let codex = codex_model_metadata("plain-model", &metadata, 1);
        let levels = codex["supported_reasoning_levels"]
            .as_array()
            .expect("array");
        assert!(levels.is_empty(), "non-thinking models expose no levels");
        assert_eq!(codex["default_reasoning_level"], serde_json::Value::Null);
    }

    #[test]
    fn apply_limit_canonicalizes_and_preserves_actual_reasoning_variants() {
        let limit = ModelLimitConfig {
            context: 1000,
            input: None,
            output: 0,
            reasoning: Some(true),
            options: Some(serde_json::json!({"reasoning_effort": "medium"})),
            variants: Some(serde_json::json!({
                "low": {"reasoning_effort": "low"},
                "high": {"reasoning_effort": "high"},
                "max": {"reasoning_effort": "max"}
            })),
            name: None,
            description: None,
            capabilities: None,
        };
        let mut entry = serde_json::json!({});
        apply_limit(&mut entry, &limit);
        assert_eq!(entry["variants"].as_object().unwrap().len(), 3);
        assert_eq!(entry["variants"]["low"]["reasoning_effort"], "low");
        assert_eq!(entry["variants"]["high"]["reasoning_effort"], "high");
        assert_eq!(entry["variants"]["max"]["reasoning_effort"], "max");
    }

    #[test]
    fn codex_model_metadata_for_plain_unknown_emits_null_context() {
        let metadata = serde_json::json!({
            "id": "unknown",
            "object": "model",
            "owned_by": "modelwarden"
        });
        let codex = codex_model_metadata("unknown", &metadata, 1);
        assert_eq!(codex["context_window"], serde_json::Value::Null);
        assert_eq!(codex["max_context_window"], serde_json::Value::Null);
        assert_eq!(codex["default_reasoning_level"], serde_json::Value::Null);
        assert!(
            codex["supported_reasoning_levels"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn codex_model_metadata_treats_missing_toolcall_as_unsupported() {
        let metadata = serde_json::json!({
            "id": "unknown-tools",
            "reasoning": false,
            "capabilities": {"input": {"text": true}}
        });
        let codex = codex_model_metadata("unknown-tools", &metadata, 1);
        assert_eq!(codex["apply_patch_tool_type"], serde_json::Value::Null);
        assert_eq!(codex["supports_parallel_tool_calls"], false);

        let tools_without_parallel = serde_json::json!({
            "id": "single-tool-call",
            "capabilities": {"toolcall": true}
        });
        let codex = codex_model_metadata("single-tool-call", &tools_without_parallel, 1);
        assert_eq!(codex["apply_patch_tool_type"], "freeform");
        assert_eq!(codex["supports_parallel_tool_calls"], false);
    }

    #[test]
    fn codex_model_metadata_defaults_text_when_modality_direction_is_unknown() {
        let metadata = serde_json::json!({
            "id": "reasoning-only",
            "reasoning": true,
            "capabilities": {"reasoning": true}
        });
        let codex = codex_model_metadata("reasoning-only", &metadata, 1);

        assert_eq!(codex["input_modalities"], serde_json::json!(["text"]));
    }

    #[test]
    fn codex_model_metadata_preserves_positive_context_limit() {
        let metadata = serde_json::json!({
            "id": "known-context",
            "object": "model",
            "owned_by": "modelwarden",
            "context": 128_000
        });
        let codex = codex_model_metadata("known-context", &metadata, 1);
        assert_eq!(codex["context_window"], 128_000);
        assert_eq!(codex["max_context_window"], 128_000);
        assert_eq!(codex["comp_hash"], "modelwarden:known-context:128000");
    }

    #[test]
    fn codex_model_metadata_caps_native_max_to_the_enforced_route_context() {
        let metadata = serde_json::json!({
            "id": "chatgpt_sol",
            "reasoning": true,
            "context": 272_000,
            "options": {"reasoning_effort": "low"},
            "variants": {
                "low": {"reasoning_effort": "low"},
                "medium": {"reasoning_effort": "medium"},
                "high": {"reasoning_effort": "high"},
                "xhigh": {"reasoning_effort": "xhigh"},
                "max": {"reasoning_effort": "max"}
            },
            "capabilities": {
                "toolcall": true,
                "verbosity": true,
                "input": {"text": true, "image": true, "audio": true},
                "codex": {
                    "max_context_window": 872_000,
                    "ultra": true,
                    "fast": true,
                    "multi_agent_v2": true,
                    "image_detail_original": true
                }
            }
        });
        let codex = codex_model_metadata("chatgpt_sol", &metadata, 1);
        assert_eq!(codex["context_window"], 272_000);
        assert_eq!(codex["max_context_window"], 272_000);
        assert_eq!(codex["default_reasoning_level"], "low");
        assert!(
            codex["supported_reasoning_levels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|level| level["effort"] == "ultra")
        );
        assert_eq!(codex["multi_agent_version"], "v2");
        assert_eq!(codex["additional_speed_tiers"], serde_json::json!(["fast"]));
        assert_eq!(codex["service_tiers"][0]["id"], "priority");
        assert_eq!(
            codex["input_modalities"],
            serde_json::json!(["text", "image", "audio"])
        );
    }

    #[test]
    fn route_without_metadata_stays_plain() {
        let configured = HashMap::new();
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "plain".into(),
            vec![provider(
                "plain",
                "unknown-model",
                1,
                "https://plain.test/v1",
                ProviderFormat::OpenAI,
            )],
        );

        let metadata = model_metadata(
            "plain",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );

        assert!(metadata.get("context").is_none());
        assert!(metadata.get("output").is_none());
        assert!(metadata.get("variants").is_none());
    }

    #[test]
    fn codex_model_metadata_omits_video_when_image_and_video_are_supported() {
        let metadata = serde_json::json!({
            "id": "kimi",
            "object": "model",
            "owned_by": "modelwarden",
            "name": "kimi",
            "capabilities": {
                "input": {"text": true, "audio": false, "image": true, "video": true, "pdf": false},
                "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
            }
        });
        assert_eq!(metadata["capabilities"]["input"]["video"], true);
        let configured = HashMap::from([(
            "kimi".to_string(),
            ModelLimitConfig {
                capabilities: Some(metadata["capabilities"].clone()),
                ..Default::default()
            },
        )]);
        let generic = model_metadata(
            "kimi",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &default_security(),
        );
        assert_eq!(generic["capabilities"]["input"]["video"], true);
        let codex = codex_model_metadata("kimi", &metadata, 1);
        assert_eq!(
            codex["input_modalities"],
            serde_json::json!(["text", "image"])
        );
        assert_eq!(codex["supports_image_detail_original"], true);
    }

    #[test]
    fn codex_model_metadata_omits_video_only_capability() {
        let metadata = serde_json::json!({
            "id": "video-only",
            "object": "model",
            "owned_by": "modelwarden",
            "name": "video-only",
            "capabilities": {
                "input": {"text": true, "audio": false, "image": false, "video": true, "pdf": false},
                "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
            }
        });
        assert_eq!(metadata["capabilities"]["input"]["video"], true);
        let configured = HashMap::from([(
            "video-only".to_string(),
            ModelLimitConfig {
                capabilities: Some(metadata["capabilities"].clone()),
                ..Default::default()
            },
        )]);
        let generic = model_metadata(
            "video-only",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &default_security(),
        );
        assert_eq!(generic["capabilities"]["input"]["video"], true);
        let codex = codex_model_metadata("video-only", &metadata, 1);
        assert_eq!(codex["input_modalities"], serde_json::json!(["text"]));
    }

    #[test]
    fn codex_model_metadata_text_only_when_neither_image_nor_video() {
        let metadata = serde_json::json!({
            "id": "plain",
            "object": "model",
            "owned_by": "modelwarden",
            "name": "plain",
            "capabilities": {
                "input": {"text": true, "audio": false, "image": false, "video": false, "pdf": false},
                "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
            }
        });
        let codex = codex_model_metadata("plain", &metadata, 1);
        assert_eq!(codex["input_modalities"], serde_json::json!(["text"]));
    }

    #[test]
    fn codex_model_metadata_image_only_when_video_absent() {
        let metadata = serde_json::json!({
            "id": "image-only",
            "object": "model",
            "owned_by": "modelwarden",
            "name": "image-only",
            "capabilities": {
                "input": {"text": true, "audio": false, "image": true, "video": false, "pdf": false},
                "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
            }
        });
        let codex = codex_model_metadata("image-only", &metadata, 1);
        assert_eq!(
            codex["input_modalities"],
            serde_json::json!(["text", "image"])
        );
    }

    #[test]
    fn model_metadata_defaults_name_to_route_key_when_no_inherited_name() {
        let configured = HashMap::new();
        let route_discovered = HashMap::new();
        let model_discovered = HashMap::new();
        let mut route = HashMap::new();
        route.insert(
            "primary-route".into(),
            vec![provider(
                "primary",
                "glm-5.2",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "primary-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        // No upstream name discovered/configured → defaults to route key.
        assert_eq!(metadata["name"], "primary-route");
    }

    // ── Conservative fallback advertisement tests ──

    #[test]
    fn seed_profile_on_primary_does_not_promote_route_reasoning() {
        let configured: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let route_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let model_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let mut route: HashMap<String, Vec<ProviderConfig>> = HashMap::new();
        route.insert(
            "test-route".into(),
            vec![
                provider(
                    "primary",
                    "glm-5.3-flash", // known seed profile is not provider-scoped proof
                    1,
                    "https://primary.test/v1",
                    ProviderFormat::OpenAI,
                ),
                provider(
                    "fallback",
                    "unknown-fallback-model",
                    2,
                    "https://fallback.test/v1",
                    ProviderFormat::OpenAI,
                ),
            ],
        );
        let metadata = model_metadata(
            "test-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_ne!(metadata["reasoning"], true);
        assert!(metadata.get("variants").is_none());
        assert!(metadata.get("options").is_none());
    }

    #[test]
    fn seed_profile_does_not_pollute_discovered_stores_or_route_metadata() {
        let configured: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let _route_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let mut model_discovered: HashMap<String, mw_core::config::ModelLimitConfig> =
            HashMap::new();
        // Add a DIFFERENT model to model_discovered.
        model_discovered.insert(
            "some-other-model".into(),
            mw_core::config::ModelLimitConfig {
                context: 1_000_000,
                output: 131_072,
                reasoning: None,
                ..Default::default()
            },
        );
        let mut route: HashMap<String, Vec<ProviderConfig>> = HashMap::new();
        route.insert(
            "promote-test".into(),
            vec![provider(
                "primary",
                "deepseek-v4-pro", // seed data is not route-scoped proof
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        // Call model_metadata; discovered stores and route reasoning stay conservative.
        let before = model_discovered.clone();
        let metadata = model_metadata(
            "promote-test",
            &configured,
            &HashMap::new(),
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_ne!(metadata["reasoning"], true);
        // Verify discovered store was not mutated.
        let after = &model_discovered;
        assert_eq!(
            before.len(),
            after.len(),
            "discovered store not mutated by display fallback"
        );
    }

    #[test]
    fn configured_reasoning_flag_does_not_gain_unverified_levels() {
        let mut configured = HashMap::new();
        configured.insert(
            "test-route".into(),
            mw_core::config::ModelLimitConfig {
                context: 100_000,
                output: 16_000,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let route_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let model_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let mut route: HashMap<String, Vec<mw_core::config::ProviderConfig>> = HashMap::new();
        route.insert(
            "test-route".into(),
            vec![provider(
                "primary",
                "glm-5.3-flash",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "test-route",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        // Config-declared route flags are preserved, but do not gain guessed
        // levels from a seed table.
        assert_eq!(metadata["context"], 100_000);
        assert_eq!(metadata["output"], 16_000);
        assert_eq!(metadata["reasoning"], true);
        // A reasoning-capable model that reports no levels gets exactly one
        // choice: the model's own default. It carries no wire value, so the
        // literal string "default" never reaches a provider.
        assert_eq!(
            metadata["variants"],
            serde_json::json!({"default": {}}),
            "no levels from any source advertises only the default choice"
        );
        assert!(metadata.get("options").is_none(), "no default effort level");
        let serialized = metadata.to_string();
        assert!(
            !serialized.contains("reasoning_effort") && !serialized.contains("reasoningEffort"),
            "the default choice must not carry a wire value: {serialized}"
        );
        // Codex never offers it: its projection lists real efforts only.
        let codex = codex_model_metadata("test-route", &metadata, 1);
        assert_eq!(
            codex["supported_reasoning_levels"],
            serde_json::json!([]),
            "Codex must not be offered a \"default\" effort"
        );
        assert!(codex["default_reasoning_level"].is_null());
        assert!(
            !codex.to_string().contains("\"default\""),
            "the default choice never appears in the Codex projection"
        );
    }

    /// The selected provider supports reasoning but names no levels;
    /// `/v1/models` must preserve its default-only choice.
    #[test]
    fn failover_route_without_reported_levels_advertises_only_default() {
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "weak-route".to_string(),
            ModelLimitConfig {
                context: 100_000,
                reasoning: Some(true),
                ..Default::default()
            },
        );
        let route = single_binding_route("weak-route", "weak-model");
        let resolved = resolve_model_limit(
            "weak-route",
            &HashMap::new(),
            &route_discovered,
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("selected default-only contract");
        assert_eq!(resolved.reasoning, Some(true));
        assert!(resolved.variants.is_none());
        let metadata = model_metadata(
            "weak-route",
            &HashMap::new(),
            &route_discovered,
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert_eq!(metadata["reasoning"], true);
        assert_eq!(metadata["variants"], serde_json::json!({"default": {}}));
        assert!(metadata.get("options").is_none());
    }

    /// A model that does not support reasoning keeps today's shape: no
    /// variants at all, not a "default" choice.
    #[test]
    fn non_reasoning_model_gets_no_default_choice() {
        let mut configured = HashMap::new();
        configured.insert(
            "plain-route".into(),
            mw_core::config::ModelLimitConfig {
                context: 8_000,
                reasoning: Some(false),
                ..Default::default()
            },
        );
        let mut route: HashMap<String, Vec<ProviderConfig>> = HashMap::new();
        route.insert(
            "plain-route".into(),
            vec![provider(
                "primary",
                "fixture-plain-model",
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let metadata = model_metadata(
            "plain-route",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert_eq!(metadata["reasoning"], false);
        assert!(metadata.get("variants").is_none());
    }

    /// A mixed "default" + real level keeps only the real level: a real wire
    /// value always wins, so a hand-edited config cannot smuggle "default".
    #[test]
    fn default_choice_never_mixes_with_real_levels() {
        let canonical = canonical_api_reasoning_variants(&serde_json::json!({
            "default": {},
            "high": {"reasoning_effort": "high"}
        }));
        assert_eq!(
            canonical,
            serde_json::json!({"high": {"reasoningEffort": "high", "reasoning_effort": "high"}})
        );
        // On its own it survives canonicalisation untouched.
        assert_eq!(
            canonical_api_reasoning_variants(&serde_json::json!({"default": {}})),
            serde_json::json!({"default": {}})
        );
        // An empty variants object is "no levels", so the caller synthesizes
        // the default choice rather than advertising an empty map.
        assert!(!advertises_any_level(Some(&serde_json::json!({}))));
        assert!(advertises_any_level(Some(&serde_json::json!({
            "low": {"reasoning_effort": "low"}
        }))));
        assert!(!advertises_any_level(None));
    }

    #[test]
    fn alias_target_seed_profile_does_not_promote_route_reasoning() {
        let configured = HashMap::new();
        let route_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let model_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let mut route: HashMap<String, Vec<mw_core::config::ProviderConfig>> = HashMap::new();
        route.insert(
            "target".into(),
            vec![provider(
                "primary",
                "glm-5.3-flash", // known seed table
                1,
                "https://primary.test/v1",
                ProviderFormat::OpenAI,
            )],
        );
        // The seed profile for the target model is not provider-scoped proof.
        let metadata = model_metadata(
            "target", // use target directly — alias path uses effective_aliases
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_ne!(metadata["reasoning"], true);
    }

    #[test]
    fn binding_with_thinking_override_promotes_from_config() {
        let configured = HashMap::new();
        let route_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let model_discovered: HashMap<String, mw_core::config::ModelLimitConfig> = HashMap::new();
        let mut route: HashMap<String, Vec<mw_core::config::ProviderConfig>> = HashMap::new();
        let mut p = provider(
            "primary",
            "some-custom-model", // not in seed table
            1,
            "https://primary.test/v1",
            ProviderFormat::OpenAI,
        );
        // Simulate a ThinkingOverride on the binding.
        p.thinking = Some(mw_core::config::ThinkingOverride {
            levels: [
                ("low".into(), "low".into()),
                ("medium".into(), "medium".into()),
                ("high".into(), "high".into()),
                ("xhigh".into(), "max".into()),
            ]
            .into_iter()
            .collect(),
        });
        route.insert("config-override-test".into(), vec![p]);
        let metadata = model_metadata(
            "config-override-test",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
        );
        assert_eq!(metadata["reasoning"], true);
        // S8 (2026-10-20): the route presents the user's six levels; the
        // operator map is the rounding target for this binding.
        let variants = metadata["variants"].as_object().expect("variants");
        assert_eq!(
            variants.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["off", "low", "medium", "high", "xhigh", "max"]
        );
        // The opt-in keeps the older contract: only the mapped levels.
        let intersected = resolve_model_limit_with_vocabulary(
            "config-override-test",
            &configured,
            &route_discovered,
            &model_discovered,
            &route,
            &default_security(),
            mw_core::thinking::ThinkingVocabulary::Intersection,
        )
        .expect("limit");
        let intersected = intersected.variants.expect("variants");
        let intersected = intersected.as_object().expect("object");
        assert_eq!(
            intersected.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["low", "medium", "high", "xhigh"]
        );
    }

    // ---- models.dev advertisement tier (display-only) ----

    /// Serializes tests that mutate the process-global models.dev catalog
    /// (the Rust test harness otherwise runs them concurrently). Shared with
    /// the judge effort tests.
    pub(crate) static MODELS_DEV_STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn models_dev_test_diagnostics(
        log_dir: &std::path::Path,
    ) -> (
        std::sync::Arc<mw_core::ComponentLogger>,
        std::sync::Arc<std::sync::Mutex<mw_core::observability::ErrorStore>>,
    ) {
        let logger = std::sync::Arc::new(mw_core::ComponentLogger::new(log_dir.to_path_buf()));
        let errors = std::sync::Arc::new(std::sync::Mutex::new(
            mw_core::observability::ErrorStore::new(),
        ));
        logger.attach_error_store(&errors);
        (logger, errors)
    }

    fn assert_models_dev_failure_receipt(
        errors: &std::sync::Mutex<mw_core::observability::ErrorStore>,
        log_dir: &std::path::Path,
        stage: &str,
    ) {
        let reports = {
            let store = errors.lock().unwrap_or_else(|error| error.into_inner());
            store
                .all(0, usize::MAX)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(reports.len(), 1, "one structured failure per import");
        let report = &reports[0];
        assert_eq!(report.category, ErrorCategory::InternalError);
        assert_eq!(report.severity, ErrorSeverity::Error);
        assert_eq!(
            report.fingerprint.as_deref(),
            Some("component:models_dev.import.failed")
        );
        assert_eq!(
            report
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.get("data"))
                .and_then(|data| data.get("stage")),
            Some(&json!(stage))
        );

        let rows = std::fs::read_dir(log_dir)
            .expect("component log directory")
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
            .flat_map(|contents| {
                contents
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert!(rows.iter().any(|row| {
            row.get("event").and_then(serde_json::Value::as_str) == Some("models_dev.import.failed")
                && row.get("level").and_then(serde_json::Value::as_str) == Some("error")
                && row
                    .get("data")
                    .and_then(|data| data.get("stage"))
                    .and_then(serde_json::Value::as_str)
                    == Some(stage)
        }));
    }

    fn seed_models_dev_catalog(
        provider: &str,
        model: &str,
        entry: mw_core::models_dev::ModelEntry,
    ) {
        use mw_core::models_dev::{Catalog, ProviderEntry, SCHEMA_VERSION};
        let mut models = std::collections::BTreeMap::new();
        models.insert(model.to_string(), entry);
        let mut providers = std::collections::BTreeMap::new();
        providers.insert(provider.to_string(), ProviderEntry { models });
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Catalog {
            schema_version: SCHEMA_VERSION,
            source: mw_core::models_dev::MODELS_DEV_URL.to_string(),
            fetched_at: String::new(),
            providers,
        };
    }

    fn models_dev_entry(
        efforts: &[&str],
        canonical_levels: &[&str],
        reasoning_capable: bool,
        context: Option<u64>,
        output: Option<u64>,
    ) -> mw_core::models_dev::ModelEntry {
        mw_core::models_dev::ModelEntry {
            efforts: efforts.iter().map(|e| e.to_string()).collect(),
            canonical_levels: canonical_levels.iter().map(|l| l.to_string()).collect(),
            reasoning_capable,
            context,
            output,
            capabilities: None,
            cost: None,
        }
    }

    /// A catalog entry that carries capability hints (point 5, C8).
    fn models_dev_entry_with_capabilities(
        capabilities: mw_core::models_dev::CapabilityHints,
    ) -> mw_core::models_dev::ModelEntry {
        let mut entry = models_dev_entry(&[], &[], false, None, None);
        entry.capabilities = Some(capabilities);
        entry
    }

    // A named route may set its own limits and effort map while relying
    // on an unrelated source for vision. Exercise both public catalogs.
    #[test]
    fn independent_route_settings_keep_input_modalities() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap()
            .clone();
        let hints = mw_core::models_dev::CapabilityHints {
            toolcall: Some(true),
            attachment: Some(true),
            input: Some(
                [("text".to_string(), true), ("image".to_string(), true)]
                    .into_iter()
                    .collect(),
            ),
            output: None,
        };
        seed_models_dev_catalog(
            "deepseek",
            "test-vision-2027",
            models_dev_entry_with_capabilities(hints),
        );
        set_models_dev_fetched_at("2026-10-20T00:00:00Z");
        let mut routes = single_binding_route("test-route", "test-vision-2027");
        routes.get_mut("test-route").unwrap()[0].endpoint = "https://api.deepseek.com/v1".into();
        let mut failures = Vec::new();
        let mut cases = 0;
        for key in ["test-route", "test-*"] {
            for reasoning in [None, Some(true), Some(false)] {
                for configured in [None, Some(true), Some(false)] {
                    for discovered in [None, Some(true), Some(false)] {
                        for partial in [true, false] {
                            let caps = |image: Option<bool>| match image {
                                Some(value) => Some(serde_json::json!({"input":{"image":value}})),
                                None if partial => Some(
                                    serde_json::json!({"input":{"audio":false},"temperature":false}),
                                ),
                                _ => None,
                            };
                            let own = ModelLimitConfig {
                                context: 98765,
                                output: 6554,
                                reasoning,
                                variants: (reasoning == Some(true))
                                    .then(|| serde_json::json!({"max":{"reasoning_effort":"max"}})),
                                capabilities: caps(configured),
                                ..Default::default()
                            };
                            let upstream = ModelLimitConfig {
                                capabilities: caps(discovered),
                                ..Default::default()
                            };
                            let declared = HashMap::from([(key.to_owned(), own)]);
                            let reports = HashMap::from([("test-route".to_owned(), upstream)]);
                            let entry = model_metadata(
                                "test-route",
                                &declared,
                                &reports,
                                &HashMap::new(),
                                &routes,
                                &default_security(),
                            );
                            let cli = codex_model_metadata("test-route", &entry, 1);
                            let expected = configured.or(discovered).unwrap_or(true);
                            let has_image = cli["input_modalities"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|m| m == "image");
                            if entry.pointer("/capabilities/input/image")
                                != Some(&serde_json::json!(expected))
                                || expected != has_image
                            {
                                failures.push((key, reasoning, configured, discovered, partial));
                            }
                            assert_eq!(entry["context"], 98765);
                            assert_eq!(entry["output"], 6554);
                            if partial && configured.is_none() {
                                assert_eq!(entry["capabilities"]["input"]["audio"], false);
                            }
                            if reasoning == Some(false) {
                                assert_eq!(entry["reasoning"], false);
                            }
                            if reasoning == Some(true) {
                                assert_eq!(entry["variants"]["max"]["reasoning_effort"], "max");
                            }
                            cases += 1;
                        }
                    }
                }
            }
        }
        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
        assert_eq!(cases, 108);
        assert!(
            failures.is_empty(),
            "{} image capability mismatches in {cases} cases, first {:?}",
            failures.len(),
            failures.first()
        );
    }

    // ---- C8 (point 5): the catalog's capability hints are the LAST fallback ----

    /// The catalog's capability hints fill the advertisement only where
    /// neither the operator's declaration nor the provider's discovery says
    /// anything.
    #[test]
    fn catalog_capabilities_are_the_last_fallback() {
        use mw_core::models_dev::CapabilityHints;
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let saved = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap()
            .clone();
        let hints = CapabilityHints {
            toolcall: Some(true),
            attachment: Some(true),
            input: Some(
                [("text".to_string(), true), ("image".to_string(), true)]
                    .into_iter()
                    .collect(),
            ),
            output: None,
        };
        seed_models_dev_catalog(
            "deepseek",
            "fixture-catalog-caps",
            models_dev_entry_with_capabilities(hints),
        );
        set_models_dev_fetched_at("2026-10-20T00:00:00Z");
        let route = single_binding_route("r", "fixture-catalog-caps");
        let route = {
            let mut route = route;
            // The catalog is keyed by the endpoint host's provider id.
            route.get_mut("r").unwrap()[0].endpoint = "https://api.deepseek.com/v1".into();
            route
        };

        // (a) Nothing declared, nothing discovered: the catalog's hints are
        //     the only source.
        let resolved = resolve_model_limit(
            "r",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("a limit");
        let capabilities = resolved.capabilities.as_ref().expect("catalog caps");
        assert_eq!(capabilities["toolcall"], true);
        assert_eq!(capabilities["attachment"], true);
        assert_eq!(capabilities["input"]["image"], true);

        // (b) The provider's discovery resolved the model but said NOTHING
        //     about capabilities: the catalog fills that gap (this is the
        //     last-fallback path).
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            ModelLimitConfig {
                context: 8192,
                // No capabilities: the provider said nothing.
                capabilities: None,
                ..Default::default()
            },
        );
        let resolved = resolve_model_limit(
            "r",
            &HashMap::new(),
            &route_discovered,
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("a limit");
        let capabilities = resolved.capabilities.as_ref().expect("catalog caps");
        assert_eq!(
            capabilities["toolcall"], true,
            "the catalog fills the gap the provider left"
        );

        // (b) The operator declares capabilities: the catalog never overrules
        //     a declaration.
        let mut configured = HashMap::new();
        configured.insert(
            "r".to_string(),
            ModelLimitConfig {
                capabilities: Some(serde_json::json!({"toolcall": false})),
                ..Default::default()
            },
        );
        let resolved = resolve_model_limit(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("a limit");
        assert_eq!(
            resolved.capabilities.as_ref().unwrap()["toolcall"],
            false,
            "the operator's declaration wins"
        );

        // (c) The provider's discovery says something: it wins over the
        //     catalog too.
        let mut route_discovered = HashMap::new();
        route_discovered.insert(
            "r".to_string(),
            ModelLimitConfig {
                capabilities: Some(serde_json::json!({"toolcall": true, "attachment": false})),
                ..Default::default()
            },
        );
        let resolved = resolve_model_limit(
            "r",
            &HashMap::new(),
            &route_discovered,
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("a limit");
        assert_eq!(
            resolved.capabilities.as_ref().unwrap()["attachment"],
            false,
            "the provider's own report wins"
        );

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap() = saved;
    }

    /// Overwrites only the global catalog's `fetched_at` (cooldown driver).
    fn set_models_dev_fetched_at(value: &str) {
        mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .fetched_at = value.to_string();
    }

    #[test]
    fn models_dev_import_cooldown_windows() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "openrouter",
            "cooldown-model",
            models_dev_entry(&[], &[], true, None, None),
        );
        // Empty fetched_at (fresh seed) → no cooldown.
        assert_eq!(models_dev_import_cooldown_remaining(), None);

        // 30s ago → inside the 60s cooldown, ~30s remaining.
        set_models_dev_fetched_at(&(Utc::now() - chrono::Duration::seconds(30)).to_rfc3339());
        let remaining = models_dev_import_cooldown_remaining().expect("inside cooldown");
        assert!(
            (25..=35).contains(&remaining),
            "remaining should be ~30s, got {remaining}"
        );

        // Just imported (elapsed truncated to 0) → still inside cooldown.
        set_models_dev_fetched_at(&Utc::now().to_rfc3339());
        let remaining = models_dev_import_cooldown_remaining().expect("just-imported cooldown");
        assert!(
            (55..=60).contains(&remaining),
            "just-imported remaining should be ~60s, got {remaining}"
        );

        // 120s ago → cooldown expired.
        set_models_dev_fetched_at(&(Utc::now() - chrono::Duration::seconds(120)).to_rfc3339());
        assert_eq!(models_dev_import_cooldown_remaining(), None);

        // fetched_at in the future (clock skew / hand-edit) must not wedge
        // the import endpoint behind a cooldown.
        set_models_dev_fetched_at(&(Utc::now() + chrono::Duration::seconds(300)).to_rfc3339());
        assert_eq!(models_dev_import_cooldown_remaining(), None);

        // Malformed fetched_at → fail-open (no cooldown) rather than wedged.
        set_models_dev_fetched_at("not-a-timestamp");
        assert_eq!(models_dev_import_cooldown_remaining(), None);

        // Restore empty so sibling tests seeding the shared global catalog
        // never observe a live cooldown.
        set_models_dev_fetched_at("");
    }

    #[test]
    fn models_dev_tier_loses_to_configured_and_discovery_limits() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // The models.dev catalog would advertise an enormous limit; any
        // higher-source limit must win.
        seed_models_dev_catalog(
            "deepseek",
            "deepseek-unknown-xyz",
            models_dev_entry(
                &["low", "max"],
                &["low", "xhigh"],
                true,
                Some(999_999),
                Some(99_999),
            ),
        );
        let route = {
            let mut route = HashMap::new();
            route.insert(
                "deepseek-unknown-xyz".into(),
                vec![provider(
                    "primary",
                    "deepseek-unknown-xyz",
                    1,
                    "https://api.deepseek.com/v1",
                    ProviderFormat::OpenAI,
                )],
            );
            route
        };

        // Configured limit (route-keyed) wins over models.dev.
        let mut configured = HashMap::new();
        configured.insert(
            "deepseek-unknown-xyz".into(),
            limit(300_000, 16_000, Some(true)),
        );
        let resolved = resolve_model_limit(
            "deepseek-unknown-xyz",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("configured limit present");
        assert_eq!(resolved.context, 300_000);
        assert_eq!(resolved.output, 16_000);

        // Discovered limit wins over models.dev.
        let mut model_discovered = HashMap::new();
        model_discovered.insert(
            "deepseek-unknown-xyz".into(),
            ModelLimitConfig {
                context: 500_000,
                output: 32_000,
                ..Default::default()
            },
        );
        let resolved = resolve_model_limit(
            "deepseek-unknown-xyz",
            &HashMap::new(),
            &HashMap::new(),
            &model_discovered,
            &route,
            &default_security(),
        )
        .expect("discovered limit present");
        assert_eq!(resolved.context, 500_000);
        assert_eq!(resolved.output, 32_000);
    }

    #[test]
    fn models_dev_unknown_host_is_fail_closed_without_fallback() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "zen",
            "zen-only-model-xyz",
            models_dev_entry(&["low"], &["low"], true, Some(262_144), Some(16_384)),
        );
        let mut route = HashMap::new();
        route.insert(
            "unknown-host-route".into(),
            vec![provider(
                "primary",
                "zen-only-model-xyz",
                1,
                "https://example.invalid/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let resolved = resolve_model_limit(
            "unknown-host-route",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert!(
            resolved.is_none(),
            "unknown host must never join models.dev (no cross-provider fallback)"
        );
    }

    #[test]
    fn models_dev_host_map_is_pinned_and_opencode_ambiguous_fails_closed() {
        assert_eq!(
            models_dev_provider_for_endpoint("https://openrouter.ai/api/v1"),
            Some("openrouter")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://api.deepseek.com/v1"),
            Some("deepseek")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://api.moonshot.ai/v1"),
            Some("moonshotai")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://open.bigmodel.cn/api/paas/v4"),
            Some("zhipuai")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://api.openai.com/v1"),
            Some("openai")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://api.anthropic.com/v1"),
            Some("anthropic")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://api.synthetic.new/v1"),
            Some("synthetic")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://ollama.com/api/chat"),
            Some("ollama-cloud")
        );
        // Owner 2026-10-31 (route `mini`): Command Code's API and Google AI
        // Studio's Gemini API, both listed by models.dev.
        assert_eq!(
            models_dev_provider_for_endpoint(
                "https://api.commandcode.ai/provider/v1/chat/completions"
            ),
            Some("commandcode")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://generativelanguage.googleapis.com/v1beta"),
            Some("google")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/zen/go/opencode-go"),
            Some("opencode-go")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/zen"),
            Some("opencode")
        );
        // Ambiguous bare opencode.ai host (no /zen path) → fail-closed.
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai"),
            None
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/v1/models"),
            None
        );
        // OpenCode Go's inference/go address is the same catalog provider.
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/inference/go/openai/v1"),
            Some("opencode-go")
        );
        assert_eq!(
            models_dev_provider_for_endpoint(
                "https://opencode.ai/inference/go/anthropic/v1/messages"
            ),
            Some("opencode-go")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/inference/goat/openai/v1"),
            None
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/inference/zen/v1"),
            None
        );
        // Look-alike segments must not match /zen/go: /zen/goat resolves to
        // `opencode` (segment `/zen`), never `opencode-go`; /zenfoo fails
        // closed entirely.
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/zen/goat"),
            Some("opencode")
        );
        assert_eq!(
            models_dev_provider_for_endpoint("https://opencode.ai/zenfoo"),
            None
        );
        // Unknown/invalid endpoints → None, no fallback.
        assert_eq!(
            models_dev_provider_for_endpoint("https://example.invalid/v1"),
            None
        );
        assert_eq!(models_dev_provider_for_endpoint("not a url"), None);
        assert_eq!(models_dev_provider_for_endpoint(""), None);
    }

    #[test]
    fn models_dev_capability_without_binding_profiles_does_not_promote_reasoning() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "openrouter",
            "openrouter-caps-only-xyz",
            models_dev_entry(&[], &[], true, Some(262_144), Some(16_384)),
        );
        let mut route = HashMap::new();
        route.insert(
            "caps-only-route".into(),
            vec![provider(
                "primary",
                "openrouter-caps-only-xyz",
                1,
                "https://openrouter.ai/api/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let resolved = resolve_model_limit(
            "caps-only-route",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("numeric/community catalog entry remains visible");
        assert_eq!(resolved.reasoning, Some(false));
        assert!(resolved.variants.is_none());
        assert!(resolved.options.is_none());
        assert_eq!(resolved.context, 262_144);
        assert_eq!(resolved.output, 16_384);
    }

    #[test]
    fn models_dev_effort_levels_do_not_supply_provider_wire_contracts() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "openrouter",
            "openrouter-efforts-xyz",
            models_dev_entry(
                &["none", "minimal", "low", "medium", "high", "max"],
                &["off", "low", "medium", "high", "xhigh"],
                true,
                Some(200_000),
                Some(8_192),
            ),
        );
        let mut route = HashMap::new();
        route.insert(
            "efforts-route".into(),
            vec![provider(
                "primary",
                "openrouter-efforts-xyz",
                1,
                "https://openrouter.ai/api/v1",
                ProviderFormat::OpenAI,
            )],
        );
        let resolved = resolve_model_limit(
            "efforts-route",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("numeric/community catalog entry remains visible");
        assert_eq!(resolved.reasoning, Some(false));
        assert_eq!(resolved.context, 200_000);
        assert_eq!(resolved.output, 8_192);
        assert!(resolved.variants.is_none());
        assert!(resolved.options.is_none());
    }

    #[test]
    fn models_dev_limits_fill_explicit_route_thinking_tier() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let original = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        seed_models_dev_catalog(
            "openrouter",
            "openrouter-thinking-xyz",
            models_dev_entry(
                &["none", "low", "high", "max"],
                &["low", "high", "xhigh"],
                true,
                Some(1_000_000),
                Some(384_000),
            ),
        );
        let mut binding = provider(
            "primary",
            "openrouter-thinking-xyz",
            1,
            "https://openrouter.ai/api/v1",
            ProviderFormat::OpenAI,
        );
        binding.thinking = Some(mw_core::config::ThinkingOverride {
            levels: [
                ("low".into(), "low".into()),
                ("high".into(), "high".into()),
                ("max".into(), "max".into()),
            ]
            .into_iter()
            .collect(),
        });
        let mut route = HashMap::new();
        route.insert("thinking-only-route".into(), vec![binding]);

        let resolved = resolve_model_limit(
            "thinking-only-route",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("thinking tier with catalog display limits");

        assert_eq!(resolved.reasoning, Some(true));
        let variants = resolved.variants.as_ref().expect("thinking variants");
        for level in ["low", "high", "max"] {
            assert_eq!(
                variants[level]["reasoning_effort"].as_str(),
                Some(level),
                "explicit thinking variant {level} survives"
            );
        }
        assert!(variants.get("none").is_none());
        // Context and output come from the catalog; the catalog's own
        // reasoning claims never reach the variants.
        assert_eq!(resolved.context, 1_000_000);
        assert_eq!(resolved.output, 384_000);

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) = original;
    }

    #[test]
    fn models_dev_provider_override_steers_the_provider_join() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "zen",
            "zen-private-xyz",
            models_dev_entry(&["low"], &["low"], true, Some(131_072), Some(4_096)),
        );
        let mut binding = provider(
            "primary",
            "zen-private-xyz",
            1,
            "https://example.invalid/v1", // unknown host — override must steer
            ProviderFormat::OpenAI,
        );
        binding.models_dev_provider = Some("Zen".into()); // case-insensitive
        let mut route = HashMap::new();
        route.insert("override-route".into(), vec![binding]);
        let resolved = resolve_model_limit(
            "override-route",
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        )
        .expect("override steers the join");
        assert_eq!(resolved.context, 131_072);
        assert_eq!(resolved.reasoning, Some(false));
        assert!(resolved.variants.is_none());
    }

    #[tokio::test]
    // Test-only serialization lock; the awaited call never touches the global
    // store (failure path returns before the swap), so holding it across the
    // await is safe and prevents concurrent tests from swapping the catalog.
    #[allow(clippy::await_holding_lock)]
    async fn models_dev_import_failure_leaves_existing_catalog_untouched() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "openrouter",
            "existing-model-xyz",
            models_dev_entry(&["low"], &["low"], true, Some(10_000), Some(2_000)),
        );
        let before = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary diagnostics directory");
        let log_dir = temp.path().join("component");
        let (logger, errors) = models_dev_test_diagnostics(&log_dir);
        let response = perform_models_dev_import(
            std::env::temp_dir().join("models-dev-import-failure-test.json"),
            Err(mw_core::models_dev::ImportError::Http(
                "injected failure".into(),
            )),
            &logger,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body_bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("read response body");
        let body: serde_json::Value =
            serde_json::from_slice(&body_bytes).expect("response is json");
        assert_eq!(body["error"], "import_failed");
        assert_eq!(
            body["details"][0], "http error: injected failure",
            "error details surface"
        );
        let after = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(
            before, after,
            "a failed import must not swap the global catalog"
        );
        assert_models_dev_failure_receipt(&errors, &log_dir, "fetch");
    }

    #[tokio::test]
    // As above, serialization protects the process-global catalog while this
    // failure path and response-body read complete.
    #[allow(clippy::await_holding_lock)]
    async fn models_dev_persist_failure_records_error_and_keeps_existing_catalog() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        seed_models_dev_catalog(
            "openrouter",
            "existing-model-persist-xyz",
            models_dev_entry(&["low"], &["low"], true, Some(10_000), Some(2_000)),
        );
        let before = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary persistence directory");
        let blocked_parent = temp.path().join("not-a-directory");
        std::fs::write(&blocked_parent, b"blocks child creation")
            .expect("create deterministic non-directory parent");
        let log_dir = temp.path().join("component");
        let (logger, errors) = models_dev_test_diagnostics(&log_dir);

        let response = perform_models_dev_import(
            blocked_parent.join(mw_core::models_dev::FILE_NAME),
            Ok(before.clone()),
            &logger,
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body_bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("read response body");
        let body: serde_json::Value =
            serde_json::from_slice(&body_bytes).expect("response is json");
        assert_eq!(body["error"], "import_persist_failed");
        let after = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(before, after, "a failed persist must not swap the catalog");
        assert_models_dev_failure_receipt(&errors, &log_dir, "persist");
    }

    #[tokio::test]
    // The success path performs the global swap, so keep the shared test guard
    // through the call and restore the exact catalog value it already held.
    #[allow(clippy::await_holding_lock)]
    async fn models_dev_success_does_not_record_an_operational_error() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let catalog = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary persistence directory");
        let log_dir = temp.path().join("component");
        let (logger, errors) = models_dev_test_diagnostics(&log_dir);

        let response = perform_models_dev_import(
            temp.path().join(mw_core::models_dev::FILE_NAME),
            Ok(catalog),
            &logger,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            errors
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_empty(),
            "successful import must not create an operational Error"
        );
        assert!(
            std::fs::read_dir(&log_dir)
                .expect("component log directory")
                .next()
                .is_none(),
            "successful import has no failure component event"
        );
    }

    #[tokio::test]
    async fn models_dev_missing_config_path_records_error_without_fetching() {
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary diagnostics directory");
        let log_dir = temp.path().join("component");
        let mut config = ModelWardenConfig::default_valid();
        config.dashboard.password = "admin-test-pass".into();
        config.logging.folder = log_dir.to_string_lossy().into_owned();
        let mut state = crate::server::test_state(config);
        state.config_file_path = None;
        state
            .component_logger
            .attach_error_store(&state.error_store);
        let errors = state.error_store.clone();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", crate::auth::sha256_hex(b"admin-test-pass"))
                .parse()
                .unwrap(),
        );

        let response = handle_models_dev_import(State(state), headers).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body_bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .expect("read response body");
        let body: serde_json::Value =
            serde_json::from_slice(&body_bytes).expect("response is json");
        assert_eq!(body["error"], "config_path_unavailable");
        assert_models_dev_failure_receipt(&errors, &log_dir, "config_path");
    }

    #[test]
    fn models_dev_refresh_due_windows() {
        let now = Utc::now();
        let hours_ago = |hours: i64| (now - chrono::Duration::hours(hours)).to_rfc3339();
        assert!(
            !models_dev_refresh_due(0, "", now),
            "0 is off, even with nothing loaded"
        );
        assert!(!models_dev_refresh_due(0, &hours_ago(1000), now));
        assert!(models_dev_refresh_due(6, "", now), "nothing loaded is due");
        assert!(models_dev_refresh_due(6, "not a date", now));
        assert!(!models_dev_refresh_due(6, &hours_ago(5), now));
        assert!(models_dev_refresh_due(6, &hours_ago(6), now));
        assert!(!models_dev_refresh_due(24, &hours_ago(23), now));
        assert!(models_dev_refresh_due(24, &hours_ago(25), now));
        let ahead = (now + chrono::Duration::hours(2)).to_rfc3339();
        assert!(
            models_dev_refresh_due(6, &ahead, now),
            "a future stamp is due"
        );
    }

    #[test]
    fn models_dev_catalog_uses_the_configuration_directory() {
        use std::path::Path;

        let catalog = mw_core::models_dev::FILE_NAME;
        assert_eq!(
            models_dev_catalog_path(Path::new("config.json")),
            Path::new(catalog)
        );

        let config_directory = Path::new("custom").join("config");
        assert_eq!(
            models_dev_catalog_path(&config_directory.join("modelwarden.json")),
            config_directory.join(catalog)
        );
    }

    async fn never_fetch() -> Result<mw_core::models_dev::Catalog, mw_core::models_dev::ImportError>
    {
        panic!("a skipped scheduled refresh must not fetch the catalog")
    }

    #[tokio::test]
    // Holds the shared catalog guard across the awaits like the import tests;
    // none of these ticks swaps the catalog.
    #[allow(clippy::await_holding_lock)]
    async fn scheduled_models_dev_refresh_skips_without_fetching() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let original = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary persistence directory");
        let (logger, _errors) = models_dev_test_diagnostics(&temp.path().join("component"));
        let config_path = temp.path().join("config.json");

        set_models_dev_fetched_at("");
        let off = run_scheduled_models_dev_import(0, Some(&config_path), &logger, never_fetch);
        assert_eq!(off.await, ScheduledImport::Off);
        set_models_dev_fetched_at(&(Utc::now() - chrono::Duration::hours(1)).to_rfc3339());
        let fresh = run_scheduled_models_dev_import(6, Some(&config_path), &logger, never_fetch);
        assert_eq!(fresh.await, ScheduledImport::NotDue);
        set_models_dev_fetched_at("");
        let pathless = run_scheduled_models_dev_import(6, None, &logger, never_fetch);
        assert_eq!(pathless.await, ScheduledImport::NoConfigPath);
        let manual_import = IMPORT_IN_FLIGHT.lock().await;
        let busy = run_scheduled_models_dev_import(6, Some(&config_path), &logger, never_fetch);
        assert_eq!(busy.await, ScheduledImport::Busy);
        drop(manual_import);
        assert!(!models_dev_catalog_path(&config_path).exists());

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) = original;
    }

    #[tokio::test]
    // The success path swaps the global catalog, so keep the shared guard
    // through the calls and restore the catalog the test found.
    #[allow(clippy::await_holding_lock)]
    async fn scheduled_models_dev_refresh_imports_through_the_manual_path() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let original = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let temp = mw_core::sensitive_file::private_test_tempdir()
            .expect("temporary persistence directory");
        let (logger, _errors) = models_dev_test_diagnostics(&temp.path().join("component"));
        let config_path = temp.path().join("config.json");

        set_models_dev_fetched_at("");
        let mut refreshed = original.clone();
        refreshed.fetched_at = Utc::now().to_rfc3339();
        let expected = refreshed.clone();
        let outcome =
            run_scheduled_models_dev_import(24, Some(&config_path), &logger, move || async move {
                Ok(refreshed)
            })
            .await;
        assert_eq!(outcome, ScheduledImport::Imported);
        assert_eq!(
            *mw_core::models_dev::global_models_dev_catalog()
                .read()
                .unwrap_or_else(|error| error.into_inner()),
            expected,
            "the refreshed catalog is swapped in"
        );
        assert!(
            models_dev_catalog_path(&config_path).is_file(),
            "and kept beside the active configuration, like a manual import"
        );

        set_models_dev_fetched_at(&(Utc::now() - chrono::Duration::hours(25)).to_rfc3339());
        let before = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let failed = run_scheduled_models_dev_import(24, Some(&config_path), &logger, || async {
            Err(mw_core::models_dev::ImportError::Http("injected".into()))
        })
        .await;
        assert_eq!(failed, ScheduledImport::Failed);
        assert_eq!(
            *mw_core::models_dev::global_models_dev_catalog()
                .read()
                .unwrap_or_else(|error| error.into_inner()),
            before,
            "a failed refresh keeps the loaded catalog"
        );

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) = original;
    }

    #[tokio::test]
    // Reads the shared catalog under the same guard as the import tests.
    #[allow(clippy::await_holding_lock)]
    async fn models_dev_status_reports_catalog_and_next_refresh() {
        let _guard = MODELS_DEV_STORE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let original = mw_core::models_dev::global_models_dev_catalog()
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        seed_models_dev_catalog(
            "openrouter",
            "status-model",
            models_dev_entry(&["low"], &["low"], true, Some(10_000), Some(2_000)),
        );
        let fetched = Utc::now() - chrono::Duration::hours(25);
        set_models_dev_fetched_at(&fetched.to_rfc3339());

        let mut config = ModelWardenConfig::default_valid();
        config.proxy.models_dev_refresh_hours = 24;
        config.dashboard.password = "models-dev-status-operator-password".into();
        let bearer = sha256_hex(config.dashboard.password.as_bytes());
        let state = crate::server::test_state(config);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );
        let response = handle_models_dev_status(State(state), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 8192)
                .await
                .expect("read response body"),
        )
        .expect("response is json");
        assert_eq!(body["catalog"]["providers"], 1);
        assert_eq!(body["catalog"]["models"], 1);
        assert_eq!(body["catalog"]["fetched_at"], fetched.to_rfc3339());
        assert_eq!(body["refresh_hours"], 24);
        assert_eq!(body["refresh_due"], true);
        assert_eq!(
            body["next_refresh_at"],
            (fetched + chrono::Duration::hours(24)).to_rfc3339()
        );

        *mw_core::models_dev::global_models_dev_catalog()
            .write()
            .unwrap_or_else(|error| error.into_inner()) = original;
    }

    fn alias_listing_config(model_aliases: serde_json::Value) -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "alias-listing",
            "enabled": true,
            "api_key": "mw-secret",
            "route": {
                "surveyor": [{
                    "name": "primary",
                    "endpoint": "https://primary.test/v1",
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "glm-5.2"
                }]
            },
            "model_limits": {
                "glm-5.2": {"context": 900000, "output": 64000}
            },
            "model_aliases": model_aliases,
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-alias-listing-test"
            }
        }))
        .expect("test config should deserialize")
    }

    async fn list_models_with_aliases(model_aliases: serde_json::Value) -> serde_json::Value {
        let state = crate::server::test_state(alias_listing_config(model_aliases));
        list_models(State(state)).await.0
    }

    fn entry_ids(response: &serde_json::Value) -> Vec<&str> {
        response["data"]
            .as_array()
            .expect("data array")
            .iter()
            .filter_map(|entry| entry["id"].as_str())
            .collect()
    }

    #[tokio::test]
    async fn list_models_alias_carries_parent_metadata_and_arrays_align() {
        let response = list_models_with_aliases(serde_json::json!({"explore": "surveyor"})).await;

        let data = response["data"].as_array().expect("data array");
        assert_eq!(data.len(), 2);
        assert_eq!(data[0]["id"], "explore");
        assert_eq!(data[0]["name"], "explore");
        // Limits/metadata come from the parent route's primary provider model.
        assert_eq!(data[0]["context"], 900_000);
        assert_eq!(data[0]["output"], 64_000);
        assert_eq!(data[1]["id"], "surveyor");
        assert_eq!(data[1]["name"], "surveyor");

        let models = response["models"].as_array().expect("models array");
        assert_eq!(
            models.len(),
            data.len(),
            "data and models arrays must stay index-aligned"
        );
        assert_eq!(models[0]["slug"], "explore");
        assert_eq!(models[0]["context_window"], 900_000);
        assert_eq!(models[1]["slug"], "surveyor");
    }

    #[tokio::test]
    async fn list_models_drops_alias_whose_target_is_missing() {
        let config = alias_listing_config(serde_json::json!({"ghost": "missing-route"}));
        let state = crate::server::test_state(config);
        // Bypass the sanitizer: inject the dangling alias directly into state
        // to simulate a hand-edited config applied without sanitization.
        *state
            .effective_model_aliases
            .write()
            .unwrap_or_else(|error| error.into_inner()) =
            std::iter::once(("ghost".to_string(), "missing-route".to_string())).collect();

        let response = list_models(State(state)).await.0;

        assert_eq!(entry_ids(&response), vec!["surveyor"]);
        assert_eq!(response["models"].as_array().expect("models").len(), 1);
    }

    async fn catalog_response(
        client_key: &str,
        credential: Option<(&'static str, &str)>,
    ) -> Response {
        let mut config = alias_listing_config(serde_json::json!({}));
        config.api_key = client_key.to_string();
        let state = crate::server::test_state(config);
        let mut headers = HeaderMap::new();
        if let Some((name, value)) = credential {
            headers.insert(
                axum::http::HeaderName::from_static(name),
                value.parse().expect("header value"),
            );
        }
        handle_list_models(State(state), headers).await
    }

    fn client_auth(response: &Response) -> &str {
        response.headers()[CLIENT_AUTH_HEADER]
            .to_str()
            .expect("client auth header")
    }

    #[tokio::test]
    async fn catalog_is_readable_without_a_key_and_says_whether_one_is_required() {
        let open = catalog_response("", None).await;
        assert_eq!(open.status(), StatusCode::OK);
        assert_eq!(client_auth(&open), "none");

        let anonymous = catalog_response("client-key", None).await;
        assert_eq!(anonymous.status(), StatusCode::OK);
        assert_eq!(client_auth(&anonymous), "required");
        let body = axum::body::to_bytes(anonymous.into_body(), 1 << 20)
            .await
            .expect("catalog body");
        let catalog: serde_json::Value = serde_json::from_slice(&body).expect("catalog json");
        assert_eq!(entry_ids(&catalog), vec!["surveyor"]);
    }

    #[tokio::test]
    async fn catalog_accepts_the_right_key_in_either_header_and_rejects_a_wrong_one() {
        for credential in [
            ("authorization", "Bearer client-key"),
            ("x-api-key", "client-key"),
        ] {
            let response = catalog_response("client-key", Some(credential)).await;
            assert_eq!(response.status(), StatusCode::OK, "{credential:?}");
            assert_eq!(client_auth(&response), "required");
        }
        for credential in [
            ("authorization", "Bearer stale-key"),
            ("x-api-key", "stale-key"),
            ("authorization", ""),
        ] {
            let response = catalog_response("client-key", Some(credential)).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{credential:?}"
            );
            assert_eq!(client_auth(&response), "required");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .expect("error body");
            assert_eq!(&body[..], b"Invalid API key");
        }
        // Without a configured key any presented credential is accepted.
        let open = catalog_response("", Some(("authorization", "Bearer anything"))).await;
        assert_eq!(open.status(), StatusCode::OK);
        assert_eq!(client_auth(&open), "none");
    }

    #[test]
    fn catalog_limits_use_highest_priority_enabled_binding() {
        let mut configured = HashMap::new();
        configured.insert("first-model".into(), limit(128_000, 16_384, None));
        configured.insert("second-model".into(), limit(64_000, 8_192, None));
        let mut second = provider(
            "second",
            "second-model",
            1,
            "https://second.example.test/v1",
            ProviderFormat::OpenAI,
        );
        let route = HashMap::from([(
            "r".into(),
            vec![
                provider(
                    "first",
                    "first-model",
                    90,
                    "https://first.example.test/v1",
                    ProviderFormat::OpenAI,
                ),
                second.clone(),
            ],
        )]);
        let metadata = model_metadata(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 64_000);
        assert_eq!(metadata["output"], 8_192);

        // Disabling the priority-1 binding falls back cleanly to the enabled priority-90 binding.
        second.enabled = false;
        let disabled_primary_route = HashMap::from([(
            "r".into(),
            vec![
                provider(
                    "first",
                    "first-model",
                    90,
                    "https://first.example.test/v1",
                    ProviderFormat::OpenAI,
                ),
                second,
            ],
        )]);
        let fallback_metadata = model_metadata(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &disabled_primary_route,
            &default_security(),
        );
        assert_eq!(fallback_metadata["context"], 128_000);
        assert_eq!(fallback_metadata["output"], 16_384);
        let codex = codex_model_metadata("r", &fallback_metadata, 1);
        assert_eq!(codex["context_window"], 128_000);
        assert_eq!(codex["max_context_window"], 128_000);
    }

    #[test]
    fn invalid_successor_cannot_hide_selected_binding_metadata() {
        let second = ProviderConfig::reference("missing-unselected-provider", 9);
        let route = HashMap::from([(
            "r".into(),
            vec![
                provider(
                    "selected",
                    "first-model",
                    1,
                    "https://first.example.test/v1",
                    ProviderFormat::OpenAI,
                ),
                second,
            ],
        )]);
        let configured = HashMap::from([("first-model".into(), limit(128_000, 8_192, None))]);
        let metadata = model_metadata(
            "r",
            &configured,
            &HashMap::new(),
            &HashMap::new(),
            &route,
            &default_security(),
        );
        assert_eq!(metadata["context"], 128_000);
    }

    #[test]
    fn selected_discovery_with_unknown_context_cannot_advertise_output_only() {
        let observed = HashMap::from([(
            "r".into(),
            ModelLimitConfig {
                context: 0,
                output: 4_096,
                ..Default::default()
            },
        )]);
        let metadata = model_metadata(
            "r",
            &HashMap::new(),
            &observed,
            &HashMap::new(),
            &single_binding_route("r", "unknown-context-model"),
            &default_security(),
        );
        assert!(metadata.get("context").is_none());
        assert!(metadata.get("output").is_none());
        assert!(codex_model_metadata("r", &metadata, 1)["context_window"].is_null());
    }

    #[tokio::test]
    async fn list_models_invalid_first_binding_does_not_advertise_valid_successor_or_alias() {
        let mut config = alias_listing_config(json!({"alias": "surveyor"}));
        let mut valid = config.route["surveyor"][0].clone();
        valid.priority = 99;
        let invalid = ProviderConfig::reference("missing-first-provider", 1);
        config.route.insert("surveyor".into(), vec![invalid, valid]);
        let state = crate::server::test_state(config);
        let response = list_models(State(state)).await.0;
        assert!(response["data"].as_array().unwrap().is_empty());
        assert!(response["models"].as_array().unwrap().is_empty());
    }

    fn subscription_listing_config() -> ModelWardenConfig {
        let mut config = alias_listing_config(json!({"alias": "surveyor"}));
        config.model_limits.clear();
        let provider = &mut config.route.get_mut("surveyor").unwrap()[0];
        provider.model = "fixture-free-owner-unknown".into();
        provider.endpoint = "https://chatgpt.com/backend-api".into();
        provider.format = ProviderFormat::OpenAIResponses;
        provider.api_key.clear();
        provider.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "admin-free-scalar-owner".into(),
        });
        config
    }

    #[tokio::test]
    async fn list_models_owner_removal_filters_cached_synthetic_direct_and_alias_rows() {
        let state = crate::server::test_state(subscription_listing_config());
        let cold = list_models(State(state.clone())).await.0;
        assert_eq!(entry_ids(&cold), vec!["alias", "surveyor"]);
        for index in 0..2 {
            assert_eq!(
                cold["data"][index]["context"],
                crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
            );
            assert_eq!(cold["data"][index]["reasoning"], true);
            assert_eq!(
                cold["models"][index]["context_window"],
                crate::model_discovery::CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
            );
        }
        // No discovery reset or poll: the use-site paired view must filter a
        // synthetic component that may already exist in the discovery cache.
        state
            .dashboard_catalogs
            .remove_credential("admin-free-scalar-owner");
        let denied = list_models(State(state)).await.0;
        assert_eq!(entry_ids(&denied), vec!["alias", "surveyor"]);
        for index in 0..2 {
            let row = &denied["data"][index];
            assert!(row.get("context").is_none());
            assert!(row.get("output").is_none());
            assert!(row.get("variants").is_none());
            assert_ne!(row["reasoning"], true);
            assert!(
                row.pointer("/capabilities/codex/discovery_fallback")
                    .is_none()
            );
            assert!(denied["models"][index]["context_window"].is_null());
            assert_eq!(
                denied["models"][index]["supports_reasoning_summaries"],
                false
            );
        }
    }

    #[tokio::test]
    async fn list_models_owner_denial_preserves_public_and_context_only_override_tiers() {
        for override_context in [None, Some(42_000u64)] {
            let mut config = subscription_listing_config();
            if let Some(context) = override_context {
                config.model_limits.insert(
                    "surveyor".into(),
                    ModelLimitConfig {
                        context,
                        ..Default::default()
                    },
                );
            }
            let state = crate::server::test_state(config);
            state.model_discovered_limits.write().unwrap().insert(
                "fixture-free-owner-unknown".into(),
                ModelLimitConfig {
                    context: 77_000,
                    output: 4_000,
                    reasoning: Some(false),
                    capabilities: Some(json!({"toolcall": false})),
                    ..Default::default()
                },
            );
            state
                .dashboard_catalogs
                .remove_credential("admin-free-scalar-owner");
            let response = list_models(State(state)).await.0;
            assert_eq!(entry_ids(&response), vec!["alias", "surveyor"]);
            for index in 0..2 {
                assert_eq!(
                    response["data"][index]["context"],
                    override_context.unwrap_or(77_000)
                );
                assert!(response["data"][index].get("variants").is_none());
                assert_ne!(response["data"][index]["reasoning"], true);
                assert!(
                    response["data"][index]
                        .pointer("/capabilities/codex/discovery_fallback")
                        .is_none()
                );
                assert_eq!(
                    response["models"][index]["context_window"],
                    override_context.unwrap_or(77_000)
                );
                assert_eq!(
                    response["models"][index]["supports_reasoning_summaries"],
                    false
                );
            }
        }
    }

    #[tokio::test]
    async fn list_models_multiple_aliases_to_one_target_sort_deterministically() {
        let response = list_models_with_aliases(serde_json::json!({
            "zeta": "surveyor",
            "alpha": "surveyor"
        }))
        .await;

        assert_eq!(entry_ids(&response), vec!["alpha", "surveyor", "zeta"]);

        let data = response["data"].as_array().expect("data array");
        for id in ["alpha", "zeta"] {
            let entry = data
                .iter()
                .find(|entry| entry["id"] == id)
                .unwrap_or_else(|| panic!("alias entry {id} missing"));
            assert_eq!(entry["name"], id);
            assert_eq!(entry["context"], 900_000);
        }

        let models = response["models"].as_array().expect("models array");
        assert_eq!(models.len(), data.len());
        let slugs: Vec<&str> = models
            .iter()
            .filter_map(|model| model["slug"].as_str())
            .collect();
        assert_eq!(slugs, vec!["alpha", "surveyor", "zeta"]);
    }
}

pub async fn handle_health(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "hook_budget_ms": crate::hook_gateway::current_hook_budget_ms(&state).await,
        "cluster_eligible": false,
    }))
}

pub async fn handle_config_write(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    // Raw bytes, not `Json<Value>`: the Value extractor silently collapses
    // duplicate object keys (last-wins) before our deny_duplicate_keys
    // deserializer could see them.
    body: axum::body::Bytes,
) -> Response {
    let Some(authorization) = state.authentication.authenticate_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    };
    if authorization.is_read_only() {
        return AuthenticationRequired::ClientKeyFallback.into_response();
    }
    // Retain initial admission across the writer wait. Reauthenticating here
    // would revive an old queued request after an A -> B -> A token rotation.
    // The guard is handed to the shared apply core, which moves it into the
    // durable publication task (cancel-safe against request aborts).
    let write_guard = state.config_write_lock.clone().lock_owned().await;
    if !authorization.is_current() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }

    let Some(config_file_path) = state.config_file_path.clone() else {
        return config_write_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "config_path_missing",
            vec!["config file path is not configured".into()],
        );
    };

    let mut candidate = match serde_json::from_slice::<ModelWardenConfig>(&body) {
        Ok(config) => config,
        Err(error) => {
            return config_write_error(
                StatusCode::BAD_REQUEST,
                "validation_failed",
                vec![format!("Parse error: {error}")],
            );
        }
    };
    // The operator credential lives only in its protected store: a body that
    // carries `dashboard.authentication` is refused rather than silently
    // dropped during deserialization.
    if serde_json::from_slice::<serde_json::Value>(&body)
        .is_ok_and(|document| mw_core::dashboard_auth_store::has_authentication_key(&document))
    {
        return config_write_error(
            StatusCode::BAD_REQUEST,
            "dedicated_credential_operation_required",
            vec!["Change the operator sign-in with the dedicated credential controls.".into()],
        );
    }
    let (status, error, details) = match apply_config_candidate(
        &state,
        &mut candidate,
        &config_file_path,
        write_guard,
        Some(&authorization),
    )
    .await
    {
        Ok(hash) => return config_write_ok_response(&candidate, hash),
        Err(rejection) => rejection,
    };
    config_write_error(status, error, details)
}

/// Shared by the dashboard HTTP writer (which holds `config_write_lock` for
/// the whole request) and the local config-file watcher (which acquires the
/// same lock around its apply decision). Caller MUST hold `config_write_lock`
/// and keep holding it across this call's await points: the serialized
/// transaction is what makes saved-baseline reads, entitlement gating, and
/// credential publication race-free against concurrent writers.
///
/// On success the candidate has been validated, persisted to
/// `config_file_path` through the canonical writer (which registers the
/// write in the expected-write registry), applied to the running state, and
/// published to observers.
/// The durable publication runs as its own spawned task holding the
/// caller's owned `config_write_lock` guard. This preserves the cancel
/// contract the allocations publication tests pin: aborting the HTTP
/// handler (or the watcher) after the write is durable must NOT abandon
/// the in-flight publication — the spawned task retains both the write
/// lock and the config-write guard until publication completes.
///
/// `owner_only` is the HTTP request's admission: a bearer request may not
/// change an owner-only setting (`crate::owner_only`). `None` is a
/// trusted in-process save.
pub(crate) async fn apply_config_candidate(
    state: &AppState,
    candidate: &mut ModelWardenConfig,
    config_file_path: &std::path::Path,
    write_guard: crate::config_write_lock::OwnedConfigWriteGuard,
    owner_only: Option<&crate::operator_auth::OperatorAuthGrant>,
) -> Result<Option<String>, (StatusCode, &'static str, Vec<String>)> {
    apply_config_candidate_inner(
        state,
        candidate,
        config_file_path,
        write_guard,
        None,
        owner_only,
    )
    .await
}

/// Publish a config snapshot whose exact bytes are already durable and
/// registered as pending. The watcher uses this after an exact protected
/// snapshot observation. Runtime publication adopts and completes that write;
/// it never rewrites the pathname, so an external identity/metadata change
/// remains visible to the following tamper scan.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn apply_persisted_config_candidate(
    state: &AppState,
    candidate: &mut ModelWardenConfig,
    config_file_path: &std::path::Path,
    persisted_bytes: &[u8],
    receipt: mw_core::sensitive_file::SensitiveFileWriteReceipt,
    write_guard: crate::config_write_lock::OwnedConfigWriteGuard,
) -> Result<Option<String>, (StatusCode, &'static str, Vec<String>)> {
    apply_config_candidate_inner(
        state,
        candidate,
        config_file_path,
        write_guard,
        Some((receipt, zeroize::Zeroizing::new(persisted_bytes.to_vec()))),
        None,
    )
    .await
}

/// The raw config write's answer to an `owner_only::check` refusal. A
/// password re-entry refusal keeps its own status, code and guarded list
/// (401 `bearer_refused`, 428 `step_up_required`); only a plain owner-only
/// refusal is the 403 with the owner-only settings.
fn config_write_refusal(
    refusal: crate::owner_only::OwnerOnlyRefusal,
) -> (StatusCode, &'static str, Vec<String>) {
    use crate::step_up::StepUpRefusalKind;
    match refusal.step_up {
        Some(step_up) => match step_up.kind {
            StepUpRefusalKind::BearerRefused => {
                (StatusCode::UNAUTHORIZED, "bearer_refused", step_up.settings)
            }
            StepUpRefusalKind::Required => (
                StatusCode::PRECONDITION_REQUIRED,
                "step_up_required",
                step_up.settings,
            ),
        },
        None => (
            StatusCode::FORBIDDEN,
            crate::owner_only::OWNER_ONLY_CODE,
            refusal.settings,
        ),
    }
}

async fn apply_config_candidate_inner(
    state: &AppState,
    candidate: &mut ModelWardenConfig,
    config_file_path: &std::path::Path,
    write_guard: crate::config_write_lock::OwnedConfigWriteGuard,
    pending_persistence: Option<(
        mw_core::sensitive_file::SensitiveFileWriteReceipt,
        zeroize::Zeroizing<Vec<u8>>,
    )>,
    owner_only: Option<&crate::operator_auth::OperatorAuthGrant>,
) -> Result<Option<String>, (StatusCode, &'static str, Vec<String>)> {
    let active_config = state.config.read().await.clone();
    let saved_baseline = if let Some((_, persisted_bytes)) = &pending_persistence {
        match serde_json::from_slice::<ModelWardenConfig>(persisted_bytes) {
            Ok(config) => config,
            Err(_) => {
                record_config_write_error(
                    state,
                    "read_failed",
                    "The pending saved configuration is invalid.".into(),
                );
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "read_failed",
                    vec!["The pending saved configuration could not be read.".into()],
                ));
            }
        }
    } else {
        match tokio::fs::read(&config_file_path).await {
            Ok(bytes) => match serde_json::from_slice::<ModelWardenConfig>(&bytes) {
                Ok(config) => config,
                Err(_) => {
                    record_config_write_error(
                        state,
                        "read_failed",
                        "The saved configuration is invalid.".into(),
                    );
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "read_failed",
                        vec!["The saved configuration could not be read.".into()],
                    ));
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => active_config.clone(),
            Err(_) => {
                record_config_write_error(
                    state,
                    "read_failed",
                    "The saved configuration could not be read.".into(),
                );
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "read_failed",
                    vec!["The saved configuration could not be read.".into()],
                ));
            }
        }
    };
    if let Some(grant) = owner_only
        && let Err(refusal) = crate::owner_only::check(grant, &saved_baseline, candidate)
    {
        return Err(config_write_refusal(refusal));
    }
    if mw_core::credentials::dashboard_authentication_change_requires_dedicated_operation(
        &saved_baseline,
        candidate,
    ) {
        return Err((StatusCode::BAD_REQUEST, "dedicated_credential_operation_required", vec![
                "Use the credential controls for the affected dashboard, proxy client, provider account or notification channel."
                    .into(),
            ],
        ));
    }

    if let Err(error) = validate_config(candidate) {
        return Err((
            StatusCode::BAD_REQUEST,
            "validation_failed",
            config_error_messages(error),
        ));
    }
    // A signing key that would not sign an existing audit chain is refused:
    // ModelWarden has no key rotation yet, and a chain signed with another key
    // can never be loaded again. A key that cannot be read is refused the same
    // way: the chain cannot be continued either.
    let chain_conflicts =
        mw_core::audit_chain::audit_chain_key_conflicts(candidate, &saved_baseline);
    if !chain_conflicts.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "validation_failed",
            mw_core::audit_chain::chain_key_conflict_messages(&chain_conflicts)
                .into_iter()
                .map(str::to_string)
                .collect(),
        ));
    }

    // A pending write must be adopted as written. Its own bytes cannot
    // supply the baseline for deciding which settings it may change.
    let pending_document = pending_persistence
        .is_some()
        .then(|| serde_json::to_value(&*candidate).ok())
        .flatten();
    let gate_errors = if pending_persistence.is_some() {
        let Some(admitted) = state.last_admitted_raw_config().await else {
            return Err(config_admission_refusal(
                state,
                vec!["The last admitted raw configuration is unavailable.".into()],
            ));
        };
        crate::free_config::reload_errors(&admitted, candidate)
    } else {
        crate::free_config::reload_errors(&saved_baseline, candidate)
    };
    if !gate_errors.is_empty() {
        return Err(config_admission_refusal(state, gate_errors));
    }

    let prepared_client_key = match mw_core::client_credentials::PreparedClientKey::prepare(
        candidate,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(_) => {
            record_config_write_error(state, "credential_prepare_failed", "Proxy client authentication could not be prepared; the saved configuration is unchanged.".into());
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_prepare_failed",
                vec!["The configured credential source could not be loaded.".into()],
            ));
        }
    };
    let (previous_provider_credentials, previous_notification_credentials, previous_logging) = {
        let _config = state.config.read().await;
        (
            state.provider_credentials.snapshot(),
            state.notification_credentials.snapshot(),
            state.component_logger.logging_state().snapshot(),
        )
    };
    let prepared_provider_credentials =
        match mw_core::provider_credentials::PreparedProviderCredentials::prepare_update(
            candidate,
            previous_provider_credentials,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(_) => {
                record_config_write_error(state, "credential_prepare_failed", "Provider credentials could not be prepared; the saved configuration is unchanged.".into());
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "credential_prepare_failed",
                    vec!["The configured credential source could not be loaded.".into()],
                ));
            }
        };
    let notification_candidate = crate::free_config::effective_config(candidate);
    let prepared_notification_credentials =
        match mw_core::notification_credentials::PreparedNotificationCredentials::prepare_update(
            &notification_candidate,
            previous_notification_credentials,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(_) => {
                record_config_write_error(state, "credential_prepare_failed", "Notification credentials could not be prepared; the saved configuration is unchanged.".into());
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "credential_prepare_failed",
                    vec!["The configured credential source could not be loaded.".into()],
                ));
            }
        };
    let prepared_logging = match mw_core::logging_runtime::PreparedLogging::prepare_update(
        candidate,
        previous_logging,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(_) => {
            record_config_write_error(
                state,
                "credential_prepare_failed",
                "Logging settings could not be prepared; the saved configuration is unchanged."
                    .into(),
            );
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_prepare_failed",
                vec!["The configured credential source could not be loaded.".into()],
            ));
        }
    };
    let prepared_auth = match state
        .authentication
        .prepare_config_with_client_key(candidate, &prepared_client_key)
        .await
    {
        Ok(prepared) => prepared,
        Err(_) => {
            record_config_write_error(state, "credential_prepare_failed", "Dashboard authentication could not be prepared; the saved configuration is unchanged.".into());
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "credential_prepare_failed",
                vec!["The configured credential source could not be loaded.".into()],
            ));
        }
    };

    let prepared_allocations = match state
        .allocations_runtime
        .prepare_config(candidate.allocations.clone(), Utc::now())
        .await
    {
        Ok(prepared) => prepared,
        Err(error) => {
            let status = if matches!(
                error,
                mw_core::allocations::AllocationRuntimeError::Invalid { .. }
            ) {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return Err((status, "allocation_prepare_failed", vec![error.to_string()]));
        }
    };

    let content = match serde_json::to_string_pretty(candidate) {
        Ok(content) => content,
        Err(error) => {
            record_config_write_error(
                state,
                "serialization_failed",
                format!("Failed to serialize config update: {error}"),
            );
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_failed",
                vec![error.to_string()],
            ));
        }
    };
    let hash = if let Some((_, persisted_bytes)) = &pending_persistence {
        // ModelWardenConfig contains sorted maps and HashMaps. Parsing the
        // durable document into a fresh config can therefore change object-key
        // order when it is serialized again even though the candidate is
        // semantically identical. Compare JSON values so pending recovery
        // rejects real normalization changes without rejecting harmless map
        // ordering, and retain the hash of the bytes that are actually on disk.
        // The candidate side is the planned document captured before
        // preparing runtime state (`pending_document`).
        let persisted_value = serde_json::from_slice::<serde_json::Value>(persisted_bytes)
            .expect("a pending ModelWardenConfig is valid JSON");
        if pending_document.as_ref() != Some(&persisted_value) {
            record_config_write_error(
                state,
                "pending_content_changed",
                "The pending configuration no longer matches its canonical saved content.".into(),
            );
            return Err((
                StatusCode::CONFLICT,
                "pending_content_changed",
                vec!["Reload the saved configuration before retrying publication.".into()],
            ));
        }
        sha256_hex(persisted_bytes)
    } else {
        sha256_hex(content.as_bytes())
    };
    let pending_receipt = pending_persistence.map(|(receipt, _persisted_bytes)| receipt);

    use futures::FutureExt;
    let failure_state = state.clone();
    let apply_state = state.clone();
    // The publication task needs owned values (it outlives this call's
    // borrows). All candidate normalization above is complete; cloning
    // here gives the task the exact bytes that were serialized and that
    // the caller keeps for its success response.
    let candidate = candidate.clone();
    let config_file_path = config_file_path.to_path_buf();
    let task = tokio::spawn(async move {
        let _guard = write_guard;
        let result = std::panic::AssertUnwindSafe(async move {
            let (config_write_receipt, adopted_pending_write, fresh_prior_bytes) =
                match pending_receipt {
                    Some(receipt) => {
                        #[cfg(test)]
                        run_pending_prepublication_test_hook(&config_file_path);
                        match mw_core::sensitive_file::pending_sensitive_file_write_is_current(
                            &receipt,
                        ) {
                            Ok(true) => (receipt, true, None),
                            Ok(false) | Err(_) => {
                                let _ = mw_core::sensitive_file::rollback_pending_config_write(
                                    &receipt, None,
                                );
                                record_config_write_error(
                                    &apply_state,
                                    "pending_write_changed",
                                    "The pending saved configuration changed before publication."
                                        .into(),
                                );
                                return Err((
                                    StatusCode::CONFLICT,
                                    "pending_write_changed",
                                    vec![
                                        "The saved configuration changed before it could be published."
                                            .into(),
                                    ],
                                ));
                            }
                        }
                    }
                    None => {
                        let prior_bytes = mw_core::sensitive_file::read_sensitive_file_sync(
                            &config_file_path,
                            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
                        )
                        .ok()
                        .map(|bytes| bytes.as_slice().to_vec());
                        match mw_core::sensitive_file::write_sensitive_file_async_pending(
                            &config_file_path,
                            content.as_bytes(),
                        )
                        .await
                        {
                            Ok(receipt) => (receipt, false, Some(prior_bytes)),
                            Err(_error) => {
                                record_config_write_error(
                                    &apply_state,
                                    "write_failed",
                                    "The saved configuration could not be written.".into(),
                                );
                                return Err((StatusCode::INTERNAL_SERVER_ERROR, "write_failed", vec!["The saved configuration could not be written.".into()],
                                ));
                            }
                        }
                    }
                };

            let allocation_publication =
                match apply_state
                    .allocations_runtime
                    .commit_config_retained(prepared_allocations)
                {
                    Ok(publication) => publication,
                    Err(_) => {
                        if let Some(prior_bytes) = &fresh_prior_bytes {
                            let _ = mw_core::sensitive_file::rollback_pending_config_write(
                                &config_write_receipt,
                                prior_bytes.as_deref(),
                            );
                        }
                        record_config_write_error(
                            &apply_state,
                            "allocation_apply_failed",
                            "Allocation settings could not be activated; the saved configuration was rolled back."
                                .into(),
                        );
                        return Err((StatusCode::INTERNAL_SERVER_ERROR, "allocation_apply_failed", vec!["The saved configuration could not be activated. Reload before editing again.".into()],
                        ));
                    }
                };

            let effective_candidate = {
                let mut effective = crate::free_config::effective_config(&candidate);
                apply_state.authentication.mirror_credential(&mut effective);
                let mut config = apply_state.config.write().await;
                // Only engine changes replace the compiled pipeline.
                let rebuild_pipeline =
                    crate::config_application::pipeline_engine_changed(&config, &effective);
                crate::route::on_config_applied(
                    &effective,
                    &apply_state.route_cache,
                    &apply_state.provider_cache,
                    &apply_state.effective_model_aliases,
                    &apply_state.compiled_schedules,
                )
                .await;
                apply_state
                    .discovery
                    .reset(&effective, &apply_state.model_discovered_limits);
                apply_state.client_key.apply(prepared_client_key);
                apply_state
                    .provider_credentials
                    .apply_snapshot(prepared_provider_credentials);
                apply_state
                    .notification_credentials
                    .apply_snapshot(prepared_notification_credentials);
                apply_state.authentication.apply(prepared_auth);
                apply_state
                    .component_logger
                    .logging_state()
                    .publish(std::sync::Arc::new(
                        prepared_logging.project_config(&effective),
                    ));
                apply_state.component_logger.publish_config(&effective);
                apply_state.behavioral.apply_config(&effective);
                apply_state.output_leakage.apply_config(&effective);
                apply_state.extension_runner.apply_config(&effective);
                *config = effective.clone();
                let effective_approvals = crate::approvals::approvals_snapshot(&effective);
                apply_state.approvals_runtime.registry.set_ceiling_limits(
                    effective_approvals.max_approvals_per_session,
                    effective_approvals.max_asks_per_session_per_minute,
                );
                if rebuild_pipeline {
                    crate::config_application::replace_pipeline_for_config(&apply_state, &effective);
                }
                effective
            };
            drop(allocation_publication);
            crate::config_application::finish_config_publication(
                &apply_state,
                &effective_candidate,
                &candidate,
            )
            .await;
            #[cfg(test)]
            if adopted_pending_write {
                run_pending_post_publication_test_hook(&config_file_path);
            }
            if adopted_pending_write
                && !matches!(
                    mw_core::sensitive_file::pending_sensitive_file_write_is_current(
                        &config_write_receipt,
                    ),
                    Ok(true)
                )
            {
                let _ = mw_core::sensitive_file::rollback_pending_config_write(
                    &config_write_receipt,
                    None,
                );
                record_config_write_error(
                    &apply_state,
                    "pending_write_changed",
                    "The pending saved configuration changed during publication.".into(),
                );
                return Err((
                    StatusCode::CONFLICT,
                    "pending_write_changed",
                    vec!["The saved configuration changed during publication.".into()],
                ));
            }
            mw_core::sensitive_file::complete_sensitive_file_write(&config_write_receipt);

            Ok(Some(hash))
        })
            .catch_unwind()
            .await;
        match result {
            Ok(result) => result,
            Err(_) => {
                record_config_write_error(
                    &failure_state,
                    "apply_failed",
                    "Configuration application failed; reload to confirm saved state.".into(),
                );
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "apply_failed",
                    vec!["Reload to confirm the saved configuration before retrying.".into()],
                ))
            }
        }
    });
    match task.await {
        Ok(result) => result,
        Err(_) => {
            record_config_write_error(
                state,
                "apply_failed",
                "Configuration application task failed; reload to confirm saved state.".into(),
            );
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "apply_failed",
                vec!["Reload to confirm the saved configuration before retrying.".into()],
            ))
        }
    }
}

/// Keep every configuration-admission refusal observable through the same
/// fixed-label diagnostic path, including exact pending-document metadata.
fn config_admission_refusal(
    state: &AppState,
    gate_errors: Vec<String>,
) -> (StatusCode, &'static str, Vec<String>) {
    let classification = "validation_failed";
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    for err in &gate_errors {
        crate::error_capture::push_with_request_stack(
            &mut store,
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Warning,
                err.clone(),
                String::new(),
            )
            .with_fingerprint(format!("config_admission:{classification}"))
            .with_metadata(serde_json::json!({
                "classification": classification,
                "terminal": false,
            })),
        );
    }
    (StatusCode::BAD_REQUEST, "validation_failed", gate_errors)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn dashboard_password_hash(config: &ModelWardenConfig) -> Option<String> {
    crate::operator_auth::legacy_password_hash(config)
}

/// Success envelope for the dashboard config writer. The watcher calls
/// `apply_config_candidate` directly and does not build HTTP responses.
fn config_write_ok_response(candidate: &ModelWardenConfig, hash: Option<String>) -> Response {
    let mut payload = serde_json::Map::new();
    payload.insert("ok".into(), json!(true));
    payload.insert("timestamp".into(), json!(Utc::now().to_rfc3339()));
    if let Some(hash) = hash {
        payload.insert("hash".into(), json!(hash));
    }
    payload.insert(
        "config_watch".into(),
        json!({
            "enabled": candidate.config_watch.enabled,
            "debounce_ms": candidate.config_watch.debounce_ms,
            "tamper_alerts": candidate.config_watch.tamper_alerts,
        }),
    );
    (StatusCode::OK, Json(serde_json::Value::Object(payload))).into_response()
}

fn config_write_error(status: StatusCode, error: &str, details: Vec<String>) -> Response {
    (
        status,
        Json(json!({
            "error": error,
            "details": details,
            "timestamp": Utc::now().to_rfc3339(),
        })),
    )
        .into_response()
}

pub(crate) fn record_config_write_error(
    state: &AppState,
    classification: &'static str,
    message: String,
) {
    let mut store = state.error_store.lock().unwrap_or_else(|e| e.into_inner());
    crate::error_capture::push_with_request_stack(
        &mut store,
        ErrorReport::new(
            ErrorCategory::ConfigError,
            ErrorSeverity::Error,
            message,
            String::new(),
        )
        .with_fingerprint(format!("config_write:{classification}"))
        .with_metadata(serde_json::json!({
            "classification": classification,
            "terminal": true,
        })),
    );
}

#[cfg(test)]
fn pending_post_publication_test_replacements() -> &'static std::sync::Mutex<
    std::collections::HashMap<std::path::PathBuf, zeroize::Zeroizing<Vec<u8>>>,
> {
    static REPLACEMENTS: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<std::path::PathBuf, zeroize::Zeroizing<Vec<u8>>>,
        >,
    > = std::sync::OnceLock::new();
    REPLACEMENTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
type PendingPrepublicationMutation = Box<dyn FnOnce(&std::path::Path) + Send>;

#[cfg(test)]
fn pending_prepublication_test_mutations() -> &'static std::sync::Mutex<
    std::collections::HashMap<std::path::PathBuf, PendingPrepublicationMutation>,
> {
    static MUTATIONS: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<std::path::PathBuf, PendingPrepublicationMutation>,
        >,
    > = std::sync::OnceLock::new();
    MUTATIONS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

#[cfg(test)]
fn run_pending_prepublication_test_hook(path: &std::path::Path) {
    let mutation = pending_prepublication_test_mutations()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(path);
    if let Some(mutation) = mutation {
        mutation(path);
    }
}

#[cfg(test)]
fn run_pending_post_publication_test_hook(path: &std::path::Path) {
    let replacement = pending_post_publication_test_replacements()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(path);
    if let Some(bytes) = replacement {
        std::fs::write(path, bytes.as_slice())
            .expect("test pending config replacement should be writable");
    }
}

fn config_error_messages(error: ConfigError) -> Vec<String> {
    match error {
        ConfigError::Io(message) | ConfigError::Parse(message) => vec![message],
        ConfigError::Validation(messages) => messages,
    }
}

#[cfg(test)]
mod secure_write_tests {
    use super::*;
    use crate::server::config_write_state;
    use std::sync::Arc;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tokio::sync::RwLock;

    const FIXTURE_ADMIN_PASSWORD: &str = "fixture-config-admin";

    #[cfg(unix)]
    fn file_mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata for mode check")
            .permissions()
            .mode()
            & 0o777
    }

    fn test_config_value(version: &str) -> serde_json::Value {
        serde_json::json!({
            "version": version,
            "enabled": true,
            "api_key": "mw-secret",
            "dashboard": {"password": FIXTURE_ADMIN_PASSWORD},
            "route": {
                "gpt-*": [{
                    "name": "openai",
                    "endpoint": "http://provider.local",
                    "api_key": "provider-key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-admin-secure-write-test",
                "retention_days": 7
            }
        })
    }

    fn initial_config() -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "initial",
            "enabled": true,
            "api_key": "mw-secret",
            "dashboard": {"password": FIXTURE_ADMIN_PASSWORD},
            "route": {},
            "judge": {
                "provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.local",
                    "api_key": "judge-key"
                }]
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-admin-secure-write-test",
                "retention_days": 7
            }
        }))
        .expect("test config should deserialize")
    }

    fn bearer_for(config: &ModelWardenConfig) -> String {
        dashboard_password_hash(config).expect("the fixture has an operator password")
    }

    async fn send_config_write(
        state: &AppState,
        headers: axum::http::HeaderMap,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        send_config_write_raw(state, headers, axum::body::Bytes::from(body.to_string())).await
    }

    const TEST_OPERATOR_TOKEN: &str = "mwop_admin_test_operator_automation_token_0123456789";

    async fn send_config_write_raw(
        state: &AppState,
        mut headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> (StatusCode, serde_json::Value) {
        // Antinomy #007 / H72-01: raw config writes reject agent-readable
        // Bearer tokens fail-closed (`403 owner_only_setting`). Tests
        // exercising non-auth config-write invariants authenticate via the
        // dedicated headless `OperatorToken` whenever they present a valid
        // fixture bearer.
        if state.authentication.authenticated_bearer(&headers) {
            state
                .authentication
                .set_operator_token(Some(
                    mw_core::credentials::SecretValue::new(TEST_OPERATOR_TOKEN.to_owned()).unwrap(),
                ))
                .expect("install test operator token");
            headers.insert(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {TEST_OPERATOR_TOKEN}").parse().unwrap(),
            );
        }
        let response =
            handle_config_write(axum::extract::State(state.clone()), headers, body).await;
        let status = response.status();
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        (status, body)
    }

    #[tokio::test]
    async fn h72_01_raw_config_write_rejects_agent_readable_bearer_even_on_benign_edit() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-bearer-fail-closed.json");
        let initial = initial_config();
        let original = serde_json::to_vec_pretty(&initial).unwrap();
        std::fs::write(&path, &original).unwrap();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let response = handle_config_write(
            axum::extract::State(state),
            headers,
            axum::body::Bytes::from(test_config_value("bearer-should-fail").to_string()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(
            body["error"],
            serde_json::json!(crate::owner_only::OWNER_ONLY_CODE)
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(shared.read().await.version, "initial");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn admin_config_write_creates_0600_from_absent() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-config.json");
        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let (status, body) =
            send_config_write(&state, headers, test_config_value("absent-0600")).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], serde_json::json!(true));

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("\"version\": \"absent-0600\""));
        assert_eq!(file_mode(&path), 0o600);
    }

    #[tokio::test]
    async fn queued_raw_config_write_rejects_revoked_bearer_before_persistence() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("config.json");
        let mut initial = initial_config();
        initial.audit.log_dir = directory.path().join("audit").display().to_string();
        initial.logging.folder = directory.path().join("logs").display().to_string();
        let before = serde_json::to_vec_pretty(&initial).unwrap();
        std::fs::write(&path, &before).unwrap();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", bearer_for(&initial)).parse().unwrap(),
        );
        let guard = state.config_write_lock.lock().await;
        let mut write = std::pin::pin!(send_config_write(
            &state,
            headers,
            test_config_value("revoked-write")
        ));
        assert!(futures::poll!(&mut write).is_pending());
        state
            .authentication
            .apply(crate::operator_auth::OperatorAuthState::prepare_legacy(
                Some("replacement-admin-bearer".into()),
            ));
        // Even restoring the same bearer does not revive the admitted request.
        state
            .authentication
            .apply(crate::operator_auth::OperatorAuthState::prepare_legacy(
                Some(bearer_for(&initial)),
            ));
        drop(guard);
        let (status, body) = write.await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "unauthorized");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(shared.read().await.version, initial.version);
        assert!(state.error_store.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn raw_config_requires_dedicated_auth_changes_but_reloads_an_unchanged_reference() {
        use mw_core::credentials::{DashboardAuthenticationConfig, SecretReference, hash_password};

        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = directory.path().join("protected-config.json");
        let secret_path = directory.path().join("dashboard-admin-bearer");
        std::fs::write(&secret_path, "raw-protected-admin-a").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut initial = initial_config();
        initial.dashboard.password.clear();
        initial.dashboard.authentication = Some(DashboardAuthenticationConfig {
            version: 1,
            password_verifier: hash_password("raw-protected-password").unwrap(),
            admin_bearer_ref: SecretReference::File {
                path: secret_path.clone(),
            },
            legacy_admin_bearer: false,
        });
        initial.audit.persist_enabled = false;
        initial.audit.log_dir = directory.path().join("audit").display().to_string();
        initial.logging.folder = directory.path().join("logs").display().to_string();
        // An install from before the store: startup migrates the credential
        // into the protected auth store.
        mw_core::sensitive_file::write_sensitive_file_sync(
            &path,
            &serde_json::to_vec_pretty(&mw_core::dashboard_auth_store::legacy_document(&initial))
                .unwrap(),
        )
        .unwrap();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let before = std::fs::read(&path).unwrap();
        let store = mw_core::dashboard_auth_store::StorePaths::for_config(&path).unwrap();
        let stored = || match mw_core::dashboard_auth_store::load(&store) {
            mw_core::dashboard_auth_store::StoredAuth::Protected(authentication) => authentication,
            other => panic!("the store holds no credential: {other:?}"),
        };
        assert_eq!(Some(stored()), initial.dashboard.authentication);

        // A body that carries dashboard.authentication is refused, changed or
        // not; it is never silently dropped.
        for candidate in {
            let mut changed = initial.clone();
            changed
                .dashboard
                .authentication
                .as_mut()
                .unwrap()
                .legacy_admin_bearer = true;
            [changed, initial.clone()]
        } {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                axum::http::header::AUTHORIZATION,
                "Bearer raw-protected-admin-a".parse().unwrap(),
            );
            let (status, body) = send_config_write(
                &state,
                headers,
                mw_core::dashboard_auth_store::legacy_document(&candidate),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(
                body["error"],
                serde_json::json!("dedicated_credential_operation_required")
            );
            let response = body.to_string();
            assert!(!response.contains("raw-protected-admin-a"));
            assert!(!response.contains("password_verifier"));
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert_eq!(shared.read().await.version, initial.version);
            assert!(state.error_store.lock().unwrap().is_empty());
        }

        std::fs::write(&secret_path, "raw-protected-admin-b").unwrap();
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut candidate = initial.clone();
        candidate.version = "unrelated-protected-edit".into();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer raw-protected-admin-a".parse().unwrap(),
        );
        let (status, body) =
            send_config_write(&state, headers, serde_json::to_value(&candidate).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The save keeps the credential in its store, unchanged, and writes
        // none into the configuration.
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!mw_core::dashboard_auth_store::has_authentication_key(
            &saved
        ));
        assert_eq!(Some(stored()), initial.dashboard.authentication);
        let mut old_headers = axum::http::HeaderMap::new();
        old_headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer raw-protected-admin-a".parse().unwrap(),
        );
        let mut new_headers = axum::http::HeaderMap::new();
        new_headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer raw-protected-admin-b".parse().unwrap(),
        );
        assert!(!state.authentication.authenticated_bearer(&old_headers));
        assert!(state.authentication.authenticated_bearer(&new_headers));
        assert!(state.error_store.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn admin_config_write_replaces_0664_with_0600() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-config-replace.json");
        std::fs::write(
            &path,
            serde_json::to_vec(&test_config_value("initial")).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(file_mode(&path), 0o664);

        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let (status, _) =
            send_config_write(&state, headers, test_config_value("replace-0600")).await;

        assert_eq!(status, StatusCode::OK);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("\"version\": \"replace-0600\""));
        assert_eq!(file_mode(&path), 0o600);
    }

    #[tokio::test]
    async fn admin_config_write_hash_matches_persisted_bytes() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-hash.json");
        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let (status, body) =
            send_config_write(&state, headers, test_config_value("hash-check")).await;

        assert_eq!(status, StatusCode::OK);
        let returned_hash = body["hash"].as_str().expect("hash in response");
        let on_disk = std::fs::read(&path).unwrap();
        let actual_hash = sha256_hex(&on_disk);
        assert_eq!(
            returned_hash, &actual_hash,
            "returned hash must match SHA-256 of exact persisted bytes"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn admin_config_read_failure_preserves_prior_config_and_memory() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let old_content = b"{\"old\":\"preserved\"}".to_vec();
        let path = dir.path().join("admin-fail.json");
        std::fs::write(&path, &old_content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();

        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Make the path unwritable by turning it into a non-empty directory.
        // Reading the saved baseline fails before persistence is attempted.
        let dir_path = path.clone();
        let _ = std::fs::remove_file(&dir_path);
        std::fs::create_dir(&dir_path).unwrap();
        std::fs::write(dir_path.join("blocker.txt"), b"blocker").unwrap();

        let (status, body) =
            send_config_write(&state, headers, test_config_value("fail-test")).await;

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], serde_json::json!("read_failed"));
        {
            let errors = state.error_store.lock().unwrap();
            let reports = errors.all(0, 10);
            assert_eq!(reports.len(), 1);
            assert_eq!(reports[0].severity, ErrorSeverity::Error);
            assert_eq!(
                reports[0].fingerprint.as_deref(),
                Some("config_write:read_failed")
            );
        }

        // Prior content inside the dir is unchanged
        let preserved = std::fs::read(dir_path.join("blocker.txt")).unwrap();
        assert_eq!(preserved, b"blocker");

        // In-memory config unchanged
        assert_eq!(shared.read().await.version, "initial");

        // No temp files left behind
        let temps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(".admin-fail.") && name.ends_with(".tmp")
            })
            .collect();
        assert!(temps.is_empty(), "no temp files should survive");
    }

    #[tokio::test]
    async fn admin_config_write_invalid_config_never_writes() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-invalid.json");
        let initial = initial_config();
        // The protected-auth guard compares against the actual saved baseline.
        // Keep that baseline valid so this test isolates rejection of the
        // incoming candidate rather than exercising the read-failure path.
        let original = serde_json::to_vec_pretty(&initial).unwrap();
        std::fs::write(&path, &original).unwrap();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let mut invalid = test_config_value("invalid");
        invalid["thresholds"] = serde_json::json!({
            "deny_above": 0.2,
            "allow_below": 0.7,
            "review_between": [0.4, 0.8]
        });

        let (status, body) = send_config_write(&state, headers, invalid).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(shared.read().await.version, "initial");
    }

    #[tokio::test]
    async fn admin_config_write_rejects_duplicate_alias_keys_with_exact_message() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-dup-alias.json");
        std::fs::write(&path, b"original").unwrap();

        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Raw bytes with a repeated "explore" key: the deny_duplicate_keys
        // deserializer must fire (previously axum's Json extractor collapsed
        // the duplicate last-wins before parsing).
        let raw =
            br#"{"version":"dup-alias","model_aliases":{"explore":"gpt-*","explore":"claude-*"}}"#;
        let (status, body) =
            send_config_write_raw(&state, headers, axum::body::Bytes::from_static(raw)).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains("duplicate key \"explore\" in model_aliases")
        }));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(shared.read().await.version, "initial");
    }

    #[tokio::test]
    async fn admin_config_write_wrong_bearer_rejected_without_writes() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-bearer.json");
        std::fs::write(&path, b"original").unwrap();

        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer not-the-real-hash".parse().unwrap(),
        );

        let (status, body) = send_config_write(&state, headers, test_config_value("nope")).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], serde_json::json!("unauthorized"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(shared.read().await.version, "initial");
    }

    #[tokio::test]
    async fn free_config_write_refuses_remote_bind_before_persistence() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("remote-bind.json");
        let saved = initial_config();
        let shared = Arc::new(RwLock::new(saved.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", bearer_for(&saved)).parse().unwrap(),
        );
        let mut candidate = serde_json::to_value(&saved).unwrap();
        candidate["proxy"]["host"] = serde_json::json!("0.0.0.0");
        candidate["proxy"]["tls"]["enabled"] = serde_json::json!(false);
        candidate["proxy"]["insecure_allow_remote_http"] = serde_json::json!(false);

        let (status, body) = send_config_write(&state, headers, candidate).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "validation_failed", "{body}");
        assert!(
            body["details"]
                .as_array()
                .unwrap()
                .iter()
                .any(|detail| detail.as_str()
                    == Some("Free edition accepts only loopback listeners")),
            "{body}"
        );
        assert_eq!(shared.read().await.proxy.host, saved.proxy.host);
        assert!(!path.exists(), "a refused write must not persist");
        let errors = state.error_store.lock().unwrap();
        let admission: Vec<_> = errors
            .all(0, 10)
            .into_iter()
            .filter_map(|report| report.fingerprint.clone())
            .filter(|fingerprint| fingerprint.starts_with("config_admission:"))
            .collect();
        assert_eq!(admission, vec!["config_admission:validation_failed"]);
    }

    #[tokio::test]
    async fn free_raw_save_preserves_dormant_preferences_without_publishing_them() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("raw-preferences.json");
        let mut raw: ModelWardenConfig =
            serde_json::from_value(test_config_value("initial")).unwrap();
        raw.redact_keys.push("i05_secret".into());
        let mut second = raw.route["gpt-*"][0].clone();
        second.name = "secondary".into();
        second.priority = 2;
        raw.route.get_mut("gpt-*").unwrap().push(second);
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let shared = Arc::new(RwLock::new(raw.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", bearer_for(&raw)).parse().unwrap(),
        );
        raw.version = "unrelated-free-edit".into();
        let (status, body) =
            send_config_write(&state, headers, serde_json::to_value(&raw).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let saved: ModelWardenConfig =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved.route["gpt-*"].len(), 2);
        let effective = shared.read().await;
        assert_eq!(effective.version, "unrelated-free-edit");
        assert_eq!(effective.route["gpt-*"].len(), 1);
        assert!(state.error_store.lock().unwrap().all(0, 10).is_empty());
        drop(effective);
        let mut errors = state.error_store.lock().unwrap();
        errors.push(
            ErrorReport::new(
                ErrorCategory::ConfigError,
                ErrorSeverity::Error,
                "synthetic redaction probe".into(),
                String::new(),
            )
            .with_metadata(serde_json::json!({"i05_secret":"I05_PRIVATE_VALUE"})),
        );
        let serialized = serde_json::to_string(&errors.all(0, 10)).unwrap();
        assert!(
            !serialized.contains("I05_PRIVATE_VALUE"),
            "raw writes must refresh attached store redaction"
        );
    }

    fn aliased_initial_config() -> ModelWardenConfig {
        let mut value = test_config_value("initial");
        value["model_aliases"] = serde_json::json!({ "explore": "gpt-*" });
        serde_json::from_value(value).expect("aliased test config should deserialize")
    }

    fn scheduled_initial_config() -> ModelWardenConfig {
        let mut value = test_config_value("initial");
        value["provider_schedules"] = serde_json::json!({
            "openai-account": {
                "gpt-*": {
                    "rules": [
                        {"kind": "deny", "cron_start": "0 22 * * *", "cron_end": "0 6 * * *"}
                    ]
                }
            }
        });
        serde_json::from_value(value).expect("scheduled test config should deserialize")
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_resave_of_unchanged_schedule_succeeds() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-resave-schedule.json");

        let initial = scheduled_initial_config();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Free (unentitled) policy, but the candidate carries identical
        // schedules: only CHANGES require entitlement (alias-gate parity).
        let candidate = serde_json::to_value(&initial).unwrap();
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::OK, "response body: {body}");
        assert_eq!(body["ok"], serde_json::json!(true));
        assert!(
            shared
                .read()
                .await
                .provider_schedules
                .contains_key("openai-account")
        );
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_global_schedule_change_is_rejected_with_402() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-schedule-change.json");

        let initial = scheduled_initial_config();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let mut candidate = serde_json::to_value(&initial).unwrap();
        // Modifying an existing global combo is a change relative to current
        // → unentitled 402.
        candidate["provider_schedules"]["openai-account"]["gpt-*"]["rules"][0]["cron_start"] =
            serde_json::json!("0 23 * * *");
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains("unavailable in Free edition")
        }));
        {
            let errors = state.error_store.lock().unwrap();
            let reports = errors.all(0, 10);
            assert!(!reports.is_empty());
            assert!(
                reports
                    .iter()
                    .all(|report| report.severity == ErrorSeverity::Warning)
            );
        }
        assert!(!path.exists(), "rejected write must not persist config");
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_binding_schedule_change_is_rejected_with_402() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-binding-schedule-change.json");

        let initial: ModelWardenConfig =
            serde_json::from_value(test_config_value("initial")).unwrap();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let mut candidate = serde_json::to_value(&initial).unwrap();
        // Adding a time_schedule to an existing route binding is a change
        // → unentitled 402. test_config_value() populates the "gpt-*" route.
        candidate["route"]["gpt-*"][0]["time_schedule"] = serde_json::json!({
            "mode": "override",
            "enabled": true,
            "rules": [
                {"kind": "allow_only", "cron_start": "30 8 * * *", "cron_end": "0 18 * * *"}
            ]
        });
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains("unavailable in Free edition")
        }));
        assert!(!path.exists(), "rejected write must not persist config");
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_resave_with_untouched_schedule_succeeds() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-unrelated-schedule.json");

        let mut initial = scheduled_initial_config();
        initial.api_key = "mw-secret".to_string();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Unrelated-field resave carrying untouched schedules passes the gate.
        let mut candidate = serde_json::to_value(&initial).unwrap();
        candidate["heuristics_only"] = serde_json::json!(true);
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::OK, "response body: {body}");
        assert!(shared.read().await.heuristics_only);
    }

    #[tokio::test]
    async fn admin_config_write_rejects_duplicate_provider_schedule_keys_with_exact_message() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-dup-schedule.json");
        std::fs::write(&path, b"original").unwrap();

        let initial = initial_config();
        let shared = Arc::new(RwLock::new(initial));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&shared.read().await.clone());
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Outer duplicate: repeated account_ref key.
        let raw_outer = br#"{"version":"dup","provider_schedules":{"acct":{"model-a":{"rules":[]}},"acct":{"model-b":{"rules":[]}}}}"#;
        let (status, body) = send_config_write_raw(
            &state,
            headers.clone(),
            axum::body::Bytes::from_static(raw_outer),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains(r#"duplicate key "acct" in provider_schedules"#)
        }));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");

        // Inner duplicate: repeated model key inside one account_ref.
        let raw_inner = br#"{"version":"dup","provider_schedules":{"acct":{"model-a":{"rules":[]},"model-a":{"rules":[]}}}}"#;
        let (status, body) =
            send_config_write_raw(&state, headers, axum::body::Bytes::from_static(raw_inner)).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains(r#"duplicate key "model-a" in provider_schedules[acct]"#)
        }));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(shared.read().await.version, "initial");
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_resave_of_unchanged_aliased_config_succeeds() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-resave-alias.json");

        let initial = aliased_initial_config();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        // Free (unentitled) policy, but the candidate is byte-equivalent to
        // the current already-aliased config: only CHANGES require
        // entitlement, so this resave must not 402 (dashboard parity).
        let candidate = serde_json::to_value(&initial).unwrap();
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::OK, "response body: {body}");
        assert_eq!(body["ok"], serde_json::json!(true));
        assert_eq!(
            shared.read().await.model_aliases.get("explore"),
            Some(&"gpt-*".to_string())
        );
    }

    #[tokio::test]
    async fn admin_config_write_unentitled_alias_change_is_rejected_with_402() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-alias-change.json");

        let initial = aliased_initial_config();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );

        let mut candidate = serde_json::to_value(&initial).unwrap();
        // Adding an alias is a change relative to current → unentitled 402.
        // (Retargeting to a route key that does not exist would fail plain
        // validation with 400 before the gate ever runs.)
        candidate["model_aliases"]["research"] = serde_json::json!("gpt-*");
        let (status, body) = send_config_write(&state, headers, candidate).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["error"], serde_json::json!("validation_failed"));
        assert!(body["details"].as_array().unwrap().iter().any(|detail| {
            detail
                .as_str()
                .unwrap()
                .contains("unavailable in Free edition")
        }));
        assert!(!path.exists(), "rejected write must not persist config");
        assert_eq!(
            shared.read().await.model_aliases.get("explore"),
            Some(&"gpt-*".to_string())
        );
    }

    /// S6 (replaces dash-lock rank 4): an engine-changing write never waits
    /// for an evaluation in flight (the test holds a request pipeline as one
    /// still in its Judge call). The write publishes a new template; the
    /// evaluation in flight keeps the engine it was admitted with.
    #[cfg(unix)]
    #[tokio::test]
    async fn engine_change_does_not_wait_for_an_in_flight_evaluation() {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("admin-config.json");
        let mut initial = initial_config();
        initial.audit.log_dir = dir.path().join("audit").display().to_string();
        initial.logging.folder = dir.path().join("logs").display().to_string();
        let shared = Arc::new(RwLock::new(initial.clone()));
        let state = config_write_state(shared.clone(), path.clone());
        let bearer = bearer_for(&initial);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );
        let admitted = state.pipeline_templates.current();
        let in_flight = admitted.request_pipeline(
            state.behavioral.snapshot(),
            crate::pipeline::capacity::CapacityPolicy::fail_fast(),
            crate::pipeline::EndpointCeiling::Unknown,
        );
        let mut candidate = test_config_value("engine-change-while-judging");
        candidate["enabled"] = serde_json::json!(false);
        candidate["audit"]["log_dir"] = serde_json::json!(initial.audit.log_dir);
        candidate["logging"] = serde_json::json!({"folder": initial.logging.folder});
        let (status, body) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            send_config_write(&state, headers, candidate),
        )
        .await
        .expect("the engine change waited for the evaluation in flight");
        assert_eq!(status, StatusCode::OK, "{body}");
        let active = shared.read().await.clone();
        assert_eq!(active.version, "engine-change-while-judging");
        assert!(!active.enabled);
        let published = state.pipeline_templates.current();
        assert!(!Arc::ptr_eq(&admitted, &published));
        assert_eq!(published.generation(), admitted.generation() + 1);
        // The new template's state is fresh; the evaluation in flight
        // keeps its own.
        assert_ne!(
            in_flight.judge_budget_ptr(),
            published
                .request_pipeline(
                    None,
                    crate::pipeline::capacity::CapacityPolicy::fail_fast(),
                    crate::pipeline::EndpointCeiling::Unknown,
                )
                .judge_budget_ptr()
        );
    }
}

#[cfg(test)]
mod listed_routes_tests {
    use super::*;

    /// Owner's OpenCode (2026-10-19): routes `writer` and `muse-spark` had no
    /// bindings yet were listed, so a client could pick a route that only
    /// fails. A route, or an alias of one, is listed only with a usable binding.
    #[tokio::test]
    async fn routes_without_a_usable_binding_are_not_listed() {
        let config: mw_core::config::ModelWardenConfig =
            serde_json::from_value(serde_json::json!({
                "version": "test",
                "route": {
                    "served": [{
                        "name": "served-provider",
                        "endpoint": "http://served.example.test",
                        "api_key": "served-key",
                        "format": "openai",
                        "priority": 1
                    }],
                    "empty": []
                },
                "model_aliases": {"to-served": "served", "to-empty": "empty"},
                "judge": {"provider_chain": [{
                    "model": "judge-model",
                    "endpoint": "http://judge.example.test",
                    "api_key": "judge-key"
                }]},
                "audit": {"log_dir": "/tmp/modelwarden-listed-routes-test", "retention_days": 7}
            }))
            .expect("test config should deserialize");
        let state = crate::server::test_state(config);

        let Json(list) = list_models(State(state)).await;
        let ids = |key: &str, field: &str| -> Vec<String> {
            list[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry[field].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(ids("data", "id"), ["served", "to-served"]);
        assert_eq!(ids("models", "slug"), ["served", "to-served"]);
    }

    /// Valid subscription routes inherit their own effort scope. Removal
    /// cannot reconstitute variants through the inherited profile.
    #[test]
    fn subscription_levels_require_a_current_account_even_on_a_mixed_route() {
        use mw_core::types::{ProviderAuthConfig, ProviderFormat};
        let mut cfg = ModelWardenConfig::default_valid();
        let mut provider = ProviderConfig {
            name: "scoped".into(),
            enabled: true,
            priority: 1,
            endpoint: "https://chatgpt.com/backend-api".into(),
            format: ProviderFormat::OpenAIResponses,
            model: "fixture-subscription".into(),
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "test-slot".into(),
            }),
            ..Default::default()
        };
        cfg.enabled = true;
        cfg.route.clear();
        cfg.model_limits.clear();
        cfg.route.insert("one".into(), vec![provider.clone()]);
        let mut mixed = vec![provider.clone()];
        provider.auth = None;
        provider.endpoint = "https://api.openai.com/v1".into();
        provider.model = "gpt-6.3-astra".into();
        provider.name = "other".into();
        provider.priority = 2;
        mixed.push(provider);
        cfg.route.insert("both".into(), mixed);
        let catalogs = crate::dashboard_catalog::CatalogStore::default();
        let profiles =
            crate::thinking_surface::snapshots_for_config(&cfg, &HashMap::new(), &catalogs);
        for before in [true, false] {
            if !before {
                catalogs.remove_credential("test-slot");
            }
            for name in ["one", "both"] {
                let mut entry = serde_json::json!({});
                inherit_route_efforts(
                    &mut entry,
                    &cfg,
                    name,
                    &HashMap::new(),
                    &profiles,
                    &catalogs,
                );
                assert_eq!(
                    entry.pointer("/variants/max/reasoning_effort").is_some(),
                    before,
                    "{name} {entry}"
                );
            }
        }
    }

    /// Simulate startup with an ordinary provider listing which supplied
    /// token limits but no named effort levels. Do not edit the route first.
    #[tokio::test]
    async fn clients_inherit_known_binding_efforts_without_a_route_override() {
        let binding = |name: &str, model: &str, endpoint: &str| {
            serde_json::json!({
                "name":name, "endpoint":endpoint, "format":"openai", "priority":1, "model":model
            })
        };
        let origin = "https://api.openai.com/v1";
        let local = "https://adapter.example.test/v1";
        let cfg:ModelWardenConfig=serde_json::from_value(serde_json::json!({
            "version":"test", "enabled":true,
            "route":{
                "first":[binding("one","gpt-6.3-astra",origin)],
                "limit-only":[binding("two","gpt-6.3-astra",origin)],
                "custom":[binding("three","gpt-6.3-astra",origin)],
                "disabled":[binding("four","gpt-6.3-astra",origin)],
                "plain":[binding("five","gpt-6.3-astra",local)],
                "mixed":[binding("six","gpt-6.3-astra",origin), binding("seven","unverified",local)],
            },
            "model_aliases":{"also-first":"first"},
            "judge":{"provider_chain":[]}, "audit":{"log_dir":"/tmp","retention_days":7},
            "model_limits":{
                "limit-only":{"context":64000,"output":8192},
                "custom":{"context":45000,"output":4096,"reasoning":true,"variants":{"high":{"reasoning_effort":"high"}}},
                "disabled":{"context":45000,"output":4096,"reasoning":false}
            }
        })).unwrap();
        let mut mixed = json!({});
        let profiles = crate::thinking_surface::snapshots_for_config(
            &cfg,
            &HashMap::new(),
            &crate::dashboard_catalog::CatalogStore::default(),
        );
        assert_eq!(cfg.route["mixed"].len(), 2);
        inherit_route_efforts(
            &mut mixed,
            &cfg,
            "mixed",
            &HashMap::new(),
            &profiles,
            &crate::dashboard_catalog::CatalogStore::default(),
        );
        assert!(mixed.get("variants").is_none());
        let state = crate::server::test_state(cfg);
        state.model_discovered_limits.write().unwrap().insert(
            "gpt-6.3-astra".to_owned(),
            ModelLimitConfig {
                context: 123000,
                output: 8192,
                ..Default::default()
            },
        );
        // CE keeps one primary. Check the effective queue here, and
        // exercise the mixed-binding calculation on unprojected inputs.
        assert_eq!(state.config.read().await.route["mixed"].len(), 1);
        let Json(catalog) = list_models(State(state)).await;
        let row = |id: &str| {
            catalog["data"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["id"] == id)
                .unwrap()
        };
        for id in ["first", "also-first", "limit-only"] {
            let r = row(id);
            assert_eq!(r["reasoning"], true, "{id} {r}");
            for name in ["low", "medium", "high", "xhigh", "max"] {
                assert_eq!(r["variants"][name]["reasoning_effort"], name, "{id}");
            }
            assert_ne!(
                r.pointer("/capabilities/reasoning"),
                Some(&serde_json::json!(false))
            );
            let cli = catalog["models"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["slug"] == id)
                .unwrap();
            assert_eq!(cli["default_reasoning_level"], "medium");
        }
        assert_eq!(row("limit-only")["context"], 64000);
        assert_eq!(row("custom")["variants"].as_object().unwrap().len(), 1);
        assert_eq!(row("mixed")["reasoning"], true);
        for id in ["disabled", "plain"] {
            assert!(row(id).get("variants").is_none(), "{id} {}", row(id));
        }
    }

    #[tokio::test]
    async fn list_models_omits_all_disabled_routes_and_ignores_disabled_bindings_in_thinking() {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "test",
            "route": {
                "all-off": [{
                    "name": "off-provider",
                    "enabled": false,
                    "endpoint": "http://off.example.test",
                    "api_key": "off-key",
                    "format": "openai",
                    "priority": 1,
                    "model": "off-model"
                }],
                "mixed": [
                    {
                        "name": "disabled-primary",
                        "enabled": false,
                        "endpoint": "http://disabled.example.test",
                        "api_key": "k1",
                        "format": "openai",
                        "priority": 1,
                        "model": "no-thinking-model"
                    },
                    {
                        "name": "enabled-backup",
                        "endpoint": "http://enabled.example.test",
                        "api_key": "k2",
                        "format": "openai",
                        "priority": 2,
                        "model": "thinking-model",
                        "thinking": { "low": "low", "high": "high" }
                    }
                ]
            },
            "model_aliases": {"to-off": "all-off", "to-mixed": "mixed"},
            "judge": {"provider_chain": [{
                "model": "judge-model",
                "endpoint": "http://judge.example.test",
                "api_key": "judge-key"
            }]},
            "audit": {"log_dir": "/tmp/modelwarden-disabled-routes-test", "retention_days": 7}
        }))
        .expect("test config should deserialize");
        let state = crate::server::test_state(config);

        let Json(list) = list_models(State(state)).await;
        let ids: Vec<String> = list["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, vec!["mixed", "to-mixed"]);
        let mixed = list["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "mixed")
            .expect("mixed route entry");
        assert_eq!(
            mixed["reasoning"],
            serde_json::json!(true),
            "disabled binding without a thinking map must not suppress enabled binding reasoning: {mixed}"
        );
    }
}
