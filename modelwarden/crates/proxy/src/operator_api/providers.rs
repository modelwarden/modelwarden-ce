//! Credential-safe provider status and health on the protected operator router.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::State,
    http::{HeaderName, StatusCode, header},
    response::{IntoResponse, Response},
};
use mw_core::{
    config::{LEGACY_PROVIDER_STORAGE_ROUTE, ModelWardenConfig, ProviderAuthStyle, ProviderConfig},
    provider_credentials::PreparedProviderCredentials,
    types::{ProviderAuthConfig, ProviderFormat},
};
use serde::Serialize;

use crate::{
    provider_health_runtime::{ProviderHealthIdentity, ProviderHealthView},
    server::AppState,
};

use super::auth;

const NO_STORE: [(HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];

#[derive(Serialize)]
struct ProvidersResponse {
    routes: Vec<RouteSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unassigned: Vec<ProviderSummary>,
    cache: CacheSummary,
}

#[derive(Serialize)]
struct RouteSummary {
    model: String,
    providers: Vec<ProviderSummary>,
}

#[derive(Clone, Serialize)]
struct ProviderSummary {
    name: String,
    format: ProviderFormat,
    priority: u32,
    status: &'static str,
    auth: ProviderAuthSummary,
    chatgpt_subscription_mode: bool,
}

#[derive(Clone, Serialize)]
struct ProviderAuthSummary {
    r#type: &'static str,
    status: String,
}

#[derive(Serialize)]
struct CacheSummary {
    provider_ttl_sec: u64,
    route_ttl_sec: u64,
}

#[derive(Serialize)]
struct ProviderHealthResponse {
    identity: ProviderHealthIdentity,
    provider_revision: String,
    name: String,
    format: ProviderFormat,
    auth_style: ProviderAuthStyle,
    model: String,
    status: String,
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    checked_at: Option<i64>,
    stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_status: Option<String>,
    generation: u64,
}

#[derive(Serialize)]
struct ProviderHealthRefreshResponse {
    generation: u64,
    status: &'static str,
}

#[derive(Serialize)]
struct HealthError {
    code: &'static str,
    error: &'static str,
}

pub(super) async fn get_status(State(state): State<AppState>) -> Response {
    let Some(monitor) = state.provider_health_monitor.get() else {
        return monitor_unavailable();
    };
    let (config, credentials, rows) = monitor.snapshot_with_config().await;
    let health: BTreeMap<_, _> = rows
        .into_iter()
        .map(|row| (row.identity.clone(), row))
        .collect();
    let mut routes = Vec::with_capacity(config.route.len());
    let mut assigned_names = BTreeSet::new();

    for (model, bindings) in &config.route {
        let mut providers = Vec::with_capacity(bindings.len());
        for (index, binding) in bindings.iter().enumerate() {
            let identity = ProviderHealthIdentity::for_binding(model, index, binding);
            if let Some(summary) =
                summarize_binding(&config, &credentials, binding, health.get(&identity))
            {
                if model != LEGACY_PROVIDER_STORAGE_ROUTE {
                    assigned_names.insert(summary.name.clone());
                }
                providers.push(summary);
            }
        }
        routes.push(RouteSummary {
            model: model.clone(),
            providers,
        });
    }
    routes.sort_by(|left, right| left.model.cmp(&right.model));

    let mut unassigned = BTreeMap::new();
    for provider_ref in config.provider_models.keys() {
        if !assigned_names.contains(provider_ref) {
            let binding = ProviderConfig::reference(provider_ref.clone(), 0);
            let identity = ProviderHealthIdentity::Catalog {
                provider_ref: provider_ref.clone(),
            };
            if let Some(summary) =
                summarize_binding(&config, &credentials, &binding, health.get(&identity))
            {
                unassigned.insert(summary.name.clone(), summary);
            }
        }
    }
    if let Some(storage) = routes
        .iter()
        .find(|route| route.model == LEGACY_PROVIDER_STORAGE_ROUTE)
    {
        for provider in &storage.providers {
            if !assigned_names.contains(&provider.name) {
                unassigned
                    .entry(provider.name.clone())
                    .or_insert_with(|| provider.clone());
            }
        }
    }

    (
        NO_STORE,
        Json(ProvidersResponse {
            routes,
            unassigned: unassigned.into_values().collect(),
            cache: CacheSummary {
                provider_ttl_sec: config.cache.provider_ttl_sec,
                route_ttl_sec: config.cache.route_ttl_sec,
            },
        }),
    )
        .into_response()
}

fn summarize_binding(
    config: &ModelWardenConfig,
    credentials: &PreparedProviderCredentials,
    binding: &ProviderConfig,
    health: Option<&ProviderHealthView>,
) -> Option<ProviderSummary> {
    let (provider, credentials_available) = match credentials.resolve_provider(config, binding) {
        Ok(provider) => (provider, true),
        Err(_) => (config.resolve_provider_metadata(binding).ok()?, false),
    };
    let auth_enabled = provider.auth_style != Some(ProviderAuthStyle::None);
    let oauth =
        auth_enabled && matches!(provider.auth, Some(ProviderAuthConfig::OpenAiOAuth { .. }));
    let chatgpt_subscription_mode = oauth
        && provider.format == ProviderFormat::OpenAIResponses
        && config
            .provider_security
            .is_trusted_chatgpt_endpoint(&provider.endpoint);
    let status = if provider.endpoint.is_empty() {
        "not_configured"
    } else {
        "configured"
    };

    let (auth_type, auth_status) = if !credentials_available {
        ("api_key", "unavailable")
    } else if oauth {
        let observed = health
            .filter(|row| !row.stale && row.status != "misconfigured")
            .and_then(|row| row.auth_status.as_deref());
        ("openai_oauth", observed.unwrap_or("not_checked"))
    } else if auth_enabled
        && std::iter::once(&provider.api_key)
            .chain(&provider.api_keys)
            .any(|key| !key.trim().is_empty())
    {
        ("api_key", "configured")
    } else {
        ("none", "missing")
    };

    Some(ProviderSummary {
        name: provider.name,
        format: provider.format,
        priority: provider.priority,
        status,
        auth: ProviderAuthSummary {
            r#type: auth_type,
            status: auth_status.to_owned(),
        },
        chatgpt_subscription_mode,
    })
}

pub(super) async fn get_health(State(state): State<AppState>) -> Response {
    let Some(monitor) = state.provider_health_monitor.get() else {
        return monitor_unavailable();
    };
    let rows = monitor
        .snapshot()
        .await
        .into_iter()
        .map(|row| ProviderHealthResponse {
            identity: row.identity,
            provider_revision: row.provider_revision,
            name: row.name,
            format: row.format,
            auth_style: row.auth_style,
            model: row.model,
            status: row.status,
            latency_ms: row.latency_ms,
            checked_at: row.checked_at,
            stale: row.stale,
            auth_status: row.auth_status,
            generation: row.generation,
        })
        .collect::<Vec<_>>();
    (NO_STORE, Json(rows)).into_response()
}

pub(super) async fn post_refresh(State(state): State<AppState>) -> Response {
    let writer = state.config_write_lock.lock_owned().await;
    if let Err(error) = auth::require_current_admitted_authentication(&state) {
        return error.into_response();
    }
    let Some(monitor) = state.provider_health_monitor.get() else {
        return monitor_unavailable();
    };
    let Some(generation) = monitor.refresh() else {
        return health_error(
            "health_generation_exhausted",
            "Provider health refresh generation is exhausted.",
        );
    };
    drop(writer);

    (
        StatusCode::ACCEPTED,
        NO_STORE,
        Json(ProviderHealthRefreshResponse {
            generation,
            status: "checking",
        }),
    )
        .into_response()
}

fn monitor_unavailable() -> Response {
    health_error(
        "provider_health_unavailable",
        "Provider health monitoring is unavailable.",
    )
}

fn health_error(code: &'static str, error: &'static str) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        NO_STORE,
        Json(HealthError { code, error }),
    )
        .into_response()
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
