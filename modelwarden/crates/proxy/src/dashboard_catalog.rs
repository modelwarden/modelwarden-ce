//! Private catalogs retain the authority that admitted their network request.
//! They must never populate the public, model-name-only metadata store.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use mw_core::config::{
    ModelLimitConfig, ModelWardenConfig, ProviderConfig, ProviderSecurityConfig,
};
use mw_core::types::{ProviderAuthConfig, ProviderFormat};
/// Private callback for the configured health and credential runtimes.
pub(crate) type ProviderChatGptCatalogFn = Arc<
    dyn Fn(
            String,
            String,
            bool,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            ProviderChatGptCatalogView,
                            ProviderChatGptCatalogErrorView,
                        >,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

#[derive(Clone)]
pub(crate) struct ProviderChatGptCatalogView {
    pub(crate) models: Vec<String>,
    pub(crate) source: String,
    pub(crate) cache_age_sec: Option<u64>,
    generation: OAuthCredentialGeneration,
    credential_expires_at: Option<i64>,
}

impl ProviderChatGptCatalogView {
    pub(crate) fn owner_authority(&self) -> (&OAuthCredentialGeneration, Option<i64>) {
        (&self.generation, self.credential_expires_at)
    }
}

impl std::fmt::Debug for ProviderChatGptCatalogView {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderChatGptCatalogView")
            .field("model_count", &self.models.len())
            .field("source", &self.source)
            .field("cache_age_sec", &self.cache_age_sec)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProviderChatGptCatalogErrorView {
    pub(crate) blocked: bool,
    pub(crate) superseded: bool,
    pub(crate) authentication_required: bool,
    pub(crate) message: String,
    pub(crate) status_code: Option<u16>,
    pub(crate) cache_expired: bool,
}
use serde_json::json;

use crate::model_discovery::{self, ChatGptCatalog, ChatGptCatalogErrorKind};
use crate::provider_auth::{OAuthCredentialGeneration, lock_oauth_generations};

#[derive(Clone, Hash, PartialEq, Eq)]
struct CatalogKey {
    endpoint: String,
    credential_ref: String,
}

impl CatalogKey {
    fn new(endpoint: &str, credential_ref: &str) -> Self {
        Self {
            endpoint: endpoint.trim().trim_end_matches('/').into(),
            credential_ref: credential_ref.into(),
        }
    }
}

#[derive(Clone)]
struct Entry {
    catalog: ChatGptCatalog,
    generation: OAuthCredentialGeneration,
    fetched_at: Instant,
    credential_expires_at: Option<i64>,
}

impl Entry {
    fn credential_valid(&self) -> bool {
        self.credential_expires_at
            .is_none_or(|expires| expires > crate::response::current_unix_time())
    }
}

#[derive(Default)]
struct CatalogSlot {
    entry: Option<Entry>,
    /// Authentication denial or explicit credential removal must not be
    /// mistaken for a cold catalog start. The route layer may use a
    /// conservative context floor while discovery is unavailable, but never
    /// after this owner has been rejected.
    rejected: bool,
    /// Removal invalidates all requests that started before an access denial.
    /// Replacing this allocation on rejection prevents an older in-flight
    /// request from publishing after the denial (ABA).
    publication: Arc<()>,
}

/// Maximum cached private catalog slots and tombstones (R15-C-2 / R15-C-8).
const MAX_CATALOG_SLOTS: usize = 64;

pub(crate) struct CatalogStore {
    entries: RwLock<HashMap<CatalogKey, CatalogSlot>>,
    removed_credentials: RwLock<HashSet<String>>,
    removed_order: RwLock<std::collections::VecDeque<String>>,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl Default for CatalogStore {
    fn default() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            removed_credentials: RwLock::new(HashSet::new()),
            removed_order: RwLock::new(std::collections::VecDeque::new()),
            now: Arc::new(Instant::now),
        }
    }
}

impl CatalogStore {
    #[cfg(test)]
    pub(crate) fn with_clock(now: Arc<dyn Fn() -> Instant + Send + Sync>) -> Self {
        Self {
            now,
            ..Self::default()
        }
    }

    #[allow(dead_code)]
    pub(crate) fn remove_credential(&self, credential_ref: &str) {
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        for (key, slot) in entries.iter_mut() {
            if key.credential_ref == credential_ref {
                slot.entry = None;
                slot.rejected = true;
                slot.publication = Arc::new(());
            }
        }
        drop(entries);
        // Record a tombstone even when no slot is currently loaded so
        // `allows_subscription_fallback` fails closed for revoked refs (R15-C-8).
        let mut removed = self
            .removed_credentials
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if removed.insert(credential_ref.to_owned()) {
            let mut order = self
                .removed_order
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if order.len() >= MAX_CATALOG_SLOTS
                && let Some(oldest) = order.pop_front()
            {
                removed.remove(&oldest);
            }
            order.push_back(credential_ref.to_owned());
        }
    }

    /// Whether a trusted ChatGPT route may use the conservative context floor
    /// when it has no current private catalog metadata. A missing slot is a
    /// normal cold start. A rejected slot, removed credential, expired
    /// credential, or invalidated credential generation is an authority loss
    /// and must fail closed.
    pub(crate) fn allows_subscription_fallback(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> bool {
        if !is_trusted_chatgpt_provider(security, provider) {
            return false;
        }
        let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = provider.auth.as_ref()
        else {
            return false;
        };
        if self
            .removed_credentials
            .read()
            .is_ok_and(|removed| removed.contains(credential_ref))
        {
            return false;
        }
        let Ok(cache) = self.entries.read() else {
            return false;
        };
        let Some(slot) = cache.get(&CatalogKey::new(&provider.endpoint, credential_ref)) else {
            return true;
        };
        if slot.rejected {
            return false;
        }
        let Some(entry) = slot.entry.as_ref() else {
            return true;
        };
        lock_oauth_generations(std::slice::from_ref(&entry.generation)).is_some()
            && entry.credential_valid()
    }

    pub(crate) fn metadata(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> Option<ModelLimitConfig> {
        if provider.format != ProviderFormat::OpenAIResponses
            || provider.auth_style == Some(mw_core::config::ProviderAuthStyle::None)
            || !security.is_trusted_chatgpt_endpoint(&provider.endpoint)
        {
            return None;
        }
        let ProviderAuthConfig::OpenAiOAuth { credential_ref } = provider.auth.as_ref()?;
        if self
            .removed_credentials
            .read()
            .is_ok_and(|removed| removed.contains(credential_ref))
        {
            return None;
        }
        // Keep rejection/removal serialized with this read. OAuth admission
        // here is try-lock only: a writer holding OAuth while waiting for the
        // catalog cannot deadlock with this reader.
        let cache = self.entries.read().ok()?;
        let entry = cache
            .get(&CatalogKey::new(&provider.endpoint, credential_ref))?
            .entry
            .as_ref()?;
        let _authority = lock_oauth_generations(std::slice::from_ref(&entry.generation))?;
        if !entry.credential_valid()
            || (self.now)().saturating_duration_since(entry.fetched_at)
                > model_discovery::CHATGPT_CATALOG_MAX_STALE
        {
            return None;
        }
        entry.catalog.metadata.get(provider.model.trim()).cloned()
    }

    /// A route can contain the same model under several distinct owners.
    /// Reuse discovery's conservative numeric/capability aggregation instead
    /// of allowing the last owner to overwrite another owner's limits.
    pub(crate) fn route_metadata(
        &self,
        security: &ProviderSecurityConfig,
        providers: &[ProviderConfig],
        public_metadata: &HashMap<String, ModelLimitConfig>,
    ) -> HashMap<String, ModelLimitConfig> {
        let mut observations: HashMap<String, Vec<_>> = HashMap::new();
        for provider in providers {
            let metadata = self.metadata(security, provider).or_else(|| {
                self.allows_subscription_fallback(security, provider)
                    .then(model_discovery::chatgpt_subscription_fallback_limit)
            });
            if let Some(limit) = metadata {
                observations
                    .entry(provider.model.trim().into())
                    .or_default()
                    .push((
                        provider.priority,
                        model_discovery::ProviderObservation::Known(Box::new(limit)),
                    ));
            }
        }
        let mut result = public_metadata.clone();
        for (model, observations) in observations {
            if let Some(limit) = model_discovery::aggregate_route_limits(&model, &observations) {
                result.insert(model, limit);
            }
        }
        result
    }

    /// Return all currently cached discovered model names (used for journal allow-listing).
    #[allow(dead_code)]
    pub(crate) fn all_model_names(&self) -> Vec<String> {
        let Ok(cache) = self.entries.read() else {
            return Vec::new();
        };
        let mut models = Vec::new();
        for slot in cache.values() {
            if slot.rejected {
                continue;
            }
            if let Some(entry) = slot.entry.as_ref()
                && entry.credential_valid()
                && lock_oauth_generations(std::slice::from_ref(&entry.generation)).is_some()
            {
                models.extend(entry.catalog.metadata.keys().cloned());
            }
        }
        models
    }

    pub(crate) fn callback(
        self: &Arc<Self>,
        config: Arc<tokio::sync::RwLock<ModelWardenConfig>>,
        logger: Arc<mw_core::ComponentLogger>,
    ) -> ProviderChatGptCatalogFn {
        let store = self.clone();
        Arc::new(move |endpoint, credential_ref, force_live| {
            let (store, config, logger) = (store.clone(), config.clone(), logger.clone());
            Box::pin(async move {
                store
                    .fetch(&config, &logger, &endpoint, &credential_ref, force_live)
                    .await
            })
        })
    }

    async fn fetch(
        &self,
        config: &tokio::sync::RwLock<ModelWardenConfig>,
        logger: &mw_core::ComponentLogger,
        endpoint: &str,
        credential_ref: &str,
        force_live: bool,
    ) -> Result<ProviderChatGptCatalogView, ProviderChatGptCatalogErrorView> {
        let started = Instant::now();
        let key = CatalogKey::new(endpoint, credential_ref);
        let (security, post_quantum_override) = {
            let cfg = config.read().await;
            let trimmed = endpoint.trim().trim_end_matches('/');
            let pqc = cfg
                .provider_accounts
                .values()
                .filter(|account| {
                    matches!(
                        account.auth.as_ref(),
                        Some(ProviderAuthConfig::OpenAiOAuth { credential_ref: r })
                            if r == credential_ref
                    )
                })
                .flat_map(|account| account.transports.values())
                .find(|transport| {
                    transport.endpoint.trim().trim_end_matches('/') == trimmed
                        && transport.post_quantum_key_exchange.is_some()
                })
                .and_then(|transport| transport.post_quantum_key_exchange)
                .or_else(|| {
                    cfg.route
                        .values()
                        .flatten()
                        .find(|provider| {
                            provider.endpoint.trim().trim_end_matches('/') == trimmed
                                && matches!(
                                    provider.auth.as_ref(),
                                    Some(ProviderAuthConfig::OpenAiOAuth { credential_ref: r })
                                        if r == credential_ref
                                )
                                && provider.post_quantum_key_exchange.is_some()
                        })
                        .and_then(|provider| provider.post_quantum_key_exchange)
                });
            (cfg.provider_security.clone(), pqc)
        };
        if !security.is_trusted_chatgpt_endpoint(endpoint) {
            return Err(superseded());
        }
        let publication = {
            let mut cache = self.entries.write().unwrap_or_else(|e| e.into_inner());
            // Cancelled cache misses leave no reusable data. Reclaim their
            // empty slots after the last in-flight publication lease drops.
            cache.retain(|_, slot| {
                slot.rejected || slot.entry.is_some() || Arc::strong_count(&slot.publication) > 1
            });
            // Cap total retained private catalog slots by evicting the oldest
            // idle slot (R15-C-2).
            if !cache.contains_key(&key) && cache.len() >= MAX_CATALOG_SLOTS {
                let evict_key = cache
                    .iter()
                    .filter(|(_, slot)| Arc::strong_count(&slot.publication) <= 1)
                    .min_by_key(|(_, slot)| {
                        slot.entry
                            .as_ref()
                            .map(|entry| entry.fetched_at)
                            .unwrap_or_else(Instant::now)
                    })
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = evict_key {
                    cache.remove(&evict_key);
                }
            }
            cache.entry(key.clone()).or_default().publication.clone()
        };
        let mut generation = None;
        let oauth_client = model_discovery::discovery_http_client();
        // Even a serve-window hit must admit the current credential. This can
        // refresh an expiring token, but never sends a catalog GET on a hit.
        let admitted = model_discovery::chatgpt_catalog_credential(
            &oauth_client,
            credential_ref,
            false,
            300,
            &mut generation,
        )
        .await;
        // A later 401 may force another refresh. Retaining the earlier expiry
        // is conservative: it can shorten metadata reuse, never extend it
        // beyond the credential admitted here. The next probe refreshes it.
        let expires_at = admitted.as_ref().ok().and_then(|c| c.expires_at);
        if admitted.is_ok() {
            let config = config.read().await;
            if !config
                .provider_security
                .is_trusted_chatgpt_endpoint(endpoint)
            {
                return Err(superseded());
            }
            let Some(_authority) = lock_oauth_generations(generation.as_slice()) else {
                return Err(superseded());
            };
            let cache = self.entries.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.get(&key).and_then(|slot| slot.entry.as_ref())
                && !force_live
                && generation
                    .as_ref()
                    .is_some_and(|g| g.same_generation(&entry.generation))
                && entry.credential_valid()
                && (self.now)().saturating_duration_since(entry.fetched_at)
                    <= model_discovery::CHATGPT_CATALOG_SERVE_WINDOW
            {
                return Ok(ProviderChatGptCatalogView {
                    models: entry.catalog.models.clone(),
                    source: "window".into(),
                    cache_age_sec: Some(
                        (self.now)()
                            .saturating_duration_since(entry.fetched_at)
                            .as_secs(),
                    ),
                    generation: entry.generation.clone(),
                    credential_expires_at: entry.credential_expires_at,
                });
            }
        }
        let result = match admitted {
            Ok(_) => {
                model_discovery::fetch_chatgpt_catalog_observed(
                    None,
                    endpoint,
                    credential_ref,
                    &security,
                    post_quantum_override,
                    &mut generation,
                )
                .await
            }
            Err(error) => Err(error),
        };

        // Lock order: current configuration -> OAuth transaction -> catalog.
        // No network await occurs while any publication lock is held.
        let config = config.read().await;
        if !config
            .provider_security
            .is_trusted_chatgpt_endpoint(endpoint)
        {
            return Err(superseded());
        }
        let Some(_authority) = lock_oauth_generations(generation.as_slice()) else {
            return Err(superseded());
        };
        let mut cache = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = cache.get_mut(&key) else {
            return Err(superseded());
        };
        if !Arc::ptr_eq(&slot.publication, &publication) {
            return Err(superseded());
        }
        if slot.entry.as_ref().is_some_and(|entry| {
            !generation
                .as_ref()
                .is_some_and(|g| g.same_generation(&entry.generation))
                || !entry.credential_valid()
        }) {
            slot.entry = None;
        }
        let gate_key = format!(
            "provider_catalog.chatgpt\0{}\0{}",
            key.endpoint, key.credential_ref
        );
        let origin = reqwest::Url::parse(endpoint.trim())
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|_| "invalid".into());
        let (event, fingerprint, fields, response) = match result {
            Ok(catalog) => {
                let Some(generation) = generation else {
                    return Err(superseded());
                };
                let models = catalog.models.clone();
                let view_generation = generation.clone();
                slot.entry = Some(Entry {
                    catalog,
                    generation,
                    fetched_at: (self.now)(),
                    credential_expires_at: expires_at,
                });
                slot.rejected = false;
                if let Ok(mut removed) = self.removed_credentials.write()
                    && removed.remove(credential_ref)
                    && let Ok(mut order) = self.removed_order.write()
                {
                    order.retain(|existing| existing != credential_ref);
                }
                (
                    "provider_catalog.chatgpt.live",
                    model_discovery::catalog_fingerprint_live(models.len()),
                    json!({"model_count": models.len()}),
                    Ok(ProviderChatGptCatalogView {
                        models,
                        source: "live".into(),
                        cache_age_sec: Some(0),
                        generation: view_generation,
                        credential_expires_at: expires_at,
                    }),
                )
            }
            Err(error) => {
                let authentication_required = error.kind == ChatGptCatalogErrorKind::Authentication;
                let blocked = error.kind == ChatGptCatalogErrorKind::Blocked;
                if authentication_required || blocked {
                    slot.entry = None;
                    slot.rejected = true;
                    slot.publication = Arc::new(());
                }
                let cached = slot.entry.as_ref();
                let age =
                    cached.map(|entry| (self.now)().saturating_duration_since(entry.fetched_at));
                if let Some(entry) = cached
                    && age.is_some_and(|age| age <= model_discovery::CHATGPT_CATALOG_MAX_STALE)
                {
                    (
                        "provider_catalog.chatgpt.cached",
                        model_discovery::catalog_fingerprint_cached(
                            entry.catalog.models.len(),
                            error.status_code,
                        ),
                        json!({"model_count":entry.catalog.models.len(), "cache_age_sec":age.map(|a|a.as_secs()), "status_code":error.status_code}),
                        Ok(ProviderChatGptCatalogView {
                            models: entry.catalog.models.clone(),
                            source: "cached".into(),
                            cache_age_sec: age.map(|a| a.as_secs()),
                            generation: entry.generation.clone(),
                            credential_expires_at: entry.credential_expires_at,
                        }),
                    )
                } else {
                    let cache_expired = cached.is_some();
                    let summary = if authentication_required {
                        format!(
                            "ChatGPT model catalog refresh requires re-authentication: {}",
                            error.message
                        )
                    } else if let Some(code) = error.status_code {
                        format!(
                            "ChatGPT model catalog refresh failed (HTTP {code}): {}",
                            error.message
                        )
                    } else {
                        format!("ChatGPT model catalog refresh failed: {}", error.message)
                    };
                    // Rejection revokes older requests without rejecting a
                    // future recovery. A transient miss must leave another
                    // in-flight success eligible to publish into this slot.
                    (
                        "provider_catalog.chatgpt.failed",
                        model_discovery::catalog_fingerprint_failed(
                            error.status_code,
                            authentication_required,
                            blocked,
                            cache_expired,
                        ),
                        json!({"status_code":error.status_code,"authentication_required":authentication_required,"blocked":blocked,"cache_expired":cache_expired,"cache_age_sec":age.map(|a|a.as_secs()),"message":summary}),
                        Err(ProviderChatGptCatalogErrorView {
                            blocked,
                            authentication_required,
                            superseded: false,
                            message: error.message,
                            status_code: error.status_code,
                            cache_expired,
                        }),
                    )
                }
            }
        };
        drop(cache);
        let mut fields = fields;
        fields["credential_ref"] = json!(credential_ref);
        fields["endpoint_origin"] = json!(origin);
        fields["latency_ms"] = json!(started.elapsed().as_millis() as u64);
        logger.log_event_on_change(&gate_key, event, &fingerprint, &fields);
        response
    }
}

pub(crate) fn is_trusted_chatgpt_provider(
    security: &ProviderSecurityConfig,
    provider: &ProviderConfig,
) -> bool {
    provider.format == ProviderFormat::OpenAIResponses
        && provider.auth_style != Some(mw_core::config::ProviderAuthStyle::None)
        && matches!(provider.auth, Some(ProviderAuthConfig::OpenAiOAuth { .. }))
        && security.is_trusted_chatgpt_endpoint(&provider.endpoint)
}

fn superseded() -> ProviderChatGptCatalogErrorView {
    ProviderChatGptCatalogErrorView {
        blocked: false,
        authentication_required: false,
        superseded: true,
        message: "Access to this model catalog changed during discovery. Retry the request.".into(),
        status_code: None,
        cache_expired: false,
    }
}
