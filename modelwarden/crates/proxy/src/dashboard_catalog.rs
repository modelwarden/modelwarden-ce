//! Private catalogs retain the authority that admitted their network request.
//! They must never populate the public, model-name-only metadata store.
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use mw_core::config::{
    ModelLimitConfig, ModelWardenConfig, ProviderConfig, ProviderSecurityConfig,
};
use mw_core::types::{ProviderAuthConfig, ProviderFormat};
use serde_json::json;

use crate::model_discovery::{self, ChatGptCatalog, ChatGptCatalogErrorKind};
use crate::provider_auth::{
    OAuthCredentialGeneration, OAuthPublicationGuard, lock_oauth_generations,
};

/// Private callback for the configured health and credential runtimes.
/// The final flag bypasses the healthy window for an explicit refresh. It
/// does not bypass trust, current credential admission or publication checks.
pub(crate) type ProviderChatGptCatalogFn = Arc<
    dyn Fn(
            String,
            String,
            bool,
        ) -> Pin<
            Box<
                dyn Future<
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
    /// Exact private state label: live, window, or cached error fallback.
    /// The healthy window and cached error fallback have different meanings.
    pub(crate) source: String,
    pub(crate) cache_age_sec: Option<u64>,
    admitted_owner: OwnerAdmission,
}

impl ProviderChatGptCatalogView {
    /// The exact authorization that produced or admitted this result.
    /// Consumers carrying its status through another async boundary must
    /// recheck this generation and expiry rather than reread a newer owner.
    pub(crate) fn owner_authority(&self) -> (&OAuthCredentialGeneration, Option<i64>) {
        (
            &self.admitted_owner.generation,
            self.admitted_owner.credential_expires_at,
        )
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
    /// Real upstream challenge or block. This is not a licence status.
    pub(crate) blocked: bool,
    pub(crate) superseded: bool,
    pub(crate) authentication_required: bool,
    pub(crate) message: String,
    pub(crate) status_code: Option<u16>,
    pub(crate) cache_expired: bool,
}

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
    fetched_at: Instant,
}

#[derive(Clone)]
struct OwnerAdmission {
    generation: OAuthCredentialGeneration,
    credential_expires_at: Option<i64>,
}
impl OwnerAdmission {
    fn credential_valid(&self) -> bool {
        self.credential_expires_at
            .is_none_or(|expires| expires > crate::response::current_unix_time())
    }
}

#[derive(Default)]
struct CatalogSlot {
    entry: Option<Entry>,
    admission: Option<OwnerAdmission>,
    rejected: bool,
    publication: Arc<()>,
}
#[derive(Default)]
struct CatalogState {
    entries: HashMap<CatalogKey, CatalogSlot>,
    removed_refs: HashSet<[u8; 32]>,
    saturated: bool,
}
#[cfg_attr(not(test), allow(dead_code))]
const MAX_REMOVED_REFS: usize = 4096;
fn reference_fingerprint(reference: &str) -> [u8; 32] {
    Sha256::digest(reference.as_bytes()).into()
}

#[derive(Clone)]
pub(crate) struct OwnerProbeLease {
    key: CatalogKey,
    publication: Arc<()>,
    // Pure path resolution before a probe; None can never commit authority.
    expected_path: Option<std::path::PathBuf>,
}
#[derive(Clone)]
pub(crate) struct OwnerEvidenceStamp {
    key: CatalogKey,
    publication: Arc<()>,
    generation: OAuthCredentialGeneration,
    credential_expires_at: Option<i64>,
}
#[derive(Clone)]
pub(crate) struct SubscriptionOwnerIdentity {
    key: CatalogKey,
    model: String,
    format: ProviderFormat,
    auth_style: Option<mw_core::config::ProviderAuthStyle>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerProbeOutcome {
    Known,
    Unknown,
    OrdinaryFailure,
    Authentication,
    Blocked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnerDenial {
    Untrusted,
    Rejected,
    Revoked,
    Expired,
    GenerationDenied,
    Busy,
    SaturatedUnproven,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubscriptionFallbackDecision {
    NotSubscription,
    NeverInvalidatedCold,
    CurrentAdmission,
    Denied(OwnerDenial),
}
#[derive(Clone, PartialEq, Eq)]
struct BindingMetadataIdentity {
    endpoint: String,
    model: String,
    format: ProviderFormat,
    auth_style: Option<mw_core::config::ProviderAuthStyle>,
    credential_ref: Option<String>,
}
impl BindingMetadataIdentity {
    fn new(provider: &ProviderConfig) -> Self {
        Self {
            endpoint: provider.endpoint.trim().trim_end_matches('/').into(),
            model: provider.model.trim().into(),
            format: provider.format.clone(),
            auth_style: provider.auth_style.clone(),
            credential_ref: provider
                .auth
                .as_ref()
                .map(|auth| auth.credential_ref().to_owned()),
        }
    }
}
enum MetadataViewIdentity {
    #[cfg_attr(not(test), allow(dead_code))]
    PublicOnly,
    Provider(BindingMetadataIdentity),
}
impl MetadataViewIdentity {
    fn provider(&self) -> Option<&BindingMetadataIdentity> {
        match self {
            Self::PublicOnly => None,
            Self::Provider(binding) => Some(binding),
        }
    }
    fn matches(&self, provider: &ProviderConfig) -> bool {
        self.provider()
            .is_some_and(|binding| *binding == BindingMetadataIdentity::new(provider))
    }
}
#[derive(Clone)]
struct OwnerAdmissionSnapshot {
    publication: Arc<()>,
    admission: OwnerAdmission,
}
pub(crate) struct BindingCatalogMetadata<'a> {
    binding: MetadataViewIdentity,
    current_owner: Option<OwnerAdmissionSnapshot>,
    owner_limit: Option<ModelLimitConfig>,
    fallback: SubscriptionFallbackDecision,
    public_metadata: &'a HashMap<String, ModelLimitConfig>,
}
impl<'a> BindingCatalogMetadata<'a> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn public_only(public_metadata: &'a HashMap<String, ModelLimitConfig>) -> Self {
        Self {
            binding: MetadataViewIdentity::PublicOnly,
            current_owner: None,
            owner_limit: None,
            fallback: SubscriptionFallbackDecision::NotSubscription,
            public_metadata,
        }
    }
    pub(crate) fn public_limits(&self) -> &HashMap<String, ModelLimitConfig> {
        self.public_metadata
    }
    fn current_admission_valid(&self) -> bool {
        self.current_owner
            .as_ref()
            .is_some_and(|owner| owner.admission.credential_valid())
    }
    pub(crate) fn owner_limit_for(&self, provider: &ProviderConfig) -> Option<&ModelLimitConfig> {
        (self.binding.matches(provider) && self.current_admission_valid())
            .then_some(self.owner_limit.as_ref())
            .flatten()
    }
    pub(crate) fn fallback_for(&self, provider: &ProviderConfig) -> SubscriptionFallbackDecision {
        if !self.binding.matches(provider) {
            return SubscriptionFallbackDecision::Denied(OwnerDenial::GenerationDenied);
        }
        if self.fallback == SubscriptionFallbackDecision::CurrentAdmission
            && !self.current_admission_valid()
        {
            return SubscriptionFallbackDecision::Denied(OwnerDenial::Expired);
        }
        self.fallback
    }
    pub(crate) fn allows_synthetic_for_provider(&self, provider: &ProviderConfig) -> bool {
        matches!(
            self.fallback_for(provider),
            SubscriptionFallbackDecision::NeverInvalidatedCold
                | SubscriptionFallbackDecision::CurrentAdmission
        )
    }
    pub(crate) fn allows_synthetic_for(&self, owner: &SubscriptionOwnerIdentity) -> bool {
        let Some(binding) = self.binding.provider() else {
            return false;
        };
        binding.endpoint == owner.key.endpoint
            && binding.credential_ref.as_deref() == Some(owner.key.credential_ref.as_str())
            && binding.model == owner.model
            && binding.format == owner.format
            && binding.auth_style == owner.auth_style
            && (self.fallback == SubscriptionFallbackDecision::NeverInvalidatedCold
                || self.fallback == SubscriptionFallbackDecision::CurrentAdmission
                    && self.current_admission_valid())
    }
    pub(crate) fn authorizes_live_probe(&self, stamp: &OwnerEvidenceStamp) -> bool {
        let (Some(binding), Some(current)) = (self.binding.provider(), self.current_owner.as_ref())
        else {
            return false;
        };
        binding.endpoint == stamp.key.endpoint
            && binding.credential_ref.as_deref() == Some(stamp.key.credential_ref.as_str())
            && self.fallback == SubscriptionFallbackDecision::CurrentAdmission
            && Arc::ptr_eq(&current.publication, &stamp.publication)
            && current
                .admission
                .generation
                .same_generation(&stamp.generation)
            && current.admission.credential_valid()
            && stamp
                .credential_expires_at
                .is_none_or(|expires| expires > crate::response::current_unix_time())
    }
}

macro_rules! opaque_debug {
    ($($type:ident),+ $(,)?) => { $(impl std::fmt::Debug for $type {
        fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str(concat!(stringify!($type),"(..)")) }
    })+ };
}
opaque_debug!(
    OwnerProbeLease,
    OwnerEvidenceStamp,
    SubscriptionOwnerIdentity
);
impl std::fmt::Debug for BindingCatalogMetadata<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BindingCatalogMetadata(..)")
    }
}

pub(crate) struct CatalogStore {
    state: RwLock<CatalogState>,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl Default for CatalogStore {
    fn default() -> Self {
        Self {
            state: RwLock::new(CatalogState::default()),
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

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn remove_credential(&self, credential_ref: &str) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let fingerprint = reference_fingerprint(credential_ref);
        if state.removed_refs.len() < MAX_REMOVED_REFS || state.removed_refs.contains(&fingerprint)
        {
            state.removed_refs.insert(fingerprint);
        } else {
            state.saturated = true;
        }
        for (key, slot) in &mut state.entries {
            if key.credential_ref == credential_ref {
                slot.entry = None;
                slot.admission = None;
                slot.rejected = true;
                slot.publication = Arc::new(());
            }
        }
    }

    pub(crate) fn subscription_owner_identity(
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> Option<SubscriptionOwnerIdentity> {
        if !is_trusted_chatgpt_provider(security, provider) {
            return None;
        }
        let ProviderAuthConfig::OpenAiOAuth { credential_ref } = provider.auth.as_ref()?;
        Some(SubscriptionOwnerIdentity {
            key: CatalogKey::new(&provider.endpoint, credential_ref),
            model: provider.model.trim().into(),
            format: provider.format.clone(),
            auth_style: provider.auth_style.clone(),
        })
    }

    fn begin_probe_for_key(&self, key: CatalogKey) -> OwnerProbeLease {
        let expected_path =
            crate::provider_auth::openai_oauth_credential_path(&key.credential_ref).ok();
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|error| error.into_inner());
        state.entries.retain(|_, slot| {
            slot.rejected
                || slot.entry.is_some()
                || slot.admission.is_some()
                || Arc::strong_count(&slot.publication) > 1
        });
        let publication = state
            .entries
            .entry(key.clone())
            .or_default()
            .publication
            .clone();
        OwnerProbeLease {
            key,
            publication,
            expected_path,
        }
    }

    pub(crate) fn begin_owner_probe(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> Option<OwnerProbeLease> {
        let owner = Self::subscription_owner_identity(security, provider)?;
        Some(self.begin_probe_for_key(owner.key))
    }

    /// The caller owns current config/prepared/admission/fingerprint guards.
    /// The borrowed OAuth guard proves the exact generation without relocking.
    pub(crate) fn commit_current_probe(
        &self,
        lease: &OwnerProbeLease,
        generation: &OAuthCredentialGeneration,
        authority: &OAuthPublicationGuard,
        credential_expires_at: Option<i64>,
        outcome: OwnerProbeOutcome,
    ) -> Option<OwnerEvidenceStamp> {
        if lease
            .expected_path
            .as_deref()
            .is_none_or(|path| !generation.belongs_to_path(path))
            || !authority.validates(generation)
        {
            return None;
        }
        if matches!(outcome, OwnerProbeOutcome::Known)
            && credential_expires_at
                .is_some_and(|expires| expires <= crate::response::current_unix_time())
        {
            return None;
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let slot = state.entries.get_mut(&lease.key)?;
        if !Arc::ptr_eq(&slot.publication, &lease.publication) {
            return None;
        }
        match outcome {
            OwnerProbeOutcome::Known => {
                if slot
                    .admission
                    .as_ref()
                    .is_some_and(|previous| !previous.generation.same_generation(generation))
                {
                    slot.entry = None;
                }
                slot.admission = Some(OwnerAdmission {
                    generation: generation.clone(),
                    credential_expires_at,
                });
                slot.rejected = false;
                let stamp = OwnerEvidenceStamp {
                    key: lease.key.clone(),
                    publication: lease.publication.clone(),
                    generation: generation.clone(),
                    credential_expires_at,
                };
                state
                    .removed_refs
                    .remove(&reference_fingerprint(&lease.key.credential_ref));
                Some(stamp)
            }
            OwnerProbeOutcome::Authentication | OwnerProbeOutcome::Blocked => {
                slot.entry = None;
                slot.admission = None;
                slot.rejected = true;
                slot.publication = Arc::new(());
                None
            }
            OwnerProbeOutcome::Unknown | OwnerProbeOutcome::OrdinaryFailure => None,
        }
    }

    pub(crate) fn binding_metadata<'a>(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
        public_metadata: &'a HashMap<String, ModelLimitConfig>,
    ) -> BindingCatalogMetadata<'a> {
        let binding = BindingMetadataIdentity::new(provider);
        let mut result = BindingCatalogMetadata {
            binding: MetadataViewIdentity::Provider(binding),
            current_owner: None,
            owner_limit: None,
            fallback: SubscriptionFallbackDecision::NotSubscription,
            public_metadata,
        };
        let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = provider.auth.as_ref()
        else {
            return result;
        };
        if provider.format != ProviderFormat::OpenAIResponses
            || provider.auth_style == Some(mw_core::config::ProviderAuthStyle::None)
        {
            return result;
        }
        if !security.is_trusted_chatgpt_endpoint(&provider.endpoint) {
            result.fallback = SubscriptionFallbackDecision::Denied(OwnerDenial::Untrusted);
            return result;
        }
        let Ok(state) = self.state.read() else {
            result.fallback = SubscriptionFallbackDecision::Denied(OwnerDenial::Busy);
            return result;
        };
        let key = CatalogKey::new(&provider.endpoint, credential_ref);
        if state
            .removed_refs
            .contains(&reference_fingerprint(credential_ref))
        {
            result.fallback = SubscriptionFallbackDecision::Denied(OwnerDenial::Revoked);
            return result;
        }
        let slot = state.entries.get(&key);
        if slot.is_some_and(|slot| slot.rejected) {
            result.fallback = SubscriptionFallbackDecision::Denied(OwnerDenial::Rejected);
            return result;
        }
        if let Some(admission) = slot.and_then(|slot| slot.admission.as_ref()) {
            if !admission.credential_valid() {
                result.fallback = SubscriptionFallbackDecision::Denied(OwnerDenial::Expired);
                return result;
            }
            let Some(_authority) =
                lock_oauth_generations(std::slice::from_ref(&admission.generation))
            else {
                result.fallback =
                    SubscriptionFallbackDecision::Denied(if admission.generation.is_superseded() {
                        OwnerDenial::GenerationDenied
                    } else {
                        OwnerDenial::Busy
                    });
                return result;
            };
            let slot = slot.expect("admission belongs to this slot");
            result.current_owner = Some(OwnerAdmissionSnapshot {
                publication: slot.publication.clone(),
                admission: admission.clone(),
            });
            result.fallback = SubscriptionFallbackDecision::CurrentAdmission;
            if let Some(entry) = slot.entry.as_ref().filter(|entry| {
                (self.now)().saturating_duration_since(entry.fetched_at)
                    <= model_discovery::CHATGPT_CATALOG_MAX_STALE
            }) {
                result.owner_limit = entry.catalog.metadata.get(provider.model.trim()).cloned();
            }
        } else {
            result.fallback = if state.saturated {
                SubscriptionFallbackDecision::Denied(OwnerDenial::SaturatedUnproven)
            } else {
                SubscriptionFallbackDecision::NeverInvalidatedCold
            };
        }
        result
    }

    /// Historical test assertions read through the same paired snapshot.
    /// Production callers use binding_metadata and keep identity paired.
    #[cfg(test)]
    pub(crate) fn allows_subscription_fallback(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> bool {
        let public = HashMap::new();
        let view = self.binding_metadata(security, provider, &public);
        Self::subscription_owner_identity(security, provider)
            .is_some_and(|owner| view.allows_synthetic_for(&owner))
    }
    #[cfg(test)]
    pub(crate) fn metadata(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> Option<ModelLimitConfig> {
        let public = HashMap::new();
        self.binding_metadata(security, provider, &public)
            .owner_limit_for(provider)
            .cloned()
    }

    /// Read-only test copy of evidence from a real guarded owner publication.
    #[cfg(test)]
    pub(crate) fn current_evidence_for_test(
        &self,
        security: &ProviderSecurityConfig,
        provider: &ProviderConfig,
    ) -> Option<OwnerEvidenceStamp> {
        let public = HashMap::new();
        let view = self.binding_metadata(security, provider, &public);
        view.owner_limit_for(provider)?;
        let current = view.current_owner.as_ref()?;
        let owner = Self::subscription_owner_identity(security, provider)?;
        let stamp = OwnerEvidenceStamp {
            key: owner.key,
            publication: current.publication.clone(),
            generation: current.admission.generation.clone(),
            credential_expires_at: current.admission.credential_expires_at,
        };
        view.authorizes_live_probe(&stamp).then_some(stamp)
    }
    #[cfg(test)]
    pub(crate) fn removal_state_for_test(&self) -> (usize, bool) {
        let state = self.state.read().unwrap_or_else(|error| error.into_inner());
        (state.removed_refs.len(), state.saturated)
    }

    pub(crate) fn callback(
        self: &Arc<Self>,
        config: Arc<tokio::sync::RwLock<ModelWardenConfig>>,
        logger: Arc<mw_core::ComponentLogger>,
    ) -> ProviderChatGptCatalogFn {
        let store = self.clone();
        let client = model_discovery::discovery_http_client();
        Arc::new(move |endpoint, credential_ref, force_live| {
            let (store, config, logger, client) = (
                store.clone(),
                config.clone(),
                logger.clone(),
                client.clone(),
            );
            Box::pin(async move {
                store
                    .fetch(
                        &client,
                        &config,
                        &logger,
                        &endpoint,
                        &credential_ref,
                        force_live,
                    )
                    .await
            })
        })
    }

    async fn fetch(
        &self,
        client: &reqwest::Client,
        config: &tokio::sync::RwLock<ModelWardenConfig>,
        logger: &mw_core::ComponentLogger,
        endpoint: &str,
        credential_ref: &str,
        force_live: bool,
    ) -> Result<ProviderChatGptCatalogView, ProviderChatGptCatalogErrorView> {
        let started = Instant::now();
        let key = CatalogKey::new(endpoint, credential_ref);
        let security = config.read().await.provider_security.clone();
        if !security.is_trusted_chatgpt_endpoint(endpoint) {
            return Err(superseded());
        }
        let publication = self.begin_probe_for_key(key.clone()).publication;
        let mut generation = None;
        // Even a serve-window hit must admit the current credential. This can
        // refresh an expiring token, but never sends a catalog GET on a hit.
        let admitted = model_discovery::chatgpt_catalog_credential(
            client,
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
            let cache = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = cache.entries.get(&key)
                && let (Some(entry), Some(admission)) =
                    (slot.entry.as_ref(), slot.admission.as_ref())
                && !slot.rejected
                && !force_live
                && generation
                    .as_ref()
                    .is_some_and(|g| g.same_generation(&admission.generation))
                && admission.credential_valid()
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
                    admitted_owner: admission.clone(),
                });
            }
        }
        let result = match admitted {
            Ok(_) => {
                model_discovery::fetch_chatgpt_catalog_observed(
                    client,
                    endpoint,
                    credential_ref,
                    &security,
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
        let mut cache = self.state.write().unwrap_or_else(|e| e.into_inner());
        let Some(slot) = cache.entries.get_mut(&key) else {
            return Err(superseded());
        };
        if !Arc::ptr_eq(&slot.publication, &publication) {
            return Err(superseded());
        }
        if slot.admission.as_ref().is_some_and(|admission| {
            !generation
                .as_ref()
                .is_some_and(|g| g.same_generation(&admission.generation))
                || !admission.credential_valid()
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
        let successful_publication = result.is_ok();
        let (event, fingerprint, fields, response) = match result {
            Ok(catalog) => {
                let Some(generation) = generation else {
                    return Err(superseded());
                };
                let models = catalog.models.clone();
                let admitted_owner = OwnerAdmission {
                    generation,
                    credential_expires_at: expires_at,
                };
                slot.admission = Some(admitted_owner.clone());
                slot.entry = Some(Entry {
                    catalog,
                    fetched_at: (self.now)(),
                });
                slot.rejected = false;
                (
                    "provider_catalog.chatgpt.live",
                    model_discovery::catalog_fingerprint_live(models.len()),
                    json!({"model_count": models.len()}),
                    Ok(ProviderChatGptCatalogView {
                        models,
                        source: "live".into(),
                        cache_age_sec: Some(0),
                        admitted_owner,
                    }),
                )
            }
            Err(error) => {
                let authentication_required = error.kind == ChatGptCatalogErrorKind::Authentication;
                let blocked = error.kind == ChatGptCatalogErrorKind::Blocked;
                if authentication_required || blocked {
                    slot.entry = None;
                    slot.admission = None;
                    slot.rejected = true;
                    slot.publication = Arc::new(());
                }
                let cached = slot.entry.as_ref();
                let age =
                    cached.map(|entry| (self.now)().saturating_duration_since(entry.fetched_at));
                if let Some(entry) = cached
                    && let Some(admitted_owner) = slot.admission.as_ref()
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
                            admitted_owner: admitted_owner.clone(),
                        }),
                    )
                } else {
                    let cache_expired = cached.is_some();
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
                        json!({"status_code":error.status_code,"authentication_required":authentication_required,"blocked":blocked,"cache_expired":cache_expired,"cache_age_sec":age.map(|a|a.as_secs())}),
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
        if successful_publication {
            cache
                .removed_refs
                .remove(&reference_fingerprint(credential_ref));
        }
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
