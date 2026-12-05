use std::collections::{BTreeMap, HashMap, HashSet};

use mw_core::config::{
    ModelLimitConfig, ModelWardenConfig, ProviderConfig, ProviderSecurityConfig,
};
use mw_core::provider_credentials::PreparedProviderCredentials;
use mw_core::thinking::{ThinkingLevel, ThinkingVocabulary};
use mw_core::types::{
    DiscoveryObservationStatus, ProviderAuthConfig, ProviderFormat, RouteProviderDiscoverySnapshot,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

// Sealed selected-binding foundation. These records never deserialize authority
// or expose unfiltered metadata. Runtime consumers are migrated in the next layer.
#[derive(Clone)]
enum BindingAdmission {
    Prepared(Arc<PreparedProviderCredentials>),
    MetadataOnly,
}
#[derive(Clone)]
struct BindingDeclaration {
    capabilities: Option<Value>,
    context_window: Option<u64>,
    from_catalog: bool,
    thinking: Option<mw_core::thinking::ThinkingProfile>,
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum SelectedMetadata {
    Invalid,
    Valid {
        source_key: Option<DiscoverySourceKey>,
        provider: ProviderConfig,
        configured_model: Option<String>,
        declaration: BindingDeclaration,
        fact_identity: Option<mw_core::model_facts::BindingIdentity>,
        subscription_owner: Option<crate::dashboard_catalog::SubscriptionOwnerIdentity>,
    },
}
#[derive(Clone)]
struct SelectedDiscoveryBinding {
    route_key: String,
    provider_ref: String,
    priority: u32,
    metadata: SelectedMetadata,
    admission: BindingAdmission,
    fingerprint: String,
}
#[derive(Clone)]
struct SelectedDiscoverySources {
    fingerprint: String,
    admission: BindingAdmission,
    bindings: BTreeMap<String, SelectedDiscoveryBinding>,
    sources: HashMap<DiscoverySourceKey, ProviderConfig>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceObservationOrigin {
    CurrentProbe,
    BackoffReuse,
    RetainedRejection,
}
#[cfg(test)]
mod provenance_negative_tests {
    include!("model_discovery_provenance_negative_tests.rs");
}

#[derive(Clone)]
struct SourceProbeObservation {
    observation: ProviderObservation,
    producer_origin: SourceProducerOrigin,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceProducerOrigin {
    NonFact,
    OrdinaryProviderReport,
    PrivateSubscriptionPicker,
}
impl SourceProbeObservation {
    fn non_fact(observation: ProviderObservation) -> Self {
        Self {
            observation,
            producer_origin: SourceProducerOrigin::NonFact,
        }
    }
}
#[derive(Clone)]
struct SourceObservationRecord {
    observation: ProviderObservation,
    origin: SourceObservationOrigin,
    producer_origin: SourceProducerOrigin,
    owner_evidence: Arc<std::sync::OnceLock<crate::dashboard_catalog::OwnerEvidenceStamp>>,
}
#[derive(Clone)]
struct GenerationBoundObservations {
    fingerprint: String,
    generation: Arc<PreparedProviderCredentials>,
    by_source: HashMap<DiscoverySourceKey, SourceObservationRecord>,
    oauth_generations: HashMap<DiscoverySourceKey, crate::provider_auth::OAuthCredentialGeneration>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProjectionIdentityError {
    PreparedGenerationMismatch,
    FingerprintMismatch,
    InvalidMetadata,
    PersistedIdentityMismatch,
    PersistedModelMismatch,
    PersistedFactIneligible,
    PersistedSubscriptionOwner,
    UnknownSource,
    #[cfg(test)]
    FixtureRouteMismatch,
    #[cfg(test)]
    FixtureSourceConflict,
    #[cfg(test)]
    FixtureOAuthAuthority,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProjectionBasis {
    CurrentProbe,
    BackoffProbe,
    DeclarationSeed,
    PersistedFact,
}
struct BindingCatalogProjection<'a> {
    binding: &'a SelectedDiscoveryBinding,
    observation: Option<&'a SourceObservationRecord>,
    selected_models: Vec<ModelLimitConfig>,
    basis: ProjectionBasis,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingComponentKind {
    DeclarationOnly,
    ProbeWithDeclaration,
    PersistedWithDeclaration,
    SyntheticWithDeclaration,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateContextOrigin {
    Declaration,
    LiveProbe,
    PersistedFact,
    SyntheticSubscription,
}
#[derive(Clone)]
struct ComponentOutputs {
    user_advertisement: Option<ModelLimitConfig>,
    intersection_advertisement: Option<ModelLimitConfig>,
    snapshot: RouteProviderDiscoverySnapshot,
    context_origin: Option<PrivateContextOrigin>,
}

impl ComponentOutputs {
    fn advertisement(&self, vocabulary: ThinkingVocabulary) -> Option<ModelLimitConfig> {
        match vocabulary {
            ThinkingVocabulary::UserVocabulary => self.user_advertisement.clone(),
            ThinkingVocabulary::Intersection => self.intersection_advertisement.clone(),
        }
    }

    fn has_advertisement(&self) -> bool {
        self.user_advertisement.is_some() || self.intersection_advertisement.is_some()
    }
}
#[derive(Clone)]
struct BindingProjectionComponents {
    // Retain the actual independent declaration, not just a flattened result:
    // an owner catalog upgrade/denial must preserve field-level precedence.
    binding: SelectedDiscoveryBinding,
    declaration: Option<ComponentOutputs>,
    probe: Option<ComponentOutputs>,
    producer_origin: SourceProducerOrigin,
    persisted: Option<ComponentOutputs>,
    synthetic: Option<ComponentOutputs>,
    owner_evidence: Option<crate::dashboard_catalog::OwnerEvidenceStamp>,
    empty_snapshot: RouteProviderDiscoverySnapshot,
}
#[derive(Clone)]
pub struct RouteDiscoveryLimit {
    components: Arc<BindingProjectionComponents>,
}
#[derive(Clone)]
pub struct SelectedBindingSnapshot {
    components: Arc<BindingProjectionComponents>,
}
pub(crate) struct AuthorizedBindingSnapshot {
    row: RouteProviderDiscoverySnapshot,
    context: Option<(u64, PrivateContextOrigin)>,
    output: Option<u64>,
}
impl AuthorizedBindingSnapshot {
    pub(crate) fn row(&self) -> &RouteProviderDiscoverySnapshot {
        &self.row
    }
    pub(crate) fn context(&self) -> Option<(u64, PrivateContextOrigin)> {
        self.context
    }
    pub(crate) fn output(&self) -> Option<u64> {
        self.output
    }
    /// One-way terminal data projection after all typed context/output decisions.
    pub(crate) fn into_row(self) -> RouteProviderDiscoverySnapshot {
        self.row
    }
}
impl std::fmt::Debug for RouteDiscoveryLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteDiscoveryLimit(..)")
    }
}
impl std::fmt::Debug for SelectedBindingSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SelectedBindingSnapshot(..)")
    }
}
struct SelectedRouteComputation {
    limits: HashMap<String, RouteDiscoveryLimit>,
    snapshots: HashMap<String, SelectedBindingSnapshot>,
    refreshed_routes: HashSet<String>,
    failed_declarations: HashSet<String>,
}

fn selected_source_observation<'a>(
    binding: &'a SelectedDiscoveryBinding,
    observations: &'a GenerationBoundObservations,
) -> Result<Option<&'a SourceObservationRecord>, ProjectionIdentityError> {
    let BindingAdmission::Prepared(generation) = &binding.admission else {
        return Err(ProjectionIdentityError::PreparedGenerationMismatch);
    };
    if !Arc::ptr_eq(generation, &observations.generation) {
        return Err(ProjectionIdentityError::PreparedGenerationMismatch);
    }
    if binding.fingerprint != observations.fingerprint {
        return Err(ProjectionIdentityError::FingerprintMismatch);
    }
    let SelectedMetadata::Valid { source_key, .. } = &binding.metadata else {
        return Err(ProjectionIdentityError::InvalidMetadata);
    };
    Ok(source_key
        .as_ref()
        .and_then(|key| observations.by_source.get(key)))
}

fn bind_selected_observations(
    selected: &SelectedDiscoverySources,
    by_source: HashMap<DiscoverySourceKey, SourceObservationRecord>,
    oauth_generations: HashMap<DiscoverySourceKey, crate::provider_auth::OAuthCredentialGeneration>,
) -> Result<GenerationBoundObservations, ProjectionIdentityError> {
    let BindingAdmission::Prepared(generation) = &selected.admission else {
        return Err(ProjectionIdentityError::PreparedGenerationMismatch);
    };
    if by_source
        .keys()
        .chain(oauth_generations.keys())
        .any(|key| !selected.sources.contains_key(key))
    {
        return Err(ProjectionIdentityError::UnknownSource);
    }
    Ok(GenerationBoundObservations {
        fingerprint: selected.fingerprint.clone(),
        generation: generation.clone(),
        by_source,
        oauth_generations,
    })
}

/// Resolve only this route's actual raw first binding. This metadata path
/// performs no credential-source lookup and returns no credential bytes/paths.
pub(crate) fn first_generation_metadata(
    config: &ModelWardenConfig,
    route_key: &str,
) -> Option<ProviderConfig> {
    let first = config.route.get(route_key)?.first()?;
    let mut metadata = config.resolve_provider_metadata(first).ok()?;
    metadata.api_key.clear();
    metadata.api_keys.clear();
    metadata.api_key_ref = None;
    Some(metadata)
}

fn build_selected_source_registry(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
) -> SelectedDiscoverySources {
    build_selected_registry(config, BindingAdmission::Prepared(credentials))
}
fn build_selected_seed_registry(config: &ModelWardenConfig) -> SelectedDiscoverySources {
    build_selected_registry(config, BindingAdmission::MetadataOnly)
}
fn build_selected_registry(
    config: &ModelWardenConfig,
    admission: BindingAdmission,
) -> SelectedDiscoverySources {
    let fingerprint = discovery_identity_fingerprint(config);
    let mut selected = SelectedDiscoverySources {
        fingerprint: fingerprint.clone(),
        admission: admission.clone(),
        bindings: BTreeMap::new(),
        sources: HashMap::new(),
    };
    let mut route_keys = config.route.keys().collect::<Vec<_>>();
    route_keys.sort();
    for route_key in route_keys {
        let Some(provider) = config.route[route_key].first() else {
            continue;
        };
        let provider_ref = provider
            .provider_ref
            .clone()
            .unwrap_or_else(|| provider.name.clone());
        // Metadata validation is independent from a temporarily unavailable secret.
        let metadata = match first_generation_metadata(config, route_key) {
            None => SelectedMetadata::Invalid,
            Some(metadata) => {
                let source_key = match &admission {
                    BindingAdmission::Prepared(credentials) => {
                        crate::route::resolve_provider_config_with_credentials(
                            config,
                            credentials,
                            provider,
                        )
                        .ok()
                        .map(|resolved| {
                            let key = discovery_source_key(config, &resolved);
                            selected.sources.entry(key.clone()).or_insert(resolved);
                            key
                        })
                    }
                    BindingAdmission::MetadataOnly => None,
                };
                let declared = provider
                    .provider_ref
                    .as_deref()
                    .and_then(|reference| config.provider_models.get(reference));
                let models_dev_provider = provider
                    .models_dev_provider
                    .as_deref()
                    .or(metadata.models_dev_provider.as_deref());
                let fact_identity = mw_core::model_facts::BindingIdentity::for_endpoint(
                    &provider_ref,
                    &metadata.endpoint,
                    models_dev_provider,
                );
                let subscription_owner =
                    crate::dashboard_catalog::CatalogStore::subscription_owner_identity(
                        &config.provider_security,
                        &metadata,
                    );
                SelectedMetadata::Valid {
                    source_key,
                    provider: {
                        let mut safe = metadata.clone();
                        safe.api_key.clear();
                        safe.api_keys.clear();
                        safe.api_key_ref = None;
                        safe
                    },
                    configured_model: (!metadata.model.is_empty()).then(|| metadata.model.clone()),
                    declaration: BindingDeclaration {
                        capabilities: declared
                            .and_then(|model| model.capabilities.as_ref())
                            .and_then(|caps| serde_json::to_value(caps).ok()),
                        context_window: declared.and_then(|model| model.context_window),
                        from_catalog: declared.is_some_and(|model| model.catalog_filled),
                        thinking: provider
                            .thinking
                            .as_ref()
                            .and_then(|thinking| thinking.to_profile().ok()),
                    },
                    fact_identity,
                    subscription_owner,
                }
            }
        };
        selected.bindings.insert(
            route_key.clone(),
            SelectedDiscoveryBinding {
                route_key: route_key.clone(),
                provider_ref,
                priority: provider.priority,
                metadata,
                admission: admission.clone(),
                fingerprint: fingerprint.clone(),
            },
        );
    }
    selected
}

/// Conservative admission/compaction window used only while an authenticated
/// ChatGPT catalog has not supplied a positive context window yet. Every
/// current Codex subscription model is larger than this floor; choosing the
/// floor makes a temporary discovery outage compact early instead of letting
/// an unbounded request reach ChatGPT and fail hard. A live authenticated
/// catalog value always replaces it.
pub(crate) const CHATGPT_UNDISCOVERED_CONTEXT_WINDOW: u64 = 128_000;

#[derive(Debug, Clone, Default)]
pub struct DiscoveryRun {
    pub limits: HashMap<String, RouteDiscoveryLimit>,
    pub refreshed_routes: HashSet<String>,
    pub snapshots: HashMap<String, SelectedBindingSnapshot>,
    pub fingerprint: String,
}

/// Internal discovery result paired with the exact immutable credential
/// generation used by every source probe in this pass. The public
/// [`DiscoveryRun`] keeps authority opaque until a paired current view is supplied.
#[derive(Clone)]
pub(crate) struct CredentialedDiscoveryRun {
    pub(crate) run: DiscoveryRun,
    pub(crate) generation: Arc<PreparedProviderCredentials>,
    selected: SelectedDiscoverySources,
    observations: GenerationBoundObservations,
    pending_owner_probes:
        HashMap<DiscoverySourceKey, (crate::dashboard_catalog::OwnerProbeLease, Option<i64>)>,
}

impl std::fmt::Debug for CredentialedDiscoveryRun {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialedDiscoveryRun")
            .field("run", &self.run)
            .field("generation", &self.generation)
            .field("oauth_sources", &self.observations.oauth_generations.len())
            .finish_non_exhaustive()
    }
}

impl CredentialedDiscoveryRun {
    #[cfg(test)]
    pub(crate) fn evidence_state_for_test(&self, route: &str) -> Option<(bool, bool)> {
        let binding = self.selected.bindings.get(route)?;
        let record = selected_source_observation(binding, &self.observations).ok()??;
        Some((
            record.origin == SourceObservationOrigin::CurrentProbe,
            record.owner_evidence.get().is_some(),
        ))
    }
    #[cfg(test)]
    pub(crate) fn shares_evidence_cell_for_test(&self, other: &Self, route: &str) -> bool {
        let records = (|| {
            let left =
                selected_source_observation(self.selected.bindings.get(route)?, &self.observations)
                    .ok()??;
            let right = selected_source_observation(
                other.selected.bindings.get(route)?,
                &other.observations,
            )
            .ok()??;
            Some((left, right))
        })();
        records
            .is_some_and(|(left, right)| Arc::ptr_eq(&left.owner_evidence, &right.owner_evidence))
    }
    #[cfg(test)]
    pub(crate) fn provenance_for_test(&self, route: &str) -> Option<(&'static str, &'static str)> {
        let binding = self.selected.bindings.get(route)?;
        let record = selected_source_observation(binding, &self.observations).ok()??;
        let lifecycle = match record.origin {
            SourceObservationOrigin::CurrentProbe => "current_probe",
            SourceObservationOrigin::BackoffReuse => "backoff_reuse",
            SourceObservationOrigin::RetainedRejection => "retained_rejection",
        };
        let producer = match record.producer_origin {
            SourceProducerOrigin::NonFact => "non_fact",
            SourceProducerOrigin::OrdinaryProviderReport => "ordinary_provider_report",
            SourceProducerOrigin::PrivateSubscriptionPicker => "private_subscription_picker",
        };
        Some((lifecycle, producer))
    }

    pub(crate) fn finalize_owner_evidence(
        &mut self,
        config: &ModelWardenConfig,
        catalogs: &crate::dashboard_catalog::CatalogStore,
        authority: &crate::provider_auth::OAuthPublicationGuard,
    ) -> Result<(), ProjectionIdentityError> {
        if self.run.fingerprint != discovery_identity_fingerprint(config) {
            return Err(ProjectionIdentityError::FingerprintMismatch);
        }
        for (key, (lease, expiry)) in &self.pending_owner_probes {
            let (Some(record), Some(generation)) = (
                self.observations.by_source.get(key),
                self.observations.oauth_generations.get(key),
            ) else {
                continue;
            };
            if record.origin != SourceObservationOrigin::CurrentProbe {
                continue;
            }
            let outcome = match record.observation {
                ProviderObservation::Known(_) => crate::dashboard_catalog::OwnerProbeOutcome::Known,
                ProviderObservation::Unknown => {
                    crate::dashboard_catalog::OwnerProbeOutcome::Unknown
                }
                ProviderObservation::Failed => {
                    crate::dashboard_catalog::OwnerProbeOutcome::OrdinaryFailure
                }
                ProviderObservation::AccessDenied => {
                    crate::dashboard_catalog::OwnerProbeOutcome::Authentication
                }
                ProviderObservation::Blocked => {
                    crate::dashboard_catalog::OwnerProbeOutcome::Blocked
                }
            };
            if let Some(stamp) =
                catalogs.commit_current_probe(lease, generation, authority, *expiry, outcome)
            {
                let _ = record.owner_evidence.set(stamp);
            }
        }
        let computed =
            compute_selected_route_limits(config, &self.selected, &self.observations, false)?;
        self.run.limits = computed.limits;
        self.run.snapshots = computed.snapshots;
        self.run.refreshed_routes = computed.refreshed_routes;
        Ok(())
    }

    pub(crate) fn lock_oauth_generations(
        &self,
    ) -> Option<crate::provider_auth::OAuthPublicationGuard> {
        crate::provider_auth::lock_oauth_generations(
            &self
                .observations
                .oauth_generations
                .values()
                .cloned()
                .collect::<Vec<_>>(),
        )
    }

    /// Provider-reported facts from this pass's `Known` observations (C5).
    /// Only the binding whose model was actually probed is persisted, so a
    /// source shared by several bindings cannot lend one model's report to
    /// another. Wildcard routes are skipped: one probe cannot name their
    /// models. Operator declarations are deliberately NOT merged here; they
    /// are re-applied when the facts are read, so a later operator change wins.
    pub(crate) fn known_model_facts(
        &self,
        _config: &ModelWardenConfig,
    ) -> Vec<mw_core::model_facts::LoadedFact> {
        let mut source_models: HashMap<&DiscoverySourceKey, &str> = HashMap::new();
        for binding in self.selected.bindings.values() {
            if let SelectedMetadata::Valid {
                source_key: Some(key),
                configured_model: Some(model),
                ..
            } = &binding.metadata
            {
                source_models.entry(key).or_insert(model);
            }
        }
        let mut out = Vec::new();
        for binding in self.selected.bindings.values() {
            let SelectedMetadata::Valid {
                source_key: Some(key),
                configured_model: Some(model),
                fact_identity: Some(identity),
                ..
            } = &binding.metadata
            else {
                continue;
            };
            let Some(record) = self.observations.by_source.get(key) else {
                continue;
            };
            if record.origin != SourceObservationOrigin::CurrentProbe
                || record.producer_origin != SourceProducerOrigin::OrdinaryProviderReport
            {
                continue;
            }
            if matches!(
                &binding.metadata,
                SelectedMetadata::Valid {
                    subscription_owner: Some(_),
                    ..
                }
            ) {
                continue;
            }
            let ProviderObservation::Known(raw) = &record.observation else {
                continue;
            };
            let model = model.as_str();
            if model.is_empty() {
                continue;
            }
            if binding.route_key.contains('*') || source_models.get(key).copied() != Some(model) {
                continue;
            }
            // A single-model observation carries its own numbers. A catalog
            // observation (zero context and output, models keyed by id) lends
            // only THIS binding's entry, picked by the same exact matcher the
            // snapshot path uses (`catalog_entry_for_model`). Its numbers,
            // thinking levels and capabilities come from that entry alone.
            let (context, output, entry_variants, capabilities) =
                if raw.context > 0 || raw.output > 0 {
                    (
                        raw.context,
                        raw.output,
                        raw.variants.clone(),
                        raw.capabilities.clone(),
                    )
                } else {
                    let Some(entry) = raw
                        .variants
                        .as_ref()
                        .and_then(Value::as_object)
                        .and_then(|catalog| catalog_entry_for_model(catalog, model))
                    else {
                        continue;
                    };
                    (
                        entry.context,
                        entry.output,
                        entry.variants,
                        entry.capabilities,
                    )
                };
            if context == 0 && output == 0 {
                continue;
            }

            let levels = entry_variants
                .as_ref()
                .and_then(Value::as_object)
                .map(|variants| {
                    let mut levels: std::collections::BTreeMap<ThinkingLevel, String> =
                        std::collections::BTreeMap::new();
                    for (name, settings) in variants {
                        let Some(level) = ThinkingLevel::parse(name) else {
                            continue;
                        };
                        let wire = settings
                            .get("reasoningEffort")
                            .or_else(|| settings.get("reasoning_effort"))
                            .and_then(Value::as_str)
                            .unwrap_or(name);
                        levels.entry(level).or_insert_with(|| wire.to_string());
                    }
                    levels
                        .into_iter()
                        .map(|(level, wire)| mw_core::model_facts::PersistedLevel {
                            level: level.as_str().to_string(),
                            wire: Some(wire),
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            out.push(mw_core::model_facts::LoadedFact {
                identity: identity.clone(),
                model: model.to_string(),
                fact: mw_core::model_facts::ModelFact {
                    observed_at: mw_core::model_facts::observed_at_now(),
                    source: mw_core::model_facts::ORDINARY_PROVIDER_API_SOURCE.into(),
                    levels,
                    context: (context > 0).then_some(context),
                    output: (output > 0).then_some(output),
                    capabilities: capabilities.filter(Value::is_object),
                },
            });
        }
        out
    }
}

impl CredentialedDiscoveryRun {
    /// Busy/superseded generations change only the temporary read projection.
    /// Stored evidence survives contention and may recover on a later read.
    pub(crate) fn current_projection(
        &self,
        config: &ModelWardenConfig,
    ) -> (
        Option<DiscoveryRun>,
        Vec<crate::provider_auth::OAuthPublicationGuard>,
    ) {
        let mut guards = Vec::new();
        let mut admitted: Vec<&crate::provider_auth::OAuthCredentialGeneration> = Vec::new();
        let mut rejected = HashSet::new();
        for (key, generation) in &self.observations.oauth_generations {
            if admitted
                .iter()
                .any(|previous| previous.same_generation(generation))
            {
                continue;
            }
            match crate::provider_auth::lock_oauth_generations(std::slice::from_ref(generation)) {
                Some(guard) => {
                    guards.push(guard);
                    admitted.push(generation);
                }
                None => {
                    rejected.insert(key.clone());
                }
            }
        }
        if rejected.is_empty() {
            return (None, guards);
        }
        // Every source using the same rejected generation must be filtered,
        // including a second selected route whose owner was deduplicated above.
        let rejected_generations = rejected
            .iter()
            .map(|key| self.observations.oauth_generations[key].clone())
            .collect::<Vec<_>>();
        for (key, generation) in &self.observations.oauth_generations {
            if rejected_generations
                .iter()
                .any(|denied| denied.same_generation(generation))
            {
                rejected.insert(key.clone());
            }
        }
        let affected = self
            .selected
            .bindings
            .iter()
            .filter_map(|(route, binding)| match &binding.metadata {
                SelectedMetadata::Valid {
                    source_key: Some(key),
                    ..
                } if rejected.contains(key) => Some(route.clone()),
                _ => None,
            })
            .collect::<HashSet<_>>();
        let mut observations = self.observations.clone();
        for key in rejected {
            let producer_origin = observations
                .by_source
                .get(&key)
                .map(|record| record.producer_origin)
                .unwrap_or(SourceProducerOrigin::NonFact);
            let observation = if observations.oauth_generations[&key].is_superseded() {
                ProviderObservation::AccessDenied
            } else {
                ProviderObservation::Failed
            };
            observations.by_source.insert(
                key,
                SourceObservationRecord {
                    observation,
                    origin: SourceObservationOrigin::RetainedRejection,
                    producer_origin,
                    owner_evidence: Arc::new(std::sync::OnceLock::new()),
                },
            );
        }
        let Ok(mut selected) =
            compute_selected_route_limits(config, &self.selected, &observations, false)
        else {
            return (None, guards);
        };
        selected.limits.retain(|route, _| affected.contains(route));
        selected
            .snapshots
            .retain(|route, _| affected.contains(route));
        (
            Some(DiscoveryRun {
                limits: selected.limits,
                snapshots: selected.snapshots,
                refreshed_routes: affected,
                fingerprint: self.run.fingerprint.clone(),
            }),
            guards,
        )
    }
}

const DISCOVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const DISCOVERY_CONCURRENCY: usize = 8;
pub const CHATGPT_CATALOG_MAX_STALE: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);
/// How long a cached catalog may be served WITHOUT a live fetch (the
/// provider-health probe calls the catalog every 30 s; serving from the
/// window cuts outbound chatgpt.com calls from ~120/h to ~1/h per
/// credential). Beyond this window the next call goes live again; past
/// [`CHATGPT_CATALOG_MAX_STALE`] the entry is no longer even an error
/// fallback.
pub const CHATGPT_CATALOG_SERVE_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(60 * 60);
const MODEL_CATALOG_CLIENT_VERSION: &str = "1.0.0";

/// Base exponential backoff for a source whose catalog probe keeps failing.
/// A Cloudflare/403-challenged catalog must not be hammered every poll cycle
/// (escalation risk), so failed sources back off at `10s × 2^failures`,
/// capped at one hour.
const BACKOFF_BASE: std::time::Duration = std::time::Duration::from_secs(10);
const BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const BACKOFF_JITTER_FRACTION: f64 = 0.2;

/// Exponential backoff entry for one discovery source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackoffEntry {
    /// Consecutive failed probes since the last success (saturating).
    pub failures: u32,
    /// Earliest wall-clock instant the source may be probed again.
    /// `None` = never populated (due immediately).
    pub next_due: Option<std::time::Instant>,
}

/// Per-source discovery poll scheduler, owned by the poll loop task.
///
/// One instance lives across the whole `loop` in `server.rs` (single owner —
/// no cross-task shared state). It decides per pass which sources are DUE
/// (probe) vs SKIPPED (in backoff), seeds SKIPPED sources with their cached
/// last-good `Known` observation so route aggregates stay byte-stable between
/// passes, and is wiped wholesale when `discovery_identity_fingerprint`
/// changes (config identity moved — cached observations are stale).
pub struct DiscoveryScheduler {
    backoff: HashMap<DiscoverySourceKey, BackoffEntry>,
    last_good: HashMap<DiscoverySourceKey, SourceObservationRecord>,
    // An access rejection invalidates cached metadata until a successful
    // probe. Retain it through backoff so publication also removes old limits.
    access_denied: HashMap<DiscoverySourceKey, SourceProbeObservation>,
    oauth_generations: HashMap<DiscoverySourceKey, crate::provider_auth::OAuthCredentialGeneration>,
    last_fingerprint: Option<String>,
    last_generation: Option<Arc<PreparedProviderCredentials>>,
    now_fn: std::sync::Arc<dyn Fn() -> std::time::Instant + Send + Sync>,
}

impl std::fmt::Debug for DiscoveryScheduler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiscoveryScheduler")
            .field("backoff", &self.backoff)
            .field("last_good_sources", &self.last_good.len())
            .field("access_denied", &self.access_denied.len())
            .field("last_fingerprint", &self.last_fingerprint)
            .field("has_credential_generation", &self.last_generation.is_some())
            .finish_non_exhaustive()
    }
}

impl DiscoveryScheduler {
    #[cfg(test)]
    fn test_generation(&self, config: &ModelWardenConfig) -> Arc<PreparedProviderCredentials> {
        if self.last_fingerprint.as_deref() == Some(discovery_identity_fingerprint(config).as_str())
            && let Some(generation) = &self.last_generation
        {
            return generation.clone();
        }
        Arc::new(PreparedProviderCredentials::prepare_sync(config).expect("fixture credentials"))
    }

    pub fn new() -> Self {
        Self {
            backoff: HashMap::new(),
            last_good: HashMap::new(),
            access_denied: HashMap::new(),
            oauth_generations: HashMap::new(),
            last_fingerprint: None,
            last_generation: None,
            now_fn: std::sync::Arc::new(std::time::Instant::now),
        }
    }

    /// Test-only: inject a deterministic clock so due/skip decisions can be
    /// advanced without sleeping. Production paths use [`DiscoveryScheduler::new`].
    #[cfg(test)]
    pub(crate) fn with_clock(
        now_fn: std::sync::Arc<dyn Fn() -> std::time::Instant + Send + Sync>,
    ) -> Self {
        Self {
            backoff: HashMap::new(),
            last_good: HashMap::new(),
            access_denied: HashMap::new(),
            oauth_generations: HashMap::new(),
            last_fingerprint: None,
            last_generation: None,
            now_fn,
        }
    }

    /// Forgets all backoff state and cached observations. Called when the
    /// config identity fingerprint changes between passes: per-source state is
    /// only meaningful for the config that produced it.
    fn reset(&mut self) {
        self.backoff.clear();
        self.last_good.clear();
        self.access_denied.clear();
        self.oauth_generations.clear();
        self.last_fingerprint = None;
        self.last_generation = None;
    }
}

impl Default for DiscoveryScheduler {
    fn default() -> Self {
        Self::new()
    }
}

/// Jitter bounds for the backoff delay of a source with `failures` consecutive
/// failures: `(0.8 × dur, 1.2 × dur)` where `dur = min(10s × 2^failures, 1h)`.
/// Saturating math; the cap keeps the bounds stable for arbitrarily large
/// failure counts.
fn next_delay(failures: u32) -> (std::time::Duration, std::time::Duration) {
    // Clamp the shift so `1u32 << n` cannot overflow; everything past 2^31
    // collapses onto the cap anyway.
    let multiplier = 1u32 << failures.min(31);
    let dur = BACKOFF_BASE.saturating_mul(multiplier).min(BACKOFF_MAX);
    (
        dur.mul_f64(1.0 - BACKOFF_JITTER_FRACTION),
        dur.mul_f64(1.0 + BACKOFF_JITTER_FRACTION),
    )
}

/// Deterministic pick of a backoff delay inside `next_delay`'s jitter bounds:
/// the midpoint. No RNG dependency; the QA contract only needs a value within
/// the bounds and due/skip decisions that flip with the injected clock.
fn backoff_delay(failures: u32) -> std::time::Duration {
    let (low, high) = next_delay(failures);
    low + (high - low) / 2
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProviderObservation {
    Known(Box<ModelLimitConfig>),
    Unknown,
    Failed,
    /// The source rejected authentication/authorization. Unlike a transient
    /// failure, its previously discovered metadata must not be reused.
    AccessDenied,
    /// A challenge or endpoint trust rule prevented catalog access.
    Blocked,
}

fn catalog_is_challenged(response: &reqwest::Response) -> bool {
    mw_core::catalog_http::classify_response(response)
        == mw_core::catalog_http::CatalogAccess::Blocked
}

fn catalog_http_failure(response: &reqwest::Response) -> Option<ProviderObservation> {
    use mw_core::catalog_http::{CatalogAccess, classify_response};
    match classify_response(response) {
        CatalogAccess::Available => None,
        CatalogAccess::AuthenticationRequired => Some(ProviderObservation::AccessDenied),
        CatalogAccess::Blocked => Some(ProviderObservation::Blocked),
        CatalogAccess::Failed => Some(ProviderObservation::Failed),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatGptCatalogErrorKind {
    Authentication,
    Blocked,
    Transient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatGptCatalogError {
    pub kind: ChatGptCatalogErrorKind,
    pub message: String,
    pub status_code: Option<u16>,
}

impl ChatGptCatalogError {
    fn blocked(message: impl Into<String>, status_code: Option<u16>) -> Self {
        Self {
            kind: ChatGptCatalogErrorKind::Blocked,
            message: message.into(),
            status_code,
        }
    }
    fn authentication(message: impl Into<String>, status_code: Option<u16>) -> Self {
        Self {
            kind: ChatGptCatalogErrorKind::Authentication,
            message: message.into(),
            status_code,
        }
    }

    fn transient(message: impl Into<String>, status_code: Option<u16>) -> Self {
        Self {
            kind: ChatGptCatalogErrorKind::Transient,
            message: message.into(),
            status_code,
        }
    }
}

impl std::fmt::Display for ChatGptCatalogError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ChatGptCatalogError {}

#[derive(Debug, Clone, Default)]
pub struct ChatGptCatalog {
    pub models: Vec<String>,
    pub metadata: HashMap<String, ModelLimitConfig>,
}

#[derive(Debug, Clone)]
pub struct ChatGptCatalogCacheEntry {
    pub catalog: ChatGptCatalog,
    fetched_at: std::time::Instant,
}

impl ChatGptCatalogCacheEntry {
    pub fn new(catalog: ChatGptCatalog) -> Self {
        Self {
            catalog,
            fetched_at: std::time::Instant::now(),
        }
    }

    pub fn age(&self) -> std::time::Duration {
        self.fetched_at.elapsed()
    }

    pub fn is_fresh(&self) -> bool {
        self.is_fresh_at(std::time::Instant::now())
    }

    fn is_fresh_at(&self, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.fetched_at) <= CHATGPT_CATALOG_MAX_STALE
    }
}

/// Serve-window branch of the ChatGPT catalog closure (plan W2): when the
/// cache holds an entry for `cache_key` that is still inside
/// [`CHATGPT_CATALOG_SERVE_WINDOW`], its models can be served with NO
/// network call. Returns `(models, cache_age_secs)` in that case, `None`
/// when the caller must fetch live (including `None` when no entry exists).
#[cfg(test)]
pub(crate) fn chatgpt_catalog_window_serve(
    cache: &std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>>,
    cache_key: &str,
) -> Option<(Vec<String>, u64)> {
    chatgpt_catalog_window_serve_at(cache, cache_key, std::time::Instant::now())
}

#[cfg(test)]
fn chatgpt_catalog_window_serve_at(
    cache: &std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>>,
    cache_key: &str,
    now: std::time::Instant,
) -> Option<(Vec<String>, u64)> {
    let cache = cache.read().ok()?;
    let entry = cache.get(cache_key)?;
    let age = now.saturating_duration_since(entry.fetched_at);
    (age <= CHATGPT_CATALOG_SERVE_WINDOW).then(|| (entry.catalog.models.clone(), age.as_secs()))
}

/// Change-gate fingerprints for the ChatGPT catalog closure (plan W1): ONE
/// fixed `json!` literal per emission branch, single-sourced here so the
/// call sites in `server.rs` cannot drift. `latency_ms` MUST stay absent —
/// its jitter would defeat the state-gate dedup. `Option` fields always
/// serialise as present (missing ≠ null for `serde_json::Value` equality),
/// so every field below is unconditional.
pub(crate) fn catalog_fingerprint_live(models_len: usize) -> serde_json::Value {
    json!({"kind": "live", "model_count": models_len})
}

pub(crate) fn catalog_fingerprint_cached(
    models_len: usize,
    status_code: Option<u16>,
) -> serde_json::Value {
    json!({
        "kind": "cached",
        "model_count": models_len,
        "status_code": status_code,
    })
}

pub(crate) fn catalog_fingerprint_failed(
    status_code: Option<u16>,
    authentication_required: bool,
    blocked: bool,
    cache_expired: bool,
) -> serde_json::Value {
    json!({
        "kind": "failed",
        "status_code": status_code,
        "authentication_required": authentication_required,
        "blocked": blocked,
        "cache_expired": cache_expired,
    })
}

#[derive(Debug, Deserialize)]
struct ChatGptModelsResponse {
    #[serde(default)]
    models: Vec<ChatGptModelInfo>,
}

#[derive(Debug, Deserialize)]
struct ChatGptModelInfo {
    slug: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    default_reasoning_level: Option<String>,
    #[serde(default)]
    supported_reasoning_levels: Vec<ReasoningLevel>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    priority: i32,
    #[serde(default)]
    support_verbosity: Option<bool>,
    #[serde(default)]
    supports_parallel_tool_calls: Option<bool>,
    #[serde(default)]
    supports_search_tool: Option<bool>,
    #[serde(default)]
    web_search_tool_type: Option<String>,
    #[serde(default)]
    context_window: Option<u64>,
    #[serde(default)]
    max_context_window: Option<u64>,
    #[serde(default)]
    input_modalities: Vec<String>,
    #[serde(default)]
    additional_speed_tiers: Vec<String>,
    #[serde(default)]
    service_tiers: Vec<ChatGptServiceTier>,
    #[serde(default)]
    multi_agent_version: Option<String>,
    #[serde(default)]
    supports_image_detail_original: Option<bool>,
    #[serde(default)]
    apply_patch_tool_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChatGptServiceTier {
    #[serde(default)]
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ReasoningLevel {
    Name(String),
    Preset { effort: String },
}

impl ReasoningLevel {
    fn effort(&self) -> &str {
        match self {
            Self::Name(effort) | Self::Preset { effort } => effort,
        }
    }
}

/// Creates a dedicated HTTP client for model discovery, free from the shared
/// client's tight connect/read timeouts. A 10s request-level timeout is applied
/// per-request via DISCOVERY_TIMEOUT.
pub fn discovery_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("discovery HTTP client should build")
}

pub fn is_chatgpt_subscription_endpoint(
    endpoint: &str,
    provider_security: &ProviderSecurityConfig,
) -> bool {
    provider_security.is_trusted_chatgpt_endpoint(endpoint)
}

pub fn chatgpt_catalog_url(endpoint: &str) -> String {
    let base = endpoint.trim_end_matches('/');
    let catalog_url = if base.ends_with("/codex") {
        format!("{base}/models")
    } else {
        format!("{base}/codex/models")
    };
    format!("{catalog_url}?client_version={MODEL_CATALOG_CLIENT_VERSION}")
}

pub async fn fetch_chatgpt_catalog(
    client: &reqwest::Client,
    endpoint: &str,
    credential_ref: &str,
    provider_security: &ProviderSecurityConfig,
) -> Result<ChatGptCatalog, ChatGptCatalogError> {
    fetch_chatgpt_catalog_observed(
        client,
        endpoint,
        credential_ref,
        provider_security,
        &mut None,
    )
    .await
}

pub(crate) async fn fetch_chatgpt_catalog_observed(
    client: &reqwest::Client,
    endpoint: &str,
    credential_ref: &str,
    provider_security: &ProviderSecurityConfig,
    oauth_generation: &mut Option<crate::provider_auth::OAuthCredentialGeneration>,
) -> Result<ChatGptCatalog, ChatGptCatalogError> {
    fetch_chatgpt_catalog_with_authority(
        client,
        endpoint,
        credential_ref,
        provider_security,
        oauth_generation,
        &mut None,
    )
    .await
}

async fn fetch_chatgpt_catalog_with_authority(
    client: &reqwest::Client,
    endpoint: &str,
    credential_ref: &str,
    provider_security: &ProviderSecurityConfig,
    oauth_generation: &mut Option<crate::provider_auth::OAuthCredentialGeneration>,
    credential_expires_at: &mut Option<i64>,
) -> Result<ChatGptCatalog, ChatGptCatalogError> {
    if !is_chatgpt_subscription_endpoint(endpoint, provider_security) {
        return Err(ChatGptCatalogError::blocked(
            "ChatGPT model catalog is blocked for an untrusted endpoint",
            None,
        ));
    }
    let credential =
        chatgpt_catalog_credential(client, credential_ref, false, 300, oauth_generation).await?;

    *credential_expires_at = credential.expires_at;
    let url = chatgpt_catalog_url(endpoint);
    let response = send_chatgpt_catalog_request(client, &url, &credential).await?;
    let response = if response.status() == reqwest::StatusCode::UNAUTHORIZED
        && !catalog_is_challenged(&response)
    {
        let credential =
            chatgpt_catalog_credential(client, credential_ref, true, 0, oauth_generation).await?;
        *credential_expires_at = credential.expires_at;
        send_chatgpt_catalog_request(client, &url, &credential).await?
    } else {
        response
    };

    let status = response.status();
    if catalog_is_challenged(&response) {
        return Err(ChatGptCatalogError::blocked(
            "ChatGPT model catalog was blocked by an upstream challenge",
            Some(status.as_u16()),
        ));
    }
    if !status.is_success() {
        let message = format!("ChatGPT model catalog returned HTTP {}", status.as_u16());
        return if matches!(status.as_u16(), 401 | 403) {
            Err(ChatGptCatalogError::authentication(
                message,
                Some(status.as_u16()),
            ))
        } else {
            Err(ChatGptCatalogError::transient(
                message,
                Some(status.as_u16()),
            ))
        };
    }

    let body = response
        .json::<ChatGptModelsResponse>()
        .await
        .map_err(|error| {
            ChatGptCatalogError::transient(
                format!("Failed to parse ChatGPT model catalog: {error}"),
                Some(status.as_u16()),
            )
        })?;
    let catalog = build_chatgpt_catalog(body.models);
    if catalog.models.is_empty() {
        return Err(ChatGptCatalogError::transient(
            "ChatGPT model catalog returned no picker-visible models; the catalog client version may no longer be compatible",
            Some(status.as_u16()),
        ));
    }
    Ok(catalog)
}

pub(crate) async fn chatgpt_catalog_credential(
    client: &reqwest::Client,
    credential_ref: &str,
    force: bool,
    skew_secs: i64,
    oauth_generation: &mut Option<crate::provider_auth::OAuthCredentialGeneration>,
) -> Result<crate::provider_auth::OpenAiOAuthCredential, ChatGptCatalogError> {
    let observed = crate::provider_auth::observe_openai_oauth_credential(
        client,
        credential_ref,
        force,
        skew_secs,
    )
    .await
    .map_err(catalog_refresh_error)?;
    *oauth_generation = Some(observed.generation);
    let credential = observed.credential.map_err(catalog_refresh_error)?;
    // Check after each admission, including a forced refresh: another store
    // writer may have replaced a subscription credential during the first GET.
    if !credential.is_chatgpt_subscription() {
        return Err(ChatGptCatalogError::authentication(
            "The selected OAuth credential is not a ChatGPT subscription credential",
            None,
        ));
    }
    Ok(credential)
}

fn catalog_refresh_error(
    error: crate::provider_auth::OpenAiOAuthRefreshError,
) -> ChatGptCatalogError {
    use crate::provider_auth::OpenAiOAuthRefreshErrorKind;
    match error.kind {
        OpenAiOAuthRefreshErrorKind::ReauthRequired
        | OpenAiOAuthRefreshErrorKind::InvalidCredential => {
            ChatGptCatalogError::authentication(error.message, None)
        }
        OpenAiOAuthRefreshErrorKind::Transient => {
            ChatGptCatalogError::transient(error.message, None)
        }
    }
}

async fn send_chatgpt_catalog_request(
    client: &reqwest::Client,
    url: &str,
    credential: &crate::provider_auth::OpenAiOAuthCredential,
) -> Result<reqwest::Response, ChatGptCatalogError> {
    let mut request = client
        .get(url)
        .timeout(DISCOVERY_TIMEOUT)
        .bearer_auth(&credential.access_token)
        .header(reqwest::header::ACCEPT, "application/json")
        .header("version", MODEL_CATALOG_CLIENT_VERSION);
    if !credential.workspace_id.trim().is_empty() {
        request = request.header("ChatGPT-Account-Id", credential.workspace_id.trim());
    }
    request.send().await.map_err(|error| {
        ChatGptCatalogError::transient(
            format!("ChatGPT model catalog request failed: {error}"),
            None,
        )
    })
}

fn build_chatgpt_catalog(mut models: Vec<ChatGptModelInfo>) -> ChatGptCatalog {
    models.retain(|model| {
        !model.slug.trim().is_empty()
            && model
                .visibility
                .as_deref()
                .is_none_or(|visibility| visibility.eq_ignore_ascii_case("list"))
    });
    models.sort_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| left.slug.cmp(&right.slug))
    });

    let mut catalog = ChatGptCatalog::default();
    for model in models {
        let slug = model.slug.trim().to_string();
        if catalog.metadata.contains_key(&slug) {
            continue;
        }
        catalog.models.push(slug.clone());
        catalog.metadata.insert(slug, chatgpt_model_limit(&model));
    }
    catalog
}

fn chatgpt_model_limit(model: &ChatGptModelInfo) -> ModelLimitConfig {
    let efforts = model
        .supported_reasoning_levels
        .iter()
        .map(ReasoningLevel::effort)
        .filter(|effort| !effort.trim().is_empty())
        .collect::<Vec<_>>();
    // `ultra` is Codex orchestration metadata, not a value accepted by the
    // ChatGPT Responses API. Keep it out of the upstream profile entirely;
    // advertise Ultra to Codex only when a real Max API slot and multi-agent
    // implementation are both present.
    let api_efforts = efforts
        .iter()
        .copied()
        .filter(|effort| !effort.trim().eq_ignore_ascii_case("ultra"))
        .collect::<Vec<_>>();
    let variants = reasoning_variants(&api_efforts);
    let supported = variants
        .as_object()
        .map(|variants| {
            variants
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        })
        .unwrap_or_default();
    let reasoning = !supported.is_empty();
    let requested_default = model
        .default_reasoning_level
        .as_deref()
        .filter(|effort| !effort.trim().is_empty())
        .unwrap_or("medium");
    let default_effort = ThinkingLevel::parse(requested_default)
        .map(ThinkingLevel::as_str)
        .filter(|effort| supported.contains(*effort))
        .or_else(|| supported.contains("medium").then_some("medium"))
        .or_else(|| supported.iter().next().map(String::as_str));
    let options = reasoning.then(|| {
        serde_json::json!({
            "reasoningEffort": default_effort,
            "reasoning_effort": default_effort,
        })
    });
    let image_input = model
        .input_modalities
        .iter()
        .any(|modality| modality.eq_ignore_ascii_case("image"));
    let text_input = model.input_modalities.is_empty()
        || model
            .input_modalities
            .iter()
            .any(|modality| modality.eq_ignore_ascii_case("text"));
    // When the catalog lists modalities explicitly, absent entries are REAL
    // data (the model does not accept them) and are emitted as false. When
    // the list is empty/absent we know nothing about audio/video/pdf — omit
    // those keys entirely instead of fabricating `false`, so the capability
    // pills render unknown rather than a bogus downgrade.
    let known_modalities = !model.input_modalities.is_empty();
    let supports = |modality: &str| {
        model
            .input_modalities
            .iter()
            .any(|m| m.eq_ignore_ascii_case(modality))
    };
    let mut input_caps = serde_json::Map::new();
    input_caps.insert("text".into(), serde_json::json!(text_input));
    for modality in ["audio", "image", "video", "pdf"] {
        if known_modalities {
            input_caps.insert(modality.into(), serde_json::json!(supports(modality)));
        }
    }
    let max_context_window = model
        .max_context_window
        .filter(|context| *context > 0)
        .or(model.context_window.filter(|context| *context > 0));
    let has_fast_name = model
        .additional_speed_tiers
        .iter()
        .any(|tier| tier.eq_ignore_ascii_case("fast"));
    let has_priority_tier = model
        .service_tiers
        .iter()
        .any(|tier| tier.id.eq_ignore_ascii_case("priority"));
    let multi_agent_version = model
        .multi_agent_version
        .as_deref()
        .map(str::trim)
        .filter(|version| matches!(*version, "v1" | "v2"));
    let supports_max = supported.contains("max");
    let supports_ultra = supports_max
        && multi_agent_version.is_some()
        && efforts
            .iter()
            .any(|effort| effort.trim().eq_ignore_ascii_case("ultra"));
    let supports_tools = model
        .apply_patch_tool_type
        .as_deref()
        .is_some_and(|tool_type| !tool_type.trim().is_empty());
    let mut capabilities = serde_json::Map::new();
    capabilities.insert("temperature".into(), Value::Bool(true));
    capabilities.insert("reasoning".into(), Value::Bool(reasoning));
    capabilities.insert("attachment".into(), Value::Bool(image_input));
    capabilities.insert("toolcall".into(), Value::Bool(supports_tools));
    if let Some(parallel) = model.supports_parallel_tool_calls {
        capabilities.insert("parallel_tool_calls".into(), Value::Bool(parallel));
    }
    if let Some(search) = model.supports_search_tool {
        capabilities.insert("search".into(), Value::Bool(search));
        capabilities.insert("web_search".into(), Value::Bool(search));
    }
    // Tri-state: absent means the catalog did not observe verbosity support.
    // No `verbosity` key is written then, so a forwarded `text.verbosity`
    // survives; only an explicit value can narrow the binding.
    if let Some(verbosity) = model.support_verbosity {
        capabilities.insert("verbosity".into(), Value::Bool(verbosity));
    }
    capabilities.insert("input".into(), Value::Object(input_caps));
    capabilities.insert(
        "output".into(),
        serde_json::json!({
            "text": true,
            "audio": false,
            "image": false,
            "video": false,
            "pdf": false
        }),
    );
    capabilities.insert(
        "codex".into(),
        serde_json::json!({
            "max_context_window": max_context_window,
            "ultra": supports_ultra,
            "fast": has_fast_name && has_priority_tier,
            "multi_agent_v1": multi_agent_version == Some("v1"),
            "multi_agent_v2": multi_agent_version == Some("v2"),
            "image_detail_original": model.supports_image_detail_original.unwrap_or(image_input),
            "discovery_fallback": false,
            "web_search_tool_type": model.web_search_tool_type.as_deref(),
        }),
    );

    ModelLimitConfig {
        context: model
            .context_window
            .or(model.max_context_window)
            .filter(|context| *context > 0)
            .unwrap_or(CHATGPT_UNDISCOVERED_CONTEXT_WINDOW),
        input: None,
        output: 0,
        reasoning: Some(reasoning),
        options,
        variants: reasoning.then_some(variants),
        name: (!model.display_name.trim().is_empty()).then(|| model.display_name.clone()),
        description: model.description.clone(),
        capabilities: Some(Value::Object(capabilities)),
    }
}

fn reasoning_variants(efforts: &[&str]) -> Value {
    let profile =
        mw_core::thinking::ThinkingProfile::from_pairs(efforts.iter().filter_map(|effort| {
            let wire = effort.trim().to_ascii_lowercase();
            ThinkingLevel::parse(&wire)?;
            Some((wire.clone(), mw_core::thinking::WireLevel::Str(wire)))
        }));
    let mut variants = serde_json::Map::new();
    for (level, wire) in profile.supported {
        let mw_core::thinking::WireLevel::Str(wire) = wire else {
            continue;
        };
        variants.insert(
            level.as_str().to_string(),
            serde_json::json!({
                "reasoningEffort": wire,
                "reasoning_effort": wire,
            }),
        );
    }
    Value::Object(variants)
}

/// Conservative Codex/runtime contract for a trusted ChatGPT subscription
/// binding while authenticated catalog metadata is temporarily unavailable.
/// Live catalog discovery replaces every field. Ultra and Fast stay disabled
/// because neither can be inferred safely during an outage.
pub(crate) fn chatgpt_subscription_fallback_limit() -> ModelLimitConfig {
    ModelLimitConfig {
        context: CHATGPT_UNDISCOVERED_CONTEXT_WINDOW,
        input: None,
        output: 0,
        reasoning: Some(true),
        options: Some(serde_json::json!({
            "reasoningEffort": "medium",
            "reasoning_effort": "medium"
        })),
        variants: Some(canonical_reasoning_variants()),
        name: None,
        description: Some("ChatGPT subscription model".to_string()),
        capabilities: Some(serde_json::json!({
            "temperature": true,
            "reasoning": true,
            "attachment": true,
            "toolcall": true,
            "parallel_tool_calls": true,
            "verbosity": true,
            "input": {
                "text": true, "audio": false, "image": true, "video": false, "pdf": false
            },
            "output": {
                "text": true, "audio": false, "image": false, "video": false, "pdf": false
            },
            "codex": {
                "max_context_window": CHATGPT_UNDISCOVERED_CONTEXT_WINDOW,
                "ultra": false,
                "fast": false,
                "multi_agent_v1": false,
                "multi_agent_v2": false,
                "image_detail_original": true,
                "discovery_fallback": true
            }
        })),
    }
}

#[cfg(test)]
pub(crate) async fn discover_model_limits(
    config: &ModelWardenConfig,
    client: &reqwest::Client,
) -> DiscoveryRun {
    // Unscheduled entry point: a fresh scheduler per run (every source is
    // probed, exactly like the pre-scheduling behavior). Retained so the
    // ~40 direct test callers and single-pass call sites keep compiling;
    // the production poll loop uses `discover_model_limits_admitted`.
    let mut scheduler = DiscoveryScheduler::new();
    discover_model_limits_scheduled(config, client, &mut scheduler).await
}

/// Scheduled discovery pass: like [`discover_model_limits`], but driven by a
/// persistent [`DiscoveryScheduler`] so failed sources back off exponentially
/// instead of being hammered every poll cycle, and skipped sources inject
/// their cached last-good `Known` observation so route aggregates stay
/// byte-stable between passes.
///
/// Fingerprint-driven reset: when `discovery_identity_fingerprint(config)`
/// differs from the previous pass's, the scheduler is wiped first — per-source
/// backoff/cache state is only meaningful for the config identity that
/// produced it (per-pass fingerprint, not one-time startup).
#[cfg(test)]
pub(crate) async fn discover_model_limits_scheduled(
    config: &ModelWardenConfig,
    client: &reqwest::Client,
    scheduler: &mut DiscoveryScheduler,
) -> DiscoveryRun {
    discover_model_limits_scheduled_inner(
        config,
        scheduler.test_generation(config),
        client,
        scheduler,
        &crate::dashboard_catalog::CatalogStore::default(),
    )
    .await
    .run
}

/// Single-pass credential-aware discovery retained for focused tests and
/// callers that do not own a long-lived scheduler.
#[cfg(test)]
pub(crate) async fn discover_model_limits_with_credentials(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
    client: &reqwest::Client,
) -> CredentialedDiscoveryRun {
    let mut scheduler = DiscoveryScheduler::new();
    discover_model_limits_scheduled_with_credentials(config, credentials, client, &mut scheduler)
        .await
}

/// Scheduled credential-aware discovery with a fresh catalog store for tests.
#[cfg(test)]
pub(crate) async fn discover_model_limits_scheduled_with_credentials(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
    client: &reqwest::Client,
    scheduler: &mut DiscoveryScheduler,
) -> CredentialedDiscoveryRun {
    discover_model_limits_admitted(
        config,
        credentials,
        client,
        scheduler,
        &crate::dashboard_catalog::CatalogStore::default(),
    )
    .await
}

/// Production discovery entry point. The caller captures `credentials` with
/// the matching config snapshot; scheduler caches are invalidated by Arc
/// generation identity even when the JSON fingerprint is unchanged.
/// The pass owns its probe tasks and cancels pending work when dropped.
pub(crate) async fn discover_model_limits_admitted(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
    client: &reqwest::Client,
    scheduler: &mut DiscoveryScheduler,
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> CredentialedDiscoveryRun {
    discover_model_limits_scheduled_inner(config, credentials, client, scheduler, catalogs).await
}

/// Dropping a discovery pass cancels its pending probe workers.
struct DiscoveryProbeTask<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for DiscoveryProbeTask<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn discover_model_limits_scheduled_inner(
    config: &ModelWardenConfig,
    generation: Arc<PreparedProviderCredentials>,
    client: &reqwest::Client,
    scheduler: &mut DiscoveryScheduler,
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> CredentialedDiscoveryRun {
    let selected = build_selected_source_registry(config, generation.clone());
    let fingerprint = selected.fingerprint.clone();
    let generation_changed = scheduler
        .last_generation
        .as_ref()
        .is_none_or(|previous| !Arc::ptr_eq(previous, &generation));
    if scheduler.last_fingerprint.as_deref() != Some(fingerprint.as_str()) || generation_changed {
        scheduler.reset();
        scheduler.last_fingerprint = Some(fingerprint.clone());
        scheduler.last_generation = Some(generation.clone());
    }
    let now = (scheduler.now_fn)();
    let mut due_sources = Vec::new();
    let mut by_source = HashMap::new();
    for (source_key, provider) in &selected.sources {
        if scheduler
            .oauth_generations
            .get(source_key)
            .is_some_and(|admitted| admitted.is_superseded())
        {
            scheduler.last_good.remove(source_key);
            scheduler.backoff.remove(source_key);
            scheduler.oauth_generations.remove(source_key);
            scheduler.access_denied.insert(
                source_key.clone(),
                SourceProbeObservation::non_fact(ProviderObservation::AccessDenied),
            );
        }
        let due = scheduler
            .backoff
            .get(source_key)
            .is_none_or(|entry| entry.next_due.is_none_or(|due| due <= now));
        if due {
            due_sources.push((
                source_key.clone(),
                provider.clone(),
                catalogs.begin_owner_probe(&config.provider_security, provider),
            ));
        } else if let Some(rejection) = scheduler.access_denied.get(source_key) {
            by_source.insert(
                source_key.clone(),
                SourceObservationRecord {
                    observation: rejection.observation.clone(),
                    origin: SourceObservationOrigin::RetainedRejection,
                    producer_origin: rejection.producer_origin,
                    owner_evidence: Arc::new(std::sync::OnceLock::new()),
                },
            );
        } else if let Some(cached) = scheduler.last_good.get(source_key) {
            let mut reused = cached.clone();
            reused.origin = SourceObservationOrigin::BackoffReuse;
            by_source.insert(source_key.clone(), reused);
        }
    }
    let provider_security = config.provider_security.clone();
    let infer_efforts = config.proxy.infer_legacy_reasoning_efforts;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(DISCOVERY_CONCURRENCY));
    let mut handles = Vec::new();
    for (source_key, provider, owner_lease) in due_sources {
        let client = client.clone();
        let semaphore = semaphore.clone();
        let provider_security = provider_security.clone();
        let handle = tokio::spawn(async move {
            let mut oauth_generation = None;
            let mut credential_expires_at = None;
            let observation = probe_source_with_authority(
                &semaphore,
                &client,
                &provider,
                &provider_security,
                infer_efforts,
                &mut oauth_generation,
                &mut credential_expires_at,
            )
            .await;
            (
                source_key,
                observation,
                oauth_generation,
                owner_lease,
                credential_expires_at,
            )
        });
        handles.push(DiscoveryProbeTask(handle));
    }
    let mut pending_owner_probes = HashMap::new();
    for mut handle in handles {
        if let Ok((source_key, observation, oauth_generation, owner_lease, credential_expires_at)) =
            (&mut handle.0).await
        {
            let SourceProbeObservation {
                mut observation,
                mut producer_origin,
            } = observation;
            if let Some(admitted) = oauth_generation {
                if scheduler
                    .oauth_generations
                    .get(&source_key)
                    .is_some_and(|previous| !previous.same_generation(&admitted))
                {
                    scheduler.last_good.remove(&source_key);
                    scheduler.backoff.remove(&source_key);
                    scheduler.access_denied.insert(
                        source_key.clone(),
                        SourceProbeObservation::non_fact(ProviderObservation::AccessDenied),
                    );
                }
                scheduler
                    .oauth_generations
                    .insert(source_key.clone(), admitted);
            }
            let mut origin = SourceObservationOrigin::CurrentProbe;
            if matches!(observation, ProviderObservation::Failed)
                && let Some(rejection) = scheduler.access_denied.get(&source_key)
            {
                observation = rejection.observation.clone();
                producer_origin = rejection.producer_origin;
                origin = SourceObservationOrigin::RetainedRejection;
            }
            match &observation {
                // Known: refresh the last-good cache (the aggregate that
                // keeps route advertisements byte-stable while this source
                // is in backoff) and clear the backoff entry.
                ProviderObservation::Known(_) => {
                    scheduler.access_denied.remove(&source_key);

                    scheduler.backoff.remove(&source_key);
                }
                // Unknown is a valid response (catalog reachable, empty):
                // clears backoff but carries no advertisement content, so it
                // is never cached — and any cached Known from before must go
                // too, or a later backoff window would re-inject a stale
                // observation from before the catalog emptied.
                ProviderObservation::Unknown => {
                    scheduler.access_denied.remove(&source_key);
                    scheduler.backoff.remove(&source_key);
                    scheduler.last_good.remove(&source_key);
                }
                // Failures back off with exponential growth + jitter bounds.
                // Access rejection additionally invalidates prior metadata.
                ProviderObservation::Failed
                | ProviderObservation::AccessDenied
                | ProviderObservation::Blocked => {
                    if matches!(
                        observation,
                        ProviderObservation::AccessDenied | ProviderObservation::Blocked
                    ) {
                        scheduler.last_good.remove(&source_key);
                        scheduler.access_denied.insert(
                            source_key.clone(),
                            SourceProbeObservation {
                                observation: observation.clone(),
                                producer_origin,
                            },
                        );
                    }
                    let entry =
                        scheduler
                            .backoff
                            .entry(source_key.clone())
                            .or_insert(BackoffEntry {
                                failures: 0,
                                next_due: None,
                            });
                    entry.failures = entry.failures.saturating_add(1);
                    entry.next_due = Some(now + backoff_delay(entry.failures));
                }
            }

            let record = SourceObservationRecord {
                observation,
                origin,
                producer_origin,
                owner_evidence: Arc::new(std::sync::OnceLock::new()),
            };
            if matches!(record.observation, ProviderObservation::Known(_)) {
                scheduler
                    .last_good
                    .insert(source_key.clone(), record.clone());
            }
            if record.origin == SourceObservationOrigin::CurrentProbe
                && let Some(lease) = owner_lease
            {
                pending_owner_probes.insert(source_key.clone(), (lease, credential_expires_at));
            }
            by_source.insert(source_key, record);
        }
    }
    let oauth_generations = by_source
        .keys()
        .filter_map(|key| {
            scheduler
                .oauth_generations
                .get(key)
                .cloned()
                .map(|generation| (key.clone(), generation))
        })
        .collect();
    let observations = bind_selected_observations(&selected, by_source, oauth_generations)
        .expect("selected scheduler sources are bound to their captured generation");
    let computed = compute_selected_route_limits(config, &selected, &observations, true)
        .expect("selected projection uses its own generation and fingerprint");
    if !computed.failed_declarations.is_empty() {
        tracing::info!(routes = ?computed.failed_declarations, "discovery cycle: some routes advertise operator declarations because probes failed");
    }
    CredentialedDiscoveryRun {
        run: DiscoveryRun {
            limits: computed.limits,
            snapshots: computed.snapshots,
            refreshed_routes: computed.refreshed_routes,
            fingerprint,
        },
        generation,
        selected,
        observations,
        pending_owner_probes,
    }
}

fn declaration_for(binding: &SelectedDiscoveryBinding) -> Option<&BindingDeclaration> {
    match &binding.metadata {
        SelectedMetadata::Valid { declaration, .. } => Some(declaration),
        _ => None,
    }
}
fn declaration_models(binding: &SelectedDiscoveryBinding) -> Vec<ModelLimitConfig> {
    let Some(declaration) = declaration_for(binding) else {
        return Vec::new();
    };
    if declaration.capabilities.is_none()
        && declaration.context_window.is_none()
        && declaration.thinking.is_none()
    {
        return Vec::new();
    }
    vec![apply_selected_declaration(
        declaration,
        ModelLimitConfig {
            context: declaration.context_window.unwrap_or(0),
            ..Default::default()
        },
    )]
}
fn select_reported_models(
    binding: &SelectedDiscoveryBinding,
    raw: &ModelLimitConfig,
) -> Vec<ModelLimitConfig> {
    let SelectedMetadata::Valid {
        configured_model,
        declaration,
        ..
    } = &binding.metadata
    else {
        return Vec::new();
    };
    if raw.context > 0 || raw.output > 0 {
        return vec![apply_selected_declaration(declaration, raw.clone())];
    }
    let Some(catalog) = raw.variants.as_ref().and_then(Value::as_object) else {
        if is_informative(raw) {
            return vec![apply_selected_declaration(declaration, raw.clone())];
        }
        return Vec::new();
    };
    if let Some(model) = configured_model
        .as_deref()
        .filter(|_| !binding.route_key.contains('*'))
    {
        return catalog_entry_for_model(catalog, model)
            .map(|limit| apply_selected_declaration(declaration, limit))
            .into_iter()
            .collect();
    }
    catalog
        .iter()
        .filter(|(model, _)| {
            crate::route::glob_match(&binding.route_key, model)
                || (!binding.route_key.contains('*') && !model.is_empty())
        })
        .filter_map(|(_, value)| serde_json::from_value(value.clone()).ok())
        .map(|limit| apply_selected_declaration(declaration, limit))
        .collect()
}
fn project_binding_catalog<'a>(
    binding: &'a SelectedDiscoveryBinding,
    observations: &'a GenerationBoundObservations,
) -> Result<BindingCatalogProjection<'a>, ProjectionIdentityError> {
    let observation = selected_source_observation(binding, observations)?;
    let selected_models = match observation.map(|record| &record.observation) {
        Some(ProviderObservation::Known(raw)) => select_reported_models(binding, raw),
        _ => Vec::new(),
    };
    let basis = if observation
        .is_some_and(|record| record.origin == SourceObservationOrigin::CurrentProbe)
    {
        ProjectionBasis::CurrentProbe
    } else {
        ProjectionBasis::BackoffProbe
    };
    Ok(BindingCatalogProjection {
        binding,
        observation,
        selected_models,
        basis,
    })
}
fn project_declaration_seed(binding: &SelectedDiscoveryBinding) -> BindingCatalogProjection<'_> {
    BindingCatalogProjection {
        binding,
        observation: None,
        selected_models: declaration_models(binding),
        basis: ProjectionBasis::DeclarationSeed,
    }
}
fn project_persisted_fact<'a>(
    binding: &'a SelectedDiscoveryBinding,
    fact: &mw_core::model_facts::LoadedFact,
) -> Result<BindingCatalogProjection<'a>, ProjectionIdentityError> {
    let SelectedMetadata::Valid {
        configured_model,
        fact_identity,
        subscription_owner,
        ..
    } = &binding.metadata
    else {
        return Err(ProjectionIdentityError::InvalidMetadata);
    };
    if subscription_owner.is_some() {
        return Err(ProjectionIdentityError::PersistedSubscriptionOwner);
    }
    if fact_identity
        .as_ref()
        .is_none_or(|identity| identity.fingerprint() != fact.identity.fingerprint())
    {
        return Err(ProjectionIdentityError::PersistedIdentityMismatch);
    }
    if binding.route_key.contains('*')
        || configured_model.as_deref().map(str::trim) != Some(fact.model.trim())
        || fact.model.trim().is_empty()
    {
        return Err(ProjectionIdentityError::PersistedModelMismatch);
    }
    let limit = fact
        .fact
        .limit()
        .ok_or(ProjectionIdentityError::PersistedFactIneligible)?;
    Ok(BindingCatalogProjection {
        binding,
        observation: None,
        selected_models: select_reported_models(binding, &limit),
        basis: ProjectionBasis::PersistedFact,
    })
}
fn binding_route_advertisement(
    projection: &BindingCatalogProjection<'_>,
    _component: BindingComponentKind,
    vocabulary: ThinkingVocabulary,
    emit_diagnostics: bool,
) -> Option<ModelLimitConfig> {
    let result = match projection.selected_models.as_slice() {
        [] => None,
        [limit] => Some(normalize_single_advertisement(limit, vocabulary)),
        _ => reduce_selected_catalog_models(projection, vocabulary, emit_diagnostics),
    };
    result.filter(is_informative)
}
fn snapshot_status(projection: &BindingCatalogProjection<'_>) -> DiscoveryObservationStatus {
    if projection.basis == ProjectionBasis::PersistedFact {
        return DiscoveryObservationStatus::Known;
    }
    if projection.basis == ProjectionBasis::DeclarationSeed {
        return if projection.selected_models.is_empty() {
            DiscoveryObservationStatus::Unknown
        } else {
            DiscoveryObservationStatus::Known
        };
    }
    match projection.observation.map(|record| &record.observation) {
        Some(ProviderObservation::Known(_) | ProviderObservation::Unknown) => {
            if projection.selected_models.is_empty() {
                DiscoveryObservationStatus::Unknown
            } else {
                DiscoveryObservationStatus::Known
            }
        }
        Some(ProviderObservation::AccessDenied) => DiscoveryObservationStatus::AuthFailed,
        Some(ProviderObservation::Blocked) => DiscoveryObservationStatus::Blocked,
        _ => DiscoveryObservationStatus::Failed,
    }
}
fn binding_snapshot(
    projection: &BindingCatalogProjection<'_>,
    _component: BindingComponentKind,
    emit_diagnostics: bool,
) -> RouteProviderDiscoverySnapshot {
    let limit = match projection.selected_models.as_slice() {
        [] => None,
        [limit] => Some(limit.clone()),
        _ => reduce_selected_catalog_models(
            projection,
            ThinkingVocabulary::Intersection,
            emit_diagnostics,
        ),
    };
    let mut numeric_limits = HashMap::new();
    if let Some(limit) = &limit {
        if limit.context > 0 {
            numeric_limits.insert("context".into(), limit.context);
        }
        if limit.output > 0 {
            numeric_limits.insert("output".into(), limit.output);
        }
        if let Some(input) = limit.input.filter(|input| *input > 0) {
            numeric_limits.insert("input".into(), input);
        }
    }
    RouteProviderDiscoverySnapshot {
        route_key: projection.binding.route_key.clone(),
        binding_index: 0,
        provider_ref: projection.binding.provider_ref.clone(),
        priority: projection.binding.priority,
        observation_status: snapshot_status(projection),
        numeric_limits,
        capabilities: limit
            .as_ref()
            .and_then(|limit| limit.capabilities.as_ref())
            .map(sanitize_capabilities),
    }
}
fn component_outputs(
    projection: &BindingCatalogProjection<'_>,
    kind: BindingComponentKind,
    vocabulary: ThinkingVocabulary,
    diagnostics: bool,
) -> ComponentOutputs {
    let declaration_context = declaration_for(projection.binding).is_some_and(|declaration| {
        !declaration.from_catalog && declaration.context_window.is_some()
    });
    let context_origin = Some(
        if declaration_context || kind == BindingComponentKind::DeclarationOnly {
            PrivateContextOrigin::Declaration
        } else {
            match kind {
                BindingComponentKind::ProbeWithDeclaration => PrivateContextOrigin::LiveProbe,
                BindingComponentKind::PersistedWithDeclaration => {
                    PrivateContextOrigin::PersistedFact
                }
                BindingComponentKind::SyntheticWithDeclaration => {
                    PrivateContextOrigin::SyntheticSubscription
                }
                BindingComponentKind::DeclarationOnly => PrivateContextOrigin::Declaration,
            }
        },
    );
    ComponentOutputs {
        user_advertisement: binding_route_advertisement(
            projection,
            kind,
            ThinkingVocabulary::UserVocabulary,
            diagnostics && vocabulary == ThinkingVocabulary::UserVocabulary,
        ),
        intersection_advertisement: binding_route_advertisement(
            projection,
            kind,
            ThinkingVocabulary::Intersection,
            diagnostics && vocabulary == ThinkingVocabulary::Intersection,
        ),
        snapshot: binding_snapshot(projection, kind, diagnostics),
        context_origin,
    }
}
fn components_for_projection(
    projection: &BindingCatalogProjection<'_>,
    vocabulary: ThinkingVocabulary,
    diagnostics: bool,
) -> BindingProjectionComponents {
    let binding = projection.binding;
    let mut declaration_projection = project_declaration_seed(binding);
    // The independent fallback retains the actual probe disposition.
    declaration_projection.observation = projection.observation;
    declaration_projection.basis = projection.basis;
    let declaration = (!declaration_projection.selected_models.is_empty()).then(|| {
        component_outputs(
            &declaration_projection,
            BindingComponentKind::DeclarationOnly,
            vocabulary,
            diagnostics,
        )
    });
    let probe = (!projection.selected_models.is_empty()
        && matches!(
            projection.basis,
            ProjectionBasis::CurrentProbe | ProjectionBasis::BackoffProbe
        ))
    .then(|| {
        component_outputs(
            projection,
            BindingComponentKind::ProbeWithDeclaration,
            vocabulary,
            diagnostics,
        )
    });
    let persisted = (!projection.selected_models.is_empty()
        && projection.basis == ProjectionBasis::PersistedFact)
        .then(|| {
            component_outputs(
                projection,
                BindingComponentKind::PersistedWithDeclaration,
                vocabulary,
                diagnostics,
            )
        });
    let rejected = projection.observation.is_some_and(|record| {
        matches!(
            record.observation,
            ProviderObservation::AccessDenied | ProviderObservation::Blocked
        )
    });
    let known_miss = projection
        .observation
        .is_some_and(|record| matches!(record.observation, ProviderObservation::Known(_)));
    let synthetic = if probe.is_none()
        && persisted.is_none()
        && !rejected
        && !known_miss
        && matches!(
            &binding.metadata,
            SelectedMetadata::Valid {
                subscription_owner: Some(_),
                ..
            }
        ) {
        let mut synthetic_projection = project_declaration_seed(binding);
        synthetic_projection.observation = projection.observation;
        synthetic_projection.basis = projection.basis;
        synthetic_projection.selected_models = vec![apply_selected_declaration(
            declaration_for(binding).expect("valid metadata"),
            chatgpt_subscription_fallback_limit(),
        )];
        Some(component_outputs(
            &synthetic_projection,
            BindingComponentKind::SyntheticWithDeclaration,
            vocabulary,
            diagnostics,
        ))
    } else {
        None
    };
    let mut empty_snapshot = binding_snapshot(
        projection,
        BindingComponentKind::DeclarationOnly,
        diagnostics,
    );
    empty_snapshot.numeric_limits.clear();
    empty_snapshot.capabilities = None;
    BindingProjectionComponents {
        binding: binding.clone(),
        declaration,
        probe,
        producer_origin: projection
            .observation
            .map(|record| record.producer_origin)
            .unwrap_or(SourceProducerOrigin::NonFact),
        persisted,
        synthetic,
        owner_evidence: projection
            .observation
            .and_then(|record| record.owner_evidence.get().cloned()),
        empty_snapshot,
    }
}
fn compute_selected_route_limits(
    config: &ModelWardenConfig,
    sources: &SelectedDiscoverySources,
    observations: &GenerationBoundObservations,
    diagnostics: bool,
) -> Result<SelectedRouteComputation, ProjectionIdentityError> {
    let mut result = SelectedRouteComputation {
        limits: HashMap::new(),
        snapshots: HashMap::new(),
        refreshed_routes: HashSet::new(),
        failed_declarations: HashSet::new(),
    };
    for (route, binding) in &sources.bindings {
        let projection = match project_binding_catalog(binding, observations) {
            Ok(projection) => projection,
            Err(ProjectionIdentityError::InvalidMetadata) => BindingCatalogProjection {
                binding,
                observation: None,
                selected_models: Vec::new(),
                basis: ProjectionBasis::BackoffProbe,
            },
            Err(error) => return Err(error),
        };
        if projection.observation.is_some_and(|record| {
            matches!(
                record.observation,
                ProviderObservation::Known(_)
                    | ProviderObservation::Unknown
                    | ProviderObservation::AccessDenied
                    | ProviderObservation::Blocked
            )
        }) {
            result.refreshed_routes.insert(route.clone());
        }
        let components = Arc::new(components_for_projection(
            &projection,
            config.proxy.thinking_vocabulary,
            diagnostics,
        ));
        if projection
            .observation
            .is_some_and(|record| matches!(record.observation, ProviderObservation::Failed))
            && components.declaration.is_some()
        {
            result.failed_declarations.insert(route.clone());
        }
        if components
            .probe
            .as_ref()
            .or(components.persisted.as_ref())
            .or(components.synthetic.as_ref())
            .or(components.declaration.as_ref())
            .is_some_and(ComponentOutputs::has_advertisement)
        {
            result.limits.insert(
                route.clone(),
                RouteDiscoveryLimit {
                    components: components.clone(),
                },
            );
        }
        result
            .snapshots
            .insert(route.clone(), SelectedBindingSnapshot { components });
    }
    Ok(result)
}
fn selected_seed(
    config: &ModelWardenConfig,
    facts: &[mw_core::model_facts::LoadedFact],
    diagnostics: bool,
) -> SelectedRouteComputation {
    let selected = build_selected_seed_registry(config);
    let mut result = SelectedRouteComputation {
        limits: HashMap::new(),
        snapshots: HashMap::new(),
        refreshed_routes: HashSet::new(),
        failed_declarations: HashSet::new(),
    };
    for (route, binding) in &selected.bindings {
        let persisted = facts
            .iter()
            .find_map(|fact| project_persisted_fact(binding, fact).ok());
        let is_fact = persisted.is_some();
        let projection = persisted.unwrap_or_else(|| project_declaration_seed(binding));
        let components = Arc::new(components_for_projection(
            &projection,
            config.proxy.thinking_vocabulary,
            diagnostics,
        ));
        if components
            .persisted
            .as_ref()
            .or(components.synthetic.as_ref())
            .or(components.declaration.as_ref())
            .is_some_and(ComponentOutputs::has_advertisement)
        {
            result.limits.insert(
                route.clone(),
                RouteDiscoveryLimit {
                    components: components.clone(),
                },
            );
            if is_fact {
                result
                    .snapshots
                    .insert(route.clone(), SelectedBindingSnapshot { components });
            }
        }
    }
    result
}
pub(crate) struct PersistedDiscoverySeed {
    pub limits: HashMap<String, RouteDiscoveryLimit>,
    pub snapshots: HashMap<String, SelectedBindingSnapshot>,
}
pub(crate) fn persisted_discovery_seed(
    config: &ModelWardenConfig,
    facts: &[mw_core::model_facts::LoadedFact],
) -> PersistedDiscoverySeed {
    let result = selected_seed(config, facts, false);
    PersistedDiscoverySeed {
        limits: result.limits,
        snapshots: result.snapshots,
    }
}
pub(crate) fn seed_limits_from_declarations(
    config: &ModelWardenConfig,
) -> HashMap<String, RouteDiscoveryLimit> {
    seed_limits_from_declarations_with_diagnostics(config, true)
}
pub(crate) fn seed_limits_from_declarations_with_diagnostics(
    config: &ModelWardenConfig,
    diagnostics: bool,
) -> HashMap<String, RouteDiscoveryLimit> {
    selected_seed(config, &[], diagnostics).limits
}

impl BindingProjectionComponents {
    fn authorized_output(
        &self,
        metadata: &crate::dashboard_catalog::BindingCatalogMetadata<'_>,
        vocabulary: ThinkingVocabulary,
    ) -> Option<ComponentOutputs> {
        let SelectedMetadata::Valid {
            provider,
            subscription_owner,
            declaration,
            ..
        } = &self.binding.metadata
        else {
            return None;
        };
        if let Some(probe) = &self.probe
            && ((subscription_owner.is_none()
                && self.producer_origin == SourceProducerOrigin::OrdinaryProviderReport)
                || self
                    .owner_evidence
                    .as_ref()
                    .is_some_and(|stamp| metadata.authorizes_live_probe(stamp)))
        {
            return Some(probe.clone());
        }
        if subscription_owner.is_none()
            && let Some(persisted) = &self.persisted
        {
            return Some(persisted.clone());
        }
        if let Some(synthetic) = &self.synthetic
            && subscription_owner
                .as_ref()
                .is_some_and(|owner| metadata.allows_synthetic_for(owner))
        {
            if let Some(current) = metadata.owner_limit_for(provider) {
                let projection = BindingCatalogProjection {
                    binding: &self.binding,
                    observation: None,
                    selected_models: vec![apply_selected_declaration(declaration, current.clone())],
                    basis: ProjectionBasis::DeclarationSeed,
                };
                return Some(component_outputs(
                    &projection,
                    BindingComponentKind::SyntheticWithDeclaration,
                    vocabulary,
                    false,
                ));
            }
            return Some(synthetic.clone());
        }
        self.declaration.clone()
    }
}
impl RouteDiscoveryLimit {
    pub(crate) fn advertisement(
        &self,
        metadata: &crate::dashboard_catalog::BindingCatalogMetadata<'_>,
        vocabulary: ThinkingVocabulary,
    ) -> Option<ModelLimitConfig> {
        self.components
            .authorized_output(metadata, vocabulary)
            .and_then(|output| output.advertisement(vocabulary))
    }
}
impl SelectedBindingSnapshot {
    pub(crate) fn authorized(
        &self,
        metadata: &crate::dashboard_catalog::BindingCatalogMetadata<'_>,
    ) -> AuthorizedBindingSnapshot {
        let output = self
            .components
            .authorized_output(metadata, ThinkingVocabulary::Intersection);
        let row = output
            .as_ref()
            .map(|output| output.snapshot.clone())
            .unwrap_or_else(|| self.components.empty_snapshot.clone());
        let known = row.observation_status == DiscoveryObservationStatus::Known;
        let context = known
            .then(|| {
                output
                    .as_ref()
                    .and_then(|output| output.context_origin)
                    .and_then(|origin| {
                        row.numeric_limits
                            .get("context")
                            .copied()
                            .map(|value| (value, origin))
                    })
            })
            .flatten();
        let output = known
            .then(|| row.numeric_limits.get("output").copied())
            .flatten();
        AuthorizedBindingSnapshot {
            row,
            context,
            output,
        }
    }
}
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn diagnostic_snapshot_rows(
    config: &ModelWardenConfig,
    selected: &HashMap<String, SelectedBindingSnapshot>,
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> Vec<RouteProviderDiscoverySnapshot> {
    let empty = HashMap::new();
    let mut rows = Vec::new();
    for (route, snapshot) in selected {
        let Some(raw) = config
            .route
            .get(route)
            .and_then(|bindings| bindings.first())
        else {
            continue;
        };
        let Ok(provider) = config.resolve_provider_metadata(raw) else {
            rows.push(snapshot.components.empty_snapshot.clone());
            continue;
        };
        let metadata = catalogs.binding_metadata(&config.provider_security, &provider, &empty);
        rows.push(snapshot.authorized(&metadata).row);
    }
    rows.sort_by(|left, right| left.route_key.cmp(&right.route_key));
    rows
}

#[cfg(test)]
pub(crate) fn selected_fixture_pass(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
    by_selected_route: HashMap<String, ProviderObservation>,
) -> Result<CredentialedDiscoveryRun, ProjectionIdentityError> {
    let selected = build_selected_source_registry(config, credentials);
    let mut by_source: HashMap<DiscoverySourceKey, SourceObservationRecord> = HashMap::new();
    for (route, observation) in by_selected_route {
        let binding = selected
            .bindings
            .get(&route)
            .ok_or(ProjectionIdentityError::FixtureRouteMismatch)?;
        let SelectedMetadata::Valid {
            source_key: Some(key),
            provider,
            subscription_owner,
            ..
        } = &binding.metadata
        else {
            return Err(ProjectionIdentityError::InvalidMetadata);
        };
        if subscription_owner.is_some() || provider.auth.is_some() {
            return Err(ProjectionIdentityError::FixtureOAuthAuthority);
        }
        if by_source
            .get(key)
            .is_some_and(|existing| existing.observation != observation)
        {
            return Err(ProjectionIdentityError::FixtureSourceConflict);
        }
        by_source.insert(
            key.clone(),
            SourceObservationRecord {
                observation,
                origin: SourceObservationOrigin::CurrentProbe,
                producer_origin: SourceProducerOrigin::OrdinaryProviderReport,
                owner_evidence: Arc::new(std::sync::OnceLock::new()),
            },
        );
    }
    let observations = bind_selected_observations(&selected, by_source, HashMap::new())?;
    let computed = compute_selected_route_limits(config, &selected, &observations, false)?;
    let generation = observations.generation.clone();
    let run = DiscoveryRun {
        limits: computed.limits,
        snapshots: computed.snapshots,
        refreshed_routes: computed.refreshed_routes,
        fingerprint: selected.fingerprint.clone(),
    };
    Ok(CredentialedDiscoveryRun {
        run,
        generation,
        selected,
        observations,
        pending_owner_probes: HashMap::new(),
    })
}

#[cfg(test)]
pub(crate) fn selected_fixture_run(
    config: &ModelWardenConfig,
    credentials: Arc<PreparedProviderCredentials>,
    by_selected_route: HashMap<String, ProviderObservation>,
) -> Result<DiscoveryRun, ProjectionIdentityError> {
    selected_fixture_pass(config, credentials, by_selected_route).map(|pass| pass.run)
}

fn normalize_single_advertisement(
    limit: &ModelLimitConfig,
    vocabulary: ThinkingVocabulary,
) -> ModelLimitConfig {
    let context = limit.context;
    let mut normalized = ModelLimitConfig {
        context,
        output: if context > 0 { limit.output } else { 0 },
        input: limit.input,
        reasoning: limit.reasoning,
        options: None,
        variants: None,
        name: limit.name.clone(),
        description: limit.description.clone(),
        capabilities: None,
    };
    if limit.reasoning == Some(true) {
        let mut levels = model_reasoning_levels(limit).unwrap_or_default();
        if vocabulary.presents_user_vocabulary() && !levels.is_empty() {
            levels = ThinkingLevel::ALL.into_iter().collect();
        }
        set_normalized_efforts(&mut normalized, &[limit], &levels);
    }
    normalize_model_capabilities("", &[limit], &mut normalized, false);
    normalized
}

fn set_normalized_efforts(
    limit: &mut ModelLimitConfig,
    models: &[&ModelLimitConfig],
    levels: &std::collections::BTreeSet<ThinkingLevel>,
) {
    if levels.is_empty() {
        return;
    }
    let default = models
        .iter()
        .filter_map(|model| {
            model
                .options
                .as_ref()
                .and_then(|options| {
                    options
                        .get("reasoningEffort")
                        .or_else(|| options.get("reasoning_effort"))
                })
                .and_then(Value::as_str)
                .and_then(ThinkingLevel::parse)
                .filter(|level| levels.contains(level))
        })
        .next()
        .or_else(|| {
            levels
                .contains(&ThinkingLevel::Medium)
                .then_some(ThinkingLevel::Medium)
        })
        .or_else(|| levels.iter().next().copied());
    limit.variants = Some(canonical_reasoning_variants_for(levels));
    limit.options = default
        .map(|level| json!({"reasoningEffort":level.as_str(),"reasoning_effort":level.as_str()}));
}

/// This vector contains selected models from exactly ONE sealed binding.
/// The signature accepts no provider list, priorities or unkeyed observations.
fn reduce_selected_catalog_models(
    projection: &BindingCatalogProjection<'_>,
    vocabulary: ThinkingVocabulary,
    emit_diagnostics: bool,
) -> Option<ModelLimitConfig> {
    let models = projection.selected_models.iter().collect::<Vec<_>>();
    if models.is_empty() {
        return None;
    }
    let context = models
        .iter()
        .map(|model| model.context)
        .filter(|value| *value > 0)
        .min()
        .unwrap_or(0);
    let positive = models
        .iter()
        .copied()
        .filter(|model| model.context > 0)
        .collect::<Vec<_>>();
    let output = if !positive.is_empty() && positive.iter().all(|model| model.output > 0) {
        positive.iter().map(|model| model.output).min().unwrap_or(0)
    } else {
        0
    };
    let all_thinking = models.iter().all(|model| model.reasoning == Some(true));
    let mut merged = ModelLimitConfig {
        context,
        output,
        input: models.iter().find_map(|model| model.input),
        reasoning: if all_thinking {
            Some(true)
        } else if models.iter().any(|model| model.reasoning == Some(false)) {
            Some(false)
        } else {
            None
        },
        options: None,
        variants: None,
        name: models.iter().find_map(|model| model.name.clone()),
        description: models.iter().find_map(|model| model.description.clone()),
        capabilities: None,
    };
    if all_thinking {
        let levels = selected_model_reasoning_levels(&models, vocabulary);
        set_normalized_efforts(&mut merged, &models, &levels);
    }
    normalize_model_capabilities(
        &projection.binding.route_key,
        &models,
        &mut merged,
        emit_diagnostics,
    );
    Some(merged)
}

pub(crate) fn canonical_reasoning_variants() -> serde_json::Value {
    canonical_reasoning_variants_for(&mw_core::thinking::ThinkingLevel::ALL.into_iter().collect())
}

fn canonical_reasoning_variants_for(
    levels: &std::collections::BTreeSet<ThinkingLevel>,
) -> serde_json::Value {
    let mut variants = serde_json::Map::new();
    for level in levels {
        let name = level.as_str();
        variants.insert(
            name.to_string(),
            serde_json::json!({
                "reasoningEffort": name,
                "reasoning_effort": name,
            }),
        );
    }
    serde_json::Value::Object(variants)
}

fn model_reasoning_levels(
    limit: &ModelLimitConfig,
) -> Option<std::collections::BTreeSet<ThinkingLevel>> {
    let variants = limit.variants.as_ref().and_then(Value::as_object)?;
    let levels = variants
        .keys()
        .filter(|name| !name.eq_ignore_ascii_case("ultra"))
        .filter_map(|name| ThinkingLevel::parse(name))
        .collect::<std::collections::BTreeSet<_>>();
    (!levels.is_empty()).then_some(levels)
}

fn common_model_reasoning_levels(
    models: &[&ModelLimitConfig],
) -> std::collections::BTreeSet<ThinkingLevel> {
    let mut common: Option<std::collections::BTreeSet<ThinkingLevel>> = None;
    for limit in models {
        let Some(levels) = model_reasoning_levels(limit) else {
            return std::collections::BTreeSet::new();
        };
        common = Some(match common {
            None => levels,
            Some(previous) => previous.intersection(&levels).copied().collect(),
        });
    }
    common.unwrap_or_default()
}

fn selected_model_reasoning_levels(
    models: &[&ModelLimitConfig],
    vocabulary: ThinkingVocabulary,
) -> std::collections::BTreeSet<ThinkingLevel> {
    if !vocabulary.presents_user_vocabulary() {
        return common_model_reasoning_levels(models);
    }
    if models
        .iter()
        .any(|limit| model_reasoning_levels(limit).is_some())
    {
        ThinkingLevel::ALL.into_iter().collect()
    } else {
        std::collections::BTreeSet::new()
    }
}

const MODALITY_FIELDS: &[&str] = &["text", "audio", "image", "video", "pdf"];
const CAPABILITY_BOOLEAN_FIELDS: &[&str] = &[
    "temperature",
    "reasoning",
    "attachment",
    "toolcall",
    "parallel_tool_calls",
    "verbosity",
    "web_search",
    "search",
];
const UNION_BOOLEAN_FIELDS: &[&str] = &[
    "toolcall",
    "attachment",
    "temperature",
    "parallel_tool_calls",
    "verbosity",
];
const CODEX_BOOLEAN_FIELDS: &[&str] = &[
    "ultra",
    "fast",
    "multi_agent_v1",
    "multi_agent_v2",
    "image_detail_original",
    "discovery_fallback",
];
const CODEX_STRING_FIELDS: &[&str] = &["web_search_tool_type"];

fn normalize_model_capabilities(
    route_key: &str,
    models: &[&ModelLimitConfig],
    merged: &mut ModelLimitConfig,
    emit_diagnostics: bool,
) {
    if !models.iter().any(|limit| limit.capabilities.is_some()) {
        return;
    }
    let empty_capabilities = serde_json::Value::Object(serde_json::Map::new());
    let participants: Vec<&serde_json::Value> = models
        .iter()
        .map(|limit| limit.capabilities.as_ref().unwrap_or(&empty_capabilities))
        .collect();

    let mut input_obj = serde_json::Map::new();
    let mut output_obj = serde_json::Map::new();

    for &field in MODALITY_FIELDS {
        let input_result = union_modality_field(&participants, "input", field);
        let output_result = union_modality_field(&participants, "output", field);
        if emit_diagnostics {
            log_unknown_model_support(route_key, "input", field, input_result);
            log_unknown_model_support(route_key, "output", field, output_result);
        }
        if let Some(supported) = input_result {
            input_obj.insert(field.to_string(), serde_json::json!(supported));
        }
        if let Some(supported) = output_result {
            output_obj.insert(field.to_string(), serde_json::json!(supported));
        }
    }

    let mut merged_caps = serde_json::Map::new();
    if !input_obj.is_empty() {
        merged_caps.insert("input".into(), serde_json::Value::Object(input_obj));
    }
    if !output_obj.is_empty() {
        merged_caps.insert("output".into(), serde_json::Value::Object(output_obj));
    }

    for field in CAPABILITY_BOOLEAN_FIELDS {
        let supported = if !UNION_BOOLEAN_FIELDS.contains(field) {
            if participants
                .iter()
                .any(|caps| caps.get(*field).is_some_and(Value::is_boolean))
            {
                Some(
                    participants
                        .iter()
                        .all(|caps| caps.get(*field).and_then(Value::as_bool) == Some(true)),
                )
            } else {
                None
            }
        } else {
            union_boolean_field(&participants, field)
        };
        if emit_diagnostics {
            log_unknown_model_support(route_key, "capability", field, supported);
        }
        if let Some(supported) = supported {
            merged_caps.insert((*field).to_string(), Value::Bool(supported));
        }
    }

    if participants
        .iter()
        .any(|caps| caps.get("codex").is_some_and(Value::is_object))
    {
        let mut codex = serde_json::Map::new();
        for field in CODEX_BOOLEAN_FIELDS {
            if participants.iter().any(|caps| {
                caps.pointer(&format!("/codex/{field}"))
                    .is_some_and(Value::is_boolean)
            }) {
                let supported = participants.iter().all(|caps| {
                    caps.pointer(&format!("/codex/{field}"))
                        .and_then(Value::as_bool)
                        == Some(true)
                });
                codex.insert((*field).to_string(), Value::Bool(supported));
            }
        }
        let max_windows = participants
            .iter()
            .map(|caps| {
                caps.pointer("/codex/max_context_window")
                    .and_then(Value::as_u64)
                    .filter(|window| *window > 0)
            })
            .collect::<Option<Vec<_>>>();
        if let Some(max_window) = max_windows.and_then(|windows| windows.into_iter().min()) {
            codex.insert("max_context_window".into(), serde_json::json!(max_window));
        }
        for field in CODEX_STRING_FIELDS {
            let values = participants
                .iter()
                .map(|caps| {
                    caps.pointer(&format!("/codex/{field}"))
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                })
                .collect::<Option<Vec<_>>>();
            if let Some(values) = values
                && let Some(first) = values.first()
                && values.iter().all(|value| value == first)
            {
                codex.insert((*field).to_string(), Value::String((*first).to_string()));
            }
        }
        merged_caps.insert("codex".into(), Value::Object(codex));
    }

    for caps in &participants {
        if let Some(obj) = caps.as_object() {
            for (key, value) in obj {
                if key == "input"
                    || key == "output"
                    || key == "codex"
                    || CAPABILITY_BOOLEAN_FIELDS.contains(&key.as_str())
                {
                    continue;
                }
                if !merged_caps.contains_key(key) {
                    merged_caps.insert(key.clone(), value.clone());
                }
            }
        }
    }

    merged.capabilities = Some(serde_json::Value::Object(merged_caps));
}

fn log_unknown_model_support(route: &str, direction: &str, field: &str, result: Option<bool>) {
    if result.is_none() {
        tracing::debug!(
            route = %route,
            direction = %direction,
            capability = %field,
            "capability support is unknown across the selected catalog models; omitted from the advertisement"
        );
    }
}

fn union_modality_field(
    participants: &[&serde_json::Value],
    direction: &str,
    field: &str,
) -> Option<bool> {
    union_values(participants.iter().map(|caps| {
        caps.get(direction)
            .and_then(|values| values.get(field))
            .and_then(Value::as_bool)
    }))
}

fn union_boolean_field(participants: &[&serde_json::Value], field: &str) -> Option<bool> {
    union_values(
        participants
            .iter()
            .map(|caps| caps.get(field).and_then(Value::as_bool)),
    )
}

fn union_values(values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut any_true = false;
    let mut any_unknown = false;
    let mut any_false = false;
    for value in values {
        match value {
            Some(true) => any_true = true,
            Some(false) => any_false = true,
            None => any_unknown = true,
        }
    }
    if any_true {
        Some(true)
    } else if any_false && !any_unknown {
        Some(false)
    } else {
        None
    }
}

fn apply_selected_declaration(
    declaration: &BindingDeclaration,
    mut limit: ModelLimitConfig,
) -> ModelLimitConfig {
    // A catalog-filled declaration is a PLACEHOLDER, not an operator
    // declaration (C8): a provider report that arrived later replaces it.
    // An operator's own value always wins, and the marker is cleared the
    // moment the operator authors the field.
    if declaration.from_catalog {
        return limit;
    }
    // Advertisement-fidelity merge semantics:
    // - a declared `input` or `output` direction REPLACES that direction
    //   wholesale (a present ModalitySet always serializes all five bools);
    //   an omitted direction leaves discovery intact, or stays unknown when
    //   discovery has no value;
    // - non-modality top-level keys merge discovered-first (declaration wins
    //   only on keys it carries);
    // - `attachment` is UPGRADE-ONLY: an existing `attachment: true` is
    //   never downgraded, and a declared `input.image: true` fills the key
    //   when absent. An explicit discovered/declared `attachment: false`
    //   always wins over absence (operator authority); never fabricated
    //   false from nothing.
    let declared_image = declaration
        .capabilities
        .as_ref()
        .and_then(|declared| declared.pointer("/input/image"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(declared) = declaration.capabilities.clone() {
        match limit.capabilities.take() {
            Some(Value::Object(mut existing)) => {
                if let Some(declared_obj) = declared.as_object() {
                    for (key, value) in declared_obj {
                        existing.insert(key.clone(), value.clone());
                    }
                }
                if declared_image
                    && existing.get("attachment").and_then(Value::as_bool) != Some(true)
                {
                    existing.insert("attachment".into(), Value::Bool(true));
                }
                limit.capabilities = Some(Value::Object(existing));
            }
            _ => {
                // Non-object discovered capabilities: a proper-object
                // declaration replaces wholesale (same operator-authority
                // rule as the merge arm, regardless of which modalities it
                // sets); a malformed non-object declaration is ignored —
                // capabilities stay as discovered (possibly None), keeping
                // both arms symmetric (M-1).
                if let Some(declared_obj) = declared.as_object() {
                    let mut replaced = declared_obj.clone();
                    if declared_image {
                        replaced
                            .entry("attachment".to_string())
                            .or_insert(Value::Bool(true));
                    }
                    limit.capabilities = Some(Value::Object(replaced));
                }
            }
        }
    }
    if let Some(context_window) = declaration.context_window {
        limit.context = context_window;
    }
    apply_selected_thinking(declaration, &mut limit);
    limit
}

/// Apply an operator-authored thinking contract after discovery. The profile
/// is scoped to this route binding, so it can replace stale reasoning metadata
/// without treating a shared model slug or learned cross-provider profile as
/// evidence.
fn apply_selected_thinking(declaration: &BindingDeclaration, limit: &mut ModelLimitConfig) {
    let declared_reasoning = declaration
        .capabilities
        .as_ref()
        .and_then(|capabilities| capabilities.get("reasoning"))
        .and_then(Value::as_bool);

    if declared_reasoning == Some(false) {
        limit.reasoning = Some(false);
        limit.options = None;
        limit.variants = None;
        set_reasoning_capability(&mut limit.capabilities, false);
        return;
    }

    let Some(profile) = &declaration.thinking else {
        if declared_reasoning == Some(true) {
            // The boolean declaration establishes reasoning capability, but
            // supplies no exact effort set. Do not retain potentially stale
            // variants or options from discovery.
            limit.reasoning = Some(true);
            limit.options = None;
            limit.variants = None;
        }
        return;
    };
    let levels = profile
        .supported
        .keys()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if levels.is_empty() {
        // An explicitly present empty profile has no advertised levels and
        // clears stale positive discovery for this binding.
        let supported = declared_reasoning == Some(true);
        limit.reasoning = Some(supported);
        limit.options = None;
        limit.variants = None;
        set_reasoning_capability(&mut limit.capabilities, supported);
        return;
    }

    limit.reasoning = Some(true);
    limit.variants = Some(canonical_reasoning_variants_for(&levels));
    let default = levels
        .contains(&ThinkingLevel::Medium)
        .then_some(ThinkingLevel::Medium)
        .or_else(|| levels.iter().next().copied());
    limit.options = default.map(|level| {
        serde_json::json!({
            "reasoningEffort": level.as_str(),
            "reasoning_effort": level.as_str()
        })
    });
    set_reasoning_capability(&mut limit.capabilities, true);
}

fn set_reasoning_capability(capabilities: &mut Option<Value>, supported: bool) {
    if capabilities.as_ref().is_none_or(|value| !value.is_object()) {
        *capabilities = Some(Value::Object(serde_json::Map::new()));
    }
    if let Some(object) = capabilities.as_mut().and_then(Value::as_object_mut) {
        object.insert("reasoning".into(), Value::Bool(supported));
    }
}

/// The catalog entry for one model id, by exact key. The single matcher for a
/// binding's own entry in a Known catalog: the snapshot path and the persisted
/// fact both call it, so they can never disagree about which entry is theirs.
fn catalog_entry_for_model(
    variants: &serde_json::Map<String, Value>,
    model: &str,
) -> Option<ModelLimitConfig> {
    variants
        .get(model)
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
}

// Empty metadata must not shadow a later independent catalog fallback.
fn is_informative(limit: &ModelLimitConfig) -> bool {
    limit.context > 0
        || limit.output > 0
        || limit.input.is_some_and(|input| input > 0)
        || limit.capabilities.is_some()
        || limit.reasoning.is_some()
        || limit.variants.is_some()
        || limit.name.is_some()
        || limit.description.is_some()
        || limit.options.is_some()
}

fn sanitize_capabilities(value: &Value) -> Value {
    let Some(object) = value.as_object() else {
        return Value::Object(serde_json::Map::new());
    };
    let mut sanitized = serde_json::Map::new();
    for field in CAPABILITY_BOOLEAN_FIELDS {
        if let Some(value) = object.get(*field).filter(|value| value.is_boolean()) {
            sanitized.insert((*field).to_string(), value.clone());
        }
    }
    for direction in ["input", "output"] {
        let Some(modalities) = object.get(direction).and_then(Value::as_object) else {
            continue;
        };
        let projected: serde_json::Map<String, Value> = modalities
            .iter()
            .filter(|(field, value)| {
                MODALITY_FIELDS.contains(&field.as_str()) && value.is_boolean()
            })
            .map(|(field, value)| (field.clone(), value.clone()))
            .collect();
        sanitized.insert(direction.to_string(), Value::Object(projected));
    }
    if let Some(codex) = object.get("codex").and_then(Value::as_object) {
        let mut projected = serde_json::Map::new();
        for field in CODEX_BOOLEAN_FIELDS {
            if let Some(value) = codex.get(*field).filter(|value| value.is_boolean()) {
                projected.insert((*field).to_string(), value.clone());
            }
        }
        for field in CODEX_STRING_FIELDS {
            if let Some(value) = codex.get(*field).filter(|value| value.is_string()) {
                projected.insert((*field).to_string(), value.clone());
            }
        }
        if let Some(max_context) = codex
            .get("max_context_window")
            .and_then(Value::as_u64)
            .filter(|window| *window > 0)
        {
            projected.insert("max_context_window".into(), serde_json::json!(max_context));
        }
        sanitized.insert("codex".into(), Value::Object(projected));
    }
    Value::Object(sanitized)
}

// Only credential bytes already literal in this raw first binding's JSON
// contribute here. This mirrors the original primary-slot contract without
// invoking any credential resolver or reading an external reference. An
// ordered pool never invents a primary; PreparedArc guards it independently.
fn literal_credential_for_fingerprint<'a>(
    config: &'a ModelWardenConfig,
    first: &'a ProviderConfig,
    metadata: Option<&ProviderConfig>,
) -> &'a str {
    if metadata.is_none() {
        return &first.api_key;
    }
    let Some(reference) = first.provider_ref.as_deref() else {
        return if first.api_key_ref.is_some()
            && first.auth_style != Some(mw_core::config::ProviderAuthStyle::None)
        {
            ""
        } else {
            &first.api_key
        };
    };
    let Some(model) = config.provider_models.get(reference) else {
        return &first.api_key;
    };
    let Some(account) = config.provider_accounts.get(&model.account_ref) else {
        return &first.api_key;
    };
    let Some(transport) = account.transports.get(&model.transport_ref) else {
        return &first.api_key;
    };
    if account.uses_secret_references()
        || transport.auth_style == mw_core::config::ProviderAuthStyle::None
    {
        ""
    } else {
        &account.api_key
    }
}

pub fn discovery_identity_fingerprint(config: &ModelWardenConfig) -> String {
    use sha2::{Digest, Sha256};
    let mut rows = Vec::new();
    let mut route_keys = config.route.keys().collect::<Vec<_>>();
    route_keys.sort();
    for route_key in route_keys {
        let Some(provider) = config.route[route_key].first() else {
            rows.push(format!("{route_key}\0empty"));
            continue;
        };
        // Pure metadata projection: never resolve a file/env source while hashing.
        let metadata = config.resolve_provider_metadata(provider).ok();
        let reference = provider.provider_ref.as_deref().unwrap_or(&provider.name);
        let resolved = metadata.as_ref().unwrap_or(provider);
        let credential = format!(
            "{:x}",
            Sha256::digest(
                literal_credential_for_fingerprint(config, provider, metadata.as_ref()).as_bytes()
            )
        );
        let auth_ref = resolved
            .auth
            .as_ref()
            .map(ProviderAuthConfig::credential_ref)
            .unwrap_or("");
        let declaration = provider
            .provider_ref
            .as_deref()
            .and_then(|reference| config.provider_models.get(reference))
            .and_then(|model| serde_json::to_string(model).ok())
            .unwrap_or_default();
        let thinking = provider
            .thinking
            .as_ref()
            .and_then(|profile| serde_json::to_string(profile).ok())
            .unwrap_or_default();
        rows.push(format!("{route_key}\0first\0{reference}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{:?}\0{}\0{credential}\0{auth_ref}\0{declaration}\0{thinking}\0{}",
            provider.priority,provider.name,provider.model,provider.format.as_wire_format(),resolved.model,resolved.endpoint,resolved.format.as_wire_format(),resolved.auth_style,
            config.provider_security.chatgpt_trusted_proxy_origins.join(","),if metadata.is_some(){"valid"}else{"invalid"}));
    }
    rows.push(format!(
        "\0thinking_vocabulary={:?}",
        config.proxy.thinking_vocabulary
    ));
    rows.push(format!(
        "\0infer_legacy_reasoning_efforts={}",
        config.proxy.infer_legacy_reasoning_efforts
    ));
    rows.sort();
    format!("{:x}", Sha256::digest(rows.join("\n").as_bytes()))
}

#[cfg(test)]
async fn probe_source(
    semaphore: &tokio::sync::Semaphore,
    client: &reqwest::Client,
    provider: &ProviderConfig,
    provider_security: &ProviderSecurityConfig,
) -> ProviderObservation {
    probe_source_observed(
        semaphore,
        client,
        provider,
        provider_security,
        true,
        &mut None,
    )
    .await
}

#[cfg(test)]
async fn probe_source_observed(
    semaphore: &tokio::sync::Semaphore,
    client: &reqwest::Client,
    provider: &ProviderConfig,
    provider_security: &ProviderSecurityConfig,
    infer_efforts: bool,
    oauth_generation: &mut Option<crate::provider_auth::OAuthCredentialGeneration>,
) -> ProviderObservation {
    probe_source_with_authority(
        semaphore,
        client,
        provider,
        provider_security,
        infer_efforts,
        oauth_generation,
        &mut None,
    )
    .await
    .observation
}

async fn probe_source_with_authority(
    semaphore: &tokio::sync::Semaphore,
    client: &reqwest::Client,
    provider: &ProviderConfig,
    provider_security: &ProviderSecurityConfig,
    infer_efforts: bool,
    oauth_generation: &mut Option<crate::provider_auth::OAuthCredentialGeneration>,
    credential_expires_at: &mut Option<i64>,
) -> SourceProbeObservation {
    let _permit = semaphore
        .acquire()
        .await
        .expect("semaphore should not be closed");

    let oauth_configured =
        !matches!(
            discovery_auth_style_for_provider(provider),
            DiscoveryAuthStyle::None
        ) && matches!(&provider.auth, Some(ProviderAuthConfig::OpenAiOAuth { .. }));
    // Claude.ai subscription OAuth never leaves the proxy: an OAuth account on
    // Anthropic format, or an `sk-ant-oat`/`sk-ant-ort` token in any format,
    // gets no request at all (the Judge's own rule). Checked before every
    // branch, the Ollama metadata one included.
    if mw_core::judge_core::judge_credential_refusal(
        &provider.format,
        oauth_configured,
        discovery_api_key(provider),
    )
    .is_some()
    {
        return SourceProbeObservation::non_fact(ProviderObservation::Blocked);
    }

    let oauth = if !matches!(
        discovery_auth_style_for_provider(provider),
        DiscoveryAuthStyle::None
    ) && let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) =
        &provider.auth
    {
        // Match forwarding authority: OAuth supports OpenAI transports and
        // never falls back to leftover static keys on another format/failure.
        if !matches!(
            provider.format,
            ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
        ) {
            return SourceProbeObservation::non_fact(ProviderObservation::Failed);
        }
        let credential = match tokio::time::timeout(
            DISCOVERY_TIMEOUT,
            crate::provider_auth::observe_openai_oauth_credential(
                client,
                credential_ref,
                false,
                300,
            ),
        )
        .await
        {
            Ok(Ok(observed)) => {
                *oauth_generation = Some(observed.generation);
                match observed.credential {
                    Ok(credential) => credential,
                    Err(error)
                        if error.kind
                            != crate::provider_auth::OpenAiOAuthRefreshErrorKind::Transient =>
                    {
                        return SourceProbeObservation::non_fact(ProviderObservation::AccessDenied);
                    }
                    Err(_) => return SourceProbeObservation::non_fact(ProviderObservation::Failed),
                }
            }
            Ok(Err(error))
                if error.kind != crate::provider_auth::OpenAiOAuthRefreshErrorKind::Transient =>
            {
                return SourceProbeObservation::non_fact(ProviderObservation::AccessDenied);
            }
            _ => return SourceProbeObservation::non_fact(ProviderObservation::Failed),
        };
        let trusted_subscription_endpoint =
            is_chatgpt_subscription_endpoint(&provider.endpoint, provider_security);
        if credential.is_chatgpt_subscription() != trusted_subscription_endpoint {
            return SourceProbeObservation::non_fact(ProviderObservation::Blocked);
        }
        *credential_expires_at = credential.expires_at;
        Some((credential_ref, credential))
    } else {
        None
    };

    if let Some((credential_ref, credential)) = &oauth
        && credential.is_chatgpt_subscription()
    {
        // Private picker use is Responses-only, like forwarding and owner identity.
        if provider.format != ProviderFormat::OpenAIResponses {
            return SourceProbeObservation {
                observation: ProviderObservation::Blocked,
                producer_origin: SourceProducerOrigin::PrivateSubscriptionPicker,
            };
        }
        let catalog = fetch_chatgpt_catalog_with_authority(
            client,
            &provider.endpoint,
            credential_ref,
            provider_security,
            oauth_generation,
            credential_expires_at,
        )
        .await;
        SourceProbeObservation {
            observation: match catalog {
                Ok(catalog) => ProviderObservation::Known(Box::new(ModelLimitConfig {
                    context: 0,
                    input: None,
                    output: 0,
                    reasoning: None,
                    options: None,
                    variants: Some(
                        catalog
                            .metadata
                            .into_iter()
                            .map(|(k, v)| (k, serde_json::to_value(v).unwrap_or_default()))
                            .collect(),
                    ),
                    name: None,
                    description: None,
                    capabilities: None,
                })),
                Err(error) if error.kind == ChatGptCatalogErrorKind::Authentication => {
                    ProviderObservation::AccessDenied
                }
                Err(error) if error.kind == ChatGptCatalogErrorKind::Blocked => {
                    ProviderObservation::Blocked
                }
                Err(_) => ProviderObservation::Failed,
            },
            producer_origin: SourceProducerOrigin::PrivateSubscriptionPicker,
        }
    } else if is_ollama_metadata_provider(&provider.endpoint, &provider.format) {
        let observation = async {
            let result = fetch_ollama_model_limit_with_oauth(
                client,
                provider,
                oauth.as_ref().map(|(_, credential)| credential),
                infer_efforts,
            )
            .await;
            if let ProviderObservation::Known(limit) = &result {
                let mut limit = (**limit).clone();
                let model = provider.model.clone();
                limit.variants = Some(
                    serde_json::json!({ model: serde_json::to_value(&limit).unwrap_or_default() }),
                );
                return ProviderObservation::Known(Box::new(limit));
            }
            result
        }
        .await;
        SourceProbeObservation {
            observation,
            producer_origin: SourceProducerOrigin::OrdinaryProviderReport,
        }
    } else {
        let observation = async {
            let models_url = match models_url_for_format(&provider.endpoint, &provider.format) {
                Some(url) => url,
                None => return ProviderObservation::Failed,
            };
            let mut req = client.get(&models_url).timeout(DISCOVERY_TIMEOUT);
            req = match &oauth {
                Some((_, credential)) => req.bearer_auth(&credential.access_token),
                None => apply_discovery_auth(req, provider),
            };
            // Anthropic answers every request without `anthropic-version` with a
            // 400, so the list failed and the model showed no limits.
            req = crate::forward::apply_format_headers(req, &provider.format);
            let request = match req.build() {
                Ok(request) => request,
                Err(_) => return ProviderObservation::Failed,
            };
            let negotiate = oauth.is_none()
                && matches!(
                    provider.auth_style,
                    None | Some(mw_core::config::ProviderAuthStyle::FormatDefault)
                );
            let response = match mw_core::catalog_http::get_catalog(
                client,
                &models_url,
                request.headers().clone(),
                negotiate,
                DISCOVERY_TIMEOUT,
            )
            .await
            {
                Ok(response) => response,
                Err(_) => return ProviderObservation::Failed,
            };
            if let Some(failure) = catalog_http_failure(&response) {
                return failure;
            }
            let body: Value = match response.json().await {
                Ok(b) => b,
                Err(_) => return ProviderObservation::Failed,
            };
            let entries = parse_model_entries(&body);
            let mut catalog: HashMap<String, ModelLimitConfig> = HashMap::new();
            let gemini = provider.format == ProviderFormat::Gemini;
            for entry in entries {
                // Google names its models `models/{id}` and has no `id` field.
                let entry_id = entry
                    .get("id")
                    .or_else(|| gemini.then(|| entry.get("name")).flatten())
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if entry_id.is_empty() {
                    continue;
                }
                if gemini {
                    // A binding may name the model with or without Google's
                    // prefix (the native transport accepts both), so both select it.
                    if let Some(limit) = gemini_model_limit(entry) {
                        if let Some(bare) = entry_id.strip_prefix("models/") {
                            catalog.entry(bare.to_string()).or_insert(limit.clone());
                        }
                        catalog.entry(entry_id.to_string()).or_insert(limit);
                    }
                    continue;
                }
                let anthropic = (provider.format == ProviderFormat::Anthropic)
                    .then(|| anthropic_model_limit(entry))
                    .flatten();
                if let Some(limit) =
                    anthropic.or_else(|| extract_limit_with_policy(entry, infer_efforts))
                {
                    catalog.entry(entry_id.to_string()).or_insert(limit);
                }
            }
            if catalog.is_empty() {
                return ProviderObservation::Unknown;
            }
            ProviderObservation::Known(Box::new(ModelLimitConfig {
                context: 0,
                input: None,
                output: 0,
                reasoning: None,
                options: None,
                variants: Some(
                    catalog
                        .into_iter()
                        .map(|(k, v)| (k, serde_json::to_value(v).unwrap_or_default()))
                        .collect(),
                ),
                name: None,
                description: None,
                capabilities: None,
            }))
        }
        .await;
        SourceProbeObservation {
            observation,
            producer_origin: SourceProducerOrigin::OrdinaryProviderReport,
        }
    }
}

/// Strip trailing completion-path segments (`/chat/completions`,
/// `/messages`, `/responses`) so full-path transport endpoints derive the
/// correct base URL for sibling resource paths (catalog, forwarding).
pub(crate) fn strip_completion_path_suffix(endpoint: &str) -> &str {
    let mut base = endpoint.trim_end_matches('/');
    loop {
        let stripped = base
            .strip_suffix("/chat/completions")
            .or_else(|| base.strip_suffix("/messages"))
            .or_else(|| base.strip_suffix("/responses"));
        match stripped {
            Some(rest) => base = rest.trim_end_matches('/'),
            None => return base,
        }
    }
}

fn models_url_for_format(endpoint: &str, format: &ProviderFormat) -> Option<String> {
    // OpenCode Go lists models at a fixed URL per address; the inference/go
    // family bases have no models list of their own.
    if let Some(address) = mw_core::config::opencode_go_address(endpoint) {
        return Some(address.models_url().to_string());
    }
    if *format == ProviderFormat::Gemini {
        return gemini_models_url(endpoint);
    }
    // A configured query string stays on the list URL, after the path.
    let (endpoint, query) = match endpoint.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (endpoint, None),
    };
    let base = match format {
        ProviderFormat::Bedrock | ProviderFormat::Mcp => return None,
        _ => endpoint.trim_end_matches('/'),
    };

    if base.is_empty() {
        return None;
    }

    let url = format!(
        "{}/v1/models",
        strip_completion_path_suffix(base)
            .trim_end_matches("/v1")
            .trim_end_matches('/')
    );
    let mut params: Vec<&str> = query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .filter(|param| !param.is_empty())
        .collect();
    // Anthropic pages its list at 20, newest first, so an older model named
    // on a route would drop off the first page; 1000 is its documented
    // maximum. Other Anthropic-format gateways keep the plain URL, and a
    // configured `limit` is kept as it is.
    if *format == ProviderFormat::Anthropic
        && is_anthropic_api_host(&url)
        && !params
            .iter()
            .any(|param| param.split('=').next() == Some("limit"))
    {
        params.push("limit=1000");
    }
    if params.is_empty() {
        Some(url)
    } else {
        Some(format!("{url}?{}", params.join("&")))
    }
}

/// Google's model list for a native Gemini binding: `{version}/models`, the
/// sibling of the binding's `models/{model}:generateContent` (the same base the
/// native transport derives), at the list's documented page maximum (1000) so
/// a model named on a route is on the first page. A configured query is kept,
/// and a configured `pageSize` wins.
fn gemini_models_url(endpoint: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(endpoint).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    let path = url.path().trim_end_matches('/').to_owned();
    let prefix = if let Some((prefix, _)) = path.rsplit_once("/models/") {
        prefix
    } else if let Some(prefix) = path.strip_suffix("/models") {
        prefix
    } else if path.is_empty() {
        "/v1beta"
    } else {
        path.as_str()
    };
    url.set_path(&format!("{prefix}/models"));
    url.set_fragment(None);
    if !url.query_pairs().any(|(key, _)| key == "pageSize") {
        url.query_pairs_mut().append_pair("pageSize", "1000");
    }
    Some(url.to_string())
}

fn is_anthropic_api_host(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|url| {
        url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case("api.anthropic.com"))
    })
}

fn parse_model_entries(body: &Value) -> Vec<&Value> {
    if let Some(data) = body.get("data").and_then(|v| v.as_array()) {
        return data.iter().collect();
    }
    // Google's native list (`models.list`).
    if let Some(models) = body.get("models").and_then(|v| v.as_array()) {
        return models.iter().collect();
    }
    Vec::new()
}

fn discovery_source_key(
    config: &ModelWardenConfig,
    provider: &ProviderConfig,
) -> DiscoverySourceKey {
    // ChatGPT subscription takes priority
    if !matches!(
        discovery_auth_style_for_provider(provider),
        DiscoveryAuthStyle::None
    ) && matches!(provider.format, ProviderFormat::OpenAIResponses)
        && let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = &provider.auth
        && is_chatgpt_subscription_endpoint(&provider.endpoint, &config.provider_security)
    {
        return DiscoverySourceKey::ChatGpt {
            endpoint: provider.endpoint.trim_end_matches('/').to_string(),
            credential_ref: credential_ref.clone(),
        };
    }

    if !matches!(
        discovery_auth_style_for_provider(provider),
        DiscoveryAuthStyle::None
    ) && let Some(ProviderAuthConfig::OpenAiOAuth { credential_ref }) = &provider.auth
    {
        return DiscoverySourceKey::OAuth {
            endpoint: provider.endpoint.trim_end_matches('/').to_owned(),
            format: provider.format.as_wire_format().into(),
            credential_ref: credential_ref.clone(),
            model: is_ollama_metadata_provider(&provider.endpoint, &provider.format)
                .then(|| provider.model.clone()),
        };
    }

    // Ollama always includes model
    if is_ollama_metadata_provider(&provider.endpoint, &provider.format) {
        let auth_style = discovery_auth_style_for_provider(provider);
        return DiscoverySourceKey::Ollama {
            endpoint: provider.endpoint.trim_end_matches('/').to_owned(),
            auth_style: auth_style.as_wire().into(),
            credential_hash: crate::auth::sha256_hex(
                if matches!(auth_style, DiscoveryAuthStyle::None) {
                    b""
                } else {
                    discovery_api_key(provider).as_bytes()
                },
            ),
            model: provider.model.clone(),
        };
    }

    // Inventory (non-Ollama, non-ChatGPT)
    if let Some(account_ref) = config.provider_account_ref(provider) {
        let transport_ref = provider
            .provider_ref
            .as_deref()
            .and_then(|provider_ref| config.provider_models.get(provider_ref))
            .map(|model| model.transport_ref.clone())
            .unwrap_or_default();
        DiscoverySourceKey::Inventory {
            account_ref: account_ref.to_string(),
            transport_ref,
        }
    } else {
        let auth_style = discovery_auth_style_for_provider(provider);
        let credential = if matches!(auth_style, DiscoveryAuthStyle::None) {
            ""
        } else {
            discovery_api_key(provider)
        };
        DiscoverySourceKey::Legacy {
            endpoint: provider.endpoint.trim_end_matches('/').to_owned(),
            format: provider.format.as_wire_format().to_string(),
            auth_style: auth_style.as_wire().to_string(),
            bearer_negotiation: matches!(
                provider.auth_style,
                None | Some(mw_core::config::ProviderAuthStyle::FormatDefault)
            ) && auth_style == DiscoveryAuthStyle::XApiKey,
            credential_hash: crate::auth::sha256_hex(credential.as_bytes()),
        }
    }
}

fn apply_discovery_auth(
    request: reqwest::RequestBuilder,
    provider: &ProviderConfig,
) -> reqwest::RequestBuilder {
    let style = discovery_auth_style_for_provider(provider);
    let api_key = discovery_api_key(provider);
    match style {
        DiscoveryAuthStyle::None => request,
        DiscoveryAuthStyle::XApiKey => {
            if !api_key.is_empty() {
                request.header("x-api-key", api_key)
            } else {
                request
            }
        }
        DiscoveryAuthStyle::GoogApiKey => {
            if !api_key.is_empty() {
                request.header("x-goog-api-key", api_key)
            } else {
                request
            }
        }
        DiscoveryAuthStyle::Bearer => {
            if !api_key.is_empty() {
                request.header("Authorization", format!("Bearer {api_key}"))
            } else {
                request
            }
        }
    }
}

fn discovery_api_key(provider: &ProviderConfig) -> &str {
    provider
        .api_keys
        .first()
        .map(String::as_str)
        .unwrap_or(provider.api_key.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryAuthStyle {
    Bearer,
    XApiKey,
    /// Google's API-key header (`x-goog-api-key`), the native Gemini default.
    GoogApiKey,
    None,
}

impl DiscoveryAuthStyle {
    fn as_wire(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::XApiKey => "x_api_key",
            Self::GoogApiKey => "x_goog_api_key",
            Self::None => "none",
        }
    }
}

fn discovery_auth_style_for_provider(provider: &ProviderConfig) -> DiscoveryAuthStyle {
    let explicit = provider.auth_style.clone().unwrap_or_default();
    match explicit {
        mw_core::config::ProviderAuthStyle::None => DiscoveryAuthStyle::None,
        mw_core::config::ProviderAuthStyle::XApiKey => DiscoveryAuthStyle::XApiKey,
        mw_core::config::ProviderAuthStyle::Bearer => DiscoveryAuthStyle::Bearer,
        mw_core::config::ProviderAuthStyle::FormatDefault => match provider.format {
            ProviderFormat::Anthropic => DiscoveryAuthStyle::XApiKey,
            // The header the native transport sends (`forward::apply_provider_auth`).
            ProviderFormat::Gemini => DiscoveryAuthStyle::GoogApiKey,
            _ => DiscoveryAuthStyle::Bearer,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DiscoverySourceKey {
    Inventory {
        account_ref: String,
        transport_ref: String,
    },
    Legacy {
        endpoint: String,
        format: String,
        auth_style: String,
        bearer_negotiation: bool,
        credential_hash: String,
    },
    Ollama {
        endpoint: String,
        auth_style: String,
        credential_hash: String,
        model: String,
    },
    OAuth {
        endpoint: String,
        format: String,
        credential_ref: String,
        // Ollama's show endpoint is per model, including when reached through
        // an OpenAI-compatible transport with OAuth authority.
        model: Option<String>,
    },
    ChatGpt {
        endpoint: String,
        credential_ref: String,
    },
}

#[cfg(test)]
fn extract_limit(entry: &Value) -> Option<ModelLimitConfig> {
    extract_limit_with_policy(entry, true)
}

/// `infer_efforts` mirrors `proxy.infer_legacy_reasoning_efforts`: it only
/// governs the bare legacy boolean path; declared efforts are never touched.
fn extract_limit_with_policy(entry: &Value, infer_efforts: bool) -> Option<ModelLimitConfig> {
    let context = context_value(entry);
    let output = output_value(entry);
    let dialect = openrouter_reasoning_dialect(entry);
    let legacy_reasoning = reasoning_meta(entry);
    // Strong signals (catalog `reasoning` object, legacy bools) outrank the
    // weak `supported_parameters` advertisement, which only fires when no
    // stronger signal exists.
    let weak_reasoning =
        legacy_reasoning.is_none() && dialect.is_none() && supported_parameters_reasoning(entry);
    if context.is_none()
        && output.is_none()
        && dialect.is_none()
        && legacy_reasoning.is_none()
        && !weak_reasoning
    {
        return None;
    }

    let mut limit = if let Some(dialect) = dialect {
        ModelLimitConfig {
            context: context.unwrap_or(0),
            input: None,
            output: output.unwrap_or(0),
            reasoning: Some(true),
            options: dialect.options,
            variants: dialect.variants,
            name: None,
            description: None,
            capabilities: None,
        }
    } else if weak_reasoning {
        // Weak advertisement only: no level detail is known, so variants and
        // options stay empty (make_config would auto-fill them).
        ModelLimitConfig {
            context: context.unwrap_or(0),
            input: None,
            output: output.unwrap_or(0),
            reasoning: Some(true),
            options: None,
            variants: None,
            name: None,
            description: None,
            capabilities: None,
        }
    } else {
        make_config_with_policy(
            context.unwrap_or(0),
            output.unwrap_or(0),
            legacy_reasoning,
            infer_efforts,
        )
    };
    limit.capabilities = entry.get("capabilities").map(sanitize_capabilities);
    Some(limit)
}

/// The largest context or output an Anthropic list entry may report; the
/// models.dev import uses the same bound.
const ANTHROPIC_MAX_LIMIT: u64 = 50_000_000;

/// One entry of Anthropic's own Models API (`type: "model"`): the context
/// window is `max_input_tokens`, the output cap `max_tokens`, and
/// `capabilities` is a tree of `{"supported": bool}` leaves. Only
/// Anthropic-format lists come here, so another provider's `max_tokens` or
/// `capabilities` keeps the generic meaning. `None` hands the entry to the
/// generic reader.
fn anthropic_model_limit(entry: &Value) -> Option<ModelLimitConfig> {
    if entry.get("type").and_then(Value::as_str) != Some("model") {
        return None;
    }
    // The reply is untrusted: a limit is a positive integer within the
    // catalog import's bound, or it is dropped.
    let positive = |field: &str| {
        entry
            .get(field)
            .and_then(Value::as_u64)
            .filter(|v| (1..=ANTHROPIC_MAX_LIMIT).contains(v))
    };
    let context = positive("max_input_tokens");
    let output = positive("max_tokens");
    let tree = entry.get("capabilities").filter(|tree| tree.is_object());
    if context.is_none() && output.is_none() && tree.is_none() {
        return None;
    }
    let mut limit = ModelLimitConfig {
        context: context.unwrap_or(0),
        input: None,
        output: output.unwrap_or(0),
        reasoning: None,
        options: None,
        variants: None,
        name: None,
        description: None,
        capabilities: None,
    };
    let Some(tree) = tree else {
        return Some(limit);
    };
    let supported = |path: &[&str]| {
        path.iter()
            .try_fold(tree, |node, key| node.get(*key))
            .and_then(|node| node.get("supported"))
            .and_then(Value::as_bool)
    };
    let image = supported(&["image_input"]);
    let pdf = supported(&["pdf_input"]);
    let mut input = serde_json::Map::new();
    input.insert("text".into(), Value::Bool(true));
    if let Some(image) = image {
        input.insert("image".into(), Value::Bool(image));
    }
    if let Some(pdf) = pdf {
        input.insert("pdf".into(), Value::Bool(pdf));
    }
    let mut capabilities = serde_json::Map::new();
    // An inference, not a provider claim: Anthropic lists no tool-use
    // capability, and every Messages model takes tools. A `tool_use` leaf, if
    // Anthropic adds one, wins.
    capabilities.insert(
        "toolcall".into(),
        Value::Bool(supported(&["tool_use"]).unwrap_or(true)),
    );
    if image.is_some() || pdf.is_some() {
        capabilities.insert(
            "attachment".into(),
            Value::Bool(image == Some(true) || pdf == Some(true)),
        );
    }
    capabilities.insert("input".into(), Value::Object(input));
    capabilities.insert("output".into(), json!({"text": true}));
    if let Some(thinking) = supported(&["thinking"]) {
        capabilities.insert("reasoning".into(), Value::Bool(thinking));
        if thinking {
            limit.reasoning = Some(true);
            // The levels Anthropic names, so the thinking wire sends levels
            // (`output_config.effort`), never a budget these models reject.
            // Off is offered only where `thinking: disabled` is accepted.
            let mut efforts: Vec<&str> = ["low", "medium", "high", "xhigh", "max"]
                .into_iter()
                .filter(|level| supported(&["effort", *level]) == Some(true))
                .collect();
            if !efforts.is_empty() && supported(&["thinking", "types", "disabled"]) == Some(true) {
                efforts.push("none");
            }
            limit.variants = Some(reasoning_variants(&efforts))
                .filter(|variants| variants.as_object().is_some_and(|v| !v.is_empty()));
            // An inference from Anthropic's model table, not a provider claim:
            // the thinking models without manual budgets (`thinking.types.enabled`,
            // Claude 4.7 and later) are the ones that answer `temperature` with
            // a 400; 4.6 and Haiku 4.5 keep both. `false` lets the per-binding
            // parameter drop remove it for every client; otherwise undeclared.
            if supported(&["thinking", "types", "enabled"]) == Some(false) {
                capabilities.insert("temperature".into(), Value::Bool(false));
            }
        }
    }
    limit.capabilities = Some(sanitize_capabilities(&Value::Object(capabilities)));
    Some(limit)
}

/// One model of Google's native list: `inputTokenLimit` (the context window),
/// `outputTokenLimit` and `thinking`. Only models that serve
/// `generateContent` count (the list also names embedding and other models).
/// The reply is untrusted: a limit is a positive integer within the import
/// bound or it is dropped, and `thinking` is read only as a boolean. Tool
/// calling and input modalities are not in the list, so they stay unknown.
fn gemini_model_limit(entry: &Value) -> Option<ModelLimitConfig> {
    let generates = entry
        .get("supportedGenerationMethods")
        .and_then(Value::as_array)
        .is_some_and(|methods| {
            methods
                .iter()
                .any(|method| method.as_str() == Some("generateContent"))
        });
    if !generates {
        return None;
    }
    let positive = |field: &str| {
        entry
            .get(field)
            .and_then(Value::as_u64)
            .filter(|v| (1..=ANTHROPIC_MAX_LIMIT).contains(v))
    };
    let context = positive("inputTokenLimit");
    let output = positive("outputTokenLimit");
    let thinking = entry.get("thinking").and_then(Value::as_bool);
    if context.is_none() && output.is_none() && thinking.is_none() {
        return None;
    }
    let capabilities =
        thinking.map(|thinking| sanitize_capabilities(&json!({"reasoning": thinking})));
    Some(ModelLimitConfig {
        context: context.unwrap_or(0),
        input: None,
        output: output.unwrap_or(0),
        reasoning: thinking.filter(|thinking| *thinking),
        options: None,
        variants: None,
        name: None,
        description: None,
        capabilities,
    })
}

fn context_value(entry: &Value) -> Option<u64> {
    entry
        .get("context_length")
        .or_else(|| entry.get("context"))
        .or_else(|| entry.get("max_context_tokens"))
        .or_else(|| entry.get("context_window"))
        .or_else(|| entry.get("input_limit"))
        .or_else(|| {
            entry
                .get("capabilities")
                .and_then(|c| c.get("limits"))
                .and_then(|l| l.get("max_context_window_tokens"))
        })
        .or_else(|| entry.get("max_tokens_input"))
        .or_else(|| entry.get("max_input_tokens"))
        .and_then(|v| v.as_u64())
}

fn output_value(entry: &Value) -> Option<u64> {
    entry
        .get("max_completion_tokens")
        .or_else(|| entry.get("output"))
        .or_else(|| entry.get("max_output_tokens"))
        .or_else(|| {
            entry
                .get("capabilities")
                .and_then(|c| c.get("limits"))
                .and_then(|l| l.get("max_output_tokens"))
        })
        .or_else(|| entry.get("max_tokens_output"))
        .and_then(|v| v.as_u64())
}

/// Like [`make_config`], but when `infer_efforts` is `false` a bare reasoning
/// flag yields `reasoning: true` with no variants or options, the same shape
/// as the weak `supported_parameters` advertisement.
fn make_config_with_policy(
    context: u64,
    output: u64,
    reasoning: Option<bool>,
    infer_efforts: bool,
) -> ModelLimitConfig {
    let mut limit = make_config(context, output, reasoning);
    if !infer_efforts && reasoning == Some(true) {
        limit.options = None;
        limit.variants = None;
    }
    limit
}

fn make_config(context: u64, output: u64, reasoning: Option<bool>) -> ModelLimitConfig {
    let (options, variants) = if reasoning == Some(true) {
        (
            Some(serde_json::json!({"reasoning_effort": "medium"})),
            Some(serde_json::json!({
                "low": {"reasoning_effort": "low"},
                "medium": {"reasoning_effort": "medium"},
                "high": {"reasoning_effort": "high"},
                "none": {"reasoning_effort": "none"}
            })),
        )
    } else {
        (None, None)
    };
    ModelLimitConfig {
        context,
        input: None,
        output,
        reasoning,
        options,
        variants,
        name: None,
        description: None,
        capabilities: None,
    }
}

fn reasoning_meta(entry: &Value) -> Option<bool> {
    if entry.get("reasoning_effort").and_then(|v| v.as_bool()) == Some(true)
        || entry.get("custom_reasoning").and_then(|v| v.as_bool()) == Some(true)
    {
        Some(true)
    } else {
        None
    }
}

/// OpenRouter catalog-dialect reasoning advertisement extracted from a model
/// entry's `reasoning` object.
#[derive(Debug, Clone, PartialEq)]
struct OpenRouterReasoningDialect {
    /// Variants keyed by canonical level name; each variant's
    /// `reasoning_effort` preserves the raw wire token verbatim.
    variants: Option<Value>,
    /// Default effort options, present only when `default_effort` parses to a
    /// canonical level.
    options: Option<Value>,
}

/// Parse the OpenRouter catalog dialect: a `reasoning` object carrying
/// `supported_efforts` (array of wire effort tokens), `mandatory`
/// (always-thinking), and `default_effort` (default wire token).
///
/// Effort tokens are synonym-folded to canonical level keys via
/// [`ThinkingLevel::parse`]; tokens that do not parse are dropped, never
/// guessed. Distinct xhigh/max values remain separate, and exact canonical
/// names beat aliases such as ultra regardless of source order.
/// `mandatory: true` removes the Off slot from an enumerated set;
/// with NO enumerated efforts it only signals "reasoning always on" and
/// advertises capability without inventing a level vocabulary.
fn openrouter_reasoning_dialect(entry: &Value) -> Option<OpenRouterReasoningDialect> {
    let reasoning = entry.get("reasoning")?;
    let efforts = reasoning.get("supported_efforts").and_then(Value::as_array);
    let mandatory = reasoning.get("mandatory").and_then(Value::as_bool) == Some(true);
    let default_effort = reasoning.get("default_effort").and_then(Value::as_str);
    if efforts.is_none() && !mandatory && default_effort.is_none() {
        return None;
    }

    let variants = if let Some(tokens) = efforts {
        let profile =
            mw_core::thinking::ThinkingProfile::from_pairs(tokens.iter().filter_map(|token| {
                let raw = token.as_str()?;
                ThinkingLevel::parse(raw)?;
                Some((raw, mw_core::thinking::WireLevel::Str(raw.to_string())))
            }));
        let mut variants = serde_json::Map::new();
        for (level, wire) in profile.supported {
            let mw_core::thinking::WireLevel::Str(raw) = wire else {
                continue;
            };
            variants.insert(
                level.as_str().to_string(),
                serde_json::json!({ "reasoning_effort": raw }),
            );
        }
        if variants.is_empty() {
            None
        } else {
            if mandatory {
                variants.remove(ThinkingLevel::Off.as_str());
            }
            Some(Value::Object(variants))
        }
    } else {
        // `mandatory` without an enumeration only says "reasoning is always
        // on" — it does NOT name the accepted levels, so building a default
        // {low,medium,high} set would fabricate vocabulary the model may not
        // speak. Advertise capability without level detail instead.
        None
    };

    let options = default_effort
        .filter(|raw| ThinkingLevel::parse(raw).is_some())
        .map(|raw| serde_json::json!({ "reasoning_effort": raw }));

    Some(OpenRouterReasoningDialect { variants, options })
}

/// Weak reasoning advertisement: `supported_parameters` merely lists
/// `"reasoning"` without any level detail.
fn supported_parameters_reasoning(entry: &Value) -> bool {
    entry
        .get("supported_parameters")
        .and_then(Value::as_array)
        .is_some_and(|params| {
            params
                .iter()
                .any(|param| param.as_str() == Some("reasoning"))
        })
}

fn is_ollama_metadata_provider(endpoint: &str, format: &ProviderFormat) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    if matches!(format, ProviderFormat::Ollama) {
        return true;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let default_port = matches!(url.scheme(), "https" if url.port() == Some(443) || url.port().is_none())
        || matches!(url.scheme(), "http" if url.port() == Some(80) || url.port().is_none());
    url.scheme() == "https" && host.eq_ignore_ascii_case("ollama.com") && default_port
}

fn ollama_show_url(endpoint: &str) -> Option<String> {
    let mut url = reqwest::Url::parse(endpoint).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    // Endpoints may be a gateway base, an OpenAI-compatible base or a native
    // Ollama resource. Remove only a recognized terminal resource, retaining
    // the gateway's exact path (including case and percent-encoded bytes).
    let path = url.path().trim_end_matches('/');
    let prefix = [
        "/v1/chat/completions",
        "/api/generate",
        "/api/chat",
        "/api/show",
        "/v1",
        "/api",
    ]
    .iter()
    .find_map(|suffix| path.strip_suffix(suffix))
    .unwrap_or(path);
    url.set_path(&format!("{prefix}/api/show"));
    Some(url.into())
}

#[cfg(test)]
fn extract_ollama_show_limit(body: &Value) -> Option<ModelLimitConfig> {
    extract_ollama_show_limit_with_policy(body, true)
}

fn extract_ollama_show_limit_with_policy(
    body: &Value,
    infer_efforts: bool,
) -> Option<ModelLimitConfig> {
    let model_info = body.get("model_info")?;
    let mut context = None;
    for (key, value) in model_info.as_object()? {
        if !key.ends_with(".context_length") {
            continue;
        }
        let Some(candidate) = value.as_u64() else {
            continue;
        };
        if candidate == 0 {
            continue;
        }
        context = Some(match context {
            Some(existing) if candidate < existing => candidate,
            Some(existing) => existing,
            None => candidate,
        });
    }
    let context = context?;
    let reasoning = body
        .get("capabilities")
        .and_then(|c| c.as_array())
        .map(|arr| arr.iter().any(|v| v.as_str() == Some("thinking")))
        .filter(|r| *r);
    Some(make_config_with_policy(
        context,
        0,
        reasoning,
        infer_efforts,
    ))
}

#[cfg(test)]
async fn fetch_ollama_model_limit(
    client: &reqwest::Client,
    provider: &ProviderConfig,
) -> ProviderObservation {
    fetch_ollama_model_limit_with_oauth(client, provider, None, true).await
}

async fn fetch_ollama_model_limit_with_oauth(
    client: &reqwest::Client,
    provider: &ProviderConfig,
    oauth: Option<&crate::provider_auth::OpenAiOAuthCredential>,
    infer_efforts: bool,
) -> ProviderObservation {
    let Some(url) = ollama_show_url(&provider.endpoint) else {
        return ProviderObservation::Failed;
    };
    if !is_ollama_metadata_provider(&provider.endpoint, &provider.format) {
        return ProviderObservation::Failed;
    }
    let mut req = client
        .post(&url)
        .timeout(DISCOVERY_TIMEOUT)
        .json(&serde_json::json!({"model": provider.model.as_str()}));
    req = match oauth {
        Some(credential) => req.bearer_auth(&credential.access_token),
        None => apply_discovery_auth(req, provider),
    };
    let response = match req.send().await {
        Ok(r) => r,
        Err(_) => return ProviderObservation::Failed,
    };
    if let Some(failure) = catalog_http_failure(&response) {
        return failure;
    }
    let body: Value = match response.json().await {
        Ok(b) => b,
        Err(_) => return ProviderObservation::Failed,
    };
    match extract_ollama_show_limit_with_policy(&body, infer_efforts) {
        Some(limit) => ProviderObservation::Known(Box::new(limit)),
        None => ProviderObservation::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::thinking::WireLevel;
    use serde_json::json;

    // Terminal test reader: these flat values are never inserted into runtime
    // stores and cannot carry authority. Every value passes through the same
    // current paired-view projection that product readers use.
    #[derive(Debug, PartialEq)]
    struct TestProjection {
        limits: HashMap<String, ModelLimitConfig>,
        snapshots: HashMap<String, Vec<RouteProviderDiscoverySnapshot>>,
        refreshed_routes: HashSet<String>,
        fingerprint: String,
    }

    fn declaration_for_test(
        capabilities: Option<Value>,
        context_window: Option<u64>,
    ) -> BindingDeclaration {
        BindingDeclaration {
            capabilities,
            context_window,
            from_catalog: false,
            thinking: None,
        }
    }
    fn catalog_declaration_for_test(
        capabilities: Option<Value>,
        context_window: Option<u64>,
    ) -> BindingDeclaration {
        BindingDeclaration {
            from_catalog: true,
            ..declaration_for_test(capabilities, context_window)
        }
    }
    fn backoff_record(
        observation: ProviderObservation,
        producer_origin: SourceProducerOrigin,
    ) -> SourceObservationRecord {
        SourceObservationRecord {
            observation,
            origin: SourceObservationOrigin::BackoffReuse,
            producer_origin,
            owner_evidence: Arc::new(std::sync::OnceLock::new()),
        }
    }

    fn normalize_catalog_for_test(
        models: &[ModelLimitConfig],
        vocabulary: ThinkingVocabulary,
    ) -> Option<ModelLimitConfig> {
        let mut config = ModelWardenConfig::default_valid();
        config.route = HashMap::from([(
            "*".into(),
            vec![ProviderConfig {
                name: "catalog-fixture".into(),
                model: String::new(),
                endpoint: "https://catalog-math.example.test/v1".into(),
                api_key: "fixture-key".into(),
                format: ProviderFormat::OpenAI,
                ..Default::default()
            }],
        )]);
        config.proxy.thinking_vocabulary = vocabulary;
        let variants = models
            .iter()
            .enumerate()
            .map(|(index, model)| {
                (
                    format!("model-{index:04}"),
                    serde_json::to_value(model).unwrap(),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let observation = ProviderObservation::Known(Box::new(ModelLimitConfig {
            variants: Some(Value::Object(variants)),
            ..Default::default()
        }));
        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let run = selected_fixture_run(
            &config,
            credentials,
            HashMap::from([("*".into(), observation)]),
        )
        .unwrap();
        let catalogs = crate::dashboard_catalog::CatalogStore::default();
        let public = HashMap::new();
        let metadata =
            catalogs.binding_metadata(&config.provider_security, &config.route["*"][0], &public);
        run.limits.get("*")?.advertisement(&metadata, vocabulary)
    }

    fn declaration_config_for_test(
        route: &str,
        model: &str,
        capabilities: Option<Value>,
        context: Option<u64>,
    ) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.provider_accounts.insert("declaration-account".into(), serde_json::from_value(json!({"api_key":"fixture-key","transports":{"chat":{"endpoint":"https://declarations.example.test/v1","format":"openai"}}})).unwrap());
        config.provider_models.insert("declared-model".into(), serde_json::from_value(json!({"account_ref":"declaration-account","transport_ref":"chat","model":model,"capabilities":capabilities,"context_window":context})).unwrap());
        config.route = HashMap::from([(
            route.into(),
            vec![ProviderConfig::reference("declared-model", 1)],
        )]);
        config
    }
    fn observed_case_for_test(
        config: &ModelWardenConfig,
        observation: ProviderObservation,
    ) -> TestProjection {
        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(config).unwrap());
        let route = config
            .route
            .keys()
            .next()
            .expect("one selected fixture route")
            .clone();
        let run = selected_fixture_run(config, credentials, HashMap::from([(route, observation)]))
            .unwrap();
        test_projection(config, &run)
    }

    fn inline_first_routes_for_test(
        config: &ModelWardenConfig,
    ) -> HashMap<String, Vec<ProviderConfig>> {
        config
            .route
            .iter()
            .filter_map(|(route, bindings)| {
                let mut provider = config.resolve_provider_metadata(bindings.first()?).ok()?;
                provider.provider_ref = None;
                Some((route.clone(), vec![provider]))
            })
            .collect()
    }
    fn test_projection(config: &ModelWardenConfig, run: &DiscoveryRun) -> TestProjection {
        let catalogs = crate::dashboard_catalog::CatalogStore::default();
        let public = HashMap::new();
        let limits = run
            .limits
            .iter()
            .filter_map(|(route, limit)| {
                let raw = config.route.get(route)?.first()?;
                let provider = config.resolve_provider_metadata(raw).ok()?;
                let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
                limit
                    .advertisement(&view, config.proxy.thinking_vocabulary)
                    .map(|limit| (route.clone(), limit))
            })
            .collect();
        let snapshots = diagnostic_snapshot_rows(config, &run.snapshots, &catalogs)
            .into_iter()
            .map(|row| (row.route_key.clone(), vec![row]))
            .collect();
        TestProjection {
            limits,
            snapshots,
            refreshed_routes: run.refreshed_routes.clone(),
            fingerprint: run.fingerprint.clone(),
        }
    }
    async fn discover_for_test(
        config: &ModelWardenConfig,
        client: &reqwest::Client,
    ) -> TestProjection {
        let run = super::discover_model_limits(config, client).await;
        test_projection(config, &run)
    }
    async fn scheduled_for_test(
        config: &ModelWardenConfig,
        client: &reqwest::Client,
        scheduler: &mut DiscoveryScheduler,
    ) -> TestProjection {
        let run = super::discover_model_limits_scheduled(config, client, scheduler).await;
        test_projection(config, &run)
    }

    #[test]
    fn models_url_for_format_strips_chat_completions_suffix() {
        assert_eq!(
            models_url_for_format(
                "https://opencode.ai/zen/go/v1/chat/completions",
                &ProviderFormat::OpenAI
            )
            .unwrap(),
            "https://opencode.ai/zen/go/v1/models"
        );
    }

    #[test]
    fn models_url_for_format_uses_the_fixed_opencode_go_lists() {
        for endpoint in [
            "https://opencode.ai/inference/go/openai/v1/chat/completions",
            "https://opencode.ai/inference/go/openai/v1",
            "https://opencode.ai/inference/go/anthropic/v1/messages",
        ] {
            assert_eq!(
                models_url_for_format(endpoint, &ProviderFormat::OpenAI).unwrap(),
                "https://opencode.ai/inference/go/v1/models",
                "{endpoint}"
            );
        }
        assert_eq!(
            models_url_for_format(
                "https://opencode.ai/inference/goat/openai/v1",
                &ProviderFormat::OpenAI
            )
            .unwrap(),
            "https://opencode.ai/inference/goat/openai/v1/models",
            "a look-alike path is an ordinary endpoint"
        );
    }

    #[test]
    fn models_url_for_format_strips_messages_and_responses_suffixes() {
        assert_eq!(
            models_url_for_format(
                "https://provider.test/api/v1/messages",
                &ProviderFormat::Anthropic
            )
            .unwrap(),
            "https://provider.test/api/v1/models"
        );
        assert_eq!(
            models_url_for_format(
                "https://provider.test/v1/responses",
                &ProviderFormat::OpenAIResponses
            )
            .unwrap(),
            "https://provider.test/v1/models"
        );
    }

    #[test]
    fn models_url_for_format_pages_anthropic_api_at_its_maximum() {
        for endpoint in [
            "https://api.anthropic.com",
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com/v1/messages",
        ] {
            assert_eq!(
                models_url_for_format(endpoint, &ProviderFormat::Anthropic).unwrap(),
                "https://api.anthropic.com/v1/models?limit=1000",
                "{endpoint}"
            );
        }
        // Another Anthropic-format gateway, or another format on the same
        // host, keeps the plain URL.
        assert_eq!(
            models_url_for_format(
                "https://gateway.example.test/v1",
                &ProviderFormat::Anthropic
            )
            .unwrap(),
            "https://gateway.example.test/v1/models"
        );
        assert_eq!(
            models_url_for_format("https://api.anthropic.com/v1", &ProviderFormat::OpenAI).unwrap(),
            "https://api.anthropic.com/v1/models"
        );
        // A configured query string stays after the path; a configured
        // `limit` is not doubled.
        assert_eq!(
            models_url_for_format(
                "https://api.anthropic.com/v1?beta=true",
                &ProviderFormat::Anthropic
            )
            .unwrap(),
            "https://api.anthropic.com/v1/models?beta=true&limit=1000"
        );
        assert_eq!(
            models_url_for_format(
                "https://api.anthropic.com/v1/messages?limit=5",
                &ProviderFormat::Anthropic
            )
            .unwrap(),
            "https://api.anthropic.com/v1/models?limit=5"
        );
        assert_eq!(
            models_url_for_format(
                "https://gateway.example.test/v1/chat/completions?api-version=1",
                &ProviderFormat::OpenAI
            )
            .unwrap(),
            "https://gateway.example.test/v1/models?api-version=1"
        );
    }

    fn anthropic_models_entry(id: &str, disabled: bool, xhigh: bool) -> Value {
        let yes = json!({"supported": true});
        let no = json!({"supported": false});
        let flag = |on: bool| if on { yes.clone() } else { no.clone() };
        json!({
            "type": "model",
            "id": id,
            "display_name": id,
            "max_input_tokens": 777_001,
            "max_tokens": 64_123,
            "capabilities": {
                "batch": yes,
                "citations": yes,
                "image_input": yes,
                "pdf_input": yes,
                "structured_outputs": yes,
                "server_tools": {"supported": true, "web_search": yes, "code_execution": yes},
                "effort": {
                    "supported": true, "low": yes, "medium": yes, "high": yes,
                    "xhigh": flag(xhigh), "max": yes
                },
                "thinking": {
                    "supported": true,
                    "types": {
                        "adaptive": yes, "enabled": no, "between_tools": no,
                        "disabled": flag(disabled)
                    }
                }
            }
        })
    }

    #[test]
    fn anthropic_model_entry_maps_limits_capabilities_and_named_levels() {
        let limit =
            anthropic_model_limit(&anthropic_models_entry("example-model-1", true, true)).unwrap();
        assert_eq!((limit.context, limit.output), (777_001, 64_123));
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(
            limit.capabilities.unwrap(),
            json!({
                "reasoning": true,
                "temperature": false,
                "attachment": true,
                "toolcall": true,
                "input": {"text": true, "image": true, "pdf": true},
                "output": {"text": true}
            })
        );
        let variants = limit.variants.unwrap();
        let mut levels: Vec<&str> = variants
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        levels.sort_unstable();
        assert_eq!(levels, ["high", "low", "max", "medium", "off", "xhigh"]);
        assert_eq!(variants["off"]["reasoning_effort"], "none");
        assert_eq!(variants["xhigh"]["reasoning_effort"], "xhigh");
        // Named levels make the thinking wire send levels, never a budget.
        assert_eq!(
            crate::thinking_wire::wire_for(
                None,
                "example-model-1",
                Some(
                    &anthropic_model_limit(&anthropic_models_entry("example-model-1", true, true))
                        .unwrap()
                ),
                None
            )
            .map(|wire| wire.kind),
            Some(mw_core::thinking::ThinkingKind::Levels)
        );

        // Thinking that cannot be turned off offers no Off level; a model
        // without xhigh does not get one.
        let always_on = anthropic_model_limit(&anthropic_models_entry("always-on", false, false))
            .unwrap()
            .variants
            .unwrap();
        let mut levels: Vec<&str> = always_on
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        levels.sort_unstable();
        assert_eq!(levels, ["high", "low", "max", "medium"]);

        // Thinking without effort levels (budget-only models, like Haiku 4.5)
        // reports reasoning and leaves the levels to the other sources; it
        // keeps manual budgets, so `temperature` stays undeclared.
        let mut budget_only = anthropic_models_entry("budget-only", true, false);
        budget_only["capabilities"]["effort"] = json!({
            "supported": false, "low": {"supported": false}, "medium": {"supported": false},
            "high": {"supported": false}, "xhigh": null, "max": {"supported": false}
        });
        budget_only["capabilities"]["thinking"]["types"]["enabled"] = json!({"supported": true});
        let budget_only = anthropic_model_limit(&budget_only).unwrap();
        assert_eq!(budget_only.reasoning, Some(true));
        assert!(budget_only.variants.is_none());
        assert!(
            budget_only
                .capabilities
                .unwrap()
                .get("temperature")
                .is_none()
        );

        // Not one of Anthropic's model objects: the generic reader takes it.
        assert!(anthropic_model_limit(&json!({"id": "x", "max_input_tokens": 5})).is_none());
        assert!(anthropic_model_limit(&json!({"type": "model", "id": "bare"})).is_none());
    }

    #[test]
    fn models_url_for_format_strips_repeated_suffix_then_trailing_slash() {
        assert_eq!(
            models_url_for_format(
                "https://provider.test/v1/chat/completions/",
                &ProviderFormat::OpenAI
            )
            .unwrap(),
            "https://provider.test/v1/models"
        );
    }

    #[test]
    fn models_url_for_format_unchanged_without_suffixes() {
        assert_eq!(
            models_url_for_format("https://provider.test/v1", &ProviderFormat::OpenAI).unwrap(),
            "https://provider.test/v1/models"
        );
        assert_eq!(
            models_url_for_format("https://provider.test", &ProviderFormat::OpenAI).unwrap(),
            "https://provider.test/v1/models"
        );
    }

    #[test]
    fn models_url_for_format_excluded_formats_still_none() {
        assert_eq!(
            models_url_for_format("https://bedrock.test", &ProviderFormat::Bedrock),
            None
        );
        assert_eq!(
            models_url_for_format("https://mcp.test", &ProviderFormat::Mcp),
            None
        );
    }

    #[test]
    fn suffix_suffixed_endpoints_keep_raw_identity_in_fingerprint() {
        let config_with_base: ModelWardenConfig = serde_json::from_value(json!({
            "version": "suffix-identity",
            "route": {"route": [{"provider_ref": "model", "priority": 1}]},
            "provider_accounts": {
                "account": {
                    "api_key": "raw-api-key",
                    "transports": {"chat": {"endpoint": "https://provider.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "model": {"account_ref": "account", "transport_ref": "chat", "model": "upstream-a"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-suffix-identity", "retention_days": 1}
        }))
        .unwrap();
        let mut config_with_full = config_with_base.clone();
        config_with_full
            .provider_accounts
            .get_mut("account")
            .unwrap()
            .transports
            .get_mut("chat")
            .unwrap()
            .endpoint = "https://provider.test/v1/chat/completions".into();

        assert_ne!(
            discovery_identity_fingerprint(&config_with_base),
            discovery_identity_fingerprint(&config_with_full),
            "endpoint change must change the fingerprint (raw endpoint in identity)"
        );
    }

    #[test]
    fn chatgpt_catalog_url_uses_codex_models_endpoint() {
        assert_eq!(
            chatgpt_catalog_url("https://chatgpt.com/backend-api"),
            "https://chatgpt.com/backend-api/codex/models?client_version=1.0.0"
        );
        assert_eq!(
            chatgpt_catalog_url("https://chatgpt.com/backend-api/codex/"),
            "https://chatgpt.com/backend-api/codex/models?client_version=1.0.0"
        );
    }

    #[test]
    fn chatgpt_catalog_maps_picker_models_and_capabilities() {
        let response: ChatGptModelsResponse = serde_json::from_value(serde_json::json!({
            "models": [
                {
                    "slug": "hidden-model",
                    "visibility": "hide",
                    "priority": 0
                },
                {
                    "slug": "gpt-5.5",
                    "display_name": "GPT-5.5",
                    "description": "Primary coding model",
                    "visibility": "list",
                    "priority": 1,
                    "context_window": 400000,
                    "max_context_window": 900000,
                    "default_reasoning_level": "high",
                    "supported_reasoning_levels": [
                        "low",
                        {"effort": "high"},
                        {"effort": "xhigh", "description": "Extra high"},
                        {"effort": "max", "description": "Maximum"},
                        {"effort": "ultra", "description": "Delegated maximum"}
                    ],
                    "support_verbosity": true,
                    "supports_parallel_tool_calls": true,
                    "supports_search_tool": true,
                    "web_search_tool_type": "text_and_image",
                    "input_modalities": ["text", "image"],
                    "additional_speed_tiers": ["fast"],
                    "service_tiers": [{"id": "priority", "name": "Fast"}],
                    "multi_agent_version": "v2",
                    "supports_image_detail_original": true,
                    "apply_patch_tool_type": "freeform"
                }
            ]
        }))
        .unwrap();

        let catalog = build_chatgpt_catalog(response.models);

        assert_eq!(catalog.models, ["gpt-5.5"]);
        let metadata = &catalog.metadata["gpt-5.5"];
        assert_eq!(metadata.context, 400000);
        assert_eq!(metadata.name.as_deref(), Some("GPT-5.5"));
        assert_eq!(metadata.reasoning, Some(true));
        assert_eq!(
            metadata.variants.as_ref().unwrap()["xhigh"]["reasoning_effort"],
            "xhigh"
        );
        assert_eq!(
            metadata.variants.as_ref().unwrap()["max"]["reasoning_effort"],
            "max"
        );
        assert!(metadata.variants.as_ref().unwrap().get("ultra").is_none());
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["input"]["image"],
            true
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["parallel_tool_calls"],
            true
        );
        assert_eq!(metadata.capabilities.as_ref().unwrap()["search"], true);
        assert_eq!(metadata.capabilities.as_ref().unwrap()["web_search"], true);
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["max_context_window"],
            900000
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["ultra"],
            true
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["fast"],
            true
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["multi_agent_v2"],
            true
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["web_search_tool_type"],
            "text_and_image"
        );
        assert_eq!(
            metadata.capabilities.as_ref().unwrap()["codex"]["discovery_fallback"],
            false
        );
    }

    #[test]
    fn chatgpt_model_without_context_window_uses_safe_floor_and_preserves_capabilities() {
        let model = ChatGptModelInfo {
            slug: "gpt-unknown".into(),
            display_name: "GPT Unknown".into(),
            description: Some("No context published".into()),
            default_reasoning_level: Some("medium".into()),
            supported_reasoning_levels: vec![
                ReasoningLevel::Name("low".into()),
                ReasoningLevel::Preset {
                    effort: "high".into(),
                },
            ],
            visibility: Some("list".into()),
            priority: 1,
            support_verbosity: Some(true),
            supports_parallel_tool_calls: Some(true),
            supports_search_tool: None,
            web_search_tool_type: None,
            context_window: None,
            max_context_window: None,
            input_modalities: vec!["text".into(), "image".into()],
            additional_speed_tiers: Vec::new(),
            service_tiers: Vec::new(),
            multi_agent_version: None,
            supports_image_detail_original: None,
            apply_patch_tool_type: None,
        };

        let limit = chatgpt_model_limit(&model);
        assert_eq!(limit.context, CHATGPT_UNDISCOVERED_CONTEXT_WINDOW);
        assert_eq!(limit.output, 0);
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(limit.name.as_deref(), Some("GPT Unknown"));
        assert_eq!(limit.description.as_deref(), Some("No context published"));
        assert_eq!(limit.capabilities.as_ref().unwrap()["input"]["image"], true);
        assert_eq!(
            limit.capabilities.as_ref().unwrap()["parallel_tool_calls"],
            true
        );
    }

    /// A codex catalog entry whose ONLY interesting field is verbosity.
    fn codex_catalog_model(support_verbosity: Option<bool>) -> ChatGptModelInfo {
        ChatGptModelInfo {
            slug: "gpt-5.5".into(),
            display_name: String::new(),
            description: None,
            default_reasoning_level: None,
            supported_reasoning_levels: Vec::new(),
            visibility: Some("list".into()),
            priority: 1,
            support_verbosity,
            supports_parallel_tool_calls: None,
            supports_search_tool: None,
            web_search_tool_type: None,
            context_window: Some(400_000),
            max_context_window: None,
            input_modalities: Vec::new(),
            additional_speed_tiers: Vec::new(),
            service_tiers: Vec::new(),
            multi_agent_version: None,
            supports_image_detail_original: None,
            apply_patch_tool_type: None,
        }
    }

    /// Absent `support_verbosity` is unobserved, not unsupported: no capability
    /// key, so forwarding keeps `text.verbosity` instead of dropping it.
    #[test]
    fn codex_catalog_without_support_verbosity_leaves_verbosity_unobserved() {
        let limit = chatgpt_model_limit(&codex_catalog_model(None));
        let capabilities = limit
            .capabilities
            .as_ref()
            .and_then(Value::as_object)
            .expect("capabilities object");
        assert!(
            !capabilities.contains_key("verbosity"),
            "absent support_verbosity must not become an explicit false: {capabilities:?}"
        );
        // The rest of the catalog mapping is unchanged.
        assert_eq!(capabilities["temperature"], Value::Bool(true));
        assert_eq!(limit.context, 400_000);

        // An explicit false is still an observation that narrows.
        let observed = chatgpt_model_limit(&codex_catalog_model(Some(false)));
        let capabilities = observed
            .capabilities
            .as_ref()
            .and_then(Value::as_object)
            .expect("capabilities object");
        assert_eq!(capabilities["verbosity"], Value::Bool(false));
    }

    #[test]
    fn codex_catalog_with_support_verbosity_false_still_drops_it() {
        let limit = chatgpt_model_limit(&codex_catalog_model(Some(false)));
        let capabilities = limit
            .capabilities
            .as_ref()
            .and_then(Value::as_object)
            .expect("capabilities object");
        assert_eq!(capabilities["verbosity"], Value::Bool(false));

        let supported = chatgpt_model_limit(&codex_catalog_model(Some(true)));
        let capabilities = supported
            .capabilities
            .as_ref()
            .and_then(Value::as_object)
            .expect("capabilities object");
        assert_eq!(capabilities["verbosity"], Value::Bool(true));
    }

    #[test]
    fn parse_crof_ai_format() {
        let json: Value = serde_json::from_str(r#"{"context_length": 1000000, "max_completion_tokens": 131072, "id": "deepseek-v4-pro"}"#).unwrap();
        let limit = extract_limit(&json).unwrap();
        assert_eq!(limit.context, 1000000);
        assert_eq!(limit.output, 131072);
    }

    #[test]
    fn parse_openai_github_copilot_format() {
        let json: Value = serde_json::from_str(
            r#"{
            "id": "gpt-4o",
            "capabilities": {
                "limits": {
                    "max_context_window_tokens": 128000,
                    "max_output_tokens": 16384
                }
            }
        }"#,
        )
        .unwrap();
        let limit = extract_limit(&json).unwrap();
        assert_eq!(limit.context, 128000);
        assert_eq!(limit.output, 16384);
    }

    #[test]
    fn parse_generic_context_field() {
        let json: Value = serde_json::from_str(r#"{"context": 200000, "output": 8192}"#).unwrap();
        let limit = extract_limit(&json).unwrap();
        assert_eq!(limit.context, 200000);
        assert_eq!(limit.output, 8192);
    }

    #[test]
    fn no_limit_for_unknown_entry() {
        let json: Value = serde_json::from_str(r#"{"id": "unknown-model"}"#).unwrap();
        assert!(extract_limit(&json).is_none());
    }

    #[test]
    fn parse_anthropic_format() {
        let json: Value = serde_json::from_str(
            r#"{"id": "claude-sonnet-4", "max_tokens_input": 200000, "max_tokens_output": 8192}"#,
        )
        .unwrap();
        let limit = extract_limit(&json).unwrap();
        assert_eq!(limit.context, 200000);
        assert_eq!(limit.output, 8192);
    }

    #[test]
    fn context_only_entry_preserves_authoritative_context() {
        let entry = serde_json::json!({"id": "partial", "context_length": 1_000_000});
        let limit = extract_limit(&entry).expect("context-only metadata is authoritative");
        assert_eq!(limit.context, 1_000_000);
        assert_eq!(limit.output, 0);
    }

    #[test]
    fn output_only_entry_preserves_authoritative_output() {
        let entry = serde_json::json!({"id": "partial", "max_completion_tokens": 65_536});
        let limit = extract_limit(&entry).expect("output-only metadata is authoritative");
        assert_eq!(limit.context, 0);
        assert_eq!(limit.output, 65_536);
    }

    #[test]
    fn openrouter_supported_efforts_preserve_raw_wire_tokens() {
        let entry = serde_json::json!({
            "id": "openrouter-model",
            "context_length": 128_000,
            "reasoning": {"supported_efforts": ["low", "max"]}
        });
        let limit = extract_limit(&entry).expect("dialect entry parses");
        assert_eq!(limit.reasoning, Some(true));
        let variants = limit.variants.as_ref().unwrap().as_object().unwrap();
        assert_eq!(variants.len(), 2);
        assert_eq!(variants["low"]["reasoning_effort"], "low");
        // Max is a distinct canonical API level and retains its raw wire.
        assert_eq!(variants["max"]["reasoning_effort"], "max");
        assert!(variants.get("xhigh").is_none());

        // Variants shape is compatible with ThinkingProfile conversion.
        let profile = crate::thinking_profiles::profile_from_discovered_limit(&limit)
            .expect("dialect variants build a profile");
        assert_eq!(
            profile.supported.get(&ThinkingLevel::Max),
            Some(&WireLevel::Str("max".into()))
        );
    }

    #[test]
    fn openrouter_mandatory_drops_off_and_off_rounds_up_to_low() {
        let entry = serde_json::json!({
            "id": "always-thinking",
            "reasoning": {
                "supported_efforts": ["none", "low", "high"],
                "mandatory": true
            }
        });
        let limit = extract_limit(&entry).expect("reasoning-only entry survives");
        assert_eq!(limit.context, 0);
        assert_eq!(limit.output, 0);
        let variants = limit.variants.as_ref().unwrap().as_object().unwrap();
        assert_eq!(variants.len(), 2);
        assert!(
            variants.get("off").is_none(),
            "mandatory drops the Off slot"
        );
        assert!(variants.contains_key("low"));
        assert!(variants.contains_key("high"));

        let profile = crate::thinking_profiles::profile_from_discovered_limit(&limit)
            .expect("profile from variants");
        let (level, wire) = mw_core::thinking::resolve(ThinkingLevel::Off, &profile)
            .expect("off resolves against an always-thinking model");
        assert_eq!(level, ThinkingLevel::Low);
        assert_eq!(wire, WireLevel::Str("low".into()));
    }

    #[test]
    fn openrouter_default_effort_options_only_when_canonical() {
        let bogus = serde_json::json!({
            "id": "bogus-default",
            "context_length": 1000,
            "reasoning": {"default_effort": "bogus"}
        });
        let limit = extract_limit(&bogus).expect("default_effort presence is a signal");
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(limit.options, None);

        let canonical = serde_json::json!({
            "id": "canonical-default",
            "context_length": 1000,
            "reasoning": {"default_effort": "high"}
        });
        let limit = extract_limit(&canonical).unwrap();
        assert_eq!(limit.options.as_ref().unwrap()["reasoning_effort"], "high");
    }

    #[test]
    fn openrouter_weak_supported_parameters_advertisement_has_no_variants() {
        let entry = serde_json::json!({
            "id": "weak",
            "context_length": 1000,
            "supported_parameters": ["tools", "reasoning"]
        });
        let limit = extract_limit(&entry).expect("weak signal builds a config");
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(limit.variants, None);
        assert_eq!(limit.options, None);
        assert_eq!(limit.context, 1000);
        assert_eq!(limit.output, 0);
    }

    #[test]
    fn openrouter_reasoning_only_entry_survives_without_limits() {
        let entry = serde_json::json!({
            "id": "reasoning-only",
            "reasoning": {"supported_efforts": ["low", "high"]}
        });
        let limit = extract_limit(&entry).expect("reasoning signal keeps the entry");
        assert_eq!(limit.context, 0);
        assert_eq!(limit.output, 0);
        assert_eq!(limit.reasoning, Some(true));
    }

    #[test]
    fn legacy_reasoning_bool_keeps_auto_variants_and_options() {
        let entry = serde_json::json!({
            "id": "legacy",
            "context_length": 1000,
            "reasoning_effort": true
        });
        let limit = extract_limit(&entry).unwrap();
        assert_eq!(limit.reasoning, Some(true));
        let variants = limit.variants.as_ref().unwrap().as_object().unwrap();
        assert_eq!(variants.len(), 4);
        assert_eq!(variants["none"]["reasoning_effort"], "none");
        assert_eq!(
            limit.options.as_ref().unwrap()["reasoning_effort"],
            "medium"
        );
    }

    #[test]
    fn entry_without_limits_or_reasoning_signal_is_dropped() {
        let entry = serde_json::json!({
            "id": "plain",
            "supported_parameters": ["tools"]
        });
        assert!(extract_limit(&entry).is_none());
    }

    #[test]
    fn openrouter_signal_precedence_dialect_then_legacy_then_weak() {
        // Dialect beats the weak advertisement.
        let entry = serde_json::json!({
            "id": "mixed",
            "supported_parameters": ["reasoning"],
            "reasoning": {"supported_efforts": ["low", "high"]}
        });
        let limit = extract_limit(&entry).unwrap();
        assert!(limit.variants.is_some(), "dialect wins over weak signal");

        // Dialect beats the legacy bool.
        let entry = serde_json::json!({
            "id": "mixed-legacy",
            "reasoning_effort": true,
            "reasoning": {"supported_efforts": ["low", "high"]}
        });
        let limit = extract_limit(&entry).unwrap();
        assert_eq!(
            limit.variants.as_ref().unwrap().as_object().unwrap().len(),
            2,
            "dialect wins over the legacy bool"
        );

        // Legacy bool beats the weak advertisement.
        let entry = serde_json::json!({
            "id": "legacy-weak",
            "reasoning_effort": true,
            "supported_parameters": ["reasoning"]
        });
        let limit = extract_limit(&entry).unwrap();
        assert_eq!(
            limit.variants.as_ref().unwrap().as_object().unwrap().len(),
            4,
            "legacy bool keeps auto variants over the weak signal"
        );
    }

    #[test]
    fn openrouter_keeps_xhigh_and_max_distinct_and_exact_max_beats_ultra() {
        for efforts in [
            serde_json::json!(["ultra", "xhigh", "max", "bogus"]),
            serde_json::json!(["max", "xhigh", "ultra", "bogus"]),
        ] {
            let entry = serde_json::json!({
                "id": "dup",
                "context_length": 1,
                "reasoning": {"supported_efforts": efforts}
            });
            let limit = extract_limit(&entry).unwrap();
            let variants = limit.variants.as_ref().unwrap().as_object().unwrap();
            assert_eq!(variants.len(), 2);
            assert_eq!(variants["xhigh"]["reasoning_effort"], "xhigh");
            assert_eq!(variants["max"]["reasoning_effort"], "max");
        }
    }

    #[test]
    fn openrouter_mandatory_without_efforts_advertises_capability_only() {
        let entry = serde_json::json!({
            "id": "mandatory-default",
            "context_length": 1,
            "reasoning": {"mandatory": true}
        });
        let limit = extract_limit(&entry).unwrap();
        // `mandatory` without an enumeration names no accepted levels:
        // advertise capability without fabricating a vocabulary.
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(limit.variants, None);
        assert_eq!(limit.options, None);
    }

    #[tokio::test]
    async fn inventory_provider_ref_resolves_to_route_limit() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct CapturedHeaders {
            authorization: Arc<std::sync::Mutex<Option<String>>>,
        }

        async fn models_handler(
            State(captured): State<CapturedHeaders>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            *captured.authorization.lock().unwrap() = auth;
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{
                        "id": "glm-5.2",
                        "context_length": 1_000_000,
                        "max_completion_tokens": 131_072
                    }]
                })),
            )
        }

        let captured = CapturedHeaders::default();
        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "inventory-discovery-test",
            "api_key": "",
            "route": {
                "glm": [{"provider_ref": "crof_glm", "priority": 1}]
            },
            "provider_accounts": {
                "crof": {
                    "api_key": "test-key",
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "provider_models": {
                "crof_glm": {
                    "account_ref": "crof",
                    "transport_ref": "chat",
                    "model": "glm-5.2"
                }
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-task-1.1-test", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;

        let metadata = limits.get("glm").expect("route glm should be discovered");
        assert_eq!(metadata.context, 1_000_000);
        assert_eq!(metadata.output, 131_072);
        let auth = captured
            .authorization
            .lock()
            .unwrap()
            .clone()
            .expect("authorization header present");
        assert_eq!(auth, "Bearer test-key");
    }

    #[tokio::test]
    async fn invalid_provider_ref_produces_no_request_and_no_entry() {
        use serde_json::json;

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "inventory-discovery-invalid-ref-test",
            "api_key": "",
            "route": {
                "glm": [{"provider_ref": "missing_ref", "priority": 1}]
            },
            "provider_accounts": {},
            "provider_models": {},
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-task-1.1-invalid", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;
        assert!(
            !limits.contains_key("glm"),
            "invalid provider_ref should not produce a discovered entry"
        );
    }

    #[tokio::test]
    async fn anthropic_format_default_sends_x_api_key() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct CapturedHeaders {
            x_api_key: Arc<std::sync::Mutex<Option<String>>>,
            authorization: Arc<std::sync::Mutex<Option<String>>>,
        }

        async fn models_handler(
            State(captured): State<CapturedHeaders>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            *captured.x_api_key.lock().unwrap() = headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            *captured.authorization.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "claude-sonnet-4", "max_tokens_input": 200000, "max_tokens_output": 8192}]
                })),
            )
        }

        let captured = CapturedHeaders::default();
        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "auth-default-anthropic-test",
            "api_key": "",
            "route": {
                "claude": [{
                    "name": "anthropic",
                    "endpoint": endpoint,
                    "api_key": "sk-ant-api03-test",
                    "format": "anthropic",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-auth-anthropic", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;

        assert_eq!(limits["claude"].context, 200000);
        assert_eq!(limits["claude"].output, 8192);
        let x_api_key = captured.x_api_key.lock().unwrap().clone();
        let authorization = captured.authorization.lock().unwrap().clone();
        assert_eq!(x_api_key.as_deref(), Some("sk-ant-api03-test"));
        assert!(authorization.is_none());
    }

    /// One request a fake list received: its `anthropic-version` and the
    /// credential it carried (`x-api-key`, or the Bearer token).
    type SeenRequests = Arc<std::sync::Mutex<Vec<(Option<String>, String)>>>;

    /// The `anthropic-version` of each request that carried `key`, so a test
    /// counts only its own requests.
    fn versions_sent_with(seen: &SeenRequests, key: &str) -> Vec<Option<String>> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(_, credential)| credential == key)
            .map(|(version, _)| version.clone())
            .collect()
    }

    /// A fake Anthropic list that answers like the real API (400 without
    /// `anthropic-version` when `require_version`), else one model object.
    async fn fake_anthropic_models_upstream(
        entry: Value,
        require_version: bool,
    ) -> (String, SeenRequests) {
        use axum::{Json, Router, extract::State, http::HeaderMap, http::StatusCode, routing::get};

        type Seen = SeenRequests;
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/v1/models",
                get(
                    move |State((seen, entry)): State<(Seen, Value)>, headers: HeaderMap| async move {
                        let version = headers
                            .get("anthropic-version")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string);
                        let header = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string)
                        };
                        let credential = header("x-api-key")
                            .or_else(|| {
                                header("authorization")
                                    .map(|value| value.trim_start_matches("Bearer ").to_string())
                            })
                            .unwrap_or_default();
                        seen.lock().unwrap().push((version.clone(), credential));
                        if require_version && version.is_none() {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({"type": "error", "error": {
                                    "type": "invalid_request_error",
                                    "message": "anthropic-version: header is required"
                                }})),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(json!({"data": [entry], "has_more": false})),
                        )
                    },
                ),
            )
            .with_state((seen.clone(), entry));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/v1"), seen)
    }

    /// One route `mini` with one binding. Each test names its own binding, so
    /// persisted model facts (keyed by binding and host) stay per test.
    fn single_binding_config(
        name: &str,
        endpoint: &str,
        format: &str,
        auth_style: Option<&str>,
        api_key: &str,
    ) -> ModelWardenConfig {
        let mut binding = json!({
            "name": name,
            "endpoint": endpoint,
            "api_key": api_key,
            "format": format,
            "model": "example-model-1",
            "priority": 1
        });
        if let Some(style) = auth_style {
            binding["auth_style"] = json!(style);
        }
        serde_json::from_value(json!({
            "version": "anthropic-models-test",
            "api_key": "",
            "route": {"mini": [binding]},
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-anthropic-models", "retention_days": 1}
        }))
        .expect("test config should deserialize")
    }

    #[tokio::test]
    async fn anthropic_discovery_sends_version_and_reads_the_models_api() {
        for auth_style in [None, Some("x_api_key")] {
            let (endpoint, seen) = fake_anthropic_models_upstream(
                anthropic_models_entry("example-model-1", true, true),
                true,
            )
            .await;
            let config = single_binding_config(
                "anthropic-shape",
                &endpoint,
                "anthropic",
                auth_style,
                "test-key-anthropic-shape",
            );
            let limits = discover_for_test(&config, &discovery_http_client())
                .await
                .limits;
            assert_eq!(
                versions_sent_with(&seen, "test-key-anthropic-shape"),
                [Some("2023-06-01".to_string())],
                "{auth_style:?}"
            );
            let mini = &limits["mini"];
            assert_eq!(
                (mini.context, mini.output),
                (777_001, 64_123),
                "{auth_style:?}"
            );
            let capabilities = mini.capabilities.as_ref().unwrap();
            assert_eq!(capabilities["toolcall"], true);
            assert_eq!(capabilities["temperature"], false);
            assert_eq!(capabilities["attachment"], true);
            assert_eq!(capabilities["input"]["image"], true);
            assert_eq!(capabilities["input"]["pdf"], true);
            assert!(
                mini.variants
                    .as_ref()
                    .and_then(Value::as_object)
                    .is_some_and(|variants| variants.contains_key("xhigh")),
                "{auth_style:?}: {:?}",
                mini.variants
            );
        }
    }

    /// A native Gemini binding's list is `{version}/models` beside its generate
    /// URL, at page size 1000.
    #[test]
    fn models_url_for_format_lists_native_gemini_models_beside_the_generate_url() {
        for endpoint in [
            "https://generativelanguage.googleapis.com/v1beta",
            "https://generativelanguage.googleapis.com/v1beta/",
            "https://generativelanguage.googleapis.com/v1beta/models",
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
            "https://generativelanguage.googleapis.com",
        ] {
            assert_eq!(
                models_url_for_format(endpoint, &ProviderFormat::Gemini).as_deref(),
                Some("https://generativelanguage.googleapis.com/v1beta/models?pageSize=1000"),
                "{endpoint}"
            );
        }
        assert_eq!(
            models_url_for_format(
                "https://gemini.test/v1?pageSize=50",
                &ProviderFormat::Gemini
            )
            .as_deref(),
            Some("https://gemini.test/v1/models?pageSize=50")
        );
        assert_eq!(
            models_url_for_format("not a url", &ProviderFormat::Gemini),
            None
        );
    }

    /// A fake native Gemini list: `models` with `name`, Google's limits and
    /// `thinking`, one embedding model; records the query and the key header.
    async fn fake_gemini_models_upstream()
    -> (String, Arc<std::sync::Mutex<Vec<(String, String, bool)>>>) {
        use axum::{
            Json, Router, extract::RawQuery, extract::State, http::HeaderMap, routing::get,
        };

        type Seen = Arc<std::sync::Mutex<Vec<(String, String, bool)>>>;
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/v1beta/models",
                get(
                    |State(seen): State<Seen>, RawQuery(query): RawQuery, headers: HeaderMap| async move {
                        let key = headers
                            .get("x-goog-api-key")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        seen.lock().unwrap().push((
                            query.unwrap_or_default(),
                            key,
                            headers.contains_key("authorization"),
                        ));
                        Json(json!({"models": [
                            {
                                "name": "models/example-model-1",
                                "inputTokenLimit": 1_048_576,
                                "outputTokenLimit": 65_536,
                                "supportedGenerationMethods": ["generateContent", "countTokens"],
                                "thinking": true
                            },
                            {
                                "name": "models/example-embedding",
                                "inputTokenLimit": 2_048,
                                "supportedGenerationMethods": ["embedContent"]
                            }
                        ]}))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}/v1beta"), seen)
    }

    #[tokio::test]
    async fn native_gemini_discovery_reads_googles_list_with_its_key_header() {
        for model in ["example-model-1", "models/example-model-1"] {
            let (endpoint, seen) = fake_gemini_models_upstream().await;
            let mut config = single_binding_config(
                "gemini-native",
                &endpoint,
                "gemini",
                None,
                "test-key-gemini-native",
            );
            config.route.get_mut("mini").unwrap()[0].model = model.to_string();
            let limits = discover_for_test(&config, &discovery_http_client())
                .await
                .limits;
            assert_eq!(
                seen.lock().unwrap().as_slice(),
                [(
                    "pageSize=1000".to_string(),
                    "test-key-gemini-native".to_string(),
                    false
                )],
                "{model}: Google's key header, never a bearer"
            );
            let mini = &limits["mini"];
            assert_eq!((mini.context, mini.output), (1_048_576, 65_536), "{model}");
            assert_eq!(mini.reasoning, Some(true), "{model}");
            let capabilities = mini.capabilities.as_ref().unwrap();
            assert_eq!(capabilities["reasoning"], true, "{model}");
            assert!(
                capabilities.get("toolcall").is_none(),
                "{model}: not in Google's list"
            );
        }
    }

    /// Discovery never follows a redirect, so a list endpoint that answers
    /// `302` to another host cannot pull the binding's key there (reqwest drops
    /// `authorization` on a cross-host redirect, but not a custom header such
    /// as Google's `x-goog-api-key`). Pins the client's
    /// `redirect(Policy::none())` against a later client swap.
    #[tokio::test]
    async fn native_gemini_discovery_follows_no_redirect_to_another_host() {
        use axum::{Router, http::HeaderMap, response::IntoResponse};

        type Hits = Arc<std::sync::Mutex<Vec<(String, bool)>>>;
        // The second host: records every request it receives and whether the key came with it.
        let hits: Hits = Arc::default();
        let recorder = {
            let hits = hits.clone();
            Router::new().fallback(move |uri: axum::http::Uri, headers: HeaderMap| {
                let hits = hits.clone();
                async move {
                    hits.lock()
                        .unwrap()
                        .push((uri.to_string(), headers.contains_key("x-goog-api-key")));
                    axum::Json(json!({"models": []}))
                }
            })
        };
        let second = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
        let second_address = second.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(second, recorder).await.unwrap();
        });
        // The binding's own host answers its list with a redirect to the second host.
        let first_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let redirector = {
            let first_hits = first_hits.clone();
            Router::new().fallback(move || {
                let first_hits = first_hits.clone();
                async move {
                    first_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (
                        axum::http::StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            format!("http://{second_address}/v1beta/models?pageSize=1000"),
                        )],
                    )
                        .into_response()
                }
            })
        };
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(first, redirector).await.unwrap();
        });

        let endpoint =
            format!("http://{first_address}/v1beta/models/example-model-1:generateContent");
        let config = single_binding_config(
            "gemini-native",
            &endpoint,
            "gemini",
            None,
            "test-key-gemini-redirect",
        );
        let limits = discover_for_test(&config, &discovery_http_client())
            .await
            .limits;

        assert_eq!(
            first_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the binding's own host is asked once"
        );
        assert!(
            hits.lock().unwrap().is_empty(),
            "the redirect target received a request: {:?}",
            hits.lock().unwrap()
        );
        assert!(
            limits.get("mini").is_none_or(|limit| limit.context == 0),
            "a redirect is not a model list"
        );
    }

    #[tokio::test]
    async fn other_formats_send_no_anthropic_version_and_keep_the_generic_reading() {
        let (endpoint, seen) = fake_anthropic_models_upstream(
            anthropic_models_entry("example-model-1", false, false),
            false,
        )
        .await;
        let config = single_binding_config(
            "openai-shape",
            &endpoint,
            "openai",
            None,
            "test-key-openai-shape",
        );
        let limits = discover_for_test(&config, &discovery_http_client())
            .await
            .limits;
        assert_eq!(versions_sent_with(&seen, "test-key-openai-shape"), [None]);
        // The generic reader: `max_input_tokens` is a known context field,
        // but Anthropic's `max_tokens` and capability tree are not read.
        let mini = &limits["mini"];
        assert_eq!((mini.context, mini.output), (777_001, 0));
        assert!(
            mini.capabilities
                .as_ref()
                .is_none_or(|capabilities| capabilities.get("toolcall").is_none()),
            "{:?}",
            mini.capabilities
        );
    }

    #[tokio::test]
    async fn claude_subscription_tokens_never_reach_any_models_list() {
        for (format, key) in [
            ("anthropic", "sk-ant-oat01-example"),
            ("anthropic", "sk-ant-ort01-example"),
            ("openai", "sk-ant-oat01-example"),
        ] {
            let (endpoint, seen) = fake_anthropic_models_upstream(
                anthropic_models_entry("example-model-1", true, true),
                false,
            )
            .await;
            let config =
                single_binding_config(&format!("oauth-{format}"), &endpoint, format, None, key);
            let limits = discover_for_test(&config, &discovery_http_client())
                .await
                .limits;
            assert!(
                versions_sent_with(&seen, key).is_empty(),
                "{format} {key}: the token reached the list: {:?}",
                seen.lock().unwrap()
            );
            assert!(!limits.contains_key("mini"), "{format} {key}: {limits:?}");
        }
    }

    /// The refusal sits before every branch, so an Ollama metadata provider
    /// with a Claude.ai token sends no request on any path.
    #[tokio::test]
    async fn claude_subscription_tokens_never_reach_ollama_metadata() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = axum::Router::new().fallback(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::NOT_FOUND
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        assert!(is_ollama_metadata_provider(
            &endpoint,
            &ProviderFormat::Ollama
        ));
        for key in ["sk-ant-oat01-example", "sk-ant-ort01-example"] {
            let config = single_binding_config("ollama-oauth", &endpoint, "ollama", None, key);
            let limits = discover_for_test(&config, &discovery_http_client())
                .await
                .limits;
            assert!(!limits.contains_key("mini"), "{key}: {limits:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "a token reached Ollama");
    }

    #[test]
    fn anthropic_entry_ignores_wrong_types_unknown_keys_and_absurd_limits() {
        let entry = json!({
            "type": "model",
            "id": "example-model-1",
            "max_input_tokens": 60_000_000,
            "max_tokens": "128000",
            "capabilities": {
                "image_input": {"supported": "yes"},
                "pdf_input": {"supported": true},
                "future_feature": {"supported": false},
                "thinking": ["adaptive"],
                "tool_use": {"supported": false}
            }
        });
        let limit = anthropic_model_limit(&entry).unwrap();
        assert_eq!((limit.context, limit.output), (0, 0));
        assert_eq!(limit.reasoning, None);
        assert!(limit.variants.is_none());
        // Undeclared stays undeclared (never false); a provider leaf beats the
        // tool-use inference.
        assert_eq!(
            limit.capabilities.unwrap(),
            json!({
                "toolcall": false,
                "attachment": true,
                "input": {"text": true, "pdf": true},
                "output": {"text": true}
            })
        );
        assert!(
            anthropic_model_limit(&json!({"type": "model", "id": "x", "max_tokens": -5})).is_none()
        );
    }

    #[tokio::test]
    async fn explicit_auth_style_none_sends_no_auth_header() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct CapturedHeaders {
            authorization: Arc<std::sync::Mutex<Option<String>>>,
            x_api_key: Arc<std::sync::Mutex<Option<String>>>,
        }

        async fn models_handler(
            State(captured): State<CapturedHeaders>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            *captured.authorization.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            *captured.x_api_key.lock().unwrap() = headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "open-model", "context_length": 128000, "max_completion_tokens": 4096}]
                })),
            )
        }

        let captured = CapturedHeaders::default();
        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "auth-none-test",
            "api_key": "",
            "route": {
                "open": [{
                    "name": "open",
                    "endpoint": endpoint,
                    "api_key": "ignored-key",
                    "format": "openai",
                    "auth_style": "none",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-auth-none", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;

        assert_eq!(limits["open"].context, 128000);
        assert_eq!(limits["open"].output, 4096);
        assert!(captured.authorization.lock().unwrap().is_none());
        assert!(captured.x_api_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn responses_oauth_with_explicit_none_uses_keyless_generic_discovery_source() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        use serde_json::json;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        #[derive(Clone, Default)]
        struct CapturedRequest {
            count: Arc<AtomicUsize>,
            credential_headers: Arc<std::sync::Mutex<Vec<String>>>,
        }

        async fn models_handler(
            State(captured): State<CapturedRequest>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            captured.count.fetch_add(1, Ordering::SeqCst);
            let mut present = Vec::new();
            for name in [
                "authorization",
                "x-api-key",
                "x-goog-api-key",
                "chatgpt-account-id",
            ] {
                if headers.contains_key(name) {
                    present.push(name.to_string());
                }
            }
            *captured.credential_headers.lock().unwrap() = present;
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{
                        "id": "keyless-responses-model",
                        "context_length": 128000,
                        "max_completion_tokens": 8192
                    }]
                })),
            )
        }

        let captured = CapturedRequest::default();
        let app = Router::new()
            .route("/backend-api/v1/models", get(models_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/backend-api/responses");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "responses-oauth-none-discovery-test",
            "api_key": "",
            "route": {
                "responses": [{
                    "name": "responses",
                    "endpoint": endpoint,
                    "api_key": "ignored-static-leftover",
                    "format": "openai_responses",
                    "auth_style": "none",
                    "priority": 1,
                    "auth": {
                        "type": "openai_oauth",
                        "credential_ref": "missing-synthetic-reference"
                    }
                }]
            },
            "provider_security": {
                "chatgpt_trusted_proxy_origins": [format!("http://{upstream_addr}")]
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-responses-oauth-none", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let provider = &config.route["responses"][0];
        assert!(matches!(
            discovery_source_key(&config, provider),
            DiscoverySourceKey::Legacy {
                auth_style,
                credential_hash,
                ..
            } if auth_style == "none"
                && credential_hash == crate::auth::sha256_hex(b"")
        ));

        let limits = discover_for_test(&config, &discovery_http_client())
            .await
            .limits;

        assert_eq!(limits["responses"].context, 128000);
        assert_eq!(limits["responses"].output, 8192);
        assert_eq!(captured.count.load(Ordering::SeqCst), 1);
        assert!(captured.credential_headers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn legacy_inline_openai_provider_sends_bearer() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct CapturedHeaders {
            authorization: Arc<std::sync::Mutex<Option<String>>>,
        }

        async fn models_handler(
            State(captured): State<CapturedHeaders>,
            headers: HeaderMap,
        ) -> impl IntoResponse {
            *captured.authorization.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "gpt-4o", "context_length": 128000, "max_completion_tokens": 16384}]
                })),
            )
        }

        let captured = CapturedHeaders::default();
        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "auth-legacy-inline-test",
            "api_key": "",
            "route": {
                "openai": [{
                    "name": "openai",
                    "endpoint": endpoint,
                    "api_key": "sk-legacy-key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-auth-legacy", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;

        assert_eq!(limits["openai"].context, 128000);
        assert_eq!(limits["openai"].output, 16384);
        let auth = captured
            .authorization
            .lock()
            .unwrap()
            .clone()
            .expect("authorization header present");
        assert_eq!(auth, "Bearer sk-legacy-key");
    }

    #[test]
    fn chatgpt_catalog_cache_expires_after_twenty_four_hours() {
        let entry = ChatGptCatalogCacheEntry::new(ChatGptCatalog {
            models: vec!["gpt-test".into()],
            metadata: HashMap::new(),
        });
        assert!(entry.is_fresh());
        assert!(entry.age() <= CHATGPT_CATALOG_MAX_STALE);

        // A recently booted Windows monotonic clock cannot be moved back a
        // whole day. Advance the observed time instead, preserving the actual
        // production freshness predicate and its inclusive expiry boundary.
        let boundary = entry
            .fetched_at
            .checked_add(CHATGPT_CATALOG_MAX_STALE)
            .unwrap();
        assert!(entry.is_fresh_at(entry.fetched_at));
        assert!(entry.is_fresh_at(boundary));
        let expired = boundary
            .checked_add(std::time::Duration::from_nanos(1))
            .unwrap();
        assert!(!entry.is_fresh_at(expired));
        assert!(expired.duration_since(entry.fetched_at) > CHATGPT_CATALOG_MAX_STALE);
    }

    #[test]
    fn chatgpt_catalog_window_serve_returns_entry_within_serve_window() {
        let cache: std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>> =
            std::sync::RwLock::new(HashMap::new());
        cache.write().unwrap().insert(
            "https://chatgpt.com\0cred".to_string(),
            ChatGptCatalogCacheEntry::new(ChatGptCatalog {
                models: vec!["gpt-5".into(), "gpt-5-mini".into()],
                metadata: HashMap::new(),
            }),
        );

        let served = chatgpt_catalog_window_serve(&cache, "https://chatgpt.com\0cred");
        let (models, age) = served.expect("fresh entry must be served from the window");
        assert_eq!(models, vec!["gpt-5".to_string(), "gpt-5-mini".to_string()]);
        assert!(age < CHATGPT_CATALOG_SERVE_WINDOW.as_secs());

        // A fresh entry also satisfies the broader error-fallback staleness.
        assert!(
            cache
                .read()
                .unwrap()
                .get("https://chatgpt.com\0cred")
                .is_some_and(ChatGptCatalogCacheEntry::is_fresh)
        );
    }

    #[test]
    fn chatgpt_catalog_window_serve_none_without_entry() {
        let cache: std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>> =
            std::sync::RwLock::new(HashMap::new());
        assert!(chatgpt_catalog_window_serve(&cache, "missing\0key").is_none());
        assert!(
            chatgpt_catalog_window_serve(&cache, "https://chatgpt.com\0other-credential").is_none()
        );
    }

    #[test]
    fn chatgpt_catalog_window_serve_none_after_serve_window() {
        let cache: std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>> =
            std::sync::RwLock::new(HashMap::new());
        let entry = ChatGptCatalogCacheEntry::new(ChatGptCatalog {
            models: vec!["gpt-old".into()],
            metadata: HashMap::new(),
        });
        // Advance observation past the serve window but inside the 24 h
        // fallback, without requiring a Windows clock with an hour of history.
        let now = entry
            .fetched_at
            .checked_add(CHATGPT_CATALOG_SERVE_WINDOW + std::time::Duration::from_secs(1))
            .unwrap();
        cache
            .write()
            .unwrap()
            .insert("https://chatgpt.com\0cred".to_string(), entry);

        assert!(
            chatgpt_catalog_window_serve_at(&cache, "https://chatgpt.com\0cred", now).is_none()
        );
        assert!(
            cache
                .read()
                .unwrap()
                .get("https://chatgpt.com\0cred")
                .is_some_and(|entry| entry.is_fresh_at(now))
        );
    }

    #[test]
    fn chatgpt_catalog_window_serve_includes_exact_boundary() {
        let cache: std::sync::RwLock<HashMap<String, ChatGptCatalogCacheEntry>> =
            std::sync::RwLock::new(HashMap::new());
        let entry = ChatGptCatalogCacheEntry::new(ChatGptCatalog {
            models: vec!["gpt-boundary".into()],
            metadata: HashMap::new(),
        });
        let fetched_at = entry.fetched_at;
        cache
            .write()
            .unwrap()
            .insert("https://chatgpt.com\0cred".to_string(), entry);

        for (elapsed, expected_age) in [
            (std::time::Duration::ZERO, 0),
            (
                CHATGPT_CATALOG_SERVE_WINDOW - std::time::Duration::from_nanos(1),
                CHATGPT_CATALOG_SERVE_WINDOW.as_secs() - 1,
            ),
            (
                CHATGPT_CATALOG_SERVE_WINDOW,
                CHATGPT_CATALOG_SERVE_WINDOW.as_secs(),
            ),
        ] {
            let now = fetched_at.checked_add(elapsed).unwrap();
            assert_eq!(
                chatgpt_catalog_window_serve_at(&cache, "https://chatgpt.com\0cred", now),
                Some((vec!["gpt-boundary".to_string()], expected_age)),
                "elapsed {elapsed:?} must remain window-servable"
            );
        }
        let expired = fetched_at
            .checked_add(CHATGPT_CATALOG_SERVE_WINDOW + std::time::Duration::from_nanos(1))
            .unwrap();
        assert!(
            chatgpt_catalog_window_serve_at(&cache, "https://chatgpt.com\0cred", expired).is_none()
        );
    }

    #[test]
    fn ollama_official_origin_detection() {
        assert!(is_ollama_metadata_provider(
            "https://ollama.com/v1",
            &ProviderFormat::OpenAI
        ));
        assert!(is_ollama_metadata_provider(
            "https://ollama.com:443/v1",
            &ProviderFormat::OpenAI
        ));
        assert!(is_ollama_metadata_provider(
            "http://127.0.0.1:11434/v1",
            &ProviderFormat::Ollama
        ));
        assert!(!is_ollama_metadata_provider(
            "https://ollama.com.evil.test/v1",
            &ProviderFormat::OpenAI
        ));
        assert!(!is_ollama_metadata_provider(
            "http://ollama.com/v1",
            &ProviderFormat::OpenAI
        ));
        assert!(!is_ollama_metadata_provider(
            "https://user@ollama.com/v1",
            &ProviderFormat::OpenAI
        ));
        assert!(!is_ollama_metadata_provider(
            "https://ollama.com:444/v1",
            &ProviderFormat::OpenAI
        ));
    }

    #[test]
    fn ollama_show_url_builds_api_show() {
        assert_eq!(
            ollama_show_url("https://ollama.com/v1"),
            Some("https://ollama.com/api/show".into())
        );
        assert_eq!(
            ollama_show_url("http://127.0.0.1:11434/v1"),
            Some("http://127.0.0.1:11434/api/show".into())
        );
        assert_eq!(ollama_show_url(""), None);
        assert_eq!(
            ollama_show_url("https://gateway.example/Tenant%2FOllama/api/chat/"),
            Some("https://gateway.example/Tenant%2FOllama/api/show".into())
        );
        for endpoint in [
            "file:///tmp/ollama",
            "ftp://gateway.example/v1",
            "https://user:secret@gateway.example/v1",
            "https://gateway.example/v1?token=secret",
            "https://gateway.example/v1#secret",
        ] {
            assert_eq!(ollama_show_url(endpoint), None);
        }
    }

    #[test]
    fn ollama_show_parser_extracts_context() {
        let body = serde_json::json!({
            "model_info": {
                "glm52.context_length": 1_000_000,
                "ignored.context_length": "not-a-number"
            },
            "capabilities": ["completion", "tools", "thinking"]
        });
        let limit = extract_ollama_show_limit(&body).expect("numeric context");
        assert_eq!(limit.context, 1_000_000);
        assert_eq!(limit.output, 0);
        assert_eq!(limit.reasoning, Some(true));
    }

    fn assert_inferred_efforts(limit: &ModelLimitConfig) {
        assert_eq!(limit.reasoning, Some(true));
        let variants = limit.variants.as_ref().unwrap().as_object().unwrap();
        let mut names: Vec<&str> = variants.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["high", "low", "medium", "none"]);
        assert_eq!(variants["low"]["reasoning_effort"], "low");
        assert_eq!(variants["medium"]["reasoning_effort"], "medium");
        assert_eq!(variants["high"]["reasoning_effort"], "high");
        assert_eq!(variants["none"]["reasoning_effort"], "none");
        assert_eq!(
            limit.options.as_ref().unwrap()["reasoning_effort"],
            "medium"
        );
    }

    fn assert_no_efforts(limit: &ModelLimitConfig) {
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(limit.variants, None);
        assert_eq!(limit.options, None);
    }

    #[test]
    fn legacy_reasoning_flag_honors_infer_efforts_toggle() {
        for field in ["reasoning_effort", "custom_reasoning"] {
            let entry = serde_json::json!({
                "id": "legacy",
                "context_length": 1000,
                (field): true
            });
            let on = extract_limit_with_policy(&entry, true).unwrap();
            assert_eq!(on.context, 1000);
            assert_inferred_efforts(&on);
            let off = extract_limit_with_policy(&entry, false).unwrap();
            assert_eq!(off.context, 1000);
            assert_no_efforts(&off);
        }
    }

    #[test]
    fn declared_efforts_and_non_reasoning_models_ignore_infer_efforts_toggle() {
        let declared = serde_json::json!({
            "id": "declared",
            "reasoning": {"supported_efforts": ["low", "high"]}
        });
        assert_eq!(
            extract_limit_with_policy(&declared, true),
            extract_limit_with_policy(&declared, false)
        );
        let plain = serde_json::json!({"id": "plain", "context_length": 1000});
        let off = extract_limit_with_policy(&plain, false).unwrap();
        assert_eq!(off.reasoning, None);
        assert_eq!(off.variants, None);
    }

    #[test]
    fn ollama_thinking_honors_infer_efforts_toggle() {
        let body = serde_json::json!({
            "model_info": {"glm52.context_length": 1_000_000},
            "capabilities": ["completion", "thinking"]
        });
        let on = extract_ollama_show_limit_with_policy(&body, true).unwrap();
        assert_eq!(on.context, 1_000_000);
        assert_inferred_efforts(&on);
        let off = extract_ollama_show_limit_with_policy(&body, false).unwrap();
        assert_eq!(off.context, 1_000_000);
        assert_no_efforts(&off);

        let plain = serde_json::json!({
            "model_info": {"glm52.context_length": 1_000_000},
            "capabilities": ["completion"]
        });
        let off = extract_ollama_show_limit_with_policy(&plain, false).unwrap();
        assert_eq!(off.reasoning, None);
        assert_eq!(off.variants, None);
    }

    /// The shipped default no longer guesses
    /// levels for an Ollama "thinking" model that names none, so such a model
    /// advertises reasoning support with the single `default` choice (the
    /// advertisement side is pinned in `handlers::admin` tests).
    #[test]
    fn default_config_no_longer_infers_levels_for_an_ollama_thinking_model() {
        let config = ModelWardenConfig::default_valid();
        assert!(!config.proxy.infer_legacy_reasoning_efforts);
        let body = serde_json::json!({
            "model_info": {"fixtureminimax.context_length": 200_000},
            "capabilities": ["completion", "thinking"]
        });
        let limit = extract_ollama_show_limit_with_policy(
            &body,
            config.proxy.infer_legacy_reasoning_efforts,
        )
        .expect("ollama show limit");
        assert_eq!(limit.context, 200_000);
        assert_eq!(limit.reasoning, Some(true));
        assert!(
            limit.variants.is_none(),
            "no levels were reported, so none are invented"
        );
        assert!(limit.options.is_none());
    }

    #[test]
    fn infer_efforts_toggle_changes_discovery_identity_only_when_off() {
        // Since 2026-10-20 the guess is opt-in, so the NON-default choice is
        // the one that must move the identity (and invalidate cached shapes).
        let off = ModelWardenConfig::default_valid();
        let mut on = off.clone();
        on.proxy.infer_legacy_reasoning_efforts = true;
        assert!(!off.proxy.infer_legacy_reasoning_efforts);
        assert_ne!(
            discovery_identity_fingerprint(&on),
            discovery_identity_fingerprint(&off)
        );
    }

    #[test]
    fn ollama_show_parser_selects_minimum_positive_context() {
        let body = serde_json::json!({
            "model_info": {
                "a.context_length": 100_000,
                "b.context_length": 50_000,
                "c.context_length": 200_000
            },
            "capabilities": []
        });
        let limit = extract_ollama_show_limit(&body).expect("numeric context");
        assert_eq!(limit.context, 50_000);
    }

    #[test]
    fn ollama_show_parser_ignores_invalid_context_values() {
        let body = serde_json::json!({
            "model_info": {
                "zero.context_length": 0,
                "negative.context_length": -100,
                "string.context_length": "not-a-number",
                "valid.context_length": 128_000
            },
            "capabilities": []
        });
        let limit = extract_ollama_show_limit(&body).expect("numeric context");
        assert_eq!(limit.context, 128_000);
    }

    #[test]
    fn ollama_show_parser_returns_none_without_numeric_context() {
        let body = serde_json::json!({
            "model_info": {
                "ignored.context_length": "not-a-number"
            },
            "capabilities": []
        });
        assert!(extract_ollama_show_limit(&body).is_none());
    }

    #[tokio::test]
    async fn ollama_show_mock_returns_limit() {
        use axum::{
            Json, Router,
            extract::State,
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::post,
        };
        use serde_json::json;
        use std::sync::Arc;

        #[derive(Clone, Default)]
        struct CapturedShow {
            authorization: Arc<std::sync::Mutex<Option<String>>>,
            body: Arc<std::sync::Mutex<Option<Value>>>,
        }

        async fn show_handler(
            State(captured): State<CapturedShow>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> impl IntoResponse {
            *captured.authorization.lock().unwrap() = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            *captured.body.lock().unwrap() = Some(body);
            (
                StatusCode::OK,
                Json(json!({
                    "model_info": {"glm52.context_length": 1_000_000},
                    "capabilities": ["thinking"]
                })),
            )
        }

        let captured = CapturedShow::default();
        let app = Router::new()
            .route("/api/show", post(show_handler))
            .with_state(captured.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let provider = ProviderConfig {
            endpoint,
            api_key: "test-key".into(),
            format: ProviderFormat::Ollama,
            model: "glm-5.2".into(),
            ..ProviderConfig::default()
        };

        let client = discovery_http_client();
        let observation = fetch_ollama_model_limit(&client, &provider).await;
        let limit = match observation {
            ProviderObservation::Known(limit) => limit,
            other => panic!("expected Known, got {other:?}"),
        };
        assert_eq!(limit.context, 1_000_000);
        assert_eq!(limit.output, 0);
        assert_eq!(limit.reasoning, Some(true));

        let body = captured
            .body
            .lock()
            .unwrap()
            .clone()
            .expect("body captured");
        assert_eq!(body, json!({"model": "glm-5.2"}));
        let auth = captured
            .authorization
            .lock()
            .unwrap()
            .clone()
            .expect("authorization header present");
        assert_eq!(auth, "Bearer test-key");
    }

    #[tokio::test]
    async fn ollama_show_mock_non_2xx_returns_failed() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
        use serde_json::json;

        async fn show_handler() -> impl IntoResponse {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "unauthorized"})),
            )
        }

        let app = Router::new().route("/api/show", post(show_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let provider = ProviderConfig {
            endpoint,
            api_key: "test-key".into(),
            format: ProviderFormat::Ollama,
            model: "glm-5.2".into(),
            ..ProviderConfig::default()
        };

        let client = discovery_http_client();
        let observation = fetch_ollama_model_limit(&client, &provider).await;
        assert_eq!(observation, ProviderObservation::AccessDenied);
    }

    #[tokio::test]
    async fn ollama_discovery_uses_api_show_for_route_limit() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
        use serde_json::json;

        async fn show_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "model_info": {"glm52.context_length": 524_288},
                    "capabilities": ["thinking"]
                })),
            )
        }

        let app = Router::new().route("/api/show", post(show_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://{upstream_addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "ollama-discovery-test",
            "api_key": "",
            "route": {
                "glm": [{
                    "name": "ollama",
                    "endpoint": endpoint,
                    "api_key": "test-key",
                    "format": "ollama",
                    "priority": 1,
                    "model": "glm-5.2"
                }]
            },
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "/tmp/modelwarden-task-1.2-test", "retention_days": 1}
        }))
        .expect("test config should deserialize");

        let client = discovery_http_client();
        let limits = discover_for_test(&config, &client).await.limits;

        let metadata = limits.get("glm").expect("route glm should be discovered");
        assert_eq!(metadata.context, 524_288);
        assert_eq!(metadata.output, 0);
    }

    #[tokio::test]
    async fn discovery_run_dedup_all_provider() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hit_count = Arc::new(AtomicUsize::new(0));
        let hit = hit_count.clone();
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "gpt-4o", "context_length": 128000, "max_completion_tokens": 16384}]
                })),
            )
        }

        let app = Router::new().route(
            "/v1/models",
            get({
                let _hit = hit_count.clone();
                move || {
                    hit.fetch_add(1, Ordering::SeqCst);
                    async { models_handler().await }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "dedup-test",
            "api_key": "",
            "route": {
                "route-a": [{
                    "name": "provider-a",
                    "endpoint": endpoint,
                    "api_key": "key-a",
                    "format": "openai",
                    "priority": 1,
                    "model": "gpt-4o"
                }],
                "route-b": [{
                    "name": "provider-b",
                    "endpoint": endpoint,
                    "api_key": "key-b",
                    "format": "openai",
                    "priority": 1,
                    "model": "gpt-4o"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-dedup", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(result.limits.len(), 2);
        assert!(result.limits.contains_key("route-a"));
        assert!(result.limits.contains_key("route-b"));
        assert_eq!(result.limits["route-a"].context, 128000);
        assert_eq!(result.limits["route-b"].context, 128000);
        assert_eq!(hit_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn seed_limits_match_all_unknown_discovery_run() {
        // Drift guard for reset_discovery_stores: seeding must equal what a
        // discovery run over an all-Unknown upstream world would produce.
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "seed-drift-guard",
            "api_key": "",
            "route": {
                "mini": [{"provider_ref": "glm-provider", "priority": 1}],
                "wild-*": [{"provider_ref": "wild-model", "priority": 1}],
                "unresolved": [{"name": "ghost", "endpoint": "", "format": "openai", "priority": 1}],
                "undeclared": [{"provider_ref": "known-model", "priority": 1}]
            },
            "provider_accounts": {
                "account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://known.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "account", "transport_ref": "chat", "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 1000000
                },
                "wild-model": {"account_ref": "account", "transport_ref": "chat", "model": "wild-a",
                               "capabilities": {"input": {"text": true, "video": true}, "output": {"text": true}}},
                "known-model": {"account_ref": "account", "transport_ref": "chat", "model": "known-a"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-seed-drift", "retention_days": 1}
        }))
        .unwrap();

        let seeds = seed_limits_from_declarations(&config);

        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let selected = build_selected_source_registry(&config, credentials.clone());
        let by_route = selected
            .bindings
            .iter()
            .filter(|(_, binding)| {
                matches!(
                    &binding.metadata,
                    SelectedMetadata::Valid {
                        source_key: Some(_),
                        ..
                    }
                )
            })
            .map(|(route, _)| (route.clone(), ProviderObservation::Unknown))
            .collect();
        let pass = selected_fixture_pass(&config, credentials, by_route).unwrap();
        let computed =
            compute_selected_route_limits(&config, &pass.selected, &pass.observations, false)
                .unwrap();
        let limits = test_projection(&config, &pass.run).limits;
        let synthesized_bindings = computed.failed_declarations;
        let seeds = test_projection(
            &config,
            &DiscoveryRun {
                limits: seeds,
                ..Default::default()
            },
        )
        .limits;

        assert_eq!(seeds, limits, "seed must be the all-Unknown projection");
        assert!(synthesized_bindings.is_empty());

        // Shape: declared route seeded; wildcard route with declaration
        // seeded; unresolved and undeclared routes absent.
        assert!(seeds.contains_key("mini"));
        assert!(seeds.contains_key("wild-*"));
        assert!(!seeds.contains_key("unresolved"));
        assert!(!seeds.contains_key("undeclared"));
    }

    #[test]
    fn selected_computation_matches_real_discovery_on_shared_corpus() {
        // Corpus drift guard covers exact/wildcard routes, invalid metadata
        // and failed sources. Reprojecting the actual owned selected pass must
        // retain both terminal outputs and refreshed/degraded provenance.
        // A separate real pass checks deterministic public output. Also asserts
        // determinism across two full discovery runs.
        let corpus: ModelWardenConfig = serde_json::from_value(json!({
            "version": "compute-limits-corpus",
            "api_key": "",
            "route": {
                "plain": [
                    {"provider_ref": "known-model", "priority": 1},
                    {"provider_ref": "failed-model", "priority": 2}
                ],
                "wild-*": [
                    {"provider_ref": "known-model", "priority": 1}
                ],
                "unresolved": [
                    {"name": "ghost", "endpoint": "", "format": "openai", "priority": 1}
                ],
                "declared-only": [
                    {"provider_ref": "declared-model", "priority": 1}
                ]
            },
            "provider_accounts": {
                "account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://known.test/v1", "format": "openai", "auth_style": "bearer"}}
                },
                "dead-account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://192.0.2.1:1/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "known-model": {"account_ref": "account", "transport_ref": "chat", "model": "known-a"},
                "failed-model": {"account_ref": "dead-account", "transport_ref": "chat", "model": "dead-a"},
                "declared-model": {
                    "account_ref": "dead-account",
                    "transport_ref": "chat",
                    "model": "dead-a",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 123456
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-compute-limits", "retention_days": 1}
        }))
        .unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = rt.block_on(async { discovery_http_client() });

        // Failed-probe source: bind to a closed port (connection refused).
        // Reuse the exact captured selected observation store; no bare
        // observation map or provider-participant reconstruction is accepted.
        let pass_a = rt.block_on(discovered_run(&corpus));
        let run_a = test_projection(&corpus, &pass_a.run);

        // Rebuild the registry + observations the way the loop does (no
        // probes — replay run_a's snapshotted observations is not possible
        // from outside; reproject the actual owned selected pass with the same
        // probe calls is the in-process equivalent).
        let computed =
            compute_selected_route_limits(&corpus, &pass_a.selected, &pass_a.observations, false)
                .unwrap();
        let refreshed_routes = computed.refreshed_routes;
        let synthesized_bindings = computed.failed_declarations;
        let limits = test_projection(
            &corpus,
            &DiscoveryRun {
                limits: computed.limits,
                snapshots: computed.snapshots,
                ..Default::default()
            },
        )
        .limits;

        assert_eq!(
            limits, run_a.limits,
            "selected computation must match the discovery loop byte-for-byte"
        );
        assert_eq!(
            refreshed_routes, run_a.refreshed_routes,
            "refreshed_routes must match the discovery loop"
        );
        // D3: the corpus's declared-only route binds to the dead upstream, so
        // its Failed probe synthesizes a declared projection. The provenance
        // set is keyed exactly by that binding while the projection remains
        // part of the failover-safe intersection.
        let synthesized_routes: Vec<&String> = synthesized_bindings.iter().collect();
        assert!(
            synthesized_routes
                .iter()
                .all(|route| *route == "declared-only")
                && !synthesized_bindings.is_empty(),
            "provenance must track the Failed+declared bindings only (got {synthesized_bindings:?})"
        );

        // Determinism: a second full run produces the same limits shape.
        let run_b = rt.block_on(discover_for_test(&corpus, &client));
        let a_keys: std::collections::BTreeSet<_> = run_a.limits.keys().collect();
        let b_keys: std::collections::BTreeSet<_> = run_b.limits.keys().collect();
        assert_eq!(a_keys, b_keys, "discovery must be deterministic on routes");
        for key in a_keys.iter() {
            let route_key: &str = key;
            assert_eq!(
                serde_json::to_value(run_a.limits.get(route_key).unwrap()).unwrap(),
                serde_json::to_value(run_b.limits.get(route_key).unwrap()).unwrap(),
                "route {route_key} must be byte-identical across runs"
            );
        }

        // Corpus shape assertions: the Failed-only declared route now
        // advertises its declaration (D3), the unresolved binding contributes
        // nothing, and the wildcard route aggregates catalog variants.
        let declared_only = limits
            .get("declared-only")
            .expect("D3: Failed probe + declaration advertises the projection");
        assert!(
            declared_only.capabilities.is_some() || declared_only.context > 0,
            "the Failed-only declared route advertises the declared projection"
        );
        assert!(
            !limits.contains_key("unresolved"),
            "source_key:None binding contributes nothing"
        );
    }

    #[tokio::test]
    async fn discovery_run_unknown_synthesizes_declared_capabilities_for_advertisement() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        // Upstream catalog: entry exists but carries NO numeric limits and
        // NO capability data — the exact shape that previously dropped the
        // binding on the floor.
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "glm-5.3-flash"}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-fidelity-test",
            "api_key": "",
            "route": {"mini": [{
                "provider_ref": "glm-provider",
                "priority": 1
            }]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true, "video": true}, "output": {"text": true}},
                    "context_window": 1000000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-fidelity", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        let advertised = result
            .limits
            .get("mini")
            .expect("declared binding must be advertised even when upstream catalog is Unknown");
        let caps = advertised
            .capabilities
            .as_ref()
            .expect("capabilities advertised");
        assert_eq!(caps["input"]["image"], json!(true));
        assert_eq!(
            caps["attachment"],
            json!(true),
            "P4 upgrade-only derivation"
        );
        assert_eq!(advertised.context, 1_000_000);

        // Handler-layer resolve order: the synthesized entry must survive
        // resolve_model_limit end-to-end.
        let route_map = inline_first_routes_for_test(&config);
        let resolved = crate::handlers::admin::resolve_model_limit(
            "mini",
            &config.model_limits,
            &result.limits,
            &HashMap::new(),
            &route_map,
            &config.provider_security,
        );
        let resolved = resolved.expect("resolve_model_limit must surface the synthesis");
        assert_eq!(
            resolved.capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
    }

    #[tokio::test]
    async fn discovery_run_unknown_without_declaration_stays_unadvertised() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "glm-5.3-flash"}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-fidelity-nodecl",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-fidelity-nodecl", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        assert!(
            !result.limits.contains_key("mini"),
            "P2: zero-info aggregates must not be advertised (parity with :2936)"
        );
    }

    #[test]
    fn snapshot_and_limits_maps_agree_on_unknown_declared_wildcard() {
        let config = declaration_config_for_test(
            "gpt-*",
            "gpt-a",
            Some(json!({"input":{"text":true,"image":true},"output":{"text":true}})),
            Some(1_000_000),
        );
        let projection = observed_case_for_test(&config, ProviderObservation::Unknown);
        assert_eq!(projection.limits.len(), 1);
        assert_eq!(
            projection.limits["gpt-*"].capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
        let snapshot = &projection.snapshots["gpt-*"][0];
        assert_eq!(
            snapshot.observation_status,
            DiscoveryObservationStatus::Known
        );
        let caps = snapshot
            .capabilities
            .as_ref()
            .expect("snapshot capabilities");
        assert_eq!(caps["input"]["image"], json!(true));
        assert_eq!(caps["attachment"], json!(true));
    }

    #[test]
    fn is_informative_covers_all_nine_fields() {
        // Zero-value limit is NOT informative.
        assert!(!is_informative(&ModelLimitConfig::default()));
        // Each field alone is informative.
        assert!(is_informative(&ModelLimitConfig {
            context: 1,
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            output: 1,
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            input: Some(1),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            capabilities: Some(json!({})),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            reasoning: Some(true),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            variants: Some(json!({})),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            name: Some("named".into()),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            description: Some("described".into()),
            ..Default::default()
        }));
        assert!(is_informative(&ModelLimitConfig {
            options: Some(json!({})),
            ..Default::default()
        }));
    }

    #[test]
    fn failed_with_declaration_synthesizes_and_tracks_provenance() {
        // D3: a Failed probe + declaration advertises the declared projection
        // (route has nothing else), joins refreshed-eligibility NOT, and is
        // recorded in the synthesized-binding provenance set.
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "failed-synth",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://unreachable.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "account", "transport_ref": "chat", "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 777000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-failed-synth", "retention_days": 1}
        }))
        .unwrap();

        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let pass = selected_fixture_pass(
            &config,
            credentials,
            HashMap::from([("mini".into(), ProviderObservation::Failed)]),
        )
        .unwrap();
        let computed =
            compute_selected_route_limits(&config, &pass.selected, &pass.observations, false)
                .unwrap();
        let limits = test_projection(&config, &pass.run).limits;
        let refreshed_routes = pass.run.refreshed_routes;
        let synthesized_bindings = computed.failed_declarations;

        let advertised = limits
            .get("mini")
            .expect("Failed probe + declaration must still advertise");
        assert_eq!(advertised.context, 777_000);
        assert_eq!(
            advertised.capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
        assert!(
            !refreshed_routes.contains("mini"),
            "Failed probes must not mark the route refreshed (seed must survive apply_discovery_run removal)"
        );
        assert_eq!(
            synthesized_bindings.len(),
            1,
            "the synthesized binding has degraded provenance"
        );
        assert_eq!(
            synthesized_bindings.iter().next().unwrap().as_str(),
            "mini",
            "provenance keyed by route"
        );
    }

    #[test]
    fn nonprimary_failed_declaration_does_not_join_selected_metadata() {
        // A nonprimary declaration cannot shape the selected first binding,
        // register another source, or manufacture degraded provenance.
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "failed-synth-veto",
            "api_key": "",
            "route": {"mixed": [
                {"provider_ref": "vision-model", "priority": 1},
                {"provider_ref": "text-only-model", "priority": 2}
            ]},
            "provider_accounts": {
                "live": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://live.test/v1", "format": "openai", "auth_style": "bearer"}}
                },
                "dead": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://dead.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "vision-model": {"account_ref": "live", "transport_ref": "chat", "model": "vision-a"},
                "text-only-model": {
                    "account_ref": "dead", "transport_ref": "chat", "model": "text-a",
                    "capabilities": {"input": {"text": true, "image": false}, "output": {"text": true}},
                    "context_window": 1000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-failed-veto", "retention_days": 1}
        }))
        .unwrap();

        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let pass = selected_fixture_pass(
            &config,
            credentials,
            HashMap::from([(
                "mixed".into(),
                ProviderObservation::Known(Box::new(ModelLimitConfig {
                    context: 100_000,
                    output: 4096,
                    capabilities: Some(
                        json!({"input":{"text":true,"image":true},"output":{"text":true}}),
                    ),
                    ..Default::default()
                })),
            )]),
        )
        .unwrap();
        assert_eq!(pass.selected.sources.len(), 1);
        assert!(
            pass.selected
                .sources
                .values()
                .all(|provider| provider.endpoint.contains("live.test"))
        );
        let computed =
            compute_selected_route_limits(&config, &pass.selected, &pass.observations, false)
                .unwrap();
        let limits = test_projection(&config, &pass.run).limits;
        let advertised = limits
            .get("mixed")
            .expect("selected first route advertised");
        assert_eq!(
            advertised.capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
        assert!(
            computed.failed_declarations.is_empty(),
            "ignored nonprimary declarations never enter provenance"
        );
    }

    #[test]
    fn failed_without_declaration_still_contributes_nothing() {
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "failed-nodecl",
            "api_key": "",
            "route": {"bare": [{"provider_ref": "plain-model", "priority": 1}]},
            "provider_accounts": {
                "account": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": "https://unreachable.test/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "plain-model": {"account_ref": "account", "transport_ref": "chat", "model": "plain-a"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-failed-nodecl", "retention_days": 1}
        }))
        .unwrap();

        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let pass = selected_fixture_pass(
            &config,
            credentials,
            HashMap::from([("bare".into(), ProviderObservation::Failed)]),
        )
        .unwrap();
        let computed =
            compute_selected_route_limits(&config, &pass.selected, &pass.observations, false)
                .unwrap();
        let limits = test_projection(&config, &pass.run).limits;
        let synthesized_bindings = computed.failed_declarations;

        assert!(!limits.contains_key("bare"));
        assert!(synthesized_bindings.is_empty());
    }

    #[test]
    fn failed_with_declaration_snapshot_reports_failed_with_populated_projection() {
        let config =
            declaration_config_for_test("m", "m", Some(declared_caps_json(true)), Some(500_000));
        let projection = observed_case_for_test(&config, ProviderObservation::Failed);
        let snapshot = &projection.snapshots["m"][0];
        assert_eq!(
            snapshot.observation_status,
            DiscoveryObservationStatus::Failed,
            "snapshot must report the real probe outcome, not the synthesized advertisement"
        );
        assert_eq!(snapshot.numeric_limits.get("context"), Some(&500_000));
    }

    #[tokio::test]
    async fn discovery_run_unknown_text_only_declaration_advertises_caps() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        // Blind I-NEW #1: a declaration WITHOUT input.image must still be
        // advertised (wholesale replace regardless of declared_image).
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "glm-5.3-flash"}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-text-only-decl",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true}, "output": {"text": true}}
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-text-only", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        let advertised = result
            .limits
            .get("mini")
            .expect("text-only declaration is a contract");
        let caps = advertised
            .capabilities
            .as_ref()
            .expect("capabilities advertised");
        assert_eq!(caps["input"]["text"], json!(true));
        assert_eq!(
            caps["input"]["image"],
            json!(false),
            "full modality contract"
        );
    }

    #[tokio::test]
    async fn discovery_run_unknown_context_plus_text_only_declaration_advertises_both() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "glm-5.3-flash"}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-ctx-plus-text",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true}, "output": {"text": true}},
                    "context_window": 1000000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-ctx-text", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        let advertised = result.limits.get("mini").expect("advertised");
        assert_eq!(advertised.context, 1_000_000, "context advertised");
        assert!(advertised.capabilities.is_some(), "caps advertised");
    }

    #[tokio::test]
    async fn discovery_run_known_name_miss_text_only_declaration_replaces_caps() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        // Blind I-NEW #3: Known numeric catalog + name miss + text-only
        // declared caps → declared caps REPLACE (regression vs pre-fix
        // behavior which dropped them in the `_` arm).
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "other-model", "context_length": 5000, "max_completion_tokens": 1000}]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-name-miss-text",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true}, "output": {"text": true}}
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-name-miss-text", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        let advertised = result
            .limits
            .get("mini")
            .expect("name-miss + declaration advertises");
        let caps = advertised.capabilities.as_ref().expect("caps present");
        assert_eq!(caps["input"]["text"], json!(true));
        assert!(caps["input"].get("image").is_none() || caps["input"]["image"] == json!(false));
    }

    #[tokio::test]
    async fn discovery_run_known_numeric_catalog_with_declared_image_still_advertises_image() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        // Sanity for the same rewrite: declared image:true + numeric catalog
        // name-miss → image:true advertised (the original live-bug shape).
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "other-model", "context_length": 5000, "max_completion_tokens": 1000}]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-name-miss-image",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 1000000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-name-miss-image", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        let advertised = result.limits.get("mini").expect("advertised");
        assert_eq!(
            advertised.capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
    }

    #[test]
    fn missing_variants_and_empty_variants_treated_uniformly_with_declaration() {
        let config = declaration_config_for_test(
            "m",
            "m",
            Some(json!({"input":{"text":true,"image":true},"output":{"text":true}})),
            None,
        );
        for (label, observation) in [
            (
                "variants-missing",
                ProviderObservation::Known(Box::default()),
            ),
            (
                "variants-empty",
                ProviderObservation::Known(Box::new(ModelLimitConfig {
                    variants: Some(json!({})),
                    ..Default::default()
                })),
            ),
        ] {
            let projection = observed_case_for_test(&config, observation);
            assert_eq!(projection.limits.len(), 1, "{label}: synthesized");
            assert_eq!(
                projection.limits["m"].capabilities.as_ref().unwrap()["input"]["image"],
                json!(true),
                "{label}"
            );
        }
    }

    #[test]
    fn non_object_discovered_with_object_declaration_replaces() {
        // Blind I-NEW #4 regression: non-object discovered caps + proper
        // object declaration WITHOUT image → declaration replaces.
        let binding = declaration_for_test(Some(declared_caps_json(false)), None);
        let discovered = ModelLimitConfig {
            capabilities: Some(json!("garbage")),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&binding, discovered);
        let caps = merged
            .capabilities
            .expect("declared object replaces garbage");
        assert_eq!(caps["input"]["image"], json!(false));
        assert!(caps.get("attachment").is_none(), "no fabrication");
    }

    #[tokio::test]
    async fn discovery_run_known_catalog_name_miss_synthesizes_declared_capabilities() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        // Catalog IS Known (numeric limits present) but the configured model
        // name is absent — the second R1 miss mode (blind I-1).
        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [
                        {"id": "other-model", "context_length": 5000, "max_completion_tokens": 1000}
                    ]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let endpoint = format!("http://{addr}/v1");

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "adv-fidelity-name-miss",
            "api_key": "",
            "route": {"mini": [{"provider_ref": "glm-provider", "priority": 1}]},
            "provider_accounts": {
                "opencode_go_2": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "glm-provider": {
                    "account_ref": "opencode_go_2",
                    "transport_ref": "chat",
                    "model": "glm-5.3-flash",
                    "capabilities": {"input": {"text": true, "image": true}, "output": {"text": true}},
                    "context_window": 1000000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-adv-name-miss", "retention_days": 1}
        }))
        .unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        let advertised = result
            .limits
            .get("mini")
            .expect("name-miss + declared contract must still advertise");
        let caps = advertised.capabilities.as_ref().expect("capabilities");
        assert_eq!(caps["input"]["image"], json!(true));
        assert_eq!(caps["attachment"], json!(true));
        assert_eq!(advertised.context, 1_000_000);

        let route_map = inline_first_routes_for_test(&config);
        let resolved = crate::handlers::admin::resolve_model_limit(
            "mini",
            &config.model_limits,
            &result.limits,
            &HashMap::new(),
            &route_map,
            &config.provider_security,
        );
        assert!(resolved.is_some(), "resolve_model_limit must surface it");
    }

    #[test]
    fn wildcard_glob_miss_with_declaration_synthesizes() {
        let config = declaration_config_for_test(
            "gpt-*",
            "gpt-a",
            Some(json!({"input":{"text":true,"image":true},"output":{"text":true}})),
            Some(1_000_000),
        );
        let observation = ProviderObservation::Known(Box::new(ModelLimitConfig {
            variants: Some(json!({"claude-sonnet-4":{"context":200000,"output":8192}})),
            ..Default::default()
        }));
        let projection = observed_case_for_test(&config, observation);
        assert_eq!(
            projection.limits.len(),
            1,
            "name-miss + declared yields a synthesized contract"
        );
        assert_eq!(
            projection.limits["gpt-*"].capabilities.as_ref().unwrap()["input"]["image"],
            json!(true)
        );
        let snapshot = &projection.snapshots["gpt-*"][0];
        assert_eq!(
            snapshot.observation_status,
            DiscoveryObservationStatus::Known
        );
        assert!(snapshot.capabilities.is_some());
    }

    #[test]
    fn non_object_declared_capabilities_ignored_consistently() {
        // M-1 symmetry: a malformed (non-object) declaration is ignored in
        // BOTH discovered-shapes — discovered caps survive untouched.
        let binding = declaration_for_test(Some(json!("garbage")), None);
        let discovered = ModelLimitConfig {
            capabilities: Some(serde_json::json!({"toolcall": true})),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&binding, discovered.clone());
        assert_eq!(merged.capabilities, discovered.capabilities);

        // Non-object discovered + non-object declared → stays None rather
        // than publishing garbage.
        let binding2 = declaration_for_test(Some(json!("garbage")), None);
        let discovered2 = ModelLimitConfig::default();
        let merged2 = apply_selected_declaration(&binding2, discovered2);
        assert!(merged2.capabilities.is_none());
    }

    #[tokio::test]
    async fn discovery_run_wildcard() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [
                        {"id": "gpt-4o", "context_length": 128000, "max_completion_tokens": 16384},
                        {"id": "gpt-4o-mini", "context_length": 128000, "max_completion_tokens": 8192},
                        {"id": "claude-sonnet-4", "context_length": 200000, "max_completion_tokens": 8192}
                    ]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "wildcard-test",
            "api_key": "",
            "route": {
                "gpt-*": [{
                    "name": "openai",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-wildcard", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // Wildcard aggregates all matching entries into ONE route-key
        assert!(result.limits.contains_key("gpt-*"));
        // No per-model keys should exist
        assert!(!result.limits.contains_key("gpt-4o"));
        assert!(!result.limits.contains_key("gpt-4o-mini"));
        assert!(!result.limits.contains_key("claude-sonnet-4"));
        // context = min(128000, 128000) = 128000
        assert_eq!(result.limits["gpt-*"].context, 128000);
        // output = min(16384, 8192) = 8192 (both positive-context have positive output)
        assert_eq!(result.limits["gpt-*"].output, 8192);
    }

    #[tokio::test]
    async fn discovery_run_concrete_model_exact_lookup() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [
                        {"id": "gpt-4o", "context_length": 128000, "max_completion_tokens": 16384},
                        {"id": "gpt-4o-mini", "context_length": 128000, "max_completion_tokens": 8192}
                    ]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "concrete-test",
            "api_key": "",
            "route": {
                "my-gpt": [{
                    "name": "openai",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "gpt-4o"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-concrete", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert!(result.limits.contains_key("my-gpt"));
        assert_eq!(result.limits["my-gpt"].context, 128000);
        assert_eq!(result.limits["my-gpt"].output, 16384);
    }

    #[tokio::test]
    async fn discovery_run_refreshed_routes_excludes_all_failed() {
        use serde_json::json;

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "failed-test",
            "api_key": "",
            "route": {
                "fail-route": [{
                    "name": "unreachable",
                    "endpoint": "http://127.0.0.1:1",
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "model"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-failed", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert!(!result.refreshed_routes.contains("fail-route"));
    }

    #[tokio::test]
    async fn discovery_run_refreshed_routes_includes_known_or_unknown() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "m1", "context_length": 100000}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "refreshed-test",
            "api_key": "",
            "route": {
                "ok-route": [{
                    "name": "p1",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-refreshed", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert!(result.refreshed_routes.contains("ok-route"));
    }

    #[tokio::test]
    async fn discovery_run_context_aggregate_min_positive() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 200000, "max_completion_tokens": 8192}]}),
                ),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "context-min-test",
            "api_key": "",
            "route": {
                "m1": [{
                    "name": "p1",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "m1"
                }]
            },
            "model_limits": {"m1": {"context": 100000, "output": 4096}},
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-ctx-min", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(result.limits["m1"].context, 200000);
        assert_eq!(result.limits["m1"].output, 8192);
    }

    #[tokio::test]
    async fn discovery_run_output_zero_when_any_known_has_zero_output() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "m1", "context_length": 200000}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "output-zero-test",
            "api_key": "",
            "route": {
                "m1": [{
                    "name": "p1",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "m1"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-output-zero", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(result.limits["m1"].context, 200000);
        assert_eq!(result.limits["m1"].output, 0);
    }

    #[tokio::test]
    async fn discovery_run_output_positive_when_all_known_have_positive_output() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 200000, "max_completion_tokens": 16384}]}),
                ),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "output-pos-test",
            "api_key": "",
            "route": {
                "m1": [{
                    "name": "p1",
                    "endpoint": endpoint,
                    "api_key": "key",
                    "format": "openai",
                    "priority": 1,
                    "model": "m1"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-output-pos", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(result.limits["m1"].context, 200000);
        assert_eq!(result.limits["m1"].output, 16384);
    }

    #[tokio::test]
    async fn discovery_uses_configured_first_even_when_successor_has_lower_priority() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler_high() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 200000, "max_completion_tokens": 8192}]}),
                ),
            )
        }
        async fn models_handler_low() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 100000, "max_completion_tokens": 16384}]}),
                ),
            )
        }

        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_probe = first_calls.clone();
        let successor_probe = successor_calls.clone();
        let app = Router::new()
            .route(
                "/high/v1/models",
                get(move || {
                    first_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_high()
                }),
            )
            .route(
                "/low/v1/models",
                get(move || {
                    successor_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_low()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "priority-test",
            "api_key": "",
            "route": {
                "m1": [
                    {
                        "name": "high-pri",
                        "endpoint": format!("http://{addr}/high"),
                        "api_key": "key",
                        "format": "openai",
                        "priority": 10,
                        "model": "m1"
                    },
                    {
                        "name": "low-pri",
                        "endpoint": format!("http://{addr}/low"),
                        "api_key": "key",
                        "format": "openai",
                        "priority": 1,
                        "model": "m1"
                    }
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-priority", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            successor_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a healthy configured successor is never probed"
        );
        assert_eq!(result.limits["m1"].context, 200000);
        assert_eq!(result.limits["m1"].output, 8192);
    }

    #[tokio::test]
    async fn discovery_run_bounded_concurrency() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Semaphore;

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));

        let semaphore = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let sem = semaphore.clone();
            let active = active.clone();
            let max_active = max_active.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert!(max_active.load(Ordering::SeqCst) <= DISCOVERY_CONCURRENCY);
        assert!(max_active.load(Ordering::SeqCst) > 1);
    }

    #[tokio::test]
    async fn known_first_discovery_ignores_unknown_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler_known() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 500000, "max_completion_tokens": 8192}]}),
                ),
            )
        }
        async fn models_handler_unknown() -> impl IntoResponse {
            (StatusCode::OK, Json(json!({"data": [{"id": "m1"}]})))
        }

        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = successor_calls.clone();
        let app = Router::new()
            .route("/known/v1/models", get(models_handler_known))
            .route(
                "/unknown/v1/models",
                get(move || {
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_unknown()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "ku-test",
            "api_key": "",
            "route": {
                "m1": [
                    {"name": "known", "endpoint": format!("http://{addr}/known"), "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"},
                    {"name": "unknown", "endpoint": format!("http://{addr}/unknown"), "api_key": "k2", "format": "openai", "priority": 2, "model": "m1"}
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-ku", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(successor_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        // The selected first source owns these numbers.
        assert_eq!(result.limits["m1"].context, 500000);
        assert_eq!(result.limits["m1"].output, 8192);
        assert!(result.refreshed_routes.contains("m1"));
    }

    #[tokio::test]
    async fn known_first_discovery_ignores_unavailable_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 100000, "max_completion_tokens": 8192}]}),
                ),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "kf-test",
            "api_key": "",
            "route": {
                "m1": [
                    {"name": "known", "endpoint": endpoint, "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"},
                    {"name": "failed", "endpoint": "http://127.0.0.1:1", "api_key": "k2", "format": "openai", "priority": 2, "model": "m1"}
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-kf", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // The selected first source owns these numbers; the unavailable
        // configured successor is never an alternative source.
        assert_eq!(result.limits["m1"].context, 100000);
        assert_eq!(result.limits["m1"].output, 8192);
        assert!(result.refreshed_routes.contains("m1"));
    }

    #[tokio::test]
    async fn unknown_first_refreshes_without_adopting_a_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (StatusCode::OK, Json(json!({"data": [{"id": "m1"}]})))
        }

        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_observed = first_calls.clone();
        let successor_observed = successor_calls.clone();
        let app = Router::new().route(
            "/v1/models",
            get(move |headers: axum::http::HeaderMap| {
                let first = first_observed.clone();
                let successor = successor_observed.clone();
                async move {
                    match headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                    {
                        Some("Bearer k1") => {
                            first.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        Some("Bearer k2") => {
                            successor.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        _ => panic!("unexpected fixture authorization"),
                    }
                    models_handler().await
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "uu-test",
            "api_key": "",
            "route": {
                "m1": [
                    {"name": "u1", "endpoint": endpoint, "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"},
                    {"name": "u2", "endpoint": endpoint, "api_key": "k2", "format": "openai", "priority": 2, "model": "m1"}
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-uu", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // The selected Unknown refreshes without a numeric limit or successor probe.
        assert!(result.refreshed_routes.contains("m1"));
        assert!(!result.limits.contains_key("m1"));
        assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(successor_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn unknown_first_discovery_does_not_adopt_known_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler_unknown() -> impl IntoResponse {
            (StatusCode::OK, Json(json!({"data": [{"id": "m1"}]})))
        }
        async fn models_handler_known() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 200000, "max_completion_tokens": 8192}]}),
                ),
            )
        }

        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_probe = first_calls.clone();
        let successor_probe = successor_calls.clone();
        let app = Router::new()
            .route(
                "/u/v1/models",
                get(move || {
                    first_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_unknown()
                }),
            )
            .route(
                "/k/v1/models",
                get(move || {
                    successor_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_known()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "p1u-p2k-test",
            "api_key": "",
            "route": {
                "m1": [
                    {"name": "unknown-pri", "endpoint": format!("http://{addr}/u"), "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"},
                    {"name": "known-pri", "endpoint": format!("http://{addr}/k"), "api_key": "k2", "format": "openai", "priority": 2, "model": "m1"}
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-p1u-p2k", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            successor_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a healthy configured successor is never probed"
        );
        assert!(!result.limits.contains_key("m1"));
        assert_eq!(result.snapshots["m1"].len(), 1);
        assert_eq!(
            result.snapshots["m1"][0].observation_status,
            DiscoveryObservationStatus::Unknown
        );
        assert!(result.snapshots["m1"][0].numeric_limits.is_empty());
    }

    #[tokio::test]
    async fn configured_first_window_is_not_reduced_by_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler_high_ctx() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 1_000_000, "max_completion_tokens": 16384}]}),
                ),
            )
        }
        async fn models_handler_low_ctx() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 524_288, "max_completion_tokens": 8192}]}),
                ),
            )
        }

        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_probe = first_calls.clone();
        let successor_probe = successor_calls.clone();
        let app = Router::new()
            .route(
                "/hi/v1/models",
                get(move || {
                    first_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_high_ctx()
                }),
            )
            .route(
                "/lo/v1/models",
                get(move || {
                    successor_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_low_ctx()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "min-rev-pri-test",
            "api_key": "",
            "route": {
                "m1": [
                    {"name": "hi-ctx", "endpoint": format!("http://{addr}/hi"), "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"},
                    {"name": "lo-ctx", "endpoint": format!("http://{addr}/lo"), "api_key": "k2", "format": "openai", "priority": 2, "model": "m1"}
                ]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-min-rev", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;
        assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            successor_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a healthy configured successor is never probed"
        );
        assert_eq!(result.limits["m1"].context, 1000000);
        assert_eq!(result.limits["m1"].output, 16384);
    }

    #[tokio::test]
    async fn dropping_discovery_pass_closes_all_in_flight_probe_connections() {
        use std::time::Duration;
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
        };

        async fn receive_probe(listener: &TcpListener) -> TcpStream {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let mut received = 0;
            while !request[..received]
                .windows(4)
                .any(|part| part == b"\r\n\r\n")
            {
                let count = socket.read(&mut request[received..]).await.unwrap();
                assert_ne!(count, 0, "expected a complete discovery request");
                received += count;
            }
            assert!(request[..received].starts_with(b"GET /v1/models HTTP/1.1\r\n"));
            socket
        }

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.route.clear();
        for (route, listener) in [("first", &first), ("second", &second)] {
            let addr = listener.local_addr().unwrap();
            config.route.insert(
                route.to_owned(),
                vec![ProviderConfig {
                    name: route.to_owned(),
                    endpoint: format!("http://{addr}/v1"),
                    api_key: "fixture-key".into(),
                    format: ProviderFormat::OpenAI,
                    priority: 1,
                    model: "fixture-model".into(),
                    ..Default::default()
                }],
            );
        }
        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut scheduler = DiscoveryScheduler::new();
        let catalogs = crate::dashboard_catalog::CatalogStore::default();
        let mut pass = Box::pin(discover_model_limits_admitted(
            &config,
            credentials,
            &client,
            &mut scheduler,
            &catalogs,
        ));
        let received = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(receive_probe(&first), receive_probe(&second))
        });
        let (mut first_probe, mut second_probe) = tokio::select! {
            biased;
            _ = &mut pass => panic!("discovery pass returned before either reply"),
            sockets = received => sockets.expect("both discovery probes must send a request"),
        };

        // Both peers are holding their replies. The request timeout is ten
        // seconds, so it cannot account for EOF within these two bounds.
        drop(pass);
        let mut first_byte = [0; 1];
        let mut second_byte = [0; 1];
        let (first_read, second_read) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                first_probe.read(&mut first_byte),
                second_probe.read(&mut second_byte),
            )
        })
        .await
        .expect("dropping the discovery pass must close both probe connections");
        assert_eq!(first_read.unwrap(), 0);
        assert_eq!(second_read.unwrap(), 0);
    }

    #[tokio::test]
    async fn discovery_run_bounded_concurrency_e2e() {
        use axum::{
            Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let in_flight_clone = in_flight.clone();
        let max_clone = max_in_flight.clone();

        async fn models_handler(
            State(state): State<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
        ) -> impl IntoResponse {
            let current = state.0.fetch_add(1, Ordering::SeqCst) + 1;
            state.1.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            state.0.fetch_sub(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "m1", "context_length": 100000}]})),
            )
        }

        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state((in_flight_clone, max_clone));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        // 9 unique routes with different API keys → different Legacy source keys → 9 probes
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "e2e-concurrency-test",
            "api_key": "",
            "route": {
                "r1": [{"endpoint": endpoint.clone(), "api_key": "k1", "format": "openai", "priority": 1, "model": "m1"}],
                "r2": [{"endpoint": endpoint.clone(), "api_key": "k2", "format": "openai", "priority": 1, "model": "m1"}],
                "r3": [{"endpoint": endpoint.clone(), "api_key": "k3", "format": "openai", "priority": 1, "model": "m1"}],
                "r4": [{"endpoint": endpoint.clone(), "api_key": "k4", "format": "openai", "priority": 1, "model": "m1"}],
                "r5": [{"endpoint": endpoint.clone(), "api_key": "k5", "format": "openai", "priority": 1, "model": "m1"}],
                "r6": [{"endpoint": endpoint.clone(), "api_key": "k6", "format": "openai", "priority": 1, "model": "m1"}],
                "r7": [{"endpoint": endpoint.clone(), "api_key": "k7", "format": "openai", "priority": 1, "model": "m1"}],
                "r8": [{"endpoint": endpoint.clone(), "api_key": "k8", "format": "openai", "priority": 1, "model": "m1"}],
                "r9": [{"endpoint": endpoint, "api_key": "k9", "format": "openai", "priority": 1, "model": "m1"}]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-e2e-conc", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // All 9 routes discovered
        assert_eq!(result.limits.len(), 9);
        let actual_max = max_in_flight.load(Ordering::SeqCst);
        // max concurrency bounded by DISCOVERY_CONCURRENCY (8)
        assert!(
            actual_max <= DISCOVERY_CONCURRENCY,
            "max_in_flight={actual_max}"
        );
        // at least 2 concurrent (9 probes with 60ms delay each, total time < 9*60ms if parallel)
        assert!(actual_max >= 2, "max_in_flight={actual_max}");
    }

    #[tokio::test]
    async fn discovery_run_inventory_dedup_one_generic_catalog_request() {
        use axum::{
            Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get,
        };
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let request_count = Arc::new(AtomicUsize::new(0));
        let count_clone = request_count.clone();

        async fn models_handler(State(count): State<Arc<AtomicUsize>>) -> impl IntoResponse {
            count.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({"data": [
                    {"id": "glm-5.2", "context_length": 1_000_000, "max_completion_tokens": 131_072},
                    {"id": "deepseek-v4", "context_length": 500_000}
                ]})),
            )
        }

        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .with_state(count_clone);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{upstream_addr}/v1");
        // Two routes sharing the same account+transport → one generic catalog request
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "inv-dedup-test",
            "api_key": "",
            "route": {
                "glm": [{"provider_ref": "crof_glm", "priority": 1}],
                "deepseek": [{"provider_ref": "crof_ds", "priority": 1}]
            },
            "provider_accounts": {
                "crof": {
                    "api_key": "test-key",
                    "transports": {"chat": {"endpoint": endpoint, "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "crof_glm": {"account_ref": "crof", "transport_ref": "chat", "model": "glm-5.2"},
                "crof_ds": {"account_ref": "crof", "transport_ref": "chat", "model": "deepseek-v4"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-inv-dedup", "retention_days": 1}
        })).expect("test config should deserialize");

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // Exactly one generic catalog request for the shared account+transport
        assert_eq!(request_count.load(Ordering::SeqCst), 1);
        // Both routes discovered from the single catalog
        assert!(result.limits.contains_key("glm"));
        assert!(result.limits.contains_key("deepseek"));
        assert_eq!(result.limits["glm"].context, 1_000_000);
        assert_eq!(result.limits["deepseek"].context, 500_000);
    }

    #[tokio::test]
    async fn independent_ollama_and_crof_routes_keep_their_own_limits() {
        use axum::{
            Json, Router,
            extract::State,
            http::StatusCode,
            response::IntoResponse,
            routing::{get, post},
        };
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let show_count = Arc::new(AtomicUsize::new(0));
        let show_clone = show_count.clone();

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "glm-5.2", "context_length": 1_000_000, "max_completion_tokens": 131_072}]}),
                ),
            )
        }

        async fn ollama_show_handler(State(count): State<Arc<AtomicUsize>>) -> impl IntoResponse {
            count.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(json!({"model_info": {"glm52.context_length": 524_288}, "capabilities": []})),
            )
        }

        let app = Router::new()
            .route("/v1/models", get(models_handler))
            .route("/api/show", post(ollama_show_handler))
            .with_state(show_clone);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "ollama-crof-test",
            "api_key": "",
            "route": {
                "glm-ollama": [{"name": "ollama", "endpoint": endpoint.clone(), "api_key": "k1", "format": "ollama", "priority": 1, "model": "glm-5.2"}],
                "glm-crof": [{"name": "crof", "endpoint": endpoint, "api_key": "k2", "format": "openai", "priority": 2, "model": "glm-5.2"}]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-ollama-crof", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        assert_eq!(result.limits["glm-ollama"].context, 524_288);
        assert_eq!(result.limits["glm-ollama"].output, 0);
        assert_eq!(result.limits["glm-crof"].context, 1_000_000);
        assert_eq!(result.limits["glm-crof"].output, 131_072);
        assert_eq!(show_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn discovery_run_wildcard_route_aggregates_only_matching_catalog_ids() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [
                        {"id": "claude-3.5-sonnet", "context_length": 200_000, "max_completion_tokens": 8192},
                        {"id": "claude-3-opus", "context_length": 200_000, "max_completion_tokens": 4096},
                        {"id": "gpt-4o", "context_length": 128_000, "max_completion_tokens": 16384}
                    ]
                })),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/v1");
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "wc-match-test",
            "api_key": "",
            "route": {
                "claude-*": [{"name": "openai", "endpoint": endpoint, "api_key": "key", "format": "openai", "priority": 1}]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-wc-match", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        // ONE aggregate under the route key
        assert!(result.limits.contains_key("claude-*"));
        // No per-model keys
        assert!(!result.limits.contains_key("claude-3.5-sonnet"));
        assert!(!result.limits.contains_key("claude-3-opus"));
        assert!(!result.limits.contains_key("gpt-4o"));
        // context = min(200000, 200000) = 200000
        assert_eq!(result.limits["claude-*"].context, 200_000);
        // output = min(8192, 4096) = 4096
        assert_eq!(result.limits["claude-*"].output, 4096);
    }

    #[test]
    fn custom_trusted_chatgpt_proxy_origin_accepted() {
        let security = ProviderSecurityConfig {
            chatgpt_trusted_proxy_origins: vec!["https://my-corporate-proxy.example.com".into()],
        };
        assert!(is_chatgpt_subscription_endpoint(
            "https://my-corporate-proxy.example.com/backend-api",
            &security,
        ));
        assert!(is_chatgpt_subscription_endpoint(
            "https://my-corporate-proxy.example.com/backend-api/some/path",
            &security,
        ));
        assert!(!is_chatgpt_subscription_endpoint(
            "https://untrusted-proxy.example.com/backend-api",
            &security,
        ));
        assert!(!is_chatgpt_subscription_endpoint(
            "https://my-corporate-proxy.example.com/wrong-path",
            &security,
        ));
    }

    #[test]
    fn custom_trusted_chatgpt_proxy_origin_threaded_through_probe_source() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({"data": [{"id": "gpt-test", "context_length": 128000}]})),
            )
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener =
            rt.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

        let endpoint = format!("http://{addr}/backend-api");
        let security = ProviderSecurityConfig {
            chatgpt_trusted_proxy_origins: vec![format!("http://{addr}")],
        };
        assert!(is_chatgpt_subscription_endpoint(&endpoint, &security));

        let provider = ProviderConfig {
            endpoint,
            format: ProviderFormat::OpenAIResponses,
            auth: Some(ProviderAuthConfig::OpenAiOAuth {
                credential_ref: "test-cred".into(),
            }),
            ..ProviderConfig::default()
        };

        let client = discovery_http_client();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        // "test-cred" must resolve against an empty disposable store, never
        // the developer's real OAuth credentials.
        let store_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let observation = rt.block_on(async {
            let _store = crate::provider_auth::OAuthStoreOverride::set(store_dir.path()).await;
            probe_source(&semaphore, &client, &provider, &security).await
        });
        assert_eq!(observation, ProviderObservation::AccessDenied);
    }

    // ---- Task 2.1: capability intersection tests ----

    fn cap_limit(context: u64, output: u64, caps: Option<serde_json::Value>) -> ModelLimitConfig {
        ModelLimitConfig {
            context,
            input: None,
            output,
            reasoning: None,
            options: None,
            variants: None,
            name: None,
            description: None,
            capabilities: caps,
        }
    }

    fn caps(input: &[(&str, bool)], output: &[(&str, bool)]) -> serde_json::Value {
        let mut input_obj = serde_json::Map::new();
        for (k, v) in input {
            input_obj.insert((*k).to_string(), serde_json::json!(v));
        }
        let mut output_obj = serde_json::Map::new();
        for (k, v) in output {
            output_obj.insert((*k).to_string(), serde_json::json!(v));
        }
        serde_json::json!({ "input": input_obj, "output": output_obj })
    }

    #[test]
    fn intersection_both_models_support_image_keeps_image() {
        let models = vec![
            cap_limit(
                100_000,
                8_192,
                Some(caps(&[("text", true), ("image", true)], &[("text", true)])),
            ),
            cap_limit(
                200_000,
                4_096,
                Some(caps(&[("text", true), ("image", true)], &[("text", true)])),
            ),
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        assert_eq!(result["input"]["image"], true);
        assert_eq!(result["input"]["text"], true);
    }

    #[test]
    fn union_one_false_model_does_not_hide_image() {
        let models = vec![
            cap_limit(
                100_000,
                8_192,
                Some(caps(&[("text", true), ("image", true)], &[("text", true)])),
            ),
            cap_limit(
                200_000,
                4_096,
                Some(caps(&[("text", true), ("image", false)], &[("text", true)])),
            ),
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        // Union: image supported by priority-1 despite priority-2's false.
        assert_eq!(result["input"]["image"], true);
        assert_eq!(result["input"]["text"], true);
    }

    #[test]
    fn intersection_all_none_capabilities_keeps_none() {
        let models = vec![
            cap_limit(100_000, 8_192, None),
            cap_limit(200_000, 4_096, None),
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        // No participant reported capabilities.
        assert!(aggregated.capabilities.is_none());
    }

    #[test]
    fn union_unknown_model_capabilities_keep_positive_promises() {
        // Provider A reports text/image support; Provider B has no capability
        // object. Unknown stays capable at request time and does not veto a
        // positive promise from a sibling.
        let models = vec![
            cap_limit(
                100_000,
                8_192,
                Some(caps(&[("text", true), ("image", true)], &[("text", true)])),
            ),
            cap_limit(200_000, 4_096, None),
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        assert_eq!(result["input"]["text"], true);
        assert_eq!(result["input"]["image"], true);
        assert_eq!(result["output"]["text"], true);
        assert!(result.get("reasoning").is_none());
    }

    #[test]
    fn intersection_reasoning_only_capabilities_leave_modalities_unknown() {
        let models = vec![cap_limit(
            100_000,
            4_096,
            Some(serde_json::json!({"reasoning": true})),
        )];

        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let capabilities = aggregated
            .capabilities
            .expect("reasoning declaration retained");
        assert_eq!(capabilities["reasoning"], true);
        assert!(capabilities.get("input").is_none());
        assert!(capabilities.get("output").is_none());
    }

    #[test]
    fn intersection_preserves_explicit_all_false_modality_directions() {
        let models = vec![cap_limit(
            100_000,
            4_096,
            Some(serde_json::json!({
                "input": {"text": false, "audio": false, "image": false, "video": false, "pdf": false},
                "output": {"text": false, "audio": false, "image": false, "video": false, "pdf": false}
            })),
        )];

        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let capabilities = aggregated
            .capabilities
            .expect("explicit false declarations retained");
        assert_eq!(capabilities["input"]["text"], false);
        assert_eq!(capabilities["input"]["image"], false);
        assert_eq!(capabilities["output"]["text"], false);
        assert_eq!(capabilities["output"]["image"], false);
    }

    #[test]
    fn modality_union_advertises_any_true_and_keeps_ambiguous_evidence_unknown() {
        let supported = serde_json::json!({"input": {"image": true}});
        let explicit_false = serde_json::json!({"input": {"image": false}});
        let unknown = serde_json::json!({"reasoning": true});

        let mixed = vec![&supported, &explicit_false];
        assert_eq!(union_modality_field(&mixed, "input", "image"), Some(true));

        let true_and_unknown = vec![&supported, &unknown];
        assert_eq!(
            union_modality_field(&true_and_unknown, "input", "image"),
            Some(true)
        );

        let false_and_unknown = vec![&explicit_false, &unknown];
        assert_eq!(
            union_modality_field(&false_and_unknown, "input", "image"),
            None,
            "one unknown model means the route cannot safely promise false"
        );

        let all_false = vec![&explicit_false, &explicit_false];
        assert_eq!(
            union_modality_field(&all_false, "input", "image"),
            Some(false)
        );
    }

    #[test]
    fn union_boolean_is_false_only_when_every_model_reports_false() {
        let explicit_false = serde_json::json!({"toolcall": false});
        let supported = serde_json::json!({"toolcall": true});
        let unknown = serde_json::json!({"reasoning": true});

        let all_false = vec![&explicit_false, &explicit_false];
        assert_eq!(union_boolean_field(&all_false, "toolcall"), Some(false));

        let one_true = vec![&supported, &explicit_false];
        assert_eq!(union_boolean_field(&one_true, "toolcall"), Some(true));

        let false_and_unknown = vec![&explicit_false, &unknown];
        assert_eq!(
            union_boolean_field(&false_and_unknown, "toolcall"),
            None,
            "an unknown model keeps the route's boolean promise unknown"
        );

        let all_unknown = vec![&unknown, &unknown];
        assert_eq!(union_boolean_field(&all_unknown, "toolcall"), None);
    }

    #[test]
    fn union_output_direction_follows_any_supported_binding() {
        let models = vec![
            cap_limit(
                100_000,
                8_192,
                Some(caps(&[("text", true)], &[("text", true), ("image", true)])),
            ),
            cap_limit(
                200_000,
                4_096,
                Some(caps(&[("text", true)], &[("text", true), ("image", false)])),
            ),
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        assert_eq!(result["output"]["image"], true);
    }

    #[test]
    fn union_uses_any_model_for_non_modality_booleans() {
        let models = vec![
            ModelLimitConfig {
                context: 100_000,
                output: 8_192,
                capabilities: Some(serde_json::json!({
                    "toolcall": true,
                    "temperature": true,
                    "parallel_tool_calls": true,
                    "input": {"text": true, "image": true},
                    "output": {"text": true}
                })),
                ..Default::default()
            },
            ModelLimitConfig {
                context: 200_000,
                output: 4_096,
                capabilities: Some(serde_json::json!({
                    "toolcall": true,
                    "temperature": false,
                    "verbosity": false,
                    "input": {"text": true, "image": false},
                    "output": {"text": true}
                })),
                ..Default::default()
            },
        ];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        // Request time now handles these three: tools and attachments skip
        // the model; temperature, parallel_tool_calls and verbosity drop
        // the parameter for that model. Each is advertised when any
        // model supports it.
        assert_eq!(result["toolcall"], true);
        assert_eq!(result["temperature"], true);
        assert_eq!(result["parallel_tool_calls"], true);
        // Verbosity is false only on priority-2 while priority-1 is unknown,
        // so the union stays unknown and the key is omitted (not false).
        assert!(result.get("verbosity").is_none(), "{result}");
        // image supported by priority-1, despite priority-2's false.
        assert_eq!(result["input"]["image"], true);
    }

    #[test]
    fn intersection_keeps_only_common_codex_features_and_smallest_max_window() {
        let models = vec![
            cap_limit(
                220_000,
                0,
                Some(serde_json::json!({
                    "input": {"text": true, "image": true},
                    "output": {"text": true},
                    "codex": {
                        "max_context_window": 800_000,
                        "ultra": true,
                        "fast": true,
                        "multi_agent_v2": true,
                        "image_detail_original": true
                    }
                })),
            ),
            cap_limit(
                272_000,
                0,
                Some(serde_json::json!({
                    "input": {"text": true, "image": true},
                    "output": {"text": true},
                    "codex": {
                        "max_context_window": 700_000,
                        "ultra": true,
                        "fast": false,
                        "multi_agent_v2": true,
                        "image_detail_original": true
                    }
                })),
            ),
        ];
        let merged =
            normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary).unwrap();
        let codex = &merged.capabilities.unwrap()["codex"];
        assert_eq!(codex["max_context_window"], 700_000);
        assert_eq!(codex["ultra"], true);
        assert_eq!(codex["fast"], false);
        assert_eq!(codex["multi_agent_v2"], true);
    }

    #[test]
    fn selected_model_catalog_empty_has_no_advertisement() {
        assert!(normalize_catalog_for_test(&[], ThinkingVocabulary::Intersection).is_none());
    }

    #[test]
    fn intersection_single_participant_passes_through_its_modalities() {
        let models = vec![cap_limit(
            100_000,
            8_192,
            Some(caps(
                &[("text", true), ("image", true), ("video", true)],
                &[("text", true)],
            )),
        )];
        let aggregated = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let result = aggregated.capabilities.expect("capabilities present");
        assert_eq!(result["input"]["image"], true);
        assert_eq!(result["input"]["video"], true);
    }

    /// S8's safety property: every level a route offers resolves on every
    /// binding that publishes a profile, because rounding always lands on
    /// something. A binding that reports no levels has no profile at all, so
    /// its value passes through and the strip-retry protects the request.
    #[test]
    fn every_offered_level_resolves_on_each_supported_profile() {
        use mw_core::thinking::{
            RoundingPolicy, ThinkingLevel, ThinkingProfile, WireLevel, resolve_with,
        };

        // The `mini` shape in miniature: one binding with low/high/max, one
        // with the full Ollama set, and one with a single level.
        let mini = ThinkingProfile::from_pairs([
            ("low", WireLevel::Str("low".into())),
            ("high", WireLevel::Str("high".into())),
            ("max", WireLevel::Str("max".into())),
        ]);
        let ollama = ThinkingProfile::from_pairs([
            ("off", WireLevel::Str("none".into())),
            ("low", WireLevel::Str("low".into())),
            ("medium", WireLevel::Str("medium".into())),
            ("high", WireLevel::Str("high".into())),
        ]);
        let single = ThinkingProfile::from_pairs([("max", WireLevel::Str("max".into()))]);

        let advertised: Vec<u32> = ThinkingLevel::ALL
            .into_iter()
            .map(|level| {
                for (label, profile) in [("mini", &mini), ("ollama", &ollama), ("single", &single)]
                {
                    let resolved = resolve_with(level, profile, RoundingPolicy::NEAREST);
                    assert!(
                        resolved.is_some(),
                        "{level:?} must resolve on {label}, so no offered level is a dead pick"
                    );
                }
                ThinkingLevel::rank(level).into()
            })
            .collect();
        assert_eq!(advertised.len(), 6, "the user vocabulary is six levels");

        // The rounding the owner's rule promises, per binding.
        let level = |profile: &ThinkingProfile, desired| {
            resolve_with(desired, profile, RoundingPolicy::NEAREST).map(|(level, _)| level)
        };
        assert_eq!(level(&mini, ThinkingLevel::Off), Some(ThinkingLevel::Low));
        assert_eq!(
            level(&mini, ThinkingLevel::Medium),
            Some(ThinkingLevel::High),
            "a tie rounds up"
        );
        assert_eq!(level(&mini, ThinkingLevel::XHigh), Some(ThinkingLevel::Max));
        assert_eq!(
            level(&ollama, ThinkingLevel::Max),
            Some(ThinkingLevel::High)
        );
        assert_eq!(
            level(&single, ThinkingLevel::Off),
            Some(ThinkingLevel::Max),
            "a single-level model lands on its only level"
        );
    }

    #[test]
    fn selected_model_catalog_requires_reasoning_support_from_every_model() {
        let models = vec![
            make_config(100_000, 8_192, Some(false)),
            make_config(200_000, 4_096, Some(true)),
            make_config(300_000, 2_048, Some(true)),
        ];
        let merged = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        assert_eq!(merged.reasoning, Some(false));
        assert!(merged.variants.is_none());
        assert!(merged.options.is_none());

        // Reverse order: same safe composite outcome.
        let reversed: Vec<ModelLimitConfig> = models.into_iter().rev().collect();
        let merged = normalize_catalog_for_test(&reversed, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        assert_eq!(merged.reasoning, Some(false));
    }

    /// S8 (2026-10-20): a failover route presents the user's six levels even
    /// when the bindings disagree, so a client can pick any of them and each
    /// binding rounds the choice to its own at forward time. `intersection`
    /// keeps the older shared subset.
    #[test]
    fn selected_model_catalog_offers_the_user_vocabulary() {
        let mut first = make_config(100_000, 8_192, Some(true));
        first.variants = Some(serde_json::json!({
            "low": {"reasoning_effort": "low"},
            "medium": {"reasoning_effort": "medium"},
            "high": {"reasoning_effort": "high"},
            "xhigh": {"reasoning_effort": "xhigh"},
            "max": {"reasoning_effort": "max"},
            "ultra": {"reasoning_effort": "ultra"}
        }));
        let mut second = make_config(200_000, 4_096, Some(true));
        second.variants = Some(serde_json::json!({
            "low": {"reasoning_effort": "low"},
            "medium": {"reasoning_effort": "medium"},
            "high": {"reasoning_effort": "high"},
            "max": {"reasoning_effort": "max"}
        }));
        let models = vec![first, second];
        let merged = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        let variants = merged.variants.expect("route variants");
        assert_eq!(
            variants
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            ["high", "low", "max", "medium", "off", "xhigh"]
                .into_iter()
                .collect()
        );
        assert_eq!(variants["xhigh"]["reasoning_effort"], "xhigh");
        assert!(variants.get("ultra").is_none());
        // The default effort stays a level every model can send.
        assert_eq!(
            merged.options.as_ref().unwrap()["reasoning_effort"],
            "medium"
        );

        // The opt-in keeps the shared subset.
        let intersected = normalize_catalog_for_test(&models, ThinkingVocabulary::Intersection)
            .expect("aggregated");
        let variants = intersected.variants.expect("common variants");
        assert_eq!(
            variants
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            ["high", "low", "max", "medium"].into_iter().collect()
        );
        assert!(variants.get("xhigh").is_none());
        assert!(variants.get("ultra").is_none());
    }

    /// The other half of S8 (C3): when no binding names a level there is
    /// nothing to present, so the route offers only `default`, under either
    /// vocabulary.
    #[test]
    fn selected_model_catalog_without_reported_levels_offers_only_default() {
        for vocabulary in [
            ThinkingVocabulary::UserVocabulary,
            ThinkingVocabulary::Intersection,
        ] {
            let models = vec![
                ModelLimitConfig {
                    context: 100_000,
                    reasoning: Some(true),
                    ..Default::default()
                },
                ModelLimitConfig {
                    context: 200_000,
                    reasoning: Some(true),
                    ..Default::default()
                },
            ];
            let merged = normalize_catalog_for_test(&models, vocabulary).expect("aggregated");
            assert_eq!(merged.reasoning, Some(true));
            assert!(
                merged.variants.is_none(),
                "{vocabulary:?}: no levels reported, so none are advertised"
            );
            assert!(merged.options.is_none());
        }
    }

    #[test]
    fn selected_model_catalog_all_false_reports_false() {
        let models = vec![
            make_config(100_000, 8_192, Some(false)),
            make_config(200_000, 4_096, Some(false)),
        ];
        let merged = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        assert_eq!(merged.reasoning, Some(false));
        assert!(merged.variants.is_none());
        assert!(merged.options.is_none());
    }

    #[test]
    fn selected_model_catalog_false_plus_unreported_reports_false() {
        let models = vec![
            make_config(100_000, 8_192, Some(false)),
            make_config(200_000, 4_096, None),
        ];
        let merged = normalize_catalog_for_test(&models, ThinkingVocabulary::UserVocabulary)
            .expect("aggregated");
        assert_eq!(merged.reasoning, Some(false));
        assert!(merged.variants.is_none());
    }

    #[tokio::test]
    async fn config_declared_first_capabilities_survive_ignored_successor() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler_low() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 200000, "max_completion_tokens": 8192}]}),
                ),
            )
        }
        async fn models_handler_high() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(
                    json!({"data": [{"id": "m1", "context_length": 100000, "max_completion_tokens": 4096}]}),
                ),
            )
        }

        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let successor_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_probe = first_calls.clone();
        let successor_probe = successor_calls.clone();
        let app = Router::new()
            .route(
                "/low/v1/models",
                get(move || {
                    first_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_low()
                }),
            )
            .route(
                "/high/v1/models",
                get(move || {
                    successor_probe.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    models_handler_high()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // Only the raw first model's declaration and observation participate.
        // The configured successor cannot contribute a source or metadata.
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "config-declared-non-primary",
            "api_key": "",
            "route": {
                "m1": [
                    {"provider_ref": "primary_ref", "priority": 1},
                    {"provider_ref": "secondary_ref", "priority": 2}
                ]
            },
            "provider_accounts": {
                "primary_account": {
                    "api_key": "k1",
                    "transports": {"chat": {"endpoint": format!("http://{addr}/low"), "format": "openai", "auth_style": "bearer"}}
                },
                "secondary_account": {
                    "api_key": "k2",
                    "transports": {"chat": {"endpoint": format!("http://{addr}/high"), "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "primary_ref": {
                    "account_ref": "primary_account",
                    "transport_ref": "chat",
                    "model": "m1",
                    "capabilities": {
                        "input": {"text": true, "audio": false, "image": true, "video": true, "pdf": false},
                        "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
                    }
                },
                "secondary_ref": {
                    "account_ref": "secondary_account",
                    "transport_ref": "chat",
                    "model": "m1"
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-dr-cfg-non-primary", "retention_days": 1}
        })).unwrap();

        let client = discovery_http_client();
        let result = discover_for_test(&config, &client).await;

        let metadata = result.limits.get("m1").expect("route m1 discovered");
        let caps = metadata
            .capabilities
            .as_ref()
            .expect("capabilities should be present from config-declared primary");
        assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(successor_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(metadata.context, 200_000);
        assert_eq!(metadata.output, 8192);
        assert_eq!(caps["input"]["text"], true);
        assert_eq!(caps["input"]["image"], true);
        assert_eq!(caps["input"]["video"], true);
    }

    #[tokio::test]
    async fn config_declared_capabilities_follow_provider_model_on_shared_source() {
        use axum::{Json, Router, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            Json(json!({
                "data": [
                    {"id": "decoy", "context_length": 200000},
                    {"id": "kimi-k2.7-code", "context_length": 262144}
                ]
            }))
        }

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = calls.clone();
        let app = Router::new().route(
            "/v1/models",
            get(move || {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                models_handler()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "shared-source-capabilities",
            "route": {
                "decoy-route": [{"provider_ref": "decoy_ref", "priority": 1}],
                "kimi-route": [{"provider_ref": "kimi_ref", "priority": 2}]
            },
            "provider_accounts": {
                "shared": {
                    "api_key": "key",
                    "transports": {
                        "chat": {
                            "endpoint": format!("http://{addr}"),
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "provider_models": {
                "decoy_ref": {
                    "account_ref": "shared",
                    "transport_ref": "chat",
                    "model": "decoy"
                },
                "kimi_ref": {
                    "account_ref": "shared",
                    "transport_ref": "chat",
                    "model": "kimi-k2.7-code",
                    "capabilities": {
                        "input": {"text": true, "image": true, "video": true},
                        "output": {"text": true}
                    }
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-shared-source-capabilities", "retention_days": 1}
        }))
        .unwrap();

        let result = discover_for_test(&config, &discovery_http_client()).await;
        let capabilities = result.limits["kimi-route"]
            .capabilities
            .as_ref()
            .expect("Kimi declaration must survive shared-source discovery");

        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "independent routes deduplicate their real source"
        );
        assert!(
            result.limits["decoy-route"].capabilities.is_none(),
            "the other model cannot borrow this declaration"
        );
        assert_eq!(result.limits["decoy-route"].context, 200_000);
        assert_eq!(result.limits["kimi-route"].context, 262_144);
        assert_eq!(capabilities["input"]["image"], true);
        assert_eq!(capabilities["input"]["video"], true);
    }

    #[test]
    fn operator_profiles_override_stale_reports_on_independent_selected_routes() {
        let first:ProviderConfig=serde_json::from_value(json!({"name":"first","endpoint":"https://first.example.test/v1","model":"shared-model","priority":1,"thinking":{"medium":"normal","high":"strong","max":"maximal"}})).unwrap();
        let second:ProviderConfig=serde_json::from_value(json!({"name":"second","endpoint":"https://second.example.test/v1","model":"shared-model","priority":2,"thinking":{"medium":"medium-high","high":"high","max":"very-high"}})).unwrap();
        assert!(first.thinking.as_ref().is_some_and(|thinking| {
            thinking.levels.get("medium").map(String::as_str) == Some("normal")
        }));
        assert!(second.thinking.as_ref().is_some_and(|thinking| {
            thinking.levels.get("medium").map(String::as_str) == Some("medium-high")
        }));
        let mut config = ModelWardenConfig::default_valid();
        config.route = HashMap::from([
            ("ordinary-route".into(), vec![first]),
            ("second-route".into(), vec![second]),
        ]);
        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let selected = build_selected_source_registry(&config, credentials.clone());
        assert_eq!(selected.bindings.len(), 2);
        assert_eq!(selected.sources.len(), 2);
        for (route, wire) in [
            ("ordinary-route", "normal"),
            ("second-route", "medium-high"),
        ] {
            assert_eq!(
                declaration_for(&selected.bindings[route])
                    .unwrap()
                    .thinking
                    .as_ref()
                    .and_then(|profile| profile.supported.get(&ThinkingLevel::Medium)),
                Some(&WireLevel::Str(wire.into()))
            );
        }
        let stale = ProviderObservation::Known(Box::new(ModelLimitConfig {
            context: 128_000,
            output: 4096,
            reasoning: Some(false),
            variants: Some(json!({"off":{},"low":{},"medium":{},"high":{},"xhigh":{},"max":{}})),
            capabilities: Some(json!({"reasoning":false,"toolcall":true})),
            ..Default::default()
        }));
        let pass = selected_fixture_pass(
            &config,
            credentials.clone(),
            HashMap::from([
                ("ordinary-route".into(), stale.clone()),
                ("second-route".into(), ProviderObservation::Unknown),
            ]),
        )
        .unwrap();
        let presented = test_projection(&config, &pass.run);
        for route in ["ordinary-route", "second-route"] {
            let limit = &presented.limits[route];
            assert_eq!(limit.reasoning, Some(true));
            let variants = limit.variants.as_ref().expect("own route variants");
            let offered = variants
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                offered,
                ["high", "low", "max", "medium", "off", "xhigh"]
                    .into_iter()
                    .collect()
            );
            assert_eq!(variants["medium"]["reasoning_effort"], "medium");
        }
        assert_eq!(
            presented.limits["ordinary-route"]
                .capabilities
                .as_ref()
                .unwrap()["reasoning"],
            true
        );
        assert_eq!(
            presented.limits["ordinary-route"]
                .capabilities
                .as_ref()
                .unwrap()["toolcall"],
            true
        );
        assert!(
            presented.limits["second-route"]
                .capabilities
                .as_ref()
                .unwrap()
                .get("toolcall")
                .is_none(),
            "another selected route cannot lend its capability"
        );
        config.proxy.thinking_vocabulary = ThinkingVocabulary::Intersection;
        let pass = selected_fixture_pass(
            &config,
            credentials,
            HashMap::from([
                ("ordinary-route".into(), stale),
                ("second-route".into(), ProviderObservation::Unknown),
            ]),
        )
        .unwrap();
        let presented = test_projection(&config, &pass.run);
        for route in ["ordinary-route", "second-route"] {
            let variants = presented.limits[route].variants.as_ref().unwrap();
            let common = variants
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(common, ["high", "max", "medium"].into_iter().collect());
        }
    }

    #[test]
    fn reasoning_stays_and_while_toolcall_is_unioned() {
        let positive = ModelLimitConfig {
            reasoning: Some(true),
            variants: Some(serde_json::json!({"medium": {"reasoning_effort": "medium"}})),
            capabilities: Some(serde_json::json!({
                "reasoning": true,
                "toolcall": true
            })),
            ..Default::default()
        };
        let explicit_false = ModelLimitConfig {
            reasoning: Some(false),
            capabilities: Some(serde_json::json!({
                "reasoning": false,
                "toolcall": false
            })),
            ..Default::default()
        };
        let false_aggregate = normalize_catalog_for_test(
            &[positive.clone(), explicit_false],
            ThinkingVocabulary::UserVocabulary,
        )
        .expect("known false participant aggregates");
        assert_eq!(false_aggregate.reasoning, Some(false));
        assert!(false_aggregate.variants.is_none());
        assert_eq!(
            false_aggregate.capabilities.as_ref().unwrap()["toolcall"],
            true,
            "toolcall is unioned: one supporting model is enough"
        );

        let unknown_aggregate = normalize_catalog_for_test(
            &[
                positive,
                ModelLimitConfig {
                    context: 64_000,
                    output: 2_048,
                    ..Default::default()
                },
            ],
            ThinkingVocabulary::UserVocabulary,
        )
        .expect("unknown participant still aggregates numeric limits");
        assert_eq!(unknown_aggregate.reasoning, None);
        assert!(unknown_aggregate.variants.is_none());
        assert_eq!(
            unknown_aggregate.capabilities.as_ref().unwrap()["toolcall"],
            true,
            "unknown tool support is capable and does not veto the first model's true"
        );
    }

    #[test]
    fn provider_model_reasoning_and_toolcall_declarations_survive_unknown_discovery() {
        let mut config = declaration_config_for_test(
            "ordinary-route",
            "upstream-model",
            Some(json!({"reasoning":false,"toolcall":false})),
            None,
        );
        let projection = observed_case_for_test(&config, ProviderObservation::Unknown);
        assert_eq!(projection.limits.len(), 1);
        let limit = &projection.limits["ordinary-route"];
        assert_eq!(limit.reasoning, Some(false));
        assert!(limit.variants.is_none());
        let capabilities = limit.capabilities.as_ref().expect("declared contract");
        assert_eq!(capabilities["reasoning"], false);
        assert_eq!(capabilities["toolcall"], false);
        assert!(capabilities.get("input").is_none());
        assert!(capabilities.get("output").is_none());
        // A broken metadata reference differs from an unavailable credential:
        // an invalid first binding cannot lend its declarations to discovery.
        config.provider_accounts.clear();
        assert!(selected_seed(&config, &[], false).limits.is_empty());
        let selected = build_selected_source_registry(
            &config,
            Arc::new(PreparedProviderCredentials::locked()),
        );
        assert!(selected.sources.is_empty());
        assert!(matches!(
            selected.bindings["ordinary-route"].metadata,
            SelectedMetadata::Invalid
        ));
    }

    #[test]
    fn reasoning_only_binding_declaration_preserves_discovered_image_support() {
        let binding = declaration_for_test(Some(serde_json::json!({"reasoning": true})), None);
        let discovered = ProviderObservation::Known(Box::new(ModelLimitConfig {
            context: 128_000,
            output: 4_096,
            capabilities: Some(serde_json::json!({
                "input": {"text": true, "image": true},
                "output": {"text": true},
                "toolcall": true
            })),
            ..Default::default()
        }));

        let ProviderObservation::Known(discovered) = discovered else {
            unreachable!()
        };
        let limit = apply_selected_declaration(&binding, *discovered);
        let capabilities = limit
            .capabilities
            .expect("discovered capabilities retained");
        assert_eq!(capabilities["input"]["image"], true);
        assert_eq!(capabilities["output"]["text"], true);
        assert_eq!(capabilities["reasoning"], true);
        assert_eq!(capabilities["toolcall"], true);
    }

    #[test]
    fn declared_reasoning_true_without_levels_does_not_reuse_stale_variants() {
        let binding = declaration_for_test(
            Some(serde_json::json!({"reasoning": true, "toolcall": true})),
            None,
        );
        let stale = ProviderObservation::Known(Box::new(ModelLimitConfig {
            context: 128_000,
            output: 4_096,
            reasoning: Some(false),
            options: Some(serde_json::json!({"reasoning_effort": "max"})),
            variants: Some(serde_json::json!({"max": {"reasoning_effort": "max"}})),
            capabilities: Some(serde_json::json!({
                "reasoning": false,
                "toolcall": false
            })),
            ..Default::default()
        }));

        let ProviderObservation::Known(stale) = stale else {
            unreachable!()
        };
        let limit = apply_selected_declaration(&binding, *stale);
        assert_eq!(limit.reasoning, Some(true));
        assert!(limit.variants.is_none());
        assert!(limit.options.is_none());
        let capabilities = limit.capabilities.expect("declared capabilities");
        assert_eq!(capabilities["reasoning"], true);
        assert_eq!(capabilities["toolcall"], true);
    }

    #[test]
    fn apply_binding_declared_context_window_overrides_discovered_context() {
        let binding = declaration_for_test(None, Some(1_000_000));
        let discovered = ModelLimitConfig {
            context: 262_144,
            output: 8_192,
            ..Default::default()
        };
        let overlaid = apply_selected_declaration(&binding, discovered);
        assert_eq!(overlaid.context, 1_000_000);
        assert_eq!(overlaid.output, 8_192);
    }

    #[test]
    fn apply_binding_without_declared_context_window_keeps_discovered_context() {
        let binding = declaration_for_test(None, None);
        let discovered = ModelLimitConfig {
            context: 262_144,
            output: 8_192,
            ..Default::default()
        };
        let overlaid = apply_selected_declaration(&binding, discovered);
        assert_eq!(overlaid.context, 262_144);
    }

    // ----- Advertisement fidelity: key-wise merge + upgrade-only attachment -----

    /// A catalog-filled value is a placeholder: a provider
    /// report that arrives later replaces it, while an operator's own value
    /// always wins.
    #[test]
    fn a_provider_report_replaces_catalog_values() {
        // A catalog pre-fill (from `put_model`) declares toolcall:true and an
        // image input.
        let catalog_filled = catalog_declaration_for_test(
            Some(serde_json::json!({
                "input": {"text": true, "image": true, "video": false},
                "toolcall": true
            })),
            Some(4096),
        );
        // The provider's own report arrives and says something different.
        let discovered = ModelLimitConfig {
            context: 131_072,
            capabilities: Some(serde_json::json!({
                "toolcall": false,
                "input": {"text": true, "image": false}
            })),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&catalog_filled, discovered.clone());
        assert_eq!(
            merged.context, 131_072,
            "the provider's context report replaces the catalog's"
        );
        let caps = merged.capabilities.expect("capabilities");
        assert_eq!(
            caps["toolcall"],
            serde_json::json!(false),
            "the provider's capability report replaces the catalog's"
        );
        assert_eq!(
            caps["input"]["image"],
            serde_json::json!(false),
            "the catalog's image claim does not survive a provider report"
        );

        // An operator's own value still wins over a provider report.
        let authored =
            declaration_for_test(Some(serde_json::json!({"toolcall": true})), Some(4096));
        let merged = apply_selected_declaration(&authored, discovered);
        let caps = merged.capabilities.expect("capabilities");
        assert_eq!(
            caps["toolcall"],
            serde_json::json!(true),
            "an operator declaration always wins"
        );
        assert_eq!(
            merged.context, 4096,
            "the operator's context window always wins"
        );
    }

    #[test]
    fn trusted_subscription_seed_requires_current_scoped_cold_authority() {
        let mut config = ModelWardenConfig::default_valid();
        config.route=serde_json::from_value(json!({"deep":[{"name":"chatgpt-sol","endpoint":"https://chatgpt.com/backend-api/codex","format":"openai_responses","model":"gpt-5.6-sol","auth":{"type":"openai_oauth","credential_ref":"chatgpt-main"}}]})).unwrap();
        let seeds = seed_limits_from_declarations(&config);
        let record = seeds.get("deep").expect("metadata-only conservative seed");
        let provider = config
            .resolve_provider_metadata(&config.route["deep"][0])
            .unwrap();
        let public = HashMap::new();
        let catalogs = crate::dashboard_catalog::CatalogStore::default();
        {
            let metadata = catalogs.binding_metadata(&config.provider_security, &provider, &public);
            let fallback = record
                .advertisement(&metadata, config.proxy.thinking_vocabulary)
                .unwrap();
            assert_eq!(fallback.context, CHATGPT_UNDISCOVERED_CONTEXT_WINDOW);
            assert_eq!(fallback.reasoning, Some(true));
            let caps = fallback.capabilities.as_ref().unwrap();
            assert_eq!(
                caps["codex"]["max_context_window"],
                CHATGPT_UNDISCOVERED_CONTEXT_WINDOW
            );
            assert_eq!(caps["codex"]["ultra"], false);
            assert_eq!(caps["codex"]["fast"], false);
            assert_eq!(caps["codex"]["discovery_fallback"], true);
            let variants = fallback.variants.as_ref().unwrap();
            assert_eq!(variants["xhigh"]["reasoning_effort"], "xhigh");
            assert_eq!(variants["max"]["reasoning_effort"], "max");
            assert!(variants.get("ultra").is_none());
        }
        let mut other = provider.clone();
        other.auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "other-owner".into(),
        });
        assert!(
            record
                .advertisement(
                    &catalogs.binding_metadata(&config.provider_security, &other, &public),
                    config.proxy.thinking_vocabulary
                )
                .is_none(),
            "another cold owner cannot lend its permission"
        );
        assert!(
            record
                .advertisement(
                    &crate::dashboard_catalog::BindingCatalogMetadata::public_only(&public),
                    config.proxy.thinking_vocabulary
                )
                .is_none()
        );
        catalogs.remove_credential("chatgpt-main");
        assert!(
            record
                .advertisement(
                    &catalogs.binding_metadata(&config.provider_security, &provider, &public),
                    config.proxy.thinking_vocabulary
                )
                .is_none(),
            "explicit owner loss suppresses synthetic seed"
        );
    }

    fn declared_caps_json(image: bool) -> Value {
        serde_json::json!({
            "input": {"text": true, "audio": false, "image": image, "video": false, "pdf": false},
            "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}
        })
    }

    #[test]
    fn apply_binding_merges_discovered_non_modality_keys_and_replaces_modalities() {
        let binding = declaration_for_test(Some(declared_caps_json(true)), None);
        let discovered = ModelLimitConfig {
            capabilities: Some(serde_json::json!({
                "temperature": true,
                "toolcall": false,
                "reasoning": false,
                "attachment": true,
                "input": {"text": true, "image": false},
                "output": {"text": true}
            })),
            ..Default::default()
        };

        let merged = apply_selected_declaration(&binding, discovered);
        let caps = merged.capabilities.expect("capabilities present");

        // Non-modality top-level keys: discovered-first (declaration wins on
        // keys it carries — and it carries none of these).
        assert_eq!(caps["temperature"], json!(true));
        assert_eq!(caps["toolcall"], json!(false));
        assert_eq!(caps["reasoning"], json!(false));
        // Modality objects replaced WHOLESALE by the declaration (all five
        // bools present, audio/pdf now explicit false).
        assert_eq!(caps["input"]["image"], json!(true));
        assert_eq!(caps["input"]["audio"], json!(false));
        assert_eq!(caps["input"]["pdf"], json!(false));
        assert_eq!(caps["output"]["text"], json!(true));
        // P4 upgrade-only: discovered attachment:true survives (never downgraded).
        assert_eq!(caps["attachment"], json!(true));
    }

    #[test]
    fn apply_binding_declared_image_true_upgrades_discovered_attachment_false() {
        let binding = declaration_for_test(Some(declared_caps_json(true)), None);
        let discovered = ModelLimitConfig {
            capabilities: Some(serde_json::json!({
                "attachment": false,
                "input": {"text": true, "image": false}
            })),
            ..Default::default()
        };

        let merged = apply_selected_declaration(&binding, discovered);
        let caps = merged.capabilities.expect("capabilities present");
        assert_eq!(
            caps["attachment"],
            json!(true),
            "upgrade-only: false → true"
        );
        assert_eq!(caps["input"]["image"], json!(true));
    }

    #[test]
    fn apply_binding_declared_image_false_never_fabricates_or_downgrades_attachment() {
        // Discovered attachment:true + declared image:false → stays true
        // (no downgrade).
        let binding = declaration_for_test(Some(declared_caps_json(false)), None);
        let discovered = ModelLimitConfig {
            capabilities: Some(serde_json::json!({"attachment": true})),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&binding, discovered);
        assert_eq!(
            merged.capabilities.as_ref().unwrap()["attachment"],
            json!(true)
        );

        // Discovered WITHOUT attachment + declared image:false → no key is
        // fabricated (absent renders as unknown, not a bogus false).
        let binding_no_att = declaration_for_test(Some(declared_caps_json(false)), None);
        let discovered_no_att = ModelLimitConfig {
            capabilities: Some(serde_json::json!({"toolcall": true})),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&binding_no_att, discovered_no_att);
        assert!(
            merged
                .capabilities
                .as_ref()
                .unwrap()
                .get("attachment")
                .is_none(),
            "must not fabricate attachment:false: {:?}",
            merged.capabilities
        );
    }

    #[test]
    fn apply_binding_declared_replaces_non_object_discovered_capabilities() {
        let binding = declaration_for_test(Some(declared_caps_json(true)), Some(1_000));
        let discovered = ModelLimitConfig {
            capabilities: Some(json!("weird")),
            context: 5,
            ..Default::default()
        };

        let merged = apply_selected_declaration(&binding, discovered);
        let caps = merged.capabilities.expect("capabilities present");
        assert_eq!(caps["input"]["image"], json!(true));
        // Upgrade-only attachment applies to the wholesale-replaced object too.
        assert_eq!(caps["attachment"], json!(true));
        assert_eq!(merged.context, 1_000, "declared context overrides");
    }

    #[test]
    fn apply_binding_context_only_declaration_overrides_context_without_touching_caps() {
        let binding = declaration_for_test(None, Some(777));
        let discovered = ModelLimitConfig {
            context: 8_192,
            capabilities: Some(serde_json::json!({"toolcall": true})),
            ..Default::default()
        };
        let merged = apply_selected_declaration(&binding, discovered);
        assert_eq!(merged.context, 777);
        assert_eq!(
            merged.capabilities.as_ref().unwrap()["toolcall"],
            json!(true),
            "capabilities untouched by context-only declaration"
        );
    }

    #[test]
    fn snapshot_projection_handles_missing_catalog_wildcards_and_unresolved_bindings() {
        let provider = |name: &str, model: &str| ProviderConfig {
            name: name.into(),
            model: model.into(),
            endpoint: "https://provider.example.test/v1".into(),
            api_key: "fixture-key".into(),
            format: ProviderFormat::OpenAI,
            priority: 1,
            ..Default::default()
        };
        let mut config = ModelWardenConfig::default_valid();
        config.route = HashMap::from([
            ("route".into(), vec![provider("missing", "absent")]),
            ("gpt-*".into(), vec![provider("wildcard", "gpt-a")]),
            (
                "shared-route".into(),
                vec![
                    provider("shared-a", "gpt-a"),
                    provider("ignored-shared-b", "gpt-b"),
                ],
            ),
            (
                "unresolved".into(),
                vec![ProviderConfig::reference("dangling", 3)],
            ),
            ("empty".into(), Vec::new()),
        ]);
        let catalog = ProviderObservation::Known(Box::new(ModelLimitConfig {
            variants: Some(
                json!({"gpt-a":{"context":128000,"output":8192},"gpt-b":{"context":64000,"output":4096}}),
            ),
            ..Default::default()
        }));
        let credentials = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
        let pass = selected_fixture_pass(
            &config,
            credentials,
            HashMap::from([
                ("route".into(), catalog.clone()),
                ("gpt-*".into(), catalog.clone()),
                ("shared-route".into(), catalog),
            ]),
        )
        .unwrap();
        assert_eq!(
            pass.selected.sources.len(),
            1,
            "real same-source catalog dedup survives independent route selection"
        );
        let snapshots = test_projection(&config, &pass.run).snapshots;
        let missing = &snapshots["route"][0];
        assert_eq!(
            missing.observation_status,
            DiscoveryObservationStatus::Unknown
        );
        assert!(missing.numeric_limits.is_empty());
        let wildcard = &snapshots["gpt-*"][0];
        assert_eq!(
            wildcard.observation_status,
            DiscoveryObservationStatus::Known
        );
        assert_eq!(wildcard.numeric_limits["context"], 64000);
        assert_eq!(wildcard.numeric_limits["output"], 4096);
        let shared = &snapshots["shared-route"];
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].binding_index, 0);
        assert_eq!(shared[0].provider_ref, "shared-a");
        assert_eq!(shared[0].numeric_limits["context"], 128000);
        let dangling = &snapshots["unresolved"][0];
        assert_eq!(
            dangling.observation_status,
            DiscoveryObservationStatus::Failed
        );
        assert!(dangling.numeric_limits.is_empty());
        assert!(!snapshots.contains_key("empty"));
        assert!(snapshots.values().all(|rows| rows.len() == 1));
    }

    #[test]
    fn discovery_identity_fingerprint_covers_all_material_identity_inputs() {
        use serde_json::json;

        let base: ModelWardenConfig = serde_json::from_value(json!({
            "version": "fingerprint",
            "route": {"route": [{"provider_ref": "model", "priority": 1}]},
            "provider_accounts": {
                "account": {
                    "api_key": "raw-api-key",
                    "auth": {"type": "openai_oauth", "credential_ref": "credential-a"},
                    "transports": {"transport": {"endpoint": "https://provider.example/v1", "format": "openai", "auth_style": "bearer"}}
                },
                "other-account": {
                    "api_key": "raw-api-key",
                    "auth": {"type": "openai_oauth", "credential_ref": "credential-a"},
                    "transports": {"transport": {"endpoint": "https://provider.example/v1", "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "model": {
                    "account_ref": "account",
                    "transport_ref": "transport",
                    "model": "upstream-a",
                    "capabilities": {"input": {"text": true, "audio": false, "image": true, "video": false, "pdf": false}, "output": {"text": true, "audio": false, "image": false, "video": false, "pdf": false}},
                    "context_window": 128000
                }
            },
            "provider_security": {"chatgpt_trusted_proxy_origins": ["https://trusted.example"]},
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-fingerprint", "retention_days": 1}
        }))
        .unwrap();
        type ConfigMutation = Box<dyn Fn(&mut ModelWardenConfig)>;

        let expected = discovery_identity_fingerprint(&base);
        let mutations: Vec<ConfigMutation> = vec![
            Box::new(|config| config.route.get_mut("route").unwrap()[0].priority = 2),
            Box::new(|config| {
                let providers = config.route.get_mut("route").unwrap();
                providers.push(ProviderConfig {
                    name: "second".into(),
                    endpoint: "https://second.example/v1".into(),
                    api_key: "second-key".into(),
                    format: ProviderFormat::OpenAI,
                    priority: 2,
                    model: "second-model".into(),
                    ..Default::default()
                });
                providers.reverse();
            }),
            Box::new(|config| {
                config.provider_models.get_mut("model").unwrap().account_ref =
                    "other-account".into()
            }),
            Box::new(|config| {
                config
                    .provider_models
                    .get_mut("model")
                    .unwrap()
                    .transport_ref = "other-transport".into()
            }),
            Box::new(|config| {
                config.provider_models.get_mut("model").unwrap().model = "upstream-b".into()
            }),
            Box::new(|config| {
                config
                    .provider_accounts
                    .get_mut("account")
                    .unwrap()
                    .transports
                    .get_mut("transport")
                    .unwrap()
                    .format = ProviderFormat::Anthropic
            }),
            Box::new(|config| {
                config
                    .provider_accounts
                    .get_mut("account")
                    .unwrap()
                    .transports
                    .get_mut("transport")
                    .unwrap()
                    .endpoint = "https://other.example/v1".into()
            }),
            Box::new(|config| {
                config.provider_accounts.get_mut("account").unwrap().api_key =
                    "other-raw-api-key".into()
            }),
            Box::new(|config| {
                config.provider_accounts.get_mut("account").unwrap().auth =
                    Some(ProviderAuthConfig::OpenAiOAuth {
                        credential_ref: "credential-b".into(),
                    })
            }),
            Box::new(|config| {
                config
                    .provider_accounts
                    .get_mut("account")
                    .unwrap()
                    .transports
                    .get_mut("transport")
                    .unwrap()
                    .auth_style = mw_core::config::ProviderAuthStyle::XApiKey
            }),
            Box::new(|config| {
                config
                    .provider_security
                    .chatgpt_trusted_proxy_origins
                    .push("https://another.example".into())
            }),
            Box::new(|config| {
                config
                    .provider_models
                    .get_mut("model")
                    .unwrap()
                    .context_window = Some(256000)
            }),
            Box::new(|config| {
                config
                    .provider_models
                    .get_mut("model")
                    .unwrap()
                    .capabilities
                    .as_mut()
                    .unwrap()
                    .input
                    .as_mut()
                    .unwrap()
                    .image = false
            }),
            Box::new(|config| {
                config.route.get_mut("route").unwrap()[0].thinking =
                    Some(serde_json::from_value(json!({"medium": "high"})).unwrap());
            }),
        ];
        for mutate in mutations {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_ne!(expected, discovery_identity_fingerprint(&changed));
        }
        let mut ignored = base.clone();
        ignored
            .route
            .get_mut("route")
            .unwrap()
            .push(ProviderConfig {
                name: "ignored-second".into(),
                endpoint: "https://ignored.example.test/v1".into(),
                api_key: "IGNORED_LITERAL_ONE".into(),
                model: "ignored-model".into(),
                ..Default::default()
            });
        assert_eq!(
            expected,
            discovery_identity_fingerprint(&ignored),
            "appending a nonfirst binding is not selected identity"
        );
        ignored.route.get_mut("route").unwrap()[1].api_key = "IGNORED_LITERAL_TWO".into();
        assert_eq!(
            expected,
            discovery_identity_fingerprint(&ignored),
            "a second key is outside the selected fingerprint"
        );
        assert_eq!(expected.len(), 64);
        assert!(!expected.contains("raw-api-key"));
        assert!(!expected.contains("credential-a"));
        assert!(
            !serde_json::to_string(&RouteProviderDiscoverySnapshot {
                route_key: "route".into(),
                binding_index: 0,
                provider_ref: "model".into(),
                priority: 1,
                observation_status: DiscoveryObservationStatus::Unknown,
                numeric_limits: HashMap::new(),
                capabilities: None,
            })
            .unwrap()
            .contains("raw-api-key")
        );
    }

    #[test]
    fn unresolved_fingerprint_rows_retain_configured_identity_and_mutation() {
        use serde_json::json;

        let base: ModelWardenConfig = serde_json::from_value(json!({
            "version": "unresolved-fingerprint",
            "route": {"route": [{"provider_ref": "missing", "priority": 1}]},
            "provider_accounts": {},
            "provider_models": {},
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-unresolved-fingerprint", "retention_days": 1}
        }))
        .unwrap();
        let identity = discovery_identity_fingerprint(&base);
        let variants = [
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].provider_ref = Some("other".into());
                config
            },
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].priority = 2;
                config
            },
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].name = "configured-name".into();
                config
            },
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].model = "configured-model".into();
                config
            },
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].format = ProviderFormat::Anthropic;
                config
            },
            {
                let mut config = base.clone();
                config.route.get_mut("route").unwrap()[0].api_key = "rotated-key".into();
                config
            },
        ];
        for variant in variants {
            assert_ne!(identity, discovery_identity_fingerprint(&variant));
        }
    }

    #[test]
    fn extracted_upstream_capabilities_are_sanitized_before_limit_storage() {
        let entry = serde_json::json!({
            "id": "model",
            "context_length": 128000,
            "capabilities": {
                "input": {"image": true, "api-key": "raw"},
                "limits": {"max_context_window_tokens": 128000, "paw$word": "raw"},
                "toolcall": true,
                "metadata": {"cre.dential": "raw", "ordinary": "kept"}
            }
        });
        let limit = extract_limit(&entry).expect("context metadata");
        let capabilities = limit.capabilities.expect("sanitized capabilities");
        assert_eq!(capabilities["input"]["image"], true);
        assert!(capabilities["input"].get("api-key").is_none());
        assert!(capabilities.get("limits").is_none());
        assert_eq!(capabilities["toolcall"], true);
        assert!(capabilities.get("metadata").is_none());
    }

    #[test]
    fn extracted_zero_input_limit_does_not_create_snapshot_numeric_entry() {
        let config = declaration_config_for_test("route", "model", None, None);
        let projection = observed_case_for_test(
            &config,
            ProviderObservation::Known(Box::new(ModelLimitConfig {
                context: 128_000,
                input: Some(0),
                ..Default::default()
            })),
        );
        let snapshot = &projection.snapshots["route"][0];
        assert!(!snapshot.numeric_limits.contains_key("input"));
    }

    #[test]
    fn sanitize_capabilities_recursively_removes_obfuscated_sensitive_keys() {
        let sanitized = sanitize_capabilities(&serde_json::json!({
            "input": {"image": true, "api-key": "secret"},
            "codex": {
                "max_context_window": 872000,
                "ultra": true,
                "fast": true,
                "credential": "secret",
                "unknown": "drop"
            },
            "nested": {"to_ken": "secret", "normal-value": 7},
            "items": [{"cr.edential": "secret", "toolcall": true}],
            "plain": "retained"
        }));
        assert_eq!(sanitized["input"]["image"], true);
        assert!(sanitized["input"].get("api-key").is_none());
        assert_eq!(sanitized["codex"]["max_context_window"], 872000);
        assert_eq!(sanitized["codex"]["ultra"], true);
        assert_eq!(sanitized["codex"]["fast"], true);
        assert!(sanitized["codex"].get("credential").is_none());
        assert!(sanitized["codex"].get("unknown").is_none());
        assert!(sanitized.get("nested").is_none());
        assert!(sanitized.get("items").is_none());
        assert!(sanitized.get("plain").is_none());
    }

    #[tokio::test]
    async fn discovery_snapshots_are_scalar_per_route_and_sanitize_capabilities() {
        use axum::{Json, Router, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            Json(json!({"data": [{
                "id": "m1",
                "context_length": 128000,
                "max_completion_tokens": 8192,
                "capabilities": {"input": {"image": true}, "api-key": "secret"}
            }]}))
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "snapshots",
            "route": {
                "route": [{"name": "same", "endpoint": format!("http://{addr}"), "api_key": "secret-a", "format": "openai", "priority": 1, "model": "m1"}],
                "other-route": [{"name": "same", "endpoint": format!("http://{addr}"), "api_key": "secret-b", "format": "openai", "priority": 1, "model": "m1"}]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-snapshot-test", "retention_days": 1}
        })).unwrap();

        let run = discover_for_test(&config, &discovery_http_client()).await;
        let rows = &run.snapshots["route"];
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].binding_index, 0);
        assert_eq!(run.snapshots["other-route"].len(), 1);
        assert_eq!(run.snapshots["other-route"][0].binding_index, 0);
        assert_eq!(rows[0].provider_ref, "same");
        assert_eq!(
            rows[0].observation_status,
            DiscoveryObservationStatus::Known
        );
        assert_eq!(rows[0].numeric_limits["context"], 128000);
        assert!(
            rows[0]
                .capabilities
                .as_ref()
                .unwrap()
                .get("api-key")
                .is_none()
        );
        let visible = serde_json::to_string(&run.snapshots).unwrap();
        for secret in ["secret-a", "secret-b", "api-key"] {
            assert!(!visible.contains(secret));
        }
    }

    #[tokio::test]
    async fn config_declared_context_window_overrides_discovered_context_e2e() {
        use axum::{Json, Router, response::IntoResponse, routing::get};
        use serde_json::json;

        async fn models_handler() -> impl IntoResponse {
            Json(json!({
                "data": [
                    {"id": "m1", "context_length": 262144, "max_completion_tokens": 8192}
                ]
            }))
        }

        let app = Router::new().route("/v1/models", get(models_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "declared-context-window",
            "route": {
                "m1": [{"provider_ref": "declared_ref", "priority": 1}]
            },
            "provider_accounts": {
                "acct": {
                    "api_key": "k1",
                    "transports": {
                        "chat": {
                            "endpoint": format!("http://{addr}"),
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "provider_models": {
                "declared_ref": {
                    "account_ref": "acct",
                    "transport_ref": "chat",
                    "model": "m1",
                    "context_window": 1_000_000
                }
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-declared-context-window", "retention_days": 1}
        }))
        .unwrap();

        let result = discover_for_test(&config, &discovery_http_client()).await;
        let limit = result.limits.get("m1").expect("route m1 discovered");
        assert_eq!(limit.context, 1_000_000);
    }

    // ── per-source backoff + cached last-good injection ──

    type TestClock = std::sync::Arc<std::sync::Mutex<std::time::Instant>>;

    /// Injectable clock seam: tests advance `clock` to move through backoff
    /// windows without sleeping. Production uses `Instant::now` via
    /// `DiscoveryScheduler::new`.
    fn test_clock(
        base: std::time::Instant,
    ) -> (
        TestClock,
        std::sync::Arc<dyn Fn() -> std::time::Instant + Send + Sync>,
    ) {
        let clock = std::sync::Arc::new(std::sync::Mutex::new(base));
        let now_fn: std::sync::Arc<dyn Fn() -> std::time::Instant + Send + Sync> = {
            let clock = clock.clone();
            std::sync::Arc::new(move || *clock.lock().unwrap())
        };
        (clock, now_fn)
    }

    fn source_key_for_route(config: &ModelWardenConfig, route_key: &str) -> DiscoverySourceKey {
        let selected = build_selected_source_registry(
            config,
            Arc::new(PreparedProviderCredentials::prepare_sync(config).unwrap()),
        );
        let binding = selected
            .bindings
            .get(route_key)
            .expect("route has a raw first binding");
        let SelectedMetadata::Valid {
            source_key: Some(key),
            ..
        } = &binding.metadata
        else {
            panic!("selected fixture source resolves")
        };
        key.clone()
    }

    #[test]
    fn next_delay_grows_exponentially_caps_and_stays_within_jitter_bounds() {
        use std::time::Duration;
        // Shape: base 10s, doubling per failure, jitter bounds ±20%.
        for (failures, expected_mid) in [
            (0u32, Duration::from_secs(10)),
            (1, Duration::from_secs(20)),
            (2, Duration::from_secs(40)),
            (3, Duration::from_secs(80)),
        ] {
            let (low, high) = next_delay(failures);
            assert_eq!(
                low,
                expected_mid.mul_f64(0.8),
                "low bound failures={failures}"
            );
            assert_eq!(
                high,
                expected_mid.mul_f64(1.2),
                "high bound failures={failures}"
            );
            let picked = backoff_delay(failures);
            assert!(
                picked >= low && picked <= high,
                "picked delay must sit inside jitter bounds (failures={failures})"
            );
        }
        // Cap at 1h for large failure counts; the bounds stay stable.
        for failures in [9u32, 20, 60, u32::MAX] {
            let (low, high) = next_delay(failures);
            assert_eq!(low, Duration::from_secs(2880), "cap low ({failures})");
            assert_eq!(high, Duration::from_secs(4320), "cap high ({failures})");
        }
        // Monotonicity while uncapped: the next stage's low bound exceeds
        // this stage's high bound, so later failures always wait longer.
        for failures in 0..7 {
            let (low, high) = next_delay(failures);
            let (next_low, _) = next_delay(failures + 1);
            assert!(
                next_low > high,
                "bounds must grow between stage {failures} ({low:?}..{high:?}) and stage {} ({next_low:?}..)",
                failures + 1
            );
        }
    }

    #[tokio::test]
    async fn skipped_source_pass_keeps_selected_advertisement_identical() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Source A backs the route that will be skipped (cached, in backoff).
        let only_hits = Arc::new(AtomicUsize::new(0));
        let only_hit = only_hits.clone();
        async fn only_models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "only-model", "context_length": 100000, "max_completion_tokens": 4096}]
                })),
            )
        }
        let app_a = Router::new().route(
            "/v1/models",
            get({
                let hit = only_hit.clone();
                move || {
                    hit.fetch_add(1, Ordering::SeqCst);
                    async { only_models_handler().await }
                }
            }),
        );
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener_a, app_a).await.unwrap() });

        // Source B is the sibling that keeps probing every pass.
        let sib_hits = Arc::new(AtomicUsize::new(0));
        let sib_hit = sib_hits.clone();
        async fn sib_models_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                Json(json!({
                    "data": [{"id": "sib-model", "context_length": 50000, "max_completion_tokens": 2048}]
                })),
            )
        }
        let app_b = Router::new().route(
            "/v1/models",
            get({
                let hit = sib_hit.clone();
                move || {
                    hit.fetch_add(1, Ordering::SeqCst);
                    async { sib_models_handler().await }
                }
            }),
        );
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener_b, app_b).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "backoff-skip-identical",
            "api_key": "",
            "route": {
                "only": [{
                    "name": "only", "endpoint": format!("http://{addr_a}/v1"), "api_key": "key-a",
                    "format": "openai", "priority": 1, "model": "only-model"
                }],
                "sib": [{
                    "name": "sib", "endpoint": format!("http://{addr_b}/v1"), "api_key": "key-b",
                    "format": "openai", "priority": 1, "model": "sib-model"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-backoff-skip", "retention_days": 1}
        }))
        .unwrap();

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);
        let client = discovery_http_client();

        // Pass 1: both sources probe Known.
        let run_a = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert_eq!(only_hits.load(Ordering::SeqCst), 1);
        assert_eq!(sib_hits.load(Ordering::SeqCst), 1);
        let only_aggregate = run_a
            .limits
            .get("only")
            .expect("route only discovered in pass 1")
            .clone();

        // Put the "only" source into backoff with a cached last-good (already
        // cached by pass 1) far in the future.
        let only_key = source_key_for_route(&config, "only");
        scheduler.backoff.insert(
            only_key.clone(),
            BackoffEntry {
                failures: 3,
                next_due: Some(base + std::time::Duration::from_secs(3600)),
            },
        );

        // Pass 2: "only" is skipped (cached Known injected, no probe); the
        // sibling probes.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(10);
        let run_b = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert_eq!(
            only_hits.load(Ordering::SeqCst),
            1,
            "skipped source must not be probed"
        );
        assert_eq!(sib_hits.load(Ordering::SeqCst), 2, "sibling still probes");
        assert_eq!(
            run_b.limits.get("only"),
            Some(&only_aggregate),
            "skipped-source pass must leave the selected advertisement byte-identical"
        );
    }

    #[tokio::test]
    async fn successful_probe_clears_backoff_and_next_pass_probes_again() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // First request fails (500); later requests succeed.
        let hits = Arc::new(AtomicUsize::new(0));
        let hit = hits.clone();
        let app = Router::new().route(
            "/v1/models",
            get({
                let hit = hit.clone();
                move || {
                    let n = hit.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            (StatusCode::INTERNAL_SERVER_ERROR, ()).into_response()
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "data": [{"id": "m", "context_length": 128000, "max_completion_tokens": 4096}]
                                })),
                            )
                            .into_response()
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "backoff-success-reset",
            "api_key": "",
            "route": {
                "r": [{
                    "name": "r", "endpoint": format!("http://{addr}/v1"), "api_key": "key",
                    "format": "openai", "priority": 1, "model": "m"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-backoff-reset", "retention_days": 1}
        }))
        .unwrap();

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);
        let client = discovery_http_client();

        // Pass 1: probe fails → backoff entry with exponential delay.
        let run_1 = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert!(run_1.limits.is_empty(), "failed probe advertises nothing");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let key = source_key_for_route(&config, "r");
        let entry = scheduler.backoff.get(&key).expect("backoff entry set");
        assert_eq!(entry.failures, 1);
        assert_eq!(
            entry.next_due,
            Some(base + std::time::Duration::from_secs(20)),
            "first failure backs off 10s × 2^1 (midpoint jitter)"
        );

        // Pass 2 (10s later, before next_due): skipped, no cache, no probe.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(10);
        let run_2 = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert!(run_2.limits.is_empty());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "source in backoff must not be hammered"
        );

        // Pass 3 (25s later, past next_due): probes again, succeeds, clears
        // the backoff entry.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(25);
        let run_3 = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert_eq!(run_3.limits["r"].context, 128_000);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(scheduler.backoff.is_empty(), "success clears backoff");
        assert!(
            scheduler.last_good.contains_key(&key),
            "success caches last-good Known"
        );

        // Pass 4: no backoff entry → due immediately → probes again.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(30);
        let run_4 = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert_eq!(run_4.limits["r"].context, 128_000);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "cleared backoff probes again"
        );
    }

    #[tokio::test]
    async fn fingerprint_change_resets_backoff() {
        use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Upstream always fails.
        let hits = Arc::new(AtomicUsize::new(0));
        let hit = hits.clone();
        async fn models_handler() -> impl IntoResponse {
            (StatusCode::INTERNAL_SERVER_ERROR, ())
        }
        let app = Router::new().route(
            "/v1/models",
            get({
                let hit = hit.clone();
                move || {
                    hit.fetch_add(1, Ordering::SeqCst);
                    async { models_handler().await }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let base_config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "backoff-fingerprint",
            "api_key": "",
            "route": {"r": [{"provider_ref": "m1", "priority": 1}]},
            "provider_accounts": {
                "acct": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": format!("http://{addr}/v1"), "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "m1": {"account_ref": "acct", "transport_ref": "chat", "model": "upstream-a"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-backoff-fp", "retention_days": 1}
        }))
        .unwrap();
        let mut changed = base_config.clone();
        changed.provider_models.get_mut("m1").unwrap().model = "upstream-b".into();

        let fp_base = discovery_identity_fingerprint(&base_config);
        let fp_changed = discovery_identity_fingerprint(&changed);
        assert_ne!(
            fp_base, fp_changed,
            "model change must shift the fingerprint"
        );
        assert_eq!(
            source_key_for_route(&base_config, "r"),
            source_key_for_route(&changed, "r"),
            "the inventory source key is unchanged by the model rename"
        );

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);
        let client = discovery_http_client();

        // Pass 1 (base config): fails → backoff populated, next_due = base+20s.
        let run_1 = scheduled_for_test(&base_config, &client, &mut scheduler).await;
        assert!(run_1.limits.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let key = source_key_for_route(&base_config, "r");
        assert_eq!(scheduler.backoff.get(&key).unwrap().failures, 1);

        // Pass 2 (changed config, still before the old next_due): the
        // fingerprint reset must clear the backoff so the source probes now
        // instead of being skipped.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(10);
        let run_2 = scheduled_for_test(&changed, &client, &mut scheduler).await;
        assert!(run_2.limits.is_empty());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "fingerprint change must clear backoff and re-probe"
        );
        assert_eq!(
            scheduler.last_fingerprint.as_deref(),
            Some(fp_changed.as_str()),
            "scheduler tracks the new fingerprint"
        );
    }

    #[tokio::test]
    async fn fingerprint_change_clears_cached_last_good() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // First request succeeds (caches a Known), later requests fail.
        let hits = Arc::new(AtomicUsize::new(0));
        let hit = hits.clone();
        let app = Router::new().route(
            "/v1/models",
            get({
                let hit = hit.clone();
                move || {
                    let n = hit.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "data": [{"id": "upstream-a", "context_length": 100000}]
                                })),
                            )
                                .into_response()
                        } else {
                            (StatusCode::INTERNAL_SERVER_ERROR, ()).into_response()
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let base_config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "backoff-fingerprint-cache",
            "api_key": "",
            "route": {"r": [{"provider_ref": "m1", "priority": 1}]},
            "provider_accounts": {
                "acct": {
                    "api_key": "key",
                    "transports": {"chat": {"endpoint": format!("http://{addr}/v1"), "format": "openai", "auth_style": "bearer"}}
                }
            },
            "provider_models": {
                "m1": {"account_ref": "acct", "transport_ref": "chat", "model": "upstream-a"}
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-backoff-fp-cache", "retention_days": 1}
        }))
        .unwrap();
        let mut changed = base_config.clone();
        changed.provider_models.get_mut("m1").unwrap().model = "upstream-b".into();
        assert_ne!(
            discovery_identity_fingerprint(&base_config),
            discovery_identity_fingerprint(&changed)
        );

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);
        let client = discovery_http_client();

        // Pass 1: Known → the old config's observation is cached.
        let run_1 = scheduled_for_test(&base_config, &client, &mut scheduler).await;
        assert_eq!(run_1.limits["r"].context, 100_000);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let key = source_key_for_route(&base_config, "r");
        assert!(scheduler.last_good.contains_key(&key));

        // Pass 2 (changed config): fingerprint reset wipes the cache; the
        // probe fails, so nothing is cached under the new identity.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(10);
        let run_2 = scheduled_for_test(&changed, &client, &mut scheduler).await;
        assert!(run_2.limits.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(scheduler.last_good.is_empty(), "stale cache cleared");

        // Pass 3 (before the new backoff's next_due): skipped with NO cache —
        // the old config's observation must not be injected into the route.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(20);
        let run_3 = scheduled_for_test(&changed, &client, &mut scheduler).await;
        assert!(
            run_3.limits.is_empty(),
            "no cached injection from the old config identity"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "skipped source is not probed"
        );
    }

    #[tokio::test]
    async fn failed_pass_keeps_last_good_known_in_route_store() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        use serde_json::json;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // First request succeeds, later requests fail.
        let hits = Arc::new(AtomicUsize::new(0));
        let hit = hits.clone();
        let app = Router::new().route(
            "/v1/models",
            get({
                let hit = hit.clone();
                move || {
                    let n = hit.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "data": [{"id": "m", "context_length": 100000, "max_completion_tokens": 4096}]
                                })),
                            )
                            .into_response()
                        } else {
                            (StatusCode::INTERNAL_SERVER_ERROR, ()).into_response()
                        }
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "backoff-no-regression",
            "api_key": "",
            "route": {
                "r": [{
                    "name": "r", "endpoint": format!("http://{addr}/v1"), "api_key": "key",
                    "format": "openai", "priority": 1, "model": "m"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-backoff-noreg", "retention_days": 1}
        }))
        .unwrap();

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);
        let client = discovery_http_client();

        // Pass 1: Known → route advertised and marked refreshed.
        let run_a = scheduled_for_test(&config, &client, &mut scheduler).await;
        let known = run_a.limits["r"].clone();
        assert!(run_a.refreshed_routes.contains("r"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Pass 2: the source fails. The run must publish nothing for the
        // route and must NOT mark it refreshed, so the store (server.rs
        // `apply_discovery_run`: remove refreshed, extend limits) keeps the
        // last Known aggregate — no advertisement regression.
        *clock.lock().unwrap() = base + std::time::Duration::from_secs(10);
        let run_b = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert!(run_b.limits.is_empty(), "failed pass publishes nothing");
        assert!(
            run_b.refreshed_routes.is_empty(),
            "failed pass must not mark the route refreshed"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let mut store = run_a.limits.clone();
        for route in &run_b.refreshed_routes {
            store.remove(route);
        }
        store.extend(run_b.limits);
        assert_eq!(
            store.get("r"),
            Some(&known),
            "failed pass must not regress the published route aggregate"
        );

        // The last-good cache survives the failure for future skipped passes.
        let key = source_key_for_route(&config, "r");
        match scheduler
            .last_good
            .get(&key)
            .map(|record| &record.observation)
        {
            Some(ProviderObservation::Known(limit)) => {
                assert_eq!(
                    limit.variants.as_ref().unwrap()["m"]["context"],
                    json!(100_000),
                    "cached Known preserves the discovered catalog"
                );
            }
            other => panic!("expected cached Known after failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unknown_probe_clears_cached_last_good() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
        // An Unknown (valid-but-empty) catalog must drop any cached Known:
        // re-injecting the pre-empty observation during a later backoff
        // window would advertise stale limits.
        let app = Router::new().route(
            "/v1/models",
            get(|| async {
                // Empty `data` → Unknown in probe_source.
                (StatusCode::OK, Json(json!({ "data": [] }))).into_response()
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "unknown-clears-cache",
            "api_key": "",
            "route": {
                "r": [{
                    "name": "r", "endpoint": format!("http://{addr}/v1"), "api_key": "key",
                    "format": "openai", "priority": 1, "model": "m"
                }]
            },
            "judge": {"provider_chain": [{"model": "j", "endpoint": "http://127.0.0.1:1", "api_key": ""}]},
            "audit": {"log_dir": "/tmp/mw-unknown-cache", "retention_days": 1}
        }))
        .unwrap();

        let base = std::time::Instant::now();
        let (clock, now_fn) = test_clock(base);
        let mut scheduler = DiscoveryScheduler::with_clock(now_fn);

        // Seed a last-good Known as if a previous pass had cached one.
        let key = source_key_for_route(&config, "r");
        scheduler.last_good.insert(
            key.clone(),
            backoff_record(
                ProviderObservation::Known(Box::new(ModelLimitConfig {
                    context: 100_000,
                    input: None,
                    output: 4096,
                    reasoning: Some(true),
                    options: None,
                    variants: Some(json!({ "m": { "context": 100_000 } })),
                    name: None,
                    description: None,
                    capabilities: None,
                })),
                SourceProducerOrigin::OrdinaryProviderReport,
            ),
        );

        let client = discovery_http_client();
        let run = scheduled_for_test(&config, &client, &mut scheduler).await;
        assert!(
            run.limits.is_empty(),
            "Unknown publishes no limits (no stale re-injection)"
        );
        assert!(
            !scheduler.last_good.contains_key(&key),
            "Unknown clears the cached Known"
        );
        assert!(
            !scheduler.backoff.contains_key(&key),
            "Unknown clears backoff (valid response)"
        );
        let _ = clock;
    }

    // === catalog change-gate fingerprints (plan W1b) ===

    #[test]
    fn catalog_fingerprint_live_is_exactly_kind_and_model_count() {
        assert_eq!(
            catalog_fingerprint_live(7),
            json!({"kind": "live", "model_count": 7})
        );
        let value = catalog_fingerprint_live(0);
        assert!(value.get("latency_ms").is_none());
        assert!(value.get("status_code").is_none());
    }

    #[test]
    fn catalog_fingerprint_cached_is_exactly_kind_model_count_status() {
        assert_eq!(
            catalog_fingerprint_cached(6, Some(503)),
            json!({"kind": "cached", "model_count": 6, "status_code": 503})
        );
        // `status_code` is `Option`: None must serialise as a PRESENT null
        // (serde_json equality treats missing ≠ null).
        assert_eq!(
            catalog_fingerprint_cached(6, None),
            json!({"kind": "cached", "model_count": 6, "status_code": null})
        );
        let value = catalog_fingerprint_cached(6, Some(503));
        assert!(value.get("latency_ms").is_none());
        assert!(value.get("authentication_required").is_none());
        assert!(value.get("cache_expired").is_none());
    }

    #[test]
    fn catalog_fingerprint_failed_is_exactly_status_auth_cache_expired() {
        assert_eq!(
            catalog_fingerprint_failed(Some(429), false, false, true),
            json!({
                "kind": "failed",
                "status_code": 429,
                "authentication_required": false,
                "blocked": false,
                "cache_expired": true,
            })
        );
        assert_eq!(
            catalog_fingerprint_failed(None, true, false, false),
            json!({
                "kind": "failed",
                "status_code": null,
                "authentication_required": true,
                "blocked": false,
                "cache_expired": false,
            })
        );
        assert_ne!(
            catalog_fingerprint_failed(Some(403), false, true, false),
            catalog_fingerprint_failed(Some(403), false, false, false)
        );
        let value = catalog_fingerprint_failed(None, true, false, false);
        assert!(value.get("latency_ms").is_none());
        assert!(value.get("model_count").is_none());
    }

    fn referenced_discovery_config(
        primary: Option<std::path::PathBuf>,
        additional: Vec<std::path::PathBuf>,
    ) -> ModelWardenConfig {
        use mw_core::credentials::SecretReference;

        let mut config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "protected-discovery",
            "route": {"route": [{"provider_ref": "model", "priority": 1}]},
            "provider_accounts": {
                "account": {
                    "transports": {
                        "chat": {
                            "endpoint": "https://provider.example/v1",
                            "format": "openai",
                            "auth_style": "bearer"
                        }
                    }
                }
            },
            "provider_models": {
                "model": {
                    "account_ref": "account",
                    "transport_ref": "chat",
                    "model": "upstream-model"
                }
            },
            "judge": {"provider_chain": [{
                "model": "judge",
                "endpoint": "http://127.0.0.1:1",
                "api_key": ""
            }]},
            "audit": {"log_dir": "/tmp/mw-protected-discovery", "retention_days": 1}
        }))
        .unwrap();
        let account = config.provider_accounts.get_mut("account").unwrap();
        account.api_key_ref = primary.map(|path| SecretReference::File { path });
        account.api_key_refs = additional
            .into_iter()
            .map(|path| SecretReference::File { path })
            .collect();
        config
    }

    #[test]
    fn protected_discovery_uses_prepared_pool_without_exposing_it_in_fingerprint() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let primary = directory.path().join("primary");
        let secondary = directory.path().join("secondary");
        mw_core::sensitive_file::write_sensitive_file_sync(&primary, b"discovery-primary").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&secondary, b"discovery-secondary")
            .unwrap();
        let config = referenced_discovery_config(Some(primary.clone()), vec![secondary]);
        let prepared = PreparedProviderCredentials::prepare_sync(&config).unwrap();
        let fingerprint = discovery_identity_fingerprint(&config);
        assert!(!fingerprint.contains("discovery-primary"));
        assert!(!fingerprint.contains("discovery-secondary"));
        mw_core::sensitive_file::write_sensitive_file_sync(&primary, b"external-key-rotation")
            .unwrap();
        assert_eq!(discovery_identity_fingerprint(&config), fingerprint);
        for mutation in 0..3 {
            let mut changed = config.clone();
            let transport = changed
                .provider_accounts
                .get_mut("account")
                .unwrap()
                .transports
                .get_mut("chat")
                .unwrap();
            match mutation {
                0 => transport.endpoint = "https://replacement.example/v1".into(),
                1 => transport.format = ProviderFormat::Anthropic,
                _ => transport.auth_style = mw_core::config::ProviderAuthStyle::XApiKey,
            }
            assert_ne!(discovery_identity_fingerprint(&changed), fingerprint);
        }

        let selected = build_selected_source_registry(&config, Arc::new(prepared));
        let provider = selected.sources.values().next().expect("prepared source");
        assert_eq!(provider.api_key, "discovery-primary");
        assert_eq!(
            provider.api_keys,
            vec!["discovery-primary", "discovery-secondary"]
        );
        let request = apply_discovery_auth(
            discovery_http_client().get("https://provider.example/v1/models"),
            provider,
        )
        .build()
        .unwrap();
        assert_eq!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .unwrap(),
            "Bearer discovery-primary"
        );
    }

    #[test]
    fn protected_pool_only_discovery_uses_first_pool_key_without_inventing_primary() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let first = directory.path().join("first");
        let second = directory.path().join("second");
        mw_core::sensitive_file::write_sensitive_file_sync(&first, b"pool-first").unwrap();
        mw_core::sensitive_file::write_sensitive_file_sync(&second, b"pool-second").unwrap();
        let config = referenced_discovery_config(None, vec![first, second]);
        let prepared = PreparedProviderCredentials::prepare_sync(&config).unwrap();
        let provider = crate::route::resolve_provider_config_with_credentials(
            &config,
            &prepared,
            &config.route["route"][0],
        )
        .unwrap();
        assert_eq!(provider.api_key, "");
        assert_eq!(provider.api_keys, vec!["pool-first", "pool-second"]);
        let request = apply_discovery_auth(
            discovery_http_client().get("https://provider.example/v1/models"),
            &provider,
        )
        .build()
        .unwrap();
        assert_eq!(
            request
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .unwrap(),
            "Bearer pool-first"
        );
    }

    #[test]
    fn unavailable_protected_discovery_pool_registers_no_network_source() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config = referenced_discovery_config(
            Some(directory.path().join("absent-provider-key")),
            Vec::new(),
        );
        let prepared = PreparedProviderCredentials::prepare_sync(&config).unwrap();
        let selected = build_selected_source_registry(&config, Arc::new(prepared));
        assert!(selected.sources.is_empty());
        assert_eq!(selected.bindings.len(), 1);
        assert!(matches!(
            selected.bindings.values().next().unwrap().metadata,
            SelectedMetadata::Valid {
                source_key: None,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn credential_generation_change_clears_discovery_scheduler_state() {
        let mut config = ModelWardenConfig::default_valid();
        config.route.clear();
        let fingerprint = discovery_identity_fingerprint(&config);
        let first_generation = Arc::new(PreparedProviderCredentials::locked());
        let replacement_generation = Arc::new(PreparedProviderCredentials::locked());
        let mut scheduler = DiscoveryScheduler::new();
        let stale_key = DiscoverySourceKey::Legacy {
            bearer_negotiation: false,
            endpoint: "https://stale.example/v1".into(),
            format: "openai".into(),
            auth_style: "bearer".into(),
            credential_hash: "opaque".into(),
        };
        scheduler.last_fingerprint = Some(fingerprint);
        scheduler.last_generation = Some(first_generation);
        scheduler.backoff.insert(
            stale_key.clone(),
            BackoffEntry {
                failures: 3,
                next_due: None,
            },
        );
        scheduler.last_good.insert(
            stale_key,
            backoff_record(
                ProviderObservation::Known(Box::new(ModelLimitConfig {
                    context: 8_192,
                    ..Default::default()
                })),
                SourceProducerOrigin::NonFact,
            ),
        );

        let result = discover_model_limits_scheduled_with_credentials(
            &config,
            replacement_generation.clone(),
            &discovery_http_client(),
            &mut scheduler,
        )
        .await;
        assert!(Arc::ptr_eq(&result.generation, &replacement_generation));
        assert!(scheduler.backoff.is_empty());
        assert!(scheduler.last_good.is_empty());
        assert!(
            scheduler
                .last_generation
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &replacement_generation))
        );
    }

    /// A two-model Anthropic catalog: the binding's own model and a sibling.
    /// The sibling's numbers must never reach the binding's fact.
    async fn two_model_catalog_upstream() -> String {
        use axum::{Json, Router, routing::get};
        let app = Router::new().route(
            "/v1/models",
            get(|| async {
                Json(json!({"data": [
                    {"type": "model", "id": "claude-haiku-5-5",
                     "max_input_tokens": 200_000, "max_tokens": 128_000},
                    {"type": "model", "id": "claude-other-9",
                     "max_input_tokens": 1_000_000, "max_tokens": 64_000}
                ], "has_more": false}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}/v1")
    }

    /// The route's fixture is deliberately dummy-keyed and written to a
    /// per-test temporary directory (never a fixed shared path) that the
    /// returned guard removes when the test ends, pass or fail.
    fn haiku_binding_config(endpoint: &str, model: &str) -> (ModelWardenConfig, tempfile::TempDir) {
        let log_dir = tempfile::TempDir::new().expect("a temporary audit directory");
        let mut config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "catalog-fact-test",
            "api_key": "",
            "route": {"mini": [{
                "name": "haiku",
                "endpoint": endpoint,
                "api_key": "provider-key",
                "format": "anthropic",
                "model": model,
                "priority": 1
            }]},
            "judge": {
                "provider_chain": [{"model": "judge", "endpoint": "http://127.0.0.1:1", "api_key": ""}]
            },
            "audit": {"log_dir": "unused", "retention_days": 1}
        }))
        .expect("test config should deserialize");
        config.audit.log_dir = log_dir.path().display().to_string();
        (config, log_dir)
    }

    async fn discovered_run(config: &ModelWardenConfig) -> CredentialedDiscoveryRun {
        let prepared = PreparedProviderCredentials::prepare_sync(config).unwrap();
        discover_model_limits_with_credentials(config, Arc::new(prepared), &discovery_http_client())
            .await
    }

    #[tokio::test]
    async fn catalog_observation_persists_only_the_bindings_own_entry() {
        let endpoint = two_model_catalog_upstream().await;
        let (config, _log_dir) = haiku_binding_config(&endpoint, "claude-haiku-5-5");
        let run = discovered_run(&config).await;

        let facts = run.known_model_facts(&config);
        assert_eq!(facts.len(), 1, "exactly one fact: {facts:?}");
        let fact = &facts[0];
        assert_eq!(fact.identity.provider_ref, "haiku");
        assert_eq!(fact.model, "claude-haiku-5-5");
        assert_eq!(fact.fact.output, Some(128_000));
        assert_eq!(fact.fact.context, Some(200_000));
        assert!(
            fact.fact.levels.is_empty(),
            "the catalog's variants are a model catalog, never thinking levels"
        );
        assert_eq!(fact.fact.source, "ordinary_provider_api_v1");
    }

    /// The C5 gate lives in `discovery_state::record_live_facts`, the caller of
    /// `known_model_facts`: with `proxy.persist_discovered_facts` off the probe
    /// still knows the binding's catalog entry, but nothing is persisted.
    #[tokio::test]
    async fn catalog_fact_is_not_persisted_when_persistence_is_off() {
        let endpoint = two_model_catalog_upstream().await;
        let (mut config, _log_dir) = haiku_binding_config(&endpoint, "claude-haiku-5-5");
        config.proxy.persist_discovered_facts = false;
        let run = discovered_run(&config).await;

        let facts = run.known_model_facts(&config);
        assert_eq!(facts.len(), 1, "the probe itself still sees the entry");
        let store = mw_core::model_facts::ModelFactsStore::default();
        assert_eq!(
            crate::discovery_state::record_live_facts(&config, &facts, &store),
            0,
            "persistence off: no fact is written"
        );
        assert!(store.is_empty(), "the store stays empty");
    }

    #[tokio::test]
    async fn catalog_without_the_bindings_model_persists_nothing() {
        let endpoint = two_model_catalog_upstream().await;
        let (config, _log_dir) = haiku_binding_config(&endpoint, "claude-absent-1");
        let run = discovered_run(&config).await;
        assert!(run.known_model_facts(&config).is_empty());
    }

    /// The run's one probed source, its observation replaced by `observation`:
    /// the persistence rule under test sees exactly this shape.
    fn with_observation(
        mut run: CredentialedDiscoveryRun,
        observation: ProviderObservation,
    ) -> CredentialedDiscoveryRun {
        let binding = run
            .selected
            .bindings
            .values()
            .next()
            .expect("haiku binding exists");
        let SelectedMetadata::Valid {
            source_key: Some(key),
            provider,
            subscription_owner,
            ..
        } = &binding.metadata
        else {
            panic!("haiku source resolves")
        };
        assert!(
            provider.auth.is_none() && subscription_owner.is_none(),
            "fact shape fixture never grants OAuth authority"
        );
        let producer_origin = run
            .observations
            .by_source
            .get(key)
            .expect("the actual ordinary source was observed")
            .producer_origin;
        assert!(matches!(
            producer_origin,
            SourceProducerOrigin::OrdinaryProviderReport
        ));
        // Replace the whole controlled record and its empty evidence cell;
        // never attach a different payload to an already-published stamp.
        run.observations.by_source.insert(
            key.clone(),
            SourceObservationRecord {
                observation,
                origin: SourceObservationOrigin::CurrentProbe,
                producer_origin,
                owner_evidence: Arc::new(std::sync::OnceLock::new()),
            },
        );
        run
    }

    fn catalog_observation(entries: Value) -> ProviderObservation {
        ProviderObservation::Known(Box::new(ModelLimitConfig {
            context: 0,
            input: None,
            output: 0,
            reasoning: None,
            options: None,
            variants: Some(entries),
            name: None,
            description: None,
            capabilities: None,
        }))
    }

    #[tokio::test]
    async fn catalog_entry_with_zero_or_negative_fields_persists_nothing() {
        let (config, _log_dir) = haiku_binding_config("http://127.0.0.1:1/v1", "claude-haiku-5-5");
        let base = discovered_run(&config).await;
        for entry in [
            json!({"context": 0, "output": 0}),
            json!({"context": 0, "output": 0, "variants": {"high": {"reasoningEffort": "high"}}}),
        ] {
            let run = with_observation(
                base.clone(),
                catalog_observation(json!({"claude-haiku-5-5": entry})),
            );
            assert!(run.known_model_facts(&config).is_empty(), "{entry}");
        }
        // Negative numbers cannot deserialize as the unsigned limit at all.
        let negative = json!({"claude-haiku-5-5": {"context": -5, "output": -1}});
        let run = with_observation(base.clone(), catalog_observation(negative));
        assert!(run.known_model_facts(&config).is_empty());
    }

    #[tokio::test]
    async fn unknown_or_failed_observation_persists_nothing() {
        let (config, _log_dir) = haiku_binding_config("http://127.0.0.1:1/v1", "claude-haiku-5-5");
        let base = discovered_run(&config).await;
        for observation in [ProviderObservation::Unknown, ProviderObservation::Failed] {
            let run = with_observation(base.clone(), observation.clone());
            assert!(
                run.known_model_facts(&config).is_empty(),
                "{observation:?} must not become a fact"
            );
        }
    }

    #[tokio::test]
    async fn single_model_observation_fact_is_unchanged() {
        let (config, _log_dir) = haiku_binding_config("http://127.0.0.1:1/v1", "claude-haiku-5-5");
        let base = discovered_run(&config).await;
        let single = ProviderObservation::Known(Box::new(ModelLimitConfig {
            context: 200_000,
            input: None,
            output: 64_000,
            reasoning: None,
            options: None,
            variants: None,
            name: None,
            description: None,
            capabilities: None,
        }));
        let facts = with_observation(base, single).known_model_facts(&config);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].fact.output, Some(64_000));
        assert_eq!(facts[0].fact.context, Some(200_000));
        assert!(facts[0].fact.levels.is_empty());
    }

    #[tokio::test]
    async fn catalog_entry_thinking_levels_come_from_the_entry_not_the_catalog() {
        let (config, _log_dir) = haiku_binding_config("http://127.0.0.1:1/v1", "claude-haiku-5-5");
        let base = discovered_run(&config).await;
        // The catalog's own keys are model ids; the entry's variants name levels.
        let run = with_observation(
            base,
            catalog_observation(json!({
                "claude-haiku-5-5": {
                    "context": 200_000, "output": 128_000,
                    "variants": {"high": {"reasoningEffort": "high"}}
                },
                "claude-other-9": {
                    "context": 1_000_000, "output": 64_000,
                    "variants": {"low": {"reasoningEffort": "low"}}
                }
            })),
        );
        let facts = run.known_model_facts(&config);
        assert_eq!(facts.len(), 1);
        let levels: Vec<&str> = facts[0]
            .fact
            .levels
            .iter()
            .map(|level| level.level.as_str())
            .collect();
        assert_eq!(levels, vec!["high"], "the sibling's low never leaks in");
    }
}

#[cfg(test)]
mod selected_binding_tests {
    use super::*;
    use crate::dashboard_catalog::CatalogStore;

    fn provider(model: &str) -> ProviderConfig {
        ProviderConfig {
            name: "selected".into(),
            endpoint: "https://selected.example.test/v1".into(),
            api_key: "fixture-key".into(),
            model: model.into(),
            priority: 7,
            format: ProviderFormat::OpenAI,
            ..Default::default()
        }
    }
    fn config(route: &str) -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.route = HashMap::from([(route.into(), vec![provider("m-a")])]);
        config
    }
    fn credentials(config: &ModelWardenConfig) -> Arc<PreparedProviderCredentials> {
        Arc::new(PreparedProviderCredentials::prepare_sync(config).expect("public fixture sources"))
    }
    fn pass(
        config: &ModelWardenConfig,
        observation: ProviderObservation,
    ) -> CredentialedDiscoveryRun {
        let route = config.route.keys().next().unwrap().clone();
        selected_fixture_pass(
            config,
            credentials(config),
            HashMap::from([(route, observation)]),
        )
        .unwrap()
    }
    fn reported(context: u64, output: u64) -> ProviderObservation {
        ProviderObservation::Known(Box::new(ModelLimitConfig {
            context,
            output,
            ..Default::default()
        }))
    }

    #[test]
    fn invalid_raw_first_never_registers_or_hashes_a_healthy_successor() {
        let mut config = config("route");
        config.route.get_mut("route").unwrap().insert(
            0,
            ProviderConfig {
                provider_ref: Some("missing-first".into()),
                priority: 900,
                ..Default::default()
            },
        );
        // Shared Free credential preparation is outside this factory proof;
        // the selected factory receives an already-prepared immutable snapshot.
        let first = build_selected_source_registry(&config, credentials(&config));
        assert!(first.sources.is_empty());
        assert!(matches!(
            first.bindings["route"].metadata,
            SelectedMetadata::Invalid
        ));
        let fingerprint = discovery_identity_fingerprint(&config);
        config.route.get_mut("route").unwrap()[1].endpoint =
            "https://ignored.example.test/no-source".into();
        config.route.get_mut("route").unwrap()[1].api_key = "never-read-successor".into();
        assert_eq!(fingerprint, discovery_identity_fingerprint(&config));
        let seeded = selected_seed(&config, &[], false);
        assert!(seeded.limits.is_empty());
        assert!(seeded.snapshots.is_empty());
    }

    #[test]
    fn projection_requires_its_own_prepared_generation_and_fingerprint() {
        let config = config("route");
        let pass = pass(&config, reported(8192, 512));
        let binding = &pass.selected.bindings["route"];
        assert!(project_binding_catalog(binding, &pass.observations).is_ok());
        let mut foreign = pass.observations.clone();
        foreign.generation = credentials(&config);
        assert!(matches!(
            project_binding_catalog(binding, &foreign),
            Err(ProjectionIdentityError::PreparedGenerationMismatch)
        ));
        foreign.generation = pass.generation.clone();
        foreign.fingerprint.push_str("different-document");
        assert!(matches!(
            project_binding_catalog(binding, &foreign),
            Err(ProjectionIdentityError::FingerprintMismatch)
        ));
    }

    #[test]
    fn fixture_lookup_refuses_foreign_routes_oauth_and_conflicting_shared_sources() {
        let mut config = config("one");
        assert!(matches!(
            selected_fixture_run(
                &config,
                credentials(&config),
                HashMap::from([("absent".into(), reported(8, 2))])
            ),
            Err(ProjectionIdentityError::FixtureRouteMismatch)
        ));
        config.route.insert("two".into(), vec![provider("m-b")]);
        assert!(matches!(
            selected_fixture_run(
                &config,
                credentials(&config),
                HashMap::from([
                    ("one".into(), reported(8, 2)),
                    ("two".into(), reported(16, 4))
                ])
            ),
            Err(ProjectionIdentityError::FixtureSourceConflict)
        ));
        config.route.get_mut("one").unwrap()[0].auth = Some(ProviderAuthConfig::OpenAiOAuth {
            credential_ref: "fixture-owner".into(),
        });
        assert!(matches!(
            selected_fixture_run(
                &config,
                credentials(&config),
                HashMap::from([("one".into(), ProviderObservation::Unknown)])
            ),
            Err(ProjectionIdentityError::FixtureOAuthAuthority)
        ));
    }

    #[test]
    fn a_foreign_real_source_key_cannot_enter_the_selected_observation_store() {
        let config = config("route");
        let selected = build_selected_source_registry(&config, credentials(&config));
        let mut other = config.clone();
        other.route.get_mut("route").unwrap()[0].endpoint = "https://other.example.test/v1".into();
        let foreign = pass(&other, reported(65536, 4096));
        assert!(matches!(
            bind_selected_observations(&selected, foreign.observations.by_source, HashMap::new()),
            Err(ProjectionIdentityError::UnknownSource)
        ));
    }

    #[test]
    fn declaration_seed_has_no_live_sources_or_prepared_authority() {
        let config = config("route");
        let seed = build_selected_seed_registry(&config);
        assert!(matches!(seed.admission, BindingAdmission::MetadataOnly));
        assert!(seed.sources.is_empty());
        assert!(
            seed.bindings
                .values()
                .all(|binding| matches!(binding.admission, BindingAdmission::MetadataOnly))
        );
        assert!(selected_seed(&config, &[], false).snapshots.is_empty());
    }

    #[test]
    fn singleton_advertisement_keeps_raw_snapshot_output_and_normalizes_picker_fields() {
        let config = config("route");
        let raw = ModelLimitConfig {
            context: 0,
            output: 4096,
            input: Some(0),
            reasoning: Some(true),
            variants: Some(json!({"low": {"reasoningEffort":"wire-low"}, "max": {}, "ultra": {}})),
            options: Some(json!({"reasoning_effort":"max", "unrelated":"discard"})),
            capabilities: Some(
                json!({"input":{"text":false},"codex":{"fast":true,"max_context_window":0,"web_search_tool_type":"  raw-tool  "},"extension":{"keep":true}}),
            ),
            ..Default::default()
        };
        let pass = pass(&config, ProviderObservation::Known(Box::new(raw.clone())));
        let public = HashMap::new();
        let catalogs = CatalogStore::default();
        let metadata = catalogs.binding_metadata(
            &config.provider_security,
            &config.route["route"][0],
            &public,
        );
        let advertisement = pass.run.limits["route"]
            .advertisement(&metadata, ThinkingVocabulary::Intersection)
            .unwrap();
        assert_eq!(advertisement.context, 0);
        assert_eq!(advertisement.output, 0);
        assert_eq!(advertisement.input, Some(0));
        assert_eq!(
            advertisement
                .variants
                .as_ref()
                .unwrap()
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            ["low", "max"]
        );
        assert_eq!(
            advertisement.options,
            Some(json!({"reasoningEffort":"max","reasoning_effort":"max"}))
        );
        assert_eq!(
            advertisement.capabilities.as_ref().unwrap()["extension"],
            json!({"keep":true})
        );
        assert_eq!(
            advertisement.capabilities.as_ref().unwrap()["codex"]["web_search_tool_type"],
            "  raw-tool  "
        );
        let snapshot = pass.run.snapshots["route"].authorized(&metadata);
        assert_eq!(snapshot.output(), Some(4096));
        assert!(!snapshot.row().numeric_limits.contains_key("input"));
        assert!(
            snapshot
                .row()
                .capabilities
                .as_ref()
                .unwrap()
                .get("extension")
                .is_none()
        );
        assert_eq!(
            normalize_single_advertisement(
                &ModelLimitConfig {
                    capabilities: Some(json!("malformed")),
                    ..Default::default()
                },
                ThinkingVocabulary::Intersection
            )
            .capabilities,
            Some(json!({}))
        );
        assert_eq!(
            normalize_single_advertisement(
                &ModelLimitConfig::default(),
                ThinkingVocabulary::Intersection
            )
            .capabilities,
            None
        );
    }

    #[test]
    fn wildcard_math_reduces_models_of_the_selected_source_only() {
        let mut config = config("m-*");
        // A lower-priority successor must not contribute a model or numeric veto.
        config.route.get_mut("m-*").unwrap().push(ProviderConfig {
            endpoint: "https://ignored.example.test/v1".into(),
            priority: 0,
            ..provider("m-b")
        });
        let raw = ModelLimitConfig {
            variants: Some(json!({
                "m-a":{"context":32000,"output":8000,"input":0,"reasoning":true,"variants":{"low":{},"high":{}},"capabilities":{"input":{"image":true},"toolcall":false,"reasoning":true}},
                "m-b":{"context":64000,"output":0,"reasoning":true,"variants":{"high":{},"max":{}},"capabilities":{"input":{"image":false},"toolcall":true,"reasoning":true}},
                "outside":{"context":1,"output":1,"reasoning":false}
            })),
            ..Default::default()
        };
        let pass = pass(&config, ProviderObservation::Known(Box::new(raw)));
        assert_eq!(pass.selected.sources.len(), 1);
        let catalogs = CatalogStore::default();
        let public = HashMap::new();
        let view =
            catalogs.binding_metadata(&config.provider_security, &config.route["m-*"][0], &public);
        let limit = pass.run.limits["m-*"]
            .advertisement(&view, ThinkingVocabulary::Intersection)
            .unwrap();
        assert_eq!(limit.context, 32000);
        assert_eq!(limit.output, 0);
        assert_eq!(limit.input, Some(0));
        assert_eq!(limit.reasoning, Some(true));
        assert_eq!(
            limit.variants.unwrap(),
            json!({"high":{"reasoningEffort":"high","reasoning_effort":"high"}})
        );
        assert_eq!(
            limit.capabilities.unwrap(),
            json!({"input":{"image":true},"toolcall":true,"reasoning":true})
        );
    }

    #[test]
    fn persisted_fact_is_identity_checked_and_never_labeled_live_probe() {
        let config = config("route");
        let selected = build_selected_seed_registry(&config);
        let binding = &selected.bindings["route"];
        let SelectedMetadata::Valid {
            fact_identity: Some(identity),
            ..
        } = &binding.metadata
        else {
            panic!("fixture identity")
        };
        let fact = mw_core::model_facts::LoadedFact {
            identity: identity.clone(),
            model: "m-a".into(),
            fact: mw_core::model_facts::ModelFact {
                observed_at: mw_core::model_facts::observed_at_now(),
                source: mw_core::model_facts::ORDINARY_PROVIDER_API_SOURCE.into(),
                levels: Vec::new(),
                context: Some(16000),
                output: Some(2000),
                capabilities: None,
            },
        };
        let seeded = selected_seed(&config, std::slice::from_ref(&fact), false);
        let public = HashMap::new();
        let catalogs = CatalogStore::default();
        let view = catalogs.binding_metadata(
            &config.provider_security,
            &config.route["route"][0],
            &public,
        );
        assert_eq!(
            seeded.snapshots["route"].authorized(&view).context(),
            Some((16000, PrivateContextOrigin::PersistedFact))
        );
        let mut wrong = fact.clone();
        wrong.model = "other".into();
        assert!(matches!(
            project_persisted_fact(binding, &wrong),
            Err(ProjectionIdentityError::PersistedModelMismatch)
        ));
        wrong = fact.clone();
        wrong.identity = mw_core::model_facts::BindingIdentity::for_endpoint(
            "other",
            "https://other.example.test/v1",
            None,
        )
        .unwrap();
        assert!(matches!(
            project_persisted_fact(binding, &wrong),
            Err(ProjectionIdentityError::PersistedIdentityMismatch)
        ));
    }

    #[test]
    fn backoff_reuse_cannot_create_fact_timestamps_or_fill_unpublished_evidence() {
        let config = config("route");
        let pass = pass(&config, reported(32000, 4000));
        assert_eq!(pass.known_model_facts(&config).len(), 1);
        let mut reused = pass.clone();
        for record in reused.observations.by_source.values_mut() {
            record.origin = SourceObservationOrigin::BackoffReuse;
            assert!(record.owner_evidence.get().is_none());
        }
        assert!(reused.known_model_facts(&config).is_empty());
        let original = pass.observations.by_source.values().next().unwrap();
        let cached = reused.observations.by_source.values().next().unwrap();
        assert!(Arc::ptr_eq(
            &original.owner_evidence,
            &cached.owner_evidence
        ));
        assert!(cached.owner_evidence.get().is_none());
        let debug = format!(
            "{:?} {:?}",
            pass.run.limits["route"], pass.run.snapshots["route"]
        );
        for private in ["fixture-key", "selected.example.test", "m-a", "32000"] {
            assert!(!debug.contains(private));
        }
    }

    #[test]
    fn first_metadata_never_rescues_invalid_or_empty_raw_first() {
        let mut config = config("route");
        config
            .route
            .get_mut("route")
            .unwrap()
            .insert(0, ProviderConfig::reference("missing-first", 999));
        assert!(first_generation_metadata(&config, "route").is_none());
        let seed = build_selected_seed_registry(&config);
        assert!(matches!(
            seed.bindings["route"].metadata,
            SelectedMetadata::Invalid
        ));
        assert!(seed.sources.is_empty());
        config.route.insert("route".into(), Vec::new());
        assert!(first_generation_metadata(&config, "route").is_none());
        assert!(
            !build_selected_seed_registry(&config)
                .bindings
                .contains_key("route")
        );
        assert!(first_generation_metadata(&config, "absent-route").is_none());
    }

    #[test]
    fn first_metadata_survives_unavailable_secret_and_scrubs_private_sources() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let source = directory.path().join("UNREAD_METADATA_SOURCE_CANARY");
        let mut config = config("route");
        config.route.get_mut("route").unwrap()[0] = serde_json::from_value(json!({
            "name":"first","endpoint":"https://metadata.example.test/v1","model":"metadata-model",
            "api_key_ref":{"kind":"file","path":source}
        }))
        .unwrap();
        // The source intentionally does not exist. Metadata remains usable,
        // while this function has no prepared/runtime secret resolver at all.
        let metadata = first_generation_metadata(&config, "route").unwrap();
        assert_eq!(metadata.name, "first");
        assert_eq!(metadata.model, "metadata-model");
        assert_eq!(metadata.endpoint, "https://metadata.example.test/v1");
        assert!(metadata.api_key.is_empty());
        assert!(metadata.api_keys.is_empty());
        assert!(metadata.api_key_ref.is_none());
        assert!(!format!("{metadata:?}").contains("UNREAD_METADATA_SOURCE_CANARY"));
        let seed = build_selected_seed_registry(&config);
        let SelectedMetadata::Valid { provider, .. } = &seed.bindings["route"].metadata else {
            panic!("same metadata-only semantics")
        };
        assert_eq!(
            serde_json::to_value(provider).unwrap(),
            serde_json::to_value(&metadata).unwrap()
        );
        let first = &mut config.route.get_mut("route").unwrap()[0];
        first.api_key_ref = None;
        first.api_key = "LITERAL_METADATA_SECRET_CANARY".into();
        first.api_keys = vec!["POOL_METADATA_SECRET_CANARY".into()];
        let metadata = first_generation_metadata(&config, "route").unwrap();
        assert!(metadata.api_key.is_empty());
        assert!(metadata.api_keys.is_empty());
        let visible = format!("{metadata:?}");
        for private in [
            "LITERAL_METADATA_SECRET_CANARY",
            "POOL_METADATA_SECRET_CANARY",
            "UNREAD_METADATA_SOURCE_CANARY",
        ] {
            assert!(!visible.contains(private));
        }
    }

    #[test]
    fn selected_inline_and_account_literal_primaries_change_fingerprint() {
        let mut inline = config("route");
        let before = discovery_identity_fingerprint(&inline);
        assert!(
            inline
                .resolve_provider_metadata(&inline.route["route"][0])
                .unwrap()
                .api_key
                .is_empty()
        );
        inline.route.get_mut("route").unwrap()[0].api_key = "INLINE_ROTATED_CANARY".into();
        let after = discovery_identity_fingerprint(&inline);
        assert_ne!(before, after);
        assert_eq!(after.len(), 64);
        assert!(!after.contains("INLINE_ROTATED_CANARY"));
        let mut account = ModelWardenConfig::default_valid();
        account.provider_accounts.insert("account".into(),serde_json::from_value(json!({"api_key":"ACCOUNT_PRIMARY_ONE","transports":{"chat":{"endpoint":"https://literal.example.test/v1","format":"openai","auth_style":"bearer"}}})).unwrap());
        account.provider_models.insert(
            "model".into(),
            serde_json::from_value(
                json!({"account_ref":"account","transport_ref":"chat","model":"m"}),
            )
            .unwrap(),
        );
        account.route =
            HashMap::from([("route".into(), vec![ProviderConfig::reference("model", 1)])]);
        let before = discovery_identity_fingerprint(&account);
        assert!(
            account
                .resolve_provider_metadata(&account.route["route"][0])
                .unwrap()
                .api_key
                .is_empty()
        );
        account
            .provider_accounts
            .get_mut("account")
            .unwrap()
            .api_key = "ACCOUNT_PRIMARY_TWO".into();
        let after = discovery_identity_fingerprint(&account);
        assert_ne!(before, after);
        assert_eq!(after.len(), 64);
        assert!(!after.contains("ACCOUNT_PRIMARY_TWO"));
    }

    #[test]
    fn literal_fingerprint_does_not_resolve_references_or_promote_pool_keys() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let mut config = ModelWardenConfig::default_valid();
        config.provider_accounts.insert("account".into(),serde_json::from_value(json!({"api_keys":["POOL_ONLY_CANARY"],"transports":{"chat":{"endpoint":"https://literal.example.test/v1","format":"openai","auth_style":"bearer"}}})).unwrap());
        config.provider_models.insert(
            "model".into(),
            serde_json::from_value(
                json!({"account_ref":"account","transport_ref":"chat","model":"m"}),
            )
            .unwrap(),
        );
        config.route =
            HashMap::from([("route".into(), vec![ProviderConfig::reference("model", 1)])]);
        let first = &config.route["route"][0];
        let metadata = config.resolve_provider_metadata(first).unwrap();
        assert_eq!(
            literal_credential_for_fingerprint(&config, first, Some(&metadata)),
            ""
        );
        let primary = config.provider_accounts.get_mut("account").unwrap();
        primary.api_keys.clear();
        primary.api_key_ref = Some(mw_core::credentials::SecretReference::Environment {
            name: "MISSING_FP_SOURCE_NEVER_RESOLVED".into(),
        });
        let before = discovery_identity_fingerprint(&config);
        let first = &config.route["route"][0];
        let metadata = config.resolve_provider_metadata(first).unwrap();
        assert_eq!(
            literal_credential_for_fingerprint(&config, first, Some(&metadata)),
            ""
        );
        let primary = config.provider_accounts.get_mut("account").unwrap();
        primary.api_key_ref = Some(mw_core::credentials::SecretReference::File {
            path: directory.path().join("UNOPENED_FP_REFERENCE_CANARY"),
        });
        assert_eq!(
            before,
            discovery_identity_fingerprint(&config),
            "reference coordinates/recovered values were never literal primary identity"
        );
        let primary = config.provider_accounts.get_mut("account").unwrap();
        primary.api_key_ref = None;
        primary.api_key = "IGNORED_NO_AUTH_PRIMARY".into();
        primary.transports.get_mut("chat").unwrap().auth_style =
            mw_core::config::ProviderAuthStyle::None;
        let first = &config.route["route"][0];
        let metadata = config.resolve_provider_metadata(first).unwrap();
        assert_eq!(
            literal_credential_for_fingerprint(&config, first, Some(&metadata)),
            ""
        );
    }
}
