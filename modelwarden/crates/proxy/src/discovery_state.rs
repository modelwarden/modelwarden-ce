//! Authoritative read boundary for published route discovery.
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use mw_core::config::{ModelLimitConfig, ModelWardenConfig};
use mw_core::provider_credentials::ProviderCredentialState;
use mw_core::types::RouteProviderDiscoverySnapshot;

use crate::model_discovery::{
    CredentialedDiscoveryRun, DiscoveryRun, RouteDiscoveryLimit, SelectedBindingSnapshot,
};

#[derive(Default)]
pub(crate) struct DiscoveryState {
    // Projection handles remain shared with existing reset/test consumers.
    // Production reads MUST use current(), which validates their authority.
    pub(crate) limits: Arc<RwLock<HashMap<String, RouteDiscoveryLimit>>>,
    pub(crate) snapshots: Arc<RwLock<HashMap<String, SelectedBindingSnapshot>>>,
    published: RwLock<Option<Arc<CredentialedDiscoveryRun>>>,
}

/// Record a current pass's facts through the `proxy.persist_discovered_facts`
/// gate (C5). Tests pass a local store; production passes the global one.
pub(crate) fn record_live_facts(
    config: &ModelWardenConfig,
    facts: &[mw_core::model_facts::LoadedFact],
    store: &mw_core::model_facts::ModelFactsStore,
) -> usize {
    if !config.proxy.persist_discovered_facts {
        return 0;
    }
    store.record_many(facts)
}

impl DiscoveryState {
    /// The renderer may have captured its configuration before awaiting other
    /// state. Never join fresh rows to an older, different route definition.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn snapshots_for_config(
        &self,
        expected: &ModelWardenConfig,
        current: &ModelWardenConfig,
        credentials: &ProviderCredentialState,
        catalogs: &crate::dashboard_catalog::CatalogStore,
    ) -> Vec<RouteProviderDiscoverySnapshot> {
        let read = self.current(current, credentials);
        if read.fingerprint != crate::model_discovery::discovery_identity_fingerprint(expected) {
            return Vec::new();
        }
        crate::model_discovery::diagnostic_snapshot_rows(current, &read.snapshots, catalogs)
    }

    /// Caller holds the active config read guard, has checked the prepared
    /// credential generation, and owns the relevant OAuth publication guards.
    /// Release the projection locks before recording the accepted run's facts.
    pub(crate) fn publish(
        &self,
        config: &ModelWardenConfig,
        mut run: CredentialedDiscoveryRun,
        catalogs: &crate::dashboard_catalog::CatalogStore,
        oauth: &crate::provider_auth::OAuthPublicationGuard,
    ) {
        if run.run.fingerprint != crate::model_discovery::discovery_identity_fingerprint(config) {
            return;
        }
        let facts = {
            let mut published = self
                .published
                .write()
                .unwrap_or_else(|error| error.into_inner());
            // This is the only path that may set a current-probe stamp. The
            // factory then rebuilds both maps from the same owned components.
            if run
                .finalize_owner_evidence(config, catalogs, oauth)
                .is_err()
            {
                return;
            }
            let facts = run.known_model_facts(config);
            let mut limits = self
                .limits
                .write()
                .unwrap_or_else(|error| error.into_inner());
            let mut snapshots = self
                .snapshots
                .write()
                .unwrap_or_else(|error| error.into_inner());
            if !crate::server::apply_discovery_run_if_current(
                config,
                &mut limits,
                &mut snapshots,
                run.run.clone(),
            ) {
                return;
            }
            *published = Some(Arc::new(run));
            facts
        };
        record_live_facts(
            config,
            &facts,
            mw_core::model_facts::global_model_facts_store(),
        );
    }

    pub(crate) fn reset(
        &self,
        config: &ModelWardenConfig,
        public_models: &RwLock<HashMap<String, ModelLimitConfig>>,
    ) {
        let mut published = self.published.write().unwrap_or_else(|e| e.into_inner());
        crate::server::reset_discovery_stores(config, public_models, &self.limits, &self.snapshots);
        *published = None;
    }

    /// Caller holds the current config read guard. No I/O or network work is
    /// needed: OAuth guards are try-locks, held through the final owned copy.
    /// A busy owner is temporarily omitted; its stored evidence is preserved
    /// for a subsequent read once the transaction finishes.
    pub(crate) fn current(
        &self,
        config: &ModelWardenConfig,
        credentials: &ProviderCredentialState,
    ) -> DiscoveryRun {
        let published = self.published.read().unwrap_or_else(|e| e.into_inner());
        let fingerprint = crate::model_discovery::discovery_identity_fingerprint(config);
        if let Some(run) = published.as_ref()
            && (run.run.fingerprint != fingerprint
                || !Arc::ptr_eq(&run.generation, &credentials.snapshot()))
        {
            return DiscoveryRun {
                limits: crate::model_discovery::seed_limits_from_declarations_with_diagnostics(
                    config, false,
                ),
                fingerprint,
                ..Default::default()
            };
        }
        // A reader holds published while trying OAuth, while publication takes
        // OAuth first. Try-lock admission cannot wait, so this ordering never
        // deadlocks with a publisher waiting for the published write lock.
        let (invalidated, _oauth_guards) = published
            .as_ref()
            .map(|run| run.current_projection(config))
            .unwrap_or_default();
        let mut result = DiscoveryRun {
            limits: self
                .limits
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            snapshots: self
                .snapshots
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            fingerprint,
            ..Default::default()
        };
        if let Some(invalidated) = invalidated {
            for route in &invalidated.refreshed_routes {
                result.limits.remove(route);
                result.snapshots.remove(route);
            }
            result.limits.extend(invalidated.limits);
            result.snapshots.extend(invalidated.snapshots);
        }
        result
    }
}
