//! Exact ordinary/legacy disk identities cannot authorize private owner bindings.
use super::*;
use mw_core::model_facts::{BindingFacts, BindingIdentity, LoadedFact, ModelFact, PersistedLevel};
use std::collections::BTreeMap;

fn owner_config(directory: &Path, peer: &Peer, reference: &str) -> ModelWardenConfig {
    let mut config = oauth_config(directory, peer, reference);
    config.proxy.persist_discovered_facts = true;
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let provider = config.route.get_mut("native").unwrap().first_mut().unwrap();
    provider.endpoint = format!("{}/backend-api", peer.endpoint);
    provider.format = mw_core::types::ProviderFormat::OpenAIResponses;
    provider.auth_style = None;
    config.provider_accounts.insert("declared-account".into(), serde_json::from_value(json!({
        "auth":{"type":"openai_oauth","credential_ref":reference},
        "transports":{"api":{"endpoint":format!("{}/backend-api",peer.endpoint),"format":"openai_responses"}}
    })).unwrap());
    config.provider_models.insert("declared-model".into(), serde_json::from_value(json!({
        "account_ref":"declared-account", "transport_ref":"api", "model":"fixture-model", "context_window":32000
    })).unwrap());
    config.route.insert(
        "declared".into(),
        vec![
            serde_json::from_value(json!({
                "name":"declared", "provider_ref":"declared-model", "thinking":{"medium":"medium"}
            }))
            .unwrap(),
        ],
    );
    config
}

fn exact_owner_fact(config: &ModelWardenConfig, route: &str, source: &str) -> LoadedFact {
    let raw = &config.route[route][0];
    let provider = config.resolve_provider_metadata(raw).unwrap();
    assert!(
        crate::dashboard_catalog::CatalogStore::subscription_owner_identity(
            &config.provider_security,
            &provider
        )
        .is_some(),
        "fixture must resolve to a real subscription owner binding"
    );
    let provider_ref = raw.provider_ref.as_deref().unwrap_or(&raw.name);
    LoadedFact {
        identity: BindingIdentity::for_endpoint(
            provider_ref,
            &provider.endpoint,
            raw.models_dev_provider.as_deref(),
        )
        .unwrap(),
        model: provider.model.clone(),
        fact: ModelFact {
            observed_at: mw_core::model_facts::observed_at_now(),
            source: source.into(),
            levels: vec![PersistedLevel {
                level: "max".into(),
                wire: Some("max".into()),
            }],
            context: Some(543210),
            output: Some(65432),
            capabilities: Some(json!({"reasoning":true})),
        },
    }
}

async fn install_fact_file(path: &Path, facts: &[LoadedFact]) {
    let bindings: BTreeMap<_, _> = facts
        .iter()
        .map(|loaded| {
            let identity = &loaded.identity;
            (
                identity.fingerprint(),
                BindingFacts {
                    provider_ref: identity.provider_ref.clone(),
                    scheme: identity.scheme.clone(),
                    endpoint_host: identity.endpoint_host.clone(),
                    port: identity.port,
                    path_digest: identity.path_digest.clone(),
                    models_dev_provider: identity.models_dev_provider.clone(),
                    models: BTreeMap::from([(loaded.model.clone(), loaded.fact.clone())]),
                },
            )
        })
        .collect();
    mw_core::sensitive_file::write_sensitive_file_async(
        path,
        &serde_json::to_vec(&json!({"schema_version":1,"facts":bindings})).unwrap(),
    )
    .await
    .unwrap();
    mw_core::model_facts::global_model_facts_store().load_from_path(path);
}

async fn route_fields(state: &crate::server::AppState, route: &str) -> Value {
    let binding = match crate::route::resolve_single_route(state, route).await {
        crate::route::SingleRouteResolution::Admitted(binding) => binding,
        other => panic!("fixture route was not admitted: {other:?}"),
    };
    let entry = binding.entry();
    json!({"context":entry.context_window,"context_source":entry.context_window_source,"output":entry.output_limit,"profile":&entry.thinking_profile})
}

fn surface_fields(
    config: &ModelWardenConfig,
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> Value {
    serde_json::to_value(crate::thinking_surface::snapshots_for_config(
        config,
        &HashMap::new(),
        catalogs,
    ))
    .unwrap()
}

async fn publish_owner_run(
    state: &crate::server::AppState,
    config: &ModelWardenConfig,
    run: crate::model_discovery::CredentialedDiscoveryRun,
) {
    let oauth = run
        .lock_oauth_generations()
        .expect("actual observed OAuth generation");
    state
        .discovery
        .publish(config, run, &state.dashboard_catalogs, &oauth);
}

fn seed_fields(
    config: &ModelWardenConfig,
    facts: &[LoadedFact],
    catalogs: &crate::dashboard_catalog::CatalogStore,
) -> Value {
    let seed = crate::model_discovery::persisted_discovery_seed(config, facts);
    let public = HashMap::new();
    let mut out = serde_json::Map::new();
    for route in ["native", "declared"] {
        let provider = config
            .resolve_provider_metadata(&config.route[route][0])
            .unwrap();
        let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
        let limit = seed
            .limits
            .get(route)
            .and_then(|limit| limit.advertisement(&view, config.proxy.thinking_vocabulary));
        let snapshot = seed.snapshots.get(route).map(|snapshot| {
            let authorized = snapshot.authorized(&view);
            assert!(!matches!(authorized.context(), Some((_, crate::model_discovery::PrivateContextOrigin::PersistedFact))),
                "owner-bound seed exposed PersistedFact context origin");
            json!({"row":authorized.row(),"context":authorized.context().map(|(context, origin)| (context, format!("{origin:?}"))),"output":authorized.output()})
        });
        out.insert(
            route.into(),
            json!({"advertisement":limit,"snapshot":snapshot}),
        );
    }
    Value::Object(out)
}

async fn check_owner_bound_disk_facts(owner_state: &str) {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let fact_path = directory.path().join("owner-binding-facts.json");
    let store = mw_core::model_facts::global_model_facts_store();
    store.set_path(&fact_path);
    for source in ["ordinary_provider_api_v1", "provider_api"] {
        store.clear();
        let reference = if source == "ordinary_provider_api_v1" {
            "owner-ordinary"
        } else {
            "owner-legacy"
        };
        save_owner(reference, KEY_A, true).await;
        let peer = evidence_peer().await;
        let config = owner_config(directory.path(), &peer, reference);
        let state = crate::server::test_state(config.clone());
        let now = std::time::Instant::now();
        let mut scheduler = DiscoveryScheduler::with_clock(Arc::new(move || now));
        let client = discovery_http_client();
        let run = crate::model_discovery::discover_model_limits_admitted(
            &config,
            state.provider_credentials.snapshot(),
            &client,
            &mut scheduler,
            &state.dashboard_catalogs,
        )
        .await;
        for route in ["native", "declared"] {
            assert_eq!(
                run.provenance_for_test(route),
                Some(("current_probe", "private_subscription_picker"))
            );
        }
        assert!(run.known_model_facts(&config).is_empty());
        let actual = run.clone();
        publish_owner_run(&state, &config, run).await;
        assert_eq!(actual.evidence_state_for_test("native"), Some((true, true)));
        assert!(!peer.receipts.requests.lock().unwrap().is_empty());
        match owner_state {
            "present" => {}
            "deleted" => {
                assert!(delete_openai_oauth_credential(reference).await.unwrap());
            }
            "rejected" => {
                peer.receipts.status.store(403, Ordering::SeqCst);
                let rejected = crate::model_discovery::discover_model_limits_admitted(
                    &config,
                    state.provider_credentials.snapshot(),
                    &client,
                    &mut scheduler,
                    &state.dashboard_catalogs,
                )
                .await;
                assert_eq!(
                    rejected.provenance_for_test("native"),
                    Some(("current_probe", "private_subscription_picker"))
                );
                assert!(rejected.known_model_facts(&config).is_empty());
                publish_owner_run(&state, &config, rejected).await;
                let before = peer.receipts.requests.lock().unwrap().len();
                let retained = crate::model_discovery::discover_model_limits_admitted(
                    &config,
                    state.provider_credentials.snapshot(),
                    &client,
                    &mut scheduler,
                    &state.dashboard_catalogs,
                )
                .await;
                assert_eq!(
                    retained.provenance_for_test("native"),
                    Some(("retained_rejection", "private_subscription_picker"))
                );
                assert!(retained.known_model_facts(&config).is_empty());
                assert_eq!(peer.receipts.requests.lock().unwrap().len(), before);
                let public = HashMap::new();
                let provider = config
                    .resolve_provider_metadata(&config.route["native"][0])
                    .unwrap();
                let view = state.dashboard_catalogs.binding_metadata(
                    &config.provider_security,
                    &provider,
                    &public,
                );
                assert_eq!(
                    retained.run.snapshots["native"]
                        .authorized(&view)
                        .row()
                        .observation_status,
                    DiscoveryObservationStatus::AuthFailed
                );
                publish_owner_run(&state, &config, retained).await;
            }
            other => panic!("unknown owner fixture state: {other}"),
        }
        // Preserve actual publication for the live read comparison. Reset
        // removes probe payloads and is exercised separately below.
        let baseline_routes = json!({"native":route_fields(&state, "native").await,"declared":route_fields(&state, "declared").await});
        assert_eq!(baseline_routes["declared"]["context"], 32000);
        if owner_state == "present" {
            assert_eq!(
                baseline_routes["native"]["context"], 64000,
                "present control never published the actual private catalog"
            );
        }
        let baseline_surface = surface_fields(&config, &state.dashboard_catalogs);
        let declared = baseline_surface
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["route_key"] == "declared")
            .unwrap();
        assert_eq!(declared["levels"], json!(["medium"]));
        assert_eq!(declared["source"], "operator");
        let baseline_seed = seed_fields(&config, &[], &state.dashboard_catalogs);
        let facts = vec![
            exact_owner_fact(&config, "native", source),
            exact_owner_fact(&config, "declared", source),
        ];
        install_fact_file(&fact_path, &facts).await;
        let eligible = source == "ordinary_provider_api_v1";
        for loaded in &facts {
            assert_eq!(
                store
                    .fact_for(
                        &loaded.identity,
                        &loaded.model,
                        config.proxy.learned_thinking_max_age_days,
                        mw_core::thinking_learned::now_secs()
                    )
                    .is_some(),
                eligible,
                "file control did not load/quarantine {source}"
            );
        }
        assert_eq!(
            store
                .fresh_facts(
                    config.proxy.learned_thinking_max_age_days,
                    mw_core::thinking_learned::now_secs()
                )
                .len(),
            if eligible { 2 } else { 0 }
        );
        let requests = peer.receipts.requests.lock().unwrap().len();
        assert_eq!(
            seed_fields(&config, &facts, &state.dashboard_catalogs),
            baseline_seed,
            "{owner_state}/{source}: disk fact affected authorized seed advertisement or snapshot"
        );
        for route in ["native", "declared"] {
            let raw = &config.route[route][0];
            let provider = config.resolve_provider_metadata(raw).unwrap();
            assert!(
                crate::route::persisted_thinking_profile(
                    &config,
                    &provider,
                    raw.provider_ref.as_deref().unwrap_or(&raw.name),
                    &provider.endpoint,
                    raw.models_dev_provider.as_deref(),
                    &provider.model
                )
                .is_none(),
                "{owner_state}/{source}: owner binding consumed a disk profile"
            );
        }
        assert_eq!(
            json!({"native":route_fields(&state, "native").await,"declared":route_fields(&state, "declared").await}),
            baseline_routes,
            "{owner_state}/{source}: disk fact affected live route context/output/profile"
        );
        assert_eq!(
            surface_fields(&config, &state.dashboard_catalogs),
            baseline_surface,
            "{owner_state}/{source}: disk fact affected the thinking surface"
        );
        // Independently exercise reset. Current owner admission may authorize
        // a synthetic floor, so compare complete results without assuming 64000.
        store.clear();
        state
            .discovery
            .reset(&config, &state.model_discovered_limits);
        let reset_baseline = json!({"native":route_fields(&state, "native").await,"declared":route_fields(&state, "declared").await});
        assert_eq!(reset_baseline["declared"]["context"], 32000);
        install_fact_file(&fact_path, &facts).await;
        state
            .discovery
            .reset(&config, &state.model_discovered_limits);
        assert_eq!(
            json!({"native":route_fields(&state, "native").await,"declared":route_fields(&state, "declared").await}),
            reset_baseline,
            "{owner_state}/{source}: reset consumed an owner-bound disk fact"
        );
        assert_eq!(
            peer.receipts.requests.lock().unwrap().len(),
            requests,
            "readback unexpectedly fetched another private catalog"
        );
    }
}

#[tokio::test]
async fn owner_bound_disk_facts_are_unused_with_present_catalog() {
    if isolated_child(
        "owner_fact_provenance_tests::owner_bound_disk_facts_are_unused_with_present_catalog",
    )
    .await
    {
        return;
    }
    check_owner_bound_disk_facts("present").await;
}

#[tokio::test]
async fn owner_bound_disk_facts_are_unused_after_owner_deletion() {
    if isolated_child(
        "owner_fact_provenance_tests::owner_bound_disk_facts_are_unused_after_owner_deletion",
    )
    .await
    {
        return;
    }
    check_owner_bound_disk_facts("deleted").await;
}

#[tokio::test]
async fn owner_bound_disk_facts_are_unused_after_real_catalog_rejection() {
    if isolated_child("owner_fact_provenance_tests::owner_bound_disk_facts_are_unused_after_real_catalog_rejection").await { return; }
    check_owner_bound_disk_facts("rejected").await;
}

fn assert_cold_owner_views(config: &ModelWardenConfig, state: &crate::server::AppState) {
    for route in ["native", "declared"] {
        let provider = config
            .resolve_provider_metadata(&config.route[route][0])
            .unwrap();
        let public = HashMap::new();
        let view = state.dashboard_catalogs.binding_metadata(
            &config.provider_security,
            &provider,
            &public,
        );
        assert_eq!(
            view.fallback_for(&provider),
            crate::dashboard_catalog::SubscriptionFallbackDecision::NeverInvalidatedCold
        );
        assert!(
            state
                .dashboard_catalogs
                .current_evidence_for_test(&config.provider_security, &provider)
                .is_none()
        );
    }
}

#[tokio::test]
async fn owner_bound_disk_facts_are_unused_with_never_created_owner() {
    if isolated_child(
        "owner_fact_provenance_tests::owner_bound_disk_facts_are_unused_with_never_created_owner",
    )
    .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let fact_path = directory.path().join("cold-owner-facts.json");
    let store = mw_core::model_facts::global_model_facts_store();
    store.set_path(&fact_path);
    for source in ["ordinary_provider_api_v1", "provider_api"] {
        store.clear();
        let reference = if source == "ordinary_provider_api_v1" {
            "owner-never-created-ordinary"
        } else {
            "owner-never-created-legacy"
        };
        let owner_path = openai_oauth_credential_path(reference).unwrap();
        assert!(
            !owner_path.exists(),
            "cold fixture unexpectedly has a credential file"
        );
        let peer = evidence_peer().await;
        let config = owner_config(directory.path(), &peer, reference);
        let state = crate::server::test_state(config.clone());
        state
            .discovery
            .reset(&config, &state.model_discovered_limits);
        assert_cold_owner_views(&config, &state);
        let baseline_seed = seed_fields(&config, &[], &state.dashboard_catalogs);
        let baseline_routes = json!({
            "native":route_fields(&state, "native").await,
            "declared":route_fields(&state, "declared").await
        });
        let baseline_surface = surface_fields(&config, &state.dashboard_catalogs);
        assert_eq!(baseline_routes["declared"]["context"], 32000);
        let declared = baseline_surface
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["route_key"] == "declared")
            .unwrap();
        assert_eq!(declared["levels"], json!(["medium"]));
        assert_eq!(declared["source"], "operator");
        let facts = vec![
            exact_owner_fact(&config, "native", source),
            exact_owner_fact(&config, "declared", source),
        ];
        install_fact_file(&fact_path, &facts).await;
        let eligible = source == "ordinary_provider_api_v1";
        for loaded in &facts {
            assert_eq!(
                store
                    .fact_for(
                        &loaded.identity,
                        &loaded.model,
                        config.proxy.learned_thinking_max_age_days,
                        mw_core::thinking_learned::now_secs(),
                    )
                    .is_some(),
                eligible,
                "cold file was not loaded/quarantined: {source}"
            );
        }
        assert_eq!(
            store
                .fresh_facts(
                    config.proxy.learned_thinking_max_age_days,
                    mw_core::thinking_learned::now_secs(),
                )
                .len(),
            if eligible { 2 } else { 0 }
        );
        assert_eq!(
            seed_fields(&config, &facts, &state.dashboard_catalogs),
            baseline_seed,
            "cold owner consumed a disk fact in seed: {source}"
        );
        for route in ["native", "declared"] {
            let raw = &config.route[route][0];
            let provider = config.resolve_provider_metadata(raw).unwrap();
            assert!(
                crate::route::persisted_thinking_profile(
                    &config,
                    &provider,
                    raw.provider_ref.as_deref().unwrap_or(&raw.name),
                    &provider.endpoint,
                    raw.models_dev_provider.as_deref(),
                    &provider.model,
                )
                .is_none(),
                "cold owner consumed a disk profile: {source}"
            );
        }
        assert_eq!(
            json!({
                "native":route_fields(&state, "native").await,
                "declared":route_fields(&state, "declared").await
            }),
            baseline_routes,
            "cold live read consumed a disk fact: {source}"
        );
        assert_eq!(
            surface_fields(&config, &state.dashboard_catalogs),
            baseline_surface,
            "cold surface consumed a disk fact: {source}"
        );
        state
            .discovery
            .reset(&config, &state.model_discovered_limits);
        assert_cold_owner_views(&config, &state);
        assert_eq!(
            json!({
                "native":route_fields(&state, "native").await,
                "declared":route_fields(&state, "declared").await
            }),
            baseline_routes,
            "cold reset consumed a disk fact: {source}"
        );
        assert_eq!(
            seed_fields(&config, &facts, &state.dashboard_catalogs),
            baseline_seed
        );
        assert_eq!(
            surface_fields(&config, &state.dashboard_catalogs),
            baseline_surface
        );
        assert!(!owner_path.exists(), "readback created a credential file");
        assert!(
            peer.receipts.requests.lock().unwrap().is_empty(),
            "cold readback contacted the private picker"
        );
    }
    store.clear();
}
