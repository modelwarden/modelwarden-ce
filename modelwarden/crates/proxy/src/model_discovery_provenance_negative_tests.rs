use super::*;

#[test]
fn private_marked_probe_without_owner_or_stamp_cannot_override_declaration() {
    let mut config = ModelWardenConfig::default_valid();
    config.route.clear();
    config.provider_accounts.clear();
    config.provider_models.clear();
    config.provider_accounts.insert(
        "account".into(),
        serde_json::from_value(json!({
            "api_key":"fixture-key",
            "transports":{"api":{"endpoint":"https://provenance.example.test/v1","format":"openai"}}
        }))
        .unwrap(),
    );
    config.provider_models.insert(
        "model".into(),
        serde_json::from_value(json!({
            "account_ref":"account","transport_ref":"api","model":"fixture-model",
            "context_window":32000,"capabilities":{"reasoning":false}
        }))
        .unwrap(),
    );
    config.route.insert(
        "route".into(),
        vec![
            serde_json::from_value(json!({
                "name":"selected","provider_ref":"model"
            }))
            .unwrap(),
        ],
    );
    let generation = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
    let mut pass = selected_fixture_pass(
        &config,
        generation,
        HashMap::from([(
            "route".into(),
            ProviderObservation::Known(Box::new(ModelLimitConfig {
                context: 64000,
                output: 8192,
                reasoning: Some(true),
                ..Default::default()
            })),
        )]),
    )
    .unwrap();
    let binding = &pass.selected.bindings["route"];
    assert!(matches!(
        &binding.metadata,
        SelectedMetadata::Valid {
            subscription_owner: None,
            ..
        }
    ));
    for record in pass.observations.by_source.values_mut() {
        assert!(record.owner_evidence.get().is_none());
        record.producer_origin = SourceProducerOrigin::PrivateSubscriptionPicker;
    }
    let projected =
        compute_selected_route_limits(&config, &pass.selected, &pass.observations, false).unwrap();
    let provider = config
        .resolve_provider_metadata(&config.route["route"][0])
        .unwrap();
    let catalogs = crate::dashboard_catalog::CatalogStore::default();
    let public = HashMap::new();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    let limit = projected.limits["route"]
        .advertisement(&view, config.proxy.thinking_vocabulary)
        .expect("independent operator declaration survives");
    assert_eq!(limit.context, 32000);
    assert_eq!(limit.output, 0, "unstamped private probe supplied output");
    assert_eq!(limit.reasoning, Some(false));
    let snapshot = projected.snapshots["route"].authorized(&view);
    assert_eq!(
        snapshot.context(),
        Some((32000, PrivateContextOrigin::Declaration))
    );
    assert_eq!(snapshot.output(), None);
    assert!(pass.known_model_facts(&config).is_empty());

    config
        .provider_models
        .get_mut("model")
        .unwrap()
        .context_window = None;
    config
        .provider_models
        .get_mut("model")
        .unwrap()
        .capabilities = None;
    let generation = Arc::new(PreparedProviderCredentials::prepare_sync(&config).unwrap());
    let mut no_declaration = selected_fixture_pass(
        &config,
        generation,
        HashMap::from([(
            "route".into(),
            ProviderObservation::Known(Box::new(ModelLimitConfig {
                context: 64000,
                output: 8192,
                ..Default::default()
            })),
        )]),
    )
    .unwrap();
    for record in no_declaration.observations.by_source.values_mut() {
        assert!(record.owner_evidence.get().is_none());
        record.producer_origin = SourceProducerOrigin::PrivateSubscriptionPicker;
    }
    let projected = compute_selected_route_limits(
        &config,
        &no_declaration.selected,
        &no_declaration.observations,
        false,
    )
    .unwrap();
    let provider = config
        .resolve_provider_metadata(&config.route["route"][0])
        .unwrap();
    let view = catalogs.binding_metadata(&config.provider_security, &provider, &public);
    assert!(
        projected
            .limits
            .get("route")
            .and_then(|limit| limit.advertisement(&view, config.proxy.thinking_vocabulary))
            .is_none()
    );
    let snapshot = projected.snapshots["route"].authorized(&view);
    assert_eq!(snapshot.context(), None);
    assert_eq!(snapshot.output(), None);
    assert!(no_declaration.known_model_facts(&config).is_empty());
}
