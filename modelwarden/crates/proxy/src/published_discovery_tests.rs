//! Real polling/publication followed by readback without a second network poll.
use super::*;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use tower::ServiceExt;

const PASSWORD: &str = "PUBLISHED_DISCOVERY_FIXTURE_PASSWORD";

async fn get_text(router: &Router, path: &str, authorized: bool) -> (StatusCode, String) {
    let mut request = Request::builder().uri(path);
    if authorized {
        request = request.header(
            "authorization",
            format!("Bearer {}", crate::auth::sha256_hex(PASSWORD.as_bytes())),
        );
    }
    let response = tokio::time::timeout(
        WAIT,
        router.clone().oneshot(request.body(Body::empty()).unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status();
    (
        status,
        String::from_utf8(
            to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap(),
    )
}
async fn model_contexts(router: &Router) -> HashMap<String, Value> {
    let (status, body) = get_text(router, "/v1/models", false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["id"].as_str().unwrap().into(),
                entry["context"].clone(),
            )
        })
        .collect()
}
async fn published_router(directory: &Path, peer: &Peer) -> Router {
    save_owner("owner", KEY_A, false).await;
    save_owner("stable", KEY_B, false).await;
    let mut config = oauth_config(directory, peer, "owner");
    config.dashboard.password = PASSWORD.into();
    config.proxy.model_discovery_interval_secs = 86400;
    // These OAuth-publication tests are not about persisted facts: the C5 gate keeps them
    // isolated from facts other tests persist, so every router here still has to probe.
    config.proxy.persist_discovered_facts = false;
    let mut stable = config.route["native"][0].clone();
    stable.name = "stable-provider".into();
    stable.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "stable".into(),
    });
    config.route.insert("stable".into(), vec![stable]);
    config
        .model_aliases
        .insert("owner-alias".into(), "native".into());
    let router = crate::server::build_router(Arc::new(tokio::sync::RwLock::new(config)));
    tokio::time::timeout(WAIT, async {
        loop {
            let contexts = model_contexts(&router).await;
            if contexts["native"] == 64000 && contexts["stable"] == 128000 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    router
}

#[tokio::test]
async fn published_model_limits_revoke_without_another_poll() {
    if isolated_child("published_tests::published_model_limits_revoke_without_another_poll").await {
        return;
    }
    for change in ["delete", "replace", "recreate"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = Peer::new().await;
        let router = published_router(directory.path(), &peer).await;
        mutate_owner("owner", change).await;
        let contexts = model_contexts(&router).await;
        assert_ne!(
            contexts["native"], 64000,
            "{change} left revoked published metadata: {contexts:?}"
        );
        assert_ne!(
            contexts["owner-alias"], 64000,
            "alias retained revoked metadata"
        );
        assert_eq!(contexts["stable"], 128000, "unrelated owner lost metadata");
        assert_eq!(
            peer.receipts.requests.lock().unwrap().len(),
            2,
            "readback triggered another poll"
        );
    }
}

async fn publish_state(state: &crate::server::AppState) {
    let config = state.config.read().await.clone();
    let run = discover_model_limits_scheduled_with_credentials(
        &config,
        state.provider_credentials.snapshot(),
        &discovery_http_client(),
        &mut DiscoveryScheduler::new(),
    )
    .await;
    publish_discovery_run_if_current(
        &state.config,
        &state.provider_credentials,
        &state.discovery,
        run,
        None,
    )
    .await;
}

#[tokio::test]
async fn shared_owners_declarations_busy_reads_and_reset_keep_their_provenance() {
    if isolated_child(
        "published_tests::shared_owners_declarations_busy_reads_and_reset_keep_their_provenance",
    )
    .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = Peer::new().await;
    save_owner("owner", KEY_A, false).await;
    save_owner("stable", KEY_B, false).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    let original = config.route["native"][0].clone();
    let mut stable = original.clone();
    stable.name = "stable".into();
    stable.priority = 2;
    stable.auth = Some(mw_core::types::ProviderAuthConfig::OpenAiOAuth {
        credential_ref: "stable".into(),
    });
    config.route.insert("stable".into(), vec![stable.clone()]);
    config
        .route
        .insert("mixed".into(), vec![original.clone(), stable]);
    let mut upper = original.clone();
    upper.endpoint = format!("{}/Upper/v1", peer.endpoint);
    config.route.insert("upper".into(), vec![upper]);
    config.route.insert("wild-*".into(), vec![original.clone()]);
    config.provider_accounts.insert(
        "declared-account".into(),
        serde_json::from_value(json!({
            "auth":{"type":"openai_oauth","credential_ref":"owner"},
            "transports":{"catalog":{"endpoint":peer.endpoint,"format":"openai"}}
        }))
        .unwrap(),
    );
    config.provider_models.insert(
        "declared-model".into(),
        serde_json::from_value(json!({
            "account_ref":"declared-account","transport_ref":"catalog","model":"fixture-model",
            "context_window":32000,"capabilities":{"input":{"image":true},"output":{}}
        }))
        .unwrap(),
    );
    config.route.insert(
        "declared".into(),
        vec![
            serde_json::from_value(json!({"name":"declared","provider_ref":"declared-model"}))
                .unwrap(),
        ],
    );
    // These OAuth-publication tests are not about persisted facts: the C5 gate keeps them
    // isolated from facts other tests persist, so `reset` below still starts from nothing.
    config.proxy.persist_discovered_facts = false;
    let state = crate::server::test_state(config);
    publish_state(&state).await;
    let config = state.config.read().await.clone();
    let before = state
        .discovery
        .current(&config, &state.provider_credentials);
    assert_eq!(before.limits["native"].context, 64000);
    assert_eq!(
        before.limits["upper"].context, 128000,
        "same owner with a second source must coalesce guards"
    );
    assert_eq!(before.limits["mixed"].context, 64000);
    assert_eq!(before.limits["declared"].context, 32000);
    let observed = crate::provider_auth::observe_openai_oauth_credential(
        &discovery_http_client(),
        "owner",
        false,
        0,
    )
    .await
    .unwrap();
    let busy = crate::provider_auth::lock_oauth_generations(&[observed.generation]).unwrap();
    let during = state
        .discovery
        .current(&config, &state.provider_credentials);
    assert!(!during.limits.contains_key("native"));
    assert_eq!(during.limits["stable"].context, 128000);
    assert_eq!(
        during.snapshots["native"][0].observation_status,
        DiscoveryObservationStatus::Failed,
        "busy credentials must not be labelled rejected"
    );
    drop(busy);
    assert_eq!(
        state
            .discovery
            .current(&config, &state.provider_credentials)
            .limits["native"]
            .context,
        64000,
        "busy owner must not permanently discard valid evidence"
    );
    delete_openai_oauth_credential("owner").await.unwrap();
    let after = state
        .discovery
        .current(&config, &state.provider_credentials);
    for route in ["native", "upper", "wild-*", "mixed"] {
        assert!(!after.limits.contains_key(route), "{route}");
    }
    assert_eq!(after.limits["stable"].context, 128000);
    assert_eq!(after.limits["declared"].context, 32000);
    assert_eq!(
        after.snapshots["declared"][0].observation_status,
        DiscoveryObservationStatus::AuthFailed,
        "declared fallback must not claim a Known probe"
    );
    assert_eq!(
        after.snapshots["declared"][0].numeric_limits["context"],
        32000
    );
    assert_eq!(after.snapshots["mixed"].len(), 1);
    assert_eq!(
        after.snapshots["mixed"][0].observation_status,
        DiscoveryObservationStatus::AuthFailed
    );
    let requests = peer.receipts.requests.lock().unwrap().len();
    state
        .discovery
        .reset(&config, &state.model_discovered_limits);
    let reset = state
        .discovery
        .current(&config, &state.provider_credentials);
    assert!(reset.snapshots.is_empty());
    assert_eq!(reset.limits["declared"].context, 32000);
    assert!(
        !reset.limits.contains_key("stable"),
        "reset must clear probe provenance even with identical config"
    );
    assert_eq!(requests, peer.receipts.requests.lock().unwrap().len());
    save_owner("owner", KEY_B, false).await;
    publish_state(&state).await;
    let recovered = state
        .discovery
        .current(&config, &state.provider_credentials);
    assert_eq!(recovered.limits["native"].context, 128000);
    assert_eq!(
        recovered.snapshots["native"][0].observation_status,
        DiscoveryObservationStatus::Known
    );
}

#[tokio::test]
async fn published_static_generation_and_config_changes_need_fresh_evidence() {
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = Peer::new().await;
    let path = source(directory.path()).await;
    let initial = config(directory.path(), &peer.endpoint, &path);
    let state = crate::server::test_state(initial);
    publish_state(&state).await;
    let initial = state.config.read().await.clone();
    assert_eq!(
        state
            .discovery
            .current(&initial, &state.provider_credentials)
            .limits["native"]
            .context,
        64000
    );
    write_sensitive_file_async(&path, KEY_B.as_bytes())
        .await
        .unwrap();
    let next = PreparedProviderCredentials::prepare(&initial)
        .await
        .unwrap();
    {
        let _config = state.config.write().await;
        state.provider_credentials.apply(next);
    }
    assert!(
        state
            .discovery
            .current(&initial, &state.provider_credentials)
            .limits
            .is_empty()
    );
    publish_state(&state).await;
    assert_eq!(
        state
            .discovery
            .current(&initial, &state.provider_credentials)
            .limits["native"]
            .context,
        128000
    );
    let mut changed = initial.clone();
    changed.route.get_mut("native").unwrap()[0].endpoint = format!("{}/changed", peer.endpoint);
    assert!(
        state
            .discovery
            .snapshots_for_config(&changed, &initial, &state.provider_credentials)
            .is_empty(),
        "a renderer must not join discovery to a different route configuration"
    );
    assert!(
        !state
            .discovery
            .snapshots_for_config(&initial, &initial, &state.provider_credentials)
            .is_empty()
    );
    let read = state
        .discovery
        .current(&changed, &state.provider_credentials);
    assert!(read.limits.is_empty());
    assert!(read.snapshots.is_empty());
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
}
