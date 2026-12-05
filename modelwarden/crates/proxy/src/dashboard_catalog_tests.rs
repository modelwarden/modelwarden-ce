//! Native catalog authority and model-advertisement regressions.
use super::*;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use tower::ServiceExt;

const ADMIN_PASSWORD: &str = "DASHBOARD_CATALOG_TEST_PASSWORD";

async fn subscription_catalog(
    State(receipts): State<Receipts>,
    headers: HeaderMap,
) -> (StatusCode, HeaderMap, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    receipts
        .requests
        .lock()
        .unwrap()
        .push(("subscription".into(), auth.clone()));
    let response_status = receipts.status.load(Ordering::SeqCst);
    let challenge = receipts.challenge.load(Ordering::SeqCst);
    if receipts.hold_next.swap(false, Ordering::SeqCst) {
        receipts.entered.notify_one();
        receipts.release.notified().await;
    }
    let (id, context) = if auth == format!("Bearer {KEY_A}") {
        ("catalog-owner-a", 64000)
    } else {
        assert_eq!(auth, format!("Bearer {KEY_B}"));
        ("catalog-owner-b", 128000)
    };
    (
        StatusCode::from_u16(response_status).unwrap(),
        if challenge {
            HeaderMap::from_iter([(
                "cf-mitigated".parse().unwrap(),
                "challenge".parse().unwrap(),
            )])
        } else {
            HeaderMap::new()
        },
        Json(json!({"models":[
            {"slug":id,"visibility":"list","context_window":context},
            {"slug":"fixture-model","visibility":"list","context_window":context}
        ]})),
    )
}

async fn subscription_peer() -> Peer {
    let receipts = Receipts::default();
    receipts.status.store(200, Ordering::SeqCst);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/backend-api/codex/models", get(subscription_catalog))
        .with_state(receipts.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Peer {
        endpoint,
        receipts,
        task,
    }
}

fn native_catalog_router(directory: &Path, peer: &Peer) -> crate::server::RouterBuildResult {
    let mut config = oauth_config(directory, peer, "owner");
    config.route.clear();
    config.api_key = "fixture-native-catalog-client".into();
    config.dashboard.password = ADMIN_PASSWORD.into();
    config.proxy.model_discovery_interval_secs = 86400;
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let built = crate::server::build_router_with_result(Arc::new(tokio::sync::RwLock::new(config)));
    assert!(built.operator_auth_ready && built.client_key_ready);
    built
}

fn catalog_state(config: ModelWardenConfig, directory: &Path) -> crate::server::AppState {
    crate::server::config_write_state(
        Arc::new(tokio::sync::RwLock::new(config)),
        directory.join("config.json"),
    )
}

fn catalog_callback(
    state: &crate::server::AppState,
) -> crate::dashboard_catalog::ProviderChatGptCatalogFn {
    state
        .dashboard_catalogs
        .callback(state.config.clone(), state.component_logger.clone())
}

async fn request(
    router: &Router,
    path: &str,
    body: Option<Value>,
    authorized: bool,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("host", "127.0.0.1");
    if authorized {
        request = request.header(
            "authorization",
            format!(
                "Bearer {}",
                crate::auth::sha256_hex(ADMIN_PASSWORD.as_bytes())
            ),
        );
    }
    let request = request
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(serde_json::to_vec(&b).unwrap())))
        .unwrap();
    let response = tokio::time::timeout(WAIT * 2, router.clone().oneshot(request))
        .await
        .unwrap()
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"body":String::from_utf8_lossy(&bytes)}));
    (status, body)
}

async fn assert_provider_health_requires_operator(router: &Router) {
    let (status, _) = request(
        router,
        "/admin/api/v1/providers/health/refresh",
        Some(json!({})),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(router, "/admin/api/v1/providers/health", None, true).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn manual_refresh_bypasses_only_the_selected_catalog_window() {
    if isolated_child("dashboard_tests::manual_refresh_bypasses_only_the_selected_catalog_window")
        .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    save_owner("other", KEY_B, true).await;
    let built = native_catalog_router(directory.path(), &peer);
    let callback = catalog_callback(&built.state);
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let refresh = |owner: &str, force: Option<bool>| {
        callback(
            endpoint.clone(),
            owner.to_owned(),
            force.unwrap_or_default(),
        )
    };
    let mut live_sent = std::time::Instant::now();
    for (force, source, count) in [
        (None, "live", 1),
        (Some(false), "window", 1),
        (Some(true), "live", 2),
        (None, "window", 2),
        (Some(true), "live", 3),
    ] {
        let sent = std::time::Instant::now();
        let result = refresh("owner", force).await.unwrap();
        assert_eq!(result.source, source, "{force:?}: {result:?}");
        if source == "live" {
            live_sent = sent;
        }
        // The answer's age cannot exceed the age of the fetch that produced it.
        let age = result.cache_age_sec.unwrap();
        assert!(
            age as f64 <= live_sent.elapsed().as_secs_f64(),
            "{force:?}: {result:?}"
        );
        assert!(result.models.iter().any(|model| model == "catalog-owner-a"));
        assert_eq!(peer.receipts.requests.lock().unwrap().len(), count);
    }
    let other = refresh("other", Some(true)).await.unwrap();
    assert!(other.models.iter().any(|model| model == "catalog-owner-b"));
    assert_eq!(refresh("owner", None).await.unwrap().source, "window");
    assert_provider_health_requires_operator(&built.router).await;
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 4);

    peer.receipts.status.store(503, Ordering::SeqCst);
    let fallback = refresh("owner", Some(true)).await.unwrap();
    assert_eq!(fallback.source, "cached");
    assert!(
        fallback
            .models
            .iter()
            .any(|model| model == "catalog-owner-a")
    );
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 5);
    peer.receipts.status.store(403, Ordering::SeqCst);
    let denied = refresh("owner", Some(true)).await.unwrap_err();
    assert!(denied.authentication_required);
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 6);
    peer.receipts.status.store(200, Ordering::SeqCst);
    let recovery = refresh("owner", None).await.unwrap();
    assert_eq!(recovery.source, "live");
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 7);
}

#[tokio::test]
async fn forced_catalog_refresh_preserves_age_expiry_and_held_response_guards() {
    if isolated_child(
        "dashboard_tests::forced_catalog_refresh_preserves_age_expiry_and_held_response_guards",
    )
    .await
    {
        return;
    }
    use crate::dashboard_catalog::CatalogStore;
    use std::time::Instant;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = catalog_state(config, directory.path());
    let clock = Arc::new(Mutex::new(Instant::now()));
    let store = Arc::new(CatalogStore::with_clock({
        let clock = clock.clone();
        Arc::new(move || *clock.lock().unwrap())
    }));
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let lookup = |force| callback(endpoint.clone(), "owner".into(), force);
    assert_eq!(lookup(false).await.unwrap().source, "live");
    *clock.lock().unwrap() += Duration::from_secs(125);
    let window = lookup(false).await.unwrap();
    assert_eq!(window.source, "window");
    assert_eq!(window.cache_age_sec, Some(125));
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 1);
    let live = lookup(true).await.unwrap();
    assert_eq!(live.source, "live");
    assert_eq!(live.cache_age_sec, Some(0));
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 2);
    *clock.lock().unwrap() += Duration::from_secs(62);
    peer.receipts.status.store(503, Ordering::SeqCst);
    let fallback = lookup(true).await.unwrap();
    assert_eq!(fallback.source, "cached");
    assert_eq!(fallback.cache_age_sec, Some(62));
    *clock.lock().unwrap() += Duration::from_secs(1);
    let window = lookup(false).await.unwrap();
    assert_eq!(window.source, "window");
    assert_eq!(window.cache_age_sec, Some(63));
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 3);
    *clock.lock().unwrap() += Duration::from_secs(86401);
    assert!(lookup(true).await.unwrap_err().cache_expired);
    peer.receipts.status.store(200, Ordering::SeqCst);
    assert_eq!(lookup(true).await.unwrap().source, "live");

    peer.receipts.hold_next.store(true, Ordering::SeqCst);
    let held = tokio::spawn(lookup(true));
    tokio::time::timeout(WAIT, peer.receipts.entered.notified())
        .await
        .unwrap();
    peer.receipts.challenge.store(true, Ordering::SeqCst);
    let blocked = lookup(true).await.unwrap_err();
    assert!(blocked.blocked);
    assert!(!blocked.authentication_required);
    peer.receipts.release.notify_one();
    assert!(
        tokio::time::timeout(WAIT, held)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .superseded
    );
    peer.receipts.challenge.store(false, Ordering::SeqCst);
    assert_eq!(lookup(false).await.unwrap().source, "live");
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 8);
}

#[tokio::test]
async fn catalog_window_rechecks_owner_and_health_requires_operator_access() {
    if isolated_child(
        "dashboard_tests::catalog_window_rechecks_owner_and_health_requires_operator_access",
    )
    .await
    {
        return;
    }
    for change in ["replace", "delete"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = subscription_peer().await;
        save_owner("owner", KEY_A, true).await;
        let built = native_catalog_router(directory.path(), &peer);
        let callback = catalog_callback(&built.state);
        let endpoint = format!("{}/backend-api", peer.endpoint);
        let probe = || callback(endpoint.clone(), "owner".into(), false);
        let first = probe().await.unwrap();
        assert_eq!(first.source, "live");
        assert!(first.models.iter().any(|model| model == "catalog-owner-a"));
        assert_provider_health_requires_operator(&built.router).await;
        assert_eq!(probe().await.unwrap().source, "window");
        assert_eq!(peer.receipts.requests.lock().unwrap().len(), 1);
        if change == "replace" {
            save_owner("owner", KEY_B, true).await;
            let result = probe().await.unwrap();
            assert!(
                !result.models.iter().any(|model| model == "catalog-owner-a"),
                "replacement served revoked window: {result:?}"
            );
            assert_eq!(result.source, "live");
            assert!(result.models.iter().any(|model| model == "catalog-owner-b"));
        } else {
            assert!(delete_openai_oauth_credential("owner").await.unwrap());
            // The typed error cannot carry the rejected owner's models.
            assert!(probe().await.unwrap_err().authentication_required);
        }
    }
}

#[tokio::test]
async fn challenge_reports_blocked_without_reauthentication_bundled_success_or_cached_metadata() {
    if isolated_child("dashboard_tests::challenge_reports_blocked_without_reauthentication_bundled_success_or_cached_metadata").await { return; }
    use crate::dashboard_catalog::CatalogStore;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let built = native_catalog_router(directory.path(), &peer);
    let config = &built.config;
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let callback = catalog_callback(&built.state);
    peer.receipts.challenge.store(true, Ordering::SeqCst);
    peer.receipts.status.store(401, Ordering::SeqCst);
    let response = callback(endpoint, "owner".into(), false).await.unwrap_err();
    assert!(response.blocked, "{response:?}");
    assert!(!response.authentication_required);
    assert!(response.message.contains("challenge"));

    assert_eq!(
        peer.receipts.requests.lock().unwrap().len(),
        1,
        "challenge must not cause a token refresh retry"
    );
    peer.receipts.challenge.store(false, Ordering::SeqCst);
    peer.receipts.status.store(200, Ordering::SeqCst);
    let state = catalog_state(config.read().await.clone(), directory.path());
    let now = Arc::new(Mutex::new(std::time::Instant::now()));
    let clock = now.clone();
    let store = Arc::new(CatalogStore::with_clock(Arc::new(move || {
        *clock.lock().unwrap()
    })));
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    let endpoint = format!("{}/backend-api", peer.endpoint);
    assert_eq!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
    *now.lock().unwrap() += Duration::from_secs(3601);
    peer.receipts.challenge.store(true, Ordering::SeqCst);
    let blocked = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap_err();
    assert!(blocked.blocked);
    assert!(!blocked.authentication_required);
    let provider=serde_json::from_value(json!({"endpoint":endpoint,"format":"openai_responses","model":"fixture-model","auth":{"type":"openai_oauth","credential_ref":"owner"}})).unwrap();
    assert!(
        store
            .metadata(&config.read().await.provider_security, &provider)
            .is_none()
    );
    peer.receipts.challenge.store(false, Ordering::SeqCst);
    peer.receipts.status.store(503, Ordering::SeqCst);
    assert!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .is_err(),
        "a later transient failure must not recover the rejected entry"
    );
    peer.receipts.status.store(200, Ordering::SeqCst);
    assert_eq!(
        callback(endpoint, "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
}

#[tokio::test]
async fn held_catalog_cannot_repopulate_after_owner_or_trust_change() {
    if isolated_child("dashboard_tests::held_catalog_cannot_repopulate_after_owner_or_trust_change")
        .await
    {
        return;
    }
    for change in ["replace", "delete", "trust"] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = subscription_peer().await;
        save_owner("owner", KEY_A, true).await;
        let built = native_catalog_router(directory.path(), &peer);
        let callback = catalog_callback(&built.state);
        let endpoint = format!("{}/backend-api", peer.endpoint);
        peer.receipts.hold_next.store(true, Ordering::SeqCst);
        let held = tokio::spawn(callback(endpoint.clone(), "owner".into(), false));
        tokio::time::timeout(WAIT, peer.receipts.entered.notified())
            .await
            .unwrap();
        match change {
            "replace" => save_owner("owner", KEY_B, true).await,
            "delete" => {
                delete_openai_oauth_credential("owner").await.unwrap();
            }
            "trust" => built
                .config
                .write()
                .await
                .provider_security
                .chatgpt_trusted_proxy_origins
                .clear(),
            _ => unreachable!(),
        }
        peer.receipts.release.notify_one();
        let result = tokio::time::timeout(WAIT, held)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            result.superseded,
            "{change} published held old catalog: {result:?}"
        );
        if change == "replace" {
            let fresh = callback(endpoint, "owner".into(), false).await.unwrap();
            assert_eq!(fresh.source, "live", "old request repopulated cache");
            assert!(fresh.models.iter().any(|model| model == "catalog-owner-b"));
        }
    }
}

#[tokio::test]
async fn mounted_catalog_metadata_is_scoped_and_disappears_when_owner_is_revoked() {
    if isolated_child(
        "dashboard_tests::mounted_catalog_metadata_is_scoped_and_disappears_when_owner_is_revoked",
    )
    .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    save_owner("other", KEY_B, true).await;
    let built = native_catalog_router(directory.path(), &peer);
    let config = &built.config;
    let router = &built.router;
    let callback = catalog_callback(&built.state);
    let endpoint = format!("{}/backend-api", peer.endpoint);
    assert_eq!(
        callback(endpoint, "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
    {
        let mut config = config.write().await;
        for (route, owner) in [
            ("owner-route", Some("owner")),
            ("other-route", Some("other")),
            ("plain-route", None),
        ] {
            let provider = serde_json::from_value(json!({"name":"same", "model":"fixture-model",
                "endpoint":format!("{}/backend-api",peer.endpoint),"format":"openai_responses",
                "auth":owner.map(|owner|json!({"type":"openai_oauth","credential_ref":owner}))
            }))
            .unwrap();
            config.route.insert(route.into(), vec![provider]);
        }
    }
    let (_, models) = request(router, "/v1/models", None, false).await;
    for entry in models["data"].as_array().unwrap() {
        if entry["id"] == "owner-route" {
            assert_eq!(entry["context"], 64000);
        } else {
            assert_ne!(
                entry["context"], 64000,
                "catalog metadata crossed credential ownership: {entry}"
            );
        }
    }
    delete_openai_oauth_credential("owner").await.unwrap();
    let (_, models) = request(router, "/v1/models", None, false).await;
    assert!(
        models["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["context"] != 64000),
        "revoked catalog remained advertised: {models}"
    );
}

#[tokio::test]
async fn catalog_fallback_age_rejection_and_recovery_preserve_authority() {
    if isolated_child(
        "dashboard_tests::catalog_fallback_age_rejection_and_recovery_preserve_authority",
    )
    .await
    {
        return;
    }
    use crate::dashboard_catalog::CatalogStore;
    use std::time::Instant;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = catalog_state(config, directory.path());
    let clock = Arc::new(Mutex::new(Instant::now()));
    let store = Arc::new(CatalogStore::with_clock({
        let clock = clock.clone();
        Arc::new(move || *clock.lock().unwrap())
    }));
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let provider: mw_core::config::ProviderConfig = serde_json::from_value(json!({
        "endpoint":endpoint,"format":"openai_responses","model":"fixture-model",
        "auth":{"type":"openai_oauth","credential_ref":"owner"}
    }))
    .unwrap();
    let security = state.config.read().await.provider_security.clone();
    assert_eq!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
    assert_eq!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap()
            .source,
        "window"
    );
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), 1);
    *clock.lock().unwrap() += Duration::from_secs(3601);
    peer.receipts.status.store(503, Ordering::SeqCst);
    let fallback = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap();
    assert_eq!(fallback.source, "cached");
    assert_eq!(fallback.cache_age_sec, Some(3601));
    assert_eq!(store.metadata(&security, &provider).unwrap().context, 64000);
    assert!(store.allows_subscription_fallback(&security, &provider));
    *clock.lock().unwrap() += Duration::from_secs(86400);
    let expired = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap_err();
    assert!(expired.cache_expired);
    assert!(!expired.authentication_required);
    assert!(store.metadata(&security, &provider).is_none());
    assert!(
        store.allows_subscription_fallback(&security, &provider),
        "transient catalog expiry keeps the conservative route floor"
    );
    peer.receipts.status.store(200, Ordering::SeqCst);
    assert_eq!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
    *clock.lock().unwrap() += Duration::from_secs(3601);
    peer.receipts.status.store(403, Ordering::SeqCst);
    let denied = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap_err();
    assert!(denied.authentication_required);
    assert_eq!(denied.status_code, Some(403));
    assert!(store.metadata(&security, &provider).is_none());
    assert!(
        !store.allows_subscription_fallback(&security, &provider),
        "authentication denial must not look like cold discovery"
    );
    peer.receipts.status.store(503, Ordering::SeqCst);
    let absent = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap_err();
    assert!(!absent.cache_expired, "denied catalog must be evicted");
    peer.receipts.status.store(200, Ordering::SeqCst);
    assert_eq!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap()
            .source,
        "live"
    );
    save_owner("owner", KEY_B, true).await;
    peer.receipts.status.store(503, Ordering::SeqCst);
    assert!(
        callback(endpoint.clone(), "owner".into(), false)
            .await
            .is_err(),
        "old owner cannot supply fallback"
    );
    assert!(store.metadata(&security, &provider).is_none());
    peer.receipts.status.store(200, Ordering::SeqCst);
    let recovered = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap();
    assert_eq!(recovered.source, "live");
    assert!(store.allows_subscription_fallback(&security, &provider));
    assert!(recovered.models.contains(&"catalog-owner-b".into()));
    assert_eq!(
        store.metadata(&security, &provider).unwrap().context,
        128000
    );
    assert!(state.model_discovered_limits.read().unwrap().is_empty());
}

async fn admitted_catalog_context(state: &crate::server::AppState, route: &str) -> Option<u64> {
    match crate::route::resolve_single_route(state, route).await {
        crate::route::SingleRouteResolution::Admitted(binding) => binding.entry().context_window,
        other => panic!("expected admitted catalog binding for {route}, got {other:?}"),
    }
}

#[tokio::test]
async fn route_resolution_and_aliases_use_only_their_catalog_owner() {
    if isolated_child("dashboard_tests::route_resolution_and_aliases_use_only_their_catalog_owner")
        .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    save_owner("other", KEY_B, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    config.route.clear();
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let provider = |name: &str, owner: &str| -> mw_core::config::ProviderConfig {
        serde_json::from_value(json!({"name":name, "endpoint":endpoint,"format":"openai_responses","model":"fixture-model",
            "auth":{"type":"openai_oauth","credential_ref":owner}})).unwrap()
    };
    let a = provider("a", "owner");
    let b = provider("b", "other");
    config.route.insert("a-route".into(), vec![a.clone()]);
    config.route.insert("b-route".into(), vec![b.clone()]);
    config
        .route
        .insert("both".into(), vec![b.clone(), a.clone()]);
    let mut plain = a.clone();
    plain.name = "plain".into();
    plain.auth = None;
    config.route.insert("plain".into(), vec![plain]);
    let mut none = a.clone();
    none.name = "none".into();
    none.auth_style = Some(mw_core::config::ProviderAuthStyle::None);
    config.route.insert("none".into(), vec![none]);
    let mut declared = a.clone();
    declared.name = "declared".into();
    declared.context_window = Some(32000);
    config.route.insert("declared".into(), vec![declared]);
    config
        .model_aliases
        .insert("owner-alias".into(), "a-route".into());
    let state = catalog_state(config, directory.path());
    let callback = state
        .dashboard_catalogs
        .callback(state.config.clone(), state.component_logger.clone());
    callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap();
    callback(endpoint.clone(), "other".into(), false)
        .await
        .unwrap();
    for (route, context) in [
        ("a-route", Some(64000)),
        ("b-route", Some(128000)),
        ("both", Some(128000)),
        ("owner-alias", Some(64000)),
        ("plain", None),
        ("none", None),
        ("declared", Some(32000)),
    ] {
        assert_eq!(
            admitted_catalog_context(&state, route).await,
            context,
            "{route}"
        );
    }
    let Json(list) = crate::handlers::admin::list_models(State(state.clone())).await;
    let contexts: std::collections::HashMap<_, _> = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["id"].as_str().unwrap(), e["context"].as_u64()))
        .collect();
    assert_eq!(contexts["a-route"], Some(64000));
    assert_eq!(contexts["b-route"], Some(128000));
    assert_eq!(
        contexts["both"],
        Some(128000),
        "Free advertisement uses the first binding's owner, without aggregating later owners"
    );
    assert_eq!(contexts["owner-alias"], Some(64000));
    let security = state.config.read().await.provider_security.clone();
    let mut wrong = a.clone();
    wrong.endpoint = format!("{}/elsewhere", peer.endpoint);
    assert!(
        state
            .dashboard_catalogs
            .metadata(&security, &wrong)
            .is_none()
    );
    wrong = a.clone();
    wrong.format = mw_core::types::ProviderFormat::OpenAI;
    assert!(
        state
            .dashboard_catalogs
            .metadata(&security, &wrong)
            .is_none()
    );
    delete_openai_oauth_credential("owner").await.unwrap();
    assert_eq!(admitted_catalog_context(&state, "a-route").await, None);
    assert_eq!(
        admitted_catalog_context(&state, "b-route").await,
        Some(128000)
    );
    state
        .config
        .write()
        .await
        .provider_security
        .chatgpt_trusted_proxy_origins
        .clear();
    assert_eq!(admitted_catalog_context(&state, "b-route").await, None);
    assert!(state.model_discovered_limits.read().unwrap().is_empty());
}

#[tokio::test]
async fn held_success_cannot_restore_catalog_after_newer_access_denial() {
    if isolated_child(
        "dashboard_tests::held_success_cannot_restore_catalog_after_newer_access_denial",
    )
    .await
    {
        return;
    }
    use crate::dashboard_catalog::CatalogStore;
    use std::time::Instant;
    for (status, recover_first, blocked) in [
        (403, false, false),
        (403, true, false),
        (503, false, false),
        (403, false, true),
        (403, true, true),
        (200, false, true),
        (200, true, true),
    ] {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let peer = subscription_peer().await;
        save_owner("owner", KEY_A, true).await;
        let mut config = oauth_config(directory.path(), &peer, "owner");
        config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
        let state = catalog_state(config, directory.path());
        let clock = Arc::new(Mutex::new(Instant::now()));
        let store = Arc::new(CatalogStore::with_clock({
            let clock = clock.clone();
            Arc::new(move || *clock.lock().unwrap())
        }));
        let callback = store.callback(state.config.clone(), state.component_logger.clone());
        let endpoint = format!("{}/backend-api", peer.endpoint);
        // The transient case starts cold: another request's temporary failure
        // must not invalidate a still-pending successful first discovery.
        if status != 503 || blocked {
            assert_eq!(
                callback(endpoint.clone(), "owner".into(), false)
                    .await
                    .unwrap()
                    .source,
                "live"
            );
            *clock.lock().unwrap() += Duration::from_secs(3601);
        }
        peer.receipts.hold_next.store(true, Ordering::SeqCst);
        let held = tokio::spawn({
            let callback = callback.clone();
            let endpoint = endpoint.clone();
            async move { callback(endpoint, "owner".into(), false).await }
        });
        tokio::time::timeout(WAIT, peer.receipts.entered.notified())
            .await
            .unwrap();
        peer.receipts.status.store(status, Ordering::SeqCst);
        peer.receipts.challenge.store(blocked, Ordering::SeqCst);
        let rejected = callback(endpoint.clone(), "owner".into(), false)
            .await
            .unwrap_err();
        assert_eq!(rejected.authentication_required, status == 403 && !blocked);
        assert_eq!(rejected.blocked, blocked);
        peer.receipts.challenge.store(false, Ordering::SeqCst);
        if recover_first {
            peer.receipts.status.store(200, Ordering::SeqCst);
            assert_eq!(
                callback(endpoint.clone(), "owner".into(), false)
                    .await
                    .unwrap()
                    .source,
                "live"
            );
        }
        peer.receipts.release.notify_one();
        let result = tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
        if status == 503 {
            assert_eq!(
                result.unwrap().source,
                "live",
                "temporary failure invalidated another successful request"
            );
        } else {
            assert!(
                result.as_ref().is_err_and(|error| error.superseded),
                "held success restored a rejected catalog: {result:?}"
            );
        }
        if recover_first || status == 503 {
            let before = peer.receipts.requests.lock().unwrap().len();
            assert_eq!(
                callback(endpoint.clone(), "owner".into(), false)
                    .await
                    .unwrap()
                    .source,
                "window"
            );
            assert_eq!(
                peer.receipts.requests.lock().unwrap().len(),
                before,
                "stale response damaged the newer cache"
            );
        } else {
            peer.receipts.status.store(503, Ordering::SeqCst);
            assert!(
                callback(endpoint.clone(), "owner".into(), false)
                    .await
                    .is_err(),
                "rejected cache returned as transient fallback"
            );
            peer.receipts.status.store(200, Ordering::SeqCst);
            assert_eq!(
                callback(endpoint, "owner".into(), false)
                    .await
                    .unwrap()
                    .source,
                "live"
            );
        }
    }
}

fn authority_provider(endpoint: &str, reference: &str) -> mw_core::config::ProviderConfig {
    serde_json::from_value(json!({"name":"same","model":"fixture-model","endpoint":endpoint,"format":"openai_responses","auth":{"type":"openai_oauth","credential_ref":reference}})).unwrap()
}

#[test]
fn cold_removal_new_endpoint_saturation_and_public_only_never_create_authority() {
    use crate::dashboard_catalog::{
        BindingCatalogMetadata, CatalogStore, OwnerDenial, SubscriptionFallbackDecision,
    };
    let mut config = ModelWardenConfig::default_valid();
    config.provider_security.chatgpt_trusted_proxy_origins = vec![
        "https://catalog.example.test".into(),
        "https://another.example.test".into(),
    ];
    let security = &config.provider_security;
    let store = CatalogStore::default();
    let owner = authority_provider("https://catalog.example.test/backend-api", "cold-owner");
    let mut next_endpoint = owner.clone();
    next_endpoint.endpoint = "https://another.example.test/backend-api".into();
    let unrelated = authority_provider("https://catalog.example.test/backend-api", "other-owner");
    assert!(store.allows_subscription_fallback(security, &owner));
    assert!(store.allows_subscription_fallback(security, &unrelated));
    store.remove_credential("cold-owner");
    assert!(!store.allows_subscription_fallback(security, &owner));
    assert!(!store.allows_subscription_fallback(security, &next_endpoint));
    assert!(store.allows_subscription_fallback(security, &unrelated));
    for index in 0..4095 {
        store.remove_credential(&format!("bounded-removal-{index}"));
    }
    assert_eq!(store.removal_state_for_test(), (4096, false));
    store.remove_credential("over-bound");
    assert_eq!(store.removal_state_for_test(), (4096, true));
    let public = HashMap::from([(
        "fixture-model".into(),
        mw_core::config::ModelLimitConfig {
            context: 32000,
            ..Default::default()
        },
    )]);
    let view = store.binding_metadata(security, &owner, &public);
    assert_eq!(
        view.fallback_for(&owner),
        SubscriptionFallbackDecision::Denied(OwnerDenial::Revoked)
    );
    assert_eq!(view.public_limits()["fixture-model"].context, 32000);
    let unknown = store.binding_metadata(security, &unrelated, &public);
    assert_eq!(
        unknown.fallback_for(&unrelated),
        SubscriptionFallbackDecision::Denied(OwnerDenial::SaturatedUnproven)
    );
    let independent = BindingCatalogMetadata::public_only(&public);
    assert!(independent.owner_limit_for(&owner).is_none());
    assert!(!independent.allows_synthetic_for_provider(&owner));
    assert_eq!(independent.public_limits()["fixture-model"].context, 32000);
    let visible = format!("{view:?} {independent:?}");
    assert!(!visible.contains("cold-owner"));
    assert!(!visible.contains("catalog.example.test"));
}

#[tokio::test]
async fn real_owner_evidence_rejection_and_new_guarded_success_are_ordered() {
    if isolated_child(
        "dashboard_tests::real_owner_evidence_rejection_and_new_guarded_success_are_ordered",
    )
    .await
    {
        return;
    }
    use crate::dashboard_catalog::CatalogStore;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = catalog_state(config, directory.path());
    let store = Arc::new(CatalogStore::default());
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let provider = authority_provider(&endpoint, "owner");
    let security = state.config.read().await.provider_security.clone();
    let public = HashMap::new();
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_none()
    );
    callback(endpoint.clone(), "owner".into(), true)
        .await
        .unwrap();
    let old = store
        .current_evidence_for_test(&security, &provider)
        .unwrap();
    assert!(
        store
            .binding_metadata(&security, &provider, &public)
            .authorizes_live_probe(&old)
    );
    let observed = crate::provider_auth::observe_openai_oauth_credential(
        &reqwest::Client::new(),
        "owner",
        false,
        0,
    )
    .await
    .unwrap();
    {
        let held = crate::provider_auth::lock_oauth_generations(std::slice::from_ref(
            &observed.generation,
        ))
        .unwrap();
        assert!(
            store
                .current_evidence_for_test(&security, &provider)
                .is_none()
        );
        drop(held);
    }
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_some()
    );
    let mut wrong_model = provider.clone();
    wrong_model.model = "not-in-guarded-catalog".into();
    assert!(
        store
            .current_evidence_for_test(&security, &wrong_model)
            .is_none()
    );
    let foreign = authority_provider(&endpoint, "foreign-owner");
    assert!(
        store
            .current_evidence_for_test(&security, &foreign)
            .is_none()
    );
    assert!(
        !store
            .binding_metadata(&security, &foreign, &public)
            .authorizes_live_probe(&old)
    );
    // Challenge rejection changes the slot epoch without changing the OAuth generation.
    peer.receipts.challenge.store(true, Ordering::SeqCst);
    assert!(
        callback(endpoint.clone(), "owner".into(), true)
            .await
            .is_err()
    );
    assert!(
        !store
            .binding_metadata(&security, &provider, &public)
            .authorizes_live_probe(&old)
    );
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_none()
    );
    assert!(!store.allows_subscription_fallback(&security, &provider));
    peer.receipts.challenge.store(false, Ordering::SeqCst);
    callback(endpoint.clone(), "owner".into(), true)
        .await
        .unwrap();
    let fresh = store
        .current_evidence_for_test(&security, &provider)
        .unwrap();
    let view = store.binding_metadata(&security, &provider, &public);
    assert!(view.authorizes_live_probe(&fresh));
    assert!(!view.authorizes_live_probe(&old));
    assert_eq!(view.owner_limit_for(&provider).unwrap().context, 64000);
    drop(view);
    // A held pre-removal response cannot recover either the old epoch or OAuth generation.
    peer.receipts.hold_next.store(true, Ordering::SeqCst);
    let held_callback = callback.clone();
    let held_endpoint = endpoint.clone();
    let held =
        tokio::spawn(async move { held_callback(held_endpoint, "owner".into(), true).await });
    tokio::time::timeout(WAIT, peer.receipts.entered.notified())
        .await
        .unwrap();
    let removed_store = store.clone();
    assert!(
        crate::provider_auth::delete_openai_oauth_credential_with_invalidation(
            "owner",
            Box::new(move || removed_store.remove_credential("owner"))
        )
        .await
        .unwrap()
    );
    assert_eq!(store.removal_state_for_test(), (1, false));
    assert!(!store.allows_subscription_fallback(&security, &provider));
    peer.receipts.release.notify_one();
    assert!(
        tokio::time::timeout(WAIT, held)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(
        !store
            .binding_metadata(&security, &provider, &public)
            .authorizes_live_probe(&fresh)
    );
    save_owner("owner", KEY_A, true).await;
    callback(endpoint.clone(), "owner".into(), true)
        .await
        .unwrap();
    let recovered = store
        .current_evidence_for_test(&security, &provider)
        .unwrap();
    assert_eq!(store.removal_state_for_test(), (0, false));
    assert!(
        store
            .binding_metadata(&security, &provider, &public)
            .authorizes_live_probe(&recovered)
    );
    assert!(
        !store
            .binding_metadata(&security, &provider, &public)
            .authorizes_live_probe(&fresh)
    );
    // Saturation denies unknown cold owners, never an actual current positive admission.
    for index in 0..4097 {
        store.remove_credential(&format!("saturated-other-{index}"));
    }
    assert_eq!(store.removal_state_for_test(), (4096, true));
    assert!(store.allows_subscription_fallback(&security, &provider));
    let before = peer.receipts.requests.lock().unwrap().len();
    for _ in 0..3 {
        assert!(
            store
                .binding_metadata(&security, &provider, &public)
                .authorizes_live_probe(&recovered)
        );
    }
    assert_eq!(peer.receipts.requests.lock().unwrap().len(), before);
}

#[tokio::test]
async fn removed_dashboard_oauth_delete_route_returns_404_and_preserves_owner() {
    if isolated_child(
        "dashboard_tests::removed_dashboard_oauth_delete_route_returns_404_and_preserves_owner",
    )
    .await
    {
        return;
    }
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.route.clear();
    config.dashboard.password = ADMIN_PASSWORD.into();
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let config = Arc::new(tokio::sync::RwLock::new(config));
    let built = crate::server::build_router_with_result(config.clone());
    let state = built.state.clone();
    let router = built.router;
    let provider = authority_provider(&format!("{}/backend-api", peer.endpoint), "owner");
    let security = config.read().await.provider_security.clone();
    let delete_req = Request::builder()
        .method("DELETE")
        .header("host", "127.0.0.1")
        .uri("/admin/json_api/providers/oauth/openai/credentials/owner")
        .header(
            "authorization",
            format!(
                "Bearer {}",
                crate::auth::sha256_hex(ADMIN_PASSWORD.as_bytes())
            ),
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(delete_req).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    assert!(
        state
            .dashboard_catalogs
            .allows_subscription_fallback(&security, &provider)
    );
    assert!(openai_oauth_credential_path("owner").unwrap().exists());
    assert!(peer.receipts.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn empty_foreign_and_stale_publication_guards_cannot_recover_a_removed_owner() {
    if isolated_child("dashboard_tests::empty_foreign_and_stale_publication_guards_cannot_recover_a_removed_owner").await {return;}
    use crate::dashboard_catalog::{CatalogStore, OwnerProbeOutcome};
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    save_owner("other", KEY_B, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = catalog_state(config, directory.path());
    let security = state.config.read().await.provider_security.clone();
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let provider = authority_provider(&endpoint, "owner");
    let store = Arc::new(CatalogStore::default());
    let client = reqwest::Client::new();
    let admitted =
        crate::provider_auth::observe_openai_oauth_credential(&client, "owner", false, 0)
            .await
            .unwrap();
    let other = crate::provider_auth::observe_openai_oauth_credential(&client, "other", false, 0)
        .await
        .unwrap();
    store.remove_credential("owner");
    let lease = store.begin_owner_probe(&security, &provider).unwrap();
    let empty = crate::provider_auth::lock_oauth_generations(&[]).unwrap();
    assert!(
        store
            .commit_current_probe(
                &lease,
                &admitted.generation,
                &empty,
                None,
                OwnerProbeOutcome::Known
            )
            .is_none()
    );
    {
        let foreign =
            crate::provider_auth::lock_oauth_generations(std::slice::from_ref(&other.generation))
                .unwrap();
        assert!(
            store
                .commit_current_probe(
                    &lease,
                    &admitted.generation,
                    &foreign,
                    None,
                    OwnerProbeOutcome::Known
                )
                .is_none()
        );
    }
    save_owner("owner", KEY_A, true).await;
    let current = crate::provider_auth::observe_openai_oauth_credential(&client, "owner", false, 0)
        .await
        .unwrap();
    {
        let authority =
            crate::provider_auth::lock_oauth_generations(std::slice::from_ref(&current.generation))
                .unwrap();
        assert!(
            store
                .commit_current_probe(
                    &lease,
                    &admitted.generation,
                    &authority,
                    None,
                    OwnerProbeOutcome::Known
                )
                .is_none()
        );
    }
    assert_eq!(store.removal_state_for_test(), (1, false));
    assert!(!store.allows_subscription_fallback(&security, &provider));
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_none()
    );
    // Positive evidence is obtained only from a real guarded catalog request.
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    callback(endpoint, "owner".into(), true).await.unwrap();
    assert_eq!(store.removal_state_for_test(), (0, false));
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_some()
    );
}

#[test]
fn subscription_identity_matches_exact_format_and_auth_style_without_debug_payloads() {
    use crate::dashboard_catalog::CatalogStore;
    use mw_core::config::ProviderAuthStyle;
    let mut config = ModelWardenConfig::default_valid();
    config.provider_security.chatgpt_trusted_proxy_origins =
        vec!["https://identity.example.test".into()];
    let security = &config.provider_security;
    let store = CatalogStore::default();
    let public = HashMap::new();
    let provider = authority_provider(
        "https://identity.example.test/backend-api",
        "identity-owner",
    );
    assert!(provider.auth_style.is_none());
    let default_owner = CatalogStore::subscription_owner_identity(security, &provider).unwrap();
    let default_view = store.binding_metadata(security, &provider, &public);
    assert!(default_view.allows_synthetic_for(&default_owner));
    for style in [
        ProviderAuthStyle::FormatDefault,
        ProviderAuthStyle::Bearer,
        ProviderAuthStyle::XApiKey,
    ] {
        let mut explicit = provider.clone();
        explicit.auth_style = Some(style);
        let explicit_owner =
            CatalogStore::subscription_owner_identity(security, &explicit).unwrap();
        let explicit_view = store.binding_metadata(security, &explicit, &public);
        assert!(explicit_view.allows_synthetic_for(&explicit_owner));
        assert!(!default_view.allows_synthetic_for(&explicit_owner));
        assert!(!explicit_view.allows_synthetic_for(&default_owner));
        assert!(!default_view.allows_synthetic_for_provider(&explicit));
        assert!(!explicit_view.allows_synthetic_for_provider(&provider));
    }
    let mut wrong_format = provider.clone();
    wrong_format.format = mw_core::types::ProviderFormat::OpenAI;
    assert!(CatalogStore::subscription_owner_identity(security, &wrong_format).is_none());
    assert!(
        !store
            .binding_metadata(security, &wrong_format, &public)
            .allows_synthetic_for(&default_owner)
    );
    let mut disabled = provider.clone();
    disabled.auth_style = Some(ProviderAuthStyle::None);
    assert!(CatalogStore::subscription_owner_identity(security, &disabled).is_none());
    assert!(
        !store
            .binding_metadata(security, &disabled, &public)
            .allows_synthetic_for(&default_owner)
    );
    let debug = format!("{default_owner:?} {default_view:?}");
    for private in [
        "identity.example.test",
        "identity-owner",
        "backend-api",
        "Bearer",
    ] {
        assert!(!debug.contains(private));
    }
}

#[tokio::test]
async fn a_lease_cannot_recover_with_a_foreign_current_generation_and_its_valid_guard() {
    if isolated_child("dashboard_tests::a_lease_cannot_recover_with_a_foreign_current_generation_and_its_valid_guard").await { return; }
    use crate::dashboard_catalog::{CatalogStore, OwnerProbeOutcome};
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    save_owner("other", KEY_B, true).await;
    let mut config = oauth_config(directory.path(), &peer, "owner");
    config.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = catalog_state(config, directory.path());
    let security = state.config.read().await.provider_security.clone();
    let endpoint = format!("{}/backend-api", peer.endpoint);
    let provider = authority_provider(&endpoint, "owner");
    let store = Arc::new(CatalogStore::default());
    let client = reqwest::Client::new();
    let actual_a =
        crate::provider_auth::observe_openai_oauth_credential(&client, "owner", false, 0)
            .await
            .unwrap();
    let actual_b =
        crate::provider_auth::observe_openai_oauth_credential(&client, "other", false, 0)
            .await
            .unwrap();
    store.remove_credential("owner");
    let lease_a = store.begin_owner_probe(&security, &provider).unwrap();
    {
        // Both B and guardB are current and mutually matching. Only ref/path
        // provenance distinguishes this from a legitimate A publication.
        let guard_b = crate::provider_auth::lock_oauth_generations(std::slice::from_ref(
            &actual_b.generation,
        ))
        .unwrap();
        assert!(guard_b.validates(&actual_b.generation));
        assert!(
            store
                .commit_current_probe(
                    &lease_a,
                    &actual_b.generation,
                    &guard_b,
                    None,
                    OwnerProbeOutcome::Known
                )
                .is_none()
        );
    }
    assert_eq!(store.removal_state_for_test(), (1, false));
    assert!(!store.allows_subscription_fallback(&security, &provider));
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_none()
    );
    let stamp_a = {
        let guard_a = crate::provider_auth::lock_oauth_generations(std::slice::from_ref(
            &actual_a.generation,
        ))
        .unwrap();
        store
            .commit_current_probe(
                &lease_a,
                &actual_a.generation,
                &guard_a,
                None,
                OwnerProbeOutcome::Known,
            )
            .expect("same actual path/generation/lease remains valid")
    };
    assert_eq!(store.removal_state_for_test(), (0, false));
    let public = HashMap::new();
    {
        let view = store.binding_metadata(&security, &provider, &public);
        assert!(view.authorizes_live_probe(&stamp_a));
        assert!(view.allows_synthetic_for_provider(&provider));
    }
    // Retain an end-to-end genuine guarded recovery after a second removal.
    store.remove_credential("owner");
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    callback(endpoint, "owner".into(), true).await.unwrap();
    assert_eq!(store.removal_state_for_test(), (0, false));
    assert!(
        store
            .current_evidence_for_test(&security, &provider)
            .is_some()
    );
    let visible = format!("{lease_a:?} {stamp_a:?} {:?}", actual_a.generation);
    for private in ["owner", "other", KEY_A, KEY_B, &peer.endpoint] {
        assert!(!visible.contains(private));
    }
}
