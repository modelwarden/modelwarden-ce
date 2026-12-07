//! CatalogStore and model-advertisement regressions.
use super::*;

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
    let state = crate::server::test_state(config);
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
async fn challenge_reports_blocked_without_reauthentication_bundled_success_or_cached_metadata() {
    if isolated_child("dashboard_tests::challenge_reports_blocked_without_reauthentication_bundled_success_or_cached_metadata").await { return; }
    use crate::dashboard_catalog::CatalogStore;
    let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let peer = subscription_peer().await;
    save_owner("owner", KEY_A, true).await;
    let mut cfg = oauth_config(directory.path(), &peer, "owner");
    cfg.provider_security.chatgpt_trusted_proxy_origins = vec![peer.endpoint.clone()];
    let state = crate::server::test_state(cfg);
    let now = Arc::new(Mutex::new(std::time::Instant::now()));
    let clock = now.clone();
    let store = Arc::new(CatalogStore::with_clock(Arc::new(move || {
        *clock.lock().unwrap()
    })));
    let callback = store.callback(state.config.clone(), state.component_logger.clone());
    let endpoint = format!("{}/backend-api", peer.endpoint);
    peer.receipts.challenge.store(true, Ordering::SeqCst);
    peer.receipts.status.store(401, Ordering::SeqCst);
    let initial_blocked = callback(endpoint.clone(), "owner".into(), false)
        .await
        .unwrap_err();
    assert!(initial_blocked.blocked, "{initial_blocked:?}");
    assert!(!initial_blocked.authentication_required);
    assert_eq!(
        peer.receipts.requests.lock().unwrap().len(),
        1,
        "challenge must not cause a token refresh retry"
    );
    peer.receipts.challenge.store(false, Ordering::SeqCst);
    peer.receipts.status.store(200, Ordering::SeqCst);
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
            .metadata(&state.config.read().await.provider_security, &provider)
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
    let state = crate::server::test_state(config);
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
    let state = crate::server::test_state(config);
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
        ("owner-alias", Some(64000)),
        ("plain", None),
        ("none", None),
        ("declared", Some(32000)),
    ] {
        let entries = crate::route::resolve_route_cached(&state, route)
            .await
            .unwrap();
        assert_eq!(entries[0].context_window, context, "{route}");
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
        "Free keeps only the first binding on a multi-binding route"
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
    assert_eq!(
        crate::route::resolve_route_cached(&state, "a-route")
            .await
            .unwrap()[0]
            .context_window,
        None
    );
    assert_eq!(
        crate::route::resolve_route_cached(&state, "b-route")
            .await
            .unwrap()[0]
            .context_window,
        Some(128000)
    );
    state
        .config
        .write()
        .await
        .provider_security
        .chatgpt_trusted_proxy_origins
        .clear();
    assert_eq!(
        crate::route::resolve_route_cached(&state, "b-route")
            .await
            .unwrap()[0]
            .context_window,
        None
    );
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
        let state = crate::server::test_state(config);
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
