use std::time::Duration;

use mw_core::config::{ModelWardenConfig, ProviderConfig};
use mw_proxy::route::resolve_route_cached;
use mw_proxy::server::test_state as activated_test_state;

fn config_with_ttl(route_ttl_sec: u64, provider_ttl_sec: u64) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.cache.route_ttl_sec = route_ttl_sec;
    config.cache.provider_ttl_sec = provider_ttl_sec;
    let mut route = std::collections::HashMap::new();
    route.insert(
        "gpt-4o".to_string(),
        vec![ProviderConfig {
            name: "openai-provider".to_string(),
            endpoint: "http://openai.local".to_string(),
            api_key: "api-key-1".to_string(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority: 1,
            model: "gpt-4o".to_string(),
            ..ProviderConfig::default()
        }],
    );
    config.route = route;
    config
}

#[tokio::test]
async fn test_cache_returns_cached_value_within_ttl() {
    let config = config_with_ttl(60, 60);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].endpoint, "http://openai.local");

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
        "http://openai-updated.local".to_string();

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].endpoint, "http://openai.local",
        "should return cached (stale) value within TTL"
    );
}

#[tokio::test]
async fn test_cache_expires_after_ttl_and_refetches() {
    let config = config_with_ttl(1, 1);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].endpoint, "http://openai.local");

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
        "http://openai-expired.local".to_string();

    tokio::time::sleep(Duration::from_secs(2)).await;

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].endpoint, "http://openai-expired.local",
        "should refetch after TTL expiry"
    );
}

#[tokio::test]
async fn test_cache_route_ttl_honored_independently_of_provider_ttl() {
    let config = config_with_ttl(2, 10);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].priority, 1);

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].priority = 5;

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].priority, 1,
        "route TTL (2s) not yet expired — should return cached route mapping"
    );

    tokio::time::sleep(Duration::from_secs(3)).await;

    let res3 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res3[0].priority, 5,
        "route TTL expired — should pick up new route mapping independently of provider TTL"
    );
}

#[tokio::test]
async fn test_cache_disabled_when_ttl_is_zero() {
    let config = config_with_ttl(0, 0);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].endpoint, "http://openai.local");

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
        "http://openai-no-cache.local".to_string();

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].endpoint, "http://openai-no-cache.local",
        "TTL=0 should bypass cache entirely"
    );
}

#[tokio::test]
async fn test_cache_clear_forces_refetch() {
    let config = config_with_ttl(60, 60);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].endpoint, "http://openai.local");

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
        "http://openai-cleared.local".to_string();

    state.route_cache.write().await.clear();
    state.provider_cache.write().await.clear();

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].endpoint, "http://openai-cleared.local",
        "manual cache clear should force refetch regardless of TTL"
    );
}

#[tokio::test]
async fn test_cache_expires_with_manipulated_timestamp() {
    let config = config_with_ttl(2, 2);
    let state = activated_test_state(config);

    let res1 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(res1[0].endpoint, "http://openai.local");

    {
        let mut route_cache = state.route_cache.write().await;
        if let Some(entry) = route_cache.get_mut("gpt-4o") {
            entry.resolved_at -= 10;
        }
        let mut provider_cache = state.provider_cache.write().await;
        for entry in provider_cache.values_mut() {
            entry.resolved_at -= 10;
        }
    }

    state.config.write().await.route.get_mut("gpt-4o").unwrap()[0].endpoint =
        "http://openai-stale.local".to_string();

    let res2 = resolve_route_cached(&state, "gpt-4o")
        .await
        .expect("should resolve");
    assert_eq!(
        res2[0].endpoint, "http://openai-stale.local",
        "expired cached entry should be refetched"
    );
}
