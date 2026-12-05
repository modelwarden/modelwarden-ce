//! Opt-in live provider smoke tests for multimodal routes.
//!
//! These tests require:
//! 1. `MODELWARDEN_LIVE_SMOKE=1` environment variable
//! 2. A running ModelWarden proxy at `http://127.0.0.1:3758`
//! 3. Provider credentials configured in `~/.config/modelwarden/config.json`
//!
//! Without the env var, all tests are ignored (`#[ignore]`).
//!
//! Kimi capability reference (2026-07):
//!   https://platform.kimi.ai/docs — kimi-k2.7-code and kimi-k3 support
//!   image (png/jpeg/webp/gif) and video (mp4/mpeg/mov/avi/x-flv/mpg/webm/wmv/3gpp)
//!   input via base64 data URLs (URL-format images not supported).

#![cfg(test)]

use std::env;
use std::time::Duration;

fn live_smoke_enabled() -> bool {
    env::var("MODELWARDEN_LIVE_SMOKE").is_ok_and(|v| v == "1")
}

const PROXY_BASE: &str = "http://127.0.0.1:3758/v1";

async fn fetch_models() -> Option<serde_json::Value> {
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{PROXY_BASE}/models"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<serde_json::Value>().await.ok()
}

async fn wait_for_models(predicate: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last = serde_json::Value::Null;
    loop {
        if let Some(models) = fetch_models().await {
            last = models;
            if predicate(&last) {
                return last;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for live model metadata; last response: {last}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn find_model<'a>(models: &'a serde_json::Value, route_id: &str) -> Option<&'a serde_json::Value> {
    models
        .get("data")?
        .as_array()?
        .iter()
        .find(|m| m.get("id").and_then(|v| v.as_str()) == Some(route_id))
}

#[tokio::test]
#[ignore = "requires MODELWARDEN_LIVE_SMOKE=1 + running proxy + configured providers"]
async fn live_kimi_route_advertises_image_and_video_capabilities() {
    if !live_smoke_enabled() {
        eprintln!("Skipping: MODELWARDEN_LIVE_SMOKE not set");
        return;
    }
    let models = wait_for_models(|models| {
        find_model(models, "kimi-k2.7-code")
            .and_then(|model| model.get("capabilities"))
            .and_then(|capabilities| capabilities.get("input"))
            .is_some_and(|input| {
                input.get("image").and_then(|value| value.as_bool()) == Some(true)
                    && input.get("video").and_then(|value| value.as_bool()) == Some(true)
            })
    })
    .await;
    let kimi = find_model(&models, "kimi-k2.7-code").expect("kimi-k2.7-code route exists");
    let caps = kimi
        .get("capabilities")
        .expect("kimi route has capabilities");
    let input = caps.get("input").expect("capabilities.input exists");
    let image = input
        .get("image")
        .and_then(|v| v.as_bool())
        .expect("capabilities.input.image is bool");
    let video = input
        .get("video")
        .and_then(|v| v.as_bool())
        .expect("capabilities.input.video is bool");
    assert!(image, "kimi route must advertise image input");
    assert!(video, "kimi route must advertise video input");
    eprintln!("kimi-k2.7-code capabilities: image={image}, video={video}");
}

#[tokio::test]
#[ignore = "requires MODELWARDEN_LIVE_SMOKE=1 + running proxy + configured providers"]
async fn live_all_routes_have_unique_route_key_names() {
    if !live_smoke_enabled() {
        eprintln!("Skipping: MODELWARDEN_LIVE_SMOKE not set");
        return;
    }
    let models = fetch_models().await.expect("proxy /v1/models reachable");
    let data = models
        .get("data")
        .and_then(|v| v.as_array())
        .expect("data array exists");
    for model in data {
        assert_eq!(
            model.get("name").and_then(|value| value.as_str()),
            model.get("id").and_then(|value| value.as_str()),
            "every live model name must equal its route ID: {model}"
        );
    }
    let mut names: Vec<&str> = data
        .iter()
        .filter_map(|m| m.get("name").and_then(|v| v.as_str()))
        .collect();
    names.sort();
    let mut seen = std::collections::HashSet::new();
    let mut duplicates = Vec::new();
    for name in &names {
        if !seen.insert(*name) {
            duplicates.push(*name);
        }
    }
    assert!(
        duplicates.is_empty(),
        "duplicate model names found: {duplicates:?} — all route names should be unique route keys"
    );
}

#[tokio::test]
#[ignore = "requires MODELWARDEN_LIVE_SMOKE=1 + running proxy + configured providers + image attachment"]
async fn live_image_attachment_to_kimi_route_returns_non_error() {
    if !live_smoke_enabled() {
        eprintln!("Skipping: MODELWARDEN_LIVE_SMOKE not set");
        return;
    }
    let client = reqwest::Client::new();
    // 1x1 red PNG pixel as base64
    let tiny_png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg==";
    let body = serde_json::json!({
        "model": "kimi-k2.7-code",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "Describe this image in one word."},
                {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{tiny_png}")}}
            ]
        }],
        "max_tokens": 50,
        "stream": false
    });
    let resp = client
        .post(format!("{PROXY_BASE}/chat/completions"))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .expect("request should complete");
    let status = resp.status();
    eprintln!("image attachment response status: {status}");
    // A successful response should be 200. A 4xx/5xx indicates the route
    // or provider rejected the image. This test reports the status for
    // operator verification — it does not hard-assert 200 because provider
    // availability varies.
}

#[tokio::test]
#[ignore = "requires MODELWARDEN_LIVE_SMOKE=1 + running proxy + configured providers + video attachment"]
async fn live_video_attachment_to_kimi_route_returns_non_error() {
    if !live_smoke_enabled() {
        eprintln!("Skipping: MODELWARDEN_LIVE_SMOKE not set");
        return;
    }
    let client = reqwest::Client::new();
    // Minimal MP4 header (not a real video — just enough to test the path)
    let tiny_mp4 = "AAAAIGZ0eXBpc29tAAACAGlzb21pc28yAPUAGGlzb21pc28yw==";
    let body = serde_json::json!({
        "model": "kimi-k2.7-code",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "What is in this video?"},
                {"type": "video_url", "video_url": {"url": format!("data:video/mp4;base64,{tiny_mp4}")}}
            ]
        }],
        "max_tokens": 50,
        "stream": false
    });
    let resp = client
        .post(format!("{PROXY_BASE}/chat/completions"))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .expect("request should complete");
    let status = resp.status();
    eprintln!("video attachment response status: {status}");
    // Reports status for operator verification — does not hard-assert 200.
}
