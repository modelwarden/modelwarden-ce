//! Headless integration tests for Community Edition `proxy.expose_cost_headers`
//! (`X-ModelWarden-Estimated-Cost-Usd`) and `mw-proxy doctor --security [--strict] [--json]`.

use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use mw_core::{
    config::ModelWardenConfig,
    observability::{ModelPrice, ModelPriceEntry, PricingTable},
};
use mw_proxy::{free_config, server::build_router_with_audit_store};
use serde_json::json;
use tokio::sync::RwLock;

async fn spawn_app(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn mock_completion(model: &str, prompt: u64, completion: u64) -> serde_json::Value {
    json!({
        "id": "chatcmpl-ce-cost-test",
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok"},
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion
        }
    })
}

fn build_cost_header_config(
    log_dir: &str,
    upstream_url: &str,
    expose_cost_headers: bool,
) -> ModelWardenConfig {
    let mut config: ModelWardenConfig = serde_json::from_value(json!({
        "version": "ce-cost-header-test",
        "enabled": true,
        "heuristics_only": true,
        "api_key": "ce-cost-client-key",
        "route": {
            "gpt-4o": [{
                "name": "p1-upstream",
                "endpoint": upstream_url,
                "api_key": "sk-upstream",
                "format": "openai",
                "model": "gpt-4o",
                "priority": 1
            }]
        },
        "judge": {"provider_chain": []},
        "audit": {
            "enabled": false,
            "log_dir": log_dir,
            "retention_days": 7,
            "log_allowed": false,
            "log_denied": true
        }
    }))
    .expect("cost header test config deserializes");
    config.proxy.expose_cost_headers = expose_cost_headers;
    config.pricing.table = Some(PricingTable {
        default_unknown_model_price: None,
        models: vec![ModelPriceEntry {
            provider: "p1-upstream".into(),
            model: "gpt-4o".into(),
            price: ModelPrice {
                input_per_1k_tokens: 0.1,
                output_per_1k_tokens: 0.2,
                currency: "USD".into(),
                cache: None,
                tiers: Vec::new(),
            },
            effective_from: None,
        }],
    });
    free_config::effective_config(&config)
}

#[tokio::test]
async fn ce_expose_cost_headers_respects_opt_in_default_and_computes_exact_usd() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let upstream_url = spawn_app(Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let c = hits_clone.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, Json(mock_completion("gpt-4o", 1000, 500))).into_response()
            }
        }),
    ))
    .await;

    let tmp = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let client = reqwest::Client::new();

    // 1. Default opt-in false: cost header is omitted.
    let cfg_default = build_cost_header_config(tmp.path().to_str().unwrap(), &upstream_url, false);
    assert!(!cfg_default.proxy.expose_cost_headers);
    let proxy_default = spawn_app(build_router_with_audit_store(
        Arc::new(RwLock::new(cfg_default)),
        Arc::new(mw_core::audit::InMemoryAuditStore::new(50)),
    ))
    .await;
    let resp_default = client
        .post(format!("{proxy_default}/v1/chat/completions"))
        .header("Authorization", "Bearer ce-cost-client-key")
        .json(&json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_default.status(), StatusCode::OK);
    assert!(
        resp_default
            .headers()
            .get("x-modelwarden-estimated-cost-usd")
            .is_none(),
        "cost header must NOT be emitted when expose_cost_headers is false"
    );

    // 2. Opt-in enabled: X-ModelWarden-Estimated-Cost-Usd = 1000/1000 * 0.1 + 500/1000 * 0.2 = 0.200000 USD.
    let cfg_enabled = build_cost_header_config(tmp.path().to_str().unwrap(), &upstream_url, true);
    let proxy_enabled = spawn_app(build_router_with_audit_store(
        Arc::new(RwLock::new(cfg_enabled)),
        Arc::new(mw_core::audit::InMemoryAuditStore::new(50)),
    ))
    .await;
    let resp_enabled = client
        .post(format!("{proxy_enabled}/v1/chat/completions"))
        .header("Authorization", "Bearer ce-cost-client-key")
        .json(&json!({"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_enabled.status(), StatusCode::OK);
    let header_cost: f64 = resp_enabled
        .headers()
        .get("X-ModelWarden-Estimated-Cost-Usd")
        .expect("cost header must be emitted when expose_cost_headers=true")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((header_cost - 0.2).abs() < 1e-6, "cost={header_cost}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn doctor_security_cli_binary_strict_and_json_contract() {
    let bin = env!("CARGO_BIN_EXE_mw-proxy");
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_path = dir.path().join("mw.json");
    let sentinel = "CLI_SENTINEL_9a8b7c6d5e4f";

    let mut cfg = ModelWardenConfig::default_valid();
    cfg.proxy.host = "0.0.0.0".into();
    cfg.dashboard.password = sentinel.into();
    cfg.api_key = sentinel.into();
    mw_core::sensitive_file::write_protected_file_sync(
        &cfg_path,
        &serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();

    let out = Command::new(bin)
        .args(["doctor", "--security", "--strict", "--json", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run mw-proxy doctor --security");
    assert!(
        !out.status.success(),
        "doctor --security --strict must exit non-zero on risky config"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(sentinel),
        "sentinel leaked to stdout: {stdout}"
    );
    assert!(
        !stderr.contains(sentinel),
        "sentinel leaked to stderr: {stderr}"
    );
    let parsed: mw_core::security_posture::SecurityPostureReport =
        serde_json::from_str(&stdout).expect("valid JSON output on stdout");
    assert_eq!(parsed.checks.len(), 6);
    assert!(parsed.strict);
    assert_eq!(parsed.exit_code, 1);
}
