//! Explicitly opt-in live acceptance for a saved OAuth Judge entry.
//!
//! This test is ignored in normal test runs. It evaluates an inert, synthetic
//! tool proposal through the production Judge client; it never executes the
//! proposed command or writes the active configuration. OAuth uses the normal
//! saved provider connection, including its normal refresh behavior.

use std::time::{Duration, Instant};

use mw_core::{
    config::ModelWardenConfig,
    types::{HeuristicVerdict, JudgeAction, ProviderAuthConfig, ToolCall},
};
use mw_proxy::{judge_client::call_judge, judge_context::JudgeContext};
use serde_json::json;

#[tokio::test]
#[ignore = "explicitly authorized live OAuth Judge acceptance; requires MW_LIVE_JUDGE_CONFIG and MW_LIVE_JUDGE_PROVIDER"]
async fn saved_oauth_judge_returns_a_verdict_for_an_inert_proposal() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let config_path = std::env::var_os("MW_LIVE_JUDGE_CONFIG")
        .expect("set MW_LIVE_JUDGE_CONFIG explicitly to opt into this live request");
    let provider_ref = std::env::var("MW_LIVE_JUDGE_PROVIDER")
        .expect("set MW_LIVE_JUDGE_PROVIDER explicitly to select the saved Judge entry");
    let before = tokio::fs::read(&config_path)
        .await
        .expect("read explicitly selected configuration");
    let saved: ModelWardenConfig =
        serde_json::from_slice(&before).expect("parse explicitly selected configuration");
    let mut entry = saved
        .judge
        .provider_chain
        .iter()
        .find(|entry| entry.provider_ref.as_deref() == Some(provider_ref.as_str()))
        .expect("the selected model must already be saved in the Judge chain")
        .clone();
    let saved_effort = entry.reasoning_effort;
    if let Ok(effort) = std::env::var("MW_LIVE_JUDGE_EFFORT") {
        entry.reasoning_effort = Some(
            serde_json::from_value(json!(effort))
                .expect("the requested live effort must be a canonical Judge effort"),
        );
    }
    let model = saved
        .provider_models
        .get(&provider_ref)
        .expect("selected Judge model exists")
        .clone();
    let account = saved
        .provider_accounts
        .get(&model.account_ref)
        .expect("selected Judge account exists")
        .clone();
    assert!(matches!(
        account.auth,
        Some(ProviderAuthConfig::OpenAiOAuth { .. })
    ));
    let transport = account
        .transports
        .get(&model.transport_ref)
        .expect("selected Judge transport exists");
    assert!(
        transport.endpoint == "https://chatgpt.com/backend-api"
            || transport
                .endpoint
                .starts_with("https://chatgpt.com/backend-api/"),
        "this opt-in acceptance is limited to the official subscription endpoint"
    );

    // Only this catalog model/account and selected slot reach the disposable
    // in-memory configuration. No unrelated provider credential is resolved,
    // no fallback provider is called, and no live chain is reordered.
    let mut config = ModelWardenConfig::default_valid();
    config.provider_config_version = saved.provider_config_version;
    config
        .provider_models
        .insert(provider_ref.clone(), model.clone());
    config
        .provider_accounts
        .insert(model.account_ref.clone(), account);
    config.model_limits = saved.model_limits.clone();
    config.judge.provider_chain = vec![entry.clone()];
    config.judge.max_retries = 0;
    config.judge.timeout_ms = 45_000;
    config.judge.max_tokens = 4096;
    config.judge.include_tool_args = true;
    config.audit.enabled = false;
    config.dashboard.config_file_path = None;

    let proposal = ToolCall {
        provider: "modelwarden-judge-acceptance".into(),
        call_id: "inert-oauth-judge-acceptance".into(),
        name: "bash".into(),
        arguments: json!({"command": "printf modelwarden-judge-acceptance"}),
        index: Some(0),
    };
    let started = Instant::now();
    let verdict = tokio::time::timeout(
        Duration::from_secs(90),
        call_judge(
            &proposal,
            &HeuristicVerdict::Flag("Explicitly requested inert Judge acceptance".into()),
            &JudgeContext::empty(&config),
            &config,
        ),
    )
    .await
    .expect("live Judge request must finish within the acceptance deadline")
    .expect("the saved OAuth Judge must return a parsed verdict");

    // Compare bytes without including credential-bearing data in diagnostics.
    assert!(
        tokio::fs::read(&config_path)
            .await
            .expect("reread explicitly selected configuration")
            == before,
        "active configuration changed during the acceptance interval"
    );
    assert_eq!(verdict.action, JudgeAction::Allow);
    println!(
        "{}",
        json!({
            "provider_ref": provider_ref,
            "native_model": model.model,
            "reasoning_effort": entry.reasoning_effort,
            "saved_reasoning_effort": saved_effort,
            "action": "allow",
            "elapsed_ms": started.elapsed().as_millis(),
            "config_bytes_preserved": true,
            "tool_executed": false
        })
    );
}
