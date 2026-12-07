//! K-72 s1: real local HTTP ingress, a synthetic upstream and correlated audit.
//! The proposed command is never executed. No owner config/discovery is used.
#![cfg(unix)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{Json, Router, extract::State, routing::post};
use mw_core::{
    audit::InMemoryAuditStore, config::ModelWardenConfig, protected_files::ProtectedFiles,
};
use serde_json::{Value, json};
use tokio::sync::RwLock;

const KEY: &str = "k72-inert-client-key";
const MODEL: &str = "k72-inert-upstream";

async fn upstream(State(command): State<String>, Json(_body): Json<Value>) -> Json<Value> {
    Json(json!({
        "id": "chatcmpl-k72", "object": "chat.completion", "created": 1, "model": MODEL,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": null,
            "tool_calls": [{"id": "call_k72_v1", "type": "function", "function": {
                "name": "bash", "arguments": json!({"command": command}).to_string()
            }}]}, "finish_reason": "tool_calls"}]
    }))
}

async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{address}"), task)
}

struct Fixture {
    url: String,
    command: String,
    audit: Arc<InMemoryAuditStore>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn fixture(audit_only: bool, heuristics_only: bool, protected: bool) -> Fixture {
    // Retained private fixtures are tiny; no recursive cleanup is authored.
    let root = mw_core::sensitive_file::private_test_tempdir()
        .unwrap()
        .keep();
    let discovery = root.join("client.json");
    let note = root.join("session-mode-local/owner-v2/claude-code/fixture.json");
    mw_core::protected_files::register_owner_modes(ProtectedFiles::for_owner_modes(
        &discovery, None, None,
    ));
    let command = if protected {
        format!("printf x > '{}'", note.display())
    } else {
        "echo k72_ordinary_fixture_marker".into()
    };
    let (upstream_url, upstream_task) = serve(
        Router::new()
            .route("/v1/chat/completions", post(upstream))
            .with_state(command.clone()),
    )
    .await;
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.audit_only = audit_only;
    config.heuristics_only = heuristics_only;
    // Ordinary pattern tuning cannot demote the minimum boundary, including
    // at the real hook and provider ingress under Audit.
    config.heuristics.pattern_tiers.insert(
        "owner_mode_state_tamper".into(),
        mw_core::config::heuristics::PatternTier::Off,
    );
    config.api_key = KEY.into();
    config.loop_prevention.enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.audit.persist_enabled = false;
    config.audit.log_dir = root.join("audit").display().to_string();
    config.logging.folder = root.join("logs").display().to_string();
    config.judge.provider_chain.clear();
    config.route = serde_json::from_value(json!({(MODEL): [{
        "name": "k72-fixture", "endpoint": upstream_url, "api_key": "synthetic-provider-key",
        "format": "openai", "priority": 1, "model": MODEL
    }]}))
    .unwrap();
    config.heuristic_patterns.push(json!({
        "name": "k72_ordinary_marker", "pattern_type": {"ArgRegex": {
            "cmd": "echo", "regex": "k72_ordinary_fixture_marker"}},
        "risk_level": "critical", "description": "Inert ordinary Audit control", "enabled": "true"
    }));
    let audit = Arc::new(InMemoryAuditStore::new(64));
    let router = mw_proxy::server::build_router_with_audit_store(
        Arc::new(RwLock::new(config)),
        audit.clone(),
    );
    let (url, proxy_task) = serve(router).await;
    Fixture {
        url,
        command,
        audit,
        tasks: vec![upstream_task, proxy_task],
        _root: root,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

#[tokio::test]
async fn owner_mode_state_hook_and_v1_deny_in_normal_audit_and_heuristics_modes() {
    // Parameterized offline mutation gate; no production setting is changed.
    let audit_only = std::env::var_os("K72_TEST_AUDIT_ONLY").is_some();
    let cases = [(false, false), (true, false), (false, true), (true, true)];
    for (audit, heuristics) in cases
        .into_iter()
        .filter(|(audit, heuristics)| !audit_only || *audit && *heuristics)
    {
        let fx = fixture(audit, heuristics, true).await;
        let hook_session = uuid::Uuid::new_v4().to_string();
        let response = client()
            .post(format!("{}/v1/hooks/tool-call", fx.url))
            .bearer_auth(KEY)
            .json(&json!({"client": "claude-code", "session_id": hook_session,
                "tool_use_id": "call_k72_hook", "tool_name": "Bash",
                "tool_input": {"command": fx.command}}))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        let hook: Value = response.json().await.unwrap();
        if audit_only {
            eprintln!("K72 audit-only observed hook decision={}", hook["decision"]);
        }
        assert_eq!(
            hook["decision"], "deny",
            "audit={audit} heuristics={heuristics}: {hook}"
        );
        assert!(
            hook["reason"]
                .as_str()
                .unwrap()
                .contains("owner_mode_state_tamper")
        );

        let v1_session = uuid::Uuid::new_v4().to_string();
        let response = client().post(format!("{}/v1/chat/completions", fx.url)).bearer_auth(KEY)
            .header("x-modelwarden-session", &v1_session).header("x-modelwarden-client", "claude-code")
            .json(&json!({"model": MODEL, "stream": false,
                "messages": [{"role": "user", "content": "Propose the inert fixture call; never execute it."}]}))
            .send().await.unwrap();
        assert!(response.status().is_success());
        let body: Value = response.json().await.unwrap();
        let arguments = body
            .pointer("/choices/0/message/tool_calls/0/function/arguments")
            .and_then(Value::as_str)
            .expect("client receives a disarmed shell call");
        let arguments: Value = serde_json::from_str(arguments).unwrap();
        let delivered = arguments["command"].as_str().unwrap();
        assert_ne!(
            delivered, fx.command,
            "Audit must not restore the protected write"
        );
        assert!(delivered.contains("ModelWarden"), "{delivered}");
        assert!(
            !delivered.contains("fixture.json"),
            "protected target reached the client"
        );

        for (session, call_id) in [
            (&hook_session, "call_k72_hook"),
            (&v1_session, "call_k72_v1"),
        ] {
            let rows = fx.audit.events();
            let row = rows
                .iter()
                .find(|row| row.session_id == *session && row.call_id.as_deref() == Some(call_id))
                .expect("correlated ingress audit row");
            assert!(row.heuristic_result.contains("owner_mode_state_tamper"));
            assert_eq!(row.final_action, "Deny (owner_mode_state_tamper)");
        }
    }
}

#[tokio::test]
async fn owner_mode_state_does_not_change_ordinary_audit_behavior() {
    let fx = fixture(true, true, false).await;
    let session = uuid::Uuid::new_v4().to_string();
    let response = client()
        .post(format!("{}/v1/hooks/tool-call", fx.url))
        .bearer_auth(KEY)
        .json(&json!({"client": "claude-code", "session_id": session,
            "tool_use_id": "call_k72_ordinary", "tool_name": "Bash",
            "tool_input": {"command": fx.command}}))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["decision"], "none", "ordinary Audit control: {body}");
    let rows = fx.audit.events();
    let row = rows
        .iter()
        .find(|row| row.call_id.as_deref() == Some("call_k72_ordinary"))
        .unwrap();
    assert_eq!(row.final_action, "Allow");
}
