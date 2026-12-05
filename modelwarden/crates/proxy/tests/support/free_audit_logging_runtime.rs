//! Baseline audit assertions through the native HTTP and MCP entrypoints.

use super::*;
use mw_core::{
    audit::AuditLogger,
    audit_chain::{ChainVerifier, ChainedAuditEntry},
    types::AuditEvent,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const AUDIT_PASSWORD: &str = "fixture-native-audit-operator";
const DLP_CANARY: &str = "NATIVE_AUDIT_DLP_FIXTURE";

async fn audited_fixture(configure: impl FnOnce(&mut ModelWardenConfig)) -> RuntimeFixture {
    RuntimeFixture::new(|config, root, judge_url| {
        install_protected_judge(config, root, judge_url, false);
        config.dashboard.password = AUDIT_PASSWORD.into();
        config.audit_chain.checkpoint_every = 1;
        configure(config);
    })
    .await
}

fn local_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(WAIT)
        .build()
        .unwrap()
}

async fn audit_event(fixture: &RuntimeFixture, session: &str) -> AuditEvent {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(event) = fixture
                .built
                .audit_store
                .events()
                .into_iter()
                .find(|event| event.session_id == session)
            {
                break event;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("native audit event appeared")
}

async fn read_audit_detail(
    client: &reqwest::Client,
    fixture: &RuntimeFixture,
    event: &AuditEvent,
) -> Value {
    let bearer = format!("{:x}", Sha256::digest(AUDIT_PASSWORD.as_bytes()));
    let response = client
        .get(format!(
            "{}/admin/api/v1/audit/{}",
            fixture.proxy.url, event.event_id
        ))
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

fn chain_path(config: &ModelWardenConfig) -> std::path::PathBuf {
    Path::new(&config.audit.log_dir).join("audit_chain_evidence.jsonl")
}

async fn baseline_rows(
    config: &ModelWardenConfig,
    expected_count: usize,
) -> Vec<ChainedAuditEntry> {
    let path = chain_path(config);
    let content = tokio::time::timeout(WAIT, async {
        loop {
            if let Ok(contents) = tokio::fs::read_to_string(&path).await
                && contents.ends_with('\n')
                && contents.lines().count() >= expected_count
            {
                break contents;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("baseline evidence appeared");
    let entries: Vec<ChainedAuditEntry> = content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), expected_count);
    assert!(
        entries
            .iter()
            .all(|row| row.event.is_null() && row.event_id.is_some())
    );
    assert!(!content.contains(JUDGE_KEY_A));
    assert!(!content.contains(JUDGE_KEY_B));
    assert!(!content.contains(DLP_CANARY));
    let key = AuditLogger::baseline_verification_key(&config.audit, &config.audit_chain).unwrap();
    let report = ChainVerifier::verify(&path, &key);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.records_checked, expected_count as u64);
    entries
}

fn assert_same_baseline_events(rows: &[ChainedAuditEntry], events: &[AuditEvent]) {
    let chained: BTreeSet<_> = rows.iter().map(|entry| entry.event_id.unwrap()).collect();
    let local: BTreeSet<_> = events.iter().map(|event| event.event_id).collect();
    assert_eq!(chained.len(), events.len());
    assert_eq!(chained, local);
}

#[tokio::test]
async fn every_http_audit_path_correlates_operator_rows_with_digest_evidence() {
    let fixture = audited_fixture(|_| {}).await;
    let original = serde_json::to_value(&*fixture.built.config.read().await).unwrap();
    let client = local_client();
    let cases = [
        ("/v1/chat/completions", "buffered-chat", false),
        ("/v1/chat/completions", "buffered-chat", true),
        ("/v1/messages", "native-messages", false),
        ("/v1/messages", "native-messages", true),
        ("/v1/messages", "bridge-buffered", false),
        ("/v1/messages", "bridge-stream", true),
        ("/v1/responses", "buffered-chat", false),
        ("/v1/responses", "buffered-chat", true),
    ];
    let mut events = Vec::new();
    for (index, (path, model, stream)) in cases.into_iter().enumerate() {
        for request in 0..2 {
            let session = format!("native-audit-{index}-{request}");
            let response = post_case(&fixture.proxy.url, path, model, stream, &session).await;
            assert!(!response.is_empty());
            let event = audit_event(&fixture, &session).await;
            assert_eq!(event.tool_name, "read_file");
            assert!(event.decision_source.contains("judge=present"));
            assert!(event.final_action.to_lowercase().starts_with("allow"));
            assert_eq!(event.judge_model.as_deref(), Some(PROTECTED_MODEL));
            let detail = read_audit_detail(&client, &fixture, &event).await;
            assert_eq!(detail, serde_json::to_value(&event).unwrap());
            let safe = detail.to_string();
            assert!(!safe.contains(JUDGE_KEY_A) && !safe.contains(JUDGE_KEY_B));
            events.push(event);
        }
    }
    let config = fixture.built.config.read().await.clone();
    assert_eq!(serde_json::to_value(&config).unwrap(), original);
    let rows = baseline_rows(&config, 16).await;
    assert_same_baseline_events(&rows, &events);
    assert!(fixture.built.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dlp_blocks_before_upstream_and_records_redacted_native_audit() {
    let fixture = audited_fixture(|config| {
        config.dlp.enabled = true;
        config.dlp.actions.secrets = mw_core::config::DlpAction::Block;
        config.dlp.secret_patterns_extras = vec![DLP_CANARY.into()];
    })
    .await;
    let client = local_client();
    let mut events = Vec::new();
    for (index, path) in ["/v1/chat/completions", "/v1/messages", "/v1/responses"]
        .into_iter()
        .enumerate()
    {
        let body = if path == "/v1/responses" {
            json!({
                "model":"buffered-chat",
                "input":[{"role":"user","content":DLP_CANARY}]
            })
        } else {
            json!({
                "model":"buffered-chat",
                "max_tokens":128,
                "messages":[{"role":"user","content":DLP_CANARY}]
            })
        };
        let session = format!("native-audit-dlp-{index}");
        let response = client
            .post(format!("{}{path}", fixture.proxy.url))
            .bearer_auth(CLIENT_KEY)
            .header("x-api-key", CLIENT_KEY)
            .header("x-modelwarden-session", &session)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let event = audit_event(&fixture, &session).await;
        assert_eq!(event.decision_source, "dlp");
        let detail = read_audit_detail(&client, &fixture, &event).await;
        assert_eq!(detail, serde_json::to_value(&event).unwrap());
        assert!(!detail.to_string().contains(DLP_CANARY));
        events.push(event);
    }
    assert!(fixture.upstream_receipts().is_empty());
    assert!(fixture.judge_receipts().is_empty());
    let config = fixture.built.config.read().await.clone();
    let rows = baseline_rows(&config, 3).await;
    assert_same_baseline_events(&rows, &events);
    assert!(fixture.built.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn effective_audit_selection_cannot_be_overridden_by_admitted_logging() {
    let fixture = audited_fixture(|_| {}).await;
    let baseline = fixture.built.config.read().await.clone();
    let accepted = "native-audit-selection-enabled";
    post_case(
        &fixture.proxy.url,
        "/v1/chat/completions",
        "buffered-chat",
        false,
        accepted,
    )
    .await;
    let accepted_event = audit_event(&fixture, accepted).await;
    let rows = baseline_rows(&baseline, 1).await;
    assert_same_baseline_events(&rows, &[accepted_event]);
    let path = chain_path(&baseline);
    let original = std::fs::read(&path).unwrap();

    for mode in ["disabled", "filtered"] {
        {
            let mut config = fixture.built.config.write().await;
            *config = baseline.clone();
            if mode == "disabled" {
                config.audit.enabled = false;
            } else {
                config.audit.log_allowed = false;
                config.audit.log_denied = false;
            }
            // Leave the admitted logging handle alone. The effective audit
            // policy still governs the next request and its evidence.
        }
        let session = format!("native-audit-selection-{mode}");
        let body = post_case(
            &fixture.proxy.url,
            "/v1/chat/completions",
            "buffered-chat",
            false,
            &session,
        )
        .await;
        assert!(!body.is_empty());
        assert!(
            fixture
                .built
                .audit_store
                .events()
                .iter()
                .all(|event| event.session_id != session),
            "{mode} stored an audit row"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    assert!(fixture.built.error_store.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mcp_sessions_record_independent_local_baseline_evidence() {
    let judge = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(judge_peer))
            .with_state(Arc::new(JudgePeerState::default())),
    )
    .await;
    let mut event_ids = Vec::new();
    for label in ["a", "b"] {
        let root = private_test_tempdir().unwrap();
        let (mut config, gateway, server) = mcp_config(root.path());
        config.audit_chain.checkpoint_every = 1;
        protect_standalone_judge(root.path(), &judge.url, &mut config);
        let kill_switch = Arc::new(mw_core::kill_switch::KillSwitchState::new(
            &config.kill_switch,
        ));
        let session = McpSession::new(config.clone(), gateway, server, kill_switch).unwrap();
        let marker = format!("native-mcp-audit-{label}");
        let output = run_constructed_mcp_session(session, &marker, 1).await;
        let calls = mcp_tool_results(&output);
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0]["result"]["content"][0]["text"],
            "mcp-child-allowed"
        );
        assert!(!output.contains(JUDGE_KEY_A));
        let rows = baseline_rows(&config, 1).await;
        event_ids.push(rows[0].event_id.unwrap());
    }
    assert_ne!(event_ids[0], event_ids[1]);
}
