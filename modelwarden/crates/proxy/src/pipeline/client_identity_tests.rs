//! user04 S2: the pipeline carries the terminal identity (a display copy of
//! what the client reported) onto every audit row it records. The identity
//! never changes a verdict or the judge request, and it never leaks from one
//! scoped or per-request use of a pipeline to the next.
//!
//! Every fixture proposes harmless `echo` commands only; nothing is executed.

use std::sync::Arc;
use std::time::Duration;

use mw_core::audit::InMemoryAuditStore;
use mw_core::client_identity::{ClientIdentity, CwdSource, IdentitySource};
use mw_core::config::{JudgeReviewPolicy, ModelWardenConfig};
use mw_core::types::{AuditEvent, ProviderFormat, ToolCall};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::capacity::CapacityPolicy;
use super::template::{TemplateParts, template_for_test};
use super::{BuiltinDirective, BuiltinDirectives, SafetyPipeline};

const TRACE_ID: &str = "00000000-0000-0000-0000-0000000004a1";
const SESSION: &str = "0f4e9a7c-1d2b-4c3a-9e8f-7a6b3f9c2a1b";
const AGENT_MARKER: &str = "mwu04agentmarker";
const HOST_MARKER: &str = "mwu04hostmarker";
const DENY_MARKER: &str = "mwu04denymarker";

fn identity(folder: &str) -> Arc<ClientIdentity> {
    let mut identity = ClientIdentity::new("claude-code", IdentitySource::Hook);
    identity.set_cwd(&format!("/var/tmp/mw-u04/{folder}"), CwdSource::Reported);
    identity.set_agent_type(&format!("plugin:{AGENT_MARKER}"));
    identity.set_host(HOST_MARKER);
    Arc::new(identity)
}

fn config(audit_dir: &TempDir) -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true;
    config.loop_prevention.enabled = false;
    config.audit.log_allowed = true;
    config.audit.log_dir = audit_dir.path().to_string_lossy().into_owned();
    config.heuristic_patterns.push(json!({
        "name": "u04-inert-hard-block",
        "pattern_type": {"CommandsArgRegex": {"cmds": ["echo"], "regex": DENY_MARKER}},
        "risk_level": "critical",
        "description": "user04 identity fixture marker",
        "enabled": "true",
        "allowed_dirs": null
    }));
    config
}

fn call(call_id: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: call_id.into(),
        name: "bash".into(),
        arguments: json!({"command": command}),
        index: None,
    }
}

fn pipeline(config: &ModelWardenConfig, audit: &Arc<InMemoryAuditStore>) -> SafetyPipeline {
    SafetyPipeline::with_config(8, config)
        .with_audit_store(audit.clone())
        .with_judge_concurrency(crate::judge_concurrency::JudgeConcurrencyLimiter::new())
}

async fn row(audit: &InMemoryAuditStore, call_id: &str) -> AuditEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(row) = audit
            .events()
            .into_iter()
            .find(|row| row.call_id.as_deref() == Some(call_id))
        {
            return row;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no audit row for {call_id}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn stamped(row: &AuditEvent) -> Option<&ClientIdentity> {
    row.client_identity.as_deref()
}

#[tokio::test]
async fn client_identity_is_stamped_on_the_evaluation_audit_row() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    pipeline.set_client_identity(Some(identity("alpha")));
    pipeline
        .evaluate(
            TRACE_ID,
            SESSION,
            &call("call_alpha", "echo mw-u04"),
            &config,
        )
        .await;
    let row = row(&audit, "call_alpha").await;
    assert_eq!(stamped(&row), Some(identity("alpha").as_ref()));

    // Community Edition writes digest-only evidence on disk (never plaintext bodies).
    let evidence = std::fs::read_to_string(
        audit_dir
            .path()
            .join(mw_core::audit_chain::AuditChainName::Evidence.file_name()),
    )
    .unwrap();
    let local: Value = serde_json::from_str(evidence.lines().next().unwrap()).unwrap();
    assert!(local["event_hash"].is_string());
    assert!(!evidence.contains("/var/tmp/mw-u04/alpha"));

    // A pipeline told nothing records nothing.
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut plain = self::pipeline(&config, &audit);
    plain
        .evaluate(
            TRACE_ID,
            SESSION,
            &call("call_plain", "echo mw-u04"),
            &config,
        )
        .await;
    assert_eq!(stamped(&self::row(&audit, "call_plain").await), None);
}

/// The leak guard for the surfaces that still share one pipeline through
/// `CredentialScope` (the MCP owner, hook allocation scopes): a scope starts
/// without the previous request's identity and restores what was there.
#[tokio::test]
async fn credential_scope_restores_identity_on_the_global_pipeline() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut shared = pipeline(&config, &audit);
    {
        let mut scope = shared.scope_credentials(None, None);
        scope.set_client_identity(Some(identity("alpha")));
        scope
            .evaluate(
                TRACE_ID,
                SESSION,
                &call("call_scope_a", "echo mw-u04"),
                &config,
            )
            .await;
    }
    assert!(
        shared.client_identity.is_none(),
        "scope A's identity leaked"
    );
    {
        let mut scope = shared.scope_credentials(None, None);
        scope
            .evaluate(
                TRACE_ID,
                "session-b",
                &call("call_scope_b", "echo mw-u04"),
                &config,
            )
            .await;
    }
    assert_eq!(
        stamped(&row(&audit, "call_scope_a").await),
        Some(identity("alpha").as_ref())
    );
    assert_eq!(stamped(&row(&audit, "call_scope_b").await), None);

    // A pipeline-level identity is hidden inside a scope and restored after.
    shared.set_client_identity(Some(identity("outer")));
    {
        let scope = shared.scope_credentials(None, None);
        assert!(scope.client_identity.is_none());
    }
    assert_eq!(shared.client_identity, Some(identity("outer")));
}

#[tokio::test]
async fn request_pipeline_starts_without_identity() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let template = template_for_test(
        &config,
        TemplateParts {
            audit_store: Some(audit.clone()),
            ..TemplateParts::default()
        },
    );
    let mut first = template.request_pipeline(None, CapacityPolicy::fail_fast());
    first.set_client_identity(Some(identity("alpha")));
    first
        .evaluate(
            TRACE_ID,
            SESSION,
            &call("call_first", "echo mw-u04"),
            &config,
        )
        .await;
    let mut second = template.request_pipeline(None, CapacityPolicy::fail_fast());
    assert!(second.client_identity.is_none());
    second
        .evaluate(
            TRACE_ID,
            "session-b",
            &call("call_second", "echo mw-u04"),
            &config,
        )
        .await;
    assert_eq!(
        stamped(&row(&audit, "call_first").await),
        Some(identity("alpha").as_ref())
    );
    assert_eq!(stamped(&row(&audit, "call_second").await), None);
}

fn builtin_directives(body: &Value) -> BuiltinDirectives {
    crate::builtin_items::collect_records(body)
        .into_iter()
        .map(BuiltinDirective::for_record)
        .collect()
}

/// Built-in items record deferred view rows, flushed after the item's
/// outcome (`flush_builtin_audit`); a patch item records its file view.
/// Every one of them carries the identity, like the function call's row.
#[tokio::test]
async fn builtin_item_views_and_patch_views_carry_the_identity() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    pipeline.set_client_identity(Some(identity("alpha")));
    let body = json!({"id": "resp_u04", "object": "response", "status": "completed", "output": [
        {"type": "function_call", "id": "fc_1", "call_id": "call_fn", "name": "bash",
            "arguments": json!({"command": "echo mw-u04"}).to_string()},
        {"type": "shell_call", "id": "sh_1", "call_id": "call_sh", "status": "completed",
            "action": {"commands": ["echo mw-u04 one", "echo mw-u04 two"]}},
        {"type": "apply_patch_call", "id": "ap_1", "call_id": "call_ap", "status": "completed",
            "operation": {"type": "create_file", "path": "notes/mw-u04.txt", "diff": "+mw-u04\n"}}
    ]});
    let response =
        crate::intercept::parse_provider_response(ProviderFormat::OpenAIResponses, body.clone());
    let mut scope = pipeline.scope_builtin_items(builtin_directives(&body));
    let result = scope
        .process_response(TRACE_ID, SESSION, response, &config)
        .await;
    drop(scope);
    assert_eq!(result.evaluations.len(), 4, "{:?}", result.evaluations);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let rows = loop {
        let rows = audit.events();
        if rows.len() >= 4 || tokio::time::Instant::now() >= deadline {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(rows.len(), 4, "{rows:?}");
    for (call_id, count) in [("call_fn", 1), ("call_sh", 2), ("call_ap", 1)] {
        let matching: Vec<_> = rows
            .iter()
            .filter(|row| row.call_id.as_deref() == Some(call_id))
            .collect();
        assert_eq!(matching.len(), count, "{call_id}: {rows:?}");
        for row in matching {
            assert_eq!(
                stamped(row),
                Some(identity("alpha").as_ref()),
                "{call_id} {}",
                row.tool_name
            );
        }
    }
}

/// Guard: the identity is display-only; with or without it, every verdict
/// and decision field is the same.
#[tokio::test]
async fn identity_never_changes_the_verdict() {
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config = config(&audit_dir);
    let calls = [
        call("call_allow", "echo mw-u04"),
        call("call_deny", &format!("echo {DENY_MARKER}")),
    ];
    let mut outcomes = Vec::new();
    for with_identity in [false, true] {
        let audit = Arc::new(InMemoryAuditStore::new(32));
        let mut pipeline = pipeline(&config, &audit);
        if with_identity {
            pipeline.set_client_identity(Some(identity("alpha")));
        }
        let mut run = Vec::new();
        for call in &calls {
            let evaluation = pipeline.evaluate(TRACE_ID, SESSION, call, &config).await;
            let row = row(&audit, &call.call_id).await;
            assert_eq!(row.client_identity.is_some(), with_identity);
            run.push((
                format!("{:?}", evaluation.final_action),
                format!("{:?}", evaluation.heuristic_verdict),
                evaluation.risk_score.to_bits(),
                row.final_action,
                row.heuristic_result,
                row.decision_source,
                row.risk_level,
            ));
        }
        outcomes.push(run);
    }
    assert_eq!(outcomes[0], outcomes[1]);
    assert!(outcomes[0][1].0.contains("Deny"), "{:?}", outcomes[0][1]);
    assert!(outcomes[0][0].0.contains("Allow"), "{:?}", outcomes[0][0]);
}

/// Guard: the judge request never carries the identity. The markers are only
/// in `agent_type` and `host`, so no file hydration can pull them in.
#[tokio::test]
async fn identity_never_reaches_the_judge_request() {
    let mut judge = super::gated_http_judge::spawn().await;
    let audit_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let mut config = config(&audit_dir);
    judge.configure(&mut config);
    config.judge.review_policy = JudgeReviewPolicy::AllTools;
    let audit = Arc::new(InMemoryAuditStore::new(32));
    let mut pipeline = pipeline(&config, &audit);
    pipeline.set_client_identity(Some(identity("alpha")));
    judge.release(1);
    let evaluation = pipeline
        .evaluate(
            TRACE_ID,
            SESSION,
            &call("call_judged", "mwu04tool --judged"),
            &config,
        )
        .await;
    let request = judge.arrival().await;
    assert!(
        request.contains("mwu04tool --judged"),
        "the judge saw the call"
    );
    for marker in [
        AGENT_MARKER,
        HOST_MARKER,
        "client_identity",
        "/var/tmp/mw-u04/alpha",
    ] {
        assert!(!request.contains(marker), "judge request carried {marker}");
    }
    assert!(evaluation.judge_verdict.is_some(), "the call was judged");
    let row = row(&audit, "call_judged").await;
    assert_eq!(stamped(&row), Some(identity("alpha").as_ref()));
}
