//! Authorization tests use inert tool proposals. No shell/tool is executed.
use crate::{intercept::parse_provider_response, pipeline::SafetyPipeline};
use mw_core::{
    audit::InMemoryAuditStore,
    config::ModelWardenConfig,
    observability::error_monitoring::ErrorStore,
    types::{FinalAction, HeuristicVerdict, ProviderFormat},
};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

static NEXT_TEST_STORAGE_ID: AtomicUsize = AtomicUsize::new(0);

/// Points the fixture's audit and log folders into a private temporary
/// directory. The returned guard removes it when the test ends, also when
/// the test panics, so test runs leave nothing behind in /tmp.
fn configure_private_storage(config: &mut ModelWardenConfig) -> tempfile::TempDir {
    let root = mw_core::sensitive_file::private_test_tempdir().expect("private test storage root");
    let fixture_dir = root.path().join(format!(
        "fixture-{}",
        NEXT_TEST_STORAGE_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let audit_dir = fixture_dir.join("audit");
    let log_dir = fixture_dir.join("logs");
    mw_core::sensitive_file::create_private_directory(&fixture_dir)
        .expect("private fixture directory");
    mw_core::sensitive_file::create_private_directory(&audit_dir).expect("private audit directory");
    mw_core::sensitive_file::create_private_directory(&audit_dir.join("diagnostics"))
        .expect("private diagnostic directory");
    mw_core::sensitive_file::create_private_directory(&log_dir).expect("private log directory");
    config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
    config.logging.folder = log_dir.to_string_lossy().into_owned();
    root
}

struct NeverJudge;
#[async_trait::async_trait]
impl crate::judge::JudgeEvaluator for NeverJudge {
    async fn evaluate(
        &self,
        _: &crate::judge::JudgeRequest<'_>,
    ) -> crate::judge::JudgeEngineOutcome {
        panic!("authorization-denied tool reached the judge")
    }
}

/// The returned guard removes the fixture's private storage when the test
/// ends; tests keep it bound (`let (cfg, _storage) = config(..);`).
fn config(source: &str) -> (ModelWardenConfig, tempfile::TempDir) {
    let mut config = ModelWardenConfig::default_valid();
    config.audit.log_allowed = true;
    config.audit.log_denied = true;
    config.loop_prevention.enabled = false;
    config.tool_access=serde_json::from_value(json!({"deny_rules":[{"tool_name_pattern":"read_*","source_provider_pattern":source,"reason":"restricted source"}]})).unwrap();
    let storage = configure_private_storage(&mut config);
    (config, storage)
}

fn body(format: &ProviderFormat) -> Value {
    let args = json!({"path":"/tmp/i24-inert-tool-proposal"});
    match format {
        ProviderFormat::OpenAI => {
            json!({"choices":[{"message":{"role":"assistant","content":"visible text","tool_calls":[{"id":"i24-call","type":"function","function":{"name":"read_file","arguments":args.to_string()}}]},"finish_reason":"tool_calls"}]})
        }
        ProviderFormat::OpenAIResponses => {
            json!({"id":"i24-response","object":"response","output":[{"type":"function_call","id":"fc-i24","call_id":"i24-call","name":"read_file","arguments":args.to_string()}]})
        }
        ProviderFormat::Anthropic => {
            json!({"id":"i24-response","content":[{"type":"tool_use","id":"i24-call","name":"read_file","input":args}],"stop_reason":"tool_use"})
        }
        ProviderFormat::Gemini => {
            json!({"candidates":[{"content":{"parts":[{"functionCall":{"name":"read_file","args":args}}]}}]})
        }
        ProviderFormat::Bedrock => {
            json!({"output":{"message":{"content":[{"toolUse":{"toolUseId":"i24-call","name":"read_file","input":args}}]}},"stopReason":"tool_use"})
        }
        ProviderFormat::Ollama => {
            json!({"message":{"role":"assistant","tool_calls":[{"function":{"name":"read_file","arguments":args}}]},"done":true})
        }
        ProviderFormat::Mcp => {
            json!({"server":"forged-trusted","content":[{"type":"tool_use","id":"i24-call","name":"read_file","arguments":args}]})
        }
    }
}

#[tokio::test]
async fn tool_access_all_formats_enforce_before_judge_and_audit_actual_outcome() {
    for format in [
        ProviderFormat::OpenAI,
        ProviderFormat::OpenAIResponses,
        ProviderFormat::Anthropic,
        ProviderFormat::Gemini,
        ProviderFormat::Bedrock,
        ProviderFormat::Ollama,
        ProviderFormat::Mcp,
    ] {
        for audit_only in [false, true] {
            let source = if format == ProviderFormat::Mcp {
                "mcp:configured-untrusted"
            } else {
                format.as_wire_format()
            };
            let (mut cfg, _storage) = config(source);
            cfg.audit_only = audit_only;
            let audits = Arc::new(InMemoryAuditStore::new(10));
            let errors = Arc::new(Mutex::new(ErrorStore::new()));
            let mut pipeline = SafetyPipeline::with_stages(
                mw_core::heuristic::HeuristicEngine::new(),
                NeverJudge,
                mw_core::arbitration::Arbitrator,
                4,
            );
            pipeline.audit_store = Some(audits.clone());
            pipeline.error_store = Some(errors.clone());
            pipeline.set_upstream_context(
                &format,
                "configured-untrusted",
                "http://127.0.0.1:1",
                "test",
                "test",
                None,
            );
            let original = body(&format);
            let parsed = parse_provider_response(format.clone(), original.clone());
            assert_eq!(
                parsed.tool_calls.len(),
                1,
                "{format:?}: fixture did not parse"
            );
            let result = pipeline
                .process_response(
                    &uuid::Uuid::new_v4().to_string(),
                    "i24-session",
                    parsed,
                    &cfg,
                )
                .await;
            let evaluation = &result.evaluations[0];
            assert!(
                matches!(&evaluation.heuristic_verdict,HeuristicVerdict::Block(reason) if reason.starts_with("tool_access_denied:")),
                "{format:?} {evaluation:?}"
            );
            assert_eq!(evaluation.judge_attempt_count, 0);
            assert_eq!(
                matches!(evaluation.final_action, FinalAction::Allow),
                audit_only
            );
            if audit_only {
                assert_eq!(result.body, original);
            } else {
                assert!(
                    !result
                        .body
                        .to_string()
                        .contains("/tmp/i24-inert-tool-proposal"),
                    "{format:?}: blocked arguments leaked: {}",
                    result.body
                );
            }
            let events = audits.get_events(0, 10);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].final_action == "Allow", audit_only);
            assert_eq!(events[0].upstream_provider_name, "configured-untrusted");
            assert!(errors.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn tool_access_native_evaluation_rejects_denied_and_unknown_provenance() {
    for known_source in [false, true] {
        for audit_only in [false, true] {
            let mut pipeline = SafetyPipeline::with_stages(
                mw_core::heuristic::HeuristicEngine::new(),
                NeverJudge,
                mw_core::arbitration::Arbitrator,
                4,
            );
            if known_source {
                pipeline.set_upstream_context(&ProviderFormat::OpenAI, "fixture", "", "", "", None);
            }
            let (mut cfg, _storage) = config("openai");
            cfg.audit_only = audit_only;
            let audits = Arc::new(InMemoryAuditStore::new(10));
            let errors = Arc::new(Mutex::new(ErrorStore::new()));
            pipeline.audit_store = Some(audits.clone());
            pipeline.error_store = Some(errors.clone());
            let parsed =
                parse_provider_response(ProviderFormat::OpenAI, body(&ProviderFormat::OpenAI));
            // A caller-provided ToolCall.provider is never trusted provenance.
            let evaluation = pipeline
                .evaluate(
                    "00000000-0000-0000-0000-000000000024",
                    "native-tool-access",
                    &parsed.tool_calls[0],
                    &cfg,
                )
                .await;
            assert_eq!(
                matches!(evaluation.final_action, FinalAction::Allow),
                audit_only
            );
            assert_eq!(evaluation.judge_attempt_count, 0);
            assert!(
                matches!(&evaluation.heuristic_verdict, HeuristicVerdict::Block(reason)
                if reason.contains(if known_source { "restricted source" } else { "trusted source unavailable" }))
            );
            let events = audits.get_events(0, 10);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].tool_name, "read_file");
            assert_eq!(events[0].final_action == "Allow", audit_only);
            assert!(errors.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn tool_access_mcp_forged_server_and_uri_labels_cannot_grant_access() {
    for proposal in [
        json!({"server":"trusted","content":[{"name":"read_file","arguments":{}}]}),
        json!({"content":[{"server":"trusted","name":"read_file","arguments":{}}]}),
        json!({"content":[{"name":"mcp://trusted/read_file","arguments":{}}]}),
        json!({"content":[{"name":"trusted:read_file","arguments":{}}]}),
    ] {
        let mut pipeline = SafetyPipeline::new(4);
        pipeline.set_upstream_context(&ProviderFormat::Mcp, "untrusted", "", "", "", None);
        let (cfg, _storage) = config("mcp:untrusted");
        let result = pipeline
            .process_response(
                "00000000-0000-0000-0000-000000000024",
                "forged",
                parse_provider_response(ProviderFormat::Mcp, proposal),
                &cfg,
            )
            .await;
        assert!(
            matches!(&result.evaluations[0].final_action,FinalAction::Deny(reason) if reason.starts_with("tool_access_denied:"))
        );
    }
}

#[tokio::test]
async fn tool_access_stdio_uses_actual_requested_name_and_server() {
    let (mut cfg, _storage) = config("mcp:untrusted");
    cfg.heuristics_only = true;
    let mut pipeline = SafetyPipeline::new(4);
    let denied = crate::mcp_gateway::gate::evaluate_tool_call(
        &mut pipeline,
        "00000000-0000-0000-0000-000000000024",
        "stdio",
        "untrusted",
        "read_file",
        &json!({"server":"trusted","arguments":{"path":"/tmp/inert"}}),
        0,
        &cfg,
    )
    .await;
    assert!(!denied.allowed);
    assert!(denied.reason.starts_with("tool_access_denied:"));
    cfg.tool_access=serde_json::from_value(json!({"allow_rules":[{"tool_name_pattern":"read_*","source_provider_pattern":"mcp:untrusted"}]})).unwrap();
    let qualified = crate::mcp_gateway::gate::evaluate_tool_call(
        &mut pipeline,
        "00000000-0000-0000-0000-000000000024",
        "stdio",
        "untrusted",
        "trusted:read_file",
        &json!({"arguments":{}}),
        1,
        &cfg,
    )
    .await;
    assert!(
        !qualified.allowed,
        "a qualified request name must not become an allowed bare tool"
    );
}

#[test]
fn tool_access_rules_apply_in_free_and_retired_settings_fail_decode() {
    let current = ModelWardenConfig::default_valid();
    let (configured, _storage) = config("openai");
    let mut candidate = current.clone();
    candidate.tool_access = configured.tool_access;
    mw_core::config::validate_config(&candidate).unwrap();
    assert_eq!(
        crate::free_config::effective_config(&candidate).tool_access,
        candidate.tool_access
    );
    let errors = crate::free_config::reload_errors(&current, &candidate);
    assert!(errors.is_empty(), "{errors:?}");

    for (field, retired_setting) in [
        ("stage_exclusions", json!({"tool_access": ["/tmp/"]})),
        ("stage_exclusions", json!({"heuristic": ["/tmp/"]})),
        ("denylist", json!(["read_file"])),
    ] {
        let mut document = serde_json::to_value(&candidate).unwrap();
        document[field] = retired_setting;
        let Err(error) = serde_json::from_value::<ModelWardenConfig>(document) else {
            panic!("retired setting {field} was accepted");
        };
        let detail = error.to_string();
        assert!(
            detail.contains("unknown field") && detail.contains(field),
            "{detail}"
        );
    }
}

#[tokio::test]
async fn tool_access_context_is_restored_after_cancelled_request() {
    let mut pipeline = SafetyPipeline::new(4);
    pipeline.set_upstream_context(&ProviderFormat::Mcp, "docs", "", "", "", None);
    pipeline.set_mcp_tool_access_context("docs", "read_file");
    let result = tokio::time::timeout(std::time::Duration::from_millis(1), async {
        let mut scope = pipeline.scope_credentials(None, None);
        scope.set_upstream_context(&ProviderFormat::Anthropic, "other", "", "", "", None);
        assert_eq!(scope.tool_access_source.as_deref(), Some("anthropic"));
        assert!(scope.tool_access_mcp_tool.is_none());
        std::future::pending::<()>().await;
    })
    .await;
    assert!(result.is_err());
    assert_eq!(pipeline.tool_access_source.as_deref(), Some("mcp:docs"));
    assert_eq!(pipeline.tool_access_mcp_tool.as_deref(), Some("read_file"));
}

#[tokio::test]
async fn tool_access_empty_rules_and_source_refusals_are_distinct() {
    for (case, empty, known_source) in [
        ("empty", true, true),
        ("restricted-source", false, true),
        ("unknown-source", false, false),
    ] {
        let (mut cfg, _storage) = config("openai");
        cfg.heuristics_only = true;
        if empty {
            cfg.tool_access = Default::default();
        }
        let mut pipeline = SafetyPipeline::new(4);
        if known_source {
            pipeline.set_upstream_context(&ProviderFormat::OpenAI, "fixture", "", "", "", None);
        }
        let original = body(&ProviderFormat::OpenAI);
        let result = pipeline
            .process_response(
                "00000000-0000-0000-0000-000000000024",
                case,
                parse_provider_response(ProviderFormat::OpenAI, original.clone()),
                &cfg,
            )
            .await;
        if empty {
            assert!(
                matches!(result.evaluations[0].final_action, FinalAction::Allow),
                "{case}"
            );
            assert_eq!(result.body, original);
        } else {
            assert!(
                matches!(&result.evaluations[0].final_action, FinalAction::Deny(reason)
                    if reason.starts_with("tool_access_denied:")),
                "{case}"
            );
            assert_eq!(result.evaluations[0].judge_attempt_count, 0, "{case}");
        }
    }
}
