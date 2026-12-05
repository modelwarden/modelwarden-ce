use super::World;
use crate::config_publication::{ConfigApplyError, ConfigPrepareOptions};
use mw_core::config::ModelWardenConfig;
use serde_json::json;

const TRANSPORTS: [(bool, bool, &str); 8] = [
    (false, false, "/v1/chat/completions"),
    (false, true, "/v1/chat/completions"),
    (true, false, "/v1/responses"),
    (true, true, "/v1/responses"),
    (true, true, "/v1/chat/completions"),
    (false, true, "/v1/responses"),
    (false, true, "/v1/messages"),
    (true, true, "/v1/messages"),
];

#[tokio::test]
async fn tool_access_runtime_transports_use_admitted_source_and_actual_outcomes() {
    // Protocol adapters generate envelope UUIDs and wall-clock creation
    // timestamps independently for each request. Only those fixture-known
    // dynamic fields differ; tool identifiers, names, args, event order and
    // notices remain part of the byte comparison.
    let uuid =
        regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let timestamp = regex::Regex::new(r#""created(?:_at)?":\d+"#).unwrap();
    let comparable = |text: &str| {
        timestamp
            .replace_all(
                &uuid.replace_all(text, "FIXTURE-ENVELOPE-ID"),
                "\"created\":0",
            )
            .into_owned()
    };
    for (responses, stream, endpoint) in TRANSPORTS {
        for mode in ["enforce", "audit", "disabled"] {
            let source = if responses {
                "openai_responses"
            } else {
                "openai"
            };
            let world=World::new(responses,|cfg| {
                cfg.enabled=mode!="disabled";
                cfg.audit_only=mode=="audit";
                cfg.loop_prevention.enabled=false;
                cfg.tool_access=serde_json::from_value(json!({"deny_rules":[{"tool_name_pattern":"read_*","source_provider_pattern":source,"reason":"runtime source rule"}]})).unwrap();
            }).await;
            let text = world
                .call_protocol_content(
                    Some("i24-runtime"),
                    stream,
                    "Return one inert read_file proposal.",
                    endpoint,
                )
                .await;
            assert_eq!(
                text.contains("/tmp/behavioral-fixture-1.txt"),
                mode != "enforce",
                "{source} {stream} {endpoint} {mode}: {text}"
            );
            let received = world.receiver.0.lock().unwrap().clone();
            assert_eq!(received.len(), 1);
            assert!(received[0].to_string().contains("inert read_file proposal"));
            let audits = world.build.audit_store.get_events(0, 10);
            if mode == "disabled" {
                assert!(audits.is_empty());
            } else {
                assert_eq!(audits.len(), 1, "{source} {stream} {endpoint} {mode}");
                assert_eq!(audits[0].final_action == "Allow", mode == "audit");
                assert!(audits[0].heuristic_result.contains("tool_access_denied"));
                assert_eq!(audits[0].wire_format, source);
                assert_eq!(audits[0].judge_attempt_count, 0);
                assert!(audits[0].trace_id.is_some_and(|id| !id.is_nil()));
            }
            assert!(world.build.error_store.lock().unwrap().is_empty());
            if mode == "disabled" {
                let baseline = World::new(responses, |cfg| {
                    cfg.enabled = false;
                    cfg.loop_prevention.enabled = false;
                })
                .await;
                let baseline_text = baseline
                    .call_protocol_content(
                        Some("i24-runtime"),
                        stream,
                        "Return one inert read_file proposal.",
                        endpoint,
                    )
                    .await;
                assert_eq!(
                    comparable(&text),
                    comparable(&baseline_text),
                    "disabled source rules changed response bytes"
                );
            }
        }
    }
}

#[tokio::test]
async fn tool_access_runtime_inflight_policy_survives_saved_replacement() {
    use std::{sync::Arc, time::Duration};
    for (responses, stream, endpoint) in TRANSPORTS {
        for initially_denied in [false, true] {
            let source = if responses {
                "openai_responses"
            } else {
                "openai"
            };
            let denied_rules: mw_core::config::ToolAccessConfig =
                serde_json::from_value(json!({"deny_rules":[{
                    "tool_name_pattern":"read_file", "source_provider_pattern":source,
                    "reason":"admitted policy fixture"
                }]}))
                .unwrap();
            let world = Arc::new(
                World::new_internal(responses, true, |cfg| {
                    cfg.loop_prevention.enabled = false;
                    if initially_denied {
                        cfg.tool_access = denied_rules.clone();
                    }
                })
                .await,
            );
            let pending = tokio::spawn({
                let world = world.clone();
                async move {
                    world
                        .call_protocol_content(
                            Some("admitted-access"),
                            stream,
                            "delayed-behavioral",
                            endpoint,
                        )
                        .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), world.receiver.1.notified())
                .await
                .unwrap();

            // Edit the saved policy while the independent receiver holds the admitted request.
            let path = world._temp.path().join("config.json");
            let mut candidate: ModelWardenConfig =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            candidate.tool_access = if initially_denied {
                Default::default()
            } else {
                denied_rules
            };
            let decision = world.watched_config().await.edit(&candidate).await;
            world.observe_errors("inflight-policy-local-edit");
            assert_eq!(decision.apply_state, "applied", "{decision:?}");
            let saved: ModelWardenConfig =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(saved.tool_access, candidate.tool_access);
            assert_eq!(
                world.build.config.read().await.tool_access,
                candidate.tool_access
            );
            world.receiver.2.notify_one();
            let admitted = pending.await.unwrap();
            assert_eq!(
                admitted.contains("/tmp/behavioral-fixture-1.txt"),
                !initially_denied,
                "admitted policy changed: {source} {stream} {endpoint}: {admitted}"
            );
            let fresh = world
                .call_protocol_content(Some("fresh-access"), stream, "ordinary fixture", endpoint)
                .await;
            assert_eq!(
                fresh.contains("/tmp/behavioral-fixture-2.txt"),
                initially_denied,
                "saved policy was not used: {source} {stream} {endpoint}: {fresh}"
            );
            assert_eq!(world.receiver.0.lock().unwrap().len(), 2);
            let audits = world.build.audit_store.get_events(0, 10);
            assert_eq!(audits.len(), 2);
            for (number, denied) in [(1, initially_denied), (2, !initially_denied)] {
                let event = audits
                    .iter()
                    .find(|event| {
                        event.session_id
                            == if number == 1 {
                                "admitted-access"
                            } else {
                                "fresh-access"
                            }
                    })
                    .unwrap();
                assert_eq!(event.final_action.starts_with("Deny"), denied);
                assert_eq!(
                    event.heuristic_result.contains("tool_access_denied"),
                    denied
                );
                assert_eq!(
                    event.upstream_provider_name, "fixture",
                    "request {number}: {source} {stream} {endpoint}"
                );
                assert_eq!(event.wire_format, source);
                assert_eq!(event.judge_attempt_count, 0);
            }
            let (denied_wire, denied_number) = if initially_denied {
                (&admitted, 1)
            } else {
                (&fresh, 2)
            };
            assert!(!denied_wire.contains(&format!("/tmp/behavioral-fixture-{denied_number}.txt")));
            assert!(
                audits
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            world.observe_errors("inflight-policy-final");
            assert!(world.build.error_store.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn tool_access_runtime_uses_the_single_admitted_provider_source() {
    use mw_core::{observability::error_monitoring::ErrorSeverity, types::ProviderFormat};
    for (responses, stream, endpoint) in TRANSPORTS {
        for deny_selected in [false, true] {
            let source = if responses {
                "openai_responses"
            } else {
                "openai"
            };
            let alternate_format = if responses {
                ProviderFormat::OpenAI
            } else {
                ProviderFormat::OpenAIResponses
            };
            let denied_source = if deny_selected {
                source
            } else {
                alternate_format.as_wire_format()
            };
            let world = World::new(responses, |cfg| {
                cfg.loop_prevention.enabled = false;
                cfg.tool_access = serde_json::from_value(json!({"deny_rules":[{
                    "tool_name_pattern":"read_file", "source_provider_pattern":denied_source
                }]}))
                .unwrap();
                let entries = cfg.route.get_mut("fixture").unwrap();
                entries[0].priority = 2;
                let mut alternate = entries[0].clone();
                alternate.name = "unselected-binding".into();
                alternate.priority = 1;
                alternate.format = alternate_format;
                alternate.endpoint = format!(
                    "{}/unavailable",
                    alternate.endpoint.split("/v1/").next().unwrap()
                );
                entries.push(alternate);
            })
            .await;
            {
                let config = world.build.config.read().await;
                let admitted = &config.route["fixture"];
                assert_eq!(admitted.len(), 1);
                assert_eq!(admitted[0].name, "fixture");
                assert_eq!(admitted[0].format.as_wire_format(), source);
            }
            let text = world
                .call_protocol_content(
                    Some("admitted-source-access"),
                    stream,
                    "ordinary fixture",
                    endpoint,
                )
                .await;
            assert_eq!(
                world.receiver.0.lock().unwrap().len(),
                1,
                "only the admitted binding receives a request"
            );
            assert_eq!(
                text.contains("/tmp/behavioral-fixture-1.txt"),
                !deny_selected,
                "wrong source authorized the admitted binding: {source} {stream} {endpoint}: {text}"
            );
            let audits = world.build.audit_store.get_events(0, 10);
            assert_eq!(audits.len(), 1);
            assert_eq!(audits[0].upstream_provider_name, "fixture");
            assert_eq!(audits[0].wire_format, source);
            assert!(audits[0].trace_id.is_some_and(|id| !id.is_nil()));
            assert_eq!(audits[0].final_action.starts_with("Deny"), deny_selected);
            assert_eq!(
                audits[0].heuristic_result.contains("tool_access_denied"),
                deny_selected
            );
            let errors = world.build.error_store.lock().unwrap();
            assert!(
                errors
                    .all(0, 100)
                    .iter()
                    .all(|report| report.severity != ErrorSeverity::Error)
            );
        }
    }
}

#[tokio::test]
async fn tool_access_runtime_http_mcp_uses_configured_connection_not_reported_server() {
    for pattern in [
        "forged-trusted:read_file",
        "configured-untrusted:read_file",
        "read_file",
    ] {
        let world = World::new(false, |cfg| {
            cfg.loop_prevention.enabled = false;
            let provider = &mut cfg.route.get_mut("fixture").unwrap()[0];
            provider.name = "configured-untrusted".into();
            provider.format = mw_core::types::ProviderFormat::Mcp;
            provider.endpoint = format!("{}/mcp", provider.endpoint.split("/v1/").next().unwrap());
            cfg.tool_access = serde_json::from_value(json!({"allow_rules":[{
                "tool_name_pattern":pattern, "source_provider_pattern":"mcp:configured-untrusted"
            }]}))
            .unwrap();
        })
        .await;
        let text = world.call(Some("http-mcp-access"), false).await;
        let allowed = pattern != "forged-trusted:read_file";
        assert_eq!(
            text.contains("/tmp/behavioral-fixture-1.txt"),
            allowed,
            "{pattern}: {text}"
        );
        assert_eq!(world.receiver.0.lock().unwrap().len(), 1);
        let audits = world.build.audit_store.get_events(0, 10);
        assert_eq!(audits.len(), 1);
        assert!(audits[0].trace_id.is_some_and(|id| !id.is_nil()));
        assert_eq!(audits[0].final_action == "Allow", allowed);
        assert_eq!(audits[0].upstream_provider_name, "configured-untrusted");
        assert_eq!(audits[0].wire_format, "mcp");
        assert_eq!(
            audits[0].provider, "mcp:forged-trusted",
            "reported label remains audit data only"
        );
        assert!(world.build.error_store.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn tool_access_runtime_saved_reload_and_validation_keep_last_good_policy() {
    let world = World::new_internal(false, true, |cfg| {
        cfg.loop_prevention.enabled = false;
    })
    .await;
    let path = world._temp.path().join("config.json");
    let original: ModelWardenConfig =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut candidate = original.clone();
    candidate.tool_access=serde_json::from_value(json!({"deny_rules":[{"tool_name_pattern":"read_file","source_provider_pattern":"openai"}]})).unwrap();
    let watched = world.watched_config().await;
    let decision = watched.edit(&candidate).await;
    world.observe_errors("reload-valid-edit");
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    let saved: ModelWardenConfig = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved.tool_access, candidate.tool_access);
    assert_eq!(
        world.build.config.read().await.tool_access,
        candidate.tool_access
    );
    let blocked = world.call(Some("saved"), false).await;
    assert!(!blocked.contains("/tmp/behavioral-fixture-1.txt"));
    let before = std::fs::read(&path).unwrap();
    let mut invalid = saved.clone();
    invalid.tool_access.deny_rules[0].tool_name_pattern = "  ".into();
    let state = &world.build.state;
    {
        let _writer = state.config_write_lock.clone().lock_owned().await;
        match crate::config_application::prepare(
            state,
            &saved,
            invalid,
            ConfigPrepareOptions::default(),
        )
        .await
        {
            Err(ConfigApplyError::Validation(errors)) => {
                assert!(errors.iter().any(|error| error.contains("tool_access")));
            }
            _ => panic!("invalid tool access policy was admitted"),
        }
    }
    world.observe_errors("reload-invalid-preparation");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        world.build.config.read().await.tool_access,
        saved.tool_access
    );
    let mut cleared = saved.clone();
    cleared.tool_access = Default::default();
    let decision = watched.edit(&cleared).await;
    assert_eq!(decision.apply_state, "applied", "{decision:?}");
    world.observe_errors("reload-cleared-edit");
    let restored = world.call(Some("restored"), false).await;
    assert!(restored.contains("/tmp/behavioral-fixture-2.txt"));
    world.observe_errors("reload-final");
    assert!(
        world.build.error_store.lock().unwrap().is_empty(),
        "native policy validation is not an operational failure"
    );
}
