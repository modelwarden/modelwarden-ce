//! Route-scoped grants must follow routing identity, not transport conversion.
use super::*;
use serde_json::json;

const COMMAND: &str = "echo scoped-allocation";
const CALL: &str = "call-scoped-allocation";
const PROVIDER_MODEL: &str = "upstream-concrete-model";

#[tokio::test]
async fn alias_requests_match_canonical_scope_across_protocols_and_modes() {
    check_scope(false).await;
}

#[tokio::test]
async fn glob_requests_match_raw_model_scope_across_protocols_and_modes() {
    check_scope(true).await;
}

async fn check_scope(glob: bool) {
    let (requested_model, route_key, expected_scope, wrong_scope) = if glob {
        ("raw-model-X", "raw-model-*", "raw-model-X", "raw-model-*")
    } else {
        (
            "client-alias",
            "canonical-route",
            "canonical-route",
            "client-alias",
        )
    };
    for client in WIRES {
        for upstream in WIRES {
            for stream in [false, true] {
                eprintln!(
                    "scope: glob={glob} client={client:?} upstream={upstream:?} stream={stream}"
                );
                let reply = if stream {
                    streaming::tool_reply(upstream, CALL, COMMAND)
                } else {
                    upstream.tool_reply(CALL, COMMAND)
                };
                let fixture = fixture_with_reply(upstream, true, true, reply, |config| {
                    let mut providers = config.route.remove("fixture").unwrap();
                    providers[0].model = PROVIDER_MODEL.into();
                    config.route.insert(route_key.into(), providers);
                    if !glob {
                        config
                            .model_aliases
                            .insert(requested_model.into(), route_key.into());
                    }
                })
                .await;
                // These entries must not match. Including Deny makes an
                // incorrect fallback visible even before the correct entry exists.
                let wrong_id = add_scoped_allocation(
                    &fixture,
                    COMMAND,
                    AllocationVerdict::Deny,
                    Some(wrong_scope),
                )
                .await;
                let provider_id = add_scoped_allocation(
                    &fixture,
                    COMMAND,
                    AllocationVerdict::Deny,
                    Some(PROVIDER_MODEL),
                )
                .await;
                let baseline = response_tools_for_model(
                    &fixture.router,
                    client,
                    "scoped-baseline",
                    stream,
                    requested_model,
                )
                .await;
                assert_eq!(
                    baseline,
                    vec![DeliveredTool {
                        call_id: CALL.into(),
                        name: "bash".into(),
                        arguments: json!({"command":COMMAND})
                    }]
                );
                let baseline_events = fixture.state.audit_store.events();
                assert_eq!(baseline_events.len(), 1);
                assert_eq!(baseline_events[0].allocation_id, None);
                assert_eq!(baseline_events[0].final_action, "Allow");

                let correct_id = add_scoped_allocation(
                    &fixture,
                    COMMAND,
                    AllocationVerdict::Deny,
                    Some(expected_scope),
                )
                .await;
                let blocked = response_tools_for_model(
                    &fixture.router,
                    client,
                    "scoped-active",
                    stream,
                    requested_model,
                )
                .await;
                assert_disarmed_tool(client, &blocked, CALL, &format!("allocation:{correct_id}"));
                let events = fixture.state.audit_store.events();
                assert_eq!(events.len(), 2);
                let event = &events[1];
                assert_eq!(event.allocation_id.as_deref(), Some(correct_id.as_str()));
                assert_eq!(
                    event.allocation_observation_status,
                    Some(AllocationObservationStatus::Applied)
                );
                assert_eq!(
                    event.final_action,
                    format!("Deny (allocation:{correct_id})")
                );
                assert_eq!(event.decision_source, "allocation");
                assert_eq!(event.tool_args_redacted["command"], COMMAND);
                assert_eq!(event.upstream_model, PROVIDER_MODEL);
                assert_eq!(event.route_model, requested_model);
                assert_eq!(fixture.receipts.load(Ordering::SeqCst), 2);
                {
                    let requests = fixture.requests.lock().unwrap();
                    assert_eq!(requests.len(), 2);
                    for request in requests.iter() {
                        assert_eq!(request["model"], PROVIDER_MODEL);
                        assert_eq!(request["stream"].as_bool().unwrap_or(false), stream);
                    }
                }
                let runtime = fixture.state.allocations_runtime.snapshot().await;
                for id in [&correct_id, &wrong_id, &provider_id] {
                    let entry = runtime
                        .snapshot
                        .document
                        .entries
                        .iter()
                        .find(|entry| &entry.id == id)
                        .unwrap();
                    let expected = u64::from(id == &correct_id);
                    assert_eq!(entry.counts.seen, expected);
                    assert_eq!(entry.counts.denied, expected);
                    assert_eq!(entry.counts.allowed, 0);
                    assert_eq!(entry.counts.asked, 0);
                }
                assert!(fixture.state.error_store.lock().unwrap().is_empty());
            }
        }
    }
}
