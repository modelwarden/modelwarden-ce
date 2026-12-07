//! Real WebSocket frames, with the same independent tool-stream decoder as SSE.
use super::*;
use futures::{SinkExt, StreamExt};
use serde_json::json;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest},
};

struct Client {
    socket: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Client {
    async fn finish(mut self) {
        tokio::time::timeout(Duration::from_secs(5), self.socket.close(None))
            .await
            .expect("WebSocket close deadline")
            .unwrap();
    }

    async fn connect(router: Router) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let mut request = format!("ws://{address}/v1/responses")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {KEY}").parse().unwrap());
        request.headers_mut().insert(
            "x-modelwarden-session",
            "allocation-websocket".parse().unwrap(),
        );
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_tungstenite::connect_async(request),
        )
        .await;
        if !matches!(result, Ok(Ok(_))) {
            server.abort();
        }
        let (socket, response) = result.expect("WebSocket handshake deadline").unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        Self { socket, server }
    }

    async fn tools(&mut self) -> Vec<DeliveredTool> {
        tokio::time::timeout(Duration::from_secs(20), async {
            self.socket
                .send(Message::Text(
                    json!({
                        "type":"response.create", "model":"fixture", "input":"hello"
                    })
                    .to_string()
                    .into(),
                ))
                .await
                .unwrap();
            let mut sse = String::new();
            for _ in 0..32 {
                let message = self
                    .socket
                    .next()
                    .await
                    .expect("WebSocket remains connected")
                    .unwrap();
                let Message::Text(text) = message else {
                    panic!("unexpected WebSocket frame: {message:?}");
                };
                let value: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                let kind = value["type"].as_str().expect("Responses event type");
                assert_ne!(kind, "error", "{value}");
                sse.push_str(&format!("event: {kind}\ndata: {text}\n\n"));
                if kind == "response.completed" {
                    return streaming::delivered_tools(Wire::Responses, &sse);
                }
            }
            panic!("Responses WebSocket omitted completion");
        })
        .await
        .expect("WebSocket response deadline")
    }
}

#[tokio::test]
async fn saved_rules_change_on_the_next_request_of_one_websocket() {
    const COMMAND: &str = "echo allocation-websocket";
    const CALL: &str = "call-allocation-websocket";
    let fixture = fixture_with_reply(
        Wire::Responses,
        true,
        true,
        streaming::tool_reply(Wire::Responses, CALL, COMMAND),
        |config| {
            config.approvals.mode = mw_core::config::ApprovalsMode::Off;
            config.loop_prevention.enabled = false;
        },
    )
    .await;
    let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Deny).await;
    let mut client = Client::connect(fixture.router.clone()).await;
    for (index, verdict) in [
        AllocationVerdict::Deny,
        AllocationVerdict::Allow,
        AllocationVerdict::Ask,
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            let current = fixture.state.allocations_runtime.snapshot().await;
            fixture
                .state
                .allocations_runtime
                .mutate(
                    current.snapshot.version,
                    AllocationMutation::Edit {
                        id: id.clone(),
                        draft: AllocationDraft {
                            tool_name: "bash".into(),
                            kind: AllocationKind::Exact,
                            pattern: COMMAND.into(),
                            verdict,
                            confidence: 99,
                            risk_tier: 1,
                            pinned: false,
                            route_scope: None,
                        },
                    },
                    chrono::Utc::now(),
                )
                .await
                .unwrap();
        }
        let tools = client.tools().await;
        match verdict {
            AllocationVerdict::Deny => {
                assert_disarmed_tool(Wire::Responses, &tools, CALL, &format!("allocation:{id}"))
            }
            AllocationVerdict::Allow => assert_eq!(
                tools,
                vec![DeliveredTool {
                    call_id: CALL.into(),
                    name: "bash".into(),
                    arguments: json!({"command":COMMAND})
                }]
            ),
            AllocationVerdict::Ask => assert_disarmed_tool(
                Wire::Responses,
                &tools,
                CALL,
                crate::streaming::ASK_BLOCK_REASON,
            ),
        }
        let events = fixture.state.audit_store.events();
        assert_eq!(events.len(), index + 1);
        let event = &events[index];
        assert_eq!(event.allocation_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            event.allocation_observation_status,
            Some(AllocationObservationStatus::Applied)
        );
        assert_eq!(event.decision_source, "allocation");
        assert_eq!(event.tool_args_redacted["command"], COMMAND);
        assert_eq!(
            event.final_action,
            match verdict {
                AllocationVerdict::Deny => format!("Deny (allocation:{id})"),
                AllocationVerdict::Allow => "Allow".into(),
                AllocationVerdict::Ask => "Ask".into(),
            }
        );
        let runtime = fixture.state.allocations_runtime.snapshot().await;
        let entry = runtime
            .snapshot
            .document
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap();
        assert_eq!(entry.counts.seen, 1);
        assert_eq!(
            entry.counts.allowed,
            u64::from(verdict == AllocationVerdict::Allow)
        );
        assert_eq!(
            entry.counts.denied,
            u64::from(verdict == AllocationVerdict::Deny)
        );
        assert_eq!(
            entry.counts.asked,
            u64::from(verdict == AllocationVerdict::Ask)
        );
        assert_receiver(&fixture, true, index + 1);
        assert!(fixture.state.error_store.lock().unwrap().is_empty());
    }
    client.finish().await;
}

#[tokio::test]
async fn saved_allow_cannot_override_a_hard_block_over_websocket() {
    const COMMAND: &str = "rm -rf /";
    const CALL: &str = "call-allocation-websocket-hard-block";
    let fixture = fixture_with_reply(
        Wire::Responses,
        true,
        true,
        streaming::tool_reply(Wire::Responses, CALL, COMMAND),
        |_| {},
    )
    .await;
    let id = add_allocation(&fixture, COMMAND, AllocationVerdict::Allow).await;
    let mut client = Client::connect(fixture.router.clone()).await;
    let tools = client.tools().await;
    let events = fixture.state.audit_store.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    let reason = event
        .heuristic_result
        .strip_prefix("block:")
        .expect("mandatory block");
    assert_disarmed_tool(Wire::Responses, &tools, CALL, reason);
    assert_eq!(event.allocation_id, None);
    assert_eq!(event.allocation_observation_status, None);
    assert_eq!(event.final_action, format!("Deny ({reason})"));
    let runtime = fixture.state.allocations_runtime.snapshot().await;
    let entry = runtime
        .snapshot
        .document
        .entries
        .iter()
        .find(|entry| entry.id == id)
        .unwrap();
    assert_eq!(entry.counts.seen, 0);
    assert_receiver(&fixture, true, 1);
    assert!(fixture.state.error_store.lock().unwrap().is_empty());
    client.finish().await;
}
