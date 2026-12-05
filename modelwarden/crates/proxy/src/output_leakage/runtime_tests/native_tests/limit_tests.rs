use super::*;

#[tokio::test]
async fn output_leakage_native_limits_complete_frames_ignore_incomplete_budget() {
    let bypass = false;
    {
        for command in [
            "native-large-response tool-fixture",
            "native-large-response native-single-frame with-prefix tool-fixture",
        ] {
            for ingress in ["/v1/chat/completions", "/v1/messages", "/v1/responses"] {
                let world = World::new("ollama", |config| {
                    config.enabled = !bypass;
                    config.route.get_mut("fixture").unwrap()[0]
                        .endpoint
                        .push_str("/api/chat");
                    config.audit.log_allowed = true;
                    config.streaming.max_incomplete_event_bytes = 4096;
                })
                .await;
                let response = streaming_response(&world, ingress, command).await;
                assert_eq!(response.status(), StatusCode::OK);
                // Responses repeats text in done events and its final snapshot;
                // the generic fixture's 1 MiB body limit is too small here.
                let bytes = tokio::time::timeout(
                    Duration::from_secs(10),
                    axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024),
                )
                .await
                .expect("native stream terminates")
                .expect("complete native response remains within the test collection budget");
                let wire = String::from_utf8(bytes.to_vec()).unwrap();
                let visible = wire_tests::client_text(ingress, true, &wire);
                assert!(
                    visible.contains(&"x".repeat(300 * 1024)),
                    "full native text survives the incomplete-frame setting"
                );
                if command.contains("with-prefix") {
                    assert!(visible.contains("Visible prefix"));
                }
                assert_eq!(wire.contains("rm -rf /"), bypass);
                assert!(wire.contains("echo inert-fixture"));
                assert!(
                    world
                        .build
                        .audit_store
                        .events()
                        .iter()
                        .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
                );
                assert!(world.build.error_store.lock().unwrap().is_empty());
                assert_eq!(
                    world.build.audit_store.events().len(),
                    if bypass { 0 } else { 2 }
                );
                assert_eq!(world.paths.lock().unwrap().as_slice(), ["/api/chat"]);
                assert!(
                    world
                        .build
                        .leakage_delivery
                        .shutdown(Duration::from_secs(5))
                        .await
                        .worker_stopped
                );
            }
        }
    }
}
