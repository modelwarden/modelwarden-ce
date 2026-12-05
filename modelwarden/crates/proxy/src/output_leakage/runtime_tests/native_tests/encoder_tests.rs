use super::*;

async fn encoder_failure(bypass: bool) {
    for command in [
        "native-output-item-limit",
        "native-output-item-limit tool-fixture",
        "native-output-item-limit terminal-limit tool-fixture",
        "native-output-item-limit terminal-limit",
    ] {
        for ingress in ["/v1/messages", "/v1/responses"] {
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
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "headers precede the body failure"
            );
            let encoding_failure = response
                .extensions()
                .get::<crate::native_ollama::client_stream::EncodingFailure>()
                .expect("native response must carry its encoder failure flag")
                .clone();
            let mut source = response.into_body().into_data_stream();
            let mut received = Vec::new();
            let mut failed = false;
            let started = std::time::Instant::now();
            let mut last_progress = started;
            let mut received_chunks = 0usize;
            let mut body_errors = 0usize;
            // This cap-stress case includes thousands of real encoder items
            // and Replay persistence before the client receives the error.
            // Keep a finite test-only allowance, without changing either cap:
            // 30 s without progress is a stall, and the whole drain is bounded
            // at 120 s (native W3 x64 v76: every chunk by ~23.7 s, the final
            // error 8.7 s later while ~3300 lib tests ran in parallel).
            let mut stalled = false;
            let drained = tokio::time::timeout(Duration::from_secs(120), async {
                loop {
                    let Ok(next) =
                        tokio::time::timeout(Duration::from_secs(30), source.next()).await
                    else {
                        stalled = true;
                        break;
                    };
                    let Some(chunk) = next else { break };
                    last_progress = std::time::Instant::now();
                    match chunk {
                        Ok(bytes) => {
                            received_chunks += 1;
                            received.extend_from_slice(&bytes);
                        }
                        Err(_) => {
                            body_errors += 1;
                            failed = true;
                            break;
                        }
                    }
                }
            })
            .await;
            // Diagnostics must not block behind the very finalizer or store
            // contention they are intended to identify. None means unavailable.
            let error_counts = world.build.error_store.try_lock().ok().map(|errors| {
                let encoder_errors = errors
                    .all(0, errors.len())
                    .iter()
                    .filter(|error| {
                        error.metadata.as_ref().is_some_and(|value| {
                            value["classification"] == "native_ollama_client_stream"
                        })
                    })
                    .count();
                (errors.len(), encoder_errors)
            });
            eprintln!(
                "native encoder fixture: ingress={ingress} command={command:?} bypass={bypass} \
                 timed_out={} stalled={stalled} elapsed_ms={} last_progress_ms={} chunks={received_chunks} \
                 bytes={} body_errors={body_errors} encoding_failure={} \
                 error_counts_total_and_encoder={error_counts:?}",
                drained.is_err(),
                started.elapsed().as_millis(),
                last_progress.elapsed().as_millis(),
                received.len(),
                encoding_failure.occurred(),
            );
            assert!(
                !stalled,
                "native encoder body drain made no progress for 30 seconds; see case diagnostics"
            );
            drained.expect("native encoder body drain exceeded 120 seconds; see case diagnostics");
            assert!(
                failed,
                "fixture must reach the final encoder's output-item limit"
            );
            drop(source);
            assert!(
                std::str::from_utf8(&received)
                    .unwrap()
                    .contains("Visible prefix")
            );
            let has_tools = command.contains("tool-fixture");
            {
                let errors = world.build.error_store.lock().unwrap();
                let records = errors.all(0, 100);
                let error = records
                    .iter()
                    .find(|error| {
                        error.metadata.as_ref().is_some_and(|value| {
                            value["classification"] == "native_ollama_client_stream"
                        })
                    })
                    .expect("actual encoder failure belongs in Errors");
                assert!(error.severity.is_error());
                assert_eq!(
                    error.message,
                    "native Ollama client response exceeds its output item limit"
                );
                assert!(
                    error.metadata.as_ref().unwrap()["trace_id"]
                        .as_str()
                        .is_some_and(|id| !id.is_empty())
                );
            }
            let audits = world.build.audit_store.events();
            // Nonterminal tool deltas have not reached evaluation when early
            // text encoding fails. A terminal batch evaluates both calls first.
            let evaluated = !bypass && has_tools && command.contains("terminal-limit");
            assert_eq!(
                audits.len(),
                if evaluated { 2 } else { 0 },
                "{ingress} {command} bypass={bypass}"
            );
            assert!(
                audits
                    .iter()
                    .all(|event| event.trace_id.is_some_and(|id| !id.is_nil()))
            );
            assert!(audits.iter().all(|event| event.tool_name == "bash"));
            if evaluated {
                assert_eq!(
                    audits
                        .iter()
                        .filter(|event| event.final_action.starts_with("Deny"))
                        .count(),
                    1
                );
                assert_eq!(
                    audits
                        .iter()
                        .filter(|event| event.final_action == "Allow")
                        .count(),
                    1
                );
            }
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

#[tokio::test]
async fn output_leakage_native_encoder_failure_is_not_client_cancellation() {
    encoder_failure(false).await;
}
