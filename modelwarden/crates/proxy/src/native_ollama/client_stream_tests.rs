use super::*;

fn frame(text: &str, newline: &str) -> Bytes {
    Bytes::from(format!(
        "data: {}{newline}{newline}",
        json!({"choices":[{"delta":{"content":text},"finish_reason":null}]})
    ))
}

async fn receive(chunks: Vec<Bytes>, target: WireProtocol, budget: usize) -> (String, bool) {
    let source = futures::stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
    let response = encode(
        Response::new(Body::from_stream(source)),
        target,
        "native-fixture",
        budget,
        None,
        uuid::Uuid::nil(),
    );
    let failure = response
        .extensions()
        .get::<EncodingFailure>()
        .unwrap()
        .clone();
    let mut stream = response.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let mut failed = false;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert_eq!(failed, failure.occurred());
    (String::from_utf8(bytes).unwrap(), failed)
}

async fn receive_with_source(
    chunks: Vec<Bytes>,
    target: WireProtocol,
    budget: usize,
    source_format: ProviderFormat,
    errors: Option<Arc<Mutex<ErrorStore>>>,
) -> (String, bool) {
    let source = futures::stream::iter(chunks.into_iter().map(Ok::<_, std::io::Error>));
    let response = encode_with_source(
        Response::new(Body::from_stream(source)),
        target,
        "native-fixture",
        budget,
        errors,
        uuid::Uuid::nil(),
        source_format,
    );
    let failure = response
        .extensions()
        .get::<EncodingFailure>()
        .unwrap()
        .clone();
    let mut stream = response.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let mut failed = false;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(chunk) => bytes.extend_from_slice(&chunk),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert_eq!(failed, failure.occurred());
    (String::from_utf8(bytes).unwrap(), failed)
}

fn terminal(target: WireProtocol) -> &'static str {
    if target == WireProtocol::Messages {
        "event: message_stop"
    } else {
        "event: response.completed"
    }
}

#[tokio::test]
async fn output_leakage_native_limits_complete_event_and_large_completing_chunk() {
    let text = "x".repeat(10 * 1024);
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        for newline in ["\n", "\r\n"] {
            let event = frame(&text, newline);
            for split in [0, 1, 16, 32] {
                let (wire, failed) = receive(
                    vec![
                        event.slice(..split),
                        event.slice(split..),
                        Bytes::from_static(b"data: [DONE]\n\n"),
                    ],
                    target,
                    32,
                )
                .await;
                assert!(!failed, "only unfinished data is budgeted");
                assert!(wire.contains(&text));
                assert!(wire.contains(terminal(target)));
            }
        }
    }
}

#[tokio::test]
async fn output_leakage_native_limits_all_splits_preserve_utf8_and_delimiters() {
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        for newline in ["\n", "\r\n"] {
            let event = frame("Native 🛡️ text", newline);
            let done = Bytes::from(format!("data: [DONE]{newline}{newline}"));
            for split in 0..=event.len() {
                let mut tail = event[split..].to_vec();
                tail.extend_from_slice(&done);
                let (wire, failed) = receive(
                    vec![event.slice(..split), Bytes::from(tail)],
                    target,
                    event.len(),
                )
                .await;
                assert!(!failed, "split={split} newline={newline:?}");
                assert!(wire.contains("Native 🛡️ text"));
                assert!(wire.contains(terminal(target)));
            }
            let chunks = event
                .iter()
                .chain(done.iter())
                .map(|byte| Bytes::copy_from_slice(&[*byte]))
                .collect();
            let (wire, failed) = receive(chunks, target, event.len()).await;
            assert!(!failed);
            assert!(wire.contains("Native 🛡️ text"));
            assert!(wire.contains(terminal(target)));
        }
    }
}

#[tokio::test]
async fn output_leakage_native_limits_unfinished_suffix_fails_after_visible_prefix() {
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        for coalesced in [false, true] {
            let mut prefix = b": keepalive\n\n".to_vec();
            prefix.extend_from_slice(&frame("Visible prefix", "\n"));
            let mut chunks = if coalesced {
                prefix.extend_from_slice(&[b'x'; 33]);
                vec![Bytes::from(prefix)]
            } else {
                vec![
                    Bytes::from(prefix),
                    Bytes::from(vec![b'x'; 32]),
                    Bytes::from_static(b"x"),
                ]
            };
            // This late delimiter cannot rescue an earlier over-budget read.
            chunks.push(Bytes::from_static(b"\n\ndata: [DONE]\n\n"));
            let (wire, failed) = receive(chunks, target, 32).await;
            assert!(failed);
            assert!(wire.contains("Visible prefix"));
            assert!(!wire.contains(terminal(target)));
        }
    }
}

#[tokio::test]
async fn output_leakage_native_limits_coalesced_events_are_individually_consumed() {
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        let mut coalesced = Vec::new();
        for n in 0..100 {
            coalesced.extend_from_slice(&frame(&format!("inert-{n:03}"), "\n"));
        }
        coalesced.extend_from_slice(b"data: [DONE]\n\n");
        let (wire, failed) = receive(vec![Bytes::from(coalesced)], target, 8).await;
        assert!(!failed);
        for n in 0..100 {
            assert!(wire.contains(&format!("inert-{n:03}")));
        }
        assert!(wire.contains(terminal(target)));
    }
}

#[tokio::test]
async fn output_leakage_native_real_output_item_cap_boundary() {
    // Exercise the production cap through the real stream encoder. One
    // alternating reasoning/text delta opens exactly one output item.
    const OUTPUT_ITEM_LIMIT: usize = 4096;
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        for overflow in [false, true] {
            let item_count = OUTPUT_ITEM_LIMIT + usize::from(overflow);
            let mut chunks = Vec::with_capacity(item_count + 1);
            for index in 0..item_count {
                let delta = if index % 2 == 0 {
                    json!({"reasoning_content":format!("Inert reasoning-{index}")})
                } else {
                    json!({"content":format!("Visible prefix-{index}")})
                };
                chunks.push(Bytes::from(format!(
                    "data: {}\n\n",
                    json!({"choices":[{"delta":delta,"finish_reason":null}]})
                )));
            }
            // A terminal after an overflowing item must not rescue the stream.
            chunks.push(Bytes::from_static(b"data: [DONE]\n\n"));
            let errors = Arc::new(Mutex::new(ErrorStore::new()));
            // receive_with_source also requires the body error and the
            // request-local EncodingFailure flag to agree in both cases.
            let (wire, failed) = receive_with_source(
                chunks,
                target,
                4096,
                ProviderFormat::Ollama,
                Some(errors.clone()),
            )
            .await;
            assert_eq!(failed, overflow, "{target:?} overflow={overflow}");
            assert!(wire.contains("Visible prefix-1"));
            assert!(wire.contains("Visible prefix-4095"));
            assert!(!wire.contains("Inert reasoning-4096"));
            let item_start = if target == WireProtocol::Messages {
                "event: content_block_start"
            } else {
                "event: response.output_item.added"
            };
            assert_eq!(
                wire.lines().filter(|line| *line == item_start).count(),
                OUTPUT_ITEM_LIMIT,
                "{target:?} overflow={overflow}: every allowed item must be emitted"
            );
            assert_eq!(
                wire.contains(terminal(target)),
                !overflow,
                "{target:?} overflow={overflow}: only an allowed stream may finish successfully"
            );
            let store = errors.lock().unwrap();
            let reports = store.all(0, 10);
            assert_eq!(reports.len(), usize::from(overflow));
            if overflow {
                let error = reports[0];
                assert!(error.severity.is_error());
                assert_eq!(
                    error.fingerprint.as_deref(),
                    Some("native_ollama_client_stream")
                );
                assert_eq!(
                    error.metadata.as_ref().unwrap()["classification"],
                    "native_ollama_client_stream"
                );
                assert_eq!(
                    error.message,
                    "native Ollama client response exceeds its output item limit"
                );
            }
        }
    }
}

#[tokio::test]
async fn gemini_client_stream_preserves_tool_thought_signature_for_both_targets() {
    let call = json!({
        "choices":[{"delta":{"tool_calls":[{
            "index":0,
            "id":"gemini-call-a",
            "type":"function",
            "function":{"name":"duplicate","arguments":"{\"value\":1}"},
            "extra_content":{"google":{"thought_signature":"opaque-signature-a"}}
        }]},"finish_reason":"tool_calls"}]
    });
    let frame = Bytes::from(format!("data: {call}\n\n"));
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        let (wire, failed) = receive_with_source(
            vec![frame.clone(), Bytes::from_static(b"data: [DONE]\n\n")],
            target,
            4096,
            ProviderFormat::Gemini,
            None,
        )
        .await;
        assert!(!failed);
        assert!(wire.contains("gemini-call-a"));
        assert!(wire.contains("opaque-signature-a"));
        assert!(wire.contains("thought_signature"));
        assert!(wire.contains(terminal(target)));
    }
}

#[tokio::test]
async fn gemini_client_stream_faults_use_gemini_diagnostics() {
    let errors = Arc::new(Mutex::new(ErrorStore::new()));
    let (wire, failed) = receive_with_source(
        vec![Bytes::from_static(b"data: not-json\n\n")],
        WireProtocol::Messages,
        4096,
        ProviderFormat::Gemini,
        Some(errors.clone()),
    )
    .await;
    assert!(failed);
    assert!(wire.is_empty());
    {
        let store = errors.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].fingerprint.as_deref(),
            Some("native_gemini_client_stream")
        );
        assert!(reports[0].message.contains("native Gemini"));
        assert!(!reports[0].message.contains("Ollama"));
        assert_eq!(
            reports[0].metadata.as_ref().unwrap()["source_format"],
            "gemini"
        );
    }

    let (wire, failed) = receive_with_source(
        vec![Bytes::from_static(b"data: {\"error\":{}}\n\n")],
        WireProtocol::Responses,
        4096,
        ProviderFormat::Gemini,
        None,
    )
    .await;
    assert!(!failed);
    assert!(wire.contains("Native Gemini upstream stream failed"));
    assert!(!wire.contains("Ollama"));
}

/// review #27036, the native client stream's row of the line-end sweep: whatever
/// the safety-processed stream's line ends and chunking, and when its last event
/// ends in a lone CR at the source's end too, the client gets the LF stream's
/// events, for both targets, and the stream never fails.
#[tokio::test]
async fn every_line_end_gives_the_client_the_lf_streams_events() {
    use crate::stream_sse::line_end_sweep::{chunks, events, mixed, shown, sweep};
    let finish = json!({"choices":[{"delta":{},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}});
    let done: Vec<u8> = [
        frame("Native ", "\n"),
        frame("text", "\n"),
        Bytes::from(format!("data: {finish}\n\n")),
        Bytes::from_static(b"data: [DONE]\n\n"),
    ]
    .concat();
    let failed_upstream: Vec<u8> = [
        frame("Native text", "\n"),
        Bytes::from_static(b"data: {\"error\":{\"message\":\"overloaded\"}}\n\n"),
    ]
    .concat();
    let (seed, mut rng, cases) = sweep(12);
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        for lf in [&done, &failed_upstream] {
            let (baseline, failed) = receive(vec![Bytes::from(lf.clone())], target, 4096).await;
            assert!(!failed, "the LF stream completes");
            let expected = events(baseline.as_bytes());
            for case in 0..cases {
                let stream = mixed(lf, &mut rng, case % 2 == 0);
                let pieces = chunks(&stream, &mut rng);
                let sizes: Vec<usize> = pieces.iter().map(Vec::len).collect();
                let (wire, failed) =
                    receive(pieces.into_iter().map(Bytes::from).collect(), target, 4096).await;
                assert_eq!(
                    (events(wire.as_bytes()), failed),
                    (expected.clone(), false),
                    "seed={seed} case={case}: {} cut {sizes:?}",
                    shown(&stream)
                );
            }
        }
    }
}

#[tokio::test]
async fn client_stream_does_not_reflect_upstream_response_id() {
    let chunk = Bytes::from(format!(
        "data: {}\n\n",
        json!({"id":"upstream-spoof-id","choices":[{"delta":{"content":"hello"},"finish_reason":null}]})
    ));
    let done = Bytes::from_static(b"data: [DONE]\n\n");
    for target in [WireProtocol::Messages, WireProtocol::Responses] {
        let (wire, failed) = receive(vec![chunk.clone(), done.clone()], target, 4096).await;
        assert!(!failed);
        assert!(
            !wire.contains("upstream-spoof-id"),
            "upstream id leaked into {target:?} wire output: {wire}"
        );
    }
}
