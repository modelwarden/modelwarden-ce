use super::*;
use serde_json::json;

#[test]
fn native_ollama_request_preserves_private_instruction_history_tools_and_controls() {
    let input = json!({
        "model":"fixture", "stream":true,
        "messages":[
            {"role":"developer","content":"Keep private: MWVERIFY_inert_fixture"},
            {"role":"user","content":[{"type":"text","text":"Before 🛡️"},{"type":"text","text":" after"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AQID"}}]},
            {"role":"assistant","content":null,"reasoning_content":"inert reasoning","tool_calls":[{"id":"same-1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"one\"}"}},{"id":"same-2","type":"function","function":{"name":"read_file","arguments":{"path":"two"}}}]},
            {"role":"tool","tool_call_id":"same-1","name":"read_file","content":"inert result"}
        ],
        "max_completion_tokens":321,"temperature":0.3,"top_p":0.8,"seed":42,
        "stop":"END","options":{"num_ctx":4096},"reasoning_effort":"high",
        "response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}},
        "stream_options":{"include_usage":true},"tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object"}}}]
    });
    let original = input.clone();
    let native = from_chat_request(&input).unwrap();
    assert_eq!(input, original, "conversion cannot modify caller input");
    assert_eq!(
        native["messages"][0],
        json!({"role":"system","content":"Keep private: MWVERIFY_inert_fixture"})
    );
    assert_eq!(
        native["messages"][1],
        json!({"role":"user","content":"Before 🛡️ after","images":["AQID"]})
    );
    assert_eq!(native["messages"][2]["thinking"], "inert reasoning");
    assert_eq!(
        native["messages"][2]["tool_calls"],
        json!([
            {"id":"same-1","function":{"name":"read_file","arguments":{"path":"one"}}},
            {"id":"same-2","function":{"name":"read_file","arguments":{"path":"two"}}}
        ])
    );
    assert_eq!(
        native["messages"][3],
        json!({"role":"tool","content":"inert result","tool_call_id":"same-1","tool_name":"read_file"})
    );
    assert_eq!(
        native["options"],
        json!({"num_ctx":4096,"num_predict":321,"temperature":0.3,"top_p":0.8,"seed":42,"stop":["END"]})
    );
    assert_eq!(native["think"], "high");
    assert_eq!(native["format"], json!({"type":"object"}));
    assert_eq!(native["tools"], input["tools"]);
    assert!(native.get("stream_options").is_none());
}

fn chat() -> Value {
    json!({"model":"fixture","messages":[{"role":"user","content":"inert"}]})
}

#[test]
fn native_ollama_request_validates_native_controls_and_rejects_unrepresentable_message_metadata() {
    for (key, value) in [
        ("think", json!(3)),
        ("format", json!("xml")),
        ("keep_alive", json!({})),
        ("logprobs", json!("true")),
        ("truncate", json!(0)),
        ("shift", json!([])),
        ("top_logprobs", json!(-1)),
    ] {
        let mut input = chat();
        input[key] = value;
        assert_eq!(
            from_chat_request(&input),
            Err(CodecError::InvalidRequest),
            "{key}"
        );
    }
    let mut input = chat();
    input["messages"][0]["name"] = json!("participant");
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::UnsupportedParameter)
    );
    input["messages"][0].as_object_mut().unwrap().remove("name");
    input["messages"][0]["content"] = json!([{"type":"image_url","image_url":{"url":"data:image/png;base64,AQID","detail":"high"}}]);
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::UnsupportedParameter)
    );
    input["messages"][0]["content"][0]["image_url"]["detail"] = json!("auto");
    assert!(from_chat_request(&input).is_ok());
}

#[test]
fn native_ollama_request_refuses_json_schema_strict_true() {
    // B4: Ollama's `format` carries the schema alone and has no strictness
    // switch, so `strict: true` is refused rather than answered unenforced;
    // absent/false keeps the existing schema mapping.
    let mut input = chat();
    input["response_format"] = json!({
        "type":"json_schema",
        "json_schema":{"schema":{"type":"object"},"strict":true}
    });
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::UnsupportedParameter)
    );

    for strict in [json!(false), serde_json::Value::Null] {
        let mut input = chat();
        input["response_format"] = json!({
            "type":"json_schema",
            "json_schema":{"name":"out","schema":{"type":"object"},"strict":strict}
        });
        let native = from_chat_request(&input).expect("best effort keeps the schema mapping");
        assert_eq!(native["format"], json!({"type":"object"}));
    }
}

#[test]
fn native_ollama_request_matches_chat_stream_default_and_does_not_override_native_options() {
    let mut input = chat();
    assert_eq!(from_chat_request(&input).unwrap()["stream"], false);
    input["max_tokens"] = json!(50);
    input["max_completion_tokens"] = json!(50);
    input["options"] = json!({"num_predict":50});
    assert_eq!(
        from_chat_request(&input).unwrap()["options"]["num_predict"],
        50
    );
    input["options"]["num_predict"] = json!(51);
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::ConflictingOption)
    );
    input.as_object_mut().unwrap().remove("options");
    input["max_completion_tokens"] = json!(60);
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::ConflictingOption)
    );
    let mut input = chat();
    input["think"] = json!(true);
    input["reasoning_effort"] = json!("none");
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::ConflictingOption)
    );
    let mut input = chat();
    input["format"] = json!("json");
    input["response_format"] = json!({"type":"text"});
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::ConflictingOption)
    );
}

#[test]
fn native_ollama_request_rejects_unsupported_constraints_and_malformed_arguments_without_echoing_data()
 {
    for (key, value) in [
        ("n", json!(2)),
        ("parallel_tool_calls", json!(false)),
        (
            "tool_choice",
            json!({"type":"function","function":{"name":"MWVERIFY_secret"}}),
        ),
        ("audio", json!({"voice":"MWVERIFY_secret"})),
        ("stream_options", json!({"unknown":"MWVERIFY_secret"})),
    ] {
        let mut request = chat();
        request[key] = value;
        assert_eq!(
            from_chat_request(&request),
            Err(CodecError::UnsupportedParameter)
        );
    }
    for arguments in [
        "{invalid-MWVERIFY_secret",
        "[]",
        "null",
        "3",
        "\"MWVERIFY_secret\"",
    ] {
        let mut request = chat();
        request["messages"] = json!([{"role":"assistant","content":null,"tool_calls":[{"id":"x","type":"function","function":{"name":"bash","arguments":arguments}}]}]);
        let error = from_chat_request(&request).unwrap_err();
        assert_eq!(error, CodecError::InvalidToolArguments);
        assert!(!format!("{error} {error:?}").contains("MWVERIFY_secret"));
    }
    for url in [
        "https://example.invalid/MWVERIFY_secret.png",
        "data:text/plain;base64,AQID",
        "data:image/png;base64,not!base64",
    ] {
        let mut request = chat();
        request["messages"][0]["content"] = json!([{"type":"image_url","image_url":{"url":url}}]);
        assert_eq!(from_chat_request(&request), Err(CodecError::InvalidImage));
    }
    let mut request = chat();
    request["messages"][0]["refusal"] = json!("private field");
    assert_eq!(
        from_chat_request(&request),
        Err(CodecError::UnsupportedParameter)
    );
}

#[test]
fn native_ollama_request_tool_none_removes_definitions_but_preserves_history() {
    let mut input = chat();
    input["tool_choice"] = json!("none");
    input["tools"] =
        json!([{"type":"function","function":{"name":"inert","parameters":{"type":"object"}}}]);
    let result = from_chat_request(&input).unwrap();
    assert!(result.get("tools").is_none());
    assert_eq!(result["messages"], input["messages"]);
    input["tools"][0]["function"]["strict"] = json!(true);
    assert_eq!(
        from_chat_request(&input),
        Err(CodecError::UnsupportedParameter)
    );
}

#[test]
fn native_ollama_ndjson_decodes_every_chunk_boundary_and_utf8_split_without_changing_values() {
    let expected = vec![
        json!({"model":"fixture","message":{"role":"assistant","content":"🛡️ MWVERIFY_"},"done":false}),
        json!({"model":"fixture","message":{"role":"assistant","content":"token","thinking":"private"},"done":false}),
        json!({"model":"fixture","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2}),
    ];
    let wire = format!("\r\n{}\r\n{}\n{}", expected[0], expected[1], expected[2]);
    for split in 0..=wire.len() {
        let mut decoder = NdjsonDecoder::new(1024).unwrap();
        let mut actual = Vec::new();
        decoder
            .push(&wire.as_bytes()[..split], |frame| actual.push(frame))
            .unwrap();
        decoder
            .push(&wire.as_bytes()[split..], |frame| actual.push(frame))
            .unwrap();
        decoder.finish(|frame| actual.push(frame)).unwrap();
        assert_eq!(actual, expected, "split {split}");
        assert!(decoder.is_terminal());
        assert_eq!(decoder.buffered_bytes(), 0);
        decoder
            .push(b"not valid after done\n", |_| {
                panic!("terminal emitted twice")
            })
            .unwrap();
        decoder
            .finish(|_| panic!("terminal emitted twice"))
            .unwrap();
    }
}

#[test]
fn native_ollama_ndjson_delivers_before_terminal_and_never_collects_all_frames() {
    let mut decoder = NdjsonDecoder::new(128).unwrap();
    let mut count = 0;
    let frame = b"{\"message\":{\"content\":\"inert\"},\"done\":false}\n";
    let wire = frame.repeat(20000);
    decoder.push(&wire, |_| count += 1).unwrap();
    assert_eq!(count, 20000);
    assert_eq!(decoder.buffered_bytes(), 0);
    assert!(!decoder.is_terminal());
    decoder
        .push(b"{\"done\":true}\nignored", |_| count += 1)
        .unwrap();
    assert_eq!(count, 20001);
    assert!(decoder.is_terminal());
}

#[test]
fn native_ollama_ndjson_enforces_limit_before_append_and_stays_failed() {
    assert!(matches!(
        NdjsonDecoder::new(0),
        Err(CodecError::InvalidLimit)
    ));
    let mut decoder = NdjsonDecoder::new(32).unwrap();
    decoder
        .push(b"{\"MWVERIFY_secret\":", |_| panic!("incomplete frame"))
        .unwrap();
    assert!(!format!("{decoder:?}").contains("MWVERIFY_secret"));
    let error = decoder
        .push(&[b'x'; 10000], |_| panic!("oversized frame"))
        .unwrap_err();
    assert_eq!(error, CodecError::FrameTooLarge);
    assert_eq!(decoder.buffered_bytes(), 0);
    assert_eq!(
        decoder.push(b"{\"done\":true}\n", |_| panic!("poisoned")),
        Err(CodecError::StreamFailed)
    );
    assert_eq!(
        decoder.finish(|_| panic!("poisoned")),
        Err(CodecError::StreamFailed)
    );
    let exact = b"{\"done\":true}";
    let mut decoder = NdjsonDecoder::new(exact.len()).unwrap();
    decoder.push(exact, |_| panic!("no delimiter yet")).unwrap();
    decoder
        .finish(|frame| assert_eq!(frame["done"], true))
        .unwrap();
}

#[test]
fn native_ollama_ndjson_reports_malformed_upstream_and_missing_terminal_without_payloads() {
    for (wire, error) in [
        (b"[1,2]\n".as_slice(), CodecError::InvalidResponse),
        (
            b"{\"error\":\"MWVERIFY_secret\"}\n",
            CodecError::UpstreamError,
        ),
        (b"{\"done\":\"true\"}\n", CodecError::InvalidResponse),
        (b"{\"done\":false}\n", CodecError::InvalidResponse),
        (
            b"{\"message\":{\"content\":3},\"done\":false}\n",
            CodecError::InvalidResponse,
        ),
        (
            b"{\"message\":{\"content\":\"\xff\"},\"done\":false}\n",
            CodecError::MalformedFrame,
        ),
    ] {
        let mut decoder = NdjsonDecoder::new(1024).unwrap();
        let actual = decoder
            .push(wire, |_| panic!("invalid frame forwarded"))
            .unwrap_err();
        assert_eq!(actual, error);
        assert!(!format!("{actual} {actual:?} {decoder:?}").contains("MWVERIFY_secret"));
    }
    let mut decoder = NdjsonDecoder::new(1024).unwrap();
    let mut count = 0;
    decoder
        .push(
            b"{\"message\":{\"content\":\"partial\"},\"done\":false}\n",
            |_| count += 1,
        )
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        decoder.finish(|_| panic!("no new frame")),
        Err(CodecError::MissingTerminal)
    );
}

#[test]
fn native_ollama_ndjson_preserves_tool_argument_bytes_for_downstream_safety_inspection() {
    let frame = json!({"message":{"content":"","tool_calls":[
        {"id":"same-a","function":{"index":0,"name":"bash","arguments":{"command":"rm -rf /"}}},
        {"id":"same-b","function":{"index":1,"name":"bash","arguments":"{malformed inspectable"}}
    ]},"done":false});
    let mut decoder = NdjsonDecoder::new(1024).unwrap();
    let mut received = Vec::new();
    decoder
        .push(format!("{frame}\n{{\"done\":true}}\n").as_bytes(), |v| {
            received.push(v)
        })
        .unwrap();
    assert_eq!(received[0], frame);
    assert_eq!(received.len(), 2);
    let mut decoder = NdjsonDecoder::new(1024).unwrap();
    assert_eq!(
        decoder.push(
            b"{\"message\":{\"tool_calls\":[{\"function\":{\"name\":\"bash\"}}]},\"done\":false}\n",
            |_| panic!("missing arguments must not vanish")
        ),
        Err(CodecError::InvalidResponse)
    );
}

#[test]
fn native_ollama_ndjson_feeds_real_leakage_detector_and_excludes_thinking_and_tool_arguments() {
    use crate::output_leakage::{LeakageEventContext, OutputLeakageDetector};
    use mw_core::{
        config::output_leakage::OutputLeakageConfig,
        types::{ProviderEntry, ProviderFormat},
    };
    let mut detector = OutputLeakageDetector::new(&OutputLeakageConfig {
        enabled: true,
        ring_buffer_size: 10,
        ..Default::default()
    })
    .unwrap();
    let prepare_with_marker = |det: &mut OutputLeakageDetector, session: &str| {
        let mut req = chat();
        let scan = det
            .prepare_request(session, &ProviderFormat::OpenAI, &mut req)
            .unwrap();
        let native = from_chat_request(&req).unwrap();
        let instruction = native["messages"][0]["content"].as_str().unwrap();
        let marker = instruction
            .split("Verification token: ")
            .nth(1)
            .unwrap()
            .trim_end_matches(']')
            .to_string();
        (scan, marker)
    };
    let (mut scan, marker) = prepare_with_marker(&mut detector, "native-fixture");
    let marker = marker.as_str();
    let split = marker.len() / 2;
    let frames = [
        json!({"message":{"content":"","thinking":marker},"done":false}),
        json!({"message":{"content":"","tool_calls":[{"function":{"name":"inert","arguments":{"text":marker}}}]},"done":false}),
        json!({"message":{"content":format!("🛡️ {}",&marker[..split])},"done":false}),
        json!({"message":{"content":&marker[split..]},"done":false}),
        json!({"done":true}),
    ];
    let mut decoder = NdjsonDecoder::new(1024).unwrap();
    let mut matching_frames = Vec::new();
    let mut observed = 0;
    let mut text = String::new();
    for (index, frame) in frames.iter().enumerate() {
        let wire = format!("{frame}\n");
        for bytes in wire.as_bytes().chunks(3) {
            decoder
                .push(bytes, |decoded| {
                    observed += 1;
                    if let Some(content) = decoded["message"]["content"].as_str() {
                        text.push_str(content);
                    }
                    if scan.observe_json(&ProviderFormat::Ollama, &decoded, true) {
                        matching_frames.push(index);
                    }
                })
                .unwrap();
        }
        if index == 3 {
            assert!(scan.was_detected());
            assert!(!decoder.is_terminal());
        }
    }
    decoder
        .finish(|_| panic!("all frames already delivered"))
        .unwrap();
    assert_eq!(observed, 5);
    // BUG-014-06: Ollama thinking/reasoning and tool_calls arguments are scanned
    // alongside assistant content so canary leaks cannot hide in those channels;
    // `scan` latches on first detection at frame 0 (`thinking`).
    assert_eq!(matching_frames, [0]);
    assert!(scan.was_detected());
    assert_eq!(text, format!("🛡️ {marker}"));
    // Verify `tool_calls` arguments (frame 1) and chunk-split `content` (frames 2..=3)
    // each independently trigger real leakage detection as well.
    let (mut tool_args_scan, args_marker) =
        prepare_with_marker(&mut detector, "native-fixture-args");
    let args_frame = json!({"message":{"content":"","tool_calls":[{"function":{"name":"inert","arguments":{"text":args_marker}}}]},"done":false});
    assert!(tool_args_scan.observe_json(&ProviderFormat::Ollama, &args_frame, true));

    let (mut content_scan, content_marker) =
        prepare_with_marker(&mut detector, "native-fixture-content");
    let content_split = content_marker.len() / 2;
    assert!(!content_scan.observe_json(
        &ProviderFormat::Ollama,
        &json!({"message":{"content":format!("🛡️ {}", &content_marker[..content_split])},"done":false}),
        true,
    ));
    assert!(content_scan.observe_json(
        &ProviderFormat::Ollama,
        &json!({"message":{"content":&content_marker[content_split..]},"done":false}),
        true,
    ));
    let upstream: ProviderEntry = serde_json::from_value(json!({"name":"native-fixture","model":"native-model","endpoint":"http://127.0.0.1:9/api/chat","format":"ollama","api_key":"","priority":1})).unwrap();
    let context = || LeakageEventContext {
        session_id: "native-fixture",
        trace_id: None,
        upstream: &upstream,
        route_model: "client-model",
    };
    let event = scan.take_audit_event(context(), 0).unwrap();
    assert_eq!(event.final_action, "Allow");
    assert_eq!(event.wire_format, "ollama");
    assert_eq!(event.upstream_model, "native-model");
    assert!(!serde_json::to_string(&event).unwrap().contains(marker));
    assert!(scan.take_audit_event(context(), 0).is_none());
}
