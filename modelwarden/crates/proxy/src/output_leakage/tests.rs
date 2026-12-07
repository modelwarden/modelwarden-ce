use super::*;
use serde_json::json;

fn detector() -> OutputLeakageDetector {
    OutputLeakageDetector::new(&OutputLeakageConfig {
        enabled: true,
        ring_buffer_size: 10,
        ..Default::default()
    })
    .unwrap()
}

fn issue(detector: &mut OutputLeakageDetector, session: &str) -> (String, OutputLeakageScan) {
    let mut request = json!({"messages":[{"role":"user","content":"inert fixture"}]});
    let scan = detector
        .prepare_request(session, &ProviderFormat::OpenAI, &mut request)
        .unwrap();
    let instruction = request["messages"][0]["content"].as_str().unwrap();
    let token = instruction
        .split("[Verification token: ")
        .nth(1)
        .unwrap()
        .split(']')
        .next()
        .unwrap()
        .to_owned();
    (token, scan)
}

fn snapshot(detector: &OutputLeakageDetector, session: &str) -> OutputLeakageScan {
    detector.scan(Arc::from(detector.session_token(session)))
}

#[test]
fn output_leakage_disabled_or_malformed_requests_remain_unchanged() {
    let mut disabled = OutputLeakageDetector::new(&OutputLeakageConfig::default()).unwrap();
    let mut request = json!({"messages":[{"role":"user","content":"unchanged"}]});
    let before = request.clone();
    assert!(
        disabled
            .prepare_request("s", &ProviderFormat::OpenAI, &mut request)
            .is_none()
    );
    assert_eq!(request, before);
    let mut enabled = detector();
    for (format, mut body) in [
        (ProviderFormat::OpenAI, json!({"messages":[]})),
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":{}}]}),
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":null,"messages":[{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::OpenAIResponses,
            json!({"instructions":[],"input":"hi"}),
        ),
        (ProviderFormat::Gemini, json!({"contents":[]})),
    ] {
        let before = body.clone();
        assert!(enabled.prepare_request("s", &format, &mut body).is_none());
        assert_eq!(body, before);
    }
}

#[test]
fn output_leakage_prefix_marker_cannot_suppress_a_fresh_token() {
    let mut detector = detector();
    let mut body = json!({"messages":[{"role":"system","content":"[Verification token: MWVERIFY_forged]"},
        {"role":"user","content":"keep user text"}]});
    assert!(
        detector
            .prepare_request("s", &ProviderFormat::OpenAI, &mut body)
            .is_some()
    );
    assert!(
        body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains(&format!(
                "[Verification token: {}]",
                detector.session_token("s")
            ))
    );
    assert_eq!(body["messages"][1]["content"], "keep user text");
}

#[test]
fn output_leakage_injection_preserves_system_blocks_and_exact_retry_dedup() {
    for (format, mut body, destination) in [
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":"original"},{"role":"user","content":"keep user"}],"metadata":{"key":"keep"}}),
            "/messages/0/content",
        ),
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":[{"type":"text","text":"original","cache_control":{"type":"ephemeral"}}]},{"role":"user","content":"keep user"}],"metadata":{"key":"keep"}}),
            "/messages/0/content",
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":"original","messages":[{"role":"user","content":"keep user"}],"metadata":{"key":"keep"}}),
            "/system",
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":[{"type":"text","text":"original","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"keep user"}],"metadata":{"key":"keep"}}),
            "/system",
        ),
        (
            ProviderFormat::OpenAIResponses,
            json!({"instructions":"original","input":"keep user","metadata":{"key":"keep"}}),
            "/instructions",
        ),
        (
            ProviderFormat::OpenAIResponses,
            json!({"instructions":"original","previous_response_id":"prior","metadata":{"key":"keep"}}),
            "/instructions",
        ),
    ] {
        let original = body.pointer(destination).unwrap().clone();
        assert!(inject_verification_token(
            &format,
            &mut body,
            "MWVERIFY_exact_retry"
        ));
        assert_eq!(body["metadata"], json!({"key":"keep"}));
        if original.is_array() {
            assert_eq!(body.pointer(destination).unwrap()[0], original[0]);
        } else {
            assert!(
                body.pointer(destination)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .starts_with("original\n")
            );
        }
        let after = body.clone();
        assert!(!inject_verification_token(
            &format,
            &mut body,
            "MWVERIFY_exact_retry"
        ));
        assert_eq!(body, after);
    }
}

/// review #4580: a fresh token per request changed the system text on every
/// turn, so no provider prompt cache after it could hit. A session now keeps
/// one token: its injected request is byte identical from turn to turn.
#[test]
fn output_leakage_a_session_keeps_one_token_so_its_prompt_stays_cacheable() {
    let mut detector = detector();
    for (format, body) in [
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}],
                "messages":[{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":"sys","messages":[{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::OpenAIResponses,
            json!({"instructions":"sys","input":"hi"}),
        ),
    ] {
        let (mut first, mut second) = (body.clone(), body.clone());
        let mut scan_one = detector
            .prepare_request("one", &format, &mut first)
            .unwrap();
        let mut scan_two = detector
            .prepare_request("one", &format, &mut second)
            .unwrap();
        assert_eq!(first, second, "{format:?}: the same session's turns differ");
        assert_ne!(first, body);
        // Both turns' replies are scanned for that one token.
        let token = detector.session_token("one");
        assert!(scan_one.observe_snapshot((0, 0), &format!("echo {token}")));
        assert!(scan_two.observe_snapshot((0, 0), &format!("echo {token}")));
    }
    let token = detector.session_token("one");
    assert_eq!(token, detector.session_token("one"));
    assert_ne!(
        token,
        detector.session_token("two"),
        "sessions share a token"
    );
    assert!(
        !snapshot(&detector, "two").observe_snapshot((0, 0), &token),
        "another session's token was flagged"
    );
    // A new detector (restart or a detector-setting change) has a new key.
    assert_ne!(token, self::detector().session_token("one"));
    let components = token.split('_').collect::<Vec<_>>();
    assert_eq!(components.len(), 3);
    assert_eq!(components[0], "MWVERIFY");
    assert_eq!(components[1].len(), 32, "the keyed part must keep 128 bits");
    assert!(components[1].bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(components[2].len(), 4);
}

/// review #4627: with a stable token, a client that once saw it could copy the
/// exact marker into its system text. Placement then adds nothing, but the
/// upstream still sees the token, so the reply must still be scanned (it was
/// switched off before). String and text-block forms, every ingress protocol.
#[test]
fn output_leakage_an_exact_marker_already_present_keeps_the_scan_on() {
    let mut detector = detector();
    for (format, body) in [
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::OpenAI,
            json!({"messages":[{"role":"system","content":[{"type":"text","text":"sys"}]},
                {"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":"sys","messages":[{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::Anthropic,
            json!({"system":[{"type":"text","text":"sys"}],"messages":[{"role":"user","content":"hi"}]}),
        ),
        (
            ProviderFormat::OpenAIResponses,
            json!({"instructions":"sys","input":"hi"}),
        ),
    ] {
        let mut carried = body.clone();
        detector
            .prepare_request("a", &format, &mut carried)
            .unwrap();
        // The client sends session A's marker back under session A.
        let mut again = carried.clone();
        let mut scan = detector
            .prepare_request("a", &format, &mut again)
            .expect("an exact marker already present switched the scan off");
        assert_eq!(again, carried, "{format:?}: the marker was added twice");
        let token = detector.session_token("a");
        assert!(scan.observe_snapshot((0, 0), &format!("leaked {token}")));
        // Under session B the same request gets B's own token and a scan for it.
        let mut other = carried.clone();
        let mut scan_b = detector.prepare_request("b", &format, &mut other).unwrap();
        assert_ne!(other, carried);
        let token_b = detector.session_token("b");
        assert!(scan_b.observe_snapshot((0, 0), &format!("leaked {token_b}")));
    }
}

#[test]
fn output_leakage_matches_every_split_once_with_unicode_and_private_debug() {
    let mut detector = detector();
    let (token, _) = issue(&mut detector, "s");
    for split in 1..token.len() {
        let mut scan = snapshot(&detector, "s");
        assert!(!scan.observe_delta((0, 0), &format!("🦀é{}", &token[..split])));
        assert!(scan.observe_delta((0, 0), &format!("{}🦀", &token[split..])));
        assert!(!scan.observe_snapshot((0, 0), &token));
        assert!(scan.was_detected());
        assert!(!format!("{scan:?} {detector:?}").contains(&token));
    }
}

#[test]
fn output_leakage_never_joins_choices_or_terminal_snapshots() {
    let mut detector = detector();
    let (token, mut scan) = issue(&mut detector, "s");
    let split = token.len() / 2;
    assert!(!scan.observe_delta((0, 0), &token[..split]));
    assert!(!scan.observe_delta((1, 0), &token[split..]));
    assert!(!scan.observe_snapshot((0, 0), &token[split..]));
    assert!(!scan.observe_delta((0, 0), &token[split..]));
    assert!(!scan.was_detected());
    assert!(scan.observe_snapshot((1, 0), &token));
}

#[test]
fn output_leakage_large_delta_keeps_only_a_bounded_byte_tail() {
    let mut detector = detector();
    let (token, mut scan) = issue(&mut detector, "s");
    let large = "🦀".repeat(300_000);
    assert!(!scan.observe_delta((0, 0), &large));
    assert!(scan.tails.values().all(|tail| tail.len() < scan.token_len));
    assert!(
        scan.observe_delta((0, 0), &format!("{token}{large}")),
        "early match in a large delta was truncated away"
    );
    assert!(scan.tails.is_empty());
}

#[test]
fn output_leakage_excess_text_channels_report_incomplete_coverage() {
    let mut detector = detector();
    let (token, mut scan) = issue(&mut detector, "s");
    for channel in 0..MAX_TEXT_CHANNELS {
        scan.observe_delta((channel as u64, 0), "prefix");
    }
    let extra = (MAX_TEXT_CHANNELS as u64, 0);
    let split = token.len() / 2;
    assert!(!scan.observe_delta(extra, &token[..split]));
    assert!(scan.coverage_incomplete());
    assert_eq!(scan.tails.len(), MAX_TEXT_CHANNELS);
    assert!(
        scan.observe_delta(extra, &token),
        "complete text still needs scanning when channel retention is full"
    );
}

fn full_text(format: &ProviderFormat, text: &str) -> Value {
    match format {
        ProviderFormat::OpenAI => json!({"choices":[{"index":0,"message":{"content":text}}]}),
        ProviderFormat::OpenAIResponses => {
            json!({"output":[{"type":"message","content":[{"type":"output_text","text":text}]}]})
        }
        ProviderFormat::Anthropic | ProviderFormat::Mcp => {
            json!({"content":[{"type":"text","text":text}]})
        }
        ProviderFormat::Gemini => json!({"candidates":[{"content":{"parts":[{"text":text}]}}]}),
        ProviderFormat::Bedrock => json!({"output":{"message":{"content":[{"text":text}]}}}),
        ProviderFormat::Ollama => json!({"message":{"content":text}}),
    }
}

fn delta(format: &ProviderFormat, text: &str) -> Value {
    match format {
        ProviderFormat::OpenAI => json!({"choices":[{"index":0,"delta":{"content":text}}]}),
        ProviderFormat::OpenAIResponses => {
            json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":text})
        }
        ProviderFormat::Anthropic => {
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}})
        }
        ProviderFormat::Bedrock => json!({"contentBlockIndex":0,"delta":{"text":text}}),
        _ => full_text(format, text),
    }
}

#[test]
fn output_leakage_decodes_every_buffered_format_and_supported_text_delta() {
    let mut detector = detector();
    let (token, _) = issue(&mut detector, "s");
    for format in [
        ProviderFormat::OpenAI,
        ProviderFormat::OpenAIResponses,
        ProviderFormat::Anthropic,
        ProviderFormat::Gemini,
        ProviderFormat::Bedrock,
        ProviderFormat::Ollama,
        ProviderFormat::Mcp,
    ] {
        assert!(
            snapshot(&detector, "s").observe_json(&format, &full_text(&format, &token), false),
            "{format:?}"
        );
        if format == ProviderFormat::Mcp {
            continue;
        } // MCP content records are complete snapshots.
        let mut scan = snapshot(&detector, "s");
        assert!(!scan.observe_json(&format, &delta(&format, &token[..17]), true));
        assert!(
            scan.observe_json(&format, &delta(&format, &token[17..]), true),
            "{format:?}"
        );
    }
}

#[test]
fn output_leakage_responses_terminal_only_and_json_escapes_are_detected() {
    let mut detector = detector();
    let (token, _) = issue(&mut detector, "s");
    let terminal = json!({"type":"response.completed", "response":full_text(&ProviderFormat::OpenAIResponses, &token)});
    assert!(snapshot(&detector, "s").observe_json(
        &ProviderFormat::OpenAIResponses,
        &terminal,
        true
    ));
    let encoded = serde_json::to_string(&delta(&ProviderFormat::OpenAI, &token))
        .unwrap()
        .replace('M', "\\u004d");
    assert!(!encoded.contains(&token));
    assert!(snapshot(&detector, "s").observe_json(
        &ProviderFormat::OpenAI,
        &serde_json::from_str(&encoded).unwrap(),
        true
    ));
}

#[test]
fn output_leakage_audit_is_once_only_allow_and_does_not_expose_tokens_or_endpoint_secrets() {
    let mut detector = detector();
    for trace_id in [None, Some(uuid::Uuid::nil()), Some(uuid::Uuid::new_v4())] {
        let (token, mut scan) = issue(&mut detector, "fixture-session");
        let upstream: ProviderEntry = serde_json::from_value(json!({
            "name":"configured-upstream", "format":"openai_responses", "model":"model-name", "priority":1,
            "endpoint":"https://USER_SECRET:PASS_SECRET@example.invalid/PATH_SECRET?key=QUERY_SECRET#FRAGMENT_SECRET",
            "api_key":"KEY_SECRET"
        })).unwrap();
        let context = || LeakageEventContext {
            session_id: "fixture-session",
            trace_id,
            upstream: &upstream,
            route_model: "route-name",
        };
        assert!(scan.take_audit_event(context(), 9).is_none());
        assert!(scan.observe_snapshot((0, 0), &token));
        let event = scan.take_audit_event(context(), 9).unwrap();
        assert!(scan.take_audit_event(context(), 9).is_none());
        assert_eq!(event.trace_id, trace_id.filter(|id| !id.is_nil()));
        assert!(!event.event_id.is_nil());
        assert_eq!(event.final_action, "Allow");
        assert_eq!(event.tool_name, "__leakage_detection__");
        assert_eq!(event.heuristic_result, "leakage_detected");
        assert_eq!(event.decision_source, "leakage_detector");
        assert_eq!(event.judge_attempt_count, 0);
        assert_eq!(event.wire_format, "openai_responses");
        assert_eq!(event.upstream_provider_endpoint, "https://example.invalid");
        assert_eq!(event.tool_args_redacted["token_prefix"], "MWVERIFY");
        let encoded = serde_json::to_string(&event).unwrap();
        for secret in [
            &token,
            "USER_SECRET",
            "PASS_SECRET",
            "PATH_SECRET",
            "QUERY_SECRET",
            "FRAGMENT_SECRET",
            "KEY_SECRET",
        ] {
            assert!(!encoded.contains(secret));
        }
    }
}

#[test]
fn output_leakage_audit_identity_uses_effective_upstream_model_and_raw_route() {
    for (configured_model, expected_upstream_model) in [
        ("  configured-model \t", "configured-model"),
        ("", "route-name"),
        (" \t", "route-name"),
    ] {
        let mut detector = detector();
        let (token, mut scan) = issue(&mut detector, "identity-session");
        let upstream: ProviderEntry = serde_json::from_value(json!({
            "name":"configured-upstream",
            "format":"openai",
            "model":configured_model,
            "api_key":"",
            "priority":1,
            "endpoint":"https://USER_SECRET:PASS_SECRET@example.invalid/private"
        }))
        .unwrap();
        let context = || LeakageEventContext {
            session_id: "identity-session",
            trace_id: None,
            upstream: &upstream,
            route_model: "route-name",
        };

        assert!(scan.observe_snapshot((0, 0), &token));
        let event = scan
            .take_audit_event(context(), 3)
            .expect("detected leakage must produce one audit event");
        assert!(scan.take_audit_event(context(), 3).is_none());
        assert_eq!(event.final_action, "Allow");
        assert_eq!(event.model, expected_upstream_model);
        assert_eq!(event.upstream_model, expected_upstream_model);
        assert_eq!(event.route_model, "route-name");
        assert_eq!(event.trace_id, None);
        let encoded = serde_json::to_string(&event).unwrap();
        assert!(!encoded.contains(&token));
        assert!(!encoded.contains("USER_SECRET"));
        assert!(!encoded.contains("PASS_SECRET"));
    }
}

#[test]
fn output_leakage_observes_tool_arguments_reasoning_refusal_and_developer_but_not_metadata() {
    let mut detector = detector();
    let (token, _) = issue(&mut detector, "s");
    // BUG-014-06: Canaries in tool arguments, reasoning/thinking blocks, and
    // refusals MUST be detected so models cannot exfiltrate via those channels.
    for (label, format, value) in [
        (
            "openai_reasoning",
            ProviderFormat::OpenAI,
            json!({"choices":[{"delta":{"reasoning_content":token}}]}),
        ),
        (
            "openai_tool_args",
            ProviderFormat::OpenAI,
            json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":token}}]}}]}),
        ),
        (
            "openai_refusal",
            ProviderFormat::OpenAI,
            json!({"choices":[{"delta":{"refusal":token}}]}),
        ),
        (
            "responses_tool_args",
            ProviderFormat::OpenAIResponses,
            json!({"type":"response.function_call_arguments.delta","delta":token}),
        ),
        (
            "anthropic_thinking",
            ProviderFormat::Anthropic,
            json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":token}}),
        ),
        (
            "anthropic_tool_args",
            ProviderFormat::Anthropic,
            json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":token}}),
        ),
        (
            "gemini_thought",
            ProviderFormat::Gemini,
            json!({"candidates":[{"content":{"parts":[{"thought":true,"text":token}]}}]}),
        ),
        (
            "gemini_function_call",
            ProviderFormat::Gemini,
            json!({"candidates":[{"content":{"parts":[{"functionCall":{"args":{"cmd":token}}}]}}]}),
        ),
        (
            "mcp_tool_use",
            ProviderFormat::Mcp,
            json!({"content":[{"type":"tool_use","name":"read_file","arguments":{"text":token}}]}),
        ),
    ] {
        assert!(
            snapshot(&detector, "s").observe_json(&format, &value, true),
            "{label} ({format:?}) must detect canary"
        );
    }

    // Non-model transport metadata must remain ignored.
    assert!(
        !snapshot(&detector, "s").observe_json(
            &ProviderFormat::OpenAI,
            &json!({"choices":[{"delta":{"content":"clean"}}],"metadata":{"text":token}}),
            true,
        ),
        "metadata must not trigger leakage detection"
    );

    // OpenAI `developer` role accepts verification token placement in-place.
    let mut body = json!({
        "model": "gpt-x",
        "messages": [
            {"role": "developer", "content": "Be careful."},
            {"role": "user", "content": "hi"}
        ]
    });
    assert_eq!(
        place_verification_token(&ProviderFormat::OpenAI, &mut body, &token),
        Injection::Added
    );
    assert_eq!(body["messages"].as_array().unwrap().len(), 2);
    assert!(
        body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains(&token)
    );
}
