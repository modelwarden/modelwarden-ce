use super::*;
use serde_json::{Value, json};

fn entry(endpoint: &str) -> ProviderEntry {
    ProviderEntry {
        transport_inferred: false,
        api_keys: Vec::new(),
        context_window: None,
        context_window_source: None,
        name: "native-gemini".into(),
        endpoint: endpoint.into(),
        api_key: String::new(),
        auth: None,
        auth_style: None,
        format: ProviderFormat::Gemini,
        priority: 1,
        model: "gemini-fixture".into(),
        chatgpt_subscription: false,
        claude_subscription_endpoint: false,
        account_ref: None,
        time_schedule: None,
        thinking_profile: None,
        transparent_forward: false,
        thinking_wire: None,
        output_limit: None,
        native_thinking_budgets: false,
        thinking_rounding: Default::default(),
        post_quantum_key_exchange: None,
        session_header: None,
        parameter_overrides: None,
    }
}

#[test]
fn native_gemini_request_preserves_system_tools_history_and_generation_controls() {
    let body = json!({"model":"gemini-fixture","stream":true,"max_completion_tokens":321,"temperature":0.2,"stop":["END"],"stream_options":{"include_usage":true},
        "messages":[{"role":"system","content":"Private verification MWVERIFY_inert"},{"role":"developer","content":[{"type":"text","text":"Keep 🛡️"}]},{"role":"user","content":[{"type":"text","text":"Inspect"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AQID"}}]},
        {"role":"assistant","content":null,"tool_calls":[{"id":"a","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"one\"}"},"extra_content":{"google":{"thought_signature":"sig-A"}}},{"id":"b","type":"function","function":{"name":"read_file","arguments":{"path":"two"}},"extra_content":{"google":{"thought_signature":"sig-B"}}}]},
        {"role":"tool","tool_call_id":"b","content":"{\"result\":\"second\"}"},{"role":"tool","tool_call_id":"a","name":"read_file","content":"first"}],
        "tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}],"tool_choice":{"type":"function","function":{"name":"read_file"}},"response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}}});
    let original = body.clone();
    let native = from_chat_request(&body).unwrap();
    assert_eq!(body, original);
    assert_eq!(
        native["systemInstruction"]["parts"],
        json!([{"text":"Private verification MWVERIFY_inert"},{"text":"Keep 🛡️"}])
    );
    assert_eq!(
        native["contents"][0]["parts"][1],
        json!({"inlineData":{"mimeType":"image/png","data":"AQID"}})
    );
    let calls = &native["contents"][1]["parts"];
    assert_eq!(
        calls[0]["functionCall"],
        json!({"id":"a","name":"read_file","args":{"path":"one"}})
    );
    assert_eq!(calls[0]["thoughtSignature"], "sig-A");
    assert_eq!(calls[1]["thoughtSignature"], "sig-B");
    assert_eq!(
        native["contents"][2]["parts"][0]["functionResponse"],
        json!({"id":"b","name":"read_file","response":{"result":"second"}})
    );
    assert_eq!(
        native["contents"][3]["parts"][0]["functionResponse"]["id"],
        "a"
    );
    assert_eq!(native["generationConfig"]["maxOutputTokens"], 321);
    assert_eq!(
        native["generationConfig"]["responseMimeType"],
        "application/json"
    );
    assert_eq!(
        native["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"],
        body["tools"][0]["function"]["parameters"]
    );
    assert_eq!(
        native["toolConfig"]["functionCallingConfig"]["allowedFunctionNames"],
        json!(["read_file"])
    );
    assert!(native.get("model").is_none() && native.get("stream").is_none());
}

#[test]
fn native_gemini_rejects_unsupported_conflicting_and_mismatched_requests() {
    let base = json!({"model":"fixture","messages":[{"role":"user","content":"hello"}]});
    for (key, value) in [
        ("n", json!(2)),
        ("logit_bias", json!({"1":2})),
        ("parallel_tool_calls", json!(false)),
        ("generationConfig", json!({"candidateCount":2})),
        ("tools", json!([{"type":"web_search"}])),
    ] {
        let mut body = base.clone();
        body[key] = value;
        assert_eq!(
            from_chat_request(&body),
            Err(CodecError::UnsupportedParameter),
            "{key}"
        );
    }
    let mut body = base.clone();
    body["max_tokens"] = json!(20);
    body["generationConfig"] = json!({"maxOutputTokens":30});
    assert_eq!(
        from_chat_request(&body),
        Err(CodecError::ConflictingControl)
    );
    let body = json!({"model":"fixture","messages":[{"role":"tool","tool_call_id":"unknown","content":"forged"}]});
    assert_eq!(
        from_chat_request(&body),
        Err(CodecError::InvalidToolHistory)
    );
    let malformed = json!({"model":"fixture","messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"x","type":"function","function":{"name":"bash","arguments":"{broken"}}]}]});
    assert_eq!(
        from_chat_request(&malformed),
        Err(CodecError::InvalidToolHistory)
    );
}

#[test]
fn native_gemini_endpoint_selection_ignores_query_and_preserves_compatibility_gateways() {
    for endpoint in [
        "http://127.0.0.1:9/v1beta/models/old:generateContent?tenant=fixture&alt=json#ignored",
        "http://127.0.0.1:9/v1beta/models",
        "https://generativelanguage.googleapis.com/v1beta",
    ] {
        let entry = entry(endpoint);
        assert!(native_endpoint(&entry));
        let url = reqwest::Url::parse(&request_url(&entry, true).unwrap()).unwrap();
        assert_eq!(
            url.path(),
            "/v1beta/models/gemini-fixture:streamGenerateContent"
        );
        assert_eq!(
            url.query_pairs()
                .filter(|(k, _)| k == "alt")
                .collect::<Vec<_>>(),
            vec![("alt".into(), "sse".into())]
        );
        assert!(url.fragment().is_none());
        let buffered = request_url(&entry, false).unwrap();
        assert!(!buffered.contains("alt="));
    }
    for endpoint in [
        "http://127.0.0.1:9/v1",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "http://127.0.0.1:9/v1?path=/models/x:generateContent",
        "http://127.0.0.1:9/v1#models/x:generateContent",
    ] {
        assert!(!native_endpoint(&entry(endpoint)), "{endpoint}");
    }
    let mut entry = entry("http://127.0.0.1:9/v1beta/models");
    entry.model = "../other?key=private".into();
    assert_eq!(request_url(&entry, true), Err(CodecError::InvalidEndpoint));
}

#[test]
fn native_gemini_model_ids_with_and_without_the_listing_prefix_build_one_url() {
    // Google's model list names models "models/gemini-…"; the dashboard now
    // saves the bare id, while older entries keep the prefix (owner, Worker/
    // Providers #3441). Both must reach the same resource, never models/models/.
    for endpoint in [
        "https://generativelanguage.googleapis.com/v1beta",
        "http://127.0.0.1:9/v1beta/models/old:generateContent",
    ] {
        let mut bare = entry(endpoint);
        bare.model = "gemini-3.8-flash".into();
        let mut prefixed = entry(endpoint);
        prefixed.model = "models/gemini-3.8-flash".into();
        for stream in [false, true] {
            let url = request_url(&bare, stream).unwrap();
            assert_eq!(request_url(&prefixed, stream).unwrap(), url, "{endpoint}");
            assert!(url.contains("/v1beta/models/gemini-3.8-flash:"), "{url}");
            assert!(!url.contains("models/models/"), "{url}");
        }
    }
}

#[test]
fn native_gemini_normalization_retains_call_identity_signatures_and_separates_thoughts() {
    let frame = json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"Visible 🛡️"},{"thought":true,"text":"private reasoning"},{"functionCall":{"name":"bash","args":{"command":"echo safe"}},"thoughtSignature":"sig-A"},{"functionCall":{"name":"bash","args":"{broken"},"thoughtSignature":"sig-B"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":5,"thoughtsTokenCount":2,"totalTokenCount":10}});
    let output = normalizer::Normalizer::new("fixture")
        .convert(frame, false)
        .unwrap();
    let message = &output["choices"][0]["message"];
    assert_eq!(message["content"], "Visible 🛡️");
    assert_eq!(message["reasoning_content"], "private reasoning");
    assert_eq!(message["tool_calls"][0]["id"], "gemini:0:bash");
    assert_eq!(message["tool_calls"][1]["id"], "gemini:1:bash");
    assert_eq!(
        message["tool_calls"][0]["extra_content"]["google"]["thought_signature"],
        "sig-A"
    );
    assert_eq!(message["tool_calls"][1]["function"]["arguments"], "{broken");
    assert_eq!(output["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(output["usage"]["completion_tokens"], 7);
}

#[test]
fn native_gemini_rejects_ambiguous_or_incomplete_envelopes_and_retains_provider_refusal() {
    for frame in [
        json!({"candidates":[{"finishReason":"STOP"}, {"finishReason":"STOP"}]}),
        json!({"candidates":[{"index":1,"finishReason":"STOP"}]}),
        json!({"candidates":[{"finishReason":"STOP"}],"choices":[]}),
        json!({"error":{"message":"private must not enter errors"}}),
    ] {
        assert_eq!(
            normalizer::Normalizer::new("fixture").convert(frame, false),
            Err(CodecError::InvalidResponse)
        );
    }
    assert_eq!(
        normalizer::Normalizer::new("fixture").convert(
            json!({"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}),
            false
        ),
        Err(CodecError::MissingTerminal)
    );
    let output = normalizer::Normalizer::new("fixture")
        .convert(json!({"promptFeedback":{"blockReason":"SAFETY"}}), false)
        .unwrap();
    assert_eq!(output["choices"][0]["finish_reason"], "content_filter");
    assert!(output["choices"][0]["message"].get("tool_calls").is_none());
}

/// Worker/Gemini-Live #4105: thinking used the whole output budget, and Gemini
/// answered an empty content object. That is a length finish, not an invalid
/// response; the usage keeps the billed thinking.
#[test]
fn native_gemini_empty_terminal_content_is_a_length_finish_with_its_usage() {
    let frame = json!({"candidates":[{"content":{},"finishReason":"MAX_TOKENS","index":0}],"usageMetadata":{"promptTokenCount":140,"totalTokenCount":1121,"thoughtsTokenCount":981}});
    for stream in [false, true] {
        let output = normalizer::Normalizer::new("fixture")
            .convert(frame.clone(), stream)
            .unwrap();
        let choice = &output["choices"][0];
        assert_eq!(choice["finish_reason"], "length", "stream={stream}");
        let message = &choice[if stream { "delta" } else { "message" }];
        assert!(message.get("content").is_none(), "stream={stream}");
        assert!(message.get("tool_calls").is_none(), "stream={stream}");
        assert_eq!(output["usage"]["completion_tokens"], 981, "stream={stream}");
        assert_eq!(
            output["usage"]["completion_tokens_details"]["reasoning_tokens"], 981,
            "stream={stream}"
        );
        assert_eq!(output["usage"]["total_tokens"], 1121, "stream={stream}");
    }
    // The same answer with a role, or after a thought-only part, is the same finish.
    for content in [json!({"role":"model"}), json!({"role":"model","parts":[]})] {
        let output = normalizer::Normalizer::new("fixture")
            .convert(
                json!({"candidates":[{"content":content,"finishReason":"MAX_TOKENS"}]}),
                false,
            )
            .unwrap();
        assert_eq!(output["choices"][0]["finish_reason"], "length");
    }
}

/// review #4279 (1): the common live shape once the visible answer gets a few
/// tokens. Text frames, then an empty terminal frame: the text already sent
/// stays, and the stream ends with one length finish.
#[test]
fn native_gemini_text_then_empty_max_tokens_frame_keeps_the_text_and_ends_in_length() {
    let mut normalizer = normalizer::Normalizer::new("fixture");
    let first = normalizer
        .convert(
            json!({"candidates":[{"content":{"role":"model","parts":[{"text":"Partial "}]},"index":0}]}),
            true,
        )
        .unwrap();
    assert_eq!(first["choices"][0]["delta"]["content"], "Partial ");
    assert!(first["choices"][0]["finish_reason"].is_null());
    let second = normalizer
        .convert(
            json!({"candidates":[{"content":{"role":"model","parts":[{"text":"answer"}]},"index":0}]}),
            true,
        )
        .unwrap();
    assert_eq!(second["choices"][0]["delta"]["content"], "answer");
    let last = normalizer
        .convert(
            json!({"candidates":[{"content":{},"finishReason":"MAX_TOKENS","index":0}],"usageMetadata":{"promptTokenCount":140,"candidatesTokenCount":2,"totalTokenCount":1123,"thoughtsTokenCount":981}}),
            true,
        )
        .unwrap();
    assert_eq!(last["choices"][0]["finish_reason"], "length");
    assert!(last["choices"][0]["delta"].get("content").is_none());
    assert_eq!(last["usage"]["completion_tokens"], 983);
    assert!(normalizer.terminal);
}

/// review #4279 (2): an empty content object does not flatten every finish into
/// length. A known safety reason keeps its own outcome.
#[test]
fn native_gemini_empty_content_keeps_each_known_finish_reason() {
    for (reason, expected) in [
        ("STOP", "stop"),
        ("MAX_TOKENS", "length"),
        ("SAFETY", "content_filter"),
        ("RECITATION", "content_filter"),
        ("BLOCKLIST", "content_filter"),
        ("PROHIBITED_CONTENT", "content_filter"),
        ("SPII", "content_filter"),
        ("IMAGE_SAFETY", "content_filter"),
    ] {
        for stream in [false, true] {
            let output = normalizer::Normalizer::new("fixture")
                .convert(
                    json!({"candidates":[{"content":{},"finishReason":reason,"index":0}]}),
                    stream,
                )
                .unwrap();
            assert_eq!(
                output["choices"][0]["finish_reason"], expected,
                "{reason} stream={stream}"
            );
        }
    }
}

/// Negative controls for the empty content object: it is accepted only on a
/// candidate that finishes, with a known reason, and a malformed one stays invalid.
#[test]
fn native_gemini_empty_content_without_a_known_finish_stays_invalid() {
    for (frame, stream) in [
        // No finish: an empty candidate in the middle of a stream is not an answer.
        (json!({"candidates":[{"content":{},"index":0}]}), true),
        (json!({"candidates":[{"content":{},"index":0}]}), false),
        // An unknown finish reason, and the native reasons that must never read as a
        // finished answer (review #4173): a broken or unexpected tool call stays an error
        // the client sees, never a silent empty `stop` a harness could take for "done".
        (
            json!({"candidates":[{"content":{},"finishReason":"SOMETHING_NEW"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"MALFORMED_FUNCTION_CALL"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"UNEXPECTED_TOOL_CALL"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"TOO_MANY_TOOL_CALLS"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"OTHER"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"LANGUAGE"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{},"finishReason":"FINISH_REASON_UNSPECIFIED"}]}),
            false,
        ),
        // Malformed content or parts.
        (
            json!({"candidates":[{"content":"x","finishReason":"MAX_TOKENS"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":[],"finishReason":"MAX_TOKENS"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{"parts":"x"},"finishReason":"MAX_TOKENS"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{"parts":null},"finishReason":"MAX_TOKENS"}]}),
            false,
        ),
        (
            json!({"candidates":[{"content":{"role":"user"},"finishReason":"MAX_TOKENS"}]}),
            false,
        ),
    ] {
        assert_eq!(
            normalizer::Normalizer::new("fixture").convert(frame.clone(), stream),
            Err(CodecError::InvalidResponse),
            "{frame} stream={stream}"
        );
    }
}

#[test]
fn native_gemini_signed_text_history_restores_exact_occurrence_and_rejects_changed_text() {
    let frame = json!({"candidates":[{"content":{"role":"model","parts":[{"text":"repeat 🛡️ "},{"text":"repeat","thoughtSignature":"visible-signature"},{"text":"thought","thought":true,"thoughtSignature":"reasoning-signature"}]},"finishReason":"STOP"}]});
    let output = normalizer::Normalizer::new("fixture")
        .convert(frame, false)
        .unwrap();
    let message = output["choices"][0]["message"].clone();
    let mut history =
        json!({"model":"fixture","messages":[message,{"role":"user","content":"continue"}]});
    let native = from_chat_request(&history).unwrap();
    assert_eq!(
        native["contents"][0]["parts"],
        json!([{"text":"repeat 🛡️ "},{"text":"repeat","thoughtSignature":"visible-signature"},{"text":"thought","thought":true,"thoughtSignature":"reasoning-signature"}])
    );
    history["messages"][0]["content"] = json!("changed text");
    assert_eq!(from_chat_request(&history), Err(CodecError::InvalidMessage));
}

/// The native transport's two request steps in order: the defect-1 drop, then
/// the closed allow-list.
fn native_from_chat(body: &Value) -> Result<Value, CodecError> {
    let mut chat = body.clone();
    super::transport::strip_non_openai_controls(&mut chat);
    from_chat_request(&chat)
}

fn refused(key: &str, value: Value) -> CodecError {
    let mut body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}]});
    body[key] = value;
    native_from_chat(&body).unwrap_err()
}

/// Gemini defect 1 (Worker/Gemini-Live, 2026-11-01). Shape of the captured
/// OpenCode 1.19 Chat bodies (`.internal/evidence/**/*model-requests*.jsonl`):
/// inert defaults only, but `store` alone used to be a 400 on a native
/// Gemini binding.
#[test]
fn opencode_captured_chat_shape_converts_without_the_refused_defaults() {
    let body = json!({
        "model":"gemini-fixture",
        "stream":true,
        "stream_options":{"include_usage":true},
        "max_completion_tokens":32000,
        "store":false,
        "messages":[{"role":"user","content":"Inspect the file"}],
        "tools":[{"type":"function","function":{"name":"read_file","strict":false,
            "parameters":{"type":"object","properties":{"path":{"type":"string"}}}}}]
    });
    let native = native_from_chat(&body).unwrap();
    assert_eq!(native["generationConfig"]["maxOutputTokens"], 32000);
    assert_eq!(
        native["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"],
        body["tools"][0]["function"]["parameters"]
    );
    assert!(
        native["tools"][0]["functionDeclarations"][0]
            .get("strict")
            .is_none(),
        "a tool flag reached the declaration: {native}"
    );
    let mut keys: Vec<&str> = native
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["contents", "generationConfig", "tools"], "{native}");
}

/// Defect 1 amendment 1 (Coordinator #6654, review #6657): `strict: false` is
/// the OpenAI default and is dropped; `strict: true` asks for schema
/// enforcement Gemini cannot provide, so it stays refused.
///
/// Amendment 4 (review #6837): the flag must be a real boolean. Absent, null and
/// `false` are the no-op shapes and leave the declaration without a `strict`
/// key; every other value (`true`, `"true"`, `1`, `{}`) is refused rather than
/// silently dropped, because a malformed request may have meant strict.
#[test]
fn strict_false_null_and_absent_are_dropped_and_anything_else_is_refused() {
    let strict = |value: Value| {
        json!({"model":"fixture","messages":[{"role":"user","content":"hi"}],
            "tools":[{"type":"function","function":{"name":"read_file","strict":value,
                "parameters":{"type":"object"}}}]})
    };
    let declaration = json!({"name":"read_file","parametersJsonSchema":{"type":"object"}});
    // The no-op shapes: a real `false` and an explicit null.
    for value in [json!(false), Value::Null] {
        let native = native_from_chat(&strict(value.clone())).expect("no-op strict must convert");
        assert_eq!(
            native["tools"][0]["functionDeclarations"][0], declaration,
            "strict: {value}"
        );
    }
    // The absent shape is the same no-op (`function["strict"]` would be null).
    let without_strict = json!({
        "model":"fixture","messages":[{"role":"user","content":"hi"}],
        "tools":[{"type":"function","function":{"name":"read_file",
            "parameters":{"type":"object"}}}]
    });
    let absent = native_from_chat(&without_strict).expect("absent strict must convert");
    assert_eq!(absent["tools"][0]["functionDeclarations"][0], declaration);
    // Amendment 4: everything that is not a boolean `false`/null/absent.
    for value in [
        json!(true),
        json!("true"),
        json!(1),
        json!({}),
        json!([false]),
    ] {
        assert_eq!(
            native_from_chat(&strict(value.clone())),
            Err(CodecError::UnsupportedParameter),
            "strict: {value}"
        );
    }
}

/// Defect 1 amendment 1: both sides of every value-conditional entry. These are
/// the no-op values, so the native body keeps none of them.
#[test]
fn every_noop_value_is_dropped_on_native_gemini() {
    for (key, value) in [
        ("store", json!(false)),
        ("user", json!("u-1")),
        ("safety_identifier", json!("s-1")),
        ("metadata", json!({"run":"r-1"})),
        ("prompt_cache_key", json!("k-1")),
        ("verbosity", json!("low")),
        ("prediction", json!({"type":"content","content":"x"})),
        ("service_tier", json!("auto")),
        ("service_tier", json!("default")),
        ("service_tier", Value::Null),
        ("logit_bias", json!({})),
        ("logit_bias", Value::Null),
        ("logprobs", json!(false)),
        ("top_logprobs", json!(0)),
        ("modalities", json!(["text"])),
        ("stream_options", json!({})),
        ("stream_options", json!({"include_usage":true})),
    ] {
        let mut body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}]});
        body[key] = value.clone();
        let native = native_from_chat(&body).unwrap_or_else(|error| {
            panic!("{key} = {value} is a no-op value but was refused: {error:?}")
        });
        assert!(
            native.get(key).is_none(),
            "{key} = {value} reached the native body: {native}"
        );
    }
}

/// The other side of every value-conditional entry: a value that asks for
/// something real is not inert.
#[test]
fn every_non_noop_value_stays_refused() {
    for (key, value) in [
        ("service_tier", json!("flex")),
        ("service_tier", json!("priority")),
        ("service_tier", json!("scale")),
        ("logit_bias", json!({"50256":-100})),
        ("logprobs", json!(true)),
        ("top_logprobs", json!(1)),
        ("modalities", json!(["text", "audio"])),
        ("modalities", json!(["image"])),
        ("stream_options", json!({"include_usage":true,"x_future":1})),
        ("stream_options", json!({"include_usage":"true"})),
    ] {
        assert_eq!(
            refused(key, value.clone()),
            CodecError::UnsupportedParameter,
            "{key} = {value}"
        );
    }
}

/// the baseline's rule (Worker/Gemini-Live, 2026-11-01): the two OpenAI spellings of
/// the output cap are one control, so the smaller wins instead of refusing.
#[test]
fn both_output_caps_keep_the_smaller_one() {
    for (max_tokens, max_completion_tokens, expected) in [
        (json!(120), json!(4096), 120),
        (json!(4096), json!(120), 120),
        (json!(120), json!(120), 120),
    ] {
        let body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}],
            "max_tokens":max_tokens,"max_completion_tokens":max_completion_tokens});
        let native = native_from_chat(&body).unwrap();
        assert_eq!(
            native["generationConfig"]["maxOutputTokens"], expected,
            "{max_tokens} / {max_completion_tokens}"
        );
    }
    // A cap beside a `generationConfig` cap is still a real conflict.
    let body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}],
        "max_tokens":20,"generationConfig":{"maxOutputTokens":30}});
    assert_eq!(native_from_chat(&body), Err(CodecError::ConflictingControl));
}

/// Defect 1 amendment 1 (5): the six mappings the adapter already had must be
/// unchanged — `n: 1`, `seed`, `response_format`,
/// `stream_options.include_usage` and the two penalties.
#[test]
fn the_six_existing_gemini_mappings_are_unchanged() {
    let body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}],
        "n":1,
        "seed":7,
        "response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}},
        "stream_options":{"include_usage":true},
        "presence_penalty":0.5,
        "frequency_penalty":0.25});
    let native = native_from_chat(&body).unwrap();
    let generation = &native["generationConfig"];
    assert_eq!(generation["seed"], 7);
    assert_eq!(generation["presencePenalty"], 0.5);
    assert_eq!(generation["frequencyPenalty"], 0.25);
    assert_eq!(generation["responseMimeType"], "application/json");
    assert_eq!(generation["responseJsonSchema"], json!({"type":"object"}));
    // `n: 1` and `stream_options.include_usage` are validated and consumed, as
    // today: neither is a native control and neither appears in the body.
    assert_eq!(generation.get("candidateCount"), None);
    assert_eq!(native.get("n"), None);
    assert_eq!(native.get("stream_options"), None);
    // The two consumed names change nothing else either.
    let mut without = body.clone();
    without.as_object_mut().unwrap().remove("n");
    without.as_object_mut().unwrap().remove("stream_options");
    assert_eq!(native, native_from_chat(&without).unwrap());
    // `n` still refuses any other value.
    assert_eq!(refused("n", json!(2)), CodecError::UnsupportedParameter);
}

/// Defect 1 keeps these refused: each asks for something Gemini cannot do, so
/// dropping it would silently change the request (one test per field).
#[test]
fn web_search_options_stay_refused_for_any_value() {
    for value in [json!({}), json!({"search_context_size":"high"})] {
        assert_eq!(
            refused("web_search_options", value.clone()),
            CodecError::UnsupportedParameter,
            "{value}"
        );
    }
}

#[test]
fn more_than_one_choice_stays_refused() {
    assert_eq!(refused("n", json!(2)), CodecError::UnsupportedParameter);
}

#[test]
fn logprobs_stay_refused() {
    assert_eq!(
        refused("logprobs", json!(true)),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn top_logprobs_stay_refused() {
    assert_eq!(
        refused("top_logprobs", json!(2)),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn a_non_empty_logit_bias_stays_refused() {
    assert_eq!(
        refused("logit_bias", json!({"1":2})),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn image_and_audio_modalities_stay_refused() {
    for value in [json!(["text", "image"]), json!(["image"]), json!(["audio"])] {
        assert_eq!(
            refused("modalities", value.clone()),
            CodecError::UnsupportedParameter,
            "{value}"
        );
    }
}

#[test]
fn an_audio_control_stays_refused() {
    assert_eq!(
        refused("audio", json!({"voice":"alloy","format":"mp3"})),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn parallel_tool_calls_false_stays_refused() {
    assert_eq!(
        refused("parallel_tool_calls", json!(false)),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn an_unknown_top_level_field_stays_refused() {
    assert_eq!(
        refused("prompt_cache_retention", json!("24h")),
        CodecError::UnsupportedParameter
    );
}

#[test]
fn an_unsupported_response_format_stays_refused() {
    assert_eq!(
        refused("response_format", json!({"type":"grammar"})),
        CodecError::UnsupportedParameter
    );
}

/// B3: `json_schema` + `strict: true` is a contract Gemini's
/// `responseJsonSchema` cannot keep, so it is refused; `strict: false` (and an
/// absent flag) keeps today's mapping, and `name` is still dropped.
#[test]
fn response_format_strict_true_is_refused_and_false_maps_as_before() {
    assert_eq!(
        refused(
            "response_format",
            json!({"type":"json_schema","json_schema":{"schema":{"type":"object"},"strict":true}})
        ),
        CodecError::UnsupportedParameter
    );
    for strict in [json!(false), serde_json::Value::Null] {
        let body = json!({
            "model":"fixture",
            "messages":[{"role":"user","content":"hi"}],
            "response_format":{
                "type":"json_schema",
                "json_schema":{
                    "name":"out",
                    "schema":{"type":"object"},
                    "strict":strict
                }
            }
        });
        let native = native_from_chat(&body).expect("best effort must keep mapping");
        let generation = &native["generationConfig"];
        assert_eq!(generation["responseMimeType"], "application/json");
        assert_eq!(generation["responseJsonSchema"], json!({"type":"object"}));
        assert!(
            !native.to_string().contains("\"name\""),
            "the schema name is still dropped: {native}"
        );
    }
}

/// Defect 1: a `text` block carrying `format` is a schema contract with no
/// Gemini form, so it stays refused. Only the bare verbosity block is inert.
#[test]
fn text_keeps_its_format_refused_and_drops_the_verbosity_block() {
    assert_eq!(
        refused(
            "text",
            json!({"format":{"type":"json_schema","name":"read_file","schema":{"type":"object"}}})
        ),
        CodecError::UnsupportedParameter
    );
    let body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}],
        "text":{"verbosity":"low"}});
    let native = native_from_chat(&body).unwrap();
    assert_eq!(
        native,
        json!({"contents":[{"role":"user","parts":[{"text":"hi"}]}]})
    );
}

/// Guard for the shared drop table (defect 1): every name it carries is dropped
/// by both consumers. The row is spelled out here on purpose, so removing a
/// name from the const (e.g. `store`) fails the Messages half and the Gemini
/// half of this test.
#[test]
fn the_shared_drop_table_reaches_both_consumers() {
    let expected = [
        "store",
        "user",
        "safety_identifier",
        "metadata",
        "service_tier",
        "prompt_cache_key",
        "verbosity",
        "prediction",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "modalities",
        "stream_options",
    ];
    for name in expected {
        assert!(
            crate::protocol_bridge::NON_OPENAI_CHAT_FIELDS.contains(&name),
            "the shared table lost {name}"
        );
    }
    for name in crate::protocol_bridge::NON_OPENAI_CHAT_FIELDS {
        let inert = match *name {
            "service_tier" => json!("auto"),
            "logit_bias" => json!({}),
            "logprobs" => json!(false),
            "top_logprobs" => json!(0),
            "modalities" => json!(["text"]),
            "stream_options" => json!({"include_usage":true}),
            _ => json!("default"),
        };
        let mut body = json!({"model":"fixture","messages":[{"role":"user","content":"hi"}]});
        body[*name] = inert;
        let messages = crate::protocol_bridge::convert_request(
            crate::protocol_bridge::WireProtocol::ChatCompletions,
            crate::protocol_bridge::WireProtocol::Messages,
            body.clone(),
        )
        .unwrap();
        assert!(
            messages.get(*name).is_none(),
            "Chat -> Messages kept {name}: {messages}"
        );
        let native = native_from_chat(&body).unwrap();
        assert!(
            native.get(*name).is_none(),
            "native Gemini kept {name}: {native}"
        );
    }
}
