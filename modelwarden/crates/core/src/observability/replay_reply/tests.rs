use super::*;

fn sse(events: &[Value]) -> Value {
    let mut text = String::new();
    for event in events {
        text.push_str(&format!("data: {event}\n\n"));
    }
    text.push_str("data: [DONE]\n\n");
    Value::String(text)
}

fn openai_stream(text_pieces: &[&str], argument_pieces: &[&str]) -> Value {
    let mut events: Vec<Value> = text_pieces
        .iter()
        .map(|piece| json!({"choices": [{"index": 0, "delta": {"content": piece}}]}))
        .collect();
    for (position, piece) in argument_pieces.iter().enumerate() {
        let mut call = json!({"index": 0, "function": {"arguments": piece}});
        if position == 0 {
            call["id"] = json!("call-1");
            call["function"]["name"] = json!("bash");
        }
        events.push(json!({"choices": [{"index": 0, "delta": {"tool_calls": [call]}}]}));
    }
    events.push(
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 30}}),
    );
    sse(&events)
}

fn assembled_of(value: &Value) -> &Value {
    &value[ASSEMBLED_KEY]
}

#[test]
fn a_secret_split_across_deltas_is_redacted_once_joined_in_text_and_arguments() {
    // Neither half matches the token pattern alone; joined, the whole token does.
    let body = openai_stream(
        &[concat!("The key is gh", "p_abcdef"), "ghijklmnop, keep it."],
        &[r#"{"command":"echo ghp_abcd"#, r#"efghijklmnop"}"#],
    );
    let value = assemble(&body, &[], 64 * 1024).expect("readable");
    let text = serde_json::to_string(&value).unwrap();
    assert!(
        !text.contains(concat!("gh", "p_abcdefghijklmnop")),
        "{text}"
    );
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
    assert!(
        assembled_of(&value)["text"]
            .as_str()
            .unwrap()
            .starts_with("The key is ")
    );
    assert_eq!(assembled_of(&value)["tool_calls"][0]["name"], "bash");
}

#[test]
fn configured_keys_mask_arguments_that_only_exist_once_the_fragments_are_joined() {
    let body = openai_stream(
        &[],
        &[r#"{"deploy_phr"#, r#"ase":"open sesame","path":"a.txt"}"#],
    );
    let keys = vec!["deploy_phrase".to_owned()];
    let value = assemble(&body, &keys, 64 * 1024).expect("readable");
    let arguments = &assembled_of(&value)["tool_calls"][0]["arguments"];
    assert_ne!(arguments["deploy_phrase"], "open sesame");
    assert_eq!(arguments["path"], "a.txt");
    assert!(
        !serde_json::to_string(&value)
            .unwrap()
            .contains("open sesame")
    );
}

#[test]
fn an_intact_reply_read_for_display_is_redacted_once_joined_and_keeps_its_own_flags() {
    let body = openai_stream(
        &[concat!("The key is gh", "p_abcdef"), "ghijklmnop, keep it."],
        &[
            r#"{"deploy_phr"#,
            r#"ase":"open sesame","command":"echo ghp_abcd"#,
            r#"efghijklmnop"}"#,
        ],
    );
    // The stored reply itself, read as is, joins the secret: this is what the display must not show.
    let ReplyRead::Read(raw) = read_reply(&body) else {
        panic!("readable");
    };
    assert!(raw.text.contains(concat!("gh", "p_abcdefghijklmnop")));
    let keys = vec!["deploy_phrase".to_owned()];
    let ReplyRead::Read(shown) = read_reply_redacted(&body, &keys) else {
        panic!("readable");
    };
    let everything = format!("{} {} {:?}", shown.text, shown.reasoning, shown.calls);
    assert!(!everything.contains("abcdefghijklmnop"), "{everything}");
    assert!(!everything.contains("open sesame"), "{everything}");
    assert!(shown.text.starts_with("The key is "));
    assert_eq!(shown.calls[0].name, "bash");
    assert_eq!(shown.calls[0].id, "call-1");
    assert!(!shown.derived && !shown.clipped && shown.streamed);
    assert_eq!(shown.usage, raw.usage);
    assert_eq!(shown.events, raw.events);
    // A derived reply read for display keeps its label.
    let derived = assemble(&body, &[], 64 * 1024).expect("readable");
    let ReplyRead::Read(shown) = read_reply_redacted(&derived, &keys) else {
        panic!("readable");
    };
    assert!(shown.derived);
}

#[test]
fn opaque_reasoning_blobs_are_never_read() {
    let responses = sse(&[
        json!({"type": "response.output_item.done", "output_index": 0, "item": {"type": "reasoning",
            "encrypted_content": "ENC-OPAQUE-BLOB", "summary": [{"type": "summary_text", "text": "Plan first."}]}}),
        json!({"type": "response.output_text.delta", "delta": "Done."}),
        json!({"type": "response.completed", "response": {"status": "completed", "output": [
            {"type": "reasoning", "encrypted_content": "ENC-OPAQUE-BLOB",
             "summary": [{"type": "summary_text", "text": "Plan first."}]},
            {"type": "message", "content": [{"type": "output_text", "text": "Done."}]}]}}),
    ]);
    let anthropic = sse(&[
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Check."}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "SIG-OPAQUE-BLOB"}}),
        json!({"type": "content_block_start", "index": 1, "content_block": {"type": "redacted_thinking", "data": "RT-OPAQUE-BLOB"}}),
        json!({"type": "message_stop"}),
    ]);
    let gemini = sse(&[json!({"candidates": [{"content": {"parts": [
        {"text": "Answer.", "thoughtSignature": "TS-OPAQUE-BLOB"}]}, "finishReason": "STOP"}]})]);
    for body in [responses, anthropic, gemini] {
        let value = assemble(&body, &[], 64 * 1024).expect("readable");
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("OPAQUE"), "{text}");
    }
}

#[test]
fn the_assembled_reply_is_labelled_derived_and_reads_back() {
    let body = openai_stream(
        &["Hello ", "there."],
        &[r#"{"command":"#, r#""git status"}"#],
    );
    let value = assemble(&body, &[], 64 * 1024).expect("readable");
    assert_eq!(value[TRUNCATED_KEY], true);
    assert_eq!(assembled_of(&value)["derived"], DERIVED_NOTE);
    let ReplyRead::Read(reply) = read_reply(&value) else {
        panic!("an assembled reply reads back");
    };
    assert!(reply.derived && !reply.clipped && reply.streamed);
    assert_eq!(reply.text, "Hello there.");
    assert_eq!(reply.calls[0].args, json!({"command": "git status"}));
    assert_eq!(reply.finish_reason, "tool_calls");
    assert_eq!(
        (reply.usage.input, reply.usage.output),
        (Some(900), Some(30))
    );
    // A cut body with nothing assembled still reads as not kept.
    assert_eq!(
        read_reply(&json!({"replay_truncated": true})),
        ReplyRead::NotKept
    );
}

#[test]
fn a_large_reply_is_clipped_to_the_room_left_or_dropped() {
    let long = "word ".repeat(40_000);
    let body = openai_stream(&[&long], &[r#"{"command":"ls"}"#]);
    let value = assemble(&body, &[], 20 * 1024).expect("clipped to fit");
    assert!(serde_json::to_string(&value).unwrap().len() <= 20 * 1024);
    assert_eq!(assembled_of(&value)["clipped"], true);
    assert!(
        assembled_of(&value)["text"]
            .as_str()
            .unwrap()
            .ends_with("…[clipped]")
    );
    let ReplyRead::Read(reply) = read_reply(&value) else {
        panic!("reads back");
    };
    assert!(reply.clipped);
    // No room at all: the caller keeps the bare marker.
    assert_eq!(assemble(&body, &[], 300), None);
}

#[test]
fn only_readable_uncut_replies_are_assembled() {
    for body in [
        json!({"replay_truncated": true}),
        Value::Null,
        json!(""),
        json!({"unknown": "shape"}),
        json!("not a stream at all"),
    ] {
        assert_eq!(assemble(&body, &[], 64 * 1024), None, "{body}");
    }
}

#[test]
fn the_legacy_chat_function_call_is_read_buffered_and_streamed() {
    // Buffered: the proxy evaluates a legacy call and returns it as `message.function_call`.
    let body = json!({"choices": [{"index": 0, "finish_reason": "function_call", "message": {
        "role": "assistant", "content": null,
        "function_call": {"name": "bash", "arguments": "{\"command\":\"ls\"}"}}}]});
    let ReplyRead::Read(reply) = read_reply(&body) else {
        panic!("readable");
    };
    assert_eq!(reply.calls.len(), 1);
    assert_eq!(reply.calls[0].name, "bash");
    assert_eq!(reply.calls[0].args["command"], "ls");
    // Streamed: `delta.function_call` fragments gather into one call.
    let streamed = sse(&[
        json!({"choices": [{"index": 0, "delta": {"function_call": {"name": "bash", "arguments": ""}}}]}),
        json!({"choices": [{"index": 0, "delta": {"function_call": {"arguments": "{\"comm"}}}]}),
        json!({"choices": [{"index": 0, "delta": {"function_call": {"arguments": "and\":\"ls\"}"}}}]}),
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "function_call"}]}),
    ]);
    let ReplyRead::Read(reply) = read_reply(&streamed) else {
        panic!("readable");
    };
    assert_eq!(reply.calls.len(), 1, "{:?}", reply.calls);
    assert_eq!(reply.calls[0].name, "bash");
    assert_eq!(reply.calls[0].args["command"], "ls");
    assert!(!reply.incomplete);
}

#[test]
fn an_event_whose_json_spans_several_data_lines_reads_whole_as_the_proxy_frames_it() {
    let text = concat!(
        "data: {\"choices\":[{\"index\":0,\n",
        "data: \"delta\":{\"content\":\"Hello from two lines. \"}}]}\n",
        "\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Then one.\"},\"finish_reason\":\"stop\"}]}\n",
        "\n",
        "data: [DONE]\n",
        "\n",
    );
    let body = Value::String(text.to_owned());
    let ReplyRead::Read(reply) = read_reply(&body) else {
        panic!("readable");
    };
    assert_eq!(reply.text, "Hello from two lines. Then one.");
    assert_eq!(reply.events, 2);
    assert!(!reply.incomplete);
    // The derived form keeps the whole answer too.
    let assembled = assemble(&body, &[], 64 * 1024).expect("readable");
    assert_eq!(
        assembled_of(&assembled)["text"],
        "Hello from two lines. Then one."
    );
    // Carriage-return line ends frame the same way.
    let crlf = Value::String(text.replace('\n', "\r\n"));
    let ReplyRead::Read(reply) = read_reply(&crlf) else {
        panic!("readable");
    };
    assert_eq!(reply.text, "Hello from two lines. Then one.");
}

#[test]
fn json_lines_still_read_one_event_per_line() {
    let body = Value::String(
        [
            json!({"model": "m", "message": {"role": "assistant", "content": "Hi "}, "done": false}),
            json!({"model": "m", "message": {"role": "assistant", "content": "there."}, "done": true,
                "done_reason": "stop", "prompt_eval_count": 5, "eval_count": 2}),
        ]
        .iter()
        .map(|event| format!("{event}\n"))
        .collect::<String>(),
    );
    let ReplyRead::Read(reply) = read_reply(&body) else {
        panic!("readable");
    };
    assert_eq!(reply.text, "Hi there.");
    assert!(!reply.incomplete);
}

#[test]
fn clipped_arguments_keep_their_members_so_a_key_configured_later_still_masks_them() {
    // Review #19497 finding 1: a large argument written before its key was configured.
    let long = format!("amber kestrel note {}", "x".repeat(40_000));
    let arguments =
        serde_json::to_string(&json!({"review phrase": long, "path": "a.txt"})).unwrap();
    let (first, rest) = arguments.split_at(30);
    let body = openai_stream(&["Done."], &[first, rest]);
    let receipt = assemble(&body, &[], 20 * 1024).expect("clipped to fit");
    assert!(serde_json::to_string(&receipt).unwrap().len() <= 20 * 1024);
    assert_eq!(assembled_of(&receipt)["clipped"], true);
    let stored = &assembled_of(&receipt)["tool_calls"][0]["arguments"];
    // The stored receipt keeps the prefix, inside the member it belongs to.
    assert!(stored.is_object(), "{stored}");
    assert!(
        stored["review phrase"]
            .as_str()
            .unwrap()
            .starts_with("amber kestrel note")
    );
    assert!(
        stored["review phrase"]
            .as_str()
            .unwrap()
            .ends_with("…[clipped]")
    );
    assert_eq!(stored["path"], "a.txt");
    // Read with the key configured since, the value is masked and the rest stays.
    let keys = vec!["review phrase".to_owned()];
    let ReplyRead::Read(shown) = read_reply_redacted(&receipt, &keys) else {
        panic!("readable");
    };
    let args = shown.calls[0].args.to_string();
    assert!(!args.contains("amber kestrel"), "{args}");
    assert_eq!(shown.calls[0].args["path"], "a.txt");
}

#[test]
fn clipping_bounds_any_argument_shape_and_never_turns_it_into_text() {
    let many: serde_json::Map<String, Value> = (0..5_000)
        .map(|index| (format!("field_{index}"), json!("value")))
        .collect();
    let long_names: serde_json::Map<String, Value> = (0..400)
        .map(|index| (format!("{index}{}", "n".repeat(300)), json!(1)))
        .collect();
    let list: Vec<Value> = (0..5_000).map(|index| json!({"item": index})).collect();
    for arguments in [
        Value::Object(many),
        Value::Object(long_names),
        json!({"items": list}),
    ] {
        let text = serde_json::to_string(&arguments).unwrap();
        let body = openai_stream(&["Done."], &[&text]);
        let receipt = assemble(&body, &[], 20 * 1024).expect("fits");
        assert!(serde_json::to_string(&receipt).unwrap().len() <= 20 * 1024);
        let kept = &assembled_of(&receipt)["tool_calls"][0]["arguments"];
        assert!(kept.is_object() || kept.is_null(), "{kept}");
    }
}

#[test]
fn an_unread_stream_is_searched_event_by_event_with_members_masked() {
    let body = Value::String(
        "data: {\"unknown\":{\"review phrase\":\"amber kestrel note\",\"other\":\"plain words\"}}\n\ndata: not json at all\n\n"
            .to_owned(),
    );
    assert_eq!(read_reply(&body), ReplyRead::Unreadable);
    let keys = vec!["review phrase".to_owned()];
    let text = unread_search_text(&body, &keys);
    assert!(!text.contains("amber kestrel"), "{text}");
    assert!(
        text.contains("plain words") && text.contains("not json at all"),
        "{text}"
    );
}

#[test]
fn a_json_document_held_in_a_clipped_string_stays_whole_so_a_later_key_masks_it() {
    // Review #19542 (queued MAJOR): a string leaf holding a JSON document, clipped, then a key with a space.
    let document = serde_json::to_string(&json!({
        "review phrase": format!("amber kestrel note {}", "x".repeat(40_000)),
        "path": "a.txt",
    }))
    .unwrap();
    let arguments = serde_json::to_string(&json!({"payload": document})).unwrap();
    let (first, rest) = arguments.split_at(30);
    // The reply text is a JSON document too.
    let body = openai_stream(&[&document], &[first, rest]);
    let receipt = assemble(&body, &[], 20 * 1024).expect("clipped to fit");
    assert!(serde_json::to_string(&receipt).unwrap().len() <= 20 * 1024);
    assert_eq!(assembled_of(&receipt)["clipped"], true);
    let assembled = assembled_of(&receipt);
    for held in [
        assembled["tool_calls"][0]["arguments"]["payload"]
            .as_str()
            .unwrap(),
        assembled["text"].as_str().unwrap(),
    ] {
        // Still one whole document, its member kept and its value shortened; the receipt keeps the prefix.
        let parsed: Value = serde_json::from_str(held).expect("a whole JSON document");
        assert!(
            parsed["review phrase"]
                .as_str()
                .unwrap()
                .starts_with("amber kestrel note")
        );
        assert!(
            parsed["review phrase"]
                .as_str()
                .unwrap()
                .ends_with("…[clipped]")
        );
        assert_eq!(parsed["path"], "a.txt");
    }
    let keys = vec!["review phrase".to_owned()];
    let ReplyRead::Read(shown) = read_reply_redacted(&receipt, &keys) else {
        panic!("readable");
    };
    let everything = format!("{} {:?}", shown.text, shown.calls);
    assert!(!everything.contains("amber kestrel"), "{everything}");
    assert!(everything.contains("a.txt"));
}

#[test]
fn a_document_nested_too_deep_in_strings_is_left_out_when_clipped() {
    let mut nested = json!({"leaf": "y".repeat(50_000)});
    for _ in 0..12 {
        nested = json!({"inner": serde_json::to_string(&nested).unwrap()});
    }
    let arguments = serde_json::to_string(&nested).unwrap();
    let body = openai_stream(&["Done."], &[&arguments]);
    let receipt = assemble(&body, &[], 20 * 1024).expect("fits");
    let text = serde_json::to_string(&receipt).unwrap();
    assert!(text.len() <= 20 * 1024);
    assert!(
        !text.contains("yyyyyyyyyyyyyyyy"),
        "the deep leaf is left out"
    );
    // Positive control (review #19560): the depth rule drops it, not a lost argument. The outer documents stay
    // whole down to the limit, where the clipping marker stands in.
    assert_eq!(assembled_of(&receipt)["clipped"], true);
    let mut held = assembled_of(&receipt)["tool_calls"][0]["arguments"].clone();
    let mut depth = 0;
    while let Some(inner) = held.get("inner").and_then(Value::as_str).map(str::to_owned) {
        match serde_json::from_str::<Value>(&inner) {
            Ok(document) => {
                held = document;
                depth += 1;
            }
            Err(_) => {
                assert_eq!(inner, CLIPPED_OUT);
                break;
            }
        }
    }
    assert_eq!(depth, EMBEDDED_CLIP_DEPTH, "{text}");
}

#[test]
fn an_unread_pretty_printed_json_document_is_searched_as_one_document() {
    // review #19538 note 1: one document over several lines, in a shape none of the readers knows.
    let body = Value::String(
        serde_json::to_string_pretty(
            &json!({"unknown": {"review phrase": "amber kestrel note", "other": "plain words"}}),
        )
        .unwrap(),
    );
    assert_eq!(read_reply(&body), ReplyRead::Unreadable);
    let text = unread_search_text(&body, &["review phrase".to_owned()]);
    assert!(!text.contains("amber kestrel"), "{text}");
    assert!(text.contains("plain words"), "{text}");
}

#[test]
fn r17_o4_clip_assembled_bounds_tool_call_ids_names_and_count() {
    let calls: Vec<Value> = (0..120)
        .map(|i| {
            json!({
                "id": format!("id-{i}-{}", "a".repeat(2000)),
                "type": "function",
                "function": {
                    "name": format!("fn-{i}-{}", "b".repeat(2000)),
                    "arguments": "{\"ok\":true}"
                }
            })
        })
        .collect();
    let body = json!({
        "choices": [{
            "index": 0,
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "hello",
                "tool_calls": calls
            }
        }]
    });
    let receipt = assemble(&body, &[], 8 * 1024).expect("clipped to fit");
    let serialized = serde_json::to_string(&receipt).unwrap();
    assert!(serialized.len() <= 8 * 1024, "len={}", serialized.len());
    assert_eq!(assembled_of(&receipt)["clipped"], true);
    assert!(
        assembled_of(&receipt)["tool_calls"]
            .as_array()
            .unwrap()
            .len()
            <= MAX_CLIPPED_TOOL_CALLS
    );
    assert!(
        assembled_of(&receipt)["tool_calls_omitted"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[test]
fn r17_o5_unknown_top_level_sse_type_stays_unreadable_for_raw_fallback() {
    let body = Value::String(
        "data: {\"type\":\"future.event\",\"value\":\"SYNTH_MARKER\"}\n\n".to_owned(),
    );
    assert_eq!(read_reply(&body), ReplyRead::Unreadable);
    assert!(unread_search_text(&body, &[]).contains("SYNTH_MARKER"));
    assert_eq!(assemble(&body, &[], 64 * 1024), None);

    let future_response = Value::String(
        "data: {\"type\":\"response.future_event\",\"value\":\"SYNTH_MARKER\"}\n\n".to_owned(),
    );
    assert_eq!(read_reply(&future_response), ReplyRead::Unreadable);
}
