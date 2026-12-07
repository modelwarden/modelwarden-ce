use super::*;
use serde_json::json;

/// An inert value shaped like a provider key, built at run time so no key-shaped literal sits in the source.
fn inert_key() -> String {
    ["sk", "-proj-", "inertfixture", "0000"].concat()
}

fn keys(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn entry(request: Value, reply: Value, arguments: Value, reason: &str) -> ReplayEntry {
    serde_json::from_value(json!({
        "id": "6b1f5f43-3c3e-4f7e-9a51-7b0c6c2f6a01",
        "session_id": "s-1",
        "timestamp_ms": 1_700_000_000_000_i64,
        "endpoint": "/v1/chat/completions",
        "provider": "fixture",
        "model": "fixture-model",
        "request_body_redacted": request,
        "response_body_redacted": reply,
        "tool_calls": [{
            "name": "bash",
            "arguments_redacted": arguments,
            "decision": "allow",
            "reason": reason,
            "latency_ms": 3
        }],
        "status": "200",
        "latency_ms": 10
    }))
    .unwrap()
}

#[test]
fn a_key_configured_after_capture_masks_the_request_calls_and_reply_of_a_whole_record() {
    let mut shown = entry(
        json!({"messages": [{"role": "user", "content": "go"}], "launch_code": "orbit-delta-7", "note": "public phrase"}),
        json!({"choices": [{"message": {"content": "done", "launch_code": "orbit-delta-7"}}]}),
        json!({"command": "ls", "launch_code": "orbit-delta-7"}),
        // A `label: name=value` reason is a known gap of the text rules (the label's field takes the rest), so the
        // fixture uses the plain `name=value` form the rules read.
        "the judge saw launch_code=orbit-delta-7 in the call",
    );
    mask_shown(&mut shown, &keys(&["launch_code"]), Shown::Whole);
    let text = serde_json::to_string(&shown).unwrap();
    assert!(!text.contains("orbit-delta-7"), "{text}");
    assert!(text.contains("public phrase"));
    assert_eq!(shown.tool_calls[0].arguments_redacted["command"], "ls");
}

#[test]
fn a_step_summary_masks_only_its_calls() {
    let request = json!({"launch_code": "orbit-delta-7"});
    let reply = json!({"launch_code": "orbit-delta-7"});
    let mut shown = entry(
        request.clone(),
        reply.clone(),
        json!({"launch_code": "orbit-delta-7"}),
        "",
    );
    mask_shown(&mut shown, &keys(&["launch_code"]), Shown::Calls);
    assert_eq!(shown.request_body_redacted, request);
    assert_eq!(shown.response_body_redacted, reply);
    assert!(
        !shown.tool_calls[0]
            .arguments_redacted
            .to_string()
            .contains("orbit-delta-7")
    );
}

#[test]
fn with_no_keys_configured_the_built_in_names_and_patterns_still_mask() {
    let key = inert_key();
    let mut shown = entry(
        json!({"messages": [{"role": "user", "content": format!("use {key}")}], "api_key": "plain-value"}),
        Value::String(format!("data: {{\"text\":\"{key}\"}}\n\n")),
        json!({"command": format!("curl -H {key} https://example.test")}),
        "",
    );
    mask_shown(&mut shown, &[], Shown::Whole);
    let text = serde_json::to_string(&shown).unwrap();
    assert!(!text.contains(&key), "{text}");
    assert!(!text.contains("plain-value"), "{text}");
    assert!(text.contains("https://example.test"));
}

#[test]
fn a_record_with_nothing_to_mask_is_shown_exactly_as_stored() {
    let stored = entry(
        json!({"messages": [{"role": "user", "content": "list the files"}], "max_tokens": 64}),
        Value::String(
            "data: {\"a\": 1}\n\nid: 7\nretry: 10\n: keep-alive\n\ndata: [DONE]\n\n".to_owned(),
        ),
        json!({"command": "ls -la"}),
        "allowed by policy",
    );
    let mut shown = stored.clone();
    mask_shown(&mut shown, &[], Shown::Whole);
    assert_eq!(shown, stored);
}

#[test]
fn an_unmasked_stream_keeps_every_byte() {
    for stream in [
        "event: message\ndata: {\"delta\":  \"hi\"}\n\nid: 9\nretry: 100\n: comment\n\ndata: [DONE]\n\n",
        "data: {\"a\":1}\r\n\r\ndata: {\"b\":2}\r\n\r\ndata: {\"tail\"",
        "data: {\"a\":\ndata: 1}\n\n",
    ] {
        assert_eq!(mask_stream(stream, &[]), stream);
        assert_eq!(mask_stream(stream, &keys(&["launch_code"])), stream);
    }
}

#[test]
fn only_the_masked_event_is_rewritten() {
    let clean_before = "data: {\"delta\":  \"one\"}\n\n";
    let clean_after = "id: 4\ndata: {\"delta\":  \"three\"}\n\n";
    let stream = format!(
        "{clean_before}event: delta\ndata: {{\"launch_code\": \"orbit-delta-7\"}}\n\n{clean_after}"
    );
    let masked = mask_stream(&stream, &keys(&["launch_code"]));
    assert!(!masked.contains("orbit-delta-7"), "{masked}");
    assert!(masked.starts_with(clean_before), "{masked}");
    assert!(masked.ends_with(clean_after), "{masked}");
    assert!(masked.contains("event: delta\ndata: {\"launch_code\":\"<redacted>\"}\n\n"));
}

#[test]
fn a_secret_in_a_comment_or_id_line_never_survives_and_clean_neighbours_stay_exact() {
    let key = inert_key();
    let clean = "data: {\"delta\":\"ok\"}\n\n";
    let stream = format!(": note {key}\n\nid: {key}\ndata: {{\"delta\":\"x\"}}\n\n{clean}");
    let masked = mask_stream(&stream, &[]);
    assert!(!masked.contains(&key), "{masked}");
    assert!(masked.ends_with(clean), "{masked}");
    assert!(masked.contains("data: {\"delta\":\"x\"}\n\n"), "{masked}");
}

#[test]
fn json_lines_are_masked_line_by_line() {
    let clean = "{\"message\": {\"content\": \"hi\"}}\n";
    let stream = format!("{clean}{{\"launch_code\": \"orbit-delta-7\"}}\n{clean}");
    let masked = mask_stream(&stream, &keys(&["launch_code"]));
    assert!(!masked.contains("orbit-delta-7"), "{masked}");
    assert!(
        masked.starts_with(clean) && masked.ends_with(clean),
        "{masked}"
    );
}

#[test]
fn plain_text_is_masked_by_the_patterns() {
    let key = inert_key();
    let masked = mask_stream(&format!("upstream said {key}\nbye\n"), &[]);
    assert!(!masked.contains(&key), "{masked}");
    assert!(masked.ends_with("bye\n"));
}

#[test]
fn a_reply_held_as_one_json_document_keeps_its_text_unless_masked() {
    let pretty = "{\n  \"choices\": [\n    {\"text\": \"hi\"}\n  ]\n}";
    let body = Value::String(pretty.to_owned());
    assert_eq!(mask_reply(&body, &keys(&["launch_code"])), body);
    let secret = Value::String("{\n  \"launch_code\": \"orbit-delta-7\"\n}".to_owned());
    let masked = mask_reply(&secret, &keys(&["launch_code"]));
    assert!(!masked.to_string().contains("orbit-delta-7"), "{masked}");
}

#[test]
fn a_cut_marker_and_an_assembled_reply_are_masked_structurally() {
    let cut = json!({"replay_truncated": true});
    assert_eq!(mask_reply(&cut, &[]), cut);
    let assembled = json!({"replay_truncated": true, "replay_assembled": {"text": "launch_code=orbit-delta-7"}});
    let masked = mask_reply(&assembled, &keys(&["launch_code"]));
    assert!(!masked.to_string().contains("orbit-delta-7"), "{masked}");
    assert_eq!(masked["replay_truncated"], true);
}

#[test]
fn a_field_split_across_a_line_break_is_masked_and_clean_text_keeps_its_bytes() {
    // review #19725 item 2: the line pass alone misses `password:` with its value on the next line.
    let masked = mask_stream("login\npassword:\nfixture-pass-7\ndone\n", &[String::new()]);
    assert!(!masked.contains("fixture-pass-7"), "{masked}");
    let clean = "first line\nsecond: line\n\nthird line";
    assert_eq!(mask_stream(clean, &keys(&["launch_code"])), clean);
}

#[test]
fn a_key_named_like_the_cut_marker_keeps_every_cut_body_cut() {
    // review #19735 MINOR 1, with review #19741 point 3: the marker survives any key name, the assembled reply is
    // masked structurally, and a keyed member beside the marker is still masked.
    use crate::observability::replay_reply::is_cut;
    let cut = json!({"replay_truncated": true});
    let assembled = json!({
        "replay_truncated": true,
        "replay_assembled": {"text": "the walrus said launch_code=orbit-delta-7"}
    });
    let sibling = json!({"replay_truncated": true, "launch_code": "orbit-delta-7"});
    for names in [
        &["truncated", "launch_code"][..],
        &["replay_truncated", "launch_code"],
    ] {
        let keys = keys(names);
        let mut record = entry(cut.clone(), cut.clone(), cut.clone(), "kept");
        mask_shown(&mut record, &keys, Shown::Whole);
        assert!(is_cut(&record.request_body_redacted), "{names:?} request");
        assert!(is_cut(&record.response_body_redacted), "{names:?} reply");
        assert!(
            is_cut(&record.tool_calls[0].arguments_redacted),
            "{names:?} arguments"
        );
        let masked = mask_reply(&assembled, &keys);
        assert!(is_cut(&masked), "{names:?}: {masked}");
        let text = masked["replay_assembled"]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(text.contains("the walrus said"), "{names:?}: {masked}");
        assert!(
            !masked.to_string().contains("orbit-delta-7"),
            "{names:?}: {masked}"
        );
    }
    let masked = mask_value(&sibling, &keys(&["launch_code", "truncated"]));
    assert!(is_cut(&masked), "{masked}");
    assert!(!masked.to_string().contains("orbit-delta-7"), "{masked}");
}

#[test]
fn mixed_line_endings_frame_events_as_the_reader_does() {
    // review #19735 MINOR 2: `\n\r\n` and `\r\n\n` end an event for the reader, so they end one for the masker too.
    use crate::observability::replay_reply::sse_payloads;
    let secret = r#"data: {"launch_code":"orbit-delta-7"}"#;
    let clean = r#"data: {"text":"walrus"}"#;
    for (first, second) in [("\n\r\n", "\n\n"), ("\r\n\n", "\r\n\r\n")] {
        let text = format!("{secret}{first}{clean}{second}");
        let masked = mask_stream(&text, &keys(&["launch_code"]));
        assert!(!masked.contains("orbit-delta-7"), "{masked:?}");
        assert_eq!(sse_payloads(&masked).len(), 2, "{masked:?}");
        assert!(
            masked.ends_with(&format!("{clean}{second}")),
            "the clean event keeps its bytes: {masked:?}"
        );
    }
    for text in [
        format!("{clean}\n\n{clean}\n\n"),
        format!("{clean}\r\n\r\n{clean}\r\n\r\n"),
        format!("{clean}\n\r\n{clean}\r\n\n: note\n\n"),
    ] {
        assert_eq!(mask_stream(&text, &keys(&["launch_code"])), text);
    }
}

#[test]
fn a_cut_body_shows_a_rewritten_member_name_never_the_stored_one() {
    // review #19763 / review #19764: the redactor rewrites a member name holding a credential; the masked cut body must
    // carry that rewritten name, not the stored one, and keep the member's value and the cut marker.
    use crate::observability::replay_reply::is_cut;
    let name = inert_key();
    let mut body = serde_json::Map::new();
    body.insert("replay_truncated".to_owned(), Value::Bool(true));
    body.insert(name.clone(), json!("walrus"));
    let body = Value::Object(body);
    for masked in [
        mask_value(&body, &keys(&["launch_code"])),
        mask_reply(&body, &keys(&["launch_code"])),
    ] {
        assert!(!masked.to_string().contains(&name), "{masked}");
        assert!(is_cut(&masked), "{masked}");
        // The member is kept under its rewritten name, as `redact_json` alone keeps it, never dropped to null.
        let members = masked.as_object().expect("an object");
        assert_eq!(members.len(), 2, "{masked}");
        assert!(members.values().all(|value| !value.is_null()), "{masked}");
    }
}

#[test]
fn a_key_naming_the_assembled_member_masks_it_whole_as_on_master() {
    // review #19764 / review #19767 point 2, then review #19783: a request, arguments or reply that look cut, even in
    // the writer's derived shape, get plain masking (a key naming the member masks it whole, as on master); only the
    // `replay_truncated: true` marker is kept.
    let derived_shape = json!({"replay_truncated": true, "replay_assembled": {"text": "walrus"}});
    let keys = keys(&["replay_assembled"]);
    let mut record = entry(
        derived_shape.clone(),
        derived_shape.clone(),
        derived_shape.clone(),
        "kept",
    );
    mask_shown(&mut record, &keys, Shown::Whole);
    for masked in [
        &record.request_body_redacted,
        &record.tool_calls[0].arguments_redacted,
        &record.response_body_redacted,
    ] {
        assert_eq!(masked["replay_assembled"], "<redacted>", "{masked}");
        assert_eq!(masked["replay_truncated"], true, "{masked}");
    }
}

#[test]
fn an_event_keeps_its_bytes_only_when_its_label_is_clean_on_its_own() {
    // review #19767 point 3: the whole-event pass can miss `event: password=…` (the outer `event:` field takes the
    // assignment as its value, #19707), so the label masked alone also decides; `id:` lines likewise.
    let keys = crate::redaction::effective_redact_keys(&[]);
    let clean = "event: message_start\ndata: {\"type\":\"message_start\"}\n\n";
    // review #19764 item 3: `authorization` (a default name with no credential pattern of its own) is the shape the
    // whole-event pass misses.
    for field in ["event", "id"] {
        for name in [
            "authorization",
            "password",
            "api_key",
            "auth_token",
            "secret",
        ] {
            let dirty = format!("{field}: {name}=fixture-label-1\ndata: {{\"type\":\"ping\"}}\n\n");
            let masked = mask_stream(&format!("{clean}{dirty}{clean}"), &keys);
            assert!(
                !masked.contains("fixture-label-1"),
                "{field} {name}: {masked:?}"
            );
            assert!(
                masked.starts_with(clean) && masked.ends_with(clean),
                "{masked:?}"
            );
            assert!(masked.contains("{\"type\":\"ping\"}"), "{masked:?}");
        }
    }
    let other = "event: message_delta\ndata: {\"type\":\"ping\"}\n\n";
    let masked = mask_stream(&format!("{clean}{other}{clean}"), &keys);
    assert_eq!(
        masked,
        format!("{clean}{other}{clean}"),
        "a clean label keeps its bytes"
    );
}
