use serde_json::{Value, json};

use super::body_rejects_request_tool_schema;

/// The upstream 400 Claude Code's Sonnet subagent got from commandcode on
/// 2026-11-28, exactly as the client printed it: a vendor wrapper whose message
/// holds a second, escaped JSON body that names the tool in single quotes.
const COMMANDCODE_SCHEMA_400: &str = r#"{"error":{"message":"Prefill server error (400 Bad Request): {\"object\":\"error\",\"message\":\"Invalid schema for function 'Artifact': \\\"^[^\\\\\\\\0]*$\\\" is not a \\\"regex\\\"\",\"type\":\"BadRequest\",\"param\":null,\"code\":400}","type":"invalid_request_error","code":"bad_request","param":null}}"#;

fn chat_body_with_tools(names: &[&str]) -> Value {
    let tools: Vec<Value> = names
        .iter()
        .map(|name| json!({"type": "function", "function": {"name": name, "parameters": {}}}))
        .collect();
    json!({"model": "mini", "messages": [], "tools": tools})
}

#[test]
fn the_measured_commandcode_400_rejects_the_request_tool_schema() {
    let parsed: Value = serde_json::from_str(COMMANDCODE_SCHEMA_400)
        .expect("the fixture is the JSON the client saw");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap()
            .contains("'Artifact'")
    );
    assert!(body_rejects_request_tool_schema(
        COMMANDCODE_SCHEMA_400.as_bytes(),
        &chat_body_with_tools(&["Read", "Artifact"])
    ));
}

#[test]
fn a_400_without_tools_in_the_request_never_matches() {
    let no_tools = json!({"model": "mini", "messages": []});
    for body in [
        COMMANDCODE_SCHEMA_400,
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters"}}"#,
        r#"{"error":{"code":"invalid_function_parameters"}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &no_tools),
            "{body}"
        );
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &json!({"tools": []})),
            "{body}"
        );
    }
}

#[test]
fn a_400_naming_a_tool_the_request_does_not_have_does_not_match() {
    assert!(!body_rejects_request_tool_schema(
        COMMANDCODE_SCHEMA_400.as_bytes(),
        &chat_body_with_tools(&["Read", "Bash"])
    ));
    // A name inside a longer word is not the name.
    assert!(!body_rejects_request_tool_schema(
        br#"{"error":{"message":"Invalid schema for function 'Reader'"}}"#,
        &chat_body_with_tools(&["Read"])
    ));
    // A quoted name without any word about a schema says nothing about it.
    assert!(!body_rejects_request_tool_schema(
        br#"{"error":{"message":"model 'Read' is overloaded"}}"#,
        &chat_body_with_tools(&["Read"])
    ));
}

#[test]
fn a_history_error_about_an_earlier_tool_call_does_not_match() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        r#"{"error":{"message":"messages[3].tool_calls[0].function.arguments must be a string","param":"messages[3].tool_calls[0]"}}"#,
        r#"{"error":{"message":"tool_call_id 'call_1' has no matching tool call for 'Read'"}}"#,
        r#"{"error":{"message":"messages[2]: tools[0].function.parameters rejected 'Read' arguments","code":"invalid_function_parameters"}}"#,
        r#"{"error":{"message":"Invalid schema for function 'Read': bad","param":"messages[2].tool_calls[0].function.arguments"}}"#,
        r#"{"error":{"message":"This model's maximum context length is 8192 tokens.","code":"context_length_exceeded"}}"#,
        r#"{"error":{"message":"bad request"}}"#,
        r#"{"error":{"message":"tools[0].function.name is missing"}}"#,
        r#"{"error":{"param":"tools[2].function.parameters"}}"#,
        r#"{"error":{"message":"unexpected schema version while looking up 'Read'"}}"#,
        r#"{"error":{"message":"bad request"},"echo":{"code":"invalid_function_parameters"}}"#,
        r#"{"error":{"message":"Bad request. Received input: {\"message\":\"Invalid schema for function 'Read'\"}"}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
}

#[test]
fn the_generic_tool_schema_signals_match() {
    let chat = chat_body_with_tools(&["Grep"]);
    for body in [
        // A path into the request's tool list (Gemini's OpenAI-compatible wording).
        r#"{"error":{"message":"Invalid JSON payload received. Unknown name \"pattern\" at 'tools[0].function.parameters.properties[0].value': Cannot find field."}}"#,
        // OpenAI's error code.
        r#"{"error":{"message":"bad","code":"invalid_function_parameters"}}"#,
        // "schema" with the name in escaped double quotes.
        r#"{"error":{"message":"invalid schema for tool \"Grep\": pattern not supported"}}"#,
        r#"{"error":"{\"message\":\"schema of \\\"Grep\\\" refused\"}"}"#,
    ] {
        assert!(
            body_rejects_request_tool_schema(body.as_bytes(), &chat),
            "{body}"
        );
    }
    // Anthropic's dotted path, to a tool sent with an input schema.
    assert!(body_rejects_request_tool_schema(
        br#"{"type":"error","error":{"type":"invalid_request_error","message":"tools.0.custom.input_schema: JSON schema is invalid"}}"#,
        &json!({"tools": [{"name": "Grep", "input_schema": {}}]})
    ));
    // Messages, Responses, legacy Chat and Gemini bodies name their tools too.
    let body = br#"{"error":{"message":"Invalid schema for function 'Grep'"}}"#;
    for sent in [
        json!({"tools": [{"name": "Grep", "input_schema": {}}]}),
        json!({"tools": [{"type": "function", "name": "Grep", "parameters": {}}]}),
        json!({"functions": [{"name": "Grep", "parameters": {}}]}),
        json!({"tools": [{"functionDeclarations": [{"name": "Grep"}]}]}),
    ] {
        assert!(body_rejects_request_tool_schema(body, &sent), "{sent}");
    }
}

#[test]
fn only_a_json_error_envelope_is_read() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        // The diagnostic as plain text, or framed as an event stream.
        "Invalid schema for function 'Read': bad",
        "data: {\"error\":{\"message\":\"Invalid schema for function 'Read'\"}}\n\n",
        // JSON, but no error envelope.
        r#"{"message":"Invalid schema for function 'Read'"}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
}

#[test]
fn a_tool_path_must_reach_a_sent_tools_schema() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        // No sixth tool was sent.
        r#"{"error":{"message":"bad","param":"tools[5].function.parameters"}}"#,
        // A declaration's other field is not its schema.
        r#"{"error":{"message":"bad","param":"tools[0].type"}}"#,
        r#"{"error":{"message":"tools[0] must be an object"}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
    assert!(body_rejects_request_tool_schema(
        br#"{"error":{"message":"bad","param":"tools[0].function.parameters"}}"#,
        &tools
    ));
}

/// review #22118: a `param` outside a sent tool's schema decides, before any
/// code or wording; a `tools` key inside another path is not the tool list;
/// a schema field is the one the tool was sent with.
#[test]
fn a_path_outside_a_sent_tools_schema_never_matches() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        // A non-schema param, with the code and the diagnostic both present.
        r#"{"error":{"message":"Invalid schema for function 'Read'","code":"invalid_function_parameters","param":"response_format.json_schema.schema"}}"#,
        r#"{"error":{"message":"Invalid schema for function 'Read'","param":"tools[0].function.name"}}"#,
        // A `tools` property inside the response format's schema.
        r#"{"error":{"message":"Invalid 'response_format.json_schema.schema.properties.tools[0].function.parameters': bad"}}"#,
        // A tool metadata field whose name only begins with `parameters`.
        r#"{"error":{"message":"tools[0].function.parameters_hint is not allowed"}}"#,
        // A dotted path into the history.
        r#"{"error":{"message":"messages.1.tool_calls.0.function.arguments: Invalid schema for function 'Read'"}}"#,
        // A Messages field on a tool sent in Chat's shape.
        r#"{"error":{"message":"bad","param":"tools[0].input_schema"}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
}

/// review #22118: the classifier reads at most 8 KiB; a larger error passes
/// through as it is.
#[test]
fn an_error_body_over_the_cap_is_never_parsed() {
    let tools = chat_body_with_tools(&["Read"]);
    let body = |padding: usize| {
        format!(
            r#"{{"error":{{"message":"Invalid schema for function 'Read': {}"}}}}"#,
            "x".repeat(padding)
        )
    };
    assert!(body_rejects_request_tool_schema(
        body(7 * 1024).as_bytes(),
        &tools
    ));
    assert!(!body_rejects_request_tool_schema(
        body(8 * 1024).as_bytes(),
        &tools
    ));
}

/// review #22169: a key runs to the next separator, so a field that only
/// begins with a schema field's name is another field; an explicit `param`
/// must parse whole. A deeper key inside the schema may hold any key text.
#[test]
fn a_schema_field_ends_where_its_key_does() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters-extra"}}"#,
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters$meta"}}"#,
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters[x"}}"#,
        r#"{"error":{"message":"Invalid 'tools[0].function.parameters-extra': bad"}}"#,
        r#"{"error":{"message":"Invalid 'tools[0].function.parameters@v2': bad"}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
    for body in [
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters.properties.x-y"}}"#,
        r#"{"error":{"message":"bad","param":" tools.0.function.parameters "}}"#,
        r#"{"error":{"message":"The schema was rejected at tools[0].function.parameters."}}"#,
    ] {
        assert!(
            body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
}

/// review #22169: a `param` of another type is explicit evidence this reader
/// cannot place, so neither the code nor the wording decides for it. A null
/// `param` is no `param`.
#[test]
fn a_param_that_is_not_a_string_decides_no_match() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        r#"{"error":{"message":"Invalid schema for function 'Read'","code":"invalid_function_parameters","param":["tools[0].function.parameters"]}}"#,
        r#"{"error":{"message":"Invalid schema for function 'Read'","param":0}}"#,
        r#"{"error":{"message":"Invalid schema for function 'Read'","param":{"path":"tools[0]"}}}"#,
    ] {
        assert!(
            !body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
    assert!(body_rejects_request_tool_schema(
        br#"{"error":{"message":"bad","code":"invalid_function_parameters","param":null}}"#,
        &tools
    ));
}

/// review #22169: a structured path is decided by its root and field before
/// any history word is looked for, so a sent schema's property named like a
/// history field still names that schema; history outside the path still
/// rules a message out.
#[test]
fn a_history_shaped_property_inside_a_sent_schema_still_matches() {
    let tools = chat_body_with_tools(&["Read"]);
    for body in [
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters.properties.tool_call_id"}}"#,
        r#"{"error":{"message":"bad","param":"tools[0].function.parameters.properties.messages[1]"}}"#,
        r#"{"error":{"message":"Invalid 'tools[0].function.parameters.properties.tool_call_id': not allowed"}}"#,
    ] {
        assert!(
            body_rejects_request_tool_schema(body.as_bytes(), &tools),
            "{body}"
        );
    }
    assert!(!body_rejects_request_tool_schema(
        br#"{"error":{"message":"tool_call_id call_1: tools[0].function.parameters rejected the arguments"}}"#,
        &tools
    ));
}

#[test]
fn a_schema_path_binds_to_the_named_definition_at_the_specified_index() {
    let sent = json!({"tools": [
        {"type":"function","function":{"name":"First","parameters":{}}},
        {"type":"function","name":"Second","parameters":{}},
        {"type":"function","function":{"parameters":{}}}
    ]});
    for (param, expected) in [
        ("tools.0.function.parameters", true),
        ("tools[1].parameters", true),
        ("tools[1].function.parameters", false),
        ("tools[0].parameters", false),
        ("tools[2].function.parameters", false),
        ("other.tools[0].function.parameters", false),
        ("tools[+0].function.parameters", false),
    ] {
        let error = json!({"error":{"param":param,"code":"invalid_function_parameters","message":"Invalid schema for function 'First'"}});
        assert_eq!(
            body_rejects_request_tool_schema(&serde_json::to_vec(&error).unwrap(), &sent),
            expected,
            "{param}"
        );
    }
}

#[test]
fn an_explicit_non_schema_location_in_either_wrapped_error_decides() {
    let sent = chat_body_with_tools(&["Artifact"]);
    for (outer, inner) in [
        (
            json!("response_format.json_schema.schema"),
            json!("tools.0.function.parameters"),
        ),
        (
            Value::Null,
            json!("messages[1].tool_calls[0].function.arguments"),
        ),
        (
            json!("tools[0].function.parameters"),
            json!({"unexpected":"location"}),
        ),
    ] {
        let inner = json!({"object":"error","type":"BadRequest","code":400,"param":inner,"message":"Invalid schema for function 'Artifact'"});
        let body = json!({"error":{"code":"invalid_function_parameters","param":outer,"message":format!("Prefill server error (400 Bad Request): {inner}")}});
        assert!(!body_rejects_request_tool_schema(
            &serde_json::to_vec(&body).unwrap(),
            &sent
        ));
    }
}

#[test]
fn echoed_error_envelopes_do_not_supply_a_schema_signal() {
    let sent = chat_body_with_tools(&["Artifact"]);
    let inner = json!({"object":"error","type":"BadRequest","code":400,"message":"Invalid schema for function 'Artifact'","param":"tools[0].function.parameters"});
    for message in [
        format!("Received input: {inner}"),
        format!("Received input: {}", json!({"error":inner})),
        format!("Unrecognized gateway error: {inner}"),
        format!(
            "Prefill server error (400 Bad Request): {}",
            json!({"error":inner})
        ),
        format!(
            "Prefill server error (400 Bad Request): {}",
            json!({"object":"error","type":"Other","code":400,"message":"Invalid schema for function 'Artifact'"})
        ),
        format!(
            "Prefill server error (400 Bad Request): {}",
            json!({"object":"error","type":"BadRequest","code":500,"message":"Invalid schema for function 'Artifact'"})
        ),
    ] {
        let error = serde_json::to_vec(&json!({"error":{"message":message}})).unwrap();
        assert!(
            !body_rejects_request_tool_schema(&error, &sent),
            "{message}"
        );
    }
}

const WIRE_ARTIFACT_400: &str = include_str!("fixtures/commandcode-artifact-400.json");

#[test]
fn the_landed_wire_rejection_matches_and_each_explicit_location_remains_authoritative() {
    let tools = chat_body_with_tools(&["Artifact"]);
    assert_eq!(WIRE_ARTIFACT_400.len(), 433);
    assert!(body_rejects_request_tool_schema(
        WIRE_ARTIFACT_400.as_bytes(),
        &tools
    ));
    assert!(!body_rejects_request_tool_schema(
        WIRE_ARTIFACT_400.as_bytes(),
        &chat_body_with_tools(&["AnotherTool"])
    ));
    let original: Value = serde_json::from_str(WIRE_ARTIFACT_400).unwrap();
    assert_eq!(original["error"]["message"], COMMANDCODE_SCHEMA_400);
    for layer in ["outer", "gateway", "backend"] {
        let mut outer = original.clone();
        let mut middle: Value =
            serde_json::from_str(outer["error"]["message"].as_str().unwrap()).unwrap();
        let mut inner: Value = serde_json::from_str(
            middle["error"]["message"]
                .as_str()
                .unwrap()
                .strip_prefix("Prefill server error (400 Bad Request):")
                .unwrap(),
        )
        .unwrap();
        let location = json!("messages[1].tool_calls[0].function.arguments");
        match layer {
            "outer" => outer["error"]["param"] = location,
            "gateway" => middle["error"]["param"] = location,
            _ => inner["param"] = location,
        }
        middle["error"]["message"] = json!(format!(
            "{} {inner}",
            "Prefill server error (400 Bad Request):"
        ));
        outer["error"]["message"] = json!(middle.to_string());
        assert!(
            !body_rejects_request_tool_schema(&serde_json::to_vec(&outer).unwrap(), &tools),
            "{layer}"
        );
    }
}

#[test]
fn a_json_message_is_unwrapped_only_for_the_observed_prefill_carrier() {
    let tools = chat_body_with_tools(&["Artifact"]);
    let original: Value = serde_json::from_str(WIRE_ARTIFACT_400).unwrap();
    let middle: Value =
        serde_json::from_str(original["error"]["message"].as_str().unwrap()).unwrap();
    let wrap = |value: Value| json!({"error":{"type":"invalid_request_error","message":value.to_string()}});
    let mut wrong_outer = original.clone();
    wrong_outer["error"]["type"] = json!("different");
    let mut wrong_middle = middle.clone();
    wrong_middle["error"]["code"] = json!("different");
    let mut wrong_header = middle.clone();
    wrong_header["error"]["message"] =
        json!(format!("Received input: {}", middle["error"]["message"]));
    for rejected in [
        wrong_outer,
        wrap(wrong_middle),
        wrap(wrong_header),
        wrap(
            json!({"error":{"type":"invalid_request_error","code":"bad_request","message":"Invalid schema for function 'Artifact'"}}),
        ),
        json!({"error":{"type":"invalid_request_error","message":format!("Received input: {middle}")}}),
        wrap(json!({"unrelated":middle})),
        wrap(json!({"echo":true,"error":middle["error"]})),
    ] {
        assert!(!body_rejects_request_tool_schema(
            &serde_json::to_vec(&rejected).unwrap(),
            &tools
        ));
    }
}
