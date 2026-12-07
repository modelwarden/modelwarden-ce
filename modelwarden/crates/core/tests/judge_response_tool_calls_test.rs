//! review #21444: `response_carries_tool_calls` names a judge response that asks
//! for any tool call, in each of the four envelopes, well formed or not, so a
//! batch the envelope check rejects is still a read gap. A verdict alone, or
//! an empty or null call list, is none.
use mw_core::judge_core::response_carries_tool_calls;
use serde_json::json;

#[test]
fn a_call_in_any_envelope_counts_well_formed_or_not() {
    for response in [
        // Chat: a list, a list with a duplicate ID, not a list, legacy.
        json!({"choices": [{"message": {"tool_calls": [{"id": "a"}]}}]}),
        json!({"choices": [{"message": {"tool_calls": [{"id": "a"}, {"id": "a"}]}}]}),
        json!({"choices": [{"message": {"tool_calls": "read x"}}]}),
        json!({"choices": [{"message": {"function_call": {"name": "read_file"}}}]}),
        // Responses: a function call, a built-in call.
        json!({"object": "response", "output": [{"type": "function_call"}]}),
        json!({"object": "response", "output": [{"type": "message"}, {"type": "web_search_call"}]}),
        // Messages: tool_use, server_tool_use.
        json!({"type": "message", "content": [{"type": "text"}, {"type": "tool_use"}]}),
        json!({"type": "message", "content": [{"type": "server_tool_use"}]}),
        // Gemini.
        json!({"candidates": [{"content": {"parts": [{"functionCall": {"name": "read_file"}}]}}]}),
    ] {
        assert!(response_carries_tool_calls(&response), "{response}");
    }
}

/// review #21605: one object in place of a list is read as a one-item list,
/// and a list-shaped field that is present but neither a list, an object
/// nor null is not proved free of a call, so it counts.
#[test]
fn a_malformed_container_is_not_proved_free_of_a_call() {
    for response in [
        json!({"object": "response", "output": {"type": "function_call"}}),
        json!({"object": "response", "output": "function_call read_file"}),
        json!({"type": "message", "content": {"type": "tool_use"}}),
        json!({"type": "message", "content": 7}),
        json!({"candidates": {"content": {"parts": [{"functionCall": {}}]}}}),
        json!({"candidates": [{"content": {"parts": {"functionCall": {}}}}]}),
        json!({"candidates": [{"content": {"parts": "read_file"}}]}),
        json!({"candidates": "x"}),
        // review #21739: the Chat envelope's own list.
        json!({"choices": {"message": {"content": null, "tool_calls": [{"id": "c"}]}}}),
        json!({"choices": [{"finish_reason": "stop"}, {"message": {"function_call": {}}}]}),
        json!({"choices": [{"message": [{"tool_calls": [{"id": "c"}]}]}]}),
        json!({"choices": [{"message": "read_file src/a.sh"}]}),
        json!({"choices": "x"}),
        // review #21834: every node on the way, as the normalizer reads it.
        json!({"choices": ["read_file src/a.sh"]}),
        json!({"choices": [null]}),
        json!({"choices": [{"message": ["read_file"]}]}),
        json!({"object": "response", "output": ["function_call read_file"]}),
        json!({"object": "response", "output": [{"name": "read_file"}]}),
        json!({"object": "response", "output": [{"type": 7}]}),
        json!({"object": "response", "output": [{"type": "message", "content": [{"type": "function_call"}]}]}),
        json!({"object": "response", "output": [{"type": "message", "content": ["read_file"]}]}),
        json!({"object": "response", "output": [{"type": "message", "content": [{"text": "x"}]}]}),
        json!({"type": "message", "content": [{"name": "read_file"}]}),
        json!({"type": "message", "content": ["tool_use read_file"]}),
        json!({"candidates": ["read_file"]}),
        json!({"candidates": [{"content": "functionCall read_file"}]}),
        json!({"candidates": [{"content": [{"parts": [{"functionCall": {}}]}]}]}),
        json!({"candidates": [{"content": {"parts": ["read_file"]}}]}),
    ] {
        assert!(response_carries_tool_calls(&response), "{response}");
    }
    // One object that names no call is none.
    for response in [
        json!({"choices": {"message": {"content": "It looks fine."}}}),
        json!({"choices": [{"finish_reason": "stop"}, {"message": {"content": "x"}}]}),
        json!({"choices": []}),
        json!({"object": "response", "output": [{"type": "message",
            "content": [{"type": "output_text", "text": "x"}, {"type": "refusal"}]}]}),
        json!({"type": "message", "content": [{"type": "text"}, {"type": "thinking"}]}),
        json!({"candidates": [{"content": {"role": "model"}}]}),
        json!({"object": "response", "output": {"type": "message"}}),
        json!({"type": "message", "content": {"type": "text"}}),
        json!({"candidates": [{"content": {"parts": {"text": "allow"}}}]}),
        json!({"candidates": [{"finishReason": "SAFETY"}]}),
    ] {
        assert!(!response_carries_tool_calls(&response), "{response}");
    }
}

/// review #21870: an object-only field (a Chat `message`, a Gemini `content`)
/// holding a list is malformed and counts, even a list of objects and in a
/// later choice behind a first one the envelope check accepts; and a call
/// under the other family's tag counts in every typed list.
#[test]
fn an_object_field_holding_a_list_or_the_other_family_tag_counts() {
    let listed_call = json!([{"type": "function", "function": {"name": "read_file"}}]);
    for response in [
        json!({"choices": [{"message": listed_call}]}),
        json!({"choices": [{"message": {"role": "assistant", "content": "It looks fine."},
            "finish_reason": "stop"}, {"message": listed_call}]}),
        json!({"candidates": [{"content": [{"functionCall": {"name": "read_file"}}]}]}),
        json!({"candidates": [{"content": [{"text": "allow"}]}]}),
        json!({"object": "response", "output": [{"type": "tool_use", "name": "read_file"}]}),
        json!({"type": "message", "content": [{"type": "function_call", "name": "read_file"}]}),
        json!({"type": "message", "content": [{"type": "web_search_call"}]}),
    ] {
        assert!(response_carries_tool_calls(&response), "{response}");
    }
}

#[test]
fn a_verdict_or_an_empty_list_is_no_call() {
    for response in [
        json!({"choices": [{"message": {"content": "{\"action\":\"allow\"}"}}]}),
        json!({"choices": [{"message": {"content": "x", "tool_calls": []}}]}),
        json!({"choices": [{"message": {"content": "x", "tool_calls": null}}]}),
        json!({"object": "response", "output": [{"type": "message"}, {"type": "reasoning"}]}),
        json!({"type": "message", "content": [{"type": "text"}, {"type": "thinking"}]}),
        json!({"candidates": [{"content": {"parts": [{"text": "allow"}]}}]}),
    ] {
        assert!(!response_carries_tool_calls(&response), "{response}");
    }
}
