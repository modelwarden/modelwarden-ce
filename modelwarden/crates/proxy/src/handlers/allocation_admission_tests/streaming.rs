use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{DeliveredTool, Wire};

#[derive(Debug)]
struct SseEvent {
    name: Option<String>,
    data: String,
}

#[derive(Debug, Default)]
struct PendingTool {
    call_id: Option<String>,
    item_id: Option<String>,
    name: Option<String>,
    arguments: String,
    stopped: bool,
}

fn split_arguments(arguments: &str) -> (&str, &str) {
    let chars = arguments.chars().count();
    let boundary = arguments
        .char_indices()
        .nth(chars / 2)
        .map_or(arguments.len(), |(index, _)| index);
    arguments.split_at(boundary)
}

fn named_event(name: &str, value: Value) -> String {
    format!("event: {name}\ndata: {value}\n\n")
}

fn data_event(value: Value) -> String {
    format!("data: {value}\n\n")
}

pub(super) fn tool_reply(wire: Wire, call_id: &str, command: &str) -> String {
    let arguments = json!({"command":command}).to_string();
    let (first, second) = split_arguments(&arguments);
    match wire {
        Wire::Chat => {
            let start = json!({
                "id":"admission-stream-receiver",
                "object":"chat.completion.chunk",
                "model":"fixture",
                "choices":[{
                    "index":0,
                    "delta":{"tool_calls":[{
                        "index":0,
                        "id":call_id,
                        "type":"function",
                        "function":{"name":"bash","arguments":first}
                    }]},
                    "finish_reason":null
                }]
            });
            let continuation = json!({
                "id":"admission-stream-receiver",
                "object":"chat.completion.chunk",
                "model":"fixture",
                "choices":[{
                    "index":0,
                    "delta":{"tool_calls":[{
                        "index":0,
                        "function":{"arguments":second}
                    }]},
                    "finish_reason":null
                }]
            });
            let terminal = json!({
                "id":"admission-stream-receiver",
                "object":"chat.completion.chunk",
                "model":"fixture",
                "choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]
            });
            format!(
                "{}{}{}data: [DONE]\n\n",
                data_event(start),
                data_event(continuation),
                data_event(terminal)
            )
        }
        Wire::Messages => {
            let mut body = named_event(
                "message_start",
                json!({
                    "type":"message_start",
                    "message":{
                        "id":"admission-stream-receiver",
                        "type":"message",
                        "role":"assistant",
                        "model":"fixture",
                        "content":[],
                        "stop_reason":null,
                        "stop_sequence":null,
                        "usage":{"input_tokens":1,"output_tokens":0}
                    }
                }),
            );
            body.push_str(&named_event(
                "content_block_start",
                json!({
                    "type":"content_block_start",
                    "index":0,
                    "content_block":{"type":"tool_use","id":call_id,"name":"bash","input":{}}
                }),
            ));
            for partial_json in [first, second] {
                body.push_str(&named_event(
                    "content_block_delta",
                    json!({
                        "type":"content_block_delta",
                        "index":0,
                        "delta":{"type":"input_json_delta","partial_json":partial_json}
                    }),
                ));
            }
            body.push_str(&named_event(
                "content_block_stop",
                json!({"type":"content_block_stop","index":0}),
            ));
            body.push_str(&named_event(
                "message_delta",
                json!({
                    "type":"message_delta",
                    "delta":{"stop_reason":"tool_use","stop_sequence":null},
                    "usage":{"output_tokens":1}
                }),
            ));
            body.push_str(&named_event("message_stop", json!({"type":"message_stop"})));
            body
        }
        Wire::Responses => {
            let item_id = format!("item-{call_id}");
            let completed_item = json!({
                "type":"function_call",
                "id":item_id.clone(),
                "call_id":call_id,
                "name":"bash",
                "arguments":arguments.clone(),
                "status":"completed"
            });
            let mut body = named_event(
                "response.created",
                json!({
                    "type":"response.created",
                    "response":{
                        "id":"admission-stream-receiver",
                        "object":"response",
                        "status":"in_progress",
                        "model":"fixture",
                        "output":[]
                    }
                }),
            );
            body.push_str(&named_event(
                "response.output_item.added",
                json!({
                    "type":"response.output_item.added",
                    "output_index":0,
                    "item":{
                        "type":"function_call",
                        "id":item_id.clone(),
                        "call_id":call_id,
                        "name":"bash",
                        "arguments":"",
                        "status":"in_progress"
                    }
                }),
            ));
            for delta in [first, second] {
                body.push_str(&named_event(
                    "response.function_call_arguments.delta",
                    json!({
                        "type":"response.function_call_arguments.delta",
                        "output_index":0,
                        "item_id":item_id.clone(),
                        "delta":delta
                    }),
                ));
            }
            body.push_str(&named_event(
                "response.function_call_arguments.done",
                json!({
                    "type":"response.function_call_arguments.done",
                    "output_index":0,
                    "item_id":item_id.clone(),
                    "arguments":arguments.clone()
                }),
            ));
            body.push_str(&named_event(
                "response.output_item.done",
                json!({"type":"response.output_item.done","output_index":0,"item":completed_item.clone()}),
            ));
            body.push_str(&named_event(
                "response.completed",
                json!({
                    "type":"response.completed",
                    "response":{
                        "id":"admission-stream-receiver",
                        "object":"response",
                        "status":"completed",
                        "model":"fixture",
                        "output":[completed_item]
                    }
                }),
            ));
            body
        }
    }
}

fn parse_sse(body: &str) -> Vec<SseEvent> {
    assert!(body.ends_with("\n\n"), "SSE body is not frame terminated");
    body.split_terminator("\n\n")
        .map(|frame| {
            let mut name = None;
            let mut data = Vec::new();
            for line in frame.lines() {
                if let Some(value) = line.strip_prefix("event: ") {
                    assert!(
                        name.replace(value.to_owned()).is_none(),
                        "duplicate event field"
                    );
                } else if let Some(value) = line.strip_prefix("data: ") {
                    data.push(value);
                } else if let Some(value) = line.strip_prefix("data:") {
                    data.push(value);
                } else {
                    panic!("unexpected SSE field: {line}");
                }
            }
            assert!(!data.is_empty(), "SSE frame has no data field");
            SseEvent {
                name,
                data: data.join("\n"),
            }
        })
        .collect()
}

fn set_once(slot: &mut Option<String>, value: Option<&str>, field: &str) {
    let Some(value) = value else {
        return;
    };
    if let Some(existing) = slot {
        assert_eq!(existing.as_str(), value, "contradictory streamed {field}");
    } else {
        *slot = Some(value.to_owned());
    }
}

fn finish_tools(tools: BTreeMap<usize, PendingTool>) -> Vec<DeliveredTool> {
    tools
        .into_values()
        .map(|tool| {
            assert!(tool.stopped, "streamed tool was not completed");
            DeliveredTool {
                call_id: tool.call_id.expect("streamed tool call id"),
                name: tool.name.expect("streamed tool name"),
                arguments: serde_json::from_str(&tool.arguments)
                    .expect("streamed tool arguments are complete JSON"),
            }
        })
        .collect()
}

fn delivered_chat(body: &str) -> Vec<DeliveredTool> {
    let events = parse_sse(body);
    let mut tools = BTreeMap::<usize, PendingTool>::new();
    let mut terminal = false;
    let mut done = false;
    for (position, event) in events.iter().enumerate() {
        assert!(event.name.is_none(), "Chat SSE must not use named events");
        if event.data == "[DONE]" {
            assert!(terminal, "Chat [DONE] preceded finish_reason");
            assert!(!done, "duplicate Chat [DONE]");
            assert_eq!(position + 1, events.len(), "Chat data followed [DONE]");
            done = true;
            continue;
        }
        assert!(!done, "Chat JSON followed [DONE]");
        let value: Value = serde_json::from_str(&event.data).expect("Chat SSE data is JSON");
        let choices = value
            .get("choices")
            .and_then(Value::as_array)
            .expect("Chat choices array");
        assert_eq!(choices.len(), 1, "fixture uses exactly one Chat choice");
        let choice = &choices[0];
        match choice.get("finish_reason") {
            Some(Value::String(reason)) => {
                assert_eq!(reason, "tool_calls");
                assert!(!terminal, "duplicate Chat terminal choice");
                terminal = true;
            }
            Some(Value::Null) | None => {
                assert!(!terminal, "Chat tool delta followed terminal choice");
            }
            other => panic!("unexpected Chat finish_reason: {other:?}"),
        }
        for delta in choice
            .pointer("/delta/tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let index = delta
                .get("index")
                .and_then(Value::as_u64)
                .expect("Chat tool index") as usize;
            let tool = tools.entry(index).or_default();
            set_once(
                &mut tool.call_id,
                delta.get("id").and_then(Value::as_str),
                "call id",
            );
            set_once(
                &mut tool.name,
                delta.pointer("/function/name").and_then(Value::as_str),
                "tool name",
            );
            if let Some(arguments) = delta.pointer("/function/arguments").and_then(Value::as_str) {
                tool.arguments.push_str(arguments);
            }
        }
    }
    assert!(terminal, "Chat stream omitted tool_calls finish_reason");
    assert!(done, "Chat stream omitted [DONE]");
    for tool in tools.values_mut() {
        tool.stopped = true;
    }
    finish_tools(tools)
}

fn checked_named_json(event: &SseEvent) -> Value {
    let value: Value = serde_json::from_str(&event.data).expect("named SSE data is JSON");
    assert_eq!(
        event.name.as_deref(),
        value.get("type").and_then(Value::as_str),
        "SSE event name and data type disagree"
    );
    value
}

fn delivered_messages(body: &str) -> Vec<DeliveredTool> {
    let events = parse_sse(body);
    let mut tools = BTreeMap::<usize, PendingTool>::new();
    let mut message_started = false;
    let mut terminal_delta = false;
    let mut message_stopped = false;
    for (position, event) in events.iter().enumerate() {
        let value = checked_named_json(event);
        match event.name.as_deref().expect("Messages event name") {
            "message_start" => {
                assert_eq!(position, 0, "message_start must be first");
                assert!(!message_started, "duplicate message_start");
                message_started = true;
            }
            "content_block_start" => {
                assert!(message_started && !terminal_delta);
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .expect("Messages content index") as usize;
                let block = value.get("content_block").expect("Messages content block");
                assert_eq!(block.get("type").and_then(Value::as_str), Some("tool_use"));
                let tool = tools.entry(index).or_default();
                assert!(tool.call_id.is_none() && tool.name.is_none());
                set_once(
                    &mut tool.call_id,
                    block.get("id").and_then(Value::as_str),
                    "call id",
                );
                set_once(
                    &mut tool.name,
                    block.get("name").and_then(Value::as_str),
                    "tool name",
                );
                let input = block.get("input").expect("Messages tool input");
                if input != &json!({}) {
                    tool.arguments =
                        serde_json::to_string(input).expect("Messages initial tool input is JSON");
                }
            }
            "content_block_delta" => {
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .expect("Messages content index") as usize;
                let tool = tools.get_mut(&index).expect("delta follows block start");
                assert!(!tool.stopped, "delta followed content_block_stop");
                let delta = value.get("delta").expect("Messages delta");
                assert_eq!(
                    delta.get("type").and_then(Value::as_str),
                    Some("input_json_delta")
                );
                tool.arguments.push_str(
                    delta
                        .get("partial_json")
                        .and_then(Value::as_str)
                        .expect("Messages partial JSON"),
                );
            }
            "content_block_stop" => {
                let index = value
                    .get("index")
                    .and_then(Value::as_u64)
                    .expect("Messages content index") as usize;
                let tool = tools.get_mut(&index).expect("stop follows block start");
                assert!(!tool.stopped, "duplicate content_block_stop");
                tool.stopped = true;
            }
            "message_delta" => {
                assert!(tools.values().all(|tool| tool.stopped));
                assert!(!terminal_delta, "duplicate Messages terminal delta");
                assert_eq!(
                    value.pointer("/delta/stop_reason").and_then(Value::as_str),
                    Some("tool_use")
                );
                terminal_delta = true;
            }
            "message_stop" => {
                assert!(terminal_delta, "message_stop preceded terminal delta");
                assert!(!message_stopped, "duplicate message_stop");
                assert_eq!(
                    position + 1,
                    events.len(),
                    "Messages data followed message_stop"
                );
                message_stopped = true;
            }
            other => panic!("unexpected Messages event: {other}"),
        }
    }
    assert!(message_started && terminal_delta && message_stopped);
    finish_tools(tools)
}

fn response_item(item: &Value) -> (&str, &str, &str, &str) {
    assert_eq!(
        item.get("type").and_then(Value::as_str),
        Some("function_call")
    );
    (
        item.get("id")
            .and_then(Value::as_str)
            .expect("Responses item id"),
        item.get("call_id")
            .and_then(Value::as_str)
            .expect("Responses call id"),
        item.get("name")
            .and_then(Value::as_str)
            .expect("Responses tool name"),
        item.get("arguments")
            .and_then(Value::as_str)
            .expect("Responses arguments"),
    )
}

fn assert_response_item(tool: &PendingTool, item: &Value) {
    let (item_id, call_id, name, arguments) = response_item(item);
    assert_eq!(tool.item_id.as_deref(), Some(item_id));
    assert_eq!(tool.call_id.as_deref(), Some(call_id));
    assert_eq!(tool.name.as_deref(), Some(name));
    assert_eq!(tool.arguments, arguments);
}

fn delivered_responses(body: &str) -> Vec<DeliveredTool> {
    let events = parse_sse(body);
    let mut tools = BTreeMap::<usize, PendingTool>::new();
    let mut created = false;
    let mut completed = false;
    for (position, event) in events.iter().enumerate() {
        let value = checked_named_json(event);
        match event.name.as_deref().expect("Responses event name") {
            "response.created" => {
                assert_eq!(position, 0, "response.created must be first");
                assert!(!created, "duplicate response.created");
                assert_eq!(
                    value.pointer("/response/status").and_then(Value::as_str),
                    Some("in_progress")
                );
                assert_eq!(
                    value.pointer("/response/output"),
                    Some(&json!([])),
                    "response.created must not embed completed tool arguments"
                );
                created = true;
            }
            "response.output_item.added" => {
                assert!(created && !completed);
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .expect("Responses output index") as usize;
                let item = value.get("item").expect("Responses added item");
                let (item_id, call_id, name, arguments) = response_item(item);
                let tool = tools.entry(index).or_default();
                assert!(tool.call_id.is_none() && tool.item_id.is_none() && tool.name.is_none());
                set_once(&mut tool.item_id, Some(item_id), "item id");
                set_once(&mut tool.call_id, Some(call_id), "call id");
                set_once(&mut tool.name, Some(name), "tool name");
                tool.arguments.push_str(arguments);
            }
            "response.function_call_arguments.delta" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .expect("Responses output index") as usize;
                let tool = tools.get_mut(&index).expect("delta follows added item");
                assert!(!tool.stopped, "argument delta followed completed item");
                assert_eq!(
                    tool.item_id.as_deref(),
                    value.get("item_id").and_then(Value::as_str)
                );
                tool.arguments.push_str(
                    value
                        .get("delta")
                        .and_then(Value::as_str)
                        .expect("Responses argument delta"),
                );
            }
            "response.function_call_arguments.done" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .expect("Responses output index") as usize;
                let tool = tools
                    .get(&index)
                    .expect("arguments.done follows added item");
                assert_eq!(
                    tool.item_id.as_deref(),
                    value.get("item_id").and_then(Value::as_str)
                );
                assert_eq!(
                    tool.arguments,
                    value
                        .get("arguments")
                        .and_then(Value::as_str)
                        .expect("Responses completed arguments")
                );
            }
            "response.output_item.done" => {
                let index = value
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .expect("Responses output index") as usize;
                let tool = tools.get_mut(&index).expect("item.done follows added item");
                assert!(!tool.stopped, "duplicate response.output_item.done");
                assert_response_item(tool, value.get("item").expect("Responses done item"));
                tool.stopped = true;
            }
            "response.completed" => {
                assert!(tools.values().all(|tool| tool.stopped));
                assert!(!completed, "duplicate response.completed");
                assert_eq!(
                    position + 1,
                    events.len(),
                    "Responses data followed completion"
                );
                let response = value.get("response").expect("completed response snapshot");
                assert_eq!(
                    response.get("status").and_then(Value::as_str),
                    Some("completed")
                );
                let output = response
                    .get("output")
                    .and_then(Value::as_array)
                    .expect("completed response output");
                assert_eq!(output.len(), tools.len());
                for (index, item) in output.iter().enumerate() {
                    // All frames in one stream must use the same item identity,
                    // including a replacement synthesized by safety enforcement.
                    assert_response_item(tools.get(&index).expect("completed output index"), item);
                }
                completed = true;
            }
            other => panic!("unexpected Responses event: {other}"),
        }
    }
    assert!(created && completed);
    finish_tools(tools)
}

pub(super) fn delivered_tools(wire: Wire, body: &str) -> Vec<DeliveredTool> {
    match wire {
        Wire::Chat => delivered_chat(body),
        Wire::Messages => delivered_messages(body),
        Wire::Responses => delivered_responses(body),
    }
}
