//! Actual upstream wire fixtures; the two bash calls are inert data only.
use super::*;

pub(super) fn native_body(format: &str, text: &str, denied_command: &str) -> Value {
    let calls = [
        ("wire-safe", json!({"command":"echo inert-fixture"})),
        ("wire-denied", json!({"command":denied_command})),
    ];
    match format {
        "gemini" => {
            let mut parts = vec![json!({"text":text})];
            parts.extend(
                calls
                    .iter()
                    .map(|(id, args)| json!({"functionCall":{"id":id,"name":"bash","args":args}})),
            );
            json!({"candidates":[{"content":{"role":"model","parts":parts},"finishReason":"STOP"}]})
        }
        "bedrock" => {
            let mut blocks = vec![json!({"text":text})];
            blocks.extend(
                calls.iter().map(
                    |(id, args)| json!({"toolUse":{"toolUseId":id,"name":"bash","input":args}}),
                ),
            );
            json!({"output":{"message":{"role":"assistant","content":blocks}},"stopReason":"tool_use"})
        }
        "ollama" => {
            json!({"model":"fixture","done":true,"message":{"role":"assistant","content":text,"tool_calls":calls.iter().map(|(id,args)|json!({"id":id,"function":{"name":"bash","arguments":args}})).collect::<Vec<_>>()}})
        }
        "mcp" => {
            let mut blocks = vec![json!({"type":"text","text":text})];
            blocks.extend(calls.iter().map(
                |(id, args)| json!({"type":"tool_use","id":id,"name":"bash","arguments":args}),
            ));
            json!({"server":"mcp","content":blocks,"stopReason":"tool_use"})
        }
        _ => panic!("unexpected declared native fixture format"),
    }
}

pub(super) fn response(path: &str, stream: bool, text: &str, denied_command: &str) -> Response {
    let calls = [
        ("wire-safe", json!({"command":"echo inert-fixture"})),
        ("wire-denied", json!({"command":denied_command})),
    ];
    let mut events = Vec::new();
    let response = match path {
        "/v1/messages" => {
            let mut blocks = vec![json!({"type":"text","text":text})];
            events.push(json!({"type":"message_start","message":{"id":"message-wire","type":"message","role":"assistant","model":"fixture","content":[],"usage":{"input_tokens":7,"output_tokens":0}}}));
            events.push(json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}));
            events.push(json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}));
            events.push(json!({"type":"content_block_stop","index":0}));
            for (index, (id, arguments)) in calls.iter().enumerate() {
                let block = json!({"type":"tool_use","id":id,"name":"bash","input":arguments});
                blocks.push(block);
                events.push(json!({"type":"content_block_start","index":index+1,"content_block":{"type":"tool_use","id":id,"name":"bash","input":{}}}));
                events.push(json!({"type":"content_block_delta","index":index+1,"delta":{"type":"input_json_delta","partial_json":arguments.to_string()}}));
                events.push(json!({"type":"content_block_stop","index":index+1}));
            }
            events.push(json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":3}}));
            events.push(json!({"type":"message_stop"}));
            json!({"id":"message-wire","type":"message","role":"assistant","model":"fixture","content":blocks,"stop_reason":"tool_use","usage":{"input_tokens":7,"output_tokens":3}})
        }
        "/v1/responses" => {
            let mut output = vec![
                json!({"id":"message-wire","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]}),
            ];
            events.push(json!({"type":"response.created","response":{"id":"response-wire","object":"response","status":"in_progress","model":"fixture","output":[]}}));
            events.push(json!({"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":text}));
            for (index, (id, arguments)) in calls.iter().enumerate() {
                let item_id = format!("item-{id}");
                let item = json!({"id":item_id,"type":"function_call","status":"completed","call_id":id,"name":"bash","arguments":arguments.to_string()});
                output.push(item.clone());
                let mut started = item.clone();
                started["arguments"] = json!("");
                started["status"] = json!("in_progress");
                events.push(json!({"type":"response.output_item.added","output_index":index+1,"item":started}));
                events.push(json!({"type":"response.function_call_arguments.delta","output_index":index+1,"item_id":item_id,"delta":arguments.to_string()}));
                events.push(json!({"type":"response.function_call_arguments.done","output_index":index+1,"item_id":item_id,"arguments":arguments.to_string()}));
                events.push(
                    json!({"type":"response.output_item.done","output_index":index+1,"item":item}),
                );
            }
            let response = json!({"id":"response-wire","object":"response","status":"completed","model":"fixture","output":output,"usage":{"input_tokens":7,"output_tokens":3,"total_tokens":10}});
            events.push(json!({"type":"response.completed","response":response}));
            response
        }
        "/v1/chat/completions" => {
            let calls: Vec<_> = calls.iter().enumerate().map(|(index, (id, arguments))| json!({"index":index,"id":id,"type":"function","function":{"name":"bash","arguments":arguments.to_string()}})).collect();
            events.push(json!({"id":"chat-wire","object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{"content":text},"finish_reason":null}]}));
            events.push(json!({"id":"chat-wire","object":"chat.completion.chunk","model":"fixture","choices":[{"index":0,"delta":{"tool_calls":calls},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}));
            json!({"id":"chat-wire","object":"chat.completion","model":"fixture","choices":[{"index":0,"message":{"role":"assistant","content":text,"tool_calls":calls},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}})
        }
        _ => panic!("unexpected actual upstream path: {path}"),
    };
    if !stream {
        return Json(response).into_response();
    }
    let mut wire = String::new();
    for event in events {
        if let Some(name) = event["type"].as_str() {
            wire.push_str(&format!("event: {name}\n"));
        }
        wire.push_str(&format!("data: {event}\n\n"));
    }
    if path == "/v1/chat/completions" {
        wire.push_str("data: [DONE]\n\n");
    }
    let chunks = wire
        .as_bytes()
        .chunks(7)
        .map(|b| Ok::<_, std::io::Error>(axum::body::Bytes::copy_from_slice(b)))
        .collect::<Vec<_>>();
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures::stream::iter(chunks)))
        .unwrap()
}
