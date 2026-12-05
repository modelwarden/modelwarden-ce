//! Inert native GenerateContent peer; never invokes tools or a remote model.
use super::*;
use axum::http::HeaderMap;

pub(super) async fn echo(
    State(state): State<EchoState>,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let mut received = body.clone();
    received["_fixture_auth"] = json!(
        headers
            .get("x-goog-api-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    );
    received["_fixture_query"] = json!(uri.query().unwrap_or_default());
    state.received.lock().unwrap().push(received);
    state.paths.lock().unwrap().push(uri.path().into());
    if !body["contents"].is_array()
        || body.get("messages").is_some()
        || body.get("stream").is_some()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{"message":"expected native GenerateContent schema"}})),
        )
            .into_response();
    }
    let request_text = body.to_string();
    if request_text.contains("gemini-hold-tail") {
        use futures::StreamExt;
        let first = json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"Visible Gemini prefix"}]}}]});
        state.head_entered.add_permits(1);
        let frames =
            futures::stream::once(
                async move { Ok::<_, std::io::Error>(format!("data: {first}\n\n")) },
            )
            .chain(futures::stream::once(async move {
                state.head_release.acquire().await.unwrap().forget();
                Ok::<_, std::io::Error>(
                    "data: {\"candidates\":[{\"index\":0,\"finishReason\":\"STOP\"}]}\n\n"
                        .to_owned(),
                )
            }));
        return (
            [("content-type", "text/event-stream")],
            Body::from_stream(frames),
        )
            .into_response();
    }
    if request_text.contains("gemini-missing-terminal")
        || request_text.contains("gemini-late-private-error")
    {
        let first = json!({"candidates":[{"index":0,"content":{"role":"model","parts":[
            {"text":"Visible Gemini prefix"},
            {"functionCall":{"id":"fault-prefix-call","name":"bash","args":{"command":"echo inert-fixture"}},"thoughtSignature":"c2lnLXNhZmU="}
        ]}}]});
        let mut wire = format!("data: {first}\n\n");
        if request_text.contains("gemini-late-private-error") {
            wire.push_str("data: {\"error\":{\"message\":\"private-gemini-error\"}}\n\n");
        }
        return ([("content-type", "text/event-stream")], wire).into_response();
    }
    let marker = token(&body).unwrap_or_else(|| "No private marker was sent".into());
    let text = format!("Before 🛡️ {marker} after\n");
    let tools = json!([
        {"functionCall":{"id":"wire-safe","name":"bash","args":{"command":"echo inert-fixture"}},"thoughtSignature":"c2lnLXNhZmU="},
        {"functionCall":{"id":"wire-denied","name":"bash","args":{"command":"rm -rf /"}},"thoughtSignature":"c2lnLWRlbmllZA=="}
    ]);
    let usage = json!({"promptTokenCount":3,"candidatesTokenCount":5,"totalTokenCount":8});
    if uri.path().ends_with(":generateContent") {
        let mut parts = vec![json!({"text":text})];
        parts.extend(tools.as_array().unwrap().clone());
        return Json(json!({"candidates":[{"index":0,"content":{"role":"model","parts":parts},"finishReason":"STOP"}],"usageMetadata":usage})).into_response();
    }
    if !uri
        .query()
        .unwrap_or_default()
        .split('&')
        .any(|pair| pair == "alt=sse")
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":{"message":"native streaming requires alt=sse"}})),
        )
            .into_response();
    }
    let midpoint = text.char_indices().nth(text.chars().count() / 2).unwrap().0;
    let frames = [
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":&text[..midpoint]}]}}]}),
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":&text[midpoint..]}]}}]}),
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":tools}}]}),
        json!({"candidates":[{"index":0,"finishReason":"STOP"}],"usageMetadata":usage}),
    ];
    let wire = frames
        .iter()
        .map(|value| format!("data: {value}\r\n\r\n"))
        .collect::<String>();
    let chunks = wire
        .as_bytes()
        .chunks(7)
        .map(|bytes| Ok::<_, std::io::Error>(bytes.to_vec()))
        .collect::<Vec<_>>();
    (
        [("content-type", "text/event-stream")],
        Body::from_stream(futures::stream::iter(chunks)),
    )
        .into_response()
}
