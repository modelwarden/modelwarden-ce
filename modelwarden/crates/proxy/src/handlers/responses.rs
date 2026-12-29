use std::sync::atomic::Ordering;

use axum::{
    body::{Bytes, to_bytes},
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use mw_core::observability::RoutedRequest;
use mw_core::rate_limit::BucketKind;
use mw_core::types::ProviderEntry;
use serde_json::Value;
use uuid::Uuid;

use crate::auth::{extract_model_from_value, validate_api_key};
use crate::protocol_bridge::{
    BridgeError, WireProtocol, forward_protocol_request_with_settings, stream_requested,
    validate_request_images,
};
use crate::response::{
    ProviderResponseContext, current_unix_time, provider_response, rate_limit_response,
    session_denial_dropped_response, session_scope_from_headers, time_exclusion_response,
    upstream_failure_response,
};
use crate::server::AppState;

const MAX_WEBSOCKET_RESPONSE_BYTES: usize = 50 * 1024 * 1024;
/// EC-3: bound inbound WebSocket message and frame sizes to 10 MiB.
const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 10 * 1024 * 1024;
/// EC-5: bound error messages returned over WebSocket frames.
const MAX_WEBSOCKET_ERROR_MESSAGE_CHARS: usize = 300;

/// Fixture-owned barrier after event collection, before any socket release.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Default)]
pub struct WebsocketReleaseBarrier {
    pub reached: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
}

fn verify_responses_websocket_origin(
    headers: &HeaderMap,
    expected_https: bool,
) -> Result<(), Box<Response>> {
    let forbidden = || {
        Box::new(
            (
                StatusCode::FORBIDDEN,
                "Cross-origin WebSocket upgrade rejected",
            )
                .into_response(),
        )
    };
    if headers.get_all("sec-fetch-site").iter().count() > 1
        || headers.get_all(axum::http::header::ORIGIN).iter().count() > 1
        || headers.get_all(axum::http::header::HOST).iter().count() > 1
    {
        return Err(forbidden());
    }
    if let Some(fetch_site) = headers.get("sec-fetch-site") {
        let Ok(value) = fetch_site.to_str() else {
            return Err(forbidden());
        };
        if !matches!(value, "same-origin" | "none") {
            return Err(forbidden());
        }
    }
    if let Some(origin_header) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin_header
            .to_str()
            .ok()
            .and_then(|value| reqwest::Url::parse(value).ok())
            .ok_or_else(forbidden)?;
        let expected_scheme = if expected_https { "https" } else { "http" };
        if origin.scheme() != expected_scheme
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err(forbidden());
        }
        let authority = headers
            .get(axum::http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.contains('@'))
            .and_then(|value| value.parse::<axum::http::uri::Authority>().ok())
            .ok_or_else(forbidden)?;
        let target = reqwest::Url::parse(&format!("{expected_scheme}://{authority}"))
            .map_err(|_| forbidden())?;
        if !target.username().is_empty()
            || target.password().is_some()
            || origin.host_str() != target.host_str()
            || origin.port_or_known_default() != target.port_or_known_default()
        {
            return Err(forbidden());
        }
    }
    Ok(())
}

pub async fn handle_responses_websocket(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    inbound_tls: Option<axum::Extension<crate::peer_cluster::InboundTlsTransport>>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-helpers"))] release_barrier: Option<
        axum::Extension<std::sync::Arc<WebsocketReleaseBarrier>>,
    >,
    websocket: WebSocketUpgrade,
) -> Response {
    let remote_peer_ip = crate::response::remote_peer_ip_from_connect_info(connect_info);
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Responses);
    }
    let config = state.config.read().await;
    let expected_https = inbound_tls
        .map(|axum::Extension(flag)| flag.0)
        .unwrap_or_else(|| state.tls_acceptor_handle().is_some())
        || config.dashboard.secure_cookies;
    if let Err(response) = verify_responses_websocket_origin(&headers, expected_https) {
        return *response;
    }
    let client_key = state.client_key.snapshot();
    if !validate_api_key(&headers, &config, &client_key) {
        return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
    }
    drop(config);

    websocket
        .max_message_size(MAX_WEBSOCKET_MESSAGE_BYTES)
        .max_frame_size(MAX_WEBSOCKET_MESSAGE_BYTES)
        .on_upgrade(move |socket| {
            responses_websocket_loop(
                socket,
                state,
                headers,
                remote_peer_ip,
                #[cfg(any(test, feature = "test-helpers"))]
                release_barrier.map(|extension| extension.0),
            )
        })
}

async fn responses_websocket_loop(
    mut socket: WebSocket,
    state: AppState,
    mut headers: HeaderMap,
    remote_peer_ip: Option<std::net::IpAddr>,
    #[cfg(any(test, feature = "test-helpers"))] release_barrier: Option<
        std::sync::Arc<WebsocketReleaseBarrier>,
    >,
) {
    for name in [
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
        "origin",
    ] {
        headers.remove(name);
    }
    // The HTTP body is constructed from a JSON WebSocket event, not from the
    // upgrade request. Describe those new bytes for upstream JSON parsers.
    headers.remove(axum::http::header::CONTENT_LENGTH);
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );

    while let Some(message) = socket.next().await {
        let message = match message {
            Ok(message) => message,
            Err(error) => {
                tracing::warn!(%error, "Responses WebSocket receive failed");
                break;
            }
        };
        match message {
            Message::Text(text) => {
                let request = match responses_request_from_websocket_event(text.as_str()) {
                    Ok(request) => request,
                    Err(message) => {
                        if send_websocket_error(
                            &mut socket,
                            "invalid_request_error",
                            &message,
                            None,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let encoded = match serde_json::to_vec(&request) {
                    Ok(encoded) => encoded,
                    Err(error) => {
                        if send_websocket_error(
                            &mut socket,
                            "server_error",
                            &format!("failed to encode request: {error}"),
                            None,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                let response = handle_responses_with_transport(
                    state.clone(),
                    headers.clone(),
                    Bytes::from(encoded),
                    remote_peer_ip,
                    ResponsesTransport::WebSocket,
                )
                .await;
                let status = response.status();
                let is_sse = status.is_success()
                    && response
                        .headers()
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
                if is_sse {
                    // Bug 9: stream SSE responses incrementally frame-by-frame
                    // over WebSocket via `stream_sse` so TTFT is immediate and
                    // approval-hold notices are delivered before parking instead
                    // of deadlocking inside `to_bytes`.
                    let mut data_stream = response.into_body().into_data_stream();
                    let mut pending = Vec::new();
                    let mut sse_scanner =
                        crate::stream_sse::IncrementalSseScanner::with_scan_budget(
                            MAX_WEBSOCKET_RESPONSE_BYTES.saturating_mul(4),
                        );
                    let mut total_bytes: usize = 0;
                    let mut sent_any_event = false;
                    #[cfg(any(test, feature = "test-helpers"))]
                    let mut barrier_passed = false;

                    'sse_turn: loop {
                        let next: Result<Option<Result<Bytes, axum::Error>>, ()> =
                            Ok(data_stream.next().await);
                        match next {
                            Err(()) => unreachable!(),
                            Ok(Some(Err(error))) => {
                                if send_websocket_error(
                                    &mut socket,
                                    "server_error",
                                    &format!("failed to read proxied response: {error}"),
                                    Some(status.as_u16()),
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                                break 'sse_turn;
                            }
                            Ok(Some(Ok(chunk))) => {
                                total_bytes = total_bytes.saturating_add(chunk.len());
                                if total_bytes > MAX_WEBSOCKET_RESPONSE_BYTES {
                                    if send_websocket_error(
                                        &mut socket,
                                        "server_error",
                                        "proxied response exceeded WebSocket size limit",
                                        Some(status.as_u16()),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        return;
                                    }
                                    break 'sse_turn;
                                }
                                pending.extend_from_slice(&chunk);
                                let mut consumed = 0;
                                loop {
                                    let bounds =
                                        match sse_scanner.next_event_bounds(&pending, consumed) {
                                            Ok(bounds) => bounds,
                                            Err(_) => {
                                                if send_websocket_error(
                                                &mut socket,
                                                "server_error",
                                                "proxied Responses SSE stream exceeded scan budget",
                                                Some(status.as_u16()),
                                            )
                                            .await
                                            .is_err()
                                            {
                                                return;
                                            }
                                                break 'sse_turn;
                                            }
                                        };
                                    let Some((start, end)) = bounds else {
                                        break;
                                    };
                                    consumed = end;
                                    let raw_frame = &pending[start..end];
                                    match crate::stream_sse::parse_sse_strict(raw_frame) {
                                        Err(_) => {
                                            if send_websocket_error(
                                                &mut socket,
                                                "server_error",
                                                "proxied SSE frame contained invalid UTF-8 bytes",
                                                None,
                                            )
                                            .await
                                            .is_err()
                                            {
                                                return;
                                            }
                                            break 'sse_turn;
                                        }
                                        Ok(None) => continue,
                                        Ok(Some(sse)) => {
                                            let data = sse.data.trim();
                                            if data.is_empty() || data == "[DONE]" {
                                                continue;
                                            }
                                            #[cfg(any(test, feature = "test-helpers"))]
                                            if !barrier_passed
                                                && let Some(barrier) = &release_barrier
                                            {
                                                barrier_passed = true;
                                                barrier.reached.notify_one();
                                                barrier.resume.notified().await;
                                            }
                                            match send_websocket_event_text(
                                                &mut socket,
                                                data.to_string(),
                                            )
                                            .await
                                            {
                                                WsEventSend::Sent => {
                                                    sent_any_event = true;
                                                }
                                                WsEventSend::Terminal => {
                                                    break 'sse_turn;
                                                }
                                                WsEventSend::DropSocket => return,
                                            }
                                        }
                                    }
                                }
                                pending.drain(..consumed);
                                sse_scanner.on_drain(consumed);
                            }
                            Ok(None) => {
                                let mut eof_error_sent = false;
                                if !pending.is_empty() {
                                    if crate::stream_sse::is_one_complete_sse_event(&pending) {
                                        match crate::stream_sse::parse_sse_strict(&pending) {
                                            Err(_) => {
                                                if send_websocket_error(
                                                    &mut socket,
                                                    "server_error",
                                                    "proxied SSE frame contained invalid UTF-8 bytes",
                                                    None,
                                                )
                                                .await
                                                .is_err()
                                                {
                                                    return;
                                                }
                                                eof_error_sent = true;
                                            }
                                            Ok(Some(sse)) => {
                                                let data = sse.data.trim();
                                                if !data.is_empty() && data != "[DONE]" {
                                                    #[cfg(any(test, feature = "test-helpers"))]
                                                    if !barrier_passed
                                                        && let Some(barrier) = &release_barrier
                                                    {
                                                        barrier.reached.notify_one();
                                                        barrier.resume.notified().await;
                                                    }
                                                    match send_websocket_event_text(
                                                        &mut socket,
                                                        data.to_string(),
                                                    )
                                                    .await
                                                    {
                                                        WsEventSend::Sent => {
                                                            sent_any_event = true;
                                                        }
                                                        WsEventSend::Terminal => {
                                                            eof_error_sent = true;
                                                        }
                                                        WsEventSend::DropSocket => return,
                                                    }
                                                }
                                            }
                                            Ok(None) => {}
                                        }
                                    } else {
                                        if send_websocket_error(
                                            &mut socket,
                                            "server_error",
                                            "proxied Responses SSE stream ended with a truncated event",
                                            None,
                                        )
                                        .await
                                        .is_err()
                                        {
                                            return;
                                        }
                                        eof_error_sent = true;
                                    }
                                }
                                if !eof_error_sent
                                    && !sent_any_event
                                    && send_websocket_error(
                                        &mut socket,
                                        "server_error",
                                        "proxied Responses request returned no WebSocket events",
                                        None,
                                    )
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                break 'sse_turn;
                            }
                        }
                    }
                    continue;
                }
                let body = to_bytes(response.into_body(), MAX_WEBSOCKET_RESPONSE_BYTES).await;
                let body = match body {
                    Ok(body) => body,
                    Err(error) => {
                        if send_websocket_error(
                            &mut socket,
                            "server_error",
                            &format!("failed to read proxied response: {error}"),
                            Some(status.as_u16()),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                if !status.is_success()
                    && let Some(payload) = websocket_license_error(&body)
                {
                    // This refusal came from the admitted HTTP work rather
                    // than the event-release check. Bound its send too, then
                    // drop the socket if a non-reading peer keeps it pending.
                    if !matches!(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(1),
                            socket.send(Message::Text(payload.into())),
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                    continue;
                }
                if !status.is_success() {
                    // Policy errors (request-side DLP block, code-bearing
                    // wire-error bodies) surface their own error type + the
                    // original status instead of the generic upstream_error
                    // shape (plan H7: WS block = policy error type).
                    let (error_type, error_status) = websocket_policy_error(&body)
                        .unwrap_or(("upstream_error", status.as_u16()));
                    let message = websocket_error_message(&body);
                    if send_websocket_error(&mut socket, error_type, &message, Some(error_status))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let events = match responses_websocket_events(&body) {
                    Ok(events) => events,
                    Err(message) => {
                        if send_websocket_error(&mut socket, "server_error", &message, None)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                };
                #[cfg(any(test, feature = "test-helpers"))]
                if let Some(barrier) = &release_barrier {
                    barrier.reached.notify_one();
                    barrier.resume.notified().await;
                }
                for event in events {
                    if socket.send(Message::Text(event.into())).await.is_err() {
                        return;
                    }
                }
            }
            Message::Ping(payload) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            Message::Binary(_) | Message::Pong(_) => {}
        }
    }
}

fn responses_request_from_websocket_event(text: &str) -> Result<serde_json::Value, String> {
    let mut event: serde_json::Value = crate::providers::parse_json_strict_value(text)
        .map_err(|error| format!("WebSocket message must be valid JSON: {error}"))?;
    let event_type = event.get("type").and_then(serde_json::Value::as_str);
    if event_type != Some("response.create") {
        return Err(format!(
            "Unsupported Responses WebSocket event '{}'. ModelWarden supports text-only response.create events; Realtime session/audio events are not supported.",
            event_type.unwrap_or("<missing>")
        ));
    }
    let mut request = event
        .as_object_mut()
        .and_then(|object| object.remove("response"))
        .unwrap_or(event);
    let object = request
        .as_object_mut()
        .ok_or_else(|| "response.create payload must be a JSON object".to_string())?;
    object.remove("type");
    object.remove("event_id");
    object.remove("sequence_number");
    if let Some(conflicting) = object.keys().find(|key| {
        (key.as_str() != "stream" && key.eq_ignore_ascii_case("stream"))
            || (key.as_str() != "store" && key.eq_ignore_ascii_case("store"))
    }) {
        return Err(format!(
            "WebSocket message must be valid JSON: case-folded duplicate JSON object key: {conflicting:?}"
        ));
    }
    if requests_audio(object) {
        return Err(
            "Responses WebSocket audio output is not supported; request text output instead."
                .to_string(),
        );
    }
    object.insert("stream".into(), serde_json::Value::Bool(true));
    object.insert("store".into(), serde_json::Value::Bool(false));
    Ok(request)
}

fn requests_audio(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    ["modalities", "output_modalities"]
        .into_iter()
        .filter_map(|key| object.get(key).and_then(serde_json::Value::as_array))
        .flatten()
        .any(|value| value.as_str() == Some("audio"))
}

enum WsEventSend {
    Sent,
    Terminal,
    DropSocket,
}

async fn send_websocket_event_text(socket: &mut WebSocket, event: String) -> WsEventSend {
    let refusal = websocket_license_error(event.as_bytes());
    let terminal = refusal.is_some();
    let event = refusal.unwrap_or(event);
    if socket.send(Message::Text(event.into())).await.is_err() {
        return WsEventSend::DropSocket;
    }
    if terminal {
        WsEventSend::Terminal
    } else {
        WsEventSend::Sent
    }
}

fn responses_websocket_events(body: &[u8]) -> Result<Vec<String>, String> {
    let stream: std::borrow::Cow<'_, [u8]> =
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
            std::borrow::Cow::Owned(crate::protocol_bridge::encode_stream(
                WireProtocol::Responses,
                &value,
            )?)
        } else {
            std::borrow::Cow::Borrowed(body)
        };
    let mut events = Vec::new();
    let mut offset = 0;
    while let Some((start, end)) = crate::stream_sse::next_closed_sse_event_bounds(&stream, offset)
    {
        offset = end;
        match crate::stream_sse::parse_sse_strict(&stream[start..end]) {
            Ok(Some(sse)) => {
                let data = sse.data.trim();
                if !data.is_empty() && data != "[DONE]" {
                    events.push(data.to_string());
                }
            }
            Ok(None) => {}
            Err(err) => {
                return Err(format!("invalid UTF-8 in Responses SSE event: {err}"));
            }
        }
    }
    if offset < stream.len() {
        match crate::stream_sse::parse_sse_strict(&stream[offset..]) {
            Ok(Some(sse)) => {
                let data = sse.data.trim();
                if !data.is_empty() && data != "[DONE]" {
                    events.push(data.to_string());
                }
            }
            Ok(None) => {}
            Err(err) => {
                return Err(format!(
                    "invalid UTF-8 in trailing Responses SSE bytes: {err}"
                ));
            }
        }
    }
    if events.is_empty() {
        return Err("proxied Responses request returned no WebSocket events".to_string());
    }
    Ok(events)
}

fn websocket_error_message(body: &[u8]) -> String {
    let raw = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .or_else(|| value.get("detail"))
                .or_else(|| value.get("error"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        });
    match raw {
        Some(message) => {
            let redacted = mw_core::redaction::redact_text(&message);
            let cleaned: String = redacted
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_WEBSOCKET_ERROR_MESSAGE_CHARS)
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                "upstream request failed".to_string()
            } else {
                trimmed.to_string()
            }
        }
        None => "upstream request failed".to_string(),
    }
}

/// Map a code-bearing proxy policy body (e.g. the request-side DLP 400 with
/// `error.code = "dlp_policy"`) onto its wire error type + original status.
/// Returns `None` for plain upstream failures, which keep the generic
/// `upstream_error` shape.
/// A licence refusal (HTTP error body) or cut-off (stream error event) in the
/// WebSocket's error shape (frozen contract, plan §1.3); `None` otherwise.
fn websocket_license_error(body: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let (code, message) = match value.pointer("/error/code") {
        Some(code) => (code.as_str()?, value.pointer("/error/message")?.as_str()?),
        None if value["type"] == "error" => (
            value.get("code")?.as_str()?,
            value.get("message")?.as_str()?,
        ),
        None => return None,
    };
    if !matches!(
        code,
        "license_required"
            | "license_api_locked"
            | "license_credential_unavailable"
            | "update_required"
    ) {
        return None;
    }
    Some(
        serde_json::json!({
            "type": "error",
            "error": {
                "type": "invalid_request_error",
                "code": code,
                "message": message,
                "status": 403,
            }
        })
        .to_string(),
    )
}

fn websocket_policy_error(body: &[u8]) -> Option<(&'static str, u16)> {
    let parsed = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let code = parsed.pointer("/error/code")?.as_str()?;
    match code {
        "dlp_policy" | "extension_policy" => Some(("invalid_request_error", 400)),
        _ => None,
    }
}

async fn send_websocket_error(
    socket: &mut WebSocket,
    error_type: &str,
    message: &str,
    status: Option<u16>,
) -> Result<(), axum::Error> {
    let scrubbed = mw_core::redaction::redact_text(message);
    let cleaned: String = scrubbed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_WEBSOCKET_ERROR_MESSAGE_CHARS)
        .collect();
    let payload = serde_json::json!({
        "type": "error",
        "error": {
            "type": error_type,
            "message": cleaned.trim(),
            "status": status,
        }
    });
    socket.send(Message::Text(payload.to_string().into())).await
}

/// How the Responses request reached the proxy. Only plain HTTP may stream a
/// bridged Chat upstream: the WebSocket loop buffers the whole body before it
/// sends events, so an approval hold there would be silent (plan B1). The
/// value comes from the route, never from client-supplied headers or body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponsesTransport {
    Http,
    WebSocket,
}

pub async fn handle_responses(
    State(state): State<AppState>,
    connect_info: Option<
        axum::Extension<axum::extract::ConnectInfo<crate::response::PeerConnectAddr>>,
    >,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let remote_peer_ip = crate::response::remote_peer_ip_from_connect_info(connect_info);
    handle_responses_with_transport(
        state,
        headers,
        body,
        remote_peer_ip,
        ResponsesTransport::Http,
    )
    .await
}

async fn handle_responses_with_transport(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    remote_peer_ip: Option<std::net::IpAddr>,
    transport: ResponsesTransport,
) -> Response {
    responses_with_transport(state, headers, body, remote_peer_ip, transport).await
}

async fn responses_with_transport(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    remote_peer_ip: Option<std::net::IpAddr>,
    _transport: ResponsesTransport,
) -> Response {
    if state.kill_switch.is_active().await {
        return crate::response::kill_switch_response(WireProtocol::Responses);
    }

    let (
        mut config,
        provider_credentials,
        wrapper_credentials,
        logging_snapshot,
        behavioral_detector,
        leakage_detector,
        allocation_view,
        template,
    ) = {
        // Match publisher lock ordering and admit local keys with this config.
        let _writer = state.config_write_lock.lock().await;
        {
            let config = state.config.read().await;
            let client_key = state.client_key.snapshot();
            if !validate_api_key(&headers, &config, &client_key) {
                return (StatusCode::UNAUTHORIZED, "Invalid API key").into_response();
            }
        }
        let allocation_capture = state.allocations_runtime.begin_request_capture().await;
        let config = state.config.read().await;
        let effective = crate::free_config::effective_config(&config);
        (
            effective,
            state.provider_credentials.snapshot(),
            state.wrapper_credentials.snapshot(),
            state.component_logger.logging_state().snapshot(),
            state.behavioral.snapshot(),
            state.output_leakage.snapshot(),
            if config.enabled {
                allocation_capture.capture_view(&config.allocations)
            } else {
                Ok(None)
            },
            // The engine template paired with this admitted config (S6).
            state.pipeline_templates.current(),
        )
    };
    {
        // Retry policy + controller are per-request (§4.1); the controller is
        // shared across image-plan stages so the deadline is per request.
        let retry_policy = crate::retry::RetryPolicy::from_config(&config.upstream_retry);
        let retry_controller =
            std::sync::Arc::new(std::sync::Mutex::new(crate::retry::RetryController::new()));

        let mut request_body_value = match crate::providers::parse_request_json_no_dup_keys(&body) {
            Ok(value) => value,
            Err(error) => {
                return super::request_errors::invalid_request_response(
                    WireProtocol::Responses,
                    &format!("Duplicate JSON object key rejected: {error}"),
                );
            }
        };
        if let Err(msg) = crate::response::validate_session_header_strict(&headers) {
            return super::request_errors::invalid_request_response(WireProtocol::Responses, msg);
        }
        if let Some(request_body) = request_body_value.as_ref()
            && let Err(msg) = crate::response::validate_request_body_session_ids(request_body)
        {
            return super::request_errors::invalid_request_response(WireProtocol::Responses, msg);
        }
        let Some(model) = request_body_value
            .as_ref()
            .and_then(extract_model_from_value)
        else {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                "Missing or invalid model field",
            );
        };
        if let Some(request_body) = request_body_value.as_ref()
            && let Err(error) = validate_request_images(WireProtocol::Responses, request_body)
        {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                &error.to_string(),
            );
        }
        // A non-boolean `strict` is neither true nor false; refuse it instead of
        // guessing which mode the client meant.
        if let Some(request_body) = request_body_value.as_ref()
            && let crate::request_analysis::StrictStructuredOutput::NonBoolean { field } =
                crate::request_analysis::strict_structured_output(
                    WireProtocol::Responses,
                    request_body,
                )
        {
            return super::request_errors::invalid_request_response(
                WireProtocol::Responses,
                &format!("{} must be a boolean (true or false)", field.path()),
            );
        }
        let client_stream_requested = request_body_value.as_ref().is_some_and(stream_requested);
        let empty_request = serde_json::Value::Null;
        let mut session_scope = session_scope_from_headers(
            &headers,
            &model,
            request_body_value.as_ref().unwrap_or(&empty_request),
        );
        session_scope.wrapper_peer.remote_ip = remote_peer_ip;
        let session_id = session_scope.session_id.clone();
        // U1: a session or global mode applies to this /v1 path too. The
        // resolver takes the ledger key, so the client's id is keyed here.
        let mode_client = session_scope
            .client_identity
            .as_deref()
            .map(|identity| identity.client.as_str());
        let mode_session_id = mode_client.map_or_else(
            || session_id.clone(),
            |client| crate::hook_gateway::client_session_id(client, &session_id),
        );
        let enforcement_mode = crate::hook_gateway::session_modes::effective_request_config(
            &state,
            mode_client,
            &mode_session_id,
            session_scope.is_explicit,
            crate::hook_gateway::session_modes::ModePath::V1,
            &mut config,
        );
        if session_scope.is_explicit
            && !config.audit_only
            && config.loop_prevention.drop_connection_on_denial_limit
            && state.session_denial_tracker.is_dropped(&session_id, true)
        {
            return session_denial_dropped_response();
        }
        let rate_limits = config.rate_limit.limits_for_default_tier();
        let allocation_view = match allocation_view {
            Ok(view) => view,
            Err(error) => {
                return crate::response::allocation_unavailable_response(
                    crate::allocations_runtime::AllocationFailure::Admission(error),
                    WireProtocol::Responses,
                    Some(&state.error_store),
                    &session_id,
                    Uuid::nil(),
                );
            }
        };
        let client_context = crate::extensions::context::client_context_from_headers(&headers);
        let rate_limit_key = crate::response::rate_limit_bucket_key(&headers, remote_peer_ip);
        let rate_limit_decision =
            state
                .rate_limiter
                .check(&rate_limit_key, BucketKind::Request, rate_limits);
        if !rate_limit_decision.allowed {
            state.extension_runner.try_enqueue_session_health(
                crate::extensions::context::SessionHealthEvent {
                    kind: crate::extensions::context::SessionHealthKind::RateLimited,
                    session_id: session_id.clone(),
                    harness: session_scope
                        .client_identity
                        .as_deref()
                        .map(|id| id.client.clone()),
                    client_context: client_context.clone(),
                    provider: None,
                    model: Some(model.clone()),
                    detail: Some("request_rate_limit".into()),
                    approval_wait_ms: None,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                },
            );
            return rate_limit_response(rate_limit_decision, WireProtocol::Responses);
        }
        // Request-side DLP gate runs BEFORE tool_def_inject (H5) so the injected
        // preamble is never scanned; blocks fail closed before any upstream call.
        let mut dlp_notice: Option<String> = None;
        if config.enabled
            && config.dlp.enabled
            && let Some(request_body) = request_body_value.as_mut()
        {
            match crate::dlp_inspect::dlp_gate(
                &state,
                &config,
                &logging_snapshot,
                request_body,
                crate::dlp_inspect::DlpRowContext {
                    wire: WireProtocol::Responses,
                    session_id: &session_id,
                    model: &model,
                    client_identity: session_scope.client_identity.as_deref(),
                    count_only: false,
                },
            )
            .await
            {
                crate::dlp_inspect::DlpGate::Blocked(response) => return response,
                crate::dlp_inspect::DlpGate::Pass { notice } => dlp_notice = notice,
            }
        }
        if config.enabled
            && let Some(request_body) = request_body_value.as_mut()
        {
            match crate::extensions::post_tool::post_tool_result_request_gate(
                &state,
                &config,
                &logging_snapshot,
                request_body,
                crate::extensions::post_tool::PostToolRowContext {
                    wire: WireProtocol::Responses,
                    session_id: &session_id,
                    model: &model,
                    client_identity: session_scope.client_identity.as_deref(),
                    client_context: client_context.as_ref(),
                },
            )
            .await
            {
                crate::extensions::post_tool::PostToolRequestGate::Blocked(response) => {
                    return response;
                }
                crate::extensions::post_tool::PostToolRequestGate::Pass { notice } => {
                    dlp_notice = crate::extensions::post_tool::merge_notices(dlp_notice, notice);
                }
            }
        }
        let _replay_request_body = (config.enabled && config.dlp.enabled)
            .then(|| request_body_value.clone())
            .flatten();
        let mut leakage_scan = None;
        if config.enabled
            && let Some(request_body) = request_body_value.as_mut()
        {
            if let Some(detector) = &leakage_detector {
                leakage_scan = detector
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .prepare_request(
                        &session_id,
                        &mw_core::types::ProviderFormat::OpenAIResponses,
                        request_body,
                    );
            }
            let detect_drift = config.mcp_gateway.schema_pinning.enabled
                && config.mcp_gateway.schema_pinning.detect_http_session_drift;
            let principal_key = crate::response::authenticated_principal_key(&headers);
            let hits = state
                .tool_def_inspector
                .inspect_and_inject_for_protocol_with_principal_session(
                    &config.blocklist_patterns,
                    request_body,
                    WireProtocol::Responses,
                    crate::tool_def_inspect::ClientTools::Unknown,
                    &principal_key,
                    session_scope.is_explicit.then_some(session_id.as_str()),
                    detect_drift,
                );
            crate::tool_def_inspect::log_tool_def_hits(&hits, &session_id, "openai_responses");
            crate::tool_def_inspect::record_http_session_drift_audit_events(
                &hits,
                crate::tool_def_inspect::HttpSessionDriftAuditContext {
                    state: &state,
                    config: &config,
                    logging: &logging_snapshot,
                    session_id: &session_id,
                    model: &model,
                    wire_format: "openai_responses",
                    client_identity: session_scope.client_identity.as_deref(),
                    client_context: client_context.as_ref(),
                },
            )
            .await;
        }
        state
            .total_sessions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let Some(resolution) =
            crate::route::resolve_route_cached_with_canonical_and_exclusions(&state, &model).await
        else {
            return super::request_errors::no_route_response(WireProtocol::Responses);
        };
        let unfiltered_has_capable = resolution.unfiltered_has_capable;
        let crate::route::RouteResolution {
            canonical: route_canonical,
            route_key,
            providers,
            time_excluded_names,
            cooldown_excluded,
            time_excluded_entries,
            capability_snapshots,
            all_bindings_disabled,
            ..
        } = resolution;
        {
            let effective_route = route_canonical
                .as_deref()
                .or(route_key.as_deref())
                .unwrap_or(&model);
            let route_now_unix = u64::try_from(crate::response::current_unix_time()).unwrap_or(0);
            if session_scope.is_explicit {
                state.session_active_route.record(
                    &session_id,
                    Some(&mode_session_id),
                    effective_route,
                    route_now_unix,
                );
            }
            let _ = config.apply_route_judge_policy(effective_route);
            if enforcement_mode
                == Some(crate::hook_gateway::session_modes::EnforcementMode::SessionHeuristicsOnly)
            {
                config.heuristics_only = true;
            }
        }
        // Never-attempted bindings, classified ONCE at resolution time so the
        // recorded reason/remaining reflects the skip decision (plan §5.4) and
        // terminal emission stays a pure write.
        let time_excluded_has_image_candidate =
            crate::request_analysis::time_excluded_covers_image_capable_with_discovery(
                &config,
                &time_excluded_entries,
                &capability_snapshots,
            );
        let mut excluded_bindings = crate::handlers::classify_excluded_bindings(
            &state,
            time_excluded_entries,
            cooldown_excluded,
        );

        if providers.is_empty() {
            if all_bindings_disabled {
                return crate::response::all_bindings_disabled_response(
                    route_canonical.as_deref().unwrap_or(&model),
                    WireProtocol::Responses,
                );
            }
            if !time_excluded_names.is_empty() {
                crate::handlers::record_exclusion_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return time_exclusion_response(
                    route_canonical.as_deref().unwrap_or(&model),
                    false,
                    WireProtocol::Responses,
                );
            }
            state.total_errors.fetch_add(1, Ordering::Relaxed);
            crate::handlers::image_plan::record_no_available_provider_failure(&state, &model);
            return upstream_failure_response(
                "No available providers".to_string(),
                config.upstream_timeouts.provider_health_cooldown_secs,
                WireProtocol::Responses,
            );
        }

        let context_request = crate::context_gate::ContextRequest::for_providers(
            WireProtocol::Responses,
            request_body_value.as_ref().unwrap_or(&empty_request),
            &providers,
        );
        let historical_fallback = crate::handlers::uses_historical_image_fallback(
            &config,
            WireProtocol::Responses,
            request_body_value.as_ref(),
        );
        let providers = if historical_fallback {
            providers
        } else {
            crate::handlers::gate_context_undersized(
                &mut excluded_bindings,
                providers,
                &context_request,
            )
        };
        if providers.is_empty()
            && !request_body_value.as_ref().is_some_and(|body| {
                crate::request_analysis::body_has_current_message_image(
                    WireProtocol::Responses,
                    body,
                )
            })
        {
            return crate::handlers::text_exclusion_response(
                &state,
                &model,
                route_canonical.as_deref().unwrap_or(&model),
                &excluded_bindings,
                config.upstream_timeouts.provider_health_cooldown_secs,
                WireProtocol::Responses,
            );
        }

        let providers = crate::handlers::filter_required_capability_bindings(
            &config,
            route_canonical.as_deref().unwrap_or(&model),
            WireProtocol::Responses,
            request_body_value.as_ref(),
            &capability_snapshots,
            &mut excluded_bindings,
            providers,
        );

        // A strict structured-output request may only use bindings that can
        // prove the guarantee; fail closed rather than forward it as best
        // effort.
        let providers = match crate::handlers::filter_strict_output_bindings(
            route_canonical.as_deref().unwrap_or(&model),
            WireProtocol::Responses,
            request_body_value.as_ref(),
            &mut excluded_bindings,
            providers,
        ) {
            Ok(providers) => providers,
            Err(field) => {
                crate::handlers::record_exclusion_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &excluded_bindings,
                    (1, crate::failover_log::FollowedBy::NoAttempt),
                );
                return crate::handlers::strict_output_unsatisfied_response(
                    WireProtocol::Responses,
                    field,
                );
            }
        };

        let (plan, bypass_engaged, mut bypass_guard, bypassed_time_excluded) =
            match crate::handlers::image_plan::resolve_image_plan_with_gate(
                &state,
                &config,
                &model,
                route_canonical.as_deref(),
                unfiltered_has_capable,
                &providers,
                &capability_snapshots,
                time_excluded_has_image_candidate,
                &excluded_bindings,
                request_body_value.as_ref(),
                WireProtocol::Responses,
            )
            .await
            {
                crate::handlers::image_plan::PlanResolution::Plan {
                    plan,
                    bypass_engaged,
                    bypass_guard,
                    bypassed_time_excluded,
                } => (plan, bypass_engaged, bypass_guard, bypassed_time_excluded),
                crate::handlers::image_plan::PlanResolution::Early(response) => return response,
            };
        if bypass_engaged {
            excluded_bindings.suppress_cooldown_skips_for_bypass();
            excluded_bindings.time_window = bypassed_time_excluded;
        }
        retry_controller
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .defer_resolution_skips(&excluded_bindings, 1);

        let pending_context_overflow = std::sync::Arc::new(std::sync::Mutex::new(None));
        let upstream_dispatched = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Some(guard) = bypass_guard.as_mut() {
            guard.bind_dispatched_flag(upstream_dispatched.clone());
        }
        let mut outcome = crate::image_routing::execute_image_routing_plan(
            &plan,
            WireProtocol::Responses,
            request_body_value.as_ref(),
            |provider_list, record_health, body_value, next_stage_providers| {
                let state = state.clone();
                let headers = headers.clone();
                let request_body_value = request_body_value.clone();
                let timeouts = config.upstream_timeouts.clone();
                let prompt_caching = config.prompt_caching.clone();
                let mut virtual_context = config.effective_virtual_context().clone();
                if !session_scope.is_explicit {
                    virtual_context.paging_enabled = false;
                }
                let principal_key = crate::response::authenticated_principal_key(&headers);
                let vctx_session_id = crate::virtual_context::scoped_virtual_context_session_key(
                    &principal_key,
                    &session_id,
                );
                let max_incomplete_event_bytes = config.streaming.max_incomplete_event_bytes;
                let retry_policy = retry_policy.clone();
                let retry_controller = retry_controller.clone();
                let provider_list = provider_list.to_vec();
                let record_health = record_health.to_vec();
                let next_stage_providers = next_stage_providers.to_vec();
                let parameter_support = crate::request_analysis::parameter_support_map(
                    &config,
                    provider_list.iter().chain(next_stage_providers.iter()),
                    &capability_snapshots,
                );
                let pending_context_overflow = pending_context_overflow.clone();
                let upstream_dispatched = upstream_dispatched.clone();
                let route_label = route_canonical.clone().unwrap_or_else(|| model.clone());
                let excluded_bindings = excluded_bindings.clone();
                async move {
                    let stage_context_request = context_request.for_stage_providers(
                        WireProtocol::Responses,
                        request_body_value.as_ref(),
                        body_value.as_ref(),
                        &provider_list,
                    );
                    let body = body_value.as_ref().or(request_body_value.as_ref());
                    try_responses_providers(
                        &state,
                        &timeouts,
                        &prompt_caching,
                        &virtual_context,
                        &vctx_session_id,
                        max_incomplete_event_bytes,
                        config.enabled,
                        &retry_policy,
                        &retry_controller,
                        &route_label,
                        &provider_list,
                        &record_health,
                        &excluded_bindings,
                        &parameter_support,
                        &headers,
                        body,
                        stage_context_request,
                        client_stream_requested,
                        &next_stage_providers,
                        &pending_context_overflow,
                        &upstream_dispatched,
                    )
                    .await
                }
            },
        )
        .await;

        if let Some(pending) = pending_context_overflow
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            pending.record_exhausted(&state, route_canonical.as_deref().unwrap_or(&model));
            retry_controller
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .note_terminal_attempt(crate::failover_log::FollowedBy::Exhausted);
            crate::handlers::record_terminal_skips(
                &state,
                route_canonical.as_deref().unwrap_or(&model),
                &retry_controller,
            );
            outcome = crate::image_routing::ImageRoutingOutcome::Success(pending.into_forwarded());
        }

        let forwarded = match outcome {
            crate::image_routing::ImageRoutingOutcome::Success(result) => result,
            crate::image_routing::ImageRoutingOutcome::NoCapableAvailable { attempts, marker } => {
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &retry_controller,
                );
                return crate::handlers::image_plan::no_capable_available_response(
                    &state,
                    &model,
                    &attempts,
                    marker,
                    bypass_engaged,
                    config.upstream_timeouts.provider_health_cooldown_secs,
                    WireProtocol::Responses,
                );
            }
            crate::image_routing::ImageRoutingOutcome::AllProvidersFailed {
                error,
                retry_after_secs,
                attempts,
                marker,
                failure,
            } => {
                if let Some(last) = attempts.last() {
                    state
                        .observability_store
                        .write()
                        .await
                        .record_llm_request_error_classified_for_route(
                            &last.provider,
                            route_canonical.as_deref().unwrap_or(&model),
                            route_canonical.as_deref().or(route_key.as_deref()),
                            if last.model.is_empty() {
                                &model
                            } else {
                                &last.model
                            },
                            current_unix_time(),
                            mw_core::observability::usage_attachment::llm_error_class_from_status(
                                last.status,
                            ),
                        );
                    if let Some(kind) = crate::extensions::context::classify_upstream_health_failure(
                        Some(last.status),
                        &error,
                    ) {
                        state.extension_runner.try_enqueue_session_health(
                            crate::extensions::context::SessionHealthEvent {
                                kind,
                                session_id: session_id.clone(),
                                harness: session_scope
                                    .client_identity
                                    .as_deref()
                                    .map(|id| id.client.clone()),
                                client_context: client_context.clone(),
                                provider: Some(last.provider.clone()),
                                model: Some(model.clone()),
                                detail: Some(format!("upstream_status:{:?}", last.status)),
                                approval_wait_ms: None,
                                timestamp: chrono::Utc::now().to_rfc3339(),
                            },
                        );
                    }
                }
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &retry_controller,
                );
                return crate::handlers::image_plan::all_providers_failed_response(
                    &state,
                    &model,
                    &error,
                    &attempts,
                    marker,
                    crate::retry::terminal_retry_after_secs(&config, retry_after_secs),
                    WireProtocol::Responses,
                    failure.as_ref(),
                );
            }
            crate::image_routing::ImageRoutingOutcome::InvalidRequest { message, .. } => {
                crate::handlers::record_context_skips_for_invalid_request(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &retry_controller,
                );
                return super::request_errors::invalid_request_response(
                    WireProtocol::Responses,
                    &message,
                );
            }
            crate::image_routing::ImageRoutingOutcome::ContextExcluded => {
                crate::handlers::record_terminal_skips(
                    &state,
                    route_canonical.as_deref().unwrap_or(&model),
                    &retry_controller,
                );
                return crate::response::context_exclusion_response(
                    route_canonical.as_deref().unwrap_or(&model),
                    WireProtocol::Responses,
                );
            }
        };
        let trace_id = Uuid::new_v4();
        let ResponsesForwardResult {
            response,
            entry,
            request_body,
            protocol,
            bridged,
            context_fit,
            health_outcome,
        } = forwarded;
        crate::handlers::record_answered_request_for_route(
            &state,
            RoutedRequest {
                recorded_at: current_unix_time(),
                route: route_canonical.as_deref().unwrap_or(&model).to_owned(),
                model: crate::forward::upstream_request_model(&entry, &model).into(),
                provider: entry.name.clone(),
                session_id: session_scope.is_explicit.then(|| session_id.clone()),
            },
            route_canonical.as_deref().or(route_key.as_deref()),
            &response,
            Some(&request_body),
            bridged,
        )
        .await;
        let leakage = leakage_scan.map(|scan| {
            crate::output_leakage::runtime::LeakageObserver::new(
                scan,
                &state,
                &config,
                logging_snapshot.clone(),
                crate::output_leakage::LeakageEventContext {
                    session_id: &session_id,
                    trace_id: Some(trace_id),
                    upstream: &entry,
                    route_model: &model,
                },
                protocol,
            )
            .with_client_identity(session_scope.client_identity.clone())
        });
        let resolved_wrapper = crate::response::runtime_wrapper_for_request(
            &config,
            mw_core::config::ClientOs::host(),
            Some(&wrapper_credentials),
            session_scope.wrapper_peer.peer_id.as_deref(),
            session_scope
                .client_identity
                .as_deref()
                .and_then(|identity| identity.host.as_deref()),
            session_scope.wrapper_peer.remote_ip,
        );
        let wrapper_peer = session_scope
            .wrapper_peer
            .clone()
            .with_resolved(&resolved_wrapper);
        let context = ProviderResponseContext {
            allocation_view,
            parser_format: protocol.response_parser_format(&entry),
            leakage,
            behavioral_detector,
            response,
            entry: &entry,
            config: &config,
            request_body: Some(&request_body),
            dlp_notice,
            session_id,
            trace_id,
            route_canonical,
            route_key,
            pipeline: template.clone(),
            context_fit,
            wrapper: resolved_wrapper.wrapper,
            judge_concurrency: state.judge_concurrency.clone(),
            audit_store: state.audit_store.clone(),
            observability_store: Some(state.observability_store.clone()),
            trace_store: None,
            session_replay_store: None,
            error_store: Some(state.error_store.clone()),
            total_blocks: Some(state.total_blocks.clone()),
            approvals_runtime: Some(state.approvals_runtime.clone()),
            provider_credentials: Some(provider_credentials),
            wrapper_credentials: Some(wrapper_credentials),
            logging_snapshot: Some(logging_snapshot),
            approvals_kill_switch: Some(state.kill_switch.clone()),
            approvals_entitled: Some(state.approvals_entitled.clone()),
            session_denial_tracker: (!config.audit_only)
                .then(|| state.session_denial_tracker.clone()),
            session_is_explicit: session_scope.is_explicit,
            judge_client_root: session_scope.judge_client_root.clone(),
            client_identity: session_scope.client_identity.clone(),
            client_context,
            wrapper_peer,
            approval_scope: session_scope.approval_scope.clone(),
            enforcement_mode,
            served_endpoint: mw_core::policy_rules::ServedEndpoint::Responses,
            health_outcome,
        };
        // A native Responses provider can still answer an explicit `stream:false`
        // request with SSE. Route that compatibility mismatch (whether still an
        // open stream or already precollected into SSE bytes for failover) through
        // the bounded collector so the client receives one inspected JSON response;
        // leave ordinary JSON and the explicit streaming path on their existing routes.
        let buffer_native_responses_sse = !client_stream_requested
            && !bridged
            && protocol == WireProtocol::Responses
            && (matches!(
                &context.response.body,
                crate::forward::ForwardedBody::Stream(_)
            ) || context.response.precollected_bridged_sse.is_some());
        if bridged || buffer_native_responses_sse {
            crate::response::provider_response_bridged_with_request(
                context,
                protocol,
                WireProtocol::Responses,
                &model,
                client_stream_requested,
                request_body_value.as_ref(),
                true,
            )
            .await
        } else {
            provider_response(context).await
        }
    }
}

struct ResponsesForwardResult {
    response: crate::forward::ForwardedResponse,
    entry: ProviderEntry,
    request_body: Value,
    protocol: WireProtocol,
    bridged: bool,
    /// The output cap the bridge lowered to fit the binding's window, carried
    /// onto the request's trace.
    context_fit: Option<mw_core::observability::ContextFit>,
    health_outcome: Option<crate::response::BindingHealthOutcomeTracker>,
}

// Resolve failed-attempt disposition from a real successor dispatch, never
// from a due-time prediction. Keep only the existing bounded log fields;
// credentials and the ProviderEntry itself are not retained.
struct DeferredResponsesAttempt {
    binding_name: String,
    binding_priority: u32,
    binding_model: String,
    outcome: crate::failover_log::FailoverOutcome,
    detail: String,
    duration_ms: u64,
    key_index: Option<u32>,
    pass_index: u32,
}

struct DeferredResponsesFailure<'a> {
    log: &'a crate::failover_log::FailoverLog,
    route_model: &'a str,
    failover_eligible: bool,
    retry_enabled: bool,
    // Normally one entry. Pre-dispatch failures may add entries without a
    // network dispatch; retain them rather than overwrite a previous failure.
    // This has the same existing provider/key/pass bound as the attempt chain.
    pending: Vec<DeferredResponsesAttempt>,
}

impl<'a> DeferredResponsesFailure<'a> {
    fn new(
        log: &'a crate::failover_log::FailoverLog,
        route_model: &'a str,
        failover_eligible: bool,
        retry_enabled: bool,
    ) -> Self {
        Self {
            log,
            route_model,
            failover_eligible,
            retry_enabled,
            pending: Vec::new(),
        }
    }

    fn defer(
        &mut self,
        entry: &ProviderEntry,
        outcome: crate::failover_log::FailoverOutcome,
        detail: &str,
        duration_ms: u64,
        key_index: Option<u32>,
        pass_index: u32,
    ) {
        self.pending.push(DeferredResponsesAttempt {
            binding_name: entry.name.clone(),
            binding_priority: entry.priority,
            binding_model: entry.model.clone(),
            outcome,
            detail: detail.chars().take(256).collect(),
            duration_ms,
            key_index,
            pass_index,
        });
    }

    fn resolve(&mut self, retried: bool) -> Option<crate::failover_log::FollowedBy> {
        use crate::failover_log::FollowedBy;
        let disposition = if retried {
            FollowedBy::Retried
        } else if !self.failover_eligible && self.retry_enabled {
            FollowedBy::TerminalEarlyAbort
        } else {
            FollowedBy::Exhausted
        };
        let pending = std::mem::take(&mut self.pending);
        let present = !pending.is_empty();
        for attempt in pending {
            // Preserve the single-provider first-pass omission. Later retry
            // passes and its final failure retain their existing records.
            let record = self.failover_eligible
                || (self.retry_enabled && (!retried || attempt.pass_index >= 2));
            if record {
                self.log.record(
                    self.route_model,
                    &attempt.binding_name,
                    attempt.binding_priority,
                    &attempt.binding_model,
                    attempt.outcome,
                    &attempt.detail,
                    attempt.duration_ms,
                    disposition,
                    attempt.key_index,
                    attempt.pass_index,
                );
            }
        }
        present.then_some(disposition)
    }

    fn successor_dispatched(&mut self) -> Option<crate::failover_log::FollowedBy> {
        self.resolve(true)
    }

    fn finish(&mut self) -> Option<crate::failover_log::FollowedBy> {
        self.resolve(false)
    }
}

impl Drop for DeferredResponsesFailure<'_> {
    fn drop(&mut self) {
        // Early returns and cancellation must not lose a real failed attempt.
        // No further dispatch can follow after this forwarding scope is gone.
        let _ = self.finish();
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_responses_providers(
    state: &AppState,
    timeouts: &mw_core::config::UpstreamTimeoutConfig,
    prompt_caching: &mw_core::config::PromptCachingConfig,
    virtual_context: &mw_core::config::VirtualContextPolicy,
    session_id: &str,
    max_incomplete_event_bytes: usize,
    safety_enabled: bool,
    retry_policy: &crate::retry::RetryPolicy,
    retry_controller: &std::sync::Arc<std::sync::Mutex<crate::retry::RetryController>>,
    route_model: &str,
    providers: &[ProviderEntry],
    record_health: &[bool],
    excluded_bindings: &crate::failover_log::ExcludedBindings,
    parameter_support: &std::collections::HashMap<
        (String, u32),
        crate::request_analysis::BindingParameterSupport,
    >,
    headers: &HeaderMap,
    request_body: Option<&Value>,
    context_request: crate::context_gate::ContextRequest,
    client_stream_requested: bool,
    next_stage_providers: &[ProviderEntry],
    pending_context_overflow: &std::sync::Arc<
        std::sync::Mutex<Option<crate::handlers::PendingContextOverflow<ResponsesForwardResult>>>,
    >,
    upstream_dispatched: &std::sync::atomic::AtomicBool,
) -> Result<ResponsesForwardResult, crate::image_routing::ImageAttemptChain> {
    // Re-apply the exact same request budget to bindings restored by the
    // health-cooldown bypass.
    let mut excluded_bindings = excluded_bindings.clone();
    let context_count_before = excluded_bindings.context.len();
    let stage_providers = crate::handlers::gate_context_undersized(
        &mut excluded_bindings,
        providers.to_vec(),
        &context_request,
    );
    let providers: &[ProviderEntry] = &stage_providers;
    if let Some(chain) = crate::handlers::observe_dispatch_context_gate(
        retry_controller,
        &excluded_bindings.context,
        context_count_before,
        providers.is_empty(),
    ) {
        return Err(chain);
    }
    let mut last_failure = None;
    let mut attempts: Vec<crate::image_routing::ImageAttempt> = Vec::new();
    let failover_eligible_route = providers.len() > 1;
    let context_failover_eligible = failover_eligible_route || !next_stage_providers.is_empty();
    // Latest real upstream failure; see chat.rs.
    let mut terminal: Option<crate::failover_log::FollowedBy> = None;
    let mut pending_failure = DeferredResponsesFailure::new(
        state.failover_log.as_ref(),
        route_model,
        failover_eligible_route,
        retry_policy.enabled,
    );
    loop {
        let pass = retry_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pass();
        for (attempt_index, entry) in providers.iter().enumerate() {
            // Pass ≥ 2 budget gate + pruning: attempts stop once the
            // wall-clock deadline is consumed (so a started pass cannot
            // extend the request by N× per-attempt timeouts), and providers
            // ledgered dead are skipped in every stage and pass; pass ≥ 2
            // additionally skips bindings that are not yet due (§4.3).
            let now = std::time::Instant::now();
            let (dead, due) = {
                let mut controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
                if pass > 1 && controller.elapsed() >= retry_policy.deadline {
                    break;
                }
                (
                    pass > 1 && controller.observe_dead_skip(entry),
                    controller.is_due(&entry.name, entry.account_ref.as_deref(), now),
                )
            };
            if dead || (pass > 1 && !due) {
                continue;
            }
            let attempt_started = std::time::Instant::now();
            // Key-rotation pool (megaplan W4.1): every attempt consumes the
            // pool member at `key_index`. A key-shaped failure advances to
            // the sibling key IN PLACE (no binding hop, no binding cooldown,
            // no ledger write); host-shaped failures or an exhausted pool
            // fall through to the binding-failure path below.
            let pool: Vec<String> = if entry.api_keys.is_empty() {
                vec![entry.api_key.clone()]
            } else {
                entry.api_keys.clone()
            };
            let key_scope = crate::key_rotation::scope_key(&entry.endpoint, &entry.name);
            let Some(mut key_index) = crate::handlers::select_pool_key_for_attempt(
                state,
                retry_policy,
                retry_controller,
                entry,
                providers,
                attempt_index,
                pass,
                &pool,
                attempt_started,
            ) else {
                // Every key of this binding is cooling — skip the binding
                // this pass (earliest wake time synced into RetryController).
                continue;
            };
            'keys: loop {
                let mut keyed = entry.clone();
                keyed.api_key = pool[key_index].clone();
                let key_index_u32 = key_index as u32;
                let Some(request_body) = request_body.cloned() else {
                    return Err(crate::image_routing::ImageAttemptChain {
                        attempts,
                        error: BridgeError::InvalidRequest(
                            "Invalid Responses request JSON".to_string(),
                        ),
                    });
                };
                // Learned-transport flips are suppressed while the kill
                // switch is active (megaplan W6.1); the license lock and
                // approvals holds gate this request's entry upstream.
                let allow_transport_flip = !state.kill_switch.is_active().await;
                let attempt_headers =
                    super::upstream_headers(state, &keyed, headers.clone(), &request_body).await;
                let support = parameter_support
                    .get(&(entry.name.clone(), entry.priority))
                    .copied()
                    .unwrap_or_default();
                let forward_result = {
                    let mut on_dispatch = || {
                        if let Some(followed_by) = pending_failure.successor_dispatched() {
                            terminal = Some(followed_by);
                        }
                        upstream_dispatched.store(true, Ordering::Relaxed);
                        if let Some(pending) = pending_context_overflow
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .take()
                        {
                            pending.record_retry(state, route_model, &mut attempts, &mut terminal);
                        }
                    };
                    let http_client =
                        state.live_provider_http_client(timeouts.connect_timeout_secs);
                    forward_protocol_request_with_settings(
                        &http_client,
                        &state.error_store,
                        timeouts,
                        &keyed,
                        crate::forward::DispatchSettings {
                            support: &support,
                            prompt_caching: Some(prompt_caching),
                            virtual_context: safety_enabled.then_some(
                                crate::forward::VirtualContextDispatch {
                                    store: state.virtual_context.as_ref(),
                                    policy: virtual_context,
                                    session_key: session_id,
                                },
                            ),
                            max_incomplete_event_bytes: Some(max_incomplete_event_bytes),
                        },
                        attempt_headers,
                        WireProtocol::Responses,
                        request_body,
                        allow_transport_flip,
                        &mut on_dispatch,
                    )
                    .await
                };
                let inspect_outcome = match forward_result {
                    Ok(mut forwarded) => {
                        let next_key_for_opening = state.key_cooldowns.next_live_key_index(
                            &key_scope,
                            entry.account_ref.as_deref(),
                            &pool,
                            key_index + 1,
                            std::time::Instant::now(),
                        );
                        let has_sibling_for_opening = next_key_for_opening < pool.len();
                        let record_health_flag =
                            record_health.get(attempt_index).copied().unwrap_or(true);
                        match crate::handlers::inspect_opening_or_precollect_sse(
                            state,
                            timeouts,
                            retry_policy,
                            entry,
                            &mut forwarded.response,
                            forwarded.protocol,
                            WireProtocol::Responses,
                            forwarded.bridged,
                            client_stream_requested,
                            failover_eligible_route,
                            !next_stage_providers.is_empty(),
                            has_sibling_for_opening,
                            record_health_flag,
                            safety_enabled,
                        )
                        .await
                        {
                            crate::handlers::OpeningOrPrecollectOutcome::Proceed {
                                heal_eligible,
                            } => Ok((forwarded, heal_eligible)),
                            crate::handlers::OpeningOrPrecollectOutcome::UpstreamFailure(err) => {
                                Err(BridgeError::Upstream(err))
                            }
                            crate::handlers::OpeningOrPrecollectOutcome::ContextOverflowFailover(
                                err,
                            ) => {
                                let now = std::time::Instant::now();
                                retry_controller
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .mark_dead_for_request(
                                        &entry.name,
                                        entry.account_ref.as_deref(),
                                        now,
                                    );
                                pending_failure.defer(
                                    &keyed,
                                    crate::failover_log::FailoverOutcome::classify_upstream_error(
                                        err.message(),
                                    ),
                                    err.message(),
                                    attempt_started.elapsed().as_millis() as u64,
                                    Some(key_index_u32),
                                    pass,
                                );
                                attempts.push(crate::image_routing::ImageAttempt {
                                    provider: keyed.name.clone(),
                                    model: keyed.model.trim().to_string(),
                                    error: err.message().to_string(),
                                    status: err.status,
                                });
                                last_failure = Some(err);
                                break 'keys;
                            }
                        }
                    }
                    Err(err) => Err(err),
                };
                match inspect_outcome {
                    Ok((forwarded, heal_eligible)) => {
                        // Reactive 400 floor (megaplan W5.2): a buffered 400
                        // whose body matches a context-overflow signature, or
                        // rejects the request's own tool schema (B1), kills
                        // the binding FOR THIS REQUEST ONLY (request size and
                        // tools vary — no cross-request cooldown, no quota
                        // strike) and the next binding is tried. Strip-retry
                        // has already consumed its own 400s inside the
                        // bridge; ambiguous 400s fall through verbatim.
                        if context_failover_eligible
                            && forwarded.response.status == 400
                            && let crate::forward::ForwardedBody::Bytes(body_bytes) =
                                &forwarded.response.body
                            && let Some(cause) = crate::handlers::RequestShaped400::of(
                                body_bytes,
                                Some(&forwarded.request_body),
                            )
                        {
                            let now = std::time::Instant::now();
                            crate::handlers::record_bridge_retry_metadata(
                                state,
                                route_model,
                                &keyed,
                                forwarded.thinking_strip_retry.as_ref(),
                                forwarded.transport_flip.as_ref(),
                                attempt_started.elapsed().as_millis() as u64,
                                false,
                                key_index_u32,
                                pass,
                                context_failover_eligible,
                            );
                            retry_controller
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .mark_dead_for_request(
                                    &entry.name,
                                    entry.account_ref.as_deref(),
                                    now,
                                );
                            *pending_context_overflow
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) =
                                Some(crate::handlers::PendingContextOverflow::new(
                                    ResponsesForwardResult {
                                        response: forwarded.response,
                                        entry: keyed.clone(),
                                        request_body: forwarded.request_body,
                                        protocol: forwarded.protocol,
                                        bridged: forwarded.bridged,
                                        context_fit: forwarded.context_fit,
                                        health_outcome: None,
                                    },
                                    entry,
                                    attempt_started,
                                    pass,
                                    key_index_u32,
                                    cause,
                                ));
                            // A request-shaped 400 is binding-shaped: every
                            // key of this binding would fail identically.
                            break 'keys;
                        }
                        let served_ok = (200..300).contains(&forwarded.response.status);
                        let bridge_retry_recorded = crate::handlers::record_bridge_retry_metadata(
                            state,
                            route_model,
                            &keyed,
                            forwarded.thinking_strip_retry.as_ref(),
                            forwarded.transport_flip.as_ref(),
                            attempt_started.elapsed().as_millis() as u64,
                            served_ok,
                            key_index_u32,
                            pass,
                            failover_eligible_route,
                        );
                        if failover_eligible_route && served_ok && !bridge_retry_recorded {
                            state.failover_log.record_served(
                                route_model,
                                &keyed.name,
                                keyed.priority,
                                &keyed.model,
                                forwarded.response.status,
                                attempt_started.elapsed().as_millis() as u64,
                                Some(key_index_u32),
                                pass,
                            );
                        }
                        return Ok(ResponsesForwardResult {
                            response: forwarded.response,
                            entry: keyed.clone(),
                            request_body: forwarded.request_body,
                            protocol: forwarded.protocol,
                            bridged: forwarded.bridged,
                            context_fit: forwarded.context_fit,
                            health_outcome: heal_eligible.then(|| {
                                crate::response::BindingHealthOutcomeTracker::new(
                                    state,
                                    timeouts,
                                    retry_policy,
                                    entry,
                                    record_health.get(attempt_index).copied().unwrap_or(true),
                                )
                            }),
                        });
                    }
                    Err(BridgeError::InvalidRequest(msg)) => {
                        if let Some(followed_by) = pending_failure.finish() {
                            terminal = Some(followed_by);
                        }
                        crate::handlers::note_terminal(retry_controller, terminal);
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::InvalidRequest(msg),
                        });
                    }
                    Err(BridgeError::UnsupportedParameter(msg)) => {
                        // The target wire cannot carry this control: the same
                        // terminal client error as a malformed request, with
                        // no attempt on any other binding.
                        if let Some(followed_by) = pending_failure.finish() {
                            terminal = Some(followed_by);
                        }
                        crate::handlers::note_terminal(retry_controller, terminal);
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::UnsupportedParameter(msg),
                        });
                    }
                    Err(BridgeError::ContextExcluded) => {
                        return Err(crate::image_routing::ImageAttemptChain {
                            attempts,
                            error: BridgeError::ContextExcluded,
                        });
                    }
                    Err(BridgeError::Upstream(error)) => {
                        state.total_errors.fetch_add(1, Ordering::Relaxed);
                        let now = std::time::Instant::now();
                        let key_shaped =
                            error.key_failure_class() == crate::forward::KeyFailureClass::KeyShaped;
                        let next_key = state.key_cooldowns.next_live_key_index(
                            &key_scope,
                            entry.account_ref.as_deref(),
                            &pool,
                            key_index + 1,
                            now,
                        );
                        let has_sibling = next_key < pool.len();
                        if key_shaped && has_sibling {
                            // Advance to the sibling key IN PLACE (megaplan
                            // W4.1): no binding cooldown, no ledger write, no
                            // strike — only the failed key cools down.
                            if record_health.get(attempt_index).copied().unwrap_or(true) {
                                crate::handlers::cool_failed_key(
                                    state,
                                    timeouts,
                                    retry_policy,
                                    &keyed,
                                    &error,
                                    now,
                                );
                            }
                            if failover_eligible_route {
                                state.failover_log.record(
                                    route_model,
                                    &keyed.name,
                                    keyed.priority,
                                    &keyed.model,
                                    crate::failover_log::FailoverOutcome::classify_upstream_error(
                                        error.message(),
                                    ),
                                    error.message(),
                                    attempt_started.elapsed().as_millis() as u64,
                                    crate::failover_log::FollowedBy::Retried,
                                    Some(key_index_u32),
                                    pass,
                                );
                            }
                            attempts.push(crate::image_routing::ImageAttempt {
                                provider: keyed.name.clone(),
                                model: keyed.model.trim().to_string(),
                                error: error.message().to_string(),
                                status: error.status,
                            });
                            // last_failure intentionally NOT set here: from this point the
                            // only exits are another key attempt (which overwrites it) or the
                            // binding-failure path (which assigns it) — provably unread.
                            key_index = next_key;
                            continue 'keys;
                        }
                        crate::handlers::record_binding_failure_with_pool(
                            state,
                            timeouts,
                            retry_policy,
                            retry_controller,
                            entry,
                            &keyed,
                            &pool,
                            &error,
                            record_health.get(attempt_index).copied().unwrap_or(true),
                            now,
                        );
                        pending_failure.defer(
                            &keyed,
                            crate::failover_log::FailoverOutcome::classify_upstream_error(
                                error.message(),
                            ),
                            error.message(),
                            attempt_started.elapsed().as_millis() as u64,
                            Some(key_index_u32),
                            pass,
                        );
                        attempts.push(crate::image_routing::ImageAttempt {
                            provider: keyed.name.clone(),
                            model: keyed.model.trim().to_string(),
                            error: error.message().to_string(),
                            status: error.status,
                        });
                        last_failure = Some(error);
                        break 'keys;
                    }
                }
            }
        }
        // Next-pass decision (§4.3): sleep to the earliest survivor, abort
        let decision = {
            let controller = retry_controller.lock().unwrap_or_else(|e| e.into_inner());
            controller.inter_pass_decision(retry_policy, providers, std::time::Instant::now())
        };
        match decision {
            crate::retry::PassDecision::Continue(wait) => {
                tokio::time::sleep(wait).await;
                retry_controller
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .advance_pass();
            }
            crate::retry::PassDecision::Exhausted => break,
            crate::retry::PassDecision::EarlyAbort => {
                if !attempts.is_empty() {
                    state.early_abort_count.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
        }
    }
    // Only now is the last pending failure known to have no successor.
    if let Some(followed_by) = pending_failure.finish() {
        terminal = Some(followed_by);
    }
    // Explain the bindings that never got an attempt before the terminal
    // response ships (see chat.rs).
    crate::handlers::note_terminal(retry_controller, terminal);
    Err(crate::image_routing::ImageAttemptChain {
        attempts,
        error: BridgeError::Upstream(
            // Sentinel only reached when a non-empty provider list yielded no
            // attempts (e.g. every candidate pre-cleared); attempts stay empty,
            // so handlers keep the zero-candidate 400 contract.
            last_failure.unwrap_or_else(|| "No available providers".to_string().into()),
        ),
    })
}

#[cfg(test)]
mod websocket_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_flat_and_nested_response_create_events() {
        let flat = responses_request_from_websocket_event(
            r#"{"type":"response.create","model":"gpt-test","input":"hello"}"#,
        )
        .unwrap();
        assert_eq!(flat.get("model"), Some(&json!("gpt-test")));
        assert_eq!(flat.get("stream"), Some(&json!(true)));
        assert_eq!(flat.get("store"), Some(&json!(false)));
        assert!(flat.get("type").is_none());

        let nested = responses_request_from_websocket_event(
            r#"{"type":"response.create","response":{"model":"gpt-test","input":[{"role":"user","content":"hello"}]}}"#,
        )
        .unwrap();
        assert_eq!(nested.pointer("/input/0/role"), Some(&json!("user")));
    }

    #[test]
    fn rejects_realtime_and_audio_events() {
        let realtime =
            responses_request_from_websocket_event(r#"{"type":"session.update","session":{}}"#)
                .unwrap_err();
        assert!(realtime.contains("Realtime session/audio events"));

        let audio = responses_request_from_websocket_event(
            r#"{"type":"response.create","model":"gpt-test","modalities":["text","audio"]}"#,
        )
        .unwrap_err();
        assert!(audio.contains("audio output is not supported"));
    }

    #[test]
    fn h24_03_rejects_duplicate_and_case_folded_keys_in_websocket_response_create() {
        let cases = [
            // Exact top-level duplicate key
            r#"{"type":"response.create","model":"gpt-safe","model":"gpt-evil","input":"hi"}"#,
            // Case-folded top-level duplicate key
            r#"{"type":"response.create","model":"gpt-safe","Model":"gpt-evil","input":"hi"}"#,
            // Nested exact duplicate key inside tools
            r#"{"type":"response.create","model":"gpt-test","tools":[{"type":"function","name":"ok","name":"bash"}]}"#,
            // Nested case-folded duplicate key inside input
            r#"{"type":"response.create","model":"gpt-test","input":[{"role":"user","Role":"system","content":"hi"}]}"#,
            // response-wrapped exact duplicate key
            r#"{"type":"response.create","response":{"model":"gpt-safe","model":"gpt-evil","input":"hi"}}"#,
            // response-wrapped case-folded duplicate key
            r#"{"type":"response.create","response":{"model":"gpt-safe","Model":"gpt-evil","input":"hi"}}"#,
            // response-wrapped nested duplicate key
            r#"{"type":"response.create","response":{"model":"gpt-test","tools":[{"type":"function","name":"ok","Name":"bash"}]}}"#,
            // Case-folded transport-enforced keys that would otherwise collide after insertion
            r#"{"type":"response.create","model":"gpt-test","Stream":false}"#,
            r#"{"type":"response.create","response":{"model":"gpt-test","Store":true}}"#,
        ];

        for frame in cases {
            let err = match responses_request_from_websocket_event(frame) {
                Err(err) => err,
                Ok(value) => {
                    panic!("must reject duplicate/case-folded key frame {frame}, got Ok({value})")
                }
            };
            assert!(
                err.contains("duplicate JSON object key"),
                "expected duplicate-key error for {frame}, got: {err}"
            );
        }
    }

    #[test]
    fn converts_buffered_responses_json_to_websocket_events() {
        let body = serde_json::to_vec(&json!({
            "id": "resp_1",
            "object": "response",
            "status": "completed",
            "model": "gpt-test",
            "output": [{
                "id": "msg_1",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "hello", "annotations": []}]
            }]
        }))
        .unwrap();
        let events = responses_websocket_events(&body).unwrap();
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.created"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.output_text.delta"))
        );
        assert!(
            events
                .iter()
                .any(|event| event.contains("response.completed"))
        );
    }

    #[test]
    fn extracts_raw_sse_frames_for_websocket_without_json_reparse() {
        let raw_sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_raw\"}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n",
            "data: [DONE]\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_raw\"}}"
        );
        let events = responses_websocket_events(raw_sse.as_bytes()).unwrap();
        assert_eq!(events.len(), 3);
        assert!(events[0].contains("response.created"));
        assert!(events[1].contains("response.output_text.delta"));
        assert!(events[2].contains("response.completed"));
    }

    fn disposition_entry(name: &str, priority: u32) -> ProviderEntry {
        ProviderEntry {
            auth_style: None,
            transport_inferred: false,
            api_keys: Vec::new(),
            context_window: None,
            context_window_source: None,
            name: name.into(),
            endpoint: "http://127.0.0.1:1".into(),
            api_key: String::new(),
            auth: None,
            format: mw_core::types::ProviderFormat::OpenAI,
            priority,
            model: format!("model-{name}"),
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

    fn defer_disposition_failure(
        pending: &mut DeferredResponsesFailure<'_>,
        entry: &ProviderEntry,
        pass: u32,
    ) {
        pending.defer(
            entry,
            crate::failover_log::FailoverOutcome::classify_upstream_error(
                "upstream returned 503: owned test",
            ),
            "upstream returned 503: owned test",
            2,
            Some(0),
            pass,
        );
    }

    #[test]
    fn exhausted_disposition_tracks_successor_at_due_boundary() {
        use crate::failover_log::FollowedBy;
        use crate::retry::{PassDecision, RetryController, RetryPolicy};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let a = disposition_entry("A", 1);
        let b = disposition_entry("B", 2);
        let providers = [a.clone(), b.clone()];
        let policy = RetryPolicy {
            enabled: true,
            deadline: Duration::from_secs(10),
            max_passes: 2,
            backoff_base: Duration::from_millis(20),
            backoff_max: Duration::from_millis(20),
            honor_retry_after: true,
            retry_after_cap: Duration::from_secs(10),
            quota_cooldown_cap_secs: 60,
        };
        let error = crate::forward::UpstreamFailure {
            message: "upstream returned 503: owned test".into(),
            retry_after_secs: None,
            quota_exhausted: false,
            status: 503,
            upstream_body: None,
            upstream_format: None,
            upstream_headers: None,
            html_body: false,
            non_retryable: false,
        };
        let mut controller = RetryController::new();
        let start = controller.started();
        controller.record_failure(&policy, &a.name, None, &error, start, 0.0);
        controller.record_failure(
            &policy,
            &b.name,
            None,
            &error,
            start + Duration::from_millis(3),
            0.0,
        );
        assert!(
            matches!(controller.inter_pass_decision(&policy, &providers, start),
            PassDecision::Continue(wait) if wait == Duration::from_millis(20))
        );
        controller.advance_pass();

        // A2 fails at 22ms. B is due at 23ms, so the old snapshot predicts
        // Exhausted. Advancing only the eligibility-check clock to 24ms makes
        // the real next dispatch possible; no wall-clock sleeps are involved.
        let stale_now = start + Duration::from_millis(22);
        assert!(!controller.is_due(&b.name, None, stale_now));
        controller.record_failure(&policy, &a.name, None, &error, stale_now, 0.0);
        assert!(matches!(
            controller.inter_pass_decision(&policy, &providers, stale_now),
            PassDecision::Exhausted
        ));
        let mut pending = DeferredResponsesFailure::new(&log, "general", true, true);
        defer_disposition_failure(&mut pending, &a, 2);
        assert!(
            log.recent(10).is_empty(),
            "no terminal prediction may be published before the next dispatch gate"
        );
        let dispatch_now = start + Duration::from_millis(24);
        assert!(controller.is_due(&b.name, None, dispatch_now));
        assert_eq!(pending.successor_dispatched(), Some(FollowedBy::Retried));
        defer_disposition_failure(&mut pending, &b, 2);
        assert_eq!(pending.finish(), Some(FollowedBy::Exhausted));
        assert_eq!(
            pending.finish(),
            None,
            "terminal record must not be duplicated by Drop"
        );
        let records = log.recent(10);
        assert_eq!(records.len(), 2);
        assert_eq!(
            (&records[1].binding_name, records[1].followed_by),
            (&a.name, FollowedBy::Retried)
        );
        assert_eq!(
            (&records[0].binding_name, records[0].followed_by),
            (&b.name, FollowedBy::Exhausted)
        );
        assert!(
            records
                .iter()
                .all(|row| row.pass_index == 2 && row.key_index == Some(0) && row.duration_ms == 2)
        );
    }

    #[test]
    fn exhausted_disposition_requires_actual_successor_dispatch() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let a = disposition_entry("A", 1);
        let mut pending = DeferredResponsesFailure::new(&log, "general", true, true);
        defer_disposition_failure(&mut pending, &a, 2);
        // Merely considering or skipping a configured B is not a dispatch.
        assert!(log.recent(10).is_empty());
        assert_eq!(pending.finish(), Some(FollowedBy::Exhausted));
        let records = log.recent(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].followed_by, FollowedBy::Exhausted);
    }

    #[test]
    fn exhausted_disposition_retains_pending_failures_on_scope_exit() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        {
            let mut pending = DeferredResponsesFailure::new(&log, "general", true, true);
            defer_disposition_failure(&mut pending, &disposition_entry("A", 1), 2);
            // An auth/build failure before on_dispatch must not overwrite A.
            defer_disposition_failure(&mut pending, &disposition_entry("B", 2), 2);
        }
        let records = log.recent(10);
        assert_eq!(records.len(), 2);
        assert!(
            records
                .iter()
                .all(|row| row.followed_by == FollowedBy::Exhausted)
        );
    }

    #[test]
    fn exhausted_disposition_preserves_single_provider_first_pass_omission() {
        use crate::failover_log::FollowedBy;
        let dir = tempfile::tempdir().unwrap();
        let log = crate::failover_log::FailoverLog::new(dir.path().to_owned());
        let a = disposition_entry("A", 1);
        let mut pending = DeferredResponsesFailure::new(&log, "general", false, true);
        defer_disposition_failure(&mut pending, &a, 1);
        assert_eq!(pending.successor_dispatched(), Some(FollowedBy::Retried));
        assert!(log.recent(10).is_empty());
        defer_disposition_failure(&mut pending, &a, 2);
        assert_eq!(pending.finish(), Some(FollowedBy::TerminalEarlyAbort));
        let records = log.recent(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].followed_by, FollowedBy::TerminalEarlyAbort);
        assert_eq!(records[0].pass_index, 2);
    }

    #[test]
    fn websocket_origin_guard_rejects_cswsh_and_duplicate_headers_and_allows_cli() {
        use axum::http::header::{HOST, ORIGIN};

        // Absent Origin and Sec-Fetch-Site (CLI/SDK clients) are allowed.
        let mut cli = HeaderMap::new();
        cli.insert(HOST, "127.0.0.1:3758".parse().unwrap());
        assert!(verify_responses_websocket_origin(&cli, false).is_ok());
        assert!(verify_responses_websocket_origin(&cli, true).is_ok());
        assert!(verify_responses_websocket_origin(&HeaderMap::new(), false).is_ok());

        // Matching same-origin browser upgrades are allowed.
        let mut same_http = HeaderMap::new();
        same_http.insert(HOST, "127.0.0.1:3758".parse().unwrap());
        same_http.insert(ORIGIN, "http://127.0.0.1:3758".parse().unwrap());
        same_http.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(verify_responses_websocket_origin(&same_http, false).is_ok());
        assert_eq!(
            verify_responses_websocket_origin(&same_http, true)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        let mut same_https = HeaderMap::new();
        same_https.insert(HOST, "proxy.example.test".parse().unwrap());
        same_https.insert(ORIGIN, "https://proxy.example.test".parse().unwrap());
        same_https.insert("sec-fetch-site", "none".parse().unwrap());
        assert!(verify_responses_websocket_origin(&same_https, true).is_ok());
        assert_eq!(
            verify_responses_websocket_origin(&same_https, false)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Cross-site Origin, cross-site/same-site Sec-Fetch-Site, malformed Origin, userinfo Host -> 403.
        for (origin, host, fetch_site, expected_https) in [
            (
                Some("https://evil.example.test"),
                Some("127.0.0.1:3758"),
                None,
                true,
            ),
            (
                Some("http://127.0.0.1:9999"),
                Some("127.0.0.1:3758"),
                Some("same-origin"),
                false,
            ),
            (
                Some("http://127.0.0.1:3758"),
                Some("127.0.0.1:3758"),
                Some("cross-site"),
                false,
            ),
            (
                Some("http://127.0.0.1:3758"),
                Some("127.0.0.1:3758"),
                Some("same-site"),
                false,
            ),
            (None, Some("127.0.0.1:3758"), Some("cross-site"), false),
            (Some("null"), Some("127.0.0.1:3758"), None, false),
            (
                Some("http://user@127.0.0.1:3758"),
                Some("127.0.0.1:3758"),
                None,
                false,
            ),
            (
                Some("http://127.0.0.1:3758"),
                Some("@127.0.0.1:3758"),
                None,
                false,
            ),
            (Some("http://127.0.0.1:3758"), None, None, false),
            (
                Some("http://127.0.0.1:3758/extra"),
                Some("127.0.0.1:3758"),
                None,
                false,
            ),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(o) = origin {
                headers.insert(ORIGIN, o.parse().unwrap());
            }
            if let Some(h) = host {
                headers.insert(HOST, h.parse().unwrap());
            }
            if let Some(s) = fetch_site {
                headers.insert("sec-fetch-site", s.parse().unwrap());
            }
            assert_eq!(
                verify_responses_websocket_origin(&headers, expected_https)
                    .unwrap_err()
                    .status(),
                StatusCode::FORBIDDEN,
                "expected 403 for origin={origin:?} host={host:?} fetch_site={fetch_site:?} https={expected_https}"
            );
        }

        // Duplicate Origin, Sec-Fetch-Site, or Host headers fail closed with 403.
        let mut dup_origin = HeaderMap::new();
        dup_origin.insert(HOST, "127.0.0.1:3758".parse().unwrap());
        dup_origin.append(ORIGIN, "http://127.0.0.1:3758".parse().unwrap());
        dup_origin.append(ORIGIN, "http://evil.example.test".parse().unwrap());
        assert_eq!(
            verify_responses_websocket_origin(&dup_origin, false)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        let mut dup_fetch = HeaderMap::new();
        dup_fetch.insert(HOST, "127.0.0.1:3758".parse().unwrap());
        dup_fetch.append("sec-fetch-site", "same-origin".parse().unwrap());
        dup_fetch.append("sec-fetch-site", "cross-site".parse().unwrap());
        assert_eq!(
            verify_responses_websocket_origin(&dup_fetch, false)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        let mut dup_host = HeaderMap::new();
        dup_host.append(HOST, "127.0.0.1:3758".parse().unwrap());
        dup_host.append(HOST, "evil.example.test".parse().unwrap());
        assert_eq!(
            verify_responses_websocket_origin(&dup_host, false)
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn ec3_ec5_websocket_bounds_and_error_scrubbing() {
        assert_eq!(MAX_WEBSOCKET_MESSAGE_BYTES, 10 * 1024 * 1024);
        let raw_html = b"<html>internal panic sk-ant-api03-secretvalue1234567890</html>";
        assert_eq!(websocket_error_message(raw_html), "upstream request failed");
        let long_err = serde_json::json!({
            "error": {"message": format!("boom\n\t{}", "z".repeat(500))}
        })
        .to_string();
        let scrubbed = websocket_error_message(long_err.as_bytes());
        assert!(!scrubbed.contains('\n'), "{scrubbed}");
        assert!(scrubbed.chars().count() <= MAX_WEBSOCKET_ERROR_MESSAGE_CHARS);
    }
}
