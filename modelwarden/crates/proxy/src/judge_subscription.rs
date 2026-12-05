//! ChatGPT subscription transport preparation for Judge requests.
//
//! The regular Responses bridge speaks a private, streaming endpoint for
//! ChatGPT OAuth credentials. Judge calls use the same endpoint and framing,
//! but still collapse the bounded stream before passing it to the shared
//! strict verdict parser. This module owns only the Judge-specific adapter;
//! ordinary Chat Completions and public Responses requests retain their
//! existing body and response paths.

use futures::StreamExt as _;
use mw_core::config::{ModelWardenConfig, ProviderConfig};
use mw_core::judge_core::ProviderTransport;
use serde_json::Value;

/// Keep an untrusted upstream from turning a bounded Judge call into an
/// unbounded allocation. A normal Judge response is much smaller; the larger
/// ceiling leaves room for encrypted reasoning metadata and tool calls.
pub(crate) const MAX_JUDGE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Prepared wire request after the resolved credential has selected the actual
/// transport. chatgpt_subscription is derived from the refreshed credential,
/// never from a caller-provided endpoint or a client claim.
#[derive(Debug)]
pub(crate) struct PreparedJudgeRequest {
    pub(crate) url: String,
    pub(crate) body: Value,
    pub(crate) chatgpt_subscription: bool,
    /// The transport actually sent (observation input).
    pub(crate) transport: ProviderTransport,
}

/// Select the actual Judge transport, by the same rule as the slot paths: a
/// format and endpoint that pin a transport (Anthropic Messages; Gemini
/// generateContent on a native Gemini endpoint) always win; a resolved
/// Responses format wins over the single-shot driver's historical Chat
/// default; a learned Responses body remains respected for an ordinary Chat
/// slot.
pub(crate) fn actual_transport(resolved: &ProviderConfig, body: &Value) -> ProviderTransport {
    if let Some(pinned) = ProviderTransport::pinned_for(&resolved.format, &resolved.endpoint) {
        return pinned;
    }
    if matches!(
        &resolved.format,
        mw_core::types::ProviderFormat::OpenAIResponses
    ) || body.get("input").is_some()
    {
        ProviderTransport::OpenAiResponses
    } else {
        ProviderTransport::ChatCompletions
    }
}

/// Prepare one outgoing Judge request after auth has been resolved.
pub(crate) fn prepare_request(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
    auth_chatgpt_subscription: bool,
    supplied_url: String,
    supplied_body: Value,
) -> PreparedJudgeRequest {
    let supplied_body_is_responses = supplied_body.get("input").is_some();
    let had_reasoning_effort = supplied_body.pointer("/reasoning/effort").is_some()
        || supplied_body.get("reasoning_effort").is_some()
        || supplied_body.get("reasoningEffort").is_some();
    let transport = actual_transport(resolved, &supplied_body);
    let chatgpt_subscription =
        auth_chatgpt_subscription && transport == ProviderTransport::OpenAiResponses;
    let mut body = match transport {
        // Both slot paths build Messages and generateContent natively for a
        // pinned slot.
        ProviderTransport::ChatCompletions
        | ProviderTransport::AnthropicMessages
        | ProviderTransport::GeminiGenerateContent => supplied_body,
        ProviderTransport::OpenAiResponses => responses_body(supplied_body),
    };

    // Judge's generic builder adds a fixed temperature. A slot known not to
    // take it (declared on its provider model, or learned from an earlier
    // rejection by this model) gets none; unknown support keeps it.
    if !chatgpt_subscription
        && temperature_unsupported(config, resolved)
        && let Some(object) = body.as_object_mut()
    {
        object.remove("temperature");
    }

    if chatgpt_subscription {
        crate::forward::normalize_chatgpt_subscription_request_value(&mut body);
        // Judge's generic builder adds a fixed temperature. The subscription
        // endpoint rejects this public-API parameter even when effort is unset.
        if let Some(object) = body.as_object_mut() {
            object.remove("temperature");
        }
        // The shared client normalizer supplies medium for ordinary client
        // traffic. A Judge slot with no preference must leave effort to the
        // provider default, so remove only that injected field.
        if resolved.judge_reasoning_effort.is_none() && !had_reasoning_effort {
            body.pointer_mut("/reasoning")
                .and_then(Value::as_object_mut)
                .map(|reasoning| reasoning.remove("effort"));
        }
    }

    // The slot preference is applied after the subscription defaults are in
    // place, so off can map to ChatGPT's none value and an omitted value
    // leaves the provider's normal/default shape untouched.
    crate::judge_effort::apply_judge_reasoning_effort(
        config,
        resolved,
        transport,
        chatgpt_subscription,
        &mut body,
    );

    let url = if chatgpt_subscription {
        crate::forward::chatgpt_subscription_responses_url(&resolved.endpoint)
    } else if transport == ProviderTransport::AnthropicMessages {
        // forward.rs's own URL builder, so a base with or without `/v1`
        // reaches the same Messages URL as proxied traffic.
        crate::forward::endpoint_url(&resolved.endpoint, "/v1/messages")
    } else if transport == ProviderTransport::GeminiGenerateContent {
        // native_gemini's own URL builder, so the Judge reaches the same
        // generateContent URL as proxied traffic (the supplied mw-core URL is
        // pinned equal to it by a parity test).
        crate::native_gemini::request_url(&gemini_entry(resolved), false).unwrap_or(supplied_url)
    } else if transport == ProviderTransport::OpenAiResponses && !supplied_body_is_responses {
        // The single-shot driver historically supplied a Chat URL/body even
        // for an authored Responses slot. Repair both halves together.
        mw_core::judge_core::normalize_endpoint(
            &resolved.endpoint,
            ProviderTransport::OpenAiResponses,
        )
    } else {
        supplied_url
    };

    PreparedJudgeRequest {
        url,
        body,
        chatgpt_subscription,
        transport,
    }
}

/// The route-entry view `native_gemini` reads (format, endpoint, model) of a
/// resolved Judge slot.
fn gemini_entry(resolved: &ProviderConfig) -> mw_core::types::ProviderEntry {
    mw_core::types::ProviderEntry {
        endpoint: resolved.endpoint.clone(),
        model: resolved.model.clone(),
        format: resolved.format.clone(),
        ..mw_core::types::ProviderEntry::default()
    }
}

/// Route parity for a reasoning effort the Judge host rejects (see the
/// try-strip-retry in `protocol_bridge.rs`). A 400 that names the effort field
/// teaches the model's supported levels when the body lists them, and the
/// request is rebuilt once:
/// - with a learned profile, the slot's selected effort is resolved again
///   against it with the configured rounding policy (nearest by default, so
///   Max on a model without max is sent as its highest level);
/// - otherwise the effort field is removed and the host default applies.
///
/// One deliberate difference from routes: routes resend without effort and
/// only later requests use what was learned, while the Judge resends at the
/// re-resolved level at once. If learning does not change the level (a binding
/// override outranks it, or the learned set already allowed the rejected
/// value), the effort is removed instead. The learned store is shared with
/// routes and keyed by model id, so what one host teaches applies to every
/// binding of that model, exactly as route learning already does.
///
/// ChatGPT subscription requests are excluded, as on routes. Returns the body
/// to resend, or `None` when the rejection is not about effort.
pub(crate) fn effort_rejection_retry_body(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
    prepared: &PreparedJudgeRequest,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    if prepared.chatgpt_subscription
        || !crate::thinking_profiles::should_strip_retry_thinking_field(status, error_body)
    {
        return None;
    }
    let mut stripped = prepared.body.clone();
    let removed = crate::thinking_profiles::strip_effort_fields(stripped.as_object_mut()?);
    if removed.is_empty() {
        return None;
    }
    let store = mw_core::thinking_learned::global_learned_thinking_store();
    let learned = crate::thinking_profiles::parse_supported_levels(error_body)
        .is_some_and(|profile| store.learn(&resolved.model, profile));
    let mut rebuilt = stripped.clone();
    if store.lookup(&resolved.model).is_some() {
        let transport = actual_transport(resolved, &prepared.body);
        crate::judge_effort::apply_judge_reasoning_effort(
            config,
            resolved,
            transport,
            false,
            &mut rebuilt,
        );
    }
    let retry = if rebuilt != prepared.body {
        rebuilt
    } else {
        stripped
    };
    tracing::warn!(
        model = %resolved.model,
        removed_fields = ?removed,
        profile_learned = learned,
        resent_effort = ?retry
            .get("reasoning_effort")
            .or_else(|| retry.pointer("/reasoning/effort"))
            .and_then(serde_json::Value::as_str),
        "Judge host rejected the reasoning effort; resending once"
    );
    Some(retry)
}

/// Models that answered a Judge request's `temperature` with a 400 (Anthropic
/// deprecates the parameter from Claude 4.7 on), learned for the life of the
/// process and keyed by model id, as the learned thinking store is.
static TEMPERATURE_REJECTED: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether this Judge slot is known not to take `temperature`: the operator's
/// declaration on the slot's provider model first (the source forwarding reads
/// first), then a rejection this model gave earlier in the process. Unknown
/// support keeps the parameter.
pub(crate) fn temperature_unsupported(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
) -> bool {
    if let Some(declared) = resolved
        .provider_ref
        .as_deref()
        .and_then(|reference| config.provider_models.get(reference))
        .and_then(|model| model.capabilities.as_ref())
        .and_then(|capabilities| capabilities.temperature)
    {
        return !declared;
    }
    TEMPERATURE_REJECTED
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .contains(&resolved.model)
}

/// A 400 whose error names `temperature` as deprecated or unsupported, for
/// example Anthropic's "`temperature` is deprecated for this model." or
/// OpenAI's "Unsupported parameter: 'temperature' is not supported with this
/// model.". Any other 400 (a bad range, a missing field) is not one.
///
/// Only the parsed error's own `message` and `param` are read, never the raw
/// body: some hosts echo request content in a validation error, and the Judge
/// prompt carries attacker-chosen tool arguments, so a crafted argument saying
/// "temperature unsupported" must not make an unrelated 400 look like this.
pub(crate) fn rejects_temperature(status: u16, error_body: &[u8]) -> bool {
    if status != 400 {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(error_body) else {
        return false;
    };
    // Anthropic and OpenAI nest the error under `error`; some compatible hosts
    // put `message` at the top level.
    let error = value
        .get("error")
        .filter(|error| error.is_object())
        .unwrap_or(&value);
    let Some(message) = error.get("message").and_then(Value::as_str) else {
        return false;
    };
    let message = message.to_ascii_lowercase();
    let names_temperature = error.get("param").and_then(Value::as_str) == Some("temperature")
        || message.contains("temperature");
    names_temperature
        && [
            "deprecated",
            "unsupported",
            "not supported",
            "does not support",
        ]
        .iter()
        .any(|phrase| message.contains(phrase))
}

/// Remember a `temperature` rejection by this model, so later Judge requests
/// to it are prepared without the parameter. Returns whether it was one.
pub(crate) fn learn_temperature_rejection(
    resolved: &ProviderConfig,
    status: u16,
    error_body: &[u8],
) -> bool {
    if !rejects_temperature(status, error_body) {
        return false;
    }
    TEMPERATURE_REJECTED
        .write()
        .unwrap_or_else(|error| error.into_inner())
        .insert(resolved.model.clone());
    true
}

/// Route parity for the `temperature` that forwarding drops for a binding
/// whose capability says false: when the Judge host rejects it, the request
/// is resent once without it and the model is remembered. Returns the body to
/// resend, or `None` when the rejection is not about `temperature` or the sent
/// body had none (so a second rejection never loops).
pub(crate) fn temperature_rejection_retry_body(
    resolved: &ProviderConfig,
    sent_body: &Value,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    if !learn_temperature_rejection(resolved, status, error_body) {
        return None;
    }
    let mut stripped = sent_body.clone();
    stripped.as_object_mut()?.remove("temperature")?;
    tracing::warn!(
        model = %resolved.model,
        "Judge host rejected `temperature`; resending once without it"
    );
    Some(stripped)
}

/// Resends one Judge exchange may make after rejections.
pub(crate) const MAX_JUDGE_RESENDS: usize = 2;

/// The body to resend after a rejected Judge request, at most
/// [`MAX_JUDGE_RESENDS`] times per exchange. The first resend answers an effort or a `temperature` rejection
/// of the original body. A second is allowed only for a `temperature`
/// rejection of the first resend, which is a different parameter, so an effort
/// retry that the host then refuses for `temperature` still ends in a judged
/// call rather than one fail-open evaluation. Neither can repeat itself: the
/// effort retry reads only the original body, and a body without
/// `temperature` gets no `temperature` resend. After the last resend a
/// `temperature` rejection is still learned for the next request.
pub(crate) fn rejection_retry_body(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
    prepared: &PreparedJudgeRequest,
    resent: Option<&Value>,
    resends: usize,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    match (resends, resent) {
        (resends, _) if resends >= MAX_JUDGE_RESENDS => {
            learn_temperature_rejection(resolved, status, error_body);
            None
        }
        (0, _) => effort_rejection_retry_body(config, resolved, prepared, status, error_body)
            .or_else(|| {
                temperature_rejection_retry_body(resolved, &prepared.body, status, error_body)
            }),
        (1, Some(resent)) => temperature_rejection_retry_body(resolved, resent, status, error_body),
        _ => {
            learn_temperature_rejection(resolved, status, error_body);
            None
        }
    }
}

/// Read a successful Judge response with a hard byte ceiling. Subscription
/// responses must carry a completed SSE terminal event; the existing shared
/// collapse routine is used only after that strict precondition is met.
pub(crate) async fn read_success_body(
    response: reqwest::Response,
    chatgpt_subscription: bool,
) -> Result<Vec<u8>, BodyReadError> {
    let body = read_bounded_body(response).await?;
    if chatgpt_subscription {
        collapse_completed_sse(&body).map_err(BodyReadError::message)
    } else {
        Ok(body)
    }
}

/// A failed judge body read: the message callers already use and, when the
/// transport failed while reading, its error, so the observer can label the
/// POST. The error itself is never shown.
#[derive(Debug)]
pub(crate) struct BodyReadError {
    pub(crate) message: String,
    pub(crate) transport: Option<reqwest::Error>,
}

impl BodyReadError {
    fn message(message: String) -> Self {
        Self {
            message,
            transport: None,
        }
    }
}

/// Read an error body without applying SSE success framing. Error previews are
/// redacted by the caller using the resolved JudgeAuth.
pub(crate) async fn read_error_body(response: reqwest::Response) -> Result<Vec<u8>, BodyReadError> {
    read_bounded_body(response).await
}

async fn read_bounded_body(response: reqwest::Response) -> Result<Vec<u8>, BodyReadError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_JUDGE_RESPONSE_BYTES as u64)
    {
        return Err(BodyReadError::message(format!(
            "judge response exceeds {MAX_JUDGE_RESPONSE_BYTES} byte limit"
        )));
    }

    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| BodyReadError {
            message: "judge response read failed".to_string(),
            transport: Some(error),
        })?;
        if chunk.len() > MAX_JUDGE_RESPONSE_BYTES.saturating_sub(body.len()) {
            return Err(BodyReadError::message(format!(
                "judge response exceeds {MAX_JUDGE_RESPONSE_BYTES} byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The single-shot driver initially supplies Chat-shaped Judge messages.
/// Reuse the shared Judge builder to preserve the constitution and native
/// tool transcript rules instead of maintaining another wire conversion.
fn responses_body(body: Value) -> Value {
    if body.get("input").is_some() {
        return body;
    }
    let Some(messages) = body.get("messages") else {
        return body;
    };
    let Ok(messages) =
        serde_json::from_value::<Vec<mw_core::judge_core::JudgeWireMessage>>(messages.clone())
    else {
        return body;
    };
    let mut converted = mw_core::judge_core::build_responses_body(
        body.get("model")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        &messages,
        body.get("max_tokens")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0),
        body.get("tools").is_some(),
    );
    for key in ["reasoning", "reasoning_effort", "reasoningEffort"] {
        if let Some(value) = body.get(key) {
            converted[key] = value.clone();
        }
    }
    converted
}

fn collapse_completed_sse(body: &[u8]) -> Result<Vec<u8>, String> {
    std::str::from_utf8(body).map_err(|_| "invalid ChatGPT Responses SSE encoding".to_string())?;
    let mut remaining = body.to_vec();
    while let Some(frame) = crate::stream_sse::drain_next_complete_sse_event(&mut remaining) {
        let Some(event) = crate::stream_sse::parse_sse(&frame) else {
            continue;
        };
        let data = event.data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let value: Value = serde_json::from_str(data)
            .map_err(|_| "invalid ChatGPT Responses SSE JSON".to_string())?;
        let payload_kind = value.get("type").and_then(Value::as_str);
        if event
            .event
            .as_deref()
            .zip(payload_kind)
            .is_some_and(|(event, payload)| event != payload)
        {
            return Err("ChatGPT Responses SSE event type mismatch".into());
        }
        match event.event.as_deref().or(payload_kind) {
            Some("response.completed" | "response.done") => {
                // A terminal marker alone cannot promote partial deltas to a
                // verdict. Require the actual completed response object.
                let response = value
                    .get("response")
                    .filter(|response| {
                        response.get("status").and_then(Value::as_str) == Some("completed")
                            && response.get("output").is_some_and(Value::is_array)
                            && response.get("error").is_none_or(Value::is_null)
                    })
                    .ok_or_else(|| {
                        "ChatGPT Responses SSE terminal response was not completed".to_string()
                    })?;
                // Subscription terminals can contain an empty output array;
                // completed items arrived in earlier SSE frames. Reuse the
                // normal proxy accumulator after verifying the real terminal.
                let _ = response;
                return crate::response::responses_sse_to_final_body(body)
                    .map_err(|_| "ChatGPT Responses SSE final body was not JSON".to_string());
            }
            Some("response.incomplete" | "response.failed" | "response.cancelled" | "error") => {
                return Err(
                    "ChatGPT Responses SSE ended with an error or incomplete response".into(),
                );
            }
            _ => {}
        }
    }
    Err("ChatGPT Responses SSE missing terminal completion".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::types::ProviderFormat;
    use serde_json::json;
    use std::time::Duration;

    fn config() -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-subscription-test",
            "judge": {"provider_chain": []},
            "audit": {"log_dir": "/tmp/modelwarden-judge-subscription", "retention_days": 7}
        }))
        .expect("test config")
    }

    const MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";

    /// A judge that answers every POST with `head` and then keeps the
    /// connection open without sending more.
    async fn raw_judge(head: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = vec![0u8; 65_536];
                    let _ = socket.read(&mut request).await;
                    let _ = socket.write_all(head.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });
        format!("http://{address}/v1/chat/completions")
    }

    /// The typed body error leaves the message callers see exactly as before,
    /// through the measured response wrapper.
    #[tokio::test]
    async fn a_failed_body_read_keeps_the_callers_message() {
        const STALLED: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
            transfer-encoding: chunked\r\n\r\n1\r\n \r\n";
        const OVERSIZED: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
            content-length: 8388609\r\n\r\n";
        const NOT_SSE: &str = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
            content-length: 2\r\n\r\n{}";
        let not_sse = collapse_completed_sse(b"{}").expect_err("{} is not a completed stream");
        let client = crate::judge_client::judge_http_client();
        let slot = ProviderConfig {
            name: "body-message".into(),
            model: "body-message".into(),
            ..Default::default()
        };
        for (head, success, chatgpt, expected) in [
            (
                STALLED,
                true,
                false,
                "judge response read failed".to_string(),
            ),
            (
                STALLED,
                false,
                false,
                "judge response read failed".to_string(),
            ),
            (
                OVERSIZED,
                true,
                false,
                "judge response exceeds 8388608 byte limit".to_string(),
            ),
            (
                OVERSIZED,
                false,
                false,
                "judge response exceeds 8388608 byte limit".to_string(),
            ),
            (NOT_SSE, true, true, not_sse),
        ] {
            let url = raw_judge(head).await;
            let response = crate::judge_observer::send_request(
                &client,
                client
                    .post(&url)
                    .timeout(Duration::from_millis(400))
                    .body("{}"),
                &slot,
                mw_core::judge_observation::JudgeTransport::ChatCompletions,
                false,
                false,
            )
            .await
            .expect("the headers arrive");
            let read = if success {
                response.read_success_body(chatgpt).await
            } else {
                response.read_error_body().await
            };
            assert_eq!(read.unwrap_err(), expected, "{head:?}");
        }
    }

    fn anthropic_slot(model: &str, provider_ref: Option<&str>) -> ProviderConfig {
        ProviderConfig {
            endpoint: "https://api.anthropic.com".into(),
            model: model.into(),
            format: ProviderFormat::Anthropic,
            provider_ref: provider_ref.map(Into::into),
            ..ProviderConfig::default()
        }
    }

    /// The Judge's generic builder always adds `temperature: 0.1`.
    fn judge_body(model: &str) -> Value {
        json!({
            "model": model,
            "max_tokens": 512,
            "temperature": 0.1,
            "messages": [{"role": "user", "content": "review"}]
        })
    }

    fn declared_config(model: &str, temperature: bool) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-temperature-test",
            "judge": {"provider_chain": []},
            "provider_accounts": {"account": {
                "api_key": "example-test-not-a-key",
                "transports": {"messages": {
                    "endpoint": "https://api.anthropic.com",
                    "format": "anthropic"
                }}
            }},
            "provider_models": {"declared": {
                "account_ref": "account",
                "transport_ref": "messages",
                "model": model,
                "capabilities": {"temperature": temperature}
            }},
            "audit": {"log_dir": "/tmp/modelwarden-judge-subscription", "retention_days": 7}
        }))
        .expect("declared test config")
    }

    #[test]
    fn temperature_rejections_are_recognised_by_their_message() {
        for (status, body, expected) in [
            (
                400,
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` is deprecated for this model."}}"#,
                true,
            ),
            (
                400,
                r#"{"error":{"message":"Unsupported parameter: 'temperature' is not supported with this model.","param":"temperature"}}"#,
                true,
            ),
            (
                400,
                r#"{"error":{"message":"Unsupported value: 'temperature' does not support 0.1 with this model."}}"#,
                true,
            ),
            (
                400,
                r#"{"error":{"message":"temperature: range is 0 to 1"}}"#,
                false,
            ),
            (
                400,
                r#"{"error":{"message":"max_tokens: Field required"}}"#,
                false,
            ),
            (
                429,
                r#"{"error":{"message":"`temperature` is deprecated for this model."}}"#,
                false,
            ),
            (500, "temperature unsupported", false),
            // A host that echoes request content in its validation error: the
            // echoed text says "temperature unsupported", the error itself is
            // about something else. Read from the parsed message, not learned.
            (
                400,
                r#"{"error":{"message":"messages.0.content: string too long","param":"messages"},"echo":{"messages":[{"content":"`temperature` is not supported; unsupported temperature"}]}}"#,
                false,
            ),
            (
                400,
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"tools.0.input_schema: Field required"},"request":"temperature deprecated unsupported"}"#,
                false,
            ),
            // Not JSON at all: nothing to read, so not a temperature rejection.
            (400, "`temperature` is deprecated for this model.", false),
            // OpenAI names the parameter in `param`; a top-level message counts.
            (
                400,
                r#"{"error":{"message":"Unsupported parameter for this model.","param":"temperature"}}"#,
                true,
            ),
            (
                400,
                r#"{"message":"`temperature` is deprecated for this model."}"#,
                true,
            ),
        ] {
            assert_eq!(
                rejects_temperature(status, body.as_bytes()),
                expected,
                "{status} {body}"
            );
        }
    }

    #[test]
    fn a_declared_slot_follows_its_declaration_and_unknown_keeps_the_body() {
        let model = "claude-declared-temperature-test";
        let slot = anthropic_slot(model, Some("declared"));
        let dropped = prepare_request(
            &declared_config(model, false),
            &slot,
            false,
            MESSAGES_URL.into(),
            judge_body(model),
        );
        assert!(dropped.body.get("temperature").is_none());
        assert_eq!(dropped.body["max_tokens"], 512);
        let kept = prepare_request(
            &declared_config(model, true),
            &slot,
            false,
            MESSAGES_URL.into(),
            judge_body(model),
        );
        assert_eq!(kept.body["temperature"], 0.1);

        let unknown_model = "claude-unknown-temperature-test";
        let body = judge_body(unknown_model);
        let unknown = prepare_request(
            &config(),
            &anthropic_slot(unknown_model, None),
            false,
            MESSAGES_URL.into(),
            body.clone(),
        );
        assert_eq!(
            unknown.body, body,
            "unknown support keeps the body as built"
        );
    }

    #[test]
    fn a_temperature_rejection_resends_once_without_it_and_is_remembered() {
        let model = "claude-learned-temperature-test";
        let slot = anthropic_slot(model, None);
        let body = judge_body(model);
        let rejection = br#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` is deprecated for this model."}}"#;

        // Another 400 is not about temperature: no resend, nothing learned.
        assert!(
            temperature_rejection_retry_body(
                &slot,
                &body,
                400,
                br#"{"error":{"message":"max_tokens: Field required"}}"#
            )
            .is_none()
        );
        assert!(!temperature_unsupported(&config(), &slot));

        let retry =
            temperature_rejection_retry_body(&slot, &body, 400, rejection).expect("one resend");
        assert!(retry.get("temperature").is_none());
        assert_eq!(retry["max_tokens"], 512);
        assert_eq!(retry["messages"], body["messages"]);
        // A body that already has no temperature is never resent for it.
        assert!(temperature_rejection_retry_body(&slot, &retry, 400, rejection).is_none());

        // Later requests to the same model are prepared without it.
        assert!(temperature_unsupported(&config(), &slot));
        let prepared = prepare_request(&config(), &slot, false, MESSAGES_URL.into(), body);
        assert!(prepared.body.get("temperature").is_none());
    }

    #[test]
    fn subscription_preparation_uses_codex_sse_and_selected_effort() {
        let resolved = ProviderConfig {
            endpoint: "https://chatgpt.com/backend-api".into(),
            model: "gpt-5.6-luna".into(),
            format: ProviderFormat::OpenAIResponses,
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::XHigh),
            ..ProviderConfig::default()
        };
        let prepared = prepare_request(
            &config(),
            &resolved,
            true,
            "https://chatgpt.com/backend-api/v1/chat/completions".into(),
            json!({
                "model": "gpt-5.6-luna",
                "messages": [{"role": "user", "content": "review"}],
                "max_tokens": 512
            }),
        );
        assert!(prepared.chatgpt_subscription);
        assert_eq!(
            prepared.url,
            "https://chatgpt.com/backend-api/codex/responses"
        );
        assert_eq!(prepared.body["stream"], true);
        assert_eq!(prepared.body["reasoning"]["effort"], "xhigh");
        assert_eq!(prepared.body["reasoning"]["summary"], "auto");
        assert_eq!(prepared.body["include"][0], "reasoning.encrypted_content");
        assert!(prepared.body.get("max_output_tokens").is_none());
        assert!(prepared.body.get("temperature").is_none());
    }

    #[test]
    fn subscription_without_slot_effort_leaves_provider_effort_unset() {
        let resolved = ProviderConfig {
            endpoint: "https://chatgpt.com/backend-api".into(),
            model: "gpt-5.6-luna".into(),
            format: ProviderFormat::OpenAIResponses,
            ..ProviderConfig::default()
        };
        let prepared = prepare_request(
            &config(),
            &resolved,
            true,
            "https://chatgpt.com/backend-api/v1/chat/completions".into(),
            json!({
                "model": "gpt-5.6-luna",
                "messages": [{"role": "user", "content": "review"}]
            }),
        );
        assert!(prepared.body.pointer("/reasoning/effort").is_none());
        assert_eq!(prepared.body["reasoning"]["summary"], "auto");
    }

    #[test]
    fn ordinary_chat_and_responses_keep_their_existing_shapes() {
        let chat = ProviderConfig {
            endpoint: "https://judge.example/v1".into(),
            format: ProviderFormat::OpenAI,
            ..ProviderConfig::default()
        };
        let chat_prepared = prepare_request(
            &config(),
            &chat,
            false,
            "https://judge.example/v1/chat/completions".into(),
            json!({"model":"judge","messages":[]}),
        );
        assert_eq!(
            chat_prepared.url,
            "https://judge.example/v1/chat/completions"
        );
        assert!(chat_prepared.body.get("stream").is_none());

        let responses = ProviderConfig {
            endpoint: "https://judge.example/v1".into(),
            format: ProviderFormat::OpenAIResponses,
            ..ProviderConfig::default()
        };
        let response_prepared = prepare_request(
            &config(),
            &responses,
            false,
            "https://judge.example/v1/chat/completions".into(),
            json!({"model":"judge","messages":[]}),
        );
        assert_eq!(response_prepared.url, "https://judge.example/v1/responses");
        assert!(response_prepared.body.get("input").is_some());
        assert!(response_prepared.body.get("stream").is_none());
    }

    #[test]
    fn anthropic_slot_keeps_its_messages_body_and_uses_the_forward_url() {
        let resolved = ProviderConfig {
            endpoint: "https://judge.example.test/api/anthropic".into(),
            model: "judge".into(),
            format: ProviderFormat::Anthropic,
            // No effort field is ever written onto a Messages body yet.
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::High),
            ..ProviderConfig::default()
        };
        let body = mw_core::judge_core::build_messages_body(
            "judge",
            &[
                mw_core::judge_core::JudgeWireMessage::system("sys"),
                mw_core::judge_core::JudgeWireMessage::user("review"),
            ],
            512,
            false,
        );
        let prepared = prepare_request(
            &config(),
            &resolved,
            false,
            mw_core::judge_core::normalize_endpoint(
                &resolved.endpoint,
                ProviderTransport::AnthropicMessages,
            ),
            body.clone(),
        );
        assert_eq!(prepared.transport, ProviderTransport::AnthropicMessages);
        assert_eq!(
            prepared.url,
            "https://judge.example.test/api/anthropic/v1/messages"
        );
        assert_eq!(prepared.body, body);
        assert!(!prepared.chatgpt_subscription);
        // A Responses-looking body cannot re-derive another wire either.
        assert_eq!(
            actual_transport(&resolved, &json!({"input": []})),
            ProviderTransport::AnthropicMessages
        );
    }

    /// The dashboard debug path (which cannot use mw-proxy) builds its
    /// Messages URL with mw-core; it must agree with forward.rs.
    #[test]
    fn core_messages_url_matches_the_forward_builder() {
        for base in [
            "https://judge.example.test",
            "https://judge.example.test/",
            "https://judge.example.test/v1",
            "https://judge.example.test/v1/",
            "https://judge.example.test/v1/messages",
            "https://judge.example.test/openapi/v1",
            "https://judge.example.test/api/v4/messages",
            "https://judge.example.test/v1/chat/completions",
            "https://judge.example.test/v1beta",
            "https://judge.example.test/api/anthropic",
            "https://judge.example.test/messages",
            "http://127.0.0.1:8080",
        ] {
            assert_eq!(
                mw_core::judge_core::normalize_endpoint(base, ProviderTransport::AnthropicMessages),
                crate::forward::endpoint_url(base, "/v1/messages"),
                "{base}"
            );
        }
    }

    #[test]
    fn native_gemini_slot_keeps_its_body_and_uses_the_native_url() {
        let resolved = ProviderConfig {
            endpoint: "https://judge.example.test/v1beta/models".into(),
            model: "judge".into(),
            format: ProviderFormat::Gemini,
            // No effort field is ever written onto a Gemini body yet.
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::High),
            ..ProviderConfig::default()
        };
        let body = mw_core::judge_core::build_gemini_body(
            "judge",
            &[
                mw_core::judge_core::JudgeWireMessage::system("sys"),
                mw_core::judge_core::JudgeWireMessage::user("review"),
            ],
            512,
            false,
        );
        let supplied = mw_core::judge_core::judge_request_url(
            &resolved.endpoint,
            &resolved.model,
            ProviderTransport::GeminiGenerateContent,
        )
        .unwrap();
        let prepared = prepare_request(&config(), &resolved, false, supplied, body.clone());
        assert_eq!(prepared.transport, ProviderTransport::GeminiGenerateContent);
        assert_eq!(
            prepared.url,
            "https://judge.example.test/v1beta/models/judge:generateContent"
        );
        assert_eq!(prepared.body, body);
        assert!(!prepared.chatgpt_subscription);
        assert_eq!(
            actual_transport(&resolved, &json!({"input": []})),
            ProviderTransport::GeminiGenerateContent
        );

        // The same slot on Google's OpenAI-compatible endpoint keeps Chat.
        let compat = ProviderConfig {
            endpoint: "https://generativelanguage.googleapis.com/v1beta/openai".into(),
            ..resolved
        };
        assert_eq!(
            actual_transport(&compat, &json!({"messages": []})),
            ProviderTransport::ChatCompletions
        );
    }

    /// The Judge's paths that cannot use `native_gemini` (the mw-core driver
    /// and the dashboard debug path) decide and build Gemini with mw-core; the
    /// rule and URL must agree with proxied traffic's.
    #[test]
    fn core_gemini_rule_and_url_match_native_gemini() {
        for base in [
            "https://judge.example.test",
            "https://judge.example.test/v1",
            "https://judge.example.test/v1beta",
            "https://judge.example.test/v1beta/models",
            "https://judge.example.test/v1beta/models/",
            "https://judge.example.test/api/v1beta/models",
            "https://judge.example.test/v1beta/models/old:generateContent",
            "https://judge.example.test/v1beta/models/old:streamGenerateContent?alt=sse&tenant=a",
            "https://judge.example.test/v1beta/models/old:generateContent#fragment",
            "https://judge.example.test/v1beta/models/a/b:generateContent",
            "https://judge.example.test/v1?path=/models/x:generateContent",
            "https://judge.example.test/v1#models/x:generateContent",
            "https://generativelanguage.googleapis.com",
            "https://generativelanguage.googleapis.com/",
            "https://generativelanguage.googleapis.com/v1",
            "https://generativelanguage.googleapis.com/v1beta",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "http://127.0.0.1:8080/v1beta/models",
            "ftp://judge.example.test/v1beta/models",
            "not a url",
        ] {
            for model in [
                "judge",
                "models/gemini-2.5-flash",
                "gemini_1.5-pro",
                "",
                "../other?key=x",
                "tunedModels/x",
            ] {
                let entry = gemini_entry(&ProviderConfig {
                    endpoint: base.into(),
                    model: model.into(),
                    format: ProviderFormat::Gemini,
                    ..ProviderConfig::default()
                });
                assert_eq!(
                    mw_core::judge_core::is_native_gemini_endpoint(base),
                    crate::native_gemini::native_endpoint(&entry),
                    "{base}"
                );
                assert_eq!(
                    mw_core::judge_core::gemini_generate_content_url(base, model),
                    crate::native_gemini::request_url(&entry, false).ok(),
                    "{base} {model}"
                );
            }
        }
    }

    #[test]
    fn sse_requires_completed_terminal_and_rejects_error_or_missing_completion() {
        let final_response = json!({
            "id":"resp-1",
            "object":"response",
            "status":"completed",
            "output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"{\"action\":\"allow\"}"}]}]
        });
        let completed = format!(
            "event: response.completed\ndata: {}\n\n",
            json!({"type":"response.completed","response":final_response})
        );
        assert!(collapse_completed_sse(completed.as_bytes()).is_ok());

        let missing = format!(
            "event: response.output_text.delta\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"type":"response.output_text.delta","delta":"x"})
        );
        assert!(collapse_completed_sse(missing.as_bytes()).is_err());

        let failed = format!(
            "event: response.failed\ndata: {}\n\n",
            json!({"type":"response.failed","response":{"status":"failed"}})
        );
        assert!(collapse_completed_sse(failed.as_bytes()).is_err());
    }

    #[test]
    fn completion_marker_cannot_promote_partial_output_to_a_verdict() {
        for terminal in [
            json!({"type": "response.completed"}),
            json!({"type": "response.completed", "response": {"status": "completed"}}),
            json!({"type": "response.completed", "response": {"status": "incomplete", "output": []}}),
            json!({"type": "response.failed", "response": {"status": "completed", "output": []}}),
            json!({"type": "response.completed", "response": {"status": "completed", "output": [], "error": {"code": "failed"}}}),
        ] {
            let wire = format!("event: response.completed\ndata: {terminal}\n\n");
            assert!(collapse_completed_sse(wire.as_bytes()).is_err());
        }
        let truncated = b"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[]}}";
        assert!(collapse_completed_sse(truncated).is_err());
    }
}
