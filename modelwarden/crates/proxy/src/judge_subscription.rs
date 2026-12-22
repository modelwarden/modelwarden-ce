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
    pub(crate) headers: reqwest::header::HeaderMap,
    pub(crate) chatgpt_subscription: bool,
    /// The transport actually sent (observation input).
    pub(crate) transport: ProviderTransport,
}

impl PreparedJudgeRequest {
    pub(crate) fn apply_headers(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        if self.headers.is_empty() {
            builder
        } else {
            builder.headers(self.headers.clone())
        }
    }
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
static JUDGE_INSTALLATION_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) fn seed_installation_id(id: &str) {
    let trimmed = id.trim();
    if !trimmed.is_empty() {
        let _ = JUDGE_INSTALLATION_ID.set(trimmed.to_string());
    }
}

fn installation_id() -> &'static str {
    JUDGE_INSTALLATION_ID
        .get_or_init(|| uuid::Uuid::new_v4().hyphenated().to_string())
        .as_str()
}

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
        ProviderTransport::OpenAiResponses => {
            responses_body(supplied_body, resolved.judge_parameters.as_ref())
        }
    };

    // Judge's generic builder adds a fixed temperature. A slot whose provider
    // model declares it unsupported gets none (including nested
    // `generationConfig.temperature` on Gemini). Then the fields this
    // (endpoint, model, protocol) was proven to refuse are dropped or renamed
    // (`mw_core::request_fields`); a declaration that the model takes
    // `temperature` wins over a learned drop. Unknown support keeps the body.
    if !chatgpt_subscription {
        let declared = declared_temperature(config, resolved);
        if declared == Some(false)
            && let Some(object) = body.as_object_mut()
        {
            object.remove("temperature");
            if let Some(generation_config) = object
                .get_mut("generationConfig")
                .and_then(Value::as_object_mut)
            {
                generation_config.remove("temperature");
            }
        }
        // Mistral Chat Completions accepts `random_seed` instead of `seed`.
        if transport == ProviderTransport::ChatCompletions
            && crate::forward::is_mistral_endpoint(&resolved.endpoint)
            && let Some(object) = body.as_object_mut()
            && let Some(seed) = object.remove("seed")
        {
            object.entry("random_seed").or_insert(seed);
        }
        mw_core::request_fields::FieldFacts::global().apply(
            &resolved.endpoint,
            &resolved.model,
            transport,
            &mut body,
            |fix| !(declared == Some(true) && fix.field() == "temperature"),
        );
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
    // Anthropic extended thinking (`thinking.type == "enabled"` or
    // `thinking.budget_tokens`) rejects fixed `temperature: 0.1` (`BUG-019-12`).
    if transport == ProviderTransport::AnthropicMessages
        && (body.pointer("/thinking/type").and_then(Value::as_str) == Some("enabled")
            || body.pointer("/thinking/budget_tokens").is_some())
        && let Some(object) = body.as_object_mut()
    {
        object.remove("temperature");
    }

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

    let mut headers = reqwest::header::HeaderMap::new();
    let _ = config;
    if let Some((header_name, session_value)) = mw_core::config::session_header_for_endpoint(
        &resolved.endpoint,
        resolved.session_header.as_deref(),
        installation_id(),
        &format!("judge:{}", resolved.model),
    ) && let Ok(hdr_name) = reqwest::header::HeaderName::from_bytes(header_name.as_bytes())
        && let Ok(header_value) = reqwest::header::HeaderValue::from_str(&session_value)
    {
        headers.insert(hdr_name, header_value);
    }

    PreparedJudgeRequest {
        url,
        body,
        headers,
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
    sent: &Value,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    if prepared.chatgpt_subscription
        || !crate::thinking_profiles::should_strip_retry_thinking_field(status, error_body)
    {
        return None;
    }
    // When a Chat Completions host rejects `reasoning_effort` alongside
    // function tools and explicitly directs us to `/v1/responses`, do not
    // strip the user's configured effort on Chat Completions — let the caller
    // switch to Responses with the effort preserved.
    if prepared.transport == ProviderTransport::ChatCompletions
        && ProviderTransport::pinned_for(&resolved.format, &resolved.endpoint).is_none()
        && mw_core::judge_core::is_responses_shaped_error(
            status,
            &String::from_utf8_lossy(error_body),
        )
    {
        return None;
    }
    let mut stripped = sent.clone();
    let removed = crate::thinking_profiles::strip_effort_fields(stripped.as_object_mut()?);
    if removed.is_empty() {
        return None;
    }
    let store = mw_core::thinking_learned::global_learned_thinking_store();
    let parsed_profile = crate::thinking_profiles::parse_supported_levels(error_body);
    let learned = parsed_profile.as_ref().is_some_and(|profile| {
        store.learn_scoped(&resolved.endpoint, &resolved.model, profile.clone())
    });
    let mut rebuilt = stripped.clone();
    if parsed_profile.is_some()
        && store
            .lookup_scoped(&resolved.endpoint, &resolved.model)
            .is_some()
    {
        crate::judge_effort::apply_judge_reasoning_effort(
            config,
            resolved,
            prepared.transport,
            false,
            &mut rebuilt,
        );
    }
    let retry = if rebuilt != *sent { rebuilt } else { stripped };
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

/// Whether the slot's provider model declares `temperature` support (the
/// source forwarding reads first); `None` when it says nothing.
fn declared_temperature(config: &ModelWardenConfig, resolved: &ProviderConfig) -> Option<bool> {
    resolved
        .provider_ref
        .as_deref()
        .and_then(|reference| config.provider_models.get(reference))
        .and_then(|model| model.capabilities.as_ref())
        .and_then(|capabilities| capabilities.temperature)
}

/// The body to resend when the host refused one optional field of `sent`
/// (`mw_core::request_fields::classify_rejection`: parsed fields only, the
/// protocol's own lists, a rename only from the structured `param`/`loc`).
/// Never a resend that undoes the prepared body's own spelling, so two
/// rejections cannot bounce a field between its names.
fn field_rejection_retry_body(
    resolved: &ProviderConfig,
    prepared: &PreparedJudgeRequest,
    sent: &Value,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    if prepared.chatgpt_subscription {
        return None;
    }
    let fix =
        mw_core::request_fields::classify_rejection(prepared.transport, status, error_body, sent)?;
    if let mw_core::request_fields::FieldFix::Rename { to, .. } = fix
        && prepared.body.get(to).is_some()
    {
        return None;
    }
    let mut retry = sent.clone();
    if !fix.apply(&mut retry) {
        return None;
    }
    tracing::warn!(
        model = %resolved.model,
        fix = ?fix,
        "Judge host refused a request field; resending once with it changed"
    );
    Some(retry)
}

/// A resend the host accepted proves the fields it changed: they are learned
/// for this (endpoint, model, protocol), so later requests are prepared with
/// them. Nothing is learned from a rejection alone.
fn learn_proven_fields(resolved: &ProviderConfig, prepared: &PreparedJudgeRequest, resent: &Value) {
    let facts = mw_core::request_fields::FieldFacts::global();
    for fix in mw_core::request_fields::proven_fixes(prepared.transport, &prepared.body, resent) {
        facts.learn(&resolved.endpoint, &resolved.model, prepared.transport, fix);
        tracing::info!(
            model = %resolved.model,
            fix = ?fix,
            "Judge request field learned after an accepted resend"
        );
    }
}

/// Resends one Judge exchange may make after rejections (enough to recover in
/// one exchange when a host refuses a cap spelling, reasoning effort, and an
/// optional knob such as `temperature` in sequence).
pub(crate) const MAX_JUDGE_RESENDS: usize = 3;

/// The body to resend after a rejected Judge request, at most
/// [`MAX_JUDGE_RESENDS`] times per exchange; each resend builds on the last.
///
/// Any resend may answer either an effort rejection (learning supported levels
/// and re-resolving or stripping the effort field while preserving earlier
/// field fixes) or a refused optional field (`field_rejection_retry_body`).
///
/// Both resend loops call this again after every resend with that resend's
/// status, so a 2xx after a resend is where its changes are proven and
/// learned (`learn_proven_fields`); the loops need nothing else.
pub(crate) fn rejection_retry_body(
    config: &ModelWardenConfig,
    resolved: &ProviderConfig,
    prepared: &PreparedJudgeRequest,
    resent: Option<&Value>,
    resends: usize,
    status: u16,
    error_body: &[u8],
) -> Option<Value> {
    if (200..300).contains(&status) {
        if let Some(resent) = resent {
            learn_proven_fields(resolved, prepared, resent);
        }
        return None;
    }
    if resends >= MAX_JUDGE_RESENDS {
        return None;
    }
    let sent = resent.unwrap_or(&prepared.body);
    if let Some(retry) =
        effort_rejection_retry_body(config, resolved, prepared, sent, status, error_body)
    {
        return Some(retry);
    }
    field_rejection_retry_body(resolved, prepared, sent, status, error_body)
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
/// POST (U26 T4, Coordinator #12902). The error itself is never shown.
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
fn responses_body(body: Value, params: Option<&mw_core::config::ModelParameters>) -> Value {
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
    let mut converted = mw_core::judge_core::build_responses_body_with_params(
        body.get("model")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        &messages,
        body.get("max_tokens")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0),
        body.get("tools").is_some(),
        params,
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
    // The whole body has arrived, so it is closed input: a last event whose
    // blank line ends in a lone CR is complete (review #27036).
    let mut offset = 0;
    while let Some((start, end)) = crate::stream_sse::next_sse_event_bounds(body, offset, true) {
        offset = end;
        let Some(event) = crate::stream_sse::parse_sse(&body[start..end]) else {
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

    fn subscription_body(terminal: &str, created_at: Option<i64>) -> String {
        let text = r#"{"verdict":"allow"}"#;
        let status = if terminal == "response.completed" {
            "completed"
        } else {
            "failed"
        };
        let mut response = json!({"id": "resp_1", "status": status, "output": [],
            "usage": {"input_tokens": 3, "output_tokens": 2, "total_tokens": 5}});
        if let Some(timestamp) = created_at {
            response["created_at"] = json!(timestamp);
        }
        let events = [
            (
                "response.output_item.added",
                json!({"type": "response.output_item.added", "output_index": 0,
                    "item": {"type": "message", "id": "msg_1", "role": "assistant", "content": []}}),
            ),
            (
                "response.output_text.delta",
                json!({"type": "response.output_text.delta", "output_index": 0,
                    "content_index": 0, "delta": text}),
            ),
            (
                "response.output_item.done",
                json!({"type": "response.output_item.done", "output_index": 0,
                    "item": {"type": "message", "id": "msg_1", "role": "assistant",
                        "content": [{"type": "output_text", "text": text}]}}),
            ),
            (terminal, json!({"type": terminal, "response": response})),
        ];
        events
            .iter()
            .map(|(name, data)| format!("event: {name}\ndata: {data}\n\n"))
            .collect()
    }

    #[test]
    fn completed_subscription_without_a_timestamp_gets_one() {
        let body = subscription_body("response.completed", None);
        let wire = collapse_completed_sse(body.as_bytes()).unwrap();
        let reply: Value = serde_json::from_slice(&wire).unwrap();
        assert!(reply["created_at"].as_i64().is_some_and(|ts| ts > 0));
    }

    /// The judge subscription's row of the line-end sweep: the
    /// body is read whole, so it is closed input. Whatever its line ends, and
    /// when its last event ends in a lone CR too, it collapses to the LF form's
    /// verdict body or error.
    #[test]
    fn a_subscription_body_collapses_the_same_under_any_line_end() {
        use crate::stream_sse::line_end_sweep::{mixed, shown, sweep};
        // Without a time supplied by the upstream, the accumulator fills in
        // the current second. Keep byte comparisons independent of the clock.
        let timestamp = 1_700_000_000;
        let completed = subscription_body("response.completed", Some(timestamp));
        let wire = collapse_completed_sse(completed.as_bytes()).unwrap();
        let reply: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(reply["created_at"], timestamp);
        let failed = subscription_body("response.failed", Some(timestamp));
        assert!(collapse_completed_sse(failed.as_bytes()).is_err());
        let (seed, mut rng, cases) = sweep(40);
        for lf in [completed, failed] {
            let expected = collapse_completed_sse(lf.as_bytes());
            for case in 0..cases {
                let body = mixed(lf.as_bytes(), &mut rng, case % 2 == 0);
                assert_eq!(
                    collapse_completed_sse(&body),
                    expected,
                    "seed={seed} case={case}: {}",
                    shown(&body)
                );
            }
        }
    }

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

    /// review #12928: the typed body error (U26 T4) leaves the message callers
    /// see exactly as before, through the measured response wrapper. A
    /// success read the connection ended is the transport failure a failed
    /// send is, never an answer without a verdict (review #22106); a complete
    /// body the reader cannot take stays an invalid verdict.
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
                "transport: judge request timed out".to_string(),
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
                "invalid verdict: judge response exceeds 8388608 byte limit".to_string(),
            ),
            (
                OVERSIZED,
                false,
                false,
                "judge response exceeds 8388608 byte limit".to_string(),
            ),
            (NOT_SSE, true, true, format!("invalid verdict: {not_sse}")),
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
                response
                    .read_success_body(chatgpt)
                    .await
                    .map_err(|error| match error {
                        mw_core::judge_core::JudgeAttemptError::Transport(text) => {
                            format!("transport: {text}")
                        }
                        mw_core::judge_core::JudgeAttemptError::InvalidVerdict(text) => {
                            format!("invalid verdict: {text}")
                        }
                        other => format!("{other:?}"),
                    })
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

    /// The pre-learner `temperature` cases, now read by the shared learner
    /// (`mw_core::request_fields`): each `true` is a drop of `temperature`,
    /// each `false` no fix at all.
    #[test]
    fn temperature_rejections_are_recognised_by_their_parsed_fields() {
        let sent = judge_body("claude-temperature-cases");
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
            let fix = mw_core::request_fields::classify_rejection(
                ProviderTransport::AnthropicMessages,
                status,
                body.as_bytes(),
                &sent,
            );
            assert_eq!(
                fix,
                expected.then_some(mw_core::request_fields::FieldFix::Drop("temperature")),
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
    fn a_refused_field_is_resent_once_and_learned_only_after_the_host_accepts() {
        let config = config();
        let model = "claude-learned-temperature-test";
        let slot = anthropic_slot(model, None);
        let body = judge_body(model);
        let prepared = prepare_request(&config, &slot, false, MESSAGES_URL.into(), body.clone());
        let rejection = br#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` is deprecated for this model."}}"#;

        // Another 400 is not about a listed field: no resend.
        let other = br#"{"error":{"message":"max_tokens: Field required"}}"#;
        assert!(rejection_retry_body(&config, &slot, &prepared, None, 0, 400, other).is_none());

        let retry = rejection_retry_body(&config, &slot, &prepared, None, 0, 400, rejection)
            .expect("one resend");
        assert!(retry.get("temperature").is_none());
        assert_eq!(retry["max_tokens"], 512);
        assert_eq!(retry["messages"], body["messages"]);
        // A body that already has no temperature is never resent for it.
        assert!(
            rejection_retry_body(&config, &slot, &prepared, Some(&retry), 1, 400, rejection)
                .is_none()
        );
        // A rejection alone teaches nothing.
        let again = prepare_request(&config, &slot, false, MESSAGES_URL.into(), body.clone());
        assert_eq!(again.body["temperature"], 0.1);

        // The host accepted the resend: proven, and later requests to this
        // endpoint and model are prepared without it.
        assert!(
            rejection_retry_body(&config, &slot, &prepared, Some(&retry), 1, 200, b"{}").is_none()
        );
        let learned = prepare_request(&config, &slot, false, MESSAGES_URL.into(), body.clone());
        assert!(learned.body.get("temperature").is_none());
        assert_eq!(learned.body["max_tokens"], 512);
        // Another endpoint serving the same model learned nothing.
        let elsewhere = ProviderConfig {
            endpoint: "https://gateway.example.test".into(),
            ..anthropic_slot(model, None)
        };
        let other = prepare_request(&config, &elsewhere, false, MESSAGES_URL.into(), body);
        assert_eq!(other.body["temperature"], 0.1);
    }

    /// The terra failure (11-28): a Chat slot whose model wants
    /// `max_completion_tokens`. The cap is renamed, never dropped, and the
    /// rename is learned once the host accepts it.
    #[test]
    fn a_chat_cap_rejection_renames_the_cap_and_is_learned_on_success() {
        let config = config();
        let slot = ProviderConfig {
            endpoint: "https://judge.example.test/v1".into(),
            model: "chat-cap-rename-test".into(),
            format: ProviderFormat::OpenAI,
            ..ProviderConfig::default()
        };
        let body = json!({"model": "chat-cap-rename-test", "max_tokens": 1024, "temperature": 0.1,
            "messages": [{"role": "user", "content": "review"}]});
        let url = "https://judge.example.test/v1/chat/completions".to_string();
        let prepared = prepare_request(&config, &slot, false, url.clone(), body.clone());
        assert_eq!(prepared.transport, ProviderTransport::ChatCompletions);
        let terra = br#"{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","type":"invalid_request_error","param":"max_tokens","code":"unsupported_parameter"}}"#;
        let retry = rejection_retry_body(&config, &slot, &prepared, None, 0, 400, terra)
            .expect("one resend");
        assert_eq!(retry["max_completion_tokens"], 1024);
        assert!(retry.get("max_tokens").is_none());
        assert_eq!(retry["temperature"], 0.1);
        // The same model then refuses `temperature`: the second resend keeps
        // the renamed cap.
        let temperature = br#"{"error":{"message":"Unsupported value: 'temperature' does not support 0.1 with this model.","param":"temperature","code":"unsupported_value"}}"#;
        let second =
            rejection_retry_body(&config, &slot, &prepared, Some(&retry), 1, 400, temperature)
                .expect("second resend");
        assert_eq!(second["max_completion_tokens"], 1024);
        assert!(second.get("temperature").is_none());
        // Re-rejecting an already-renamed field produces no further resend.
        assert!(
            rejection_retry_body(&config, &slot, &prepared, Some(&second), 2, 400, terra).is_none()
        );
        // Accepted: both are learned and the next request is sent right.
        assert!(
            rejection_retry_body(&config, &slot, &prepared, Some(&second), 2, 200, b"{}").is_none()
        );
        let next = prepare_request(&config, &slot, false, url.clone(), body.clone());
        assert_eq!(next.body["max_completion_tokens"], 1024);
        assert!(next.body.get("max_tokens").is_none());
        assert!(next.body.get("temperature").is_none());

        // review #22981 point 2: the host goes back to `max_tokens`. One
        // resend proves it, and the learned direction of the pair is
        // replaced: a fresh prepare sends `max_tokens` again.
        let back = br#"{"error":{"message":"Unsupported parameter: 'max_completion_tokens' is not supported with this model. Use 'max_tokens' instead.","type":"invalid_request_error","param":"max_completion_tokens","code":"unsupported_parameter"}}"#;
        let reversal =
            rejection_retry_body(&config, &slot, &next, None, 0, 400, back).expect("one resend");
        assert_eq!(reversal["max_tokens"], 1024);
        assert!(reversal.get("max_completion_tokens").is_none());
        assert!(
            rejection_retry_body(&config, &slot, &next, Some(&reversal), 1, 200, b"{}").is_none()
        );
        let fresh = prepare_request(&config, &slot, false, url, body);
        assert_eq!(fresh.body["max_tokens"], 1024);
        assert!(fresh.body.get("max_completion_tokens").is_none());
        assert!(fresh.body.get("temperature").is_none());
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
            model: "claude-sonnet-4-6".into(),
            format: ProviderFormat::Anthropic,
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::High),
            ..ProviderConfig::default()
        };
        let body = mw_core::judge_core::build_messages_body(
            "claude-sonnet-4-6",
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
        let mut expected = body;
        expected["output_config"] = json!({"effort": "high"});
        assert_eq!(prepared.body, expected);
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
            model: "gemini-3".into(),
            format: ProviderFormat::Gemini,
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::High),
            ..ProviderConfig::default()
        };
        let body = mw_core::judge_core::build_gemini_body(
            "gemini-3",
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
            "https://judge.example.test/v1beta/models/gemini-3:generateContent"
        );
        let mut expected = body;
        expected["generationConfig"]["thinkingConfig"] = json!({"thinkingLevel": "high"});
        assert_eq!(prepared.body, expected);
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

    #[test]
    fn prepare_request_omits_opencode_session_header_for_non_opencode_endpoint() {
        let config = ModelWardenConfig::default_valid();
        let non_opencode = ProviderConfig {
            name: "openai_judge".into(),
            endpoint: "https://api.openai.com/v1".into(),
            model: "gpt-6.1-terra".into(),
            ..Default::default()
        };
        let prepared_openai = prepare_request(
            &config,
            &non_opencode,
            false,
            "https://api.openai.com/v1/chat/completions".into(),
            json!({"model": "gpt-6.1-terra", "messages": []}),
        );
        assert!(prepared_openai.headers.is_empty());

        let cc_judge = ProviderConfig {
            name: "cc_judge".into(),
            endpoint: "https://api.commandcode.ai/provider/v1/chat/completions".into(),
            model: "deepseek-v4.1-flash".into(),
            ..Default::default()
        };
        let prepared_cc = prepare_request(
            &config,
            &cc_judge,
            false,
            cc_judge.endpoint.clone(),
            json!({"model": "deepseek-v4.1-flash", "messages": []}),
        );
        let cc_val = prepared_cc
            .headers
            .get("commandcode-session-id")
            .expect("commandcode-session-id header must be emitted")
            .to_str()
            .expect("valid header string");
        assert!(
            cc_val.len() == 32
                && cc_val
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "unexpected cc header: {cc_val}"
        );

        let cc_off = ProviderConfig {
            session_header: Some("off".into()),
            ..cc_judge.clone()
        };
        assert!(
            mw_core::config::session_header_for_endpoint(
                &cc_off.endpoint,
                cc_off.session_header.as_deref(),
                "ce-machine-test",
                "judge:deepseek-v4.1-flash",
            )
            .is_none()
        );
        let prepared_cc_off = prepare_request(
            &config,
            &cc_off,
            false,
            cc_off.endpoint.clone(),
            json!({"model": "deepseek-v4.1-flash", "messages": []}),
        );
        assert!(prepared_cc_off.headers.is_empty());

        let custom_judge = ProviderConfig {
            session_header: Some("X-Judge-Session".into()),
            ..non_opencode
        };
        let prepared_custom = prepare_request(
            &config,
            &custom_judge,
            false,
            "https://api.openai.com/v1/chat/completions".into(),
            json!({"model": "gpt-6.1-terra", "messages": []}),
        );
        let custom_val = prepared_custom
            .headers
            .get("x-judge-session")
            .expect("x-judge-session header must be emitted")
            .to_str()
            .expect("valid header string");
        assert!(
            custom_val.len() == 32
                && custom_val
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "unexpected custom header: {custom_val}"
        );
    }

    #[test]
    fn effort_rejection_defers_to_responses_fallback_when_host_directs_to_responses() {
        let config = ModelWardenConfig::default_valid();
        let resolved = ProviderConfig {
            name: "openai_judge".into(),
            endpoint: "https://api.openai.com/v1".into(),
            model: "gpt-6.1-terra".into(),
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::Medium),
            ..Default::default()
        };
        let chat_prepared = prepare_request(
            &config,
            &resolved,
            false,
            "https://api.openai.com/v1/chat/completions".into(),
            json!({"model": "gpt-6.1-terra", "messages": [], "tools": []}),
        );
        let openai_400 = br#"{"error":{"message":"Function tools with reasoning_effort are not supported for gpt-6.1-terra in /v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort to 'none'.","type":"invalid_request_error"}}"#;
        assert!(
            effort_rejection_retry_body(
                &config,
                &resolved,
                &chat_prepared,
                &chat_prepared.body,
                400,
                openai_400
            )
            .is_none(),
            "Chat Completions 400 pointing to /v1/responses must not strip reasoning_effort"
        );

        let generic_effort_400 = br#"{"error":{"message":"Unsupported parameter: reasoning_effort is not supported for this model"}}"#;
        let stripped = effort_rejection_retry_body(
            &config,
            &resolved,
            &chat_prepared,
            &chat_prepared.body,
            400,
            generic_effort_400,
        )
        .expect("ordinary effort rejection still strips reasoning_effort");
        assert!(stripped.get("reasoning_effort").is_none());
    }

    #[test]
    fn rejection_retry_preserves_prior_field_fixes_on_effort_retry_and_caps_at_max_resends() {
        let config = config();
        let model = "provider-agnostic-chained-effort-retry-test";
        let slot = ProviderConfig {
            endpoint: "https://judge.example.test/v1".into(),
            model: model.into(),
            format: ProviderFormat::OpenAI,
            judge_reasoning_effort: Some(mw_core::thinking::ThinkingLevel::Off),
            ..ProviderConfig::default()
        };
        let body = json!({
            "model": model,
            "max_tokens": 1024,
            "temperature": 0.1,
            "top_p": 0.9,
            "messages": [{"role": "user", "content": "review"}]
        });
        let url = "https://judge.example.test/v1/chat/completions".to_string();
        let prepared = prepare_request(&config, &slot, false, url.clone(), body.clone());
        assert_eq!(prepared.body["max_tokens"], 1024);
        assert_eq!(prepared.body["reasoning_effort"], "off");
        assert_eq!(prepared.body["temperature"], 0.1);

        // Resend 0: cap rename (`max_tokens` -> `max_completion_tokens`).
        let cap_400 = br#"{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.","type":"invalid_request_error","param":"max_tokens","code":"unsupported_parameter"}}"#;
        let first = rejection_retry_body(&config, &slot, &prepared, None, 0, 400, cap_400)
            .expect("resend 1: cap rename");
        assert_eq!(first["max_completion_tokens"], 1024);
        assert!(first.get("max_tokens").is_none());
        assert_eq!(first["reasoning_effort"], "off");

        // Resend 1: effort 400 MUST run at resends > 0, learn `'none'`, and
        // preserve `max_completion_tokens`.
        let effort_400 = br#"{"error":{"message":"Unsupported value: 'reasoning_effort' does not support 'off' with this model. Supported values are: 'none', 'low', 'medium', 'high', and 'xhigh'.","type":"invalid_request_error","param":"reasoning_effort","code":"unsupported_value"}}"#;
        let second =
            rejection_retry_body(&config, &slot, &prepared, Some(&first), 1, 400, effort_400)
                .expect("resend 2: effort remap preserves cap rename");
        assert_eq!(second["max_completion_tokens"], 1024);
        assert!(second.get("max_tokens").is_none());
        assert_eq!(second["reasoning_effort"], "none");
        assert_eq!(second["temperature"], 0.1);

        // Resend 2: temperature drop preserves both prior fixes.
        let temp_400 = br#"{"error":{"message":"Unsupported value: 'temperature' does not support 0.1 with this model.","param":"temperature","code":"unsupported_value"}}"#;
        let third =
            rejection_retry_body(&config, &slot, &prepared, Some(&second), 2, 400, temp_400)
                .expect("resend 3: temperature drop preserves cap + effort");
        assert_eq!(third["max_completion_tokens"], 1024);
        assert_eq!(third["reasoning_effort"], "none");
        assert!(third.get("temperature").is_none());

        // Hard bound: resends == MAX_JUDGE_RESENDS stops even on a fresh field.
        let top_p_400 = br#"{"error":{"message":"Unsupported parameter: 'top_p' is not supported with this model.","param":"top_p","code":"unsupported_parameter"}}"#;
        assert!(
            rejection_retry_body(
                &config,
                &slot,
                &prepared,
                Some(&third),
                MAX_JUDGE_RESENDS,
                400,
                top_p_400
            )
            .is_none(),
            "hard resend cap must stop further resends"
        );

        // 200 proves field fixes; subsequent prepare_request sends all three
        // learned adaptations on the first attempt with zero 400s.
        assert!(
            rejection_retry_body(
                &config,
                &slot,
                &prepared,
                Some(&third),
                MAX_JUDGE_RESENDS,
                200,
                b"{}"
            )
            .is_none()
        );
        let next = prepare_request(&config, &slot, false, url, body);
        assert_eq!(next.body["max_completion_tokens"], 1024);
        assert!(next.body.get("max_tokens").is_none());
        assert_eq!(next.body["reasoning_effort"], "none");
        assert!(next.body.get("temperature").is_none());
    }
}
