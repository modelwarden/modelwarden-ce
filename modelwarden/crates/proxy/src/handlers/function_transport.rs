//! Learn which operation can carry a request with tools. Use the
//! configured operation first, preserve working combinations, and learn
//! only from an explicit rejection followed by acceptance on the same
//! provider. Model names are not used to select the operation.
use crate::learned_transports::ToolWire;
use crate::protocol_bridge::WireProtocol;
use mw_core::types::{ProviderEntry, ProviderFormat};
use serde_json::Value;

/// Only a standard API base grants a choice of operation. A configured
/// resource path, relay or subscription keeps its original contract.
pub(crate) fn official_api_base(endpoint: &str) -> bool {
    crate::forward::endpoint_is_enforced_openai_api(endpoint)
        && reqwest::Url::parse(endpoint.trim()).is_ok_and(|url| {
            matches!(url.path(), "" | "/" | "/v1" | "/v1/")
                && url.query().is_none()
                && url.fragment().is_none()
        })
}

/// Keep provider-qualified names and arbitrary suffixes out of this table.
/// Only canonical model identifiers and their ISO-dated snapshots match.
pub(crate) fn openai_model_id(model: &str) -> &str {
    let model = model.trim();
    if let Some((id, date)) = model
        .len()
        .checked_sub(11)
        .and_then(|i| model.split_at_checked(i))
        && let Some(day) = date.strip_prefix('-')
        && chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").is_ok()
    {
        return id;
    }
    model
}
fn contains_functions(wire: WireProtocol, body: &Value) -> bool {
    if body
        .get("functions")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty())
    {
        return true;
    }
    if body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| {
            tools.iter().any(|tool| {
                tool.get("type").and_then(Value::as_str) == Some("function")
                    || (wire == WireProtocol::Messages
                        && tool.get("name").is_some()
                        && tool.get("input_schema").is_some())
            })
        })
    {
        return true;
    }
    // An agent may omit definitions on a tool-result turn.
    match wire {
        WireProtocol::Responses => {
            body.get("input")
                .and_then(Value::as_array)
                .is_some_and(|input| {
                    input.iter().any(|v| {
                        matches!(
                            v.get("type").and_then(Value::as_str),
                            Some("function_call" | "function_call_output")
                        )
                    })
                })
        }
        WireProtocol::ChatCompletions => body
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|messages| {
                messages
                    .iter()
                    .any(|m| match m.get("role").and_then(Value::as_str) {
                        Some("tool") => true,
                        Some("assistant") => m
                            .get("tool_calls")
                            .and_then(Value::as_array)
                            .is_some_and(|calls| !calls.is_empty()),
                        _ => false,
                    })
            }),
        WireProtocol::Messages => {
            body.get("messages")
                .and_then(Value::as_array)
                .is_some_and(|messages| {
                    messages.iter().any(|m| {
                        m.get("content")
                            .and_then(Value::as_array)
                            .is_some_and(|parts| {
                                parts.iter().any(|p| {
                                    matches!(
                                        p.get("type").and_then(Value::as_str),
                                        Some("tool_use" | "tool_result")
                                    )
                                })
                            })
                    })
                })
        }
    }
}

/// A base URL allows the adapter to choose an operation. Never reinterpret
/// a URL that pins a resource, contains user info or has a query signature.
fn compatible_base(entry: &ProviderEntry) -> bool {
    if entry.transparent_forward
        || entry.chatgpt_subscription
        || !matches!(
            entry.format,
            ProviderFormat::OpenAI | ProviderFormat::OpenAIResponses
        )
        || crate::forward::is_chatgpt_subscription_backend(entry)
        || crate::native_gemini::native_endpoint(entry)
        || crate::native_ollama::native_endpoint(entry)
    {
        return false;
    }
    reqwest::Url::parse(entry.endpoint.trim()).is_ok_and(|url| {
        let path = url.path().trim_end_matches('/');
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && (url.query().is_none() || url.query_pairs().all(|(k, _)| k == "api-version"))
            && url.fragment().is_none()
            && crate::model_discovery::strip_completion_path_suffix(path) == path
    })
}

/// A tool verdict is meaningful only for the same deployment, account,
/// model, requested effort and streaming mode. Route aliases are not models.
pub(crate) fn scope(entry: &ProviderEntry, client: WireProtocol, body: &Value) -> Option<String> {
    if !compatible_base(entry)
        || !contains_functions(client, body)
        || !matches!(
            crate::request_analysis::strict_structured_output(client, body),
            crate::request_analysis::StrictStructuredOutput::BestEffort
        )
    {
        return None;
    }
    let raw = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let model = crate::forward::upstream_request_model(entry, raw);
    if model.trim().is_empty() {
        return None;
    }
    let effort = body
        .get("reasoning_effort")
        .or_else(|| body.get("reasoningEffort"))
        .or_else(|| body.pointer("/reasoning/effort"))
        .or_else(|| body.pointer("/output_config/effort"))
        .and_then(Value::as_str)
        .unwrap_or(if body.get("thinking").is_some() {
            "thinking"
        } else {
            "default"
        });
    let configured = entry
        .parameter_overrides
        .as_ref()
        .and_then(|o| o.parameters.reasoning_effort);
    let effort = format!("{effort:?}/{configured:?}");
    Some(crate::learned_transports::tool_scope(
        &entry.endpoint,
        entry.account_ref.as_deref().unwrap_or_default(),
        &entry.name,
        model,
        &effort,
        body.get("stream").and_then(Value::as_bool) == Some(true),
    ))
}

pub(super) fn select_for_request(
    providers: &mut [ProviderEntry],
    client: WireProtocol,
    body: Option<&Value>,
) {
    let Some(body) = body else {
        return;
    };
    if !contains_functions(client, body) {
        return;
    }
    apply_learned(
        providers,
        client,
        body,
        crate::learned_transports::global_learned_transports(),
    );
}

pub(super) fn apply_learned(
    providers: &mut [ProviderEntry],
    client: WireProtocol,
    body: &Value,
    store: &crate::learned_transports::LearnedTransportStore,
) {
    for entry in providers {
        let Some(key) = scope(entry, client, body) else {
            continue;
        };
        if let Some(target) = store.tool_wire(&key).and_then(|v| protocol_for(v, client)) {
            tracing::debug!(provider=%entry.name, protocol=?target, "using confirmed API for a tool request");
            entry.format = target.provider_format();
            // The observation for this operation takes precedence over a
            // general inferred family, even if the configured wire matches.
            entry.transport_inferred = false;
        }
    }
}

fn protocol_for(wire: ToolWire, client: WireProtocol) -> Option<WireProtocol> {
    match wire {
        ToolWire::Responses => Some(WireProtocol::Responses),
        // Do not turn stateful Responses inputs into stateless chat history.
        ToolWire::Chat if client != WireProtocol::Responses => Some(WireProtocol::ChatCompletions),
        _ => None,
    }
}

/// A Chat endpoint may validate the effort *before* checking tool use. An
/// explicit, supported-set rejection only describes this operation. Preserve
/// the original request on Responses instead of stripping its effort and
/// teaching a restriction to every operation. The caller still requires a
/// valid tool scope (same binding, base URL, no strict/stateful downgrade).
pub(crate) fn effort_correction(
    status: u16,
    from: WireProtocol,
    request: &Value,
    bytes: &[u8],
) -> Option<(ToolWire, WireProtocol)> {
    if from != WireProtocol::ChatCompletions
        || !matches!(status, 400 | 422)
        || bytes.len() > 64 * 1024
        || !contains_functions(from, request)
    {
        return None;
    }
    let raw = request.get("reasoning_effort")?.as_str()?;
    let requested = mw_core::thinking::ThinkingLevel::parse(raw)?;
    if raw != requested.as_str() && raw != "none" {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let error = value.get("error").unwrap_or(&value).as_object()?;
    if !matches!(
        error.get("type").and_then(Value::as_str),
        Some("invalid_request_error" | "invalid_request" | "bad_request" | "unsupported_value")
    ) || !matches!(
        error.get("code").and_then(Value::as_str),
        Some("unsupported_value" | "invalid_value" | "invalid_enum_value")
    ) {
        return None;
    }
    let mut field = false;
    for key in ["param", "parameter"] {
        if let Some(value) = error.get(key).filter(|v| !v.is_null()) {
            if value.as_str() != Some("reasoning_effort") {
                return None;
            }
            field = true;
        }
    }
    if !field {
        return None;
    }
    let message = error.get("message")?.as_str()?.to_ascii_lowercase();
    if !message
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|s| s == raw)
        || [
            "schema",
            "function_parameters",
            "unauthorized",
            "api key",
            "rate limit",
            "quota",
            "billing",
            "permission",
        ]
        .iter()
        .any(|s| message.contains(s))
    {
        return None;
    }
    let advertised = crate::thinking_profiles::parse_supported_levels(bytes)?;
    (!advertised.supported.contains_key(&requested))
        .then_some((ToolWire::Responses, WireProtocol::Responses))
}

/// A typed provider rejection must connect the use of tools to the required
/// operation. Never take a URL from a response. Role, schema, auth, quota,
/// unknown-parameter and generic HTTP errors do not authorize a retry.
pub(crate) fn correction(
    status: u16,
    from: WireProtocol,
    client: WireProtocol,
    bytes: &[u8],
) -> Option<(ToolWire, WireProtocol)> {
    if !matches!(status, 400 | 422) || bytes.len() > 64 * 1024 {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let error = value.get("error").unwrap_or(&value).as_object()?;
    for name in ["param", "parameter"] {
        if let Some(field) = error.get(name).filter(|v| !v.is_null())
            && !matches!(
                field.as_str(),
                Some(
                    "reasoning_effort"
                        | "reasoning.effort"
                        | "tools"
                        | "functions"
                        | "tool_choice"
                        | "model"
                )
            )
        {
            return None;
        }
    }
    if let Some(kind) = error.get("type").and_then(Value::as_str)
        && !matches!(
            kind,
            "invalid_request_error"
                | "invalid_request"
                | "bad_request"
                | "unsupported_feature"
                | "unsupported_parameter"
                | "unsupported_value"
        )
    {
        return None;
    }
    let message = error.get("message")?.as_str()?.to_ascii_lowercase();
    if error
        .get("code")
        .and_then(Value::as_str)
        .is_some_and(|code| {
            let code = code.to_ascii_lowercase();
            [
                "schema",
                "function_parameters",
                "auth",
                "key",
                "quota",
                "rate_limit",
                "permission",
                "context_length",
                "billing",
            ]
            .iter()
            .any(|term| code.contains(term))
        })
    {
        return None;
    }
    if ![
        "function tool",
        "tool call",
        "function call",
        "tool use",
        "function_call",
        "tool_choice",
        "tool definitions",
        "tools with",
        "tools are",
        "tools require",
        "tools cannot",
    ]
    .iter()
    .any(|cue| message.contains(cue))
        || ![
            "not support",
            "unsupported",
            "incompatible",
            "conflict",
            "only support",
            "requires",
            "require ",
            "must use",
            "instead",
            "cannot be used",
        ]
        .iter()
        .any(|cue| message.contains(cue))
        || [
            "schema",
            "invalid argument",
            "invalid parameter name",
            "unauthorized",
            "api key",
            "rate limit",
        ]
        .iter()
        .any(|cue| message.contains(cue))
    {
        return None;
    }
    let suggestion = match from {
        WireProtocol::ChatCompletions => ToolWire::Responses,
        WireProtocol::Responses => ToolWire::Chat,
        WireProtocol::Messages => return None,
    };
    let terms: &[&str] = match suggestion {
        ToolWire::Responses => &["/v1/responses", "responses api", "responses endpoint"],
        ToolWire::Chat => &[
            "/v1/chat/completions",
            "chat completions",
            "chat completions api",
        ],
        ToolWire::Unknown => return None,
    };
    // These are direction cues. Merely mentioning the name of the API
    // currently returning the error is not an instruction to switch.
    let directed = terms.iter().any(|word| {
        message.match_indices(word).any(|(at, _)| {
            let left = message[..at].trim_end_matches([' ', '\'', '"', '‘', '“', '\x60']);
            [
                "use",
                "use the",
                "requires",
                "requires the",
                "require",
                "require the",
                "try",
                "try the",
                "check whether",
                "check whether the",
                "only supported on",
                "only supported in",
                "only available on",
                "only available in",
                "switch to",
                "switch to the",
                "send to",
                "instead use",
                "must use",
            ]
            .iter()
            .any(|cue| {
                let Some(prefix) = left.strip_suffix(cue) else {
                    return false;
                };
                if prefix.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                    return false;
                }
                let prior = prefix.split_whitespace().next_back().unwrap_or("");
                !matches!(
                    prior,
                    "not" | "cannot" | "never" | "don't" | "can't" | "mustn't"
                ) && !message[at + word.len()..]
                    .starts_with(|c: char| c.is_alphanumeric() || matches!(c, '/' | '-' | '_'))
            })
        })
    });
    if !directed {
        return None;
    }
    Some((suggestion, protocol_for(suggestion, client)?))
}

/// A 2xx error envelope or an HTML gateway page cannot teach a protocol.
/// SSE opening data is already validated and held for normal downstream use.
pub(crate) fn accepted(wire: ToolWire, resp: &crate::forward::ForwardedResponse) -> bool {
    if !(200..300).contains(&resp.status) || resp.opening_error.is_some() {
        return false;
    }
    let valid = |obj: &Value| {
        if obj.get("error").is_some_and(|v| !v.is_null())
            || matches!(
                obj.get("status").and_then(Value::as_str),
                Some("failed" | "cancelled")
            )
        {
            return false;
        }
        match wire {
            ToolWire::Chat => obj
                .get("choices")
                .and_then(Value::as_array)
                .is_some_and(|c| !c.is_empty()),
            ToolWire::Responses => {
                obj.get("output").is_some_and(Value::is_array)
                    && obj.get("object").and_then(Value::as_str) == Some("response")
            }
            ToolWire::Unknown => false,
        }
    };
    match &resp.body {
        crate::forward::ForwardedBody::Bytes(body) => {
            serde_json::from_slice::<Value>(body).is_ok_and(|obj| valid(&obj))
        }
        crate::forward::ForwardedBody::Stream(_) => resp
            .prefix_bytes
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .is_some_and(|prefix| {
                prefix
                    .lines()
                    .filter_map(|s| s.strip_prefix("data:"))
                    .filter_map(|s| serde_json::from_str::<Value>(s.trim()).ok())
                    .any(|obj| {
                        valid(&obj)
                            || (wire == ToolWire::Responses
                                && matches!(
                                    obj.get("type").and_then(Value::as_str),
                                    Some(
                                        "response.created"
                                            | "response.in_progress"
                                            | "response.completed"
                                    )
                                )
                                && obj.get("response").is_some_and(valid))
                    })
            }),
    }
}
